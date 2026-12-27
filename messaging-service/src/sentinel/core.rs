// ============================================================================
// SentinelService — Core Business Logic
// ============================================================================
//
// All analysis is metadata-only. Server is blind to E2E message content.
//
// Trust levels (device-based, not user-based):
//   NEW      (0–48 h)   — strict limits
//   WARMING  (48 h–7 d) — moderate limits
//   TRUSTED  (7 d+)     — normal limits
//   FLAGGED             — suspicious patterns; minimal limits + review
//   BANNED              — no sends permitted
//
// Redis key schema:
//   sentinel:ban:{device_id}              → "1" (TTL matches ban_expires_at)
//   sentinel:flag:{device_id}             → "1" (TTL 7d)
//   sentinel:reports:{device_id}          → counter (TTL = 7 days)
//   sentinel:reporters:{device_id}        → SET of devices that reported it (TTL = 7 days)
//   sentinel:rate:msg:{device_id}         → counter (TTL = 3600s, hourly window)
//   sentinel:rate:msg:user:{user_id}      → counter (TTL = 3600s, hourly window, cross-device ceiling)
//   sentinel:rate:rcpt:{device_id}        → counter (TTL = 86400s, daily window)
//   sentinel:blocks:{blocker}              → SET of blocked device_ids (TTL 300s)
//   sentinel:rate:report:{device_id}       → counter (TTL = 86400s, daily window)
//   sentinel:violations:24h               → counter (TTL = 86400s)
// ============================================================================

use anyhow::Result;
use construct_rate_limit::{BreakerState, DegradedLimiter};
use redis::AsyncCommands;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::{info, warn};

// ─── Constants ───────────────────────────────────────────────────────────────

const REPORTS_KEY_TTL: u64 = 7 * 24 * 3600; // 7 days
const BAN_FLAG_TTL: u64 = 7 * 24 * 3600; // 7 days fallback
const BLOCKS_CACHE_TTL: i64 = 300; // 5 minutes
const REPORT_RATE_LIMIT: i64 = 10; // max reports per reporter per day
const REPORTS_WINDOW_TTL: u64 = 24 * 3600; // 24 hours
const MSG_WINDOW_TTL: i64 = 3600; // hourly message window
/// Copies per hour one account may send to its own devices (todo/277). They are not messages to
/// anyone: a person with two other devices would spend the message limit on them twice per message,
/// and `New`, ten an hour, is what a device has for 48 hours after it is linked. They still need a
/// ceiling, because the server cannot read them, and without one they are free storage and a free
/// channel for a modified client. 2000 envelopes of 64 KiB is 128 MiB an hour, the burst Signal
/// allows per destination (`INBOUND_MESSAGE_BYTES`); Signal has no message limit on these at all.
pub const OWN_COPY_LIMIT_HOUR: i32 = 2000;

fn msg_key(device_id: &str) -> String {
    format!("sentinel:rate:msg:{}", device_id)
}

fn reports_key(device_id: &str) -> String {
    format!("sentinel:reports:{}", device_id)
}

fn reporters_key(device_id: &str) -> String {
    format!("sentinel:reporters:{}", device_id)
}

/// Decide a window's verdict from the post-increment total.
///
/// `used` counts the event being authorised, so the `limit`-th one is the last that may
/// pass. The old caller compared `limit - used` against zero and denied on 0, which
/// rejected that last event and made the effective ceiling `limit - 1`.
fn quota_outcome(used: i64, limit: i32) -> QuotaOutcome {
    QuotaOutcome {
        allowed: limit > 0 && used <= limit as i64,
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Thresholds for automatic escalation.
const AUTO_FLAG_REPORTS: i64 = 3;
const AUTO_BAN_REPORTS: i64 = 5;
/// Minimum unique reporters before auto-escalation (botnet protection).
const MIN_UNIQUE_REPORTERS_FOR_FLAG: usize = 2;
const MIN_UNIQUE_REPORTERS_FOR_BAN: usize = 3;

// ─── Rate limits per trust level ──────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    New,
    Warming,
    Trusted,
    Flagged,
    Banned,
}

impl TrustLevel {
    pub fn msg_limit_hour(&self) -> i32 {
        match self {
            Self::New => 10,
            Self::Warming => 50,
            Self::Trusted => 200,
            Self::Flagged => 5,
            Self::Banned => 0,
        }
    }

    /// Whether copies to the device's own account are counted apart from its messages.
    pub fn has_own_copy_window(&self) -> bool {
        !matches!(self, Self::Flagged | Self::Banned)
    }

    pub fn recipient_limit_day(&self) -> i32 {
        match self {
            Self::New => 3,
            Self::Warming => 10,
            Self::Trusted => 50,
            Self::Flagged => 1,
            Self::Banned => 0,
        }
    }

    pub fn group_msg_limit_day(&self) -> i32 {
        match self {
            Self::New => 0,
            Self::Warming => 20,
            Self::Trusted => 100,
            Self::Flagged => 0,
            Self::Banned => 0,
        }
    }
}

// ─── Core struct ─────────────────────────────────────────────────────────────

pub struct SentinelCore {
    pub db: PgPool,
    pub redis: redis::aio::ConnectionManager,
    /// Breaker + in-process fallback counters, used only while Redis is unreachable.
    /// See `degraded` for what degraded mode does and does not guarantee.
    limiter: Arc<DegradedLimiter>,
}

// ─── Return types ────────────────────────────────────────────────────────────

/// Result of charging one event to a rate-limit window.
pub struct QuotaOutcome {
    /// False once the window's ceiling has been passed. A verdict from the degraded
    /// fallback is counted by `record_abuse_fail_open`; no caller read a flag for it here.
    pub allowed: bool,
}

pub struct SendPermission {
    pub allowed: bool,
    pub denial_reason: String,
    pub retry_after_seconds: i32,
}

pub struct ProtectionStats {
    pub spam_reports_24h: i64,
    pub devices_flagged_24h: i64,
    pub devices_banned_7d: i64,
    pub rate_limit_violations_24h: i64,
    pub blocks_created_24h: i64,
}

/// A row of the operator's list. Counts only: who reported whom stays in the table.
#[derive(Debug, sqlx::FromRow)]
pub struct ReportedDevice {
    pub device_id: String,
    pub reports: i64,
    pub reporters: i64,
    /// Parallel to `category_counts`, most frequent first.
    pub categories: Vec<String>,
    pub category_counts: Vec<i64>,
    pub last_reported_at: Option<chrono::DateTime<chrono::Utc>>,
    pub is_flagged: bool,
    pub is_banned: bool,
    /// Set only while the device is banned, like `ban_reason`.
    pub banned_at: Option<chrono::DateTime<chrono::Utc>>,
    pub ban_reason: Option<String>,
}

// ─── Implementation ──────────────────────────────────────────────────────────

impl SentinelCore {
    /// Build a SentinelCore from already-initialized pools.
    ///
    /// Designed for embedding inside another service (e.g. messaging-service)
    /// that already owns a `PgPool` and Redis `ConnectionManager`. Sharing the
    /// pools avoids a second TCP/HTTP2 fan-out to the same backends.
    pub fn new(db: PgPool, redis: redis::aio::ConnectionManager) -> Self {
        Self {
            db,
            redis,
            limiter: Arc::new(DegradedLimiter::new()),
        }
    }

    /// Cheap clone of the shared `ConnectionManager` (Arc-based internally).
    async fn redis(&self) -> Result<redis::aio::ConnectionManager> {
        Ok(self.redis.clone())
    }

    // ── Trust level ───────────────────────────────────────────────────────────

    /// Returns the trust level for a device.
    ///
    /// Redis here is only a **cache** in front of `device_flags`; Postgres is the
    /// authority. So a Redis failure must not decide the answer — it used to return
    /// `Flagged`, which caps a device at 5 messages/hour, meaning a Redis outage
    /// silently demoted every user on the instance on top of the rate limiter also
    /// degrading. Two degradations compounding on one dependency.
    ///
    /// Now a Redis failure only costs the cache: the DB lookup below still runs and
    /// still returns the correct level. `Flagged` remains the fallback for a *DB*
    /// failure, where we genuinely cannot tell a banned device from a fresh one.
    pub async fn trust_level(&self, device_id: &str) -> Result<TrustLevel> {
        match self.trust_level_inner(device_id).await {
            Ok(level) => Ok(level),
            Err(e) => {
                warn!(
                    error = %e,
                    device_hash = %construct_config::log_id(device_id),
                    "Trust level check failed (database) — falling back to Flagged",
                );
                Ok(TrustLevel::Flagged)
            }
        }
    }

    async fn trust_level_inner(&self, device_id: &str) -> Result<TrustLevel> {
        let ban_key = format!("sentinel:ban:{}", device_id);
        let flag_key = format!("sentinel:flag:{}", device_id);

        // Fast path: ban/flag cached in Redis. A cache miss and a cache *error* are the
        // same thing here — both mean "ask Postgres" — so neither may abort the lookup.
        let mut cache = self.redis().await.ok();
        if let Some(conn) = cache.as_mut() {
            if conn.exists(&ban_key).await.unwrap_or(false) {
                return Ok(TrustLevel::Banned);
            }
            if conn.exists(&flag_key).await.unwrap_or(false) {
                return Ok(TrustLevel::Flagged);
            }
        }

        // Check DB for permanent bans/flags (with ban_expires_at support)
        let flag_row = sqlx::query!(
            r#"SELECT is_banned, ban_expires_at AS "ban_expires_at: chrono::DateTime<chrono::Utc>",
                      is_flagged, flagged_at AS "flagged_at: chrono::DateTime<chrono::Utc>"
               FROM device_flags WHERE device_id = $1"#,
            device_id
        )
        .fetch_optional(&self.db)
        .await?;

        if let Some(row) = flag_row {
            if row.is_banned {
                // Check if temporary ban has expired
                if let Some(expires_at) = row.ban_expires_at {
                    if chrono::Utc::now() > expires_at {
                        // Ban expired — clear it
                        self.clear_ban(device_id).await?;
                        return self.age_based_level(device_id).await;
                    }
                    // Temp ban still active — refresh the cache if we have one. Best-effort:
                    // failing to *write* the cache must not change the verdict we already know.
                    let remaining = (expires_at - chrono::Utc::now()).num_seconds().max(1);
                    if let Some(conn) = cache.as_mut() {
                        let _: Result<(), _> = conn.set_ex(&ban_key, "1", remaining as u64).await;
                    }
                } else if let Some(conn) = cache.as_mut() {
                    // Permanent ban — set without TTL (re-check in 7d)
                    let _: Result<(), _> = conn.set_ex(&ban_key, "1", BAN_FLAG_TTL).await;
                }
                return Ok(TrustLevel::Banned);
            }
            if row.is_flagged {
                if let Some(conn) = cache.as_mut() {
                    let _: Result<(), _> = conn.set_ex(&flag_key, "1", BAN_FLAG_TTL).await;
                }
                return Ok(TrustLevel::Flagged);
            }
        }

        self.age_based_level(device_id).await
    }

    async fn age_based_level(&self, device_id: &str) -> Result<TrustLevel> {
        let created = sqlx::query_scalar!(
            r#"SELECT registered_at AS "registered_at: chrono::DateTime<chrono::Utc>" FROM devices WHERE device_id = $1"#,
            device_id
        )
        .fetch_optional(&self.db)
        .await?;

        let age_hours: i64 = match created {
            None => return Ok(TrustLevel::New), // unknown device = treat as new
            Some(ts) => (chrono::Utc::now() - ts).num_hours(),
        };

        Ok(match age_hours {
            h if h < 48 => TrustLevel::New,
            h if h < 168 => TrustLevel::Warming,
            _ => TrustLevel::Trusted,
        })
    }

    // ── Rate limits ───────────────────────────────────────────────────────────

    /// Read a rate-limit counter without consuming quota.
    ///
    /// An absent key is **not** an error — it means the window has not started yet, so
    /// nothing has been used. Reading straight into `i32` used to turn Redis' nil into
    /// `Incompatible type - "Response type not convertible to numeric."`, which the send
    /// path logged as "Redis unavailable" and failed closed on. Since the counter only
    /// exists once something has been counted in the current window, that error was the
    /// normal state, not an outage: an idle device could not send at all.
    ///
    /// Genuine connection/protocol failures still propagate.
    async fn window_used(&self, key: &str) -> Result<i32> {
        let mut conn = self.redis().await?;
        let used: Option<i32> = conn.get(key).await?;
        Ok(used.unwrap_or(0))
    }

    /// Count one event against a fixed window and return the new total.
    ///
    /// Atomic INCR + first-write EXPIRE via Lua prevents the race where a crash between
    /// the two commands leaves the key without a TTL, making the counter permanent.
    async fn incr_window(&self, key: &str, ttl_secs: i64) -> Result<i64> {
        const LUA: &str = r#"
            local n = redis.call('INCR', KEYS[1])
            if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
            return n
        "#;
        let mut conn = self.redis().await?;
        let used: i64 = redis::Script::new(LUA)
            .key(key)
            .arg(ttl_secs)
            .invoke_async(&mut conn)
            .await?;
        Ok(used)
    }

    /// Read-only view of the device's hourly message quota. Used by `GetTrustStatus`,
    /// which reports remaining quota and must not spend it.
    pub async fn msg_quota(&self, device_id: &str, trust: TrustLevel) -> Result<(i32, i32)> {
        let limit = trust.msg_limit_hour();
        if limit <= 0 {
            return Ok((0, limit));
        }
        let used = self.window_used(&msg_key(device_id)).await?;
        Ok(((limit - used).max(0), limit))
    }

    /// Read-only view of the device's daily new-recipient quota.
    ///
    /// NOTE: `sentinel:rate:rcpt:{device_id}` is currently never written by anything, so
    /// this always reports the full allowance. Enforcing it needs the send path to record
    /// *distinct* recipients per day (a SET, not a counter) — tracked separately; do not
    /// "fix" it by incrementing per message, which would limit messages, not recipients.
    pub async fn recipient_quota(&self, device_id: &str, trust: TrustLevel) -> Result<(i32, i32)> {
        let limit = trust.recipient_limit_day();
        if limit <= 0 {
            return Ok((0, limit));
        }
        let used = self
            .window_used(&format!("sentinel:rate:rcpt:{}", device_id))
            .await?;
        Ok(((limit - used).max(0), limit))
    }

    /// Charge this send to the device's hourly window.
    ///
    /// The counter this reads was never incremented by anything before, so the per-device
    /// hourly limit had never actually limited anything — only the user-level ceiling did.
    pub async fn consume_msg_quota(&self, device_id: &str, trust: TrustLevel) -> QuotaOutcome {
        self.charge_window(
            &msg_key(device_id),
            trust.msg_limit_hour(),
            MSG_WINDOW_TTL,
            "sentinel_msg_quota",
        )
        .await
    }

    /// User-level aggregate message quota: same hourly ceiling as per-device, but shared
    /// across all devices of the user. Prevents N-device bypass.
    /// Key: `sentinel:rate:msg:user:{user_id}`
    pub async fn consume_user_msg_quota(&self, user_id: &str, trust: TrustLevel) -> QuotaOutcome {
        self.charge_window(
            &format!("sentinel:rate:msg:user:{}", user_id),
            trust.msg_limit_hour(),
            MSG_WINDOW_TTL,
            "sentinel_user_msg_quota",
        )
        .await
    }

    /// The copies of an account, across its devices.
    /// Key: `sentinel:rate:own_copy:user:{user_id}`
    pub async fn consume_own_copy_quota(&self, user_id: &str) -> QuotaOutcome {
        self.charge_window(
            &format!("sentinel:rate:own_copy:user:{}", user_id),
            OWN_COPY_LIMIT_HOUR,
            MSG_WINDOW_TTL,
            "sentinel_own_copy_quota",
        )
        .await
    }

    /// Charge one send to a rate-limit window, **degrading instead of denying** when
    /// Redis cannot answer.
    ///
    /// This is deliberately infallible. Rate limits live in a single Redis, so failing
    /// closed here made one Redis hiccup a total messaging outage — every send from
    /// every device refused, clients retrying into a wall. An approximate ceiling for
    /// the length of an outage is a far smaller harm than no messaging at all, and it
    /// is the policy already applied to auth anti-bruteforce, which is the more
    /// security-sensitive control of the two.
    ///
    /// While the breaker is open Redis is not attempted at all: during an outage the
    /// per-send cost is not one error but one *connection timeout*, which is what turns
    /// a Redis blip into a latency collapse.
    async fn charge_window(
        &self,
        key: &str,
        limit: i32,
        ttl_secs: i64,
        control: &'static str,
    ) -> QuotaOutcome {
        if limit <= 0 {
            return quota_outcome(0, limit);
        }
        let now_ms = now_ms();

        if self.limiter.should_skip_redis(now_ms) {
            return self.charge_locally(key, limit, ttl_secs, control);
        }

        match self.incr_window(key, ttl_secs).await {
            Ok(used) => {
                if self.limiter.state(now_ms) != BreakerState::Closed {
                    info!(
                        control,
                        "Rate-limit Redis recovered — leaving degraded mode, Redis is authoritative again"
                    );
                    // Drop the outage's counters: keeping them would double-charge every
                    // device against both the local window and the Redis one.
                    self.limiter.clear();
                }
                self.limiter.record_success();
                quota_outcome(used, limit)
            }
            Err(e) => {
                if self.limiter.record_failure(now_ms) {
                    tracing::error!(
                        error = %e,
                        control,
                        "Rate-limit Redis unreachable — degrading to per-instance limits (sends continue)"
                    );
                }
                self.charge_locally(key, limit, ttl_secs, control)
            }
        }
    }

    fn charge_locally(
        &self,
        key: &str,
        limit: i32,
        ttl_secs: i64,
        control: &'static str,
    ) -> QuotaOutcome {
        construct_metrics::record_abuse_fail_open(control);
        let out = self.limiter.charge(key, limit, ttl_secs, now_secs());
        if !out.tracked {
            // The fallback table is full — the send goes through uncounted. Alert on this:
            // sustained non-zero means degraded mode has stopped limiting anything.
            construct_metrics::record_abuse_fail_open("sentinel_degraded_untracked");
        }
        QuotaOutcome {
            allowed: out.allowed,
        }
    }

    /// Increment rate-limit violation counter for stats.
    async fn record_violation(&self) {
        if let Ok(mut conn) = self.redis().await {
            let _: Result<(), _> = conn.incr("sentinel:violations:24h", 1i64).await;
            let _: Result<(), _> = conn
                .expire("sentinel:violations:24h", REPORTS_WINDOW_TTL as i64)
                .await;
        }
    }

    // ── CheckSendPermission (hot path) ────────────────────────────────────────

    pub async fn check_send_permission(
        &self,
        caller_device_id: &str,
        target_device_id: &str,
        caller_user_id: Option<&str>,
    ) -> Result<SendPermission> {
        let trust = self.trust_level(caller_device_id).await?;

        if trust == TrustLevel::Banned {
            self.record_violation().await;
            return Ok(SendPermission {
                allowed: false,
                denial_reason: "Device is banned".into(),
                retry_after_seconds: 0,
            });
        }

        // Check if target has server-blocked the caller (Redis-cached)
        let blocked = self.is_blocked(target_device_id, caller_device_id).await?;
        if blocked {
            self.record_violation().await;
            return Ok(SendPermission {
                allowed: false,
                denial_reason: "Recipient has blocked this device".into(),
                retry_after_seconds: 0,
            });
        }

        // Check device-level hourly message rate.
        // Fail-closed: if Redis is unavailable, deny the send rather than allowing
        // unlimited traffic. The client should retry after the backoff.
        // Never denies because Redis is down — see `charge_window`. A Redis outage now
        // degrades the ceiling instead of removing the ability to send.
        let device_quota = self.consume_msg_quota(caller_device_id, trust).await;
        if !device_quota.allowed {
            self.record_violation().await;
            return Ok(SendPermission {
                allowed: false,
                denial_reason: "Hourly message limit reached".into(),
                retry_after_seconds: 3600,
            });
        }

        // User-level aggregate ceiling: prevents N-device bypass where an attacker
        // registers N devices and gets N × per-device limit.
        if let Some(user_id) = caller_user_id
            && !user_id.is_empty()
        {
            let user_quota = self.consume_user_msg_quota(user_id, trust).await;
            if !user_quota.allowed {
                self.record_violation().await;
                return Ok(SendPermission {
                    allowed: false,
                    denial_reason: "User hourly message limit reached".into(),
                    retry_after_seconds: 3600,
                });
            }
        }

        Ok(SendPermission {
            allowed: true,
            denial_reason: String::new(),
            retry_after_seconds: 0,
        })
    }

    /// The answer for a copy to one of the caller's own devices: its own window, not the message
    /// limit. A banned or flagged device gets no such window, or this would be the way around what
    /// was decided about it.
    pub async fn check_own_copy_permission(
        &self,
        caller_device_id: &str,
        caller_user_id: &str,
    ) -> Result<SendPermission> {
        let trust = self.trust_level(caller_device_id).await?;
        if !trust.has_own_copy_window() {
            return self
                .check_send_permission(caller_device_id, caller_device_id, Some(caller_user_id))
                .await;
        }
        if !self.consume_own_copy_quota(caller_user_id).await.allowed {
            self.record_violation().await;
            return Ok(SendPermission {
                allowed: false,
                denial_reason: "Hourly limit on copies to own devices reached".into(),
                retry_after_seconds: 3600,
            });
        }
        Ok(SendPermission {
            allowed: true,
            denial_reason: String::new(),
            retry_after_seconds: 0,
        })
    }

    // ── Block / Unblock (with Redis cache) ────────────────────────────────────

    /// Returns true if `blocker` has blocked `target`. Uses Redis cache.
    pub async fn is_blocked(&self, blocker: &str, target: &str) -> Result<bool> {
        let mut conn = self.redis().await?;
        let cache_key = format!("sentinel:blocks:{}", blocker);

        // Try Redis cache first
        let cached: bool = conn.sismember(&cache_key, target).await.unwrap_or(false);
        if cached {
            return Ok(true);
        }

        // Check if cache exists at all (empty set is valid — means "checked, nothing blocked")
        let cache_exists: bool = conn.exists(&cache_key).await?;
        if cache_exists {
            return Ok(false);
        }

        // Cache miss — load from DB
        let rows = sqlx::query_scalar!(
            "SELECT blocked_device_id FROM device_blocks WHERE blocker_device_id = $1",
            blocker
        )
        .fetch_all(&self.db)
        .await?;

        if !rows.is_empty() {
            let targets: Vec<&str> = rows.iter().map(|s| s.as_str()).collect();
            let _: () = conn.sadd(&cache_key, &targets).await?;
        }
        // Set TTL even for empty set (marks "checked")
        let _: () = conn.expire(&cache_key, BLOCKS_CACHE_TTL).await?;

        Ok(rows.iter().any(|r| r == target))
    }

    /// Invalidate block cache for a blocker after block/unblock operations.
    async fn invalidate_block_cache(&self, blocker: &str) {
        if let Ok(mut conn) = self.redis().await {
            let cache_key = format!("sentinel:blocks:{}", blocker);
            let _: Result<(), _> = conn.del(&cache_key).await;
        }
    }

    pub async fn block_device(&self, blocker: &str, blocked: &str) -> Result<()> {
        sqlx::query!(
            "INSERT INTO device_blocks (blocker_device_id, blocked_device_id)
             VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
            blocker,
            blocked
        )
        .execute(&self.db)
        .await?;
        self.invalidate_block_cache(blocker).await;
        // Who blocked whom is an edge: the blocker only (vault task 391).
        info!(blocker_hash = %construct_config::log_id(blocker), "device blocked");
        Ok(())
    }

    pub async fn unblock_device(&self, blocker: &str, blocked: &str) -> Result<()> {
        sqlx::query!(
            "DELETE FROM device_blocks
             WHERE blocker_device_id = $1 AND blocked_device_id = $2",
            blocker,
            blocked
        )
        .execute(&self.db)
        .await?;
        self.invalidate_block_cache(blocker).await;
        Ok(())
    }

    pub async fn get_blocked_devices(
        &self,
        blocker: &str,
        page: i32,
        page_size: i32,
    ) -> Result<(Vec<String>, bool)> {
        let limit = page_size.clamp(1, 100) as i64;
        let offset = (page.max(0) as i64) * limit;

        let rows = sqlx::query_scalar!(
            "SELECT blocked_device_id FROM device_blocks
             WHERE blocker_device_id = $1
             ORDER BY created_at DESC
             LIMIT $2 OFFSET $3",
            blocker,
            limit + 1,
            offset
        )
        .fetch_all(&self.db)
        .await?;

        let has_more = rows.len() as i64 > limit;
        let results = rows.into_iter().take(limit as usize).collect();
        Ok((results, has_more))
    }

    // ── Spam reports (with botnet protection) ─────────────────────────────────

    pub async fn report_spam(
        &self,
        reporter: &str,
        reported: &str,
        category: &str,
    ) -> Result<String> {
        // Rate-limit reports from this reporter
        let mut conn = self.redis().await?;
        let rate_key = format!("sentinel:rate:report:{}", reporter);
        let report_count: i64 = conn.incr(&rate_key, 1i64).await?;
        if report_count == 1 {
            let _: () = conn.expire(&rate_key, REPORTS_WINDOW_TTL as i64).await?;
        }
        if report_count > REPORT_RATE_LIMIT {
            return Err(anyhow::anyhow!("Report rate limit exceeded"));
        }

        // Persist report
        let report_id = sqlx::query_scalar!(
            "INSERT INTO spam_reports (reporter_device_id, reported_device_id, category)
             VALUES ($1, $2, $3)
             RETURNING id",
            reporter,
            reported,
            category
        )
        .fetch_one(&self.db)
        .await?;
        // Right after the row: a Redis failure below must not hide a stored report.
        construct_metrics::record_user_report(construct_metrics::ReportSource::Profile);

        // Increment Redis counter with TTL
        let reports_key = reports_key(reported);
        let total: i64 = conn.incr(&reports_key, 1i64).await?;
        if total == 1 {
            let _: () = conn.expire(&reports_key, REPORTS_KEY_TTL as i64).await?;
        }

        // Track unique reporters (for botnet protection)
        let unique_key = reporters_key(reported);
        let _: () = conn.sadd(&unique_key, reporter).await?;
        if total == 1 {
            let _: () = conn.expire(&unique_key, REPORTS_KEY_TTL as i64).await?;
        }
        let unique_count: usize = conn.scard(&unique_key).await?;

        // Auto-escalation with botnet protection
        if total >= AUTO_BAN_REPORTS && unique_count >= MIN_UNIQUE_REPORTERS_FOR_BAN {
            self.set_banned(
                reported,
                "Automatic ban: 5+ spam reports from unique reporters",
            )
            .await?;
            warn!(reported, total, unique_count, "device auto-banned");
        } else if total >= AUTO_FLAG_REPORTS && unique_count >= MIN_UNIQUE_REPORTERS_FOR_FLAG {
            self.set_flagged(reported).await?;
            warn!(reported, total, unique_count, "device auto-flagged");
        }

        Ok(report_id.to_string())
    }

    // ── Flag / Ban / Clear ────────────────────────────────────────────────────

    async fn set_flagged(&self, device_id: &str) -> Result<()> {
        let mut conn = self.redis().await?;
        let flag_key = format!("sentinel:flag:{}", device_id);
        let _: () = conn.set_ex(&flag_key, "1", BAN_FLAG_TTL).await?;

        sqlx::query!(
            "INSERT INTO device_flags (device_id, is_flagged, flagged_at)
             VALUES ($1, TRUE, NOW())
             ON CONFLICT (device_id) DO UPDATE
             SET is_flagged = TRUE, flagged_at = NOW(), updated_at = NOW()",
            device_id
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Postgres first: it refuses a device that does not exist, and a mistyped id must not leave a
    /// ban in the cache.
    pub async fn set_banned(&self, device_id: &str, reason: &str) -> Result<()> {
        sqlx::query!(
            "INSERT INTO device_flags (device_id, is_banned, ban_reason, banned_at)
             VALUES ($1, TRUE, $2, NOW())
             ON CONFLICT (device_id) DO UPDATE
             SET is_banned = TRUE, ban_reason = $2, banned_at = NOW(), updated_at = NOW()",
            device_id,
            reason
        )
        .execute(&self.db)
        .await?;

        let mut conn = self.redis().await?;
        let ban_key = format!("sentinel:ban:{}", device_id);
        let _: () = conn.set_ex(&ban_key, "1", BAN_FLAG_TTL).await?;
        Ok(())
    }

    pub async fn clear_ban(&self, device_id: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE device_flags SET is_banned = FALSE, ban_reason = NULL, ban_expires_at = NULL, updated_at = NOW()
             WHERE device_id = $1",
            device_id
        )
        .execute(&self.db)
        .await?;
        self.forget_verdict(device_id, "ban").await
    }

    pub async fn clear_flag(&self, device_id: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE device_flags SET is_flagged = FALSE, updated_at = NOW()
             WHERE device_id = $1",
            device_id
        )
        .execute(&self.db)
        .await?;
        self.forget_verdict(device_id, "flag").await
    }

    /// Drop a lifted verdict from the cache, with the reports that led to it: counted on, they
    /// would let the very next report bring the verdict back.
    ///
    /// Called after Postgres is written. The other way round, a send between the two steps reads
    /// the old row and caches it again for a week.
    async fn forget_verdict(&self, device_id: &str, verdict: &str) -> Result<()> {
        let mut conn = self.redis().await?;
        let _: () = conn
            .del(&[
                format!("sentinel:{verdict}:{device_id}"),
                reports_key(device_id),
                reporters_key(device_id),
            ])
            .await?;
        Ok(())
    }

    // ── The operator's list ───────────────────────────────────────────────────

    /// Devices with reports against them, and every device flagged or banned, newest report first.
    /// A device banned by hand may have no report: left out, its ban could not be found to lift.
    pub async fn reported_devices(
        &self,
        page: i32,
        page_size: i32,
    ) -> Result<(Vec<ReportedDevice>, bool)> {
        let limit = i64::from(page_size.clamp(1, 100));
        let offset = i64::from(page.max(0)) * limit;

        let mut devices: Vec<ReportedDevice> = sqlx::query_as(
            "WITH by_category AS (
                 SELECT reported_device_id AS device_id, category, COUNT(*) AS n,
                        MAX(created_at) AS last_at
                 FROM spam_reports GROUP BY 1, 2
             ), reported AS (
                 SELECT device_id, SUM(n)::BIGINT AS reports, MAX(last_at) AS last_reported_at,
                        ARRAY_AGG(category::TEXT ORDER BY n DESC, category) AS categories,
                        ARRAY_AGG(n ORDER BY n DESC, category) AS category_counts
                 FROM by_category GROUP BY 1
             ), restricted AS (
                 SELECT device_id, is_flagged, flagged_at, banned_at, ban_reason,
                        is_banned AND (ban_expires_at IS NULL OR ban_expires_at > NOW())
                            AS is_banned
                 FROM device_flags WHERE is_flagged OR is_banned
             )
             SELECT device_id,
                    COALESCE(r.reports, 0) AS reports,
                    (SELECT COUNT(DISTINCT s.reporter_device_id) FROM spam_reports s
                     WHERE s.reported_device_id = device_id) AS reporters,
                    COALESCE(r.categories, '{}') AS categories,
                    COALESCE(r.category_counts, '{}') AS category_counts,
                    r.last_reported_at,
                    COALESCE(f.is_flagged, FALSE) AS is_flagged,
                    COALESCE(f.is_banned, FALSE) AS is_banned,
                    CASE WHEN f.is_banned THEN f.banned_at END AS banned_at,
                    CASE WHEN f.is_banned THEN f.ban_reason END AS ban_reason
             FROM reported r FULL JOIN restricted f USING (device_id)
             WHERE r.device_id IS NOT NULL OR f.is_flagged OR f.is_banned
             ORDER BY COALESCE(r.last_reported_at, f.banned_at, f.flagged_at) DESC, device_id
             LIMIT $1 OFFSET $2",
        )
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let has_more = devices.len() as i64 > limit;
        devices.truncate(limit as usize);
        Ok((devices, has_more))
    }

    // ── Protection stats ──────────────────────────────────────────────────────

    pub async fn protection_stats(&self) -> Result<ProtectionStats> {
        let mut conn = self.redis().await?;

        // Get violations from Redis
        let violations: i64 = conn.get("sentinel:violations:24h").await.unwrap_or(0);

        let (spam_24h, flagged_24h, banned_7d, blocks_24h) = tokio::try_join!(
            sqlx::query_scalar!(
                "SELECT COUNT(*) FROM spam_reports WHERE created_at > NOW() - INTERVAL '24 hours'"
            )
            .fetch_one(&self.db),
            sqlx::query_scalar!(
                "SELECT COUNT(*) FROM device_flags WHERE flagged_at > NOW() - INTERVAL '24 hours'"
            )
            .fetch_one(&self.db),
            sqlx::query_scalar!(
                "SELECT COUNT(*) FROM device_flags WHERE is_banned = TRUE AND banned_at > NOW() - INTERVAL '7 days'"
            )
            .fetch_one(&self.db),
            sqlx::query_scalar!(
                "SELECT COUNT(*) FROM device_blocks WHERE created_at > NOW() - INTERVAL '24 hours'"
            )
            .fetch_one(&self.db),
        )?;

        Ok(ProtectionStats {
            spam_reports_24h: spam_24h.unwrap_or(0),
            devices_flagged_24h: flagged_24h.unwrap_or(0),
            devices_banned_7d: banned_7d.unwrap_or(0),
            rate_limit_violations_24h: violations,
            blocks_created_24h: blocks_24h.unwrap_or(0),
        })
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trust_level_msg_limit_order() {
        assert_eq!(TrustLevel::Banned.msg_limit_hour(), 0);
        assert!(TrustLevel::Flagged.msg_limit_hour() > TrustLevel::Banned.msg_limit_hour());
        assert!(TrustLevel::New.msg_limit_hour() > TrustLevel::Flagged.msg_limit_hour());
        assert!(TrustLevel::Warming.msg_limit_hour() > TrustLevel::New.msg_limit_hour());
        assert!(TrustLevel::Trusted.msg_limit_hour() > TrustLevel::Warming.msg_limit_hour());
    }

    #[test]
    fn test_trust_level_recipient_limit_order() {
        assert_eq!(TrustLevel::Banned.recipient_limit_day(), 0);
        assert!(TrustLevel::Flagged.recipient_limit_day() >= 1);
        assert!(TrustLevel::New.recipient_limit_day() > TrustLevel::Flagged.recipient_limit_day());
        assert!(TrustLevel::Warming.recipient_limit_day() > TrustLevel::New.recipient_limit_day());
        assert!(
            TrustLevel::Trusted.recipient_limit_day() > TrustLevel::Warming.recipient_limit_day()
        );
    }

    #[test]
    fn test_new_device_has_no_group_access() {
        assert_eq!(TrustLevel::New.group_msg_limit_day(), 0);
        assert_eq!(TrustLevel::Flagged.group_msg_limit_day(), 0);
        assert_eq!(TrustLevel::Banned.group_msg_limit_day(), 0);
    }

    #[test]
    fn test_warming_device_has_group_access() {
        assert!(TrustLevel::Warming.group_msg_limit_day() > 0);
        assert!(
            TrustLevel::Trusted.group_msg_limit_day() > TrustLevel::Warming.group_msg_limit_day()
        );
    }

    #[test]
    fn test_banned_device_has_zero_limits_everywhere() {
        assert_eq!(TrustLevel::Banned.msg_limit_hour(), 0);
        assert_eq!(TrustLevel::Banned.recipient_limit_day(), 0);
        assert_eq!(TrustLevel::Banned.group_msg_limit_day(), 0);
    }

    /// The outage: `GET` on a key that does not exist yet returns nil, and the quota read
    /// deserialised it straight into `i32`. That is not a type the nil converts to, so the
    /// send path logged "Redis unavailable in msg_quota" and failed closed — for a device
    /// whose hourly window simply had not started.
    ///
    /// This pins the *conversion*, which is where the misclassification lived and which
    /// needs no server. The call-site guarantee is the explicit `Option<i32>` in
    /// `window_used`; only a live-Redis test could enforce that end to end.
    #[test]
    fn nil_is_a_missing_counter_not_a_redis_failure() {
        use redis::{FromRedisValue, Value};

        assert!(
            i32::from_redis_value(Value::Nil).is_err(),
            "if this ever starts succeeding the guard below is no longer load-bearing"
        );
        assert_eq!(Option::<i32>::from_redis_value(Value::Nil).unwrap(), None);
        assert_eq!(
            Option::<i32>::from_redis_value(Value::Int(7)).unwrap(),
            Some(7)
        );
    }

    #[test]
    fn quota_allows_exactly_the_limit() {
        // 10th send of a limit-10 window is the last one allowed, not the first refused.
        assert!(quota_outcome(1, 10).allowed);
        assert!(quota_outcome(10, 10).allowed);
        assert!(!quota_outcome(11, 10).allowed);
    }

    #[test]
    fn banned_device_is_refused_before_touching_redis() {
        let limit = TrustLevel::Banned.msg_limit_hour();
        assert_eq!(limit, 0);
        assert!(!quota_outcome(0, limit).allowed);
    }

    #[test]
    fn test_auto_flag_threshold_lower_than_auto_ban() {
        const { assert!(AUTO_FLAG_REPORTS < AUTO_BAN_REPORTS) }
    }

    #[test]
    fn test_auto_flag_threshold_is_reasonable() {
        const { assert!(AUTO_FLAG_REPORTS > 1) }
        const { assert!(AUTO_FLAG_REPORTS <= 5) }
    }

    #[test]
    fn test_auto_ban_threshold_is_reasonable() {
        const { assert!(AUTO_BAN_REPORTS > AUTO_FLAG_REPORTS) }
        const { assert!(AUTO_BAN_REPORTS <= 10) }
    }

    #[test]
    fn test_botnet_protection_thresholds() {
        // Must require more unique reporters for ban than for flag
        const { assert!(MIN_UNIQUE_REPORTERS_FOR_BAN > MIN_UNIQUE_REPORTERS_FOR_FLAG) };
        // At least 2 unique reporters needed for flag
        const { assert!(MIN_UNIQUE_REPORTERS_FOR_FLAG >= 2) };
    }

    #[test]
    fn test_trusted_msg_limit_is_sufficient_for_normal_use() {
        assert!(TrustLevel::Trusted.msg_limit_hour() >= 100);
    }

    #[test]
    fn test_new_device_recipient_limit_allows_minimal_contact() {
        assert!(TrustLevel::New.recipient_limit_day() >= 1);
    }

    #[test]
    fn test_trust_level_eq() {
        assert_eq!(TrustLevel::New, TrustLevel::New);
        assert_ne!(TrustLevel::New, TrustLevel::Trusted);
        assert_ne!(TrustLevel::Banned, TrustLevel::Flagged);
    }

    #[test]
    fn test_trust_level_copy() {
        let level = TrustLevel::Trusted;
        let level2 = level;
        assert_eq!(level, level2);
    }
}
