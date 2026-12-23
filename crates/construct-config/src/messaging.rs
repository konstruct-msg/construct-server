// ============================================================================
// Messaging Service Configuration
// ============================================================================
//
// Centralises every tunable that was previously hard-coded in trust.rs,
// grpc.rs and stream.rs so that deployments can adjust anti-spam policy,
// PoW difficulty, and connection settings via environment variables.
//
// Environment variable prefix: MSG_
// ============================================================================

/// Enforcement mode for Privacy Pass token redemption on sealed-sender messages
/// (stealth-sealed-sender-v2 Phase 1). See
/// `construct-docs/decisions/stealth-sealed-sender-v2-always-on.md`.
///
/// **Launch policy (P1-9):** default / prod compose = `warn` — redeem + metrics,
/// never block delivery. Move to `enforce` only after metrics show healthy
/// token present/check rates (see runbook). Never set `off` in production.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum StealthTokenPolicy {
    /// Skip token redemption entirely (dev/emergency only — not for production).
    Off,
    /// Attempt redemption, log + record metrics on failure, never reject the send.
    /// **Default for launch and prod compose.**
    #[default]
    Warn,
    /// Attempt redemption, reject the send on any failure (including Redis errors).
    Enforce,
}

impl std::str::FromStr for StealthTokenPolicy {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "warn" => Ok(Self::Warn),
            "enforce" => Ok(Self::Enforce),
            _ => Err(()),
        }
    }
}

/// Anti-spam and connection policy for the messaging service.
#[derive(Clone, Debug)]
pub struct MessagingConfig {
    // ── Trust-level age thresholds ─────────────────────────────────────────
    /// Accounts younger than this many hours are classified as `New`.
    /// Default: 168.0 (7 days)
    pub trust_new_max_age_hours: f64,

    /// Accounts younger than this many hours (but older than `trust_new_max_age_hours`)
    /// are classified as `Warming`. Older accounts are `Trusted`.
    /// Default: 720.0 (30 days)
    pub trust_warming_max_age_hours: f64,

    // ── Hourly send limits ─────────────────────────────────────────────────
    /// Maximum messages per hour for New accounts. Default: 20
    pub hourly_limit_new: u32,
    /// Maximum messages per hour for Warming accounts. Default: 100
    pub hourly_limit_warming: u32,
    /// Maximum messages per hour for Trusted accounts. Default: 500
    pub hourly_limit_trusted: u32,

    // ── Daily fanout limits (unique recipients) ────────────────────────────
    /// Maximum unique recipients per day for New accounts. Default: 10
    pub fanout_limit_new: u32,
    /// Maximum unique recipients per day for Warming accounts. Default: 50
    pub fanout_limit_warming: u32,
    // Trusted accounts have no fanout limit.

    // ── Offline queue depth limits ─────────────────────────────────────────
    /// Redis stream `XADD MAXLEN ~` for every mailbox writer. Recipient
    /// retention, not a per-sender quota — Redis cannot trim "this sender's
    /// entries". Default: 10_000
    pub queue_maxlen_standard: i64,

    // ── Stream keepalive ───────────────────────────────────────────────────
    /// Interval in seconds between server-initiated HeartbeatAck frames sent to
    /// idle MessageStream clients. Keeps H2 streams alive through NAT/ICE proxies.
    /// Default: 30
    pub stream_heartbeat_interval_secs: u64,

    // ── Observability thresholds ───────────────────────────────────────────
    /// Minimum Redis XREAD latency (ms) that triggers a "slow" log entry.
    /// Default: 50
    pub stream_xread_slow_ms: u128,

    // ── Stealth sealed-sender: Privacy Pass redemption ─────────────────────
    /// Enforcement mode for token redemption on sealed-sender messages.
    /// Default: off (unknown/missing values also fall back to off).
    pub stealth_token_policy: StealthTokenPolicy,

    // ── Stealth sealed-sender: unauthenticated transport (Phase 2) ─────────
    /// Per-IP rate limit for `SendSealedMessage` (unauthenticated RPC), events per
    /// 60-second sliding window. Default: 30.
    pub sealed_ip_rate_limit_per_min: u32,

    /// Refuse sealed envelopes sent through the authenticated legacy `SendMessage`
    /// transport after clients have moved to `SendSealedMessage`. Default: false;
    /// enable only after the sealed-ingress rollout gate has passed.
    pub reject_legacy_sealed_sender: bool,

    // ── Mailbox cutover (minimal-server-delivery step 4) ────────────────────
    /// When true, `write_message_to_device_streams` also XADDs the legacy user stream
    /// `delivery:offline:{user}`. Off by default: the devices' own streams are the mailbox.
    /// `MSG_MAILBOX_USER_WRITE=1` is the rollback, and goes with the flag once no user
    /// stream holds an entry. See construct-docs decisions/minimal-server-delivery.md.
    pub mailbox_user_write: bool,

    /// How many recipient accounts messaging remembers with their devices, instead of asking
    /// Postgres on every send. 0, the default, remembers none. Turn it on when `RouteLookupsHigh`
    /// fires. See construct-docs decisions/membership-changes-are-announced-by-postgres.md.
    pub route_cache_accounts: usize,
}

impl MessagingConfig {
    pub(crate) fn from_env() -> Self {
        Self {
            trust_new_max_age_hours: std::env::var("MSG_TRUST_NEW_MAX_AGE_HOURS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(168.0),

            trust_warming_max_age_hours: std::env::var("MSG_TRUST_WARMING_MAX_AGE_HOURS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(720.0),

            hourly_limit_new: std::env::var("MSG_HOURLY_LIMIT_NEW")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(20),

            hourly_limit_warming: std::env::var("MSG_HOURLY_LIMIT_WARMING")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(100),

            hourly_limit_trusted: std::env::var("MSG_HOURLY_LIMIT_TRUSTED")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(500),

            fanout_limit_new: std::env::var("MSG_FANOUT_LIMIT_NEW")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(10),

            fanout_limit_warming: std::env::var("MSG_FANOUT_LIMIT_WARMING")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(50),

            queue_maxlen_standard: std::env::var("MSG_QUEUE_MAXLEN_STANDARD")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(10_000),

            stream_heartbeat_interval_secs: std::env::var("MSG_STREAM_HEARTBEAT_INTERVAL_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(30),

            stream_xread_slow_ms: std::env::var("MSG_STREAM_XREAD_SLOW_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(50),

            // Default `warn` (see StealthTokenPolicy docs / P1-9). Invalid values
            // fall back to warn so a typo does not silently disable checks (`off`).
            stealth_token_policy: std::env::var("MSG_STEALTH_TOKEN_POLICY")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(StealthTokenPolicy::Warn),

            sealed_ip_rate_limit_per_min: std::env::var("MSG_SEALED_IP_RATE_LIMIT_PER_MIN")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(30),

            reject_legacy_sealed_sender: match std::env::var("MSG_REJECT_LEGACY_SEALED_SENDER") {
                Ok(s) => matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ),
                Err(_) => false,
            },

            // Default off. Only an explicit "1"/"true"/"yes"/"on" writes the user stream.
            mailbox_user_write: match std::env::var("MSG_MAILBOX_USER_WRITE") {
                Ok(s) => matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ),
                Err(_) => false,
            },

            route_cache_accounts: std::env::var("MSG_ROUTE_CACHE_ACCOUNTS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
        }
    }
}

impl Default for MessagingConfig {
    fn default() -> Self {
        Self::from_env()
    }
}
