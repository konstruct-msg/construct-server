// ============================================================================
// Key Service - E2EE Key Management
// ============================================================================
//
// Pre-key management service for X3DH key exchange protocol.
// Handles:
// - Pre-key bundles for initiating encrypted sessions
// - One-time pre-key upload and distribution
// - Signed pre-key rotation
// - Identity key verification
//
// Architecture:
// - Stateless handlers (database stores all keys)
// - Server NEVER has access to private keys
// - All keys stored are PUBLIC keys only
//
// ============================================================================

mod core;
mod kt;

use anyhow::{Context, Result};
use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{SigningKey, VerifyingKey as Ed25519VerifyingKey};
use redis::aio::ConnectionManager as RedisConnectionManager;
use serde_json::json;
use std::env;
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use construct_server_shared::clients::notification::NotificationClient;
use construct_server_shared::shared::proto::core::v1::{AccountKey, AccountKeyRoot, CryptoSuite};
use construct_server_shared::shared::proto::services::v1::{
    self as proto, SendBlindNotificationRequest, SendKeyRotationWakeRequest,
    key_service_server::{KeyService, KeyServiceServer},
};

/// Map a DB crypto_suite string to the proto CryptoSuite enum value.
/// Device ids one `GetPreKeyBundles` may name.
const MAX_BUNDLE_DEVICES: usize = 64;

fn proto_crypto_suite(s: &str) -> i32 {
    match s {
        "Curve25519+Ed25519" | "X25519_CHACHA20" => CryptoSuite::ClassicX25519Chacha20 as i32,
        "X25519_AES256" => CryptoSuite::ClassicX25519Aes256 as i32,
        _ => CryptoSuite::Unspecified as i32,
    }
}

/// Notify the device owner to replenish one-time prekeys when supply is low.
/// - `otp_was_consumed = false` means keys were already exhausted before this request.
/// - `otp_was_consumed = true`  means one key was just consumed; we check the remaining count.
const LOW_PREKEY_THRESHOLD: u32 = 5;

/// Max one-time pre-keys a single target user may have consumed per hour across all callers.
/// Above this threshold, bundle fetches are temporarily rejected (RESOURCE_EXHAUSTED) until
/// the window resets — prevents OTPK exhaustion attacks on the now-anonymous bundle path.
const OTPK_DRAIN_THRESHOLD_PER_HOUR: u32 = 50;

/// Max bundle fetch requests per (IP, target user) per minute.
const BUNDLE_RATE_LIMIT_PER_MIN: i64 = 10;

// ============================================================================
// Service Context
// ============================================================================

struct KeyServiceContext {
    db: sqlx::PgPool,
    notification_client: Option<NotificationClient>,
    redis: RedisConnectionManager,
    /// Optional server Ed25519 key for signing pre-key bundles.
    /// `None` when `BUNDLE_SIGNING_KEY` env var is not set (dev/test).
    bundle_signing_key: Option<SigningKey>,
    /// Base64-encoded verifying key for `/.well-known/construct-server`.
    /// `None` when bundle signing is disabled.
    bundle_verifying_key_b64: Option<String>,
    /// The hybrid key the offline root delegated for KT tree heads: `SERVER_TRUST_KT_HEAD_KEY`
    /// and its delegation in `SERVER_TRUST_DIR`. With it every bundle also carries a
    /// `SignedTreeHead`; without it the Ed25519 head alone, as before.
    kt_head_signer: Option<Arc<construct_crypto::server_trust::DelegatedSigner>>,
    /// Verifies Bearer access tokens for upload/mutation RPCs.
    auth: Arc<construct_auth::AuthManager>,
}

impl KeyServiceContext {
    async fn new() -> Result<Self> {
        let database_url = env::var("DATABASE_URL").context("DATABASE_URL must be set")?;

        let db = sqlx::PgPool::connect(&database_url)
            .await
            .context("Failed to connect to database")?;

        let redis_url = env::var("REDIS_URL").context("REDIS_URL must be set")?;
        let redis_client = redis::Client::open(redis_url).context("Failed to open Redis client")?;
        // Shared timeouts, not the library's defaults — see `construct_redis::connect`.
        let redis = construct_redis::manager_for(redis_client)
            .await
            .context("Failed to connect to Redis")?;

        let notification_client =
            env::var("NOTIFICATION_SERVICE_URL").ok().and_then(
                |url| match NotificationClient::new(&url) {
                    Ok(c) => {
                        info!("Notification service client configured (low-prekey alerts enabled)");
                        Some(c)
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "Failed to create notification client — low-prekey alerts disabled",
                        );
                        None
                    }
                },
            );

        // Optional server bundle signing key
        let bundle_signing_key = match env::var("BUNDLE_SIGNING_KEY") {
            Ok(b64) => match BASE64.decode(b64.trim()) {
                Ok(bytes) => {
                    let arr: Result<[u8; 32], _> = bytes.try_into();
                    match arr {
                        Ok(seed) => {
                            let sk = SigningKey::from_bytes(&seed);
                            info!("Bundle signing key loaded — bundles will be server-signed");
                            Some(sk)
                        }
                        Err(_) => {
                            tracing::warn!(
                                "BUNDLE_SIGNING_KEY must be 32 bytes — bundle signing disabled"
                            );
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Failed to decode BUNDLE_SIGNING_KEY — bundle signing disabled",
                    );
                    None
                }
            },
            Err(_) => {
                tracing::info!("BUNDLE_SIGNING_KEY not set — bundle signing disabled");
                None
            }
        };

        let config = construct_config::Config::from_env_for(construct_config::SecretNeeds::KEY)
            .context("Failed to load config for AuthManager")?;
        let auth = Arc::new(
            construct_auth::AuthManager::new(&config)
                .context("Failed to initialize AuthManager (set PASETO public keys)")?,
        );
        info!("PASETO verification enabled for key-service upload paths");

        let kt_head_signer = match construct_crypto::server_trust::DelegatedSigner::from_env(
            construct_crypto::server_trust::Purpose::KtHead,
        ) {
            Ok(Some(signer)) => {
                info!(
                    kid = %hex::encode(signer.kid()),
                    not_after = signer.not_after(),
                    "delegated hybrid key loaded — KT tree heads carry the hybrid signature too"
                );
                construct_metrics::SERVER_KEY_DELEGATION_END_SECONDS
                    .with_label_values(&[signer.purpose().name()])
                    .set(signer.not_after() as f64);
                Some(Arc::new(signer))
            }
            Ok(None) => {
                info!(
                    "SERVER_TRUST_KT_HEAD_KEY not set — KT tree heads carry the Ed25519 signature only"
                );
                None
            }
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    "delegated KT tree-head key unusable — Ed25519 head only until it is fixed"
                );
                None
            }
        };

        Ok(Self {
            db,
            notification_client,
            redis,
            kt_head_signer,
            bundle_verifying_key_b64: bundle_signing_key
                .as_ref()
                .map(|sk| BASE64.encode(Ed25519VerifyingKey::from(sk).to_bytes())),
            bundle_signing_key,
            auth,
        })
    }
}

// ============================================================================
// gRPC Service Implementation
// ============================================================================

/// Authenticated device_id from Bearer token (optional x-device-id must match claims).
fn extract_authed_device_id<T>(
    req: &Request<T>,
    auth: &construct_auth::AuthManager,
) -> Result<String, Status> {
    construct_server_shared::auth_utils::extract_device_id(auth, req.metadata())
}

/// The bucket a bundle request is counted against.
///
/// Per **device** when the access token carries a `device_id` claim, per client IP otherwise.
///
/// The IP key was introduced because the scheme before it read a caller-supplied device id, which
/// is unverifiable and rotatable — a client could mint a fresh budget per request. That reasoning
/// still holds, and this does not undo it: the claim comes out of a verified token and nothing
/// here reads the `x-device-id` header. A token without a device claim cannot promote itself to a
/// private budget by asserting a header: it stays on the IP bucket with everyone else.
///
/// Why per device at all: the limit is 10/min per (bucket, target), and an IP bucket is shared by
/// every device behind one NAT asking about the same peer. That is the definition of a
/// multi-device account, and the moment it is tightest — a freshly linked device running its
/// first handshakes — is exactly when the budget matters. 2026-09-03: a Desktop linked minutes
/// earlier spent all ten within eighty seconds and could not rebuild its session afterwards,
/// while the phone beside it, on the same IP and the same account, had spent two of the same ten.
///
/// An unauthenticated sealed-sender fetch has no device to name and keeps the IP bucket, which is
/// the case the IP key was written for.
fn bundle_rate_key<T>(
    req: &Request<T>,
    auth: &construct_auth::AuthManager,
    client_ip: &str,
    target_user_id: &str,
) -> String {
    // `extract_authed_caller`, not `auth_utils::extract_device_id`: a token without a device is
    // an error there and a bucket here. The claim, and nothing else, decides the bucket.
    let claimed_device =
        construct_server_shared::auth_utils::extract_authed_caller(auth, req.metadata())
            .ok()
            .and_then(|caller| caller.device_id);
    bucket_for(claimed_device.as_deref(), client_ip, target_user_id)
}

/// Which bucket a request lands in, given the device the **verified token** named (if any).
///
/// Split from the extraction so the choice can be tested without minting a token: the two halves
/// fail differently — this one by picking the wrong bucket, the other by trusting the wrong source
/// for the device id — and only one of them needs an `AuthManager` to exercise.
fn bucket_for(claimed_device: Option<&str>, client_ip: &str, target_user_id: &str) -> String {
    match claimed_device {
        Some(device_id) if !device_id.is_empty() => {
            format!("rate:bundle_dev:{}:{}", device_id, target_user_id)
        }
        // Per /64 on IPv6, not per address: an unnamed caller renting a machine gets a
        // /64 with it, and a /128 key would hand it 2^64 private budgets against one
        // victim's OTPK pool — the exhaustion this limiter exists to stop, bought for
        // nothing. Shared with the messaging-service sealed-sender window rather than
        // restated, so the two doors cannot drift on what an address is.
        _ => format!(
            "rate:bundle_ip:{}:{}",
            construct_rate_limit::client_rate_bucket(client_ip),
            target_user_id
        ),
    }
}

/// Extract client IP from `x-forwarded-for` / `x-real-ip` gRPC metadata (set by
/// Caddy's `reverse_proxy`). Used for per-IP rate limiting on anonymous bundle fetches.
///
/// SECURITY: take the **rightmost** `X-Forwarded-For` entry, not the leftmost. Caddy
/// (the edge `reverse_proxy`) *appends* the real connecting IP to any client-supplied
/// `X-Forwarded-For`, so the leftmost value is attacker-controlled — a client can pre-set
/// `X-Forwarded-For: <spoof>` and rotate it to dodge the rate limit. The last entry is the
/// one Caddy itself appended (the immediate peer) and cannot be forged by the client. This
/// assumes Caddy is the single trusted edge proxy for this service (it is:
/// `reverse_proxy h2c://key:50057`); add another trusted hop here if that changes.
fn extract_client_ip(metadata: &tonic::metadata::MetadataMap) -> String {
    if let Some(forwarded) = metadata
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        let ip = forwarded.split(',').next_back().unwrap_or("").trim();
        if !ip.is_empty() {
            return ip.to_string();
        }
    }
    if let Some(real_ip) = metadata.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        return real_ip.trim().to_string();
    }
    "unknown".to_string()
}

/// Check whether a target user's OTPK consumption has exceeded the drain threshold
/// in the current hour window. Returns `true` if under threshold (allow), `false`
/// if drain exceeded (reject). Fail-open: Redis outage allows the request.
async fn check_otpk_drain(redis: &mut redis::aio::ConnectionManager, user_id: &str) -> bool {
    let key = format!("otpk_drain:{}", user_id);
    let count: Option<i64> = match redis::Cmd::get(&key).query_async(redis).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(
                error = %e,
                user_hash = %construct_config::log_id(user_id),
                "Redis unavailable for OTPK drain check — fail-open",
            );
            construct_metrics::record_abuse_fail_open("otpk_drain_check");
            return true;
        }
    };
    let exceeded = drain_reached(count.unwrap_or(0));
    if exceeded {
        tracing::warn!(
            user_hash = %construct_config::log_id(user_id),
            count = count.unwrap_or(0),
            threshold = OTPK_DRAIN_THRESHOLD_PER_HOUR,
            "OTPK drain threshold exceeded — rejecting bundle fetch",
        );
    }
    !exceeded
}

/// Whether a target's one-time pre-keys handed out this hour have reached the drain threshold:
/// the next fetch gets no OTPK. The check runs before the fetch, so the threshold-th key is
/// still handed out and the one after it is not.
fn drain_reached(consumed_this_hour: i64) -> bool {
    consumed_this_hour >= OTPK_DRAIN_THRESHOLD_PER_HOUR as i64
}

/// Whether to ask a device to replenish its one-time pre-keys. `remaining` is what is left after
/// this fetch consumed one; `None` means the fetch found none, so the store was already empty.
fn prekeys_run_low(remaining: Option<u32>) -> bool {
    remaining.is_none_or(|count| count < LOW_PREKEY_THRESHOLD)
}

/// Decide whether a bundle fetch may burn one of the target's one-time pre-keys.
///
/// Fetching a bundle is destructive by default — the server DELETEs an OTPK and hands
/// it out — because that is what an X3DH session init needs. Most callers do not need
/// one: profile display, invite verification, key-consistency checks and call setup only
/// want the long-lived identity / verifying / signed pre-key material. Letting those burn
/// keys drains the target's pool to zero, after which every new inbound session is
/// established WITHOUT a one-time pre-key (reduced X3DH forward secrecy), and the target
/// re-uploads endlessly to refill it.
///
/// Three independent reasons to withhold the OTPK, cheapest first:
/// 1. The caller said so (`consume_one_time_prekey = false`). Absent means `true` so
///    clients built before the field exists keep working.
/// 2. The caller is fetching **its own account's** bundle (key-consistency check, own
///    multi-device enumeration). Nobody should burn their own one-time keys just to read
///    their own public material, and this holds even for old clients that cannot set (1).
/// 3. The hourly drain threshold for this target is exceeded (pre-existing behaviour).
///
/// Only reason (3) is a throttle; (1) and (2) are correctness.
async fn resolve_otpk_consumption<T>(
    request: &Request<T>,
    ctx: &KeyServiceContext,
    target_user_id: &str,
    requested_consume: Option<bool>,
) -> bool {
    // (1) Explicit caller opt-out. `None` = legacy client → treat as "yes, consume".
    if requested_consume == Some(false) {
        return false;
    }

    // (2) Self-fetch. Unauthenticated (sealed-sender) callers have no device to match,
    // so this simply does not apply to them — they fall through to the drain check.
    if let Ok(authed_device_id) = extract_authed_device_id(request, &ctx.auth) {
        match core::device_belongs_to_user(&ctx.db, &authed_device_id, target_user_id).await {
            Ok(true) => {
                tracing::debug!(
                    device_id = %authed_device_id,
                    user_id = %target_user_id,
                    "Self bundle fetch — not consuming an OTPK"
                );
                return false;
            }
            Ok(false) => {}
            Err(e) => {
                // Never fail the fetch over this; worst case we consume as before.
                tracing::warn!(error = %e, "Self-fetch check failed — falling back to drain check");
            }
        }
    }

    // (3) Coarse hourly drain throttle.
    check_otpk_drain(&mut ctx.redis.clone(), target_user_id).await
}

/// Record OTPK consumption for a target user in the drain counter.
/// Fail-open: Redis error silently drops the recording.
async fn record_otpk_consumption(redis: &mut redis::aio::ConnectionManager, user_id: &str) {
    let key = format!("otpk_drain:{}", user_id);
    let result: Result<i64, _> = redis::Script::new(
        r#"
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then
                redis.call('EXPIRE', KEYS[1], 3600)
            end
            return count
        "#,
    )
    .key(&key)
    .invoke_async(redis)
    .await;
    match result {
        Ok(count) if count > OTPK_DRAIN_THRESHOLD_PER_HOUR as i64 => {
            tracing::warn!(
                user_hash = %construct_config::log_id(user_id),
                count,
                threshold = OTPK_DRAIN_THRESHOLD_PER_HOUR,
                "OTPK drain threshold exceeded after consumption",
            );
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(
                error = %e,
                user_hash = %construct_config::log_id(user_id),
                "Redis unavailable for OTPK drain record",
            );
            construct_metrics::record_abuse_fail_open("otpk_drain_record");
        }
    }
}

#[derive(Clone)]
struct KeyGrpcService {
    context: Arc<KeyServiceContext>,
}

impl KeyGrpcService {
    /// One more read in this bucket, or a refusal. Fails closed: with Redis away nobody is counted,
    /// and what this protects, the one-time keys first, does not come back.
    async fn count_against(&self, bucket: &str) -> Result<(), Status> {
        const LUA: &str = r#"
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
            return count
        "#;
        let mut redis = self.context.redis.clone();
        let count: i64 = redis::Script::new(LUA)
            .key(bucket)
            .arg(60i64)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| {
                tracing::warn!(
                    error = %e,
                    "Redis unavailable for bundle rate-limit — failing closed",
                );
                Status::unavailable("Service temporarily unavailable")
            })?;
        if count > BUNDLE_RATE_LIMIT_PER_MIN {
            return Err(Status::resource_exhausted(
                "Too many bundle requests — try again later",
            ));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl KeyService for KeyGrpcService {
    // =========================================================================
    // Pre-Key Bundle Operations
    // =========================================================================

    async fn get_pre_key_bundle(
        &self,
        request: Request<proto::GetPreKeyBundleRequest>,
    ) -> Result<Response<proto::GetPreKeyBundleResponse>, Status> {
        let client_ip = extract_client_ip(request.metadata());
        // Both resolved BEFORE consuming the request: the self-fetch rule and the rate bucket
        // read the auth metadata, which `into_inner()` discards.
        let rate_bucket = bundle_rate_key(
            &request,
            &self.context.auth,
            &client_ip,
            &request.get_ref().user_id,
        );
        let consume_otpk = resolve_otpk_consumption(
            &request,
            &self.context,
            &request.get_ref().user_id,
            request.get_ref().consume_one_time_prekey,
        )
        .await;
        let req = request.into_inner();

        if req.user_id.is_empty() {
            return Err(Status::invalid_argument("user_id is required"));
        }

        // Per-target rate limit: max 10 bundle requests per minute, counted per authenticated
        // device where the token names one and per client IP otherwise. Prevents OTPK exhaustion.
        // See `bundle_rate_key` for why the device claim — and only the claim — is safe here.
        // Fails closed: Redis unavailable → deny (OTPK exhaustion safety).
        self.count_against(&rate_bucket).await?;

        // `consume_otpk` was resolved above (caller opt-out / self-fetch / hourly drain
        // throttle — see `resolve_otpk_consumption`). Above the drain threshold we DEGRADE
        // to an SPK-only bundle rather than rejecting: a hard reject would let an attacker
        // drain a victim to the threshold and then deny ALL new session inits to that victim
        // for an hour (a targeted DoS), and would also false-positive on legitimately popular
        // users. SPK-only keeps session init working (forward-secrecy reduced, same as natural
        // OTPK exhaustion) while starving the drain of further one-time keys.
        if !consume_otpk {
            tracing::debug!(user_id = %req.user_id, "Serving SPK-only bundle (no OTPK consumed)");
        }

        let bundle = core::get_prekey_bundle(
            &self.context.db,
            &req.user_id,
            req.device_id.as_deref(),
            self.context.bundle_signing_key.as_ref(),
            self.context.kt_head_signer.as_deref(),
            consume_otpk,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        match bundle {
            Some(b) => {
                // Capture for low-prekey check before b is moved into the response.
                let otp_was_consumed =
                    b.one_time_prekey_id.is_some() || b.kyber_one_time_pre_key_id.is_some();
                let notify_device_id = b.device_id.clone();
                let notify_user_id = req.user_id.clone();

                // Record OTPK consumption for drain detection (fire-and-forget).
                if otp_was_consumed {
                    let mut redis = self.context.redis.clone();
                    let drain_user_id = req.user_id.clone();
                    tokio::spawn(async move {
                        record_otpk_consumption(&mut redis, &drain_user_id).await;
                    });
                }

                // Auto-heal detection: a device with a hybrid identity key but no SPK hybrid
                // signature publishes a bundle every initiator hard-rejects ("SPK hybrid signature
                // missing"). The server can't sign it (no private key) — nudge the device to
                // re-publish. Captured before `b` is moved into the response below.
                let hybrid_bundle_broken = b
                    .hybrid_identity_key
                    .as_ref()
                    .is_some_and(|k| !k.is_empty())
                    && b.signed_prekey_hybrid_signature
                        .as_ref()
                        .is_none_or(|s| s.is_empty());
                let heal_user_id = notify_user_id.clone();
                let heal_device_id = notify_device_id.clone();

                // Capture SPK staleness before `b` is moved.
                let spk_is_stale = core::spk_is_stale_enough_for_wake(&b);
                let wake_user_id = notify_user_id.clone();

                let response = Response::new(proto::GetPreKeyBundleResponse {
                    bundle: Some(proto::PreKeyBundle {
                        registration_id: 1,
                        identity_key: b.identity_key,
                        signed_pre_key: b.signed_prekey,
                        signed_pre_key_id: b.signed_prekey_id,
                        signed_pre_key_signature: b.signed_prekey_signature,
                        one_time_pre_key: b.one_time_prekey,
                        one_time_pre_key_id: b.one_time_prekey_id,
                        crypto_suite: proto_crypto_suite(&b.crypto_suite),
                        generated_at: b.registered_at.timestamp(),
                        kyber_pre_key: b.kyber_pre_key,
                        kyber_pre_key_id: b.kyber_pre_key_id,
                        kyber_pre_key_signature: b.kyber_pre_key_signature,
                        kyber_one_time_pre_key: b.kyber_one_time_pre_key,
                        kyber_one_time_pre_key_id: b.kyber_one_time_pre_key_id,
                        spk_uploaded_at: b.spk_uploaded_at.map(|t| t.timestamp()).unwrap_or(0),
                        spk_rotation_epoch: b.spk_rotation_epoch,
                        kyber_spk_uploaded_at: b.kyber_spk_uploaded_at.map(|t| t.timestamp()),
                        kyber_spk_rotation_epoch: b.kyber_spk_rotation_epoch.into(),
                        bundle_signature: b.bundle_signature.unwrap_or_default(),
                        // Hybrid PQ identity signatures (Ed25519 + ML-DSA-65), served when present.
                        hybrid_identity_key: b.hybrid_identity_key,
                        hybrid_identity_signature: b.hybrid_identity_signature,
                        signed_pre_key_hybrid_signature: b.signed_prekey_hybrid_signature,
                        kyber_pre_key_hybrid_signature: b.kyber_pre_key_hybrid_signature,
                        supports_pq_ratchet: b.supports_pq_ratchet,
                        kyber_pre_key_created_at: b.kyber_pre_key_created_at,
                        kyber_one_time_pre_key_signature: b.kyber_one_time_pre_key_signature,
                        kyber_one_time_pre_key_created_at: b.kyber_one_time_pre_key_created_at,
                        kyber_one_time_pre_key_hybrid_signature: b
                            .kyber_one_time_pre_key_hybrid_signature,
                    }),
                    device_id: b.device_id,
                    has_one_time_key: otp_was_consumed,
                    verifying_key: b.verifying_key,
                    kt_proof: b.kt_proof.map(to_proto_kt_proof),
                    hybrid_kt_proof: b.hybrid_kt_proof.map(to_proto_kt_proof),
                    tree_head: b.kt_tree_head.map(to_proto_tree_head),
                });
                if let Some(notif_client) = self.context.notification_client.clone() {
                    let db = self.context.db.clone();
                    tokio::spawn(async move {
                        maybe_notify_low_prekeys(
                            &db,
                            &notif_client,
                            &notify_user_id,
                            &notify_device_id,
                            otp_was_consumed,
                        )
                        .await;
                    });
                }

                // Auto-heal nudge for a broken (unsigned-SPK) hybrid bundle — throttled, silent.
                if hybrid_bundle_broken
                    && let Some(notif_client) = self.context.notification_client.clone()
                {
                    let mut redis = self.context.redis.clone();
                    tokio::spawn(async move {
                        maybe_nudge_hybrid_republish(
                            &mut redis,
                            &notif_client,
                            &heal_user_id,
                            &heal_device_id,
                        )
                        .await;
                    });
                }

                // Fire-and-forget SPK rotation wake if the bundle is stale enough.
                if spk_is_stale && let Some(notif_client) = self.context.notification_client.clone()
                {
                    let mut redis = self.context.redis.clone();
                    tokio::spawn(async move {
                        maybe_wake_key_rotation(&mut redis, &notif_client, &wake_user_id).await;
                    });
                }

                Ok(response)
            }
            None => Err(Status::not_found("User or device not found")),
        }
    }

    // =========================================================================
    // One-Time Pre-Key Management
    // =========================================================================

    async fn upload_pre_keys(
        &self,
        request: Request<proto::UploadPreKeysRequest>,
    ) -> Result<Response<proto::UploadPreKeysResponse>, Status> {
        // Authenticate via Bearer token; body device_id must match verified claims.
        let authed_device_id = extract_authed_device_id(&request, &self.context.auth)?;

        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        if req.device_id != authed_device_id {
            return Err(Status::permission_denied(
                "device_id does not match authenticated device",
            ));
        }
        // Allow a hybrid-identity-only upload (no OTPKs) — the hybrid bundle is published
        // standalone, decoupled from prekey replenishment.
        let has_hybrid_identity = req
            .hybrid_identity_key
            .as_deref()
            .is_some_and(|k| !k.is_empty());
        if req.pre_keys.is_empty() && req.kyber_pre_keys.is_empty() && !has_hybrid_identity {
            return Err(Status::invalid_argument(
                "pre_keys, kyber_pre_keys, or hybrid identity required",
            ));
        }

        // Bound each batch before conversion and signature verification. The
        // stored-key limit is checked again inside the device transaction.
        core::upload_allowed(
            0,
            0,
            req.pre_keys.len(),
            req.kyber_pre_keys.len(),
            req.replace_existing,
        )
        .map_err(upload_refusal_status)?;

        // A replacing upload retires everything held, and retired rows stay 48 hours: counted
        // per device per hour. Fails closed — a replace is rare, and appending is not limited.
        if req.replace_existing {
            const LUA: &str = r#"
                local count = redis.call('INCR', KEYS[1])
                if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
                return count
            "#;
            let mut redis = self.context.redis.clone();
            let count: i64 = redis::Script::new(LUA)
                .key(format!("prekey_replace:{}", req.device_id))
                .arg(3600i64)
                .invoke_async(&mut redis)
                .await
                .map_err(|e| {
                    tracing::warn!(
                        error = %e,
                        "Redis unavailable for the replace limit — failing closed",
                    );
                    Status::unavailable("Service temporarily unavailable")
                })?;
            if !core::replace_allowed(count) {
                return Err(Status::resource_exhausted(format!(
                    "at most {} replacing uploads per hour",
                    core::MAX_REPLACES_PER_HOUR
                )));
            }
        }

        // Convert proto prekeys to core types
        let prekeys: Vec<core::OneTimePreKey> = req
            .pre_keys
            .into_iter()
            .map(|k| core::OneTimePreKey {
                key_id: k.key_id,
                public_key: k.public_key,
            })
            .collect();

        // Convert proto Kyber prekeys to core types
        let kyber_prekeys: Vec<core::KyberOneTimePreKey> = req
            .kyber_pre_keys
            .into_iter()
            .map(|k| core::KyberOneTimePreKey {
                key_id: k.key_id,
                public_key: k.public_key,
                signature: k.signature,
                created_at: k.created_at,
                hybrid_signature: k.hybrid_signature,
            })
            .collect();

        // Top-level hybrid prekey signatures (decoupled from rotation; over the CURRENT keys).
        let spk_hybrid_sig = req.signed_pre_key_hybrid_signature.clone();
        let kyber_spk_hybrid_sig = req.kyber_signed_pre_key_hybrid_signature.clone();

        // All device key writes in this RPC commit together. The device row is
        // locked before any prekey row so replace and append cannot interleave.
        let mut tx = core::begin_device_key_update(&self.context.db, &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        // Handle optional classic signed prekey update
        if let Some(spk) = req.signed_pre_key {
            let signed_key = core::SignedPreKey {
                key_id: spk.key_id,
                public_key: spk.public_key,
                signature: spk.signature,
            };
            // store_hybrid_identity sets the signature against the rotated key in this transaction.
            core::rotate_signed_prekey(&mut tx, &req.device_id, &signed_key, None)
                .await
                .map(|_| ())
                .map_err(|e| Status::internal(e.to_string()))?;
        }

        // Handle optional Kyber signed prekey update
        if let Some(kspk) = req.kyber_signed_pre_key {
            core::upload_kyber_signed_prekey(
                &mut tx,
                &req.device_id,
                kspk.key_id,
                &kspk.public_key,
                &kspk.signature,
                kspk.created_at,
                None,
            )
            .await
            .map(|_| ())
            .map_err(|e| Status::internal(e.to_string()))?;
        }

        // Handle optional hybrid PQ identity (Ed25519 + ML-DSA-65). Capability-gated:
        // only runs when a hybrid_identity_key is present. Runs AFTER SPK / Kyber SPK
        // rotation so the hybrid signatures bind the freshly-stored prekeys (lockstep).
        if let Some(hybrid_key) = req.hybrid_identity_key.filter(|k| !k.is_empty()) {
            let upload = core::HybridIdentityUpload {
                hybrid_identity_key: hybrid_key,
                hybrid_identity_signature: req.hybrid_identity_signature.unwrap_or_default(),
                signed_prekey_hybrid_signature: spk_hybrid_sig,
                kyber_pre_key_hybrid_signature: kyber_spk_hybrid_sig,
            };
            // Verification failures are client errors (bad cross-sign / prekey sig).
            core::store_hybrid_identity(&mut tx, &req.device_id, &upload)
                .await
                .map_err(|e| Status::invalid_argument(format!("hybrid identity rejected: {e}")))?;
        }

        // One-time keys last. Each Kyber one-time key carries a hybrid signature, checked against
        // the hybrid identity key on the row — so a device that sends its hybrid identity and its
        // first Kyber keys in one request needs the identity stored first. Until PQXDH v2 this
        // ran first, when nothing here depended on the hybrid key.
        let (classic_count, kyber_count) = core::store_prekeys(
            &mut tx,
            &req.device_id,
            &prekeys,
            req.replace_existing,
            &kyber_prekeys,
        )
        .await
        .map_err(|e| {
            e.downcast::<core::UploadRefusal>()
                .map_or_else(|e| Status::internal(e.to_string()), upload_refusal_status)
        })?;

        // Persist the PQ ratchet capability flag (additive, for Suite 3 support declaration).
        // This is used to advertise in PreKeyBundle so peers can choose PQ_RATCHET sessions.
        core::set_device_supports_pq_ratchet(&mut tx, &req.device_id, req.supports_pq_ratchet)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        construct_metrics::OTPK_UPLOADED_TOTAL.inc_by(prekeys.len() as u64);
        if req.replace_existing {
            tracing::info!(
                device_hash = %construct_config::log_id(&req.device_id),
                "Replaced one-time prekey pools",
            );
        }

        Ok(Response::new(proto::UploadPreKeysResponse {
            success: true,
            pre_key_count: classic_count,
            uploaded_at: chrono::Utc::now().timestamp(),
            kyber_pre_key_count: kyber_count,
        }))
    }

    async fn get_pre_key_count(
        &self,
        request: Request<proto::GetPreKeyCountRequest>,
    ) -> Result<Response<proto::GetPreKeyCountResponse>, Status> {
        // A device's own health, asked by that device: until 2026-10-15 any caller could read
        // any device's key count and last upload time without a token.
        let authed_device_id = extract_authed_device_id(&request, &self.context.auth)?;
        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        if req.device_id != authed_device_id {
            return Err(Status::permission_denied(
                "device_id does not match authenticated device",
            ));
        }

        let (count, last_upload) = core::get_prekey_count(&self.context.db, &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::GetPreKeyCountResponse {
            count,
            recommended_minimum: 20,
            last_upload_at: last_upload.timestamp(),
        }))
    }

    // =========================================================================
    // Signed Pre-Key Rotation
    // =========================================================================

    async fn rotate_signed_pre_key(
        &self,
        request: Request<proto::RotateSignedPreKeyRequest>,
    ) -> Result<Response<proto::RotateSignedPreKeyResponse>, Status> {
        let authed_device_id = extract_authed_device_id(&request, &self.context.auth)?;

        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        if req.device_id != authed_device_id {
            return Err(Status::permission_denied(
                "device_id does not match authenticated device",
            ));
        }

        // Hybrid (ML-DSA) signatures over the new SPK / Kyber SPK, sent by clients that rotate
        // atomically. Captured before the field moves below; verified + stored in the same UPDATE
        // as the rotation so the bundle never has a hybrid identity with an unsigned fresh SPK.
        let spk_hybrid_sig = req.signed_pre_key_hybrid_signature.clone();
        let kyber_spk_hybrid_sig = req.kyber_signed_pre_key_hybrid_signature.clone();

        let new_key = req
            .new_signed_pre_key
            .ok_or_else(|| Status::invalid_argument("new_signed_pre_key is required"))?;

        if new_key.public_key.is_empty() || new_key.signature.is_empty() {
            return Err(Status::invalid_argument(
                "public_key and signature are required",
            ));
        }

        let reason = match req.reason {
            1 => "scheduled",
            2 => "security",
            3 => "user",
            4 => "reinstall",
            _ => "unspecified",
        };

        let signed_key = core::SignedPreKey {
            key_id: new_key.key_id,
            public_key: new_key.public_key,
            signature: new_key.signature,
        };

        // One transaction for both keys. The client rolls its classic SPK back whenever this RPC
        // fails, so a Kyber key refused after the classic one was stored would leave the server
        // serving an SPK whose secret the device just discarded — every new inbound session to it
        // fails until the next successful rotation.
        let mut tx = core::begin_device_key_update(&self.context.db, &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let (old_valid_until, new_spk_rotation_epoch) = core::rotate_signed_prekey(
            &mut tx,
            &req.device_id,
            &signed_key,
            spk_hybrid_sig.as_deref(),
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        tracing::info!(
            device_hash = %construct_config::log_id(&req.device_id),
            reason,
            epoch = new_spk_rotation_epoch,
            "Signed pre-key rotated",
        );

        // Rotate Kyber SPK if provided in the same request (keeps both keys in sync)
        let (new_kyber_key_id, new_kyber_spk_rotation_epoch) =
            if let Some(kspk) = req.new_kyber_signed_pre_key {
                let key_id = kspk.key_id;
                let epoch = core::upload_kyber_signed_prekey(
                    &mut tx,
                    &req.device_id,
                    key_id,
                    &kspk.public_key,
                    &kspk.signature,
                    kspk.created_at,
                    kyber_spk_hybrid_sig.as_deref(),
                )
                .await
                .map_err(|e| Status::internal(format!("Kyber SPK rotation failed: {e}")))?;
                (Some(key_id), Some(epoch))
            } else {
                (None, None)
            };

        tx.commit()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::RotateSignedPreKeyResponse {
            success: true,
            new_key_id: signed_key.key_id,
            old_key_valid_until: old_valid_until.timestamp(),
            rotated_at: chrono::Utc::now().timestamp(),
            new_kyber_key_id,
            new_spk_rotation_epoch,
            new_kyber_spk_rotation_epoch,
        }))
    }

    async fn get_signed_pre_key_age(
        &self,
        request: Request<proto::GetSignedPreKeyAgeRequest>,
    ) -> Result<Response<proto::GetSignedPreKeyAgeResponse>, Status> {
        // As `get_pre_key_count`: the device's own signed-key age, not anyone's.
        let authed_device_id = extract_authed_device_id(&request, &self.context.auth)?;
        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        if req.device_id != authed_device_id {
            return Err(Status::permission_denied(
                "device_id does not match authenticated device",
            ));
        }

        let result = core::get_signed_prekey_age(&self.context.db, &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        match result {
            Some((key_id, uploaded_at, should_rotate)) => {
                let age = chrono::Utc::now() - uploaded_at;
                Ok(Response::new(proto::GetSignedPreKeyAgeResponse {
                    key_id,
                    uploaded_at: uploaded_at.timestamp(),
                    age_seconds: age.num_seconds(),
                    should_rotate,
                    rotation_interval: 30 * 24 * 60 * 60, // 30 days
                }))
            }
            None => Err(Status::not_found("Device not found")),
        }
    }

    // =========================================================================
    // Identity Key Operations
    // =========================================================================

    async fn get_identity_key(
        &self,
        request: Request<proto::GetIdentityKeyRequest>,
    ) -> Result<Response<proto::GetIdentityKeyResponse>, Status> {
        let req = request.into_inner();

        if req.user_id.is_empty() {
            return Err(Status::invalid_argument("user_id is required"));
        }

        let result =
            core::get_identity_key(&self.context.db, &req.user_id, req.device_id.as_deref())
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

        match result {
            Some((identity_key, first_seen)) => {
                // Calculate fingerprint (first 32 chars of hex)
                let fingerprint = hex::encode(&identity_key)
                    .chars()
                    .take(32)
                    .collect::<Vec<_>>()
                    .chunks(4)
                    .map(|c| c.iter().collect::<String>())
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_uppercase();

                Ok(Response::new(proto::GetIdentityKeyResponse {
                    identity_key,
                    fingerprint,
                    first_seen_at: first_seen.timestamp(),
                    key_changed: false, // TODO: track key changes
                    previous_fingerprint: None,
                }))
            }
            None => Err(Status::not_found("User or device not found")),
        }
    }

    async fn verify_safety_number(
        &self,
        request: Request<proto::VerifySafetyNumberRequest>,
    ) -> Result<Response<proto::VerifySafetyNumberResponse>, Status> {
        let req = request.into_inner();

        if req.our_user_id.is_empty() || req.their_user_id.is_empty() {
            return Err(Status::invalid_argument(
                "our_user_id and their_user_id are required",
            ));
        }
        if req.expected_safety_number.is_empty() {
            return Err(Status::invalid_argument(
                "expected_safety_number is required",
            ));
        }

        // Get both identity keys
        let our_key = core::get_identity_key(&self.context.db, &req.our_user_id, None)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("Our user not found"))?;

        let their_key = core::get_identity_key(&self.context.db, &req.their_user_id, None)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("Their user not found"))?;

        // Calculate safety number
        let actual = core::calculate_safety_number(
            &our_key.0,
            &their_key.0,
            &req.our_user_id,
            &req.their_user_id,
        );

        let matches = actual.replace(" ", "") == req.expected_safety_number.replace(" ", "");

        Ok(Response::new(proto::VerifySafetyNumberResponse {
            matches,
            actual_safety_number: actual,
            verified_at: chrono::Utc::now().timestamp(),
        }))
    }

    // =========================================================================
    // Batch Operations
    // =========================================================================

    async fn get_pre_key_bundles(
        &self,
        request: Request<proto::GetPreKeyBundlesRequest>,
    ) -> Result<Response<proto::GetPreKeyBundlesResponse>, Status> {
        let client_ip = extract_client_ip(request.metadata());
        // Resolved before `into_inner()` — the self-fetch rule and the rate bucket both read the
        // auth metadata.
        let rate_bucket = bundle_rate_key(
            &request,
            &self.context.auth,
            &client_ip,
            &request.get_ref().user_id,
        );
        let consume_otpk = resolve_otpk_consumption(
            &request,
            &self.context,
            &request.get_ref().user_id,
            request.get_ref().consume_one_time_prekey,
        )
        .await;
        let req = request.into_inner();

        if req.user_id.is_empty() {
            return Err(Status::invalid_argument("user_id is required"));
        }
        // An account has units of devices. Unbounded, this list was the only limit on what an
        // unauthenticated caller could make the server look up per request (4 MiB of ids).
        if req.device_ids.len() > MAX_BUNDLE_DEVICES {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_BUNDLE_DEVICES} device_ids per request"
            )));
        }

        // Per-target rate limit (same bucketing as the single-bundle path).
        self.count_against(&rate_bucket).await?;

        // `consume_otpk` was resolved above (same rules as the single-bundle path); above
        // the drain threshold we degrade to SPK-only instead of rejecting — see there for
        // the rationale. Notably this makes own-device enumeration non-destructive.
        if !consume_otpk {
            tracing::debug!(user_id = %req.user_id, "Serving SPK-only bundles (no OTPK consumed)");
        }

        let device_ids = if req.device_ids.is_empty() {
            None
        } else {
            Some(req.device_ids.as_slice())
        };

        // Before the devices: replaced in between, the key shows as a hint that differs from what
        // `GetAccountKey` answers, and not as a device the new key did not sign.
        let account_key = core::account_key_hint(&self.context.db, &req.user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let core::PreKeyBundleSet {
            bundles,
            unavailable,
            active_devices,
        } = core::get_prekey_bundles(
            &self.context.db,
            &req.user_id,
            device_ids,
            self.context.bundle_signing_key.as_ref(),
            self.context.kt_head_signer.as_deref(),
            consume_otpk,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        // Collect per-device info for low-prekey + wake checks + drain before consuming.
        let mut any_otpk_consumed = false;
        struct DeviceChecks {
            device_id: String,
            otp_was_consumed: bool,
            spk_is_stale: bool,
        }
        let notify_items: Vec<DeviceChecks> = if self.context.notification_client.is_some() {
            bundles
                .iter()
                .map(|b| {
                    let otp_consumed =
                        b.one_time_prekey_id.is_some() || b.kyber_one_time_pre_key_id.is_some();
                    any_otpk_consumed = any_otpk_consumed || otp_consumed;
                    DeviceChecks {
                        device_id: b.device_id.clone(),
                        otp_was_consumed: otp_consumed,
                        spk_is_stale: core::spk_is_stale_enough_for_wake(b),
                    }
                })
                .collect()
        } else {
            bundles.iter().for_each(|b| {
                if b.one_time_prekey_id.is_some() || b.kyber_one_time_pre_key_id.is_some() {
                    any_otpk_consumed = true;
                }
            });
            vec![]
        };

        // Record OTPK consumption for drain detection (fire-and-forget).
        if any_otpk_consumed {
            let mut redis = self.context.redis.clone();
            let drain_user_id = req.user_id.clone();
            tokio::spawn(async move {
                record_otpk_consumption(&mut redis, &drain_user_id).await;
            });
        }

        let proto_bundles = bundles
            .into_iter()
            .map(|b| proto::DevicePreKeyBundle {
                device_id: b.device_id.clone(),
                bundle: Some(proto::PreKeyBundle {
                    registration_id: 1,
                    identity_key: b.identity_key,
                    signed_pre_key: b.signed_prekey,
                    signed_pre_key_id: b.signed_prekey_id,
                    signed_pre_key_signature: b.signed_prekey_signature,
                    one_time_pre_key: b.one_time_prekey,
                    one_time_pre_key_id: b.one_time_prekey_id,
                    crypto_suite: proto_crypto_suite(&b.crypto_suite),
                    generated_at: b.registered_at.timestamp(),
                    kyber_pre_key: b.kyber_pre_key,
                    kyber_pre_key_id: b.kyber_pre_key_id,
                    kyber_pre_key_signature: b.kyber_pre_key_signature,
                    kyber_one_time_pre_key: b.kyber_one_time_pre_key,
                    kyber_one_time_pre_key_id: b.kyber_one_time_pre_key_id,
                    spk_uploaded_at: b.spk_uploaded_at.map(|t| t.timestamp()).unwrap_or(0),
                    spk_rotation_epoch: b.spk_rotation_epoch,
                    kyber_spk_uploaded_at: b.kyber_spk_uploaded_at.map(|t| t.timestamp()),
                    kyber_spk_rotation_epoch: b.kyber_spk_rotation_epoch.into(),
                    bundle_signature: b.bundle_signature.unwrap_or_default(),
                    // Hybrid PQ identity signatures (Ed25519 + ML-DSA-65), served when present.
                    hybrid_identity_key: b.hybrid_identity_key,
                    hybrid_identity_signature: b.hybrid_identity_signature,
                    signed_pre_key_hybrid_signature: b.signed_prekey_hybrid_signature,
                    kyber_pre_key_hybrid_signature: b.kyber_pre_key_hybrid_signature,
                    supports_pq_ratchet: b.supports_pq_ratchet,
                    kyber_pre_key_created_at: b.kyber_pre_key_created_at,
                    kyber_one_time_pre_key_signature: b.kyber_one_time_pre_key_signature,
                    kyber_one_time_pre_key_created_at: b.kyber_one_time_pre_key_created_at,
                    kyber_one_time_pre_key_hybrid_signature: b
                        .kyber_one_time_pre_key_hybrid_signature,
                }),
                platform: 0, // Unknown
                kt_proof: b.kt_proof.map(to_proto_kt_proof),
                verifying_key: b.verifying_key,
                hybrid_kt_proof: b.hybrid_kt_proof.map(to_proto_kt_proof),
                tree_head: b.kt_tree_head.map(to_proto_tree_head),
                device_certificate: b.device_certificate,
            })
            .collect();

        // Fire-and-forget low-prekey checks + SPK rotation wake for each device.
        if let Some(notif_client) = self.context.notification_client.clone() {
            let db = self.context.db.clone();
            let mut redis = self.context.redis.clone();
            let user_id = req.user_id.clone();
            tokio::spawn(async move {
                for item in notify_items {
                    maybe_notify_low_prekeys(
                        &db,
                        &notif_client,
                        &user_id,
                        &item.device_id,
                        item.otp_was_consumed,
                    )
                    .await;

                    if item.spk_is_stale {
                        maybe_wake_key_rotation(&mut redis, &notif_client, &user_id).await;
                    }
                }
            });
        }

        Ok(Response::new(proto::GetPreKeyBundlesResponse {
            bundles: proto_bundles,
            unavailable_devices: unavailable,
            // The account's device set, not "the devices this call happened to build bundles
            // for". A caller prunes against this and only this — §A.3.
            active_devices,
            account_key: account_key.map(|key| proto::AccountKeyHint {
                generation: key.generation,
                fingerprint: key.fingerprint.to_vec(),
            }),
        }))
    }

    /// The account's key and every signature between it and the account's devices. For whoever may
    /// read the devices' own keys, and counted like them, in a bucket of its own.
    async fn get_account_key(
        &self,
        request: Request<proto::GetAccountKeyRequest>,
    ) -> Result<Response<proto::GetAccountKeyResponse>, Status> {
        let user_id = uuid::Uuid::parse_str(&request.get_ref().user_id)
            .map_err(|_| Status::invalid_argument("user_id is not an account id"))?;
        let bucket = bundle_rate_key(
            &request,
            &self.context.auth,
            &extract_client_ip(request.metadata()),
            &user_id.to_string(),
        );
        self.count_against(&format!("{bucket}:account_key")).await?;

        let listing = core::account_key_listing(&self.context.db, user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(match listing {
            Some(listing) => proto_account_key(listing),
            None => proto::GetAccountKeyResponse::default(),
        }))
    }
}

fn proto_account_key(listing: core::AccountKeyListing) -> proto::GetAccountKeyResponse {
    proto::GetAccountKeyResponse {
        key: Some(AccountKey {
            generation: listing.generation,
            public_key: listing.public_key,
            root: listing
                .root
                .map(|(recovery_public, signature)| AccountKeyRoot {
                    recovery_public,
                    signature,
                }),
        }),
        devices: listing
            .devices
            .into_iter()
            .map(|device| proto::AccountKeyMember {
                device_id: device.device_id,
                signed_by_account: device.signed_by_account,
                signs_account: device.signs_account,
            })
            .collect(),
    }
}

fn upload_refusal_status(refusal: core::UploadRefusal) -> Status {
    let message = refusal.to_string();
    match refusal {
        core::UploadRefusal::TooManyInRequest => Status::invalid_argument(message),
        core::UploadRefusal::TooManyStored => Status::resource_exhausted(message),
    }
}

/// Map an internal `kt::SignedTreeHead` to the proto `SignedTreeHead`.
fn to_proto_tree_head(h: crate::kt::SignedTreeHead) -> proto::SignedTreeHead {
    proto::SignedTreeHead {
        tree_size: h.tree_size,
        root_hash: h.root_hash.to_vec(),
        kid: h.kid,
        signature: h.signature,
    }
}

/// Map an internal `kt::KtProof` to the proto `KtInclusionProof` (identity or hybrid leaf).
fn to_proto_kt_proof(p: crate::kt::KtProof) -> proto::KtInclusionProof {
    proto::KtInclusionProof {
        leaf_index: p.leaf_index,
        tree_size: p.tree_size,
        root_hash: p.root_hash,
        proof_hashes: p.proof_hashes,
        tree_head_signature: p.tree_head_signature,
    }
}

/// Nudge a device to re-publish its hybrid prekey signatures via a throttled silent push.
///
/// Used when a fetched bundle has a hybrid identity key but no SPK hybrid signature — a state the
/// server cannot repair itself (no access to the device's hybrid private key). The device's silent-
/// push handler runs `HybridIdentityService.publish` and re-signs the current SPK. Best-effort:
/// iOS throttles background pushes, so this only opportunistically speeds up the heal; opening the
/// app remains the guaranteed path. Throttled to one nudge per device per 6h.
async fn maybe_nudge_hybrid_republish(
    redis: &mut RedisConnectionManager,
    notif_client: &NotificationClient,
    user_id: &str,
    device_id: &str,
) {
    // SET NX EX — acquire a 6h throttle slot for this device. Skip if already nudged recently or
    // Redis is unavailable (fail-closed: don't spam pushes).
    let throttle_key = format!("heal_nudge:hybrid:{device_id}");
    let acquired: Option<String> = redis::cmd("SET")
        .arg(&throttle_key)
        .arg(1)
        .arg("NX")
        .arg("EX")
        .arg(6 * 3600)
        .query_async(redis)
        .await
        .unwrap_or(None);
    if acquired.is_none() {
        return;
    }

    let mut client = notif_client.get();
    match client
        .send_blind_notification(SendBlindNotificationRequest {
            user_id: user_id.to_string(),
            badge_count: None,
            activity_type: Some("republish_hybrid_prekeys".to_string()),
            conversation_id: None,
        })
        .await
    {
        Ok(_) => {
            tracing::info!(
                user_hash = %construct_config::log_id(user_id),
                device_hash = %construct_config::log_id(device_id),
                "Hybrid republish nudge sent (bundle has hybrid identity but no SPK hybrid signature)",
            )
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                user_hash = %construct_config::log_id(user_id),
                device_hash = %construct_config::log_id(device_id),
                "Failed to send hybrid republish nudge",
            )
        }
    }
}

/// Fire-and-forget a key-rotation wake push to the bundle owner.
///
/// Rate-limited per recipient via Redis `SET NX EX` (key: `wake:rotate:{user_id}`
/// with `WAKE_COOLDOWN_SECS` TTL). Fail-open: if Redis is down or the RPC fails,
/// log and move on — the wake is an optimisation, never a correctness dependency.
async fn maybe_wake_key_rotation(
    redis: &mut RedisConnectionManager,
    notif_client: &NotificationClient,
    user_id: &str,
) {
    let cooldown_secs = 6 * 3600; // 6 hours
    let throttle_key = format!("wake:rotate:{user_id}");
    let acquired: Option<String> = redis::cmd("SET")
        .arg(&throttle_key)
        .arg(1)
        .arg("NX")
        .arg("EX")
        .arg(cooldown_secs)
        .query_async(redis)
        .await
        .unwrap_or(None);
    if acquired.is_none() {
        tracing::debug!(
            user_id,
            "Key rotation wake skipped — within cooldown or Redis unavailable"
        );
        return;
    }

    let mut client = notif_client.get();
    match client
        .send_key_rotation_wake(SendKeyRotationWakeRequest {
            user_id: user_id.to_string(),
        })
        .await
    {
        Ok(_) => {
            tracing::info!(user_hash = %construct_config::log_id(user_id), "Key rotation wake sent")
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                user_hash = %construct_config::log_id(user_id),
                "Failed to send key rotation wake",
            )
        }
    }
}

/// Ask the device to replenish when its one-time prekey supply runs low; see
/// [`prekeys_run_low`].
async fn maybe_notify_low_prekeys(
    db: &sqlx::PgPool,
    notif_client: &NotificationClient,
    user_id: &str,
    device_id: &str,
    otp_was_consumed: bool,
) {
    let should_notify = if !otp_was_consumed {
        prekeys_run_low(None)
    } else {
        match core::get_prekey_count(db, device_id).await {
            Ok((count, _)) => prekeys_run_low(Some(count)),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    device_hash = %construct_config::log_id(device_id),
                    "Failed to read prekey count for low-prekey check",
                );
                false
            }
        }
    };

    if should_notify {
        let mut client = notif_client.get();
        match client
            .send_blind_notification(SendBlindNotificationRequest {
                user_id: user_id.to_string(),
                badge_count: None,
                activity_type: Some("replenish_prekeys".to_string()),
                conversation_id: None,
            })
            .await
        {
            Ok(_) => {
                tracing::info!(
                    user_hash = %construct_config::log_id(user_id),
                    device_hash = %construct_config::log_id(device_id),
                    exhausted = !otp_was_consumed,
                    "Low-prekey replenishment notification sent",
                )
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    user_hash = %construct_config::log_id(user_id),
                    device_hash = %construct_config::log_id(device_id),
                    "Failed to send low-prekey replenishment notification",
                )
            }
        }
    }
}

async fn health_check() -> impl IntoResponse {
    Json(json!({
        "status": "healthy",
        "service": "key-service",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn readiness_check(ctx: axum::extract::State<Arc<KeyServiceContext>>) -> impl IntoResponse {
    // Check database connection
    match sqlx::query("SELECT 1").fetch_one(&ctx.db).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "status": "ready" }))),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not ready", "reason": "database unavailable" })),
        ),
    }
}

/// `GET /.well-known/construct-server`
///
/// Returns server metadata including the Ed25519 public key used to sign pre-key bundles.
/// Clients use this to verify `bundle_signature` on every received bundle.
async fn well_known(ctx: axum::extract::State<Arc<KeyServiceContext>>) -> impl IntoResponse {
    let domain = env::var("INSTANCE_DOMAIN").unwrap_or_else(|_| "construct.cc".to_string());
    match &ctx.bundle_verifying_key_b64 {
        Some(vk_b64) => (
            StatusCode::OK,
            Json(json!({
                "domain": domain,
                "bundle_signing_key": vk_b64,
                "bundle_signing_algorithm": "Ed25519",
                "version": env!("CARGO_PKG_VERSION")
            })),
        ),
        None => (
            StatusCode::OK,
            Json(json!({
                "domain": domain,
                "bundle_signing_key": null,
                "bundle_signing_algorithm": null,
                "version": env!("CARGO_PKG_VERSION")
            })),
        ),
    }
}

// ============================================================================
// Main
// ============================================================================

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize tracing
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        // production's debug is bounded by LOG_DEBUG_UNTIL (vault 391)
        .with(tracing_subscriber::EnvFilter::new(
            construct_config::log_filter(),
        ))
        .init();

    info!("Starting Key Service v{}", env!("CARGO_PKG_VERSION"));

    // Initialize context
    let context = Arc::new(KeyServiceContext::new().await?);

    // Create gRPC service
    let grpc_service = KeyGrpcService {
        context: context.clone(),
    };

    // gRPC server
    let grpc_bind_address =
        env::var("KEY_SERVICE_GRPC_ADDR").unwrap_or_else(|_| "0.0.0.0:50057".to_string());

    info!("gRPC server listening on {}", grpc_bind_address);

    let grpc_incoming = construct_server_shared::mptcp_incoming(&grpc_bind_address).await?;
    let revocation = construct_server_shared::revocation::RevocationLayer::new(
        context.auth.clone(),
        construct_server_shared::revocation::RevocationCheck::new(
            Arc::new(context.db.clone()),
            Some(context.redis.clone()),
        ),
    );
    let grpc_server = construct_server_shared::revocation::guarded_grpc_server(
        std::env::var("GRPC_KEEPALIVE_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(45),
        std::env::var("GRPC_KEEPALIVE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(5),
        revocation,
    )
    .add_service(
        KeyServiceServer::new(grpc_service)
            .max_decoding_message_size(construct_server_shared::decode_limits::KEY),
    )
    .serve_with_incoming_shutdown(grpc_incoming, construct_server_shared::shutdown_signal());

    // OTPK inventory across the fleet, refreshed every 60s.
    //
    // A poll rather than an increment on every change: the number that matters
    // is "how many devices are out of one-time pre-keys right now", and that
    // cannot be maintained incrementally without tracking per-device state in
    // the process. One aggregate query a minute over a table this size costs
    // nothing (~10ms at 123 devices) and cannot drift out of sync with the
    // database the way a counter would.
    //
    // The first reading, 2026-08-13, was 123 devices with 76 at zero — a
    // majority of the fleet handing out SPK-only bundles, which nobody could
    // have seen before this existed.
    {
        let db = context.db.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                match core::otpk_inventory(&db).await {
                    Ok(inv) => {
                        construct_metrics::OTPK_DEVICES_TOTAL.set(inv.devices);
                        construct_metrics::OTPK_DEVICES_LOW.set(inv.low);
                        construct_metrics::OTPK_DEVICES_EXHAUSTED.set(inv.exhausted);
                    }
                    // Warn, and leave the gauges at their last value rather than
                    // zeroing them: a failed query is not an empty fleet, and
                    // "0 devices exhausted" is the reassuring direction to lie in.
                    Err(e) => warn!("OTPK inventory poll failed: {e}"),
                }
            }
        });
    }

    // Retired one-time keys (consumed, or replaced) are kept 48 hours for prekey messages still in
    // flight, then deleted. The delete existed since the soft-expiry did, but nothing called it
    // until 2026-10-15: retired rows were never removed.
    {
        let db = context.db.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                tick.tick().await;
                match (
                    core::cleanup_expired_otpks(&db).await,
                    core::cleanup_expired_kyber_otpks(&db).await,
                ) {
                    (Ok(classic), Ok(kyber)) => {
                        tracing::info!(classic, kyber, "retired one-time keys deleted")
                    }
                    (classic, kyber) => warn!(
                        "retired one-time key cleanup failed: classic={:?} kyber={:?}",
                        classic.err(),
                        kyber.err()
                    ),
                }
            }
        });
    }

    // HTTP health server
    let http_bind_address =
        env::var("KEY_SERVICE_HTTP_ADDR").unwrap_or_else(|_| "0.0.0.0:8057".to_string());

    let http_app = Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(readiness_check))
        .route("/.well-known/construct-server", get(well_known))
        .route(
            "/metrics",
            get(construct_server_shared::metrics::metrics_handler),
        )
        .with_state(context)
        .layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()));

    info!("HTTP health server listening on {}", http_bind_address);

    let http_server = axum::serve(
        construct_server_shared::mptcp_or_tcp_listener(&http_bind_address).await?,
        http_app,
    );

    // Run both servers, shutdown gracefully on SIGTERM/Ctrl-C
    tokio::select! {
        result = grpc_server => {
            result.context("gRPC server error")?;
        }
        result = http_server => {
            result.context("HTTP server error")?;
        }
        _ = construct_server_shared::shutdown_signal() => {
            info!("Shutdown signal received, stopping key-service...");
        }
    }

    Ok(())
}

#[cfg(test)]
mod bundle_rate_bucket_tests {
    use super::*;

    /// The point of the change: two devices of one account, behind one NAT, asking about the same
    /// peer must not share a budget. On 2026-09-03 they did — a Desktop linked minutes earlier
    /// spent all ten of the minute's requests and could not rebuild its session, while the phone
    /// beside it had spent two of the same ten.
    #[test]
    fn two_devices_on_one_ip_get_two_buckets() {
        let a = bucket_for(Some("b26a2cf863f7db48"), "203.0.113.7", "7574fdec");
        let b = bucket_for(Some("f1a3d746f85c8f8c"), "203.0.113.7", "7574fdec");
        assert_ne!(
            a, b,
            "same IP, same target, different devices — must be different buckets"
        );
    }

    /// One device asking about two peers is two conversations, and the limit is per target.
    #[test]
    fn one_device_gets_a_bucket_per_target() {
        assert_ne!(
            bucket_for(Some("b26a2cf863f7db48"), "203.0.113.7", "7574fdec"),
            bucket_for(Some("b26a2cf863f7db48"), "203.0.113.7", "ffeeddc6"),
        );
    }

    /// A caller the token does not name keeps the IP bucket — the sealed-sender fetch this
    /// limiter was written for, and any legacy token without a device claim. Falling back to a
    /// per-caller bucket here would hand every unauthenticated request a private budget, which is
    /// exactly the OTPK exhaustion the limit exists to stop.
    #[test]
    fn an_unnamed_caller_stays_on_the_ip_bucket() {
        let expected = "rate:bundle_ip:203.0.113.7:7574fdec";
        assert_eq!(bucket_for(None, "203.0.113.7", "7574fdec"), expected);
        assert_eq!(bucket_for(Some(""), "203.0.113.7", "7574fdec"), expected);
    }

    /// An unnamed caller cannot buy itself a fresh budget by moving inside its own /64.
    /// This is the drain in item 5 of the pre-release hardening list, made cheap: renting
    /// one machine used to mean 2^64 buckets against a single victim's OTPK pool.
    #[test]
    fn an_unnamed_caller_cannot_rotate_inside_its_own_slash_64() {
        assert_eq!(
            bucket_for(None, "2001:db8:1:2::1", "7574fdec"),
            bucket_for(None, "2001:db8:1:2::dead:beef", "7574fdec"),
        );
        assert_ne!(
            bucket_for(None, "2001:db8:1:2::1", "7574fdec"),
            bucket_for(None, "2001:db8:1:3::1", "7574fdec"),
        );
    }

    /// Two unnamed callers behind one IP still share, as before. Stated because it is the
    /// property the IP key was introduced for and the one a per-device bucket must not weaken.
    #[test]
    fn unnamed_callers_behind_one_ip_still_share() {
        assert_eq!(
            bucket_for(None, "203.0.113.7", "7574fdec"),
            bucket_for(None, "203.0.113.7", "7574fdec"),
        );
        assert_ne!(
            bucket_for(None, "203.0.113.7", "7574fdec"),
            bucket_for(None, "198.51.100.4", "7574fdec"),
        );
    }

    /// **The security half, checked at the source.** The `x-device-id` header is caller-supplied
    /// and rotatable — a client could mint a fresh budget per request, which is the precise
    /// weakness the IP key replaced. `bundle_rate_key` must therefore never reach for it. A
    /// plausible tidy-up ("we already have a helper for this") reintroduces the hole in one line
    /// and changes no behaviour any other test can see.
    #[test]
    fn the_bucket_never_reads_a_caller_supplied_device_id() {
        let src = include_str!("main.rs");
        let start = src
            .find("fn bundle_rate_key<T>(")
            .expect("bundle_rate_key was renamed — this check no longer guards it");
        let end = src[start..]
            .find("\nfn bucket_for(")
            .expect("bucket_for no longer follows bundle_rate_key — re-anchor this check")
            + start;
        // Comments only, stripped: this check is about what the code reads, and the doc above
        // names `extract_device_id` precisely to say it is not used. Prose must not redden it.
        let body: String = src[start..end]
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            body.contains("fn bundle_rate_key"),
            "the slice lost the function itself — re-anchor this check"
        );
        assert!(
            !body.contains("x-device-id"),
            "bundle_rate_key reads the x-device-id header, which the caller controls"
        );
        assert!(
            !body.contains("extract_device_id"),
            "bundle_rate_key calls extract_device_id, which falls back to the x-device-id header"
        );
        assert!(
            body.contains("extract_authed_caller"),
            "bundle_rate_key no longer takes the device id from verified claims"
        );
    }
}

#[cfg(test)]
mod otpk_supply_decision_tests {
    use super::*;

    #[test]
    fn the_threshold_th_key_is_handed_out_and_the_next_is_not() {
        assert!(!drain_reached(0));
        assert!(!drain_reached(OTPK_DRAIN_THRESHOLD_PER_HOUR as i64 - 1));
        assert!(drain_reached(OTPK_DRAIN_THRESHOLD_PER_HOUR as i64));
    }

    #[test]
    fn a_device_is_asked_to_replenish_below_five_left_or_when_it_had_none() {
        assert!(prekeys_run_low(None), "the fetch found the store empty");
        assert!(prekeys_run_low(Some(0)));
        assert!(prekeys_run_low(Some(LOW_PREKEY_THRESHOLD - 1)));
        assert!(!prekeys_run_low(Some(LOW_PREKEY_THRESHOLD)));
    }
}

#[cfg(test)]
mod account_key_tests {
    use super::*;

    /// Swapped, the two signatures of a device would read as a device nobody signed.
    #[test]
    fn a_listing_is_answered_with_each_signature_in_its_place() {
        let answer = proto_account_key(core::AccountKeyListing {
            generation: 3,
            public_key: vec![1],
            root: Some((vec![2], vec![3])),
            devices: vec![core::SignedDevice {
                device_id: "a".into(),
                signed_by_account: Some(vec![4]),
                signs_account: Some(vec![5]),
            }],
        });
        assert_eq!(
            answer,
            proto::GetAccountKeyResponse {
                key: Some(AccountKey {
                    generation: 3,
                    public_key: vec![1],
                    root: Some(AccountKeyRoot {
                        recovery_public: vec![2],
                        signature: vec![3],
                    }),
                }),
                devices: vec![proto::AccountKeyMember {
                    device_id: "a".into(),
                    signed_by_account: Some(vec![4]),
                    signs_account: Some(vec![5]),
                }],
            }
        );
    }
}
