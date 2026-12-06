// ============================================================================
// Device Registration Routes - Passwordless Authentication
// ============================================================================
//
// Endpoints:
// - POST /api/v1/auth/register-device - Register new device (passwordless)
// - POST /api/v1/auth/device - Authenticate existing device
// - GET /api/v1/users/:device_id/profile - Get device profile (public)
//
// Security:
// - Argon2id PoW validation (anti-spam)
// - Unique device_id enforcement
// - Ed25519 signature verification
//
// ============================================================================

use axum::{Json, extract::State, http::StatusCode};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};
use std::sync::Arc;

use construct_context::AppContext;
use construct_crypto::hash_username;
use construct_db::{self as db, CreateDeviceData};
use construct_error::{AppError, DeviceRefusal};

// ============================================================================
// Request/Response Types
// ============================================================================

/// Binary public keys received from the gRPC path as proto `bytes` fields.
#[derive(Debug, Clone)]
pub struct DevicePublicKeysBinary {
    pub verifying_key: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub signed_prekey_public: Vec<u8>,
    pub signed_prekey_signature: Vec<u8>,
    /// Crypto suite identifier (e.g., "Curve25519+Ed25519")
    pub crypto_suite: String,

    /// Client capability for the post-quantum ratchet.
    pub supports_pq_ratchet: bool,
}

/// Proof of Work solution
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowSolution {
    /// Original challenge from GET /challenge
    pub challenge: String,

    /// Nonce that solves the puzzle
    pub nonce: u64,

    /// Argon2id hash (hex-encoded)
    pub hash: String,
}

/// Response for successful device registration
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDeviceResponse {
    /// User ID (UUID, same for all user's devices)
    #[serde(rename = "userId")]
    pub user_id: String,

    /// Access token (PASETO v4.public)
    #[serde(rename = "accessToken")]
    pub access_token: String,

    /// Refresh token (PASETO v4.public)
    #[serde(rename = "refreshToken")]
    pub refresh_token: String,

    /// Token expiration time in seconds
    #[serde(rename = "expiresIn")]
    pub expires_in: u64,
}

/// Longest accepted suite name. The one clients send is 18 bytes.
const MAX_CRYPTO_SUITE_LEN: usize = 64;

/// What a new device says it is, on any of the ways in.
pub struct NewDeviceKeys<'a> {
    pub device_id: &'a str,
    pub verifying_key: &'a [u8],
    pub identity_public: &'a [u8],
    pub signed_prekey_public: &'a [u8],
    pub signed_prekey_signature: &'a [u8],
    pub crypto_suite: &'a str,
}

/// The one check of a new device: registration, linking, joining and recovery all ask it, before
/// they spend or change anything. Peers are handed these keys, so their sizes are exact; the id is
/// the identity key's, so nobody takes the id of a device whose key they do not present; and the
/// prekey is signed by the device.
pub fn check_new_device(device: &NewDeviceKeys<'_>) -> Result<(), AppError> {
    let invalid = |what: &str| AppError::Validation(what.to_string());

    let verifying_key: &[u8; 32] = device
        .verifying_key
        .try_into()
        .map_err(|_| invalid("verifying_key must be exactly 32 bytes (Ed25519)"))?;
    if device.identity_public.len() != 32 {
        return Err(invalid("identity_public must be exactly 32 bytes (X25519)"));
    }
    if device.signed_prekey_public.len() != 32 {
        return Err(invalid(
            "signed_prekey_public must be exactly 32 bytes (X25519)",
        ));
    }
    let signature: &[u8; 64] = device.signed_prekey_signature.try_into().map_err(|_| {
        invalid("signed_prekey_signature must be exactly 64 bytes (Ed25519 signature)")
    })?;
    if device.crypto_suite.len() > MAX_CRYPTO_SUITE_LEN {
        return Err(AppError::Validation(format!(
            "crypto_suite must be at most {MAX_CRYPTO_SUITE_LEN} bytes"
        )));
    }

    if hex::encode(&Sha256::digest(device.identity_public)[..16]) != device.device_id {
        return Err(invalid("device_id must be SHA256(identity_public)[0..16]"));
    }

    let mut signed = Vec::with_capacity(18 + device.signed_prekey_public.len());
    signed.extend_from_slice(b"KonstruktX3DH-v1");
    signed.extend_from_slice(&[0x00, 0x01]);
    signed.extend_from_slice(device.signed_prekey_public);
    VerifyingKey::from_bytes(verifying_key)
        .map_err(|_| invalid("verifying_key is not a valid Ed25519 key"))?
        .verify(&signed, &Ed25519Signature::from_bytes(signature))
        .map_err(|_| invalid("signed_prekey_signature verification failed"))
}

// ============================================================================
// Registration Endpoint
// ============================================================================

/// What the caller is told when a unique index refused the new account, if one did.
fn registration_conflict(e: &anyhow::Error) -> Option<&'static str> {
    if let Some(refusal) = db::device_conflict(e) {
        return Some(refusal);
    }
    let sqlx::Error::Database(db_err) = e.downcast_ref::<sqlx::Error>()? else {
        return None;
    };
    (db_err.is_unique_violation() && db_err.constraint() == Some("idx_users_username_hash"))
        .then_some("Username is already taken")
}

/// Core registration logic with binary key inputs.
///
/// Called by the gRPC adapter; proto `bytes` fields are already `Vec<u8>`.
#[allow(clippy::too_many_arguments)]
pub async fn register_device_core(
    app_context: Arc<AppContext>,
    username: Option<String>,
    device_id: String,
    keys: DevicePublicKeysBinary,
    pow_solution: PowSolution,
) -> Result<(StatusCode, Json<RegisterDeviceResponse>), AppError> {
    tracing::info!(
        device_hash = %construct_config::log_id(&device_id),
        has_username = username.is_some(),
        "Device registration attempt",
    );

    check_new_device(&NewDeviceKeys {
        device_id: &device_id,
        verifying_key: &keys.verifying_key,
        identity_public: &keys.identity_public,
        signed_prekey_public: &keys.signed_prekey_public,
        signed_prekey_signature: &keys.signed_prekey_signature,
        crypto_suite: &keys.crypto_suite,
    })?;

    // Validate and normalize username (optional)
    let normalized_username = username.as_ref().map(|u| u.to_lowercase());

    if let Some(ref uname) = normalized_username {
        if uname.len() < 3 || uname.len() > 20 {
            return Err(AppError::Validation(
                "username must be 3-20 characters".to_string(),
            ));
        }

        if !uname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(AppError::Validation(
                "username can only contain letters, numbers, and underscores".to_string(),
            ));
        }
    }

    // Check if device_id already exists
    if db::device_exists(&app_context.db_pool, &device_id)
        .await
        .unwrap_or(false)
    {
        tracing::warn!(
            device_hash = %construct_config::log_id(&device_id),
            "Attempted to register existing device_id",
        );
        return Err(AppError::Conflict("Device already exists".to_string()));
    }

    // Verify PoW solution
    let pow_challenge = app_context
        .queue
        .lock()
        .await
        .get_pow_challenge(&pow_solution.challenge)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to fetch PoW challenge: {}", e)))?
        .ok_or_else(|| AppError::Validation("Invalid or expired PoW challenge".to_string()))?;

    if pow_challenge.expires_at < chrono::Utc::now() {
        return Err(AppError::Validation("PoW challenge expired".to_string()));
    }

    if !verify_pow_off_the_runtime(&pow_solution, pow_challenge.difficulty as u32).await? {
        tracing::warn!(
            device_hash = %construct_config::log_id(&device_id),
            challenge = %pow_solution.challenge,
            nonce = %pow_solution.nonce,
            "Invalid PoW solution",
        );
        return Err(AppError::Validation("Invalid PoW solution".to_string()));
    }

    // The solution was read above and is spent here, by whoever Redis hands the record to.
    app_context
        .queue
        .lock()
        .await
        .consume_pow_challenge(&pow_solution.challenge)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to consume PoW challenge: {}", e)))?
        .filter(|record| !record.used)
        .ok_or_else(|| AppError::Validation("PoW challenge already used".to_string()))?;

    // 7. Create user + device atomically
    let server_hostname = app_context.config.federation.instance_domain.clone();

    let crypto_suites = db::crypto_suites_json(&keys.crypto_suite);

    let device_data = CreateDeviceData {
        device_id: device_id.clone(),
        server_hostname: server_hostname.clone(),
        verifying_key: keys.verifying_key,
        identity_public: keys.identity_public,
        signed_prekey_public: keys.signed_prekey_public,
        signed_prekey_signature: keys.signed_prekey_signature,
        crypto_suites,
        supports_pq_ratchet: keys.supports_pq_ratchet,
    };

    let username_hash_opt: Option<Vec<u8>> = normalized_username
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|uname| {
            let secret = &app_context.config.security.username_hmac_secret;
            hash_username(secret, uname)
        });

    if let Some(ref hash) = username_hash_opt
        && let Ok(Some(_existing_user)) =
            db::get_user_by_username_hash(&app_context.db_pool, hash).await
    {
        tracing::warn!(
            device_hash = %construct_config::log_id(&device_id),
            "Registration failed: username already taken",
        );
        return Err(AppError::Conflict("Username is already taken".to_string()));
    }

    let (user, _device) = db::create_user_with_first_device(
        &app_context.db_pool,
        username_hash_opt.as_deref(),
        device_data,
    )
    .await
    .map_err(|e| {
        // The checks above read; the unique indexes decide. Two registrations of one name or
        // one device that pass the reads together meet here.
        if let Some(conflict) = registration_conflict(&e) {
            tracing::warn!(
                device_hash = %construct_config::log_id(&device_id),
                conflict,
                "Registration lost a race",
            );
            return AppError::Conflict(conflict.to_string());
        }
        tracing::error!(error = %e, "Failed to create user with device");
        AppError::Unknown(e)
    })?;

    tracing::info!(
        user_hash = %construct_config::log_id(user.id),
        device_hash = %construct_config::log_id(&device_id),
        has_username = user.username_hash.is_some(),
        "User + device registered successfully (passwordless)",
    );

    // 8. Generate tokens with device_id
    let (access_token, _, exp_timestamp) = app_context
        .auth_manager
        .create_token_for_device(&user.id, Some(&device_id))
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to create access token");
            AppError::Unknown(e)
        })?;

    let now = chrono::Utc::now().timestamp();
    let expires_in = (exp_timestamp - now) as u64;

    // 9. Return success response with tokens
    Ok((
        StatusCode::CREATED,
        Json(RegisterDeviceResponse {
            user_id: user.id.to_string(),
            access_token,
            // None issued: access is renewed by `AuthenticateDevice`.
            refresh_token: String::new(),
            expires_in,
        }),
    ))
}

/// How many PoW solutions are checked at once in this process: one per core.
static POW_VERIFIERS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| {
        tokio::sync::Semaphore::new(std::thread::available_parallelism().map_or(1, |n| n.get()))
    });

/// Checks a solution on the blocking pool, never on a runtime worker.
///
/// One check is Argon2id over 32 MiB: about 400 ms in a debug build and 30 ms in release on
/// one laptop core. On a worker it holds every task scheduled there, Redis replies included, and a reply held past
/// `construct_redis::RESPONSE_TIMEOUT` (500 ms) fails another registration's challenge read or
/// spend with `Internal`. The permit bounds the memory: the blocking pool would start up to 512
/// threads, each with its own 32 MiB, for a burst of registrations.
async fn verify_pow_off_the_runtime(
    solution: &PowSolution,
    difficulty: u32,
) -> Result<bool, AppError> {
    let _permit = POW_VERIFIERS
        .acquire()
        .await
        .map_err(|e| AppError::Internal(format!("PoW verifier closed: {e}")))?;
    let (challenge, nonce, hash) = (
        solution.challenge.clone(),
        solution.nonce,
        solution.hash.clone(),
    );
    tokio::task::spawn_blocking(move || {
        construct_pow::verify_pow_solution(&challenge, nonce, &hash, difficulty)
    })
    .await
    .map_err(|e| AppError::Internal(format!("PoW verification task failed: {e}")))
}

// ============================================================================
// Device Authentication Endpoint
// ============================================================================

/// Core authentication logic with binary signature.
///
/// Called from:
/// - REST path (via `handlers.rs` which decodes base64 at the JSON boundary)
/// - gRPC path (proto `bytes` field is already `Vec<u8>`)
pub async fn authenticate_device_core(
    app_context: Arc<AppContext>,
    device_id: String,
    timestamp: i64,
    signature: Vec<u8>,
) -> Result<(StatusCode, Json<RegisterDeviceResponse>), AppError> {
    // 1. Validate timestamp (±5 minutes window)
    let now = chrono::Utc::now().timestamp();
    if now.abs_diff(timestamp) > 300 {
        // Counted: renewing access by signature depends on the device clock
        // (decisions/access-renews-by-device-signature.md, "Цена"). Measured before that ships.
        construct_metrics::AUTH_FAILURES_TOTAL
            .with_label_values(&["device_timestamp"])
            .inc();
        return Err(AppError::validation(
            "Timestamp expired (must be within ±5 minutes)",
        ));
    }

    // 2. Find device in database
    let device = db::get_device_by_id(&app_context.db_pool, &device_id)
        .await
        .map_err(|e| AppError::internal(format!("Database error: {}", e)))?
        .ok_or(AppError::DeviceRefused(DeviceRefusal::NotFound))?;

    // 3. Verify device is active
    if !device.is_active {
        return Err(AppError::DeviceRefused(DeviceRefusal::Removed));
    }

    // 4. Verify Ed25519 signature
    let message = format!("{}{}", device_id, timestamp);
    let message_bytes = message.as_bytes();

    let signature_bytes = signature;

    if signature_bytes.len() != 64 {
        return Err(AppError::validation(
            "Invalid signature length (expected 64 bytes)",
        ));
    }

    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let verifying_key = VerifyingKey::from_bytes(
        device
            .verifying_key
            .as_slice()
            .try_into()
            .map_err(|_| AppError::internal("Invalid verifying_key format"))?,
    )
    .map_err(|_| AppError::internal("Invalid verifying_key"))?;

    let signature = Signature::from_bytes(
        &signature_bytes
            .try_into()
            .map_err(|_| AppError::validation("Invalid signature"))?,
    );

    if verifying_key.verify(message_bytes, &signature).is_err() {
        // Counted, never per device: the signature did not verify, so nothing says the caller
        // has anything to do with the device they named.
        construct_metrics::AUTH_FAILURES_TOTAL
            .with_label_values(&["device_signature"])
            .inc();
        return Err(AppError::auth("Invalid signature"));
    }

    // 5. Get user_id from device
    let user_id = device
        .user_id
        .ok_or_else(|| AppError::internal("Device has no user_id"))?;

    // 6. Generate tokens with device_id
    let (access_token, _, exp_timestamp) = app_context
        .auth_manager
        .create_token_for_device(&user_id, Some(&device.device_id))
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to create access token");
            AppError::Unknown(e)
        })?;

    let expires_in = (exp_timestamp - now) as u64;

    tracing::info!(
        device_hash = %construct_config::log_id(&device_id),
        user_hash = %construct_config::log_id(user_id),
        "Device authenticated successfully",
    );

    // 7. Return tokens
    Ok((
        StatusCode::OK,
        Json(RegisterDeviceResponse {
            user_id: user_id.to_string(),
            access_token,
            // None issued: access is renewed by `AuthenticateDevice`.
            refresh_token: String::new(),
            expires_in,
        }),
    ))
}

// ============================================================================
// Profile Endpoints
// ============================================================================

// ============================================================================
// TODO: Add authenticated endpoints
// ============================================================================
// - PATCH /api/v1/users/me/profile - Update profile
// - GET /api/v1/users/me/devices - List user's devices
// - PATCH /api/v1/users/me/devices/:device_id/public-key - Update keys
//
// These will require DeviceAuth extractor (X-Device-ID, X-Signature headers)

// ============================================================================
// PoW Challenge Endpoint
// ============================================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge: String,
    pub difficulty: u32,
    pub expires_at: i64, // Unix timestamp
}

/// Issue a proof-of-work challenge for registration.
///
/// The difficulty is the same for everyone and no address is read: a relay front, the QUIC
/// gateway and a carrier NAT each put many people behind one address, so a rule by address
/// refuses the people it should serve. Volume is watched, not limited
/// (`construct_pow_challenges_issued_total`, `construct_account_registrations_total`).
pub async fn get_pow_challenge(
    State(app_context): State<Arc<AppContext>>,
) -> Result<Json<ChallengeResponse>, AppError> {
    let difficulty = app_context.config.security.pow_difficulty;
    let challenge = construct_pow::generate_challenge();
    let ttl_seconds = 600; // 10 minutes
    let pow_challenge = app_context
        .queue
        .lock()
        .await
        .create_pow_challenge(&challenge, difficulty as i16, ttl_seconds)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create challenge: {}", e)))?;
    construct_metrics::POW_CHALLENGES_ISSUED_TOTAL.inc();

    Ok(Json(ChallengeResponse {
        challenge,
        difficulty,
        expires_at: pow_challenge.expires_at.timestamp(),
    }))
}

#[cfg(test)]
mod pow_off_the_runtime_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// A single-threaded runtime: a check run on it lets nothing else run until it returns.
    /// Whichever of the two futures `join!` polls first, the ticker then either never ticks or
    /// stands still for the whole check.
    #[tokio::test(flavor = "current_thread")]
    async fn other_tasks_run_while_a_solution_is_checked() {
        let solution = PowSolution {
            challenge: "a".repeat(32),
            nonce: 0,
            hash: "00".repeat(32),
        };
        let done = AtomicBool::new(false);
        let started = Instant::now();
        let check = async {
            let verdict = verify_pow_off_the_runtime(&solution, 0).await;
            done.store(true, Ordering::SeqCst);
            (verdict, started.elapsed())
        };
        let ticker = async {
            let (mut ticks, mut longest) = (0u32, Duration::ZERO);
            while !done.load(Ordering::SeqCst) {
                let tick = Instant::now();
                tokio::time::sleep(Duration::from_millis(1)).await;
                longest = longest.max(tick.elapsed());
                ticks += 1;
            }
            (ticks, longest)
        };
        let ((verdict, took), (ticks, longest)) = tokio::join!(check, ticker);

        assert!(!verdict.unwrap(), "a made-up hash does not verify");
        assert!(ticks > 1, "nothing ran during a {took:?} check");
        assert!(
            longest * 2 < took,
            "the runtime stood still for {longest:?} of a {took:?} check"
        );
    }
}
