use std::sync::Arc;

use crate::devices;
use axum::Json;
use chrono::Utc;
use construct_context::AppContext;
use construct_error::{AppError, DeviceRefusal};
use construct_metrics::AUTH_FAILURES_TOTAL;
use serde::Serialize;
use uuid::Uuid;

/// Hold the account lock from invalidation through the membership change.
/// A cancelled writer leaves a cold cache. A failed invalidation rolls back.
pub async fn membership_change(
    context: &AppContext,
    user: &Uuid,
) -> anyhow::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = context.db_pool.begin().await?;
    construct_db::lock_membership(&mut tx, user).await?;
    context
        .queue
        .lock()
        .await
        .invalidate_route(&user.to_string())
        .await?;
    Ok(tx)
}

#[derive(Debug, Clone)]
pub struct DevicePublicKeysInput {
    pub verifying_key: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub signed_prekey_public: Vec<u8>,
    pub signed_prekey_signature: Vec<u8>,
    pub crypto_suite: String,
    /// Client-declared support for SuiteID::PQ_RATCHET (sparse continuous PQ ratchet).
    pub supports_pq_ratchet: bool,
}

#[derive(Debug, Clone)]
pub struct PowSolutionInput {
    pub challenge: String,
    pub nonce: u64,
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct RegisterDeviceInput {
    pub username: Option<String>,
    pub device_id: String,
    pub public_keys: DevicePublicKeysInput,
    pub pow_solution: PowSolutionInput,
}

#[derive(Debug, Clone)]
pub struct AuthenticateDeviceInput {
    pub device_id: String,
    pub timestamp: i64,
    pub signature: Vec<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge: String,
    pub difficulty: u32,
    pub expires_at: i64,
}

/// `RefreshToken` grants nothing since 2026-12-01: a device renews its access by signing in with
/// its own key (`AuthenticateDevice`), which every client already does when a refresh is refused
/// (construct-docs `decisions/access-renews-by-device-signature.md`). The RPC stays while clients
/// call it for one reason: a removed device learns it here, by the one refusal that erases it
/// (`decisions/sign-out-wipes-the-device.md`). Every other caller is told to sign in.
pub async fn refuse_refresh(app_context: Arc<AppContext>, refresh_token: &str) -> AppError {
    AUTH_FAILURES_TOTAL
        .with_label_values(&["refresh_retired"])
        .inc();
    // Any token signed by us and current names a device; reading its row grants nothing.
    let Ok(claims) = app_context
        .auth_manager
        .verify_signed_of_any_kind(refresh_token)
    else {
        return AppError::Auth("Sign in with the device key".to_string());
    };
    if let Some(device_id) = claims.device_id.as_deref() {
        match construct_db::get_device_by_id(&app_context.db_pool, device_id).await {
            // Fail closed on the store, but not into an erase: the client retries.
            Err(e) => {
                tracing::error!(error = %e, "Refresh: device lookup failed");
                return AppError::internal("Cannot verify device");
            }
            Ok(row) => {
                if let Some(refusal) = refresh_refusal(row.map(|device| device.is_active)) {
                    return AppError::DeviceRefused(refusal);
                }
            }
        }
    }
    AppError::Auth("Sign in with the device key".to_string())
}

pub async fn get_pow_challenge(
    app_context: Arc<AppContext>,
) -> Result<Json<devices::ChallengeResponse>, AppError> {
    devices::get_pow_challenge(axum::extract::State(app_context)).await
}

pub async fn register_device(
    app_context: Arc<AppContext>,
    input: RegisterDeviceInput,
) -> Result<
    (
        axum::http::StatusCode,
        Json<devices::RegisterDeviceResponse>,
    ),
    AppError,
> {
    let result = devices::register_device_core(
        app_context,
        input.username,
        input.device_id,
        devices::DevicePublicKeysBinary {
            verifying_key: input.public_keys.verifying_key,
            identity_public: input.public_keys.identity_public,
            signed_prekey_public: input.public_keys.signed_prekey_public,
            signed_prekey_signature: input.public_keys.signed_prekey_signature,
            crypto_suite: input.public_keys.crypto_suite,
            supports_pq_ratchet: input.public_keys.supports_pq_ratchet,
        },
        devices::PowSolution {
            challenge: input.pow_solution.challenge,
            nonce: input.pow_solution.nonce,
            hash: input.pow_solution.hash,
        },
    )
    .await;
    construct_metrics::ACCOUNT_REGISTRATIONS_TOTAL
        .with_label_values(&[match &result {
            Ok(_) => "registered",
            Err(e) if e.status_code().is_server_error() => "failed",
            Err(_) => "refused",
        }])
        .inc();
    result
}

pub async fn authenticate_device(
    app_context: Arc<AppContext>,
    input: AuthenticateDeviceInput,
) -> Result<
    (
        axum::http::StatusCode,
        Json<devices::RegisterDeviceResponse>,
    ),
    AppError,
> {
    devices::authenticate_device_core(
        app_context,
        input.device_id,
        input.timestamp,
        input.signature,
    )
    .await
}

/// Why a refresh is refused for the device its token names: `active` is that device's row —
/// `None` when there is none. The same refusal `AuthenticateDevice` gives, so a client reads one
/// signal for "this device was removed".
pub(crate) fn refresh_refusal(active: Option<bool>) -> Option<DeviceRefusal> {
    match active {
        None => Some(DeviceRefusal::NotFound),
        Some(false) => Some(DeviceRefusal::Removed),
        Some(true) => None,
    }
}

pub async fn logout_user(
    app_context: Arc<AppContext>,
    user_id: Uuid,
    all_devices: bool,
    access_jti: Option<&str>,
    access_exp: Option<i64>,
    device_id: Option<&str>,
) -> Result<(), AppError> {
    // Invalidate the current access token so it cannot be reused after logout.
    // TTL is set to the token's remaining lifetime so the entry self-expires.
    // Fail closed: if we cannot write the blocklist, the access token remains
    // valid — returning success would lie to the client about session end.
    if let (Some(jti), Some(exp)) = (access_jti, access_exp) {
        let remaining = (exp - Utc::now().timestamp()).max(0);
        if remaining > 0 {
            let mut queue = app_context.queue.lock().await;
            queue
                .invalidate_access_token(jti, remaining)
                .await
                .map_err(|e| {
                    tracing::error!(
                        error = %e,
                        "Failed to add access token to blocklist — fail closed",
                    );
                    AppError::internal("Cannot complete logout (token blocklist unavailable)")
                })?;
        }
    }

    if all_devices {
        let mut queue = app_context.queue.lock().await;
        queue
            .revoke_all_user_tokens(&user_id.to_string())
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to revoke all user tokens — fail closed");
                AppError::internal("Cannot complete logout (refresh token revoke failed)")
            })?;
        drop(queue);

        tracing::info!(
            user_hash = %app_context.config.logging.redactor.id(&user_id.to_string()),
            "Logged out from all devices"
        );
    } else {
        // Single-device sign-out. For a *secondary* (linked) device this also
        // unregisters it (Signal-like) so it stops appearing in ListDevices and
        // can no longer authenticate — the fix for "logout leaves a ghost".
        // The user's *primary* device is never deactivated here: it owns the
        // account (passwordless identity), so deactivating it would look like
        // account loss.
        // Session revoke for secondary devices is fail-closed (see helper).
        deactivate_secondary_device_on_logout(&app_context, &user_id, device_id).await?;

        tracing::info!(
            user_hash = %app_context.config.logging.redactor.id(&user_id.to_string()),
            "Single-device logout processed"
        );
    }

    Ok(())
}

/// Whether `caller` may take `target` out of its account: itself, always; another device, only
/// from the account's primary device (Signal `DeviceController.removeDevice`: a linked device
/// removes only itself). A token that names no device names no primary either. The primary itself
/// is refused later, by `deactivate_device_unless_primary`, whoever asks.
/// construct-docs `decisions/access-renews-by-device-signature.md` п. 5.
pub fn may_remove_device(caller: Option<&str>, target: &str, primary: Option<&str>) -> bool {
    match caller {
        Some(caller) => caller == target || Some(caller) == primary,
        None => false,
    }
}

/// What `deactivate_device_unless_primary` did, so each caller can report it in its
/// own terms without re-deriving the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceDeactivation {
    /// The device was active and is now unregistered; its tokens are revoked.
    Deactivated,
    /// Refused: this is the account-owning primary device. Nothing was changed.
    RefusedPrimary,
    /// Nothing to do — no such device, or it was already inactive.
    AlreadyInactive,
    /// No user row for `user_id`. Nothing was changed.
    NoSuchUser,
}

/// Deactivate `device_id` of `user_id`, **refusing the account-owning primary device**,
/// and revoke everything that device could still authenticate with.
///
/// ## Why this is one function
///
/// Deactivating a device is irreversible. `authenticate_device_core` rejects an inactive
/// device with `"Device is inactive"`, and there is no path anywhere in this workspace that
/// sets `is_active` back to TRUE — the single `UPDATE devices SET is_active` sets it FALSE.
/// The key service filters `is_active = true` on every query, so an account whose primary
/// device is deactivated also stops serving prekey bundles: no peer can start a session with
/// it, and it cannot log in to fix that. Short of an account recovery (which requires a
/// recovery key set up beforehand), that account is gone.
///
/// That is why `logout` has always refused it. `RevokeDevice` called
/// `construct_db::deactivate_device` directly and did not, so the same irreversible operation
/// had a guarded path and an unguarded one — and the unguarded one is reachable from the
/// shipped Devices screen, which offers "revoke" on every row that is not the *current*
/// device. `DeviceInfo` carries `is_current` and no `is_primary`, so from a linked desktop the
/// account-owning phone is an ordinary revocable row and the client cannot even warn.
///
/// The rule now lives with the operation rather than beside it: there is no way to reach the
/// deactivation without passing the check. Callers map the outcome to their own contract —
/// `logout` treats `RefusedPrimary` as success (the token is revoked, the registration stays),
/// `RevokeDevice` answers `FAILED_PRECONDITION`.
///
/// Redis revocation failures fail closed: reporting success would tell the caller a device can
/// no longer authenticate when it still can.
pub async fn deactivate_device_unless_primary(
    app_context: &Arc<AppContext>,
    user_id: &Uuid,
    device_id: &str,
    op: &'static str,
) -> Result<DeviceDeactivation, AppError> {
    let user = match construct_db::get_user_by_id(&app_context.db_pool, user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return Ok(DeviceDeactivation::NoSuchUser),
        Err(e) => {
            tracing::error!(error = %e, op, "device deactivate: failed to load user");
            return Err(AppError::internal(
                "Cannot complete request (user lookup failed)",
            ));
        }
    };

    if user.primary_device_id.as_deref() == Some(device_id) {
        tracing::info!(
            user_hash = %app_context.config.logging.redactor.id(&user_id.to_string()),
            op,
            "primary device — keeping registration (tokens only)"
        );
        return Ok(DeviceDeactivation::RefusedPrimary);
    }

    let deactivated = remove_from_directory(app_context, user_id, device_id, op).await?;

    // Before the early return: when the marker failed on the first attempt the row is already
    // inactive, and a retry that skipped it would leave messaging accepting the device.
    let mut queue = app_context.queue.lock().await;
    queue
        .mark_device_revoked(device_id, revoked_marker_ttl_secs(app_context))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, op, "device deactivate: failed to mark device revoked");
            AppError::internal("Cannot complete request (device revoke marker failed)")
        })?;

    if !deactivated {
        return Ok(DeviceDeactivation::AlreadyInactive);
    }

    // Session set is user-scoped; still clear residual keys for this user.
    if let Err(e) = queue.revoke_all_sessions(&user_id.to_string()).await {
        tracing::error!(error = %e, op, "device deactivate: failed to revoke user sessions");
        return Err(AppError::internal(
            "Cannot complete request (session revoke failed)",
        ));
    }

    tracing::info!(device_hash = %construct_config::log_id(device_id), op, "device unregistered");
    Ok(DeviceDeactivation::Deactivated)
}

// The SQL transaction ends before the separate, retryable revocation marker.
async fn remove_from_directory(
    app_context: &AppContext,
    user_id: &Uuid,
    device_id: &str,
    op: &'static str,
) -> Result<bool, AppError> {
    let mut tx = membership_change(app_context, user_id)
        .await
        .map_err(|_| AppError::internal("Cannot invalidate delivery route"))?;
    let deactivated = construct_db::deactivate_device(&mut tx, user_id, device_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, op, "device deactivate: failed");
            AppError::internal("Cannot complete request (device deactivation failed)")
        })?;

    tx.commit()
        .await
        .map_err(|_| AppError::internal("Cannot commit device deactivation"))?;
    Ok(deactivated)
}

fn access_token_ttl_secs(app_context: &AppContext) -> i64 {
    (app_context.config.access_token_ttl_hours * construct_config::SECONDS_PER_HOUR).max(1)
}

/// How long a device's revoked marker must live: past the expiry of every access token signed for
/// it. Messaging knows a removed device by this marker alone. Since 2026-12-01 only an access
/// token is accepted anywhere (`verify_access`), so a refresh token signed before does not count.
fn revoked_marker_ttl_secs(app_context: &AppContext) -> i64 {
    marker_outliving(access_token_ttl_secs(app_context))
}

/// The hour is for a sign-in that read the device as active before it was removed and signs
/// after the marker is set: its token expires later than the marker would have.
fn marker_outliving(access_secs: i64) -> i64 {
    access_secs.max(0) + construct_config::SECONDS_PER_HOUR
}

/// Mark an account's devices revoked, for messaging, which reads the marker and not the row. For
/// recovery, which takes them out of service in bulk. Until 2026-11-06 it did not, so a recovered
/// account's old devices went on reading the mailbox.
pub async fn mark_account_devices_revoked(
    app_context: &AppContext,
    devices: &[String],
) -> Result<(), AppError> {
    mark_devices_revoked(app_context, devices, revoked_marker_ttl_secs(app_context)).await
}

/// Mark the devices of an account that has just been deleted. The marker names a device, and
/// the privacy policy promises deletion within a day, so it lives only as long as an access
/// token. After the deletion, never before: a deletion that failed would leave a live device
/// out of messaging, or cut short the marker of one removed earlier.
pub async fn mark_deleted_account_devices_revoked(
    app_context: &AppContext,
    devices: &[String],
) -> Result<(), AppError> {
    mark_devices_revoked(app_context, devices, access_token_ttl_secs(app_context)).await
}

async fn mark_devices_revoked(
    app_context: &AppContext,
    devices: &[String],
    ttl: i64,
) -> Result<(), AppError> {
    let mut queue = app_context.queue.lock().await;
    for device_id in devices {
        queue
            .mark_device_revoked(device_id, ttl)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to mark device revoked");
                AppError::internal("Cannot complete request (device revoke marker failed)")
            })?;
    }
    Ok(())
}

/// Deactivate the requesting device on single-device logout, unless it is the
/// user's primary device.
async fn deactivate_secondary_device_on_logout(
    app_context: &Arc<AppContext>,
    user_id: &Uuid,
    device_id: Option<&str>,
) -> Result<(), AppError> {
    let Some(device_id) = device_id.filter(|d| !d.is_empty()) else {
        // No device_id in the token (older clients) — nothing to unregister.
        return Ok(());
    };
    // Every outcome is success for a sign-out: the token is revoked either way, and refusing
    // to unregister the primary device is the intended answer, not a failure.
    deactivate_device_unless_primary(app_context, user_id, device_id, "logout").await?;
    Ok(())
}

#[cfg(test)]
mod deactivation_guard_tests {
    use std::path::{Path, PathBuf};

    fn workspace_root() -> PathBuf {
        // crates/construct-auth-service → workspace root
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("crate lives two levels below the workspace root")
            .to_path_buf()
    }

    /// Every `.rs` file under the workspace's own source trees. `target/` and vendored
    /// third-party code are excluded — they are not ours and would make the scan meaningless.
    fn workspace_sources() -> Vec<(PathBuf, String)> {
        let root = workspace_root();
        let trees = [
            "crates",
            "identity-service",
            "messaging-service",
            "key-service",
            "media-service",
            "group-service",
            "signaling-service",
            "veil-service",
            "gateway",
            "shared/src",
            "shared/tests",
        ];
        let mut out = Vec::new();
        for tree in trees {
            let dir = root.join(tree);
            if !dir.exists() {
                continue;
            }
            collect(&dir, &mut out);
        }
        assert!(
            out.len() > 50,
            "scanned only {} source files — the tree layout moved and this detector is reading \
             nothing, which is worse than not having it",
            out.len()
        );
        out
    }

    fn collect(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if matches!(name, "target" | "third_party" | ".git") {
                    continue;
                }
                collect(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                out.push((path, text));
            }
        }
    }

    /// Inventory the SQL and its entry points. The RPC tests exercise their
    /// effects. A writer added in another file must also join that coverage.
    #[test]
    fn membership_writers_are_known_to_the_route_cache() {
        let root = workspace_root();
        let mut writers = Vec::new();
        for (path, text) in workspace_sources() {
            let path = path.strip_prefix(&root).unwrap().to_string_lossy();
            if !path.contains("/src/") || path.contains("test") {
                continue;
            }
            // Rustfmt keeps the closing brace of a top-level test module at column zero.
            let mut chunks = text.split("#[cfg(test)]\nmod ");
            let mut production = chunks.next().unwrap().to_owned();
            for chunk in chunks {
                if let Some((_, rest)) = chunk.split_once("\n}") {
                    production.push_str(rest);
                }
            }
            let code = production
                .lines()
                .map(|line| line.split("//").next().unwrap())
                .flat_map(str::split_whitespace)
                .collect::<String>()
                .to_ascii_lowercase();
            let writes = [
                "insertintodevices(",
                "updatedevicessetis_active=",
                "deletefromdeviceswhere",
                "deletefromuserswhere",
                "create_device_in(",
                "create_device(",
                "delete_user_account_in(",
                "delete_user_account(",
                "take_account(",
                "deactivate_device(",
                "link_device(",
            ];
            let count: usize = writes
                .iter()
                .map(|pattern| code.matches(pattern).count())
                .sum();
            let invalidations = code.matches("membership_change(").count()
                + code.matches("invalidate_route(").count();
            if count + invalidations > 0 {
                writers.push((path.into_owned(), count, invalidations));
            }
        }
        writers.sort();
        assert_eq!(
            writers,
            [
                ("crates/construct-auth-service/src/core.rs", 1, 3),
                ("crates/construct-db/src/devices.rs", 5, 0),
                ("crates/construct-db/src/users.rs", 6, 0),
                ("crates/construct-queue/src/lib.rs", 0, 1),
                ("identity-service/src/auth_rpc.rs", 2, 1),
                ("identity-service/src/device_link_rpc.rs", 1, 0),
                ("identity-service/src/recovery.rs", 3, 0),
                ("identity-service/src/service.rs", 2, 1),
                ("identity-service/src/user_rpc.rs", 1, 1),
            ]
            .map(|(path, writes, invalidations)| (
                path.to_owned(),
                writes,
                invalidations
            ))
        );
    }

    /// **The defect, stated as a test.**
    ///
    /// Deactivating a device is irreversible and, for the account-owning primary device,
    /// unrecoverable. `logout` refused it; `RevokeDevice` called `deactivate_device` directly and
    /// did not, so the same operation had a guarded path and an unguarded one — and the unguarded
    /// one is reachable from the shipped Devices screen.
    ///
    /// The fix is that there is now exactly one caller. This asserts that, because a second one
    /// would not fail anywhere else: it compiles, it runs, and it takes an account with it.
    #[test]
    fn deactivate_device_has_exactly_one_caller() {
        const DEFINITION: &str = "construct-db/src/devices.rs";
        let sources = workspace_sources();
        let defined_where_named = sources.iter().any(|(path, text)| {
            path.ends_with(DEFINITION) && text.contains("pub async fn deactivate_device(")
        });
        assert!(
            defined_where_named,
            "`deactivate_device` is no longer defined in {DEFINITION} — name the file it moved to, \
             or this check excludes the wrong one"
        );
        let callers: Vec<String> = sources
            .into_iter()
            .filter(|(path, text)| {
                // The definition itself, and this file.
                !path.ends_with(DEFINITION)
                    && !path.ends_with("construct-auth-service/src/core.rs")
                    && text.contains("deactivate_device(")
            })
            .map(|(path, _)| path.display().to_string())
            .collect();

        assert!(
            callers.is_empty(),
            "`construct_db::deactivate_device` must be reached only through \
             `deactivate_device_unless_primary`, which holds the rule about which devices may be \
             deactivated at all. New caller(s): {callers:?}"
        );
    }

    /// A token read without its kind grants nothing only while nothing but the refusal in
    /// `RefreshToken` reads it so. Anything that grants access calls `verify_access`.
    #[test]
    fn a_token_of_any_kind_is_read_only_by_the_refresh_refusal() {
        let readers: Vec<String> = workspace_sources()
            .into_iter()
            .filter(|(path, text)| {
                // The definition, its unit tests, and `refuse_refresh` in this file.
                !path.ends_with("construct-auth/src/lib.rs")
                    && !path.ends_with("construct-auth/src/auth_tests.rs")
                    && !path.ends_with("construct-auth-service/src/core.rs")
                    && text.contains("verify_signed_of_any_kind(")
            })
            .map(|(path, _)| path.display().to_string())
            .collect();
        let here = include_str!("core.rs")
            .matches(concat!(".verify_signed_", "of_any_kind("))
            .count();
        assert!(
            readers.is_empty(),
            "new reader(s) of a token of any kind: {readers:?}"
        );
        assert_eq!(here, 1, "only `refuse_refresh` reads a token of any kind");
    }

    /// The guard's premise: deactivation is one-way. If a reactivation path is ever added, the
    /// reason for refusing to deactivate the primary device weakens and the refusal should be
    /// revisited deliberately — not left standing because nobody noticed the ground moved.
    #[test]
    fn nothing_sets_a_device_active_again() {
        let offenders: Vec<String> = workspace_sources()
            .into_iter()
            .filter(|(path, text)| {
                !path.ends_with("construct-auth-service/src/core.rs")
                    && (text.contains("is_active = TRUE WHERE")
                        || text.contains("is_active = true WHERE")
                        || text.contains("SET is_active = TRUE")
                        || text.contains("SET is_active = true"))
            })
            .map(|(path, _)| path.display().to_string())
            .collect();

        assert!(
            offenders.is_empty(),
            "a device can now be reactivated ({offenders:?}). `deactivate_device_unless_primary` \
             refuses the primary device because deactivation is unrecoverable — re-read that \
             rationale before deleting this test"
        );
    }
}

#[cfg(test)]
mod may_remove_device_tests {
    use super::may_remove_device;

    #[test]
    fn a_device_removes_itself() {
        assert!(may_remove_device(Some("linked"), "linked", Some("primary")));
    }

    #[test]
    fn the_primary_removes_another_device() {
        assert!(may_remove_device(
            Some("primary"),
            "linked",
            Some("primary")
        ));
    }

    #[test]
    fn a_linked_device_does_not_remove_another() {
        assert!(!may_remove_device(Some("linked"), "other", Some("primary")));
        assert!(!may_remove_device(
            Some("linked"),
            "primary",
            Some("primary")
        ));
        assert!(!may_remove_device(Some("linked"), "other", None));
        assert!(!may_remove_device(None, "other", Some("primary")));
    }
}

#[cfg(test)]
mod marker_ttl_tests {
    use super::marker_outliving;

    #[test]
    fn the_marker_outlives_an_access_token_by_an_hour() {
        assert_eq!(marker_outliving(86_400), 90_000);
        assert_eq!(marker_outliving(-5), 3_600);
    }
}

#[cfg(test)]
mod refresh_refusal_tests {
    use super::refresh_refusal;
    use construct_error::DeviceRefusal;

    #[test]
    fn an_active_device_refreshes() {
        assert_eq!(refresh_refusal(Some(true)), None);
    }

    /// Mutation: let an inactive device through — a removed device lives forever again.
    #[test]
    fn a_removed_device_is_refused_as_removed() {
        assert_eq!(refresh_refusal(Some(false)), Some(DeviceRefusal::Removed));
    }

    #[test]
    fn an_unknown_device_is_refused() {
        assert_eq!(refresh_refusal(None), Some(DeviceRefusal::NotFound));
    }
}
