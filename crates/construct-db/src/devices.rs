//! Devices: registration, keys, sealed metadata, certificates and deactivation.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::DbPool;
use crate::users::User;

/// Device record from database (Privacy-First Design)
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Device {
    pub device_id: String,
    pub server_hostname: String,
    pub user_id: Option<Uuid>,
    pub verifying_key: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub signed_prekey_public: Vec<u8>,
    /// Ed25519 signature of (prologue || signed_prekey_public), 64 bytes
    /// May be None for legacy devices that haven't re-uploaded their keys
    pub signed_prekey_signature: Option<Vec<u8>>,
    pub crypto_suites: serde_json::Value, // JSONB array
    pub registered_at: DateTime<Utc>,     // Needed for warmup logic
    pub is_active: bool,
    /// Client-declared support for SuiteID::PQ_RATCHET (sparse continuous PQ ratchet).
    pub supports_pq_ratchet: bool,
    /// The device's own name and platform, encrypted by that device under a key this
    /// server does not hold. Opaque: stored, returned to the owning account, never parsed.
    pub sealed_metadata: Option<Vec<u8>>,
}

/// `CreateDeviceData::crypto_suites` for one suite. The name comes from the client, so it is
/// encoded and never spliced: a quote in it used to close the string and add suites of its own.
pub fn crypto_suites_json(suite: &str) -> String {
    serde_json::json!([suite]).to_string()
}

/// Data for creating a new device
#[derive(Debug, Clone)]
pub struct CreateDeviceData {
    pub device_id: String,
    pub server_hostname: String,
    pub verifying_key: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub signed_prekey_public: Vec<u8>,
    /// Ed25519 signature of (prologue || signed_prekey_public), 64 bytes
    /// Required for X3DH session initialization
    pub signed_prekey_signature: Vec<u8>,
    pub crypto_suites: String, // JSONB string like '["Curve25519+Ed25519"]'
    /// Client-declared support for SuiteID::PQ_RATCHET (continuous sparse PQ ratchet).
    pub supports_pq_ratchet: bool,
}

/// Create a new device (device registration)
///
/// # Arguments
/// * `pool` - Database pool
/// * `data` - Device creation data
/// * `user_id` - Optional user_id to link (None for first device registration)
///
/// # Returns
/// The created device record
pub async fn create_device(
    pool: &DbPool,
    data: CreateDeviceData,
    user_id: Option<Uuid>,
) -> Result<Device> {
    insert_device_impl(pool, data, user_id).await
}

/// `create_device` as one step of the caller's transaction.
pub async fn create_device_in(
    conn: &mut sqlx::PgConnection,
    data: CreateDeviceData,
    user_id: Option<Uuid>,
) -> Result<Device> {
    insert_device_impl(conn, data, user_id).await
}

/// Add a device to the account of `by`, the device that lets it in. `None`, and nothing is written,
/// when `by` is no longer an active device of that account.
///
/// Asked under the account's row, which whatever takes devices off in bulk holds too, and under
/// `by`'s own: the device a phone lets in cannot slip past the removal of the phone.
pub async fn add_device_let_in_by(
    pool: &DbPool,
    data: CreateDeviceData,
    user_id: &Uuid,
    by: &str,
) -> Result<Option<Device>> {
    let mut tx = pool.begin().await?;
    if !crate::lock_account(&mut tx, user_id).await? {
        return Ok(None);
    }
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT is_active FROM devices WHERE device_id = $1 AND user_id = $2 FOR SHARE",
    )
    .bind(by)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to read the device that lets another in")?;
    if active != Some(true) {
        return Ok(None);
    }
    let device = create_device_in(&mut tx, data, Some(*user_id)).await?;
    tx.commit().await?;
    Ok(Some(device))
}

/// What the caller is told when a new device was refused because its id or its identity key
/// already belongs to one.
pub fn device_conflict(e: &anyhow::Error) -> Option<&'static str> {
    // `insert_device_impl` names this one itself.
    if e.to_string().contains("IDENTITY_KEY_CONFLICT") {
        return Some("Identity key already registered by another device");
    }
    let sqlx::Error::Database(db_err) = e.downcast_ref::<sqlx::Error>()? else {
        return None;
    };
    (db_err.is_unique_violation() && db_err.constraint() == Some("devices_pkey"))
        .then_some("Device already exists")
}

/// Internal implementation for inserting a device (supports transactions)
async fn insert_device_impl<'a, E>(
    executor: E,
    data: CreateDeviceData,
    user_id: Option<Uuid>,
) -> Result<Device>
where
    E: sqlx::Executor<'a, Database = sqlx::Postgres>,
{
    let device = sqlx::query_as::<_, Device>(
        r#"
        INSERT INTO devices (
            device_id,
            server_hostname,
            user_id,
            verifying_key,
            identity_public,
            signed_prekey_public,
            signed_prekey_signature,
            crypto_suites,
            registered_at,
            is_active,
            supports_pq_ratchet
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, NOW(), TRUE, $9)
        RETURNING device_id, server_hostname, user_id, verifying_key,
                  identity_public, signed_prekey_public, signed_prekey_signature,
                  crypto_suites, registered_at, is_active, supports_pq_ratchet,
                  sealed_metadata
        "#,
    )
    .bind(&data.device_id)
    .bind(&data.server_hostname)
    .bind(user_id)
    .bind(&data.verifying_key)
    .bind(&data.identity_public)
    .bind(&data.signed_prekey_public)
    .bind(&data.signed_prekey_signature)
    .bind(&data.crypto_suites)
    .bind(data.supports_pq_ratchet)
    .fetch_one(executor)
    .await
    .map_err(|e| {
        // Detect UNIQUE constraint violation on identity_public: provides a clear error
        // instead of an opaque "Failed to create device" internal error.
        if let sqlx::Error::Database(ref db_err) = e
            && db_err.code().as_deref() == Some("23505")
            && db_err
                .constraint()
                .is_some_and(|c| c.contains("identity_public"))
        {
            return anyhow::anyhow!(
                "IDENTITY_KEY_CONFLICT: identity key already registered by another device"
            );
        }
        tracing::error!(
            error = %e,
            crypto_suites = %data.crypto_suites,
            "Failed to create device in database"
        );
        anyhow::Error::new(e).context("Failed to create device")
    })?;

    Ok(device)
}

/// Get device by device_id
pub async fn get_device_by_id(pool: &DbPool, device_id: &str) -> Result<Option<Device>> {
    let device = sqlx::query_as::<_, Device>(
        "SELECT device_id, server_hostname, user_id, verifying_key, identity_public,
                signed_prekey_public, signed_prekey_signature, crypto_suites, registered_at,
                is_active, supports_pq_ratchet, sealed_metadata
         FROM devices WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(
            error = %e,
            "Database error while fetching device by ID"
        );

        match &e {
            sqlx::Error::ColumnDecode { index, source } => {
                anyhow::anyhow!(
                    "Column decode error at index {}: {}. Check Device struct matches database schema.",
                    index, source
                )
            }
            _ => anyhow::anyhow!("Failed to fetch device: {}", e)
        }
    })?;

    Ok(device)
}

/// Get all devices for a user
pub async fn get_devices_by_user_id(pool: &DbPool, user_id: &Uuid) -> Result<Vec<Device>> {
    let devices = sqlx::query_as::<_, Device>(
        "SELECT device_id, server_hostname, user_id, verifying_key, identity_public,
                signed_prekey_public, signed_prekey_signature, crypto_suites, registered_at,
                is_active, supports_pq_ratchet, sealed_metadata
         FROM devices WHERE user_id = $1 AND is_active = TRUE ORDER BY registered_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(
            error = %e,
            "Database error while fetching user devices"
        );
        anyhow::anyhow!("Failed to fetch devices for user: {}", e)
    })?;

    Ok(devices)
}

/// The routing set of one account: the ids of its active devices, and nothing else.
///
/// A send addresses mailboxes; it never reads a device's identity key, prekey, signature or
/// sealed metadata. [`get_devices_by_user_id`] returns all of that, decoded into `Vec<u8>` fields,
/// on the path of every message — kilobytes per device for one column's worth of information. This
/// is the same `WHERE` and the same order without the payload, for the callers that only ask
/// "which mailboxes".
///
/// An account with no active devices answers an empty list, exactly as the full-row read does.
pub async fn get_active_device_ids(pool: &DbPool, user_id: &Uuid) -> Result<Vec<String>> {
    sqlx::query_scalar::<_, String>(
        "SELECT device_id FROM devices WHERE user_id = $1 AND is_active = TRUE \
         ORDER BY registered_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(
            error = %e,
            "Database error while fetching user device ids"
        );
        anyhow::anyhow!("Failed to fetch the device ids of a user: {}", e)
    })
}

/// Create user + first device in a single transaction (atomic)
///
/// This ensures that:
/// 1. User is created with generated UUID
/// 2. Device is linked to new user_id
/// 3. users.primary_device_id points to first device
/// 4. All happens atomically (rollback on failure)
///
/// # Arguments
/// * `pool` - Database pool
/// * `username` - Optional username (NULL = maximum privacy)
/// * `device_data` - Device creation data
/// * `identity_public_key` - Optional identity public key bytes (32 for Ed25519, key_type defaults to 1)
/// * `route_id` - Optional route_id (64 hex chars). Should be provided when identity_public_key is set.
///
/// # Returns
/// Tuple of (User, Device)
///
/// The account's address (`identity_public_key`, `route_id`) is not set here: it is the recovery
/// key's, written when recovery is set up (`account_address_columns` below). A key the client
/// chose at registration was accepted until 2026-09-28 and never sent by any client.
pub async fn create_user_with_first_device(
    pool: &DbPool,
    username_hash: Option<&[u8]>,
    device_data: CreateDeviceData,
) -> Result<(User, Device)> {
    // Start transaction
    let mut tx = pool.begin().await.context("Failed to begin transaction")?;

    // 1. Create user WITHOUT primary_device_id (to avoid FK constraint violation).
    //    Plaintext username is never stored — only the HMAC hash.
    let user = sqlx::query_as::<_, User>(
        r#"
        INSERT INTO users (id, username_hash, primary_device_id)
        VALUES (gen_random_uuid(), $1, NULL)
        RETURNING id, username_hash, recovery_public_key, identity_public_key, identity_key_type,
                  route_id, last_recovery_at, primary_device_id
        "#,
    )
    .bind(username_hash)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(
            error = %e,
            "Failed to create user in database"
        );
        anyhow::Error::new(e).context("Failed to create user")
    })?;

    // 2. Create device linked to user using shared implementation
    let device = insert_device_impl(&mut *tx, device_data, Some(user.id)).await?;

    // 3. Update user's primary_device_id (now that device exists)
    sqlx::query(
        r#"
        UPDATE users
        SET primary_device_id = $1
        WHERE id = $2
        "#,
    )
    .bind(&device.device_id)
    .bind(user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(
            error = %e,
            "Failed to set primary_device_id"
        );
        anyhow::anyhow!("Failed to set primary_device_id: {}", e)
    })?;

    // Commit transaction
    tx.commit().await.context("Failed to commit transaction")?;

    tracing::info!(
        has_username = username_hash.is_some(),
        "Created user with first device"
    );

    // Return user with updated primary_device_id
    let mut user_with_device_id = user;
    user_with_device_id.primary_device_id = Some(device.device_id.clone());

    Ok((user_with_device_id, device))
}

/// Check if device_id already exists
pub async fn device_exists(pool: &DbPool, device_id: &str) -> Result<bool> {
    let exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM devices WHERE device_id = $1)")
            .bind(device_id)
            .fetch_one(pool)
            .await
            .context("Failed to check device existence")?;

    Ok(exists)
}

/// Maximum accepted size of `devices.sealed_metadata`, matching the CHECK constraint
/// in migration 068.
///
/// The blob holds one sealed copy per active device of the account — the account has no
/// shared key to seal under — so it grows with the device count at roughly 105-165 bytes
/// a copy. 4 KiB is twenty-five to forty copies: past any plausible account, and still
/// small enough that the column cannot become storage for something else.
pub const SEALED_METADATA_MAX_BYTES: usize = 4096;

/// Store a device's client-encrypted name/platform blob.
///
/// The server does not hold the key and never parses the bytes; `data` is written and
/// handed back to the account that owns the row, nothing more. Callers must pass a
/// `device_id` taken from the caller's own verified token — this function does not check
/// ownership, and nothing else stops one device rewriting another's row.
///
/// `None` clears the value. Anything longer than [`SEALED_METADATA_MAX_BYTES`] is
/// rejected here rather than truncated: a truncated ciphertext is a blob that no client
/// can open, stored as though it were fine.
pub async fn set_device_sealed_metadata(
    pool: &DbPool,
    device_id: &str,
    data: Option<&[u8]>,
) -> Result<bool> {
    if let Some(bytes) = data
        && bytes.len() > SEALED_METADATA_MAX_BYTES
    {
        anyhow::bail!(
            "sealed_metadata is {} bytes, over the {} byte limit",
            bytes.len(),
            SEALED_METADATA_MAX_BYTES
        );
    }

    let result = sqlx::query(
        "UPDATE devices SET sealed_metadata = $2 WHERE device_id = $1 AND is_active = TRUE",
    )
    .bind(device_id)
    .bind(data)
    .execute(pool)
    .await
    .context("Failed to store device sealed_metadata")?;

    Ok(result.rows_affected() > 0)
}

/// Exact length of a device certificate, matching the CHECK constraint in migration 074:
/// version (1) ‖ signer id (16) ‖ issued_at (8) ‖ signer hybrid public (1984) ‖ signature (3373).
pub const DEVICE_CERTIFICATE_LEN: usize = 5382;

/// Store the certificate by which `signer_device_id` vouches for `subject_device_id`.
///
/// Written only when both are active devices of one account and are not the same device; the
/// ownership check is in the statement, so it cannot be raced. Returns false when nothing
/// matched. The signature is not verified here — peers do that (migration 074).
pub async fn set_device_certificate(
    pool: &DbPool,
    signer_device_id: &str,
    subject_device_id: &str,
    certificate: &[u8],
) -> Result<bool> {
    if certificate.len() != DEVICE_CERTIFICATE_LEN {
        anyhow::bail!(
            "device certificate is {} bytes, not {}",
            certificate.len(),
            DEVICE_CERTIFICATE_LEN
        );
    }

    let result = sqlx::query(
        r#"
        UPDATE devices AS subject SET device_certificate = $3
        WHERE subject.device_id = $2
          AND subject.is_active = TRUE
          AND subject.device_id <> $1
          AND subject.user_id = (
              SELECT signer.user_id FROM devices AS signer
              WHERE signer.device_id = $1 AND signer.is_active = TRUE
          )
        "#,
    )
    .bind(signer_device_id)
    .bind(subject_device_id)
    .bind(certificate)
    .execute(pool)
    .await
    .context("Failed to store device certificate")?;

    Ok(result.rows_affected() > 0)
}

/// Point an account at the device that owns it.
///
/// Set once at registration (`create_user_with_device`) and again after an account recovery,
/// which deactivates every device and registers a new one. Recovery did not do the second half
/// until 2026-09-01, so a recovered account's `primary_device_id` went on naming the device the
/// recovery had just deactivated. Everything that asks "is this the primary device" then answered
/// **no** for the account's only live device — including the guard that refuses to deactivate it,
/// so signing out of a recovered account unregistered its last device and left the account with
/// none. See `deactivate_device_unless_primary`.
pub async fn set_primary_device<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: &Uuid,
    device_id: &str,
) -> Result<()> {
    sqlx::query("UPDATE users SET primary_device_id = $1 WHERE id = $2")
        .bind(device_id)
        .bind(user_id)
        .execute(executor)
        .await
        .context("Failed to set primary_device_id")?;
    Ok(())
}

/// Whether the device may still act: `None` when it has no row. The authority on a token's device
/// (`decisions/a-token-is-worth-what-its-device-is-worth.md`), read on every authenticated RPC.
pub async fn device_is_active(pool: &DbPool, device_id: &str) -> Result<Option<bool>> {
    sqlx::query_scalar("SELECT is_active FROM devices WHERE device_id = $1")
        .bind(device_id)
        .fetch_optional(pool)
        .await
        .context("Failed to read device state")
}

/// What the server thinks of a device: its own row, and the operator's verdicts.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DeviceStanding {
    pub is_active: bool,
    pub is_flagged: bool,
    /// A ban names one device and covers its account: every device the account has, links or
    /// recovers with. A device taken out of service still carries its ban.
    pub is_banned: bool,
    /// When the ban ends by itself; `None` for one that does not, or for no ban.
    pub ban_expires_at: Option<DateTime<Utc>>,
}

/// `None` = no such device.
pub async fn device_standing(pool: &DbPool, device_id: &str) -> Result<Option<DeviceStanding>> {
    sqlx::query_as(
        "SELECT d.is_active,
                COALESCE((SELECT is_flagged FROM device_flags WHERE device_id = d.device_id), FALSE)
                    AS is_flagged,
                ban.device_id IS NOT NULL AS is_banned,
                ban.ban_expires_at
         FROM devices d
         LEFT JOIN LATERAL (
             SELECT f.device_id, f.ban_expires_at
             FROM devices s JOIN device_flags f ON f.device_id = s.device_id
             WHERE s.user_id = d.user_id
               AND f.is_banned AND (f.ban_expires_at IS NULL OR f.ban_expires_at > NOW())
             ORDER BY f.ban_expires_at DESC NULLS FIRST
             LIMIT 1
         ) ban ON TRUE
         WHERE d.device_id = $1",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
    .context("Failed to read device standing")
}

/// Every device of the account this device belongs to, itself included, active or not.
pub async fn device_ids_of_same_account(pool: &DbPool, device_id: &str) -> Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT s.device_id FROM devices s JOIN devices d ON d.user_id = s.user_id
         WHERE d.device_id = $1",
    )
    .bind(device_id)
    .fetch_all(pool)
    .await
    .context("Failed to read the account's devices")
}

/// Every device of the account, active or not. For marking them revoked: one deactivated earlier
/// may have lost its marker.
pub async fn all_device_ids_of_user<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: &Uuid,
) -> Result<Vec<String>> {
    sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(executor)
        .await
        .context("Failed to list account devices")
}

/// Deactivate a device (soft-delete). Returns true if a row was updated.
///
/// **Irreversible: nothing in this workspace sets `is_active` back to TRUE.** Call it through
/// `construct_auth_service::core::deactivate_device_unless_primary`, which is the only caller and
/// holds the rule about which devices may be deactivated at all.
pub async fn deactivate_device(pool: &DbPool, device_id: &str) -> Result<bool> {
    let result = sqlx::query(
        "UPDATE devices SET is_active = FALSE WHERE device_id = $1 AND is_active = TRUE",
    )
    .bind(device_id)
    .execute(pool)
    .await
    .context("Failed to deactivate device")?;
    Ok(result.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SEALED_METADATA_MAX_BYTES`, the `INVALID_ARGUMENT` in identity-service, and the
    /// CHECK constraint in migration 068 are three copies of one number. Two of them
    /// agreeing is the failure worth catching: a request the service accepts and the
    /// database then refuses surfaces as an opaque 500 on a settings screen, and the
    /// number is far enough from the code that changes it that nothing else would notice.
    #[test]
    fn sealed_metadata_cap_matches_the_migration() {
        let migration = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../shared/migrations/068_device_sealed_metadata.sql"
        ));

        let needle = format!("octet_length(sealed_metadata) <= {SEALED_METADATA_MAX_BYTES}");
        assert!(
            migration.contains(&needle),
            "migration 068 must cap sealed_metadata at {SEALED_METADATA_MAX_BYTES} bytes \
             to match SEALED_METADATA_MAX_BYTES; looked for `{needle}`"
        );
    }
}

#[cfg(test)]
mod device_certificate_tests {
    use super::*;
    use crate::test_db::*;

    async fn device(pool: &DbPool, user_id: Uuid) -> String {
        let bytes32 = || [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat();
        let identity = bytes32();
        let device_id = Uuid::new_v4().simple().to_string();
        create_device(
            pool,
            CreateDeviceData {
                device_id: device_id.clone(),
                server_hostname: "test".to_string(),
                verifying_key: bytes32(),
                identity_public: identity,
                signed_prekey_public: bytes32(),
                signed_prekey_signature: vec![0; 64],
                crypto_suites: "[\"Curve25519+Ed25519\"]".to_string(),
                supports_pq_ratchet: false,
            },
            Some(user_id),
        )
        .await
        .expect("insert device");
        device_id
    }

    async fn stored(pool: &DbPool, device_id: &str) -> Option<Vec<u8>> {
        sqlx::query_scalar("SELECT device_certificate FROM devices WHERE device_id = $1")
            .bind(device_id)
            .fetch_one(pool)
            .await
            .expect("select")
    }

    /// A device vouches only for another active device of its own account. Mutations: drop the
    /// `user_id` subquery, the `<> $1`, or the `is_active` on either side — one assertion
    /// reddens each.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn a_certificate_is_stored_only_within_one_account() {
        let pool = pool().await;
        let (owner, stranger) = (user(&pool).await, user(&pool).await);
        let (old, new) = (device(&pool, owner).await, device(&pool, owner).await);
        let foreign = device(&pool, stranger).await;
        let cert = vec![1u8; DEVICE_CERTIFICATE_LEN];

        assert!(
            set_device_certificate(&pool, &old, &new, &cert)
                .await
                .unwrap()
        );
        assert_eq!(stored(&pool, &new).await, Some(cert.clone()));

        assert!(
            !set_device_certificate(&pool, &old, &foreign, &cert)
                .await
                .unwrap(),
            "vouched for another account's device"
        );
        assert_eq!(stored(&pool, &foreign).await, None);
        assert!(
            !set_device_certificate(&pool, &foreign, &new, &cert)
                .await
                .unwrap(),
            "another account vouched for ours"
        );
        assert!(
            !set_device_certificate(&pool, &old, &old, &cert)
                .await
                .unwrap(),
            "a device vouched for itself"
        );

        let retired = device(&pool, owner).await;
        sqlx::query("UPDATE devices SET is_active = FALSE WHERE device_id = $1")
            .bind(&retired)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !set_device_certificate(&pool, &old, &retired, &cert)
                .await
                .unwrap(),
            "vouched for a deactivated device"
        );

        sqlx::query("UPDATE devices SET is_active = FALSE WHERE device_id = $1")
            .bind(&old)
            .execute(&pool)
            .await
            .unwrap();
        let replacement = vec![2u8; DEVICE_CERTIFICATE_LEN];
        assert!(
            !set_device_certificate(&pool, &old, &new, &replacement)
                .await
                .unwrap(),
            "a deactivated device vouched"
        );
        assert_eq!(stored(&pool, &new).await, Some(cert.clone()));

        assert!(
            set_device_certificate(&pool, &old, &new, &cert[..10])
                .await
                .is_err(),
            "a certificate of the wrong length was accepted"
        );

        for id in [owner, stranger] {
            sqlx::query("DELETE FROM devices WHERE user_id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
}
