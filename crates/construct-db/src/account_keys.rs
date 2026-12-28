//! An account's key and the signatures between it and the account's devices (migration 083).
//!
//! Rows only: what is accepted is decided in identity-service `account_key`, inside the transaction
//! [`lock_account`] opens.

use anyhow::{Context, Result};
use sqlx::PgConnection;
use uuid::Uuid;

/// The key an account has now.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AccountKey {
    pub generation: i32,
    pub public_key: Vec<u8>,
    /// The recovery phrase over it.
    pub root_signature: Option<Vec<u8>>,
}

/// What an account key signs of a device, and what checks the device's own signature.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeviceToSign {
    pub device_id: String,
    pub identity_public: Vec<u8>,
    pub verifying_key: Vec<u8>,
    /// `None` for a device that has not uploaded one; it can neither be signed nor sign.
    pub hybrid_identity_key: Option<Vec<u8>>,
}

/// Hold the account's row until the transaction ends. Whatever changes the account's key or its set
/// of devices takes it first, so that no two of them see the same state. False: no such account.
pub async fn lock_account(conn: &mut PgConnection, user_id: &Uuid) -> Result<bool> {
    let held: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(conn)
        .await
        .context("Failed to lock the account")?;
    Ok(held.is_some())
}

pub async fn account_key(conn: &mut PgConnection, user_id: &Uuid) -> Result<Option<AccountKey>> {
    sqlx::query_as(
        "SELECT generation, public_key, root_signature FROM account_keys WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(conn)
    .await
    .context("Failed to read the account key")
}

pub async fn active_devices_to_sign(
    conn: &mut PgConnection,
    user_id: &Uuid,
) -> Result<Vec<DeviceToSign>> {
    sqlx::query_as(
        "SELECT device_id, identity_public, verifying_key, hybrid_identity_key \
         FROM devices WHERE user_id = $1 AND is_active",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await
    .context("Failed to read the account's devices")
}

/// The account's key from now on. Nothing said about the one before it holds for this one.
pub async fn put_account_key(
    conn: &mut PgConnection,
    user_id: &Uuid,
    key: &AccountKey,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO account_keys (user_id, generation, public_key, root_signature) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (user_id) DO UPDATE SET generation = EXCLUDED.generation, \
             public_key = EXCLUDED.public_key, root_signature = EXCLUDED.root_signature",
    )
    .bind(user_id)
    .bind(key.generation)
    .bind(&key.public_key)
    .bind(&key.root_signature)
    .execute(&mut *conn)
    .await
    .context("Failed to store the account key")?;
    sqlx::query(
        "UPDATE devices SET signed_by_account = NULL, signs_account = NULL \
         WHERE user_id = $1 AND (signed_by_account IS NOT NULL OR signs_account IS NOT NULL)",
    )
    .bind(user_id)
    .execute(conn)
    .await
    .context("Failed to clear the signatures of the key before")?;
    Ok(())
}

/// The phrase over the key the account has.
pub async fn set_account_key_root(
    conn: &mut PgConnection,
    user_id: &Uuid,
    signature: &[u8],
) -> Result<()> {
    sqlx::query("UPDATE account_keys SET root_signature = $2 WHERE user_id = $1")
        .bind(user_id)
        .bind(signature)
        .execute(conn)
        .await
        .context("Failed to store the phrase's signature")?;
    Ok(())
}

/// The account key over a device.
pub async fn set_signed_by_account(
    conn: &mut PgConnection,
    device_id: &str,
    signature: &[u8],
) -> Result<()> {
    sqlx::query("UPDATE devices SET signed_by_account = $2 WHERE device_id = $1")
        .bind(device_id)
        .bind(signature)
        .execute(conn)
        .await
        .context("Failed to store the account's signature over a device")?;
    Ok(())
}

/// A device over the account key.
pub async fn set_signs_account(
    conn: &mut PgConnection,
    device_id: &str,
    signature: &[u8],
) -> Result<()> {
    sqlx::query("UPDATE devices SET signs_account = $2 WHERE device_id = $1")
        .bind(device_id)
        .bind(signature)
        .execute(conn)
        .await
        .context("Failed to store a device's signature over the account key")?;
    Ok(())
}

/// Take every device of the account out of service but those in `staying`, the primary one too: the
/// account is then `heir`'s if its primary device was among them. Returns those taken off.
///
/// The one other way past the rule of `deactivate_device_unless_primary` beside a recovery, and
/// like it for whoever has the phrase.
pub async fn keep_only_devices(
    conn: &mut PgConnection,
    user_id: &Uuid,
    staying: &[&str],
    heir: &str,
) -> Result<Vec<String>> {
    let removed = sqlx::query_scalar(
        "UPDATE devices SET is_active = FALSE \
         WHERE user_id = $1 AND is_active AND device_id <> ALL($2) RETURNING device_id",
    )
    .bind(user_id)
    .bind(staying)
    .fetch_all(&mut *conn)
    .await
    .context("Failed to take the other devices off")?;
    sqlx::query(
        "UPDATE users SET primary_device_id = $3 \
         WHERE id = $1 AND (primary_device_id IS NULL OR primary_device_id <> ALL($2))",
    )
    .bind(user_id)
    .bind(staying)
    .bind(heir)
    .execute(conn)
    .await
    .context("Failed to name the primary device")?;
    Ok(removed)
}
