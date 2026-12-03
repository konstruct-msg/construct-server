//! Mutual-contact edges, keyed by HMAC so the table names no account.

use anyhow::{Context, Result};
use construct_crypto::hmac_sha256;
use uuid::Uuid;

use crate::DbPool;

/// Canonical HMAC key for `contact_links` rows: HMAC over the **lowercase hyphenated
/// string** form of the user id (matches what a `String` user id hashes to in
/// signaling-service). Every writer AND reader of `contact_links` must derive keys
/// through this helper — hashing `Uuid::as_bytes()` (raw 16 bytes) instead silently
/// breaks the mutual-contacts check ("Calls allowed only for mutual contacts").
/// Note: `contact_requests` rows intentionally use raw `Uuid::as_bytes()` — the two
/// tables have different conventions.
pub fn contact_link_hmac(secret: &[u8], user_id: &Uuid) -> [u8; 32] {
    hmac_sha256(secret, user_id.to_string().as_bytes())
}

/// Insert directional contact link `user_hmac -> peer_hmac`.
pub async fn add_contact_link(pool: &DbPool, user_hmac: &[u8], peer_hmac: &[u8]) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO contact_links (user_hmac, peer_hmac)
        VALUES ($1, $2)
        ON CONFLICT (user_hmac, peer_hmac) DO NOTHING
        "#,
    )
    .bind(user_hmac)
    .bind(peer_hmac)
    .execute(pool)
    .await
    .context("Failed to insert contact link")?;
    Ok(())
}

/// Check if two users are mutual contacts (both directional links exist).
pub async fn are_mutual_contacts(pool: &DbPool, a_hmac: &[u8], b_hmac: &[u8]) -> Result<bool> {
    let ok: bool = sqlx::query_scalar(
        r#"
        SELECT
          EXISTS(SELECT 1 FROM contact_links WHERE user_hmac = $1 AND peer_hmac = $2)
          AND
          EXISTS(SELECT 1 FROM contact_links WHERE user_hmac = $2 AND peer_hmac = $1)
        "#,
    )
    .bind(a_hmac)
    .bind(b_hmac)
    .fetch_one(pool)
    .await
    .context("Failed to check mutual contacts")?;
    Ok(ok)
}
