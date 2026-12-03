//! One-time invite tokens.

use anyhow::Result;
use uuid::Uuid;

use crate::DbPool;

/// Atomically burn a JTI in the used_invites table (anti-replay for dynamic invites).
/// Returns true if the JTI was inserted (first use), false if already present (replay).
pub async fn burn_used_invite(
    pool: &DbPool,
    jti: &Uuid,
    user_id: &Uuid,
    device_id: Option<&str>,
    ttl_seconds: i64,
) -> Result<bool> {
    let result = sqlx::query(
        r#"
        INSERT INTO used_invites (jti, user_id, device_id, expires_at)
        VALUES ($1, $2, $3, NOW() + $4 * INTERVAL '1 second')
        ON CONFLICT (jti) DO NOTHING
        RETURNING jti
        "#,
    )
    .bind(jti)
    .bind(user_id)
    .bind(device_id)
    .bind(ttl_seconds)
    .fetch_optional(pool)
    .await?;

    Ok(result.is_some())
}
