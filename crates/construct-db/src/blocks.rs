//! Blocklists.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::DbPool;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BlockedUser {
    pub user_id: Uuid,
    pub blocked_at: DateTime<Utc>,
    pub reason: Option<String>,
}

/// Add or update a user in caller's blocklist.
pub async fn block_user(
    pool: &DbPool,
    blocker_user_id: &Uuid,
    blocked_user_id: &Uuid,
    reason: Option<&str>,
) -> Result<DateTime<Utc>> {
    let blocked_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        r#"
        INSERT INTO user_blocks (blocker_user_id, blocked_user_id, reason)
        VALUES ($1, $2, $3)
        ON CONFLICT (blocker_user_id, blocked_user_id)
        DO UPDATE SET reason = EXCLUDED.reason, blocked_at = NOW()
        RETURNING blocked_at
        "#,
    )
    .bind(blocker_user_id)
    .bind(blocked_user_id)
    .bind(reason)
    .fetch_one(pool)
    .await
    .context("Failed to block user")?;

    Ok(blocked_at)
}

/// Remove a user from caller's blocklist.
pub async fn unblock_user(
    pool: &DbPool,
    blocker_user_id: &Uuid,
    blocked_user_id: &Uuid,
) -> Result<bool> {
    let result = sqlx::query(
        r#"
        DELETE FROM user_blocks
        WHERE blocker_user_id = $1 AND blocked_user_id = $2
        "#,
    )
    .bind(blocker_user_id)
    .bind(blocked_user_id)
    .execute(pool)
    .await
    .context("Failed to unblock user")?;

    Ok(result.rows_affected() > 0)
}

/// List blocked users for caller.
pub async fn get_blocked_users(pool: &DbPool, blocker_user_id: &Uuid) -> Result<Vec<BlockedUser>> {
    let rows = sqlx::query_as::<_, BlockedUser>(
        r#"
        SELECT
            ub.blocked_user_id AS user_id,
            ub.blocked_at,
            ub.reason
        FROM user_blocks ub
        WHERE ub.blocker_user_id = $1
        ORDER BY ub.blocked_at DESC
        "#,
    )
    .bind(blocker_user_id)
    .fetch_all(pool)
    .await
    .context("Failed to get blocked users")?;

    Ok(rows)
}

/// Check if `recipient_id` has blocked `sender_id`.
/// Used by SendMessage to return ErrorCode::Blocked without leaking privacy details.
pub async fn is_blocked_by(pool: &DbPool, recipient_id: &Uuid, sender_id: &Uuid) -> Result<bool> {
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_blocks WHERE blocker_user_id = $1 AND blocked_user_id = $2)",
    )
    .bind(recipient_id)
    .bind(sender_id)
    .fetch_one(pool)
    .await
    .context("Failed to check block status")?;

    Ok(blocked)
}
