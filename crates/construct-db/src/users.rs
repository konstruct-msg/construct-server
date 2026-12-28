//! Accounts: lookup, usernames, search flags, addresses and deletion.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use construct_crypto::hmac_sha256;
use uuid::Uuid;

use crate::DbPool;
use crate::contact_links::contact_link_hmac;

// New minimal User struct (passwordless, device-based)
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    /// HMAC-SHA256(server_secret, normalised_username) — 32 bytes.
    /// NULL for anonymous accounts.
    pub username_hash: Option<Vec<u8>>,
    pub recovery_public_key: Option<Vec<u8>>,
    /// Public key for global user identity (Epic E).
    /// 32 bytes for Ed25519 (type 1), 1952 for ML-DSA-65 (type 2),
    /// 1984 for hybrid (type 3). NULL for legacy users without one.
    /// route_id = SHA-256(identity_key_type || identity_public_key).
    pub identity_public_key: Option<Vec<u8>>,
    /// Key algorithm type: 1=Ed25519, 2=ML-DSA-65, 3=Hybrid.
    /// NOT NULL DEFAULT 1 in the DB — always present after migration.
    pub identity_key_type: i16,
    /// SHA-256(identity_key_type || identity_public_key), 64 hex chars.
    /// Cached for O(1) DHT routing lookups. NULL for legacy rows.
    pub route_id: Option<String>,
    pub last_recovery_at: Option<DateTime<Utc>>,
    pub primary_device_id: Option<String>,
}

/// Get user by ID (passwordless)
pub async fn get_user_by_id(pool: &DbPool, user_id: &Uuid) -> Result<Option<User>> {
    let user = sqlx::query_as::<_, User>(
        r#"
        SELECT id, username_hash, recovery_public_key, identity_public_key,
               identity_key_type, route_id, last_recovery_at, primary_device_id
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

/// Look up a user by their HMAC username hash (migration 034+).
pub async fn get_user_by_username_hash(
    pool: &DbPool,
    username_hash: &[u8],
) -> Result<Option<User>> {
    let user = sqlx::query_as::<_, User>(
        r#"
        SELECT id, username_hash, recovery_public_key, identity_public_key, identity_key_type, route_id,
               last_recovery_at, primary_device_id
        FROM users
        WHERE username_hash = $1
        "#,
    )
    .bind(username_hash)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

/// Set or clear the username hash for a user account.
///
/// Pass `Some(hash)` to set a new username (computed by the caller via
/// `construct_crypto::hash_username`).  Pass `None` to make the account anonymous.
pub async fn update_user_username(
    pool: &DbPool,
    user_id: &Uuid,
    username_hash: Option<&[u8]>,
) -> Result<User> {
    let user = sqlx::query_as::<_, User>(
        r#"
        UPDATE users
        SET username_hash = $1
        WHERE id = $2
        RETURNING id, username_hash, recovery_public_key, identity_public_key, identity_key_type,
                  route_id, last_recovery_at, primary_device_id
        "#,
    )
    .bind(username_hash)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .context("Failed to update username hash")?;

    Ok(user)
}

/// Set or clear the `searchable` flag for a user (migration 038+).
///
/// When `searchable = true` the user appears in `FindUser` results.
/// Default is `false` — server never exposes users without explicit opt-in.
pub async fn set_user_searchable(pool: &DbPool, user_id: &Uuid, searchable: bool) -> Result<()> {
    sqlx::query(
        r#"
        UPDATE users
        SET searchable = $1
        WHERE id = $2
        "#,
    )
    .bind(searchable)
    .bind(user_id)
    .execute(pool)
    .await
    .context("Failed to update searchable flag")?;

    Ok(())
}

/// Set the group invite policy for a user.
/// When `allow` is true, contacts can send InviteToGroup for this user.
/// Default is false (privacy-first: only invite links work).
pub async fn set_user_group_invite_policy(
    pool: &DbPool,
    user_id: &Uuid,
    allow: bool,
) -> Result<()> {
    sqlx::query(
        r#"
        UPDATE users
        SET allow_group_invite = $1
        WHERE id = $2
        "#,
    )
    .bind(allow)
    .bind(user_id)
    .execute(pool)
    .await
    .context("Failed to update allow_group_invite flag")?;

    Ok(())
}

/// Find a discoverable user by their HMAC username hash.
///
/// Returns `Some(user_id)` only when a matching row exists **and** `searchable = TRUE`.
/// Callers must return the same "not found" response for `None` regardless of whether
/// the user doesn't exist or simply opted out — this prevents username existence oracles.
pub async fn find_discoverable_user_by_username_hash(
    pool: &DbPool,
    username_hash: &[u8],
) -> Result<Option<Uuid>> {
    let user_id = sqlx::query_scalar::<_, Uuid>(
        r#"
        SELECT id
        FROM users
        WHERE username_hash = $1
          AND searchable = TRUE
        "#,
    )
    .bind(username_hash)
    .fetch_optional(pool)
    .await
    .context("Failed to search user by username hash")?;

    Ok(user_id)
}

/// Delete a user account and the data that actually belongs to it.
///
/// The previous version deleted one row — `users` — with the comment "cascade
/// will handle related records". **`devices` has no foreign key to `users` at
/// all**, so nothing cascaded: every deletion left the account's devices, their
/// prekeys and their push tokens behind. On 2026-08-13 production held 130
/// devices against 44 users, 80 of them pointing at users that no longer
/// existed. The RPC had been answering "Account and all associated data have
/// been permanently deleted" and writing `GDPR: Account deleted` to the audit
/// log the whole time.
///
/// What still cascades from `users` (real FKs): group_key_packages,
/// used_invites, user_blocks, voip_tokens.
///
/// **Key Transparency is the one thing not deleted, deliberately.**
/// `kt_leaves.device_id` is ON DELETE RESTRICT, and that is correct: the leaves
/// are an append-only log whose whole value is that history is never rewritten —
/// removing entries would invalidate consistency proofs for every other user.
/// A leaf holds `device_id`, `leaf_hash`, `appended_at`, `leaf_kind`: a
/// pseudonymous device identifier and a commitment, no personal data. So a
/// device with a leaf is retired instead of removed — deactivated, with its
/// keys and push tokens deleted, which is what makes it unusable. Its device_id
/// remains in the log, referring to nothing.
///
/// **Contact links go too, both directions.** `contact_links` is keyed by
/// `contact_link_hmac` and has no foreign key to `users`, so nothing cascaded to
/// it: until 2026-10-05 every deletion left the account's edges — its own and
/// every contact's edge pointing at it — in the table, and in every backup after
/// it, while the privacy policy said they were removed. The rows are found by the
/// account's HMAC, which is why the secret is a parameter.
///
/// Not here: the account's Redis mailboxes. They are not in this database; the
/// caller clears them (`MessageQueue::delete_mailbox`).
///
/// Returns the ids of the devices the account had, read in the same transaction: the
/// caller marks them revoked for messaging, and afterwards no row is left to list.
///
/// Everything runs in one transaction: a partial account deletion is worse than
/// a failed one, because it looks finished.
pub async fn delete_user_account(
    pool: &DbPool,
    user_id: &Uuid,
    contact_hmac_secret: &[u8],
) -> Result<Vec<String>> {
    let mut tx = pool.begin().await.context("Failed to begin deletion")?;

    let devices: Vec<String> =
        sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await
            .context("Failed to list account devices")?;

    if !devices.is_empty() {
        // Key material and push tokens go for every device, kept or not: this is
        // what actually revokes the account rather than hiding it.
        for (table, column) in [
            ("device_tokens", "device_id"),
            ("one_time_prekeys", "device_id"),
            ("kyber_one_time_pre_keys", "device_id"),
        ] {
            sqlx::query(&format!("DELETE FROM {table} WHERE {column} = ANY($1)"))
                .bind(&devices)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("Failed to clear {table}"))?;
        }

        sqlx::query(
            r#"
            UPDATE devices SET is_active = false, signed_by_account = NULL, signs_account = NULL
            WHERE device_id = ANY($1)
              AND EXISTS (SELECT 1 FROM kt_leaves k WHERE k.device_id = devices.device_id)
            "#,
        )
        .bind(&devices)
        .execute(&mut *tx)
        .await
        .context("Failed to retire KT-anchored devices")?;

        sqlx::query(
            r#"
            DELETE FROM devices
            WHERE device_id = ANY($1)
              AND NOT EXISTS (SELECT 1 FROM kt_leaves k WHERE k.device_id = devices.device_id)
            "#,
        )
        .bind(&devices)
        .execute(&mut *tx)
        .await
        .context("Failed to delete account devices")?;
    }

    let own_hmac = contact_link_hmac(contact_hmac_secret, user_id);
    sqlx::query("DELETE FROM contact_links WHERE user_hmac = $1 OR peer_hmac = $1")
        .bind(&own_hmac[..])
        .execute(&mut *tx)
        .await
        .context("Failed to delete contact links")?;

    // `contact_requests` uses the raw-bytes convention, not `contact_link_hmac`'s string form.
    let request_hmac = hmac_sha256(contact_hmac_secret, user_id.as_bytes());
    sqlx::query("DELETE FROM contact_requests WHERE from_hmac = $1 OR to_hmac = $1")
        .bind(&request_hmac[..])
        .execute(&mut *tx)
        .await
        .context("Failed to delete contact requests")?;

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .context("Failed to delete user row")?;

    tx.commit().await.context("Failed to commit deletion")?;
    Ok(devices)
}

/// Make an account's address its recovery key: `identity_public_key`, `identity_key_type` and
/// `route_id` (`RouteId::of_account`). Written in the same statement as the recovery key by
/// recovery setup, and by `backfill_account_addresses` for accounts that set it before this
/// existed. See construct-docs `decisions/pubkey-as-identity.md`, "Which key is the address".
pub fn account_address_columns(recovery_public_key: &[u8]) -> (i16, String) {
    (
        construct_types::IDENTITY_KEY_TYPE_ED25519,
        construct_types::RouteId::of_account(recovery_public_key)
            .as_str()
            .to_string(),
    )
}

/// Give every account that has a recovery key the address that key names, where it has none or
/// another. Idempotent; returns how many accounts changed.
///
/// Migration 064 copied the recovery key into `identity_public_key` but left `route_id` NULL
/// ("backfilled on next activity or by background job" — neither existed), and accounts that set
/// their recovery key after it got neither, so no `ed25519:` address resolved. The hash is
/// computed here rather than in SQL so that one function, `RouteId::of_account`, defines it.
pub async fn backfill_account_addresses(pool: &DbPool) -> Result<u64> {
    let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        r#"
        SELECT id, recovery_public_key FROM users
        WHERE recovery_public_key IS NOT NULL
          AND (route_id IS NULL
               OR identity_public_key IS DISTINCT FROM recovery_public_key
               OR identity_key_type IS DISTINCT FROM $1)
        "#,
    )
    .bind(construct_types::IDENTITY_KEY_TYPE_ED25519)
    .fetch_all(pool)
    .await
    .context("Failed to list accounts without an address")?;

    let mut changed = 0;
    for (id, recovery_public_key) in rows {
        let (key_type, route_id) = account_address_columns(&recovery_public_key);
        changed += sqlx::query(
            r#"
            UPDATE users
            SET identity_public_key = recovery_public_key, identity_key_type = $2, route_id = $3
            WHERE id = $1 AND recovery_public_key = $4
            "#,
        )
        .bind(id)
        .bind(key_type)
        .bind(&route_id)
        .bind(&recovery_public_key)
        .execute(pool)
        .await
        .context("Failed to write an account address")?
        .rows_affected();
    }
    Ok(changed)
}

/// The account a sealed delivery address names and its active device ids, newest first, in one
/// query. `None` when no account has the address; an account with no active device has an empty
/// list. The order and the filter are [`crate::get_active_device_ids`]'s.
pub async fn get_route(pool: &DbPool, route_id: &str) -> Result<Option<(Uuid, Vec<String>)>> {
    let rows: Vec<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT u.id, d.device_id FROM users u \
         LEFT JOIN devices d ON d.user_id = u.id AND d.is_active \
         WHERE u.route_id = $1 ORDER BY d.registered_at DESC",
    )
    .bind(route_id)
    .fetch_all(pool)
    .await
    .context("Failed to read a delivery route")?;
    Ok(rows.first().map(|(account, _)| *account).map(|account| {
        (
            account,
            rows.into_iter().filter_map(|(_, device)| device).collect(),
        )
    }))
}

/// Check if `user_id` has enabled discoverable search (`searchable = TRUE`).
pub async fn is_user_searchable(pool: &DbPool, user_id: &Uuid) -> Result<bool> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND searchable = TRUE)",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .context("Failed to check user searchable flag")?;
    Ok(exists)
}

/// Account deletion against a real database. Needs Postgres with the migrations
/// applied; CI's `cargo test` does not run ignored tests, so run it by hand:
///
///   DATABASE_URL=postgres://… cargo test -p construct-db --lib -- --ignored deletion
#[cfg(test)]
mod deletion_tests {
    use super::*;
    use crate::contact_links::{add_contact_link, are_mutual_contacts};
    use crate::test_db::*;

    async fn link(pool: &DbPool, from: &Uuid, to: &Uuid) {
        add_contact_link(
            pool,
            &contact_link_hmac(SECRET, from),
            &contact_link_hmac(SECRET, to),
        )
        .await
        .expect("insert link");
    }

    async fn links_touching(pool: &DbPool, id: &Uuid) -> i64 {
        let h = contact_link_hmac(SECRET, id);
        sqlx::query_scalar(
            "SELECT count(*) FROM contact_links WHERE user_hmac = $1 OR peer_hmac = $1",
        )
        .bind(&h[..])
        .fetch_one(pool)
        .await
        .expect("count")
    }

    /// The deleted account's edges go in both directions; a third account's edge
    /// with someone else stays. Mutation: drop the `contact_links` DELETE, or its
    /// `OR peer_hmac` half — the first or second assertion reddens.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn deletion_removes_contact_links_both_ways_and_only_those() {
        let pool = pool().await;
        let (gone, friend, other) = (user(&pool).await, user(&pool).await, user(&pool).await);
        link(&pool, &gone, &friend).await;
        link(&pool, &friend, &gone).await;
        link(&pool, &friend, &other).await;
        link(&pool, &other, &friend).await;
        assert!(
            are_mutual_contacts(
                &pool,
                &contact_link_hmac(SECRET, &gone),
                &contact_link_hmac(SECRET, &friend)
            )
            .await
            .unwrap()
        );

        delete_user_account(&pool, &gone, SECRET)
            .await
            .expect("delete");

        assert_eq!(
            links_touching(&pool, &gone).await,
            0,
            "the account's links remain"
        );
        assert_eq!(
            links_touching(&pool, &other).await,
            2,
            "another account's links were touched"
        );
        assert!(get_user_by_id(&pool, &gone).await.unwrap().is_none());

        for id in [friend, other] {
            delete_user_account(&pool, &id, SECRET)
                .await
                .expect("cleanup");
        }
    }

    async fn requests_touching(pool: &DbPool, id: &Uuid) -> i64 {
        let h = hmac_sha256(SECRET, id.as_bytes());
        sqlx::query_scalar(
            "SELECT count(*) FROM contact_requests WHERE from_hmac = $1 OR to_hmac = $1",
        )
        .bind(&h[..])
        .fetch_one(pool)
        .await
        .expect("count")
    }

    /// Requests the account sent and received go, in both directions; a request between
    /// two other accounts stays. Mutation: drop the `contact_requests` DELETE, or either
    /// half of its `OR` — the first or second assertion reddens.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn deletion_removes_contact_requests_both_ways_and_only_those() {
        let pool = pool().await;
        let (gone, a, b) = (user(&pool).await, user(&pool).await, user(&pool).await);
        request(&pool, &gone, &a).await;
        request(&pool, &b, &gone).await;
        let unrelated = request(&pool, &a, &b).await;
        assert_eq!(requests_touching(&pool, &gone).await, 2);

        delete_user_account(&pool, &gone, SECRET)
            .await
            .expect("delete");

        assert_eq!(
            requests_touching(&pool, &gone).await,
            0,
            "the account's requests remain"
        );
        assert!(
            request_exists(&pool, unrelated).await,
            "another pair's request was touched"
        );

        for id in [a, b] {
            delete_user_account(&pool, &id, SECRET)
                .await
                .expect("cleanup");
        }
    }
}
