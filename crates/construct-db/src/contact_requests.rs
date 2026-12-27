//! Contact requests, envelope-encrypted at rest and keyed by HMAC.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use construct_crypto::{envelope_decrypt, envelope_encrypt, hmac_sha256};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DbPool;
use crate::contact_links::contact_link_hmac;

/// Sender identity snapshot captured at contact-request time.
/// Envelope-encrypted before storage; decrypted server-side for the recipient.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactIdentitySnapshot {
    /// Normalized lowercase username without '@'. Empty if sender has no username.
    pub username: String,
    /// Sender-chosen visible name at request time. Empty if unavailable.
    pub display_name: String,
}

/// A contact request as returned to the authenticated recipient.
#[derive(Debug, Clone)]
pub struct IncomingContactRequest {
    pub id: Uuid,
    /// Decrypted from `from_enc` — returned only to the authenticated recipient.
    pub from_user_id: Uuid,
    /// Sender username snapshot at request time (from envelope-encrypted identity).
    pub from_username: String,
    /// Sender display_name snapshot at request time (from envelope-encrypted identity).
    pub from_display_name: String,
    pub created_at: DateTime<Utc>,
}

/// A sent contact request as returned to the sender (no recipient ID revealed).
#[derive(Debug, Clone)]
pub struct SentContactRequest {
    pub id: Uuid,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

/// Raw DB row — used internally before decryption.
#[derive(sqlx::FromRow)]
struct RawContactRequest {
    id: Uuid,
    from_enc: Vec<u8>,
    from_identity_enc: Option<Vec<u8>>,
    created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct SentRow {
    id: Uuid,
    status: String,
    created_at: DateTime<Utc>,
}

/// Insert a new contact request.
///
/// - `from_user_id` and `to_user_id` are HMAC-blinded with `hmac_secret`.
/// - `from_user_id` is envelope-encrypted with `envelope_key` for at-rest protection.
/// - `to_user_id` is **not stored** — caller must deliver the push notification before calling this.
/// - `from_identity_enc` is an optional envelope-encrypted identity snapshot (username + display_name).
///
/// Idempotent under concurrent sends: UNIQUE `(from_hmac, to_hmac)` races resolve to
/// [`CreateContactRequestOutcome::AlreadyPending`] with the winning row's id instead of
/// an internal error. Resolved (non-pending) pairs return an error — re-open is a
/// separate product decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateContactRequestOutcome {
    /// Fresh row inserted — caller should rate-limit-count and notify the recipient.
    Created(Uuid),
    /// Lost UNIQUE race (or concurrent dedup); pending row already exists.
    /// Caller must NOT re-count rate limit or re-push.
    AlreadyPending(Uuid),
}

pub async fn create_contact_request(
    pool: &DbPool,
    from_user_id: Uuid,
    to_user_id: Uuid,
    hmac_secret: &[u8],
    envelope_key: &[u8],
    from_identity_enc: Option<&[u8]>,
) -> Result<CreateContactRequestOutcome> {
    let from_hmac = hmac_sha256(hmac_secret, from_user_id.as_bytes());
    let to_hmac = hmac_sha256(hmac_secret, to_user_id.as_bytes());
    let from_enc = envelope_encrypt(envelope_key, from_user_id.as_bytes())
        .map_err(|e| anyhow::anyhow!("envelope_encrypt failed: {}", e))?;

    let inserted: Option<Uuid> = sqlx::query_scalar(
        r#"
        INSERT INTO contact_requests (from_hmac, to_hmac, from_enc, from_identity_enc)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (from_hmac, to_hmac) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(&from_hmac[..])
    .bind(&to_hmac[..])
    .bind(&from_enc)
    .bind(from_identity_enc)
    .fetch_optional(pool)
    .await
    .context("Failed to insert contact request")?;

    if let Some(id) = inserted {
        return Ok(CreateContactRequestOutcome::Created(id));
    }

    // Conflict: another row owns this pair. Prefer pending (concurrent send race).
    let existing: Option<(Uuid, String)> = sqlx::query_as(
        r#"
        SELECT id, status FROM contact_requests
        WHERE from_hmac = $1 AND to_hmac = $2
        LIMIT 1
        "#,
    )
    .bind(&from_hmac[..])
    .bind(&to_hmac[..])
    .fetch_optional(pool)
    .await
    .context("Failed to fetch contact request after insert conflict")?;

    match existing {
        Some((id, status)) if status == "pending" => {
            Ok(CreateContactRequestOutcome::AlreadyPending(id))
        }
        Some((_, status)) => Err(anyhow::anyhow!(
            "contact request already resolved (status={})",
            status
        )),
        None => Err(anyhow::anyhow!(
            "contact request insert conflicted but no row found"
        )),
    }
}

/// Fetch all pending incoming contact requests for `recipient_user_id`.
/// Decrypts `from_enc` server-side and returns the sender UUID.
/// Also decrypts `from_identity_enc` if present (identity snapshot).
pub async fn get_pending_contact_requests(
    pool: &DbPool,
    recipient_user_id: Uuid,
    hmac_secret: &[u8],
    envelope_key: &[u8],
) -> Result<Vec<IncomingContactRequest>> {
    let to_hmac = hmac_sha256(hmac_secret, recipient_user_id.as_bytes());

    let rows: Vec<RawContactRequest> = sqlx::query_as(
        r#"
        SELECT id, from_enc, from_identity_enc, status, created_at, resolved_at
        FROM contact_requests
        WHERE to_hmac = $1 AND status = 'pending'
        ORDER BY created_at ASC
        "#,
    )
    .bind(&to_hmac[..])
    .fetch_all(pool)
    .await
    .context("Failed to fetch pending contact requests")?;

    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let from_bytes = envelope_decrypt(envelope_key, &row.from_enc).map_err(|e| {
            anyhow::anyhow!("envelope_decrypt failed for request {}: {}", row.id, e)
        })?;
        let from_arr: [u8; 16] = from_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("decrypted from_enc is not 16 bytes"))?;
        let from_user_id = Uuid::from_bytes(from_arr);

        // Decrypt identity snapshot if present; legacy rows have NULL.
        let (from_username, from_display_name) = match &row.from_identity_enc {
            Some(enc) => {
                let json_bytes = envelope_decrypt(envelope_key, enc).map_err(|e| {
                    anyhow::anyhow!(
                        "envelope_decrypt failed for identity in request {}: {}",
                        row.id,
                        e
                    )
                })?;
                let snapshot: ContactIdentitySnapshot = serde_json::from_slice(&json_bytes)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "Failed to parse identity snapshot for request {}: {}",
                            row.id,
                            e
                        )
                    })?;
                (snapshot.username, snapshot.display_name)
            }
            None => (String::new(), String::new()),
        };

        result.push(IncomingContactRequest {
            id: row.id,
            from_user_id,
            from_username,
            from_display_name,
            created_at: row.created_at,
        });
    }
    Ok(result)
}

/// Fetch all sent contact requests for `sender_user_id` (status only, no recipient ID).
pub async fn get_sent_contact_requests(
    pool: &DbPool,
    sender_user_id: Uuid,
    hmac_secret: &[u8],
) -> Result<Vec<SentContactRequest>> {
    let from_hmac = hmac_sha256(hmac_secret, sender_user_id.as_bytes());

    let rows: Vec<SentRow> = sqlx::query_as(
        r#"
        SELECT id, status, created_at
        FROM contact_requests
        WHERE from_hmac = $1
        ORDER BY created_at DESC
        "#,
    )
    .bind(&from_hmac[..])
    .fetch_all(pool)
    .await
    .context("Failed to fetch sent contact requests")?;

    Ok(rows
        .into_iter()
        .map(|r| SentContactRequest {
            id: r.id,
            status: r.status,
            created_at: r.created_at,
        })
        .collect())
}

/// Return the UUID of an existing pending request from `from_user_id` → `to_user_id`,
/// or `None` if no such pending request exists.
///
/// Idempotency contract: callers that receive `Some(id)` MUST return that `id` to the
/// client unchanged — this allows clients to recover the `request_id` after a reinstall
/// without creating a duplicate row in the database.
pub async fn get_pending_contact_request_id(
    pool: &DbPool,
    from_user_id: Uuid,
    to_user_id: Uuid,
    hmac_secret: &[u8],
) -> Result<Option<Uuid>> {
    let from_hmac = hmac_sha256(hmac_secret, from_user_id.as_bytes());
    let to_hmac = hmac_sha256(hmac_secret, to_user_id.as_bytes());

    let id: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id FROM contact_requests
        WHERE from_hmac = $1 AND to_hmac = $2 AND status = 'pending'
        LIMIT 1
        "#,
    )
    .bind(&from_hmac[..])
    .bind(&to_hmac[..])
    .fetch_optional(pool)
    .await
    .context("Failed to fetch pending contact request id")?;

    Ok(id)
}

/// How long a contact request row may sit before the sweep deletes it: a pending request
/// nobody answered, or an accepted one whose sender never came to read the answer.
pub const CONTACT_REQUEST_RETENTION_DAYS: i32 = 30;

/// Accept a contact request: scrub the row and write both `contact_links` edges, in one
/// transaction, so there is no state with an accepted request and no edges (or the reverse).
///
/// `actor_user_id` must be the recipient (to_hmac must match) — enforced DB-side.
/// `sender_user_id` is the id `get_contact_request_sender` returned for this request.
///
/// The row is not deleted: the sender learns that the request was accepted only by reading
/// it back in `get_sent_contact_requests` (status `accepted`, matched by `request_id`), so
/// deleting it here would leave the sender waiting forever. What the row keeps is
/// `id`, the two HMACs, status and timestamps. The encrypted sender id and the encrypted
/// name snapshot — the parts that name a person — are gone, and the sweep deletes the rest
/// after `CONTACT_REQUEST_RETENTION_DAYS`.
pub async fn accept_contact_request(
    pool: &DbPool,
    request_id: Uuid,
    actor_user_id: Uuid,
    sender_user_id: Uuid,
    hmac_secret: &[u8],
) -> Result<()> {
    let actor_to_hmac = hmac_sha256(hmac_secret, actor_user_id.as_bytes());
    let mut tx = pool.begin().await.context("Failed to begin accept")?;

    let rows_affected = sqlx::query(
        r#"
        UPDATE contact_requests
        SET status = 'accepted', resolved_at = NOW(),
            from_enc = '\x'::bytea, from_identity_enc = NULL
        WHERE id = $1
          AND to_hmac = $2
          AND status = 'pending'
        "#,
    )
    .bind(request_id)
    .bind(&actor_to_hmac[..])
    .execute(&mut *tx)
    .await
    .context("Failed to update contact request")?
    .rows_affected();

    if rows_affected == 0 {
        anyhow::bail!(
            "contact request {} not found, already resolved, or actor is not the recipient",
            request_id
        );
    }

    // Hashing Uuid::as_bytes() here (instead of the canonical string form) broke calls
    // for request-flow contacts — contact_link_hmac is the single source of the convention.
    let actor_hmac = contact_link_hmac(hmac_secret, &actor_user_id);
    let sender_hmac = contact_link_hmac(hmac_secret, &sender_user_id);
    for (user, peer) in [(&actor_hmac, &sender_hmac), (&sender_hmac, &actor_hmac)] {
        sqlx::query(
            r#"
            INSERT INTO contact_links (user_hmac, peer_hmac)
            VALUES ($1, $2)
            ON CONFLICT (user_hmac, peer_hmac) DO NOTHING
            "#,
        )
        .bind(&user[..])
        .bind(&peer[..])
        .execute(&mut *tx)
        .await
        .context("Failed to insert contact link")?;
    }

    tx.commit().await.context("Failed to commit accept")?;
    Ok(())
}

/// Decline a contact request by deleting it. Repeat requests are stopped by the block the
/// caller writes (`send_contact_request` checks `is_blocked_by`), not by this row, so
/// nothing about the request needs to stay.
///
/// `actor_user_id` must be the recipient (to_hmac must match) — enforced DB-side.
pub async fn decline_contact_request(
    executor: impl sqlx::PgExecutor<'_>,
    request_id: Uuid,
    actor_user_id: Uuid,
    hmac_secret: &[u8],
) -> Result<()> {
    let actor_to_hmac = hmac_sha256(hmac_secret, actor_user_id.as_bytes());

    let rows_affected = sqlx::query(
        r#"
        DELETE FROM contact_requests
        WHERE id = $1
          AND to_hmac = $2
          AND status = 'pending'
        "#,
    )
    .bind(request_id)
    .bind(&actor_to_hmac[..])
    .execute(executor)
    .await
    .context("Failed to delete contact request")?
    .rows_affected();

    if rows_affected == 0 {
        anyhow::bail!(
            "contact request {} not found, already resolved, or actor is not the recipient",
            request_id
        );
    }
    Ok(())
}

/// Store "report spam" on a contact request in `spam_reports`, beside the reports made from a
/// profile. Run it in the transaction that deletes the request: if it fails, the request stays
/// and the person can report again.
///
/// A request names the sender's account and not the device it came from, so every active device
/// of the account gets a row; one report is the rows with one `created_at`. Returns their number:
/// 0 when the reporter's device or every device of the reported account is gone.
pub async fn report_contact_request_sender(
    executor: impl sqlx::PgExecutor<'_>,
    reporter_device_id: Option<&str>,
    reported_user_id: Uuid,
) -> Result<u64> {
    // "unwanted" is `SPAM_CATEGORY_UNWANTED`; the request screen offers no other reason.
    let result = sqlx::query(
        r#"
        INSERT INTO spam_reports (reporter_device_id, reported_device_id, category)
        SELECT reporter.device_id, reported.device_id, 'unwanted'
        FROM devices reporter, devices reported
        WHERE reporter.device_id = $1
          AND reported.user_id = $2 AND reported.is_active = TRUE
        "#,
    )
    .bind(reporter_device_id)
    .bind(reported_user_id)
    .execute(executor)
    .await
    .context("Failed to store the report on a contact request")?;
    Ok(result.rows_affected())
}

/// The sender has seen these requests ACCEPTED and made its contacts from them, so their rows
/// have no further use and go now rather than at the sweep. Only accepted rows the caller sent:
/// an id that is someone else's, still pending, or unknown is left alone, so a caller can delete
/// nothing but its own answered requests. Returns the number of rows removed.
pub async fn delete_acknowledged_contact_requests(
    pool: &DbPool,
    sender_user_id: Uuid,
    request_ids: &[Uuid],
    hmac_secret: &[u8],
) -> Result<u64> {
    if request_ids.is_empty() {
        return Ok(0);
    }
    let from_hmac = hmac_sha256(hmac_secret, sender_user_id.as_bytes());
    let result = sqlx::query(
        r#"
        DELETE FROM contact_requests
        WHERE from_hmac = $1 AND status = 'accepted' AND id = ANY($2)
        "#,
    )
    .bind(&from_hmac[..])
    .bind(request_ids)
    .execute(pool)
    .await
    .context("Failed to delete acknowledged contact requests")?;
    Ok(result.rows_affected())
}

/// Sweep: delete pending requests older than `CONTACT_REQUEST_RETENTION_DAYS` and accepted
/// ones resolved longer ago than that. Returns the number of rows removed.
pub async fn delete_stale_contact_requests(pool: &DbPool) -> Result<u64> {
    let result = sqlx::query(
        r#"
        DELETE FROM contact_requests
        WHERE COALESCE(resolved_at, created_at) < NOW() - make_interval(days => $1)
        "#,
    )
    .bind(CONTACT_REQUEST_RETENTION_DAYS)
    .execute(pool)
    .await
    .context("Failed to sweep contact requests")?;
    Ok(result.rows_affected())
}

/// Fetch the raw (unencrypted) from_enc for a specific request — used internally to get
/// the sender's user_id when establishing contact_links after ACCEPT.
pub async fn get_contact_request_sender(
    pool: &DbPool,
    request_id: Uuid,
    actor_user_id: Uuid,
    hmac_secret: &[u8],
    envelope_key: &[u8],
) -> Result<Uuid> {
    let actor_to_hmac = hmac_sha256(hmac_secret, actor_user_id.as_bytes());

    let from_enc: Vec<u8> = sqlx::query_scalar(
        r#"
        SELECT from_enc FROM contact_requests
        WHERE id = $1 AND to_hmac = $2
        "#,
    )
    .bind(request_id)
    .bind(&actor_to_hmac[..])
    .fetch_optional(pool)
    .await
    .context("Failed to fetch contact request sender")?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "request {} not found or actor is not the recipient",
            request_id
        )
    })?;

    let from_bytes = envelope_decrypt(envelope_key, &from_enc)
        .map_err(|e| anyhow::anyhow!("envelope_decrypt failed: {}", e))?;
    let arr: [u8; 16] = from_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("decrypted from_enc is not 16 bytes"))?;
    Ok(Uuid::from_bytes(arr))
}

/// The contact-request lifecycle against a real database. Needs Postgres with the migrations
/// applied:
///
///   DATABASE_URL=postgres://… cargo test -p construct-db --lib -- --ignored lifecycle
#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::contact_links::are_mutual_contacts;
    use crate::test_db::*;
    use crate::users::delete_user_account;

    /// Accept writes both edges and scrubs what names a person, but keeps the status row
    /// the sender polls. Mutation: drop the scrub columns from the UPDATE (second block),
    /// the link inserts (first block), or make the UPDATE not match (the error assertion).
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn accept_scrubs_the_row_and_links_both_ways() {
        let pool = pool().await;
        let (sender, recipient) = (user(&pool).await, user(&pool).await);
        let id = request(&pool, &sender, &recipient).await;

        accept_contact_request(&pool, id, recipient, sender, SECRET)
            .await
            .expect("accept");

        assert!(
            are_mutual_contacts(
                &pool,
                &contact_link_hmac(SECRET, &sender),
                &contact_link_hmac(SECRET, &recipient)
            )
            .await
            .unwrap(),
            "accept did not write both edges"
        );
        let (status, from_enc, identity): (String, Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT status, from_enc, from_identity_enc FROM contact_requests WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("row");
        assert_eq!(status, "accepted");
        assert!(from_enc.is_empty(), "the encrypted sender id remains");
        assert!(identity.is_none(), "the encrypted name snapshot remains");
        let sent = get_sent_contact_requests(&pool, sender, SECRET)
            .await
            .unwrap();
        assert!(
            sent.iter().any(|r| r.id == id && r.status == "accepted"),
            "the sender can no longer see the acceptance"
        );
        assert!(
            accept_contact_request(&pool, id, recipient, sender, SECRET)
                .await
                .is_err(),
            "a resolved request accepted twice"
        );
        assert!(
            accept_contact_request(&pool, id, sender, recipient, SECRET)
                .await
                .is_err(),
            "the sender accepted their own request"
        );

        for u in [sender, recipient] {
            delete_user_account(&pool, &u, SECRET)
                .await
                .expect("cleanup");
        }
    }

    /// Decline deletes the row; only the recipient can. Mutation: turn the DELETE back
    /// into a status UPDATE — the row survives and `request_exists` stays true.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn decline_deletes_the_row() {
        let pool = pool().await;
        let (sender, recipient) = (user(&pool).await, user(&pool).await);
        let id = request(&pool, &sender, &recipient).await;

        assert!(
            decline_contact_request(&pool, id, sender, SECRET)
                .await
                .is_err(),
            "the sender declined their own request"
        );
        assert!(request_exists(&pool, id).await);

        decline_contact_request(&pool, id, recipient, SECRET)
            .await
            .expect("decline");
        assert!(!request_exists(&pool, id).await, "the declined row remains");
        assert!(
            get_sent_contact_requests(&pool, sender, SECRET)
                .await
                .unwrap()
                .is_empty()
        );

        for u in [sender, recipient] {
            delete_user_account(&pool, &u, SECRET)
                .await
                .expect("cleanup");
        }
    }

    /// An acknowledgement deletes the caller's own accepted rows and nothing else: not a pending
    /// one, not someone else's accepted one. Mutation: drop `status = 'accepted'` (the pending
    /// row goes) or `from_hmac = $1` (the other sender's row goes).
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn acknowledgement_deletes_only_own_accepted_requests() {
        let pool = pool().await;
        let (a, b, c, other, d) = (
            user(&pool).await,
            user(&pool).await,
            user(&pool).await,
            user(&pool).await,
            user(&pool).await,
        );
        let accepted = request(&pool, &a, &b).await;
        let pending = request(&pool, &a, &c).await;
        let not_mine = request(&pool, &other, &d).await;
        accept_contact_request(&pool, accepted, b, a, SECRET)
            .await
            .unwrap();
        accept_contact_request(&pool, not_mine, d, other, SECRET)
            .await
            .unwrap();

        let ids = [accepted, pending, not_mine, Uuid::new_v4()];
        let removed = delete_acknowledged_contact_requests(&pool, a, &ids, SECRET)
            .await
            .unwrap();
        assert_eq!(removed, 1);
        let left: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM contact_requests WHERE id = ANY($1)")
                .bind(&ids[..])
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(!left.contains(&accepted), "the acknowledged row is gone");
        assert!(left.contains(&pending), "a pending request stays");
        assert!(
            left.contains(&not_mine),
            "another sender's accepted request stays"
        );
        // Resent after a lost response: nothing left to delete, and no error.
        assert_eq!(
            delete_acknowledged_contact_requests(&pool, a, &ids, SECRET)
                .await
                .unwrap(),
            0
        );

        for u in [a, b, c, other, d] {
            delete_user_account(&pool, &u, SECRET)
                .await
                .expect("cleanup");
        }
    }

    /// The sweep deletes pending rows past the retention and accepted rows resolved past
    /// it, and nothing younger. Mutation: remove the DELETE, or compare `created_at` only
    /// (the old accepted row, created long ago but resolved recently, would then go).
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn sweep_deletes_only_stale_requests() {
        let pool = pool().await;
        let (a, b, c, d, e) = (
            user(&pool).await,
            user(&pool).await,
            user(&pool).await,
            user(&pool).await,
            user(&pool).await,
        );
        let old_pending = request(&pool, &a, &b).await;
        let fresh_pending = request(&pool, &a, &c).await;
        let old_accepted = request(&pool, &a, &d).await;
        let fresh_accepted = request(&pool, &a, &e).await;
        accept_contact_request(&pool, old_accepted, d, a, SECRET)
            .await
            .unwrap();
        accept_contact_request(&pool, fresh_accepted, e, a, SECRET)
            .await
            .unwrap();

        let past = format!("{} days", CONTACT_REQUEST_RETENTION_DAYS + 1);
        sqlx::query("UPDATE contact_requests SET created_at = NOW() - $2::interval WHERE id = $1")
            .bind(old_pending)
            .bind(&past)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE contact_requests SET created_at = NOW() - $2::interval, \
             resolved_at = NOW() - $2::interval WHERE id = $1",
        )
        .bind(old_accepted)
        .bind(&past)
        .execute(&pool)
        .await
        .unwrap();
        // Created long ago, resolved just now: the answer has not been waiting 30 days.
        sqlx::query("UPDATE contact_requests SET created_at = NOW() - $2::interval WHERE id = $1")
            .bind(fresh_accepted)
            .bind(&past)
            .execute(&pool)
            .await
            .unwrap();

        let removed = delete_stale_contact_requests(&pool).await.unwrap();
        assert!(removed >= 2, "the sweep removed {removed}");
        assert!(
            !request_exists(&pool, old_pending).await,
            "stale pending kept"
        );
        assert!(
            !request_exists(&pool, old_accepted).await,
            "stale accepted kept"
        );
        assert!(
            request_exists(&pool, fresh_pending).await,
            "fresh pending swept"
        );
        assert!(
            request_exists(&pool, fresh_accepted).await,
            "fresh answer swept"
        );

        for u in [a, b, c, d, e] {
            delete_user_account(&pool, &u, SECRET)
                .await
                .expect("cleanup");
        }
    }
}
