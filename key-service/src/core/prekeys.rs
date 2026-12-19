use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor, PgPool, Postgres, Transaction};

use super::keys::{
    KYBER_SPK_MAX_AGE_SECS, KyberOneTimePreKey, OneTimePreKey, check_kyber_prekey_hybrid_v2,
    check_kyber_prekey_v2, now_secs,
};

#[cfg(test)]
#[path = "prekeys_contract.rs"]
mod contracts;

// ============================================================================
// One-Time Pre-Key Management
// ============================================================================

/// One-time keys of each kind (classic, Kyber) one `UploadPreKeys` may carry. Clients send 50–100.
pub const MAX_PREKEYS_PER_UPLOAD: usize = 200;
/// Active one-time keys of each kind a device may hold. Clients keep about a hundred.
pub const MAX_STORED_PREKEYS: i64 = 1000;
/// Replacing uploads one device may make per hour. Each retires everything the device held, and
/// retired rows stay for 48 hours, so without a bound a device could grow the tables by a few
/// hundred rows per call, without end. A client replaces when it has lost its private keys —
/// once, at a launch — so a handful an hour is generous.
pub const MAX_REPLACES_PER_HOUR: i64 = 6;

/// Whether the `count`-th replacing upload of the current hour may go ahead.
pub fn replace_allowed(count: i64) -> bool {
    count <= MAX_REPLACES_PER_HOUR
}

/// Why the upload cannot be committed.
#[derive(Debug, PartialEq, Eq)]
pub enum UploadRefusal {
    /// More keys in this request than one upload may carry.
    TooManyInRequest,
    /// The device would hold more active keys than it may.
    TooManyStored,
    /// Replacement tried to reuse an ID with different material or an expired row.
    ConflictingKeyId,
}

impl std::fmt::Display for UploadRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyInRequest => write!(
                out,
                "at most {MAX_PREKEYS_PER_UPLOAD} one-time keys of each kind per upload"
            ),
            Self::TooManyStored => write!(
                out,
                "a device holds at most {MAX_STORED_PREKEYS} active one-time keys of each kind"
            ),
            Self::ConflictingKeyId => {
                out.write_str("replacement reuses an existing or expired key ID")
            }
        }
    }
}

impl std::error::Error for UploadRefusal {}

/// Whether an upload of `new_*` keys fits, given what the device holds now. `replace_existing`
/// expires what it holds first, so then only the new keys count.
///
/// Until 2026-10-05 neither was bounded: the only ceiling on one request was gRPC's 4 MiB, and
/// a device could keep adding keys to its rows without end.
pub fn upload_allowed(
    held_classic: i64,
    held_kyber: i64,
    new_classic: usize,
    new_kyber: usize,
    replace_existing: bool,
) -> std::result::Result<(), UploadRefusal> {
    if new_classic > MAX_PREKEYS_PER_UPLOAD || new_kyber > MAX_PREKEYS_PER_UPLOAD {
        return Err(UploadRefusal::TooManyInRequest);
    }
    let (held_classic, held_kyber) = if replace_existing {
        (0, 0)
    } else {
        (held_classic, held_kyber)
    };
    if held_classic + new_classic as i64 > MAX_STORED_PREKEYS
        || held_kyber + new_kyber as i64 > MAX_STORED_PREKEYS
    {
        return Err(UploadRefusal::TooManyStored);
    }
    Ok(())
}

/// Active one-time keys the device holds now, classic and Kyber, from one snapshot.
pub async fn active_prekey_counts<'a>(
    db: impl PgExecutor<'a>,
    device_id: &str,
) -> Result<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT
           (SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1 AND NOT is_expired),
           (SELECT COUNT(*) FROM kyber_one_time_pre_keys WHERE device_id = $1 AND NOT is_expired)",
    )
    .bind(device_id)
    .fetch_one(db)
    .await?)
}

/// Lock the device row first, before taking any one-time key locks. Serializes
/// writers for the same device while allowing ordinary readers to see committed keys.
pub async fn begin_device_key_update<'a>(
    db: &'a PgPool,
    device_id: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut tx = db.begin().await?;
    sqlx::query_scalar::<_, String>(
        "SELECT device_id FROM devices
         WHERE device_id = $1 AND is_active = true
         FOR NO KEY UPDATE",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| anyhow::anyhow!("Device not found or inactive"))?;
    Ok(tx)
}

/// Write both pools in a transaction opened with `begin_device_key_update`.
/// Keep any active, identical keys named in a replacement so a retry does not
/// expire its own batch. A read sees either committed pool, never partial writes.
pub async fn store_prekeys(
    tx: &mut Transaction<'_, Postgres>,
    device_id: &str,
    prekeys: &[OneTimePreKey],
    replace_existing: bool,
    kyber_pre_keys: &[KyberOneTimePreKey],
) -> Result<(u32, u32)> {
    let db = &mut **tx;
    let (held_classic, held_kyber) = if replace_existing {
        (0, 0)
    } else {
        active_prekey_counts(&mut *db, device_id).await?
    };
    upload_allowed(
        held_classic,
        held_kyber,
        prekeys.len(),
        kyber_pre_keys.len(),
        replace_existing,
    )?;

    // Verify every Kyber key before any one-time key write: both signatures over the v2 sign-message.
    // The hybrid one is required, not optional — a PQXDH v2 initiator uses a one-time key only
    // when both verify, so a key without it would be served and never used. The hybrid identity
    // key is read from the row, which is why the handler stores a hybrid identity sent in the
    // same request before calling this.
    if !kyber_pre_keys.is_empty() {
        let (verifying_key, hybrid_identity_key): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT verifying_key, hybrid_identity_key FROM devices WHERE device_id = $1 AND is_active = true",
        )
        .bind(device_id)
        .fetch_one(&mut *db)
        .await
        .map_err(|_| anyhow::anyhow!("Failed to fetch device verifying key"))?;

        let now = now_secs();
        for k in kyber_pre_keys {
            check_kyber_prekey_v2(
                &verifying_key,
                &k.public_key,
                k.created_at,
                &k.signature,
                now,
                None,
            )?;
            check_kyber_prekey_hybrid_v2(
                hybrid_identity_key.as_deref(),
                &k.public_key,
                k.created_at,
                &k.hybrid_signature,
            )?;
        }
    }

    // Insert classic pre-keys
    for prekey in prekeys {
        let inserted = sqlx::query(
            r#"
            INSERT INTO one_time_prekeys (device_id, key_id, public_key)
            VALUES ($1, $2, $3)
            ON CONFLICT (device_id, key_id) DO UPDATE
                SET public_key = one_time_prekeys.public_key
            WHERE $4 AND NOT one_time_prekeys.is_expired
                AND one_time_prekeys.public_key = EXCLUDED.public_key
            "#,
        )
        .bind(device_id)
        .bind(prekey.key_id as i32)
        .bind(&prekey.public_key)
        .bind(replace_existing)
        .execute(&mut *db)
        .await?;
        if replace_existing && inserted.rows_affected() == 0 {
            return Err(UploadRefusal::ConflictingKeyId.into());
        }
    }

    // Insert Kyber OTPKs
    for kk in kyber_pre_keys {
        let inserted = sqlx::query(
            r#"
            INSERT INTO kyber_one_time_pre_keys
                (device_id, key_id, public_key, signature, created_at, hybrid_signature)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (device_id, key_id) DO UPDATE
                SET public_key = kyber_one_time_pre_keys.public_key
            WHERE $7 AND NOT kyber_one_time_pre_keys.is_expired
                AND kyber_one_time_pre_keys.public_key = EXCLUDED.public_key
                AND kyber_one_time_pre_keys.signature = EXCLUDED.signature
                AND kyber_one_time_pre_keys.created_at = EXCLUDED.created_at
                AND kyber_one_time_pre_keys.hybrid_signature = EXCLUDED.hybrid_signature
            "#,
        )
        .bind(device_id)
        .bind(kk.key_id as i32)
        .bind(&kk.public_key)
        .bind(&kk.signature)
        .bind(kk.created_at as i64)
        .bind(&kk.hybrid_signature)
        .bind(replace_existing)
        .execute(&mut *db)
        .await?;
        if replace_existing && inserted.rows_affected() == 0 {
            return Err(UploadRefusal::ConflictingKeyId.into());
        }
    }

    if replace_existing {
        // Bundle requests skip locked prekey rows, so retire the old keys
        // after inserting the new ones. Keep retired rows for 48 hours.
        let classic_ids: Vec<i32> = prekeys.iter().map(|k| k.key_id as i32).collect();
        let kyber_ids: Vec<i32> = kyber_pre_keys.iter().map(|k| k.key_id as i32).collect();
        sqlx::query(
            "UPDATE one_time_prekeys SET is_expired = true, expired_at = NOW()
             WHERE device_id = $1 AND NOT is_expired AND key_id <> ALL($2)",
        )
        .bind(device_id)
        .bind(&classic_ids)
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "UPDATE kyber_one_time_pre_keys SET is_expired = true, expired_at = NOW()
             WHERE device_id = $1 AND NOT is_expired AND key_id <> ALL($2)",
        )
        .bind(device_id)
        .bind(&kyber_ids)
        .execute(&mut *db)
        .await?;
    }

    let (classic, kyber) = active_prekey_counts(&mut *db, device_id).await?;
    Ok((classic as u32, kyber as u32))
}

#[cfg(test)]
pub async fn upload_prekeys(
    db: &PgPool,
    device_id: &str,
    prekeys: &[OneTimePreKey],
    replace_existing: bool,
    kyber_pre_keys: &[KyberOneTimePreKey],
) -> Result<(u32, u32)> {
    let mut tx = begin_device_key_update(db, device_id).await?;
    let counts = store_prekeys(
        &mut tx,
        device_id,
        prekeys,
        replace_existing,
        kyber_pre_keys,
    )
    .await?;
    tx.commit().await?;
    Ok(counts)
}

/// Get count of remaining one-time pre-keys
/// Whether `device_id` is an active device of `user_id`.
///
/// Used to detect a self bundle fetch, which must never burn one of the caller's own
/// one-time pre-keys (`resolve_otpk_consumption`). Returns `false` for an unknown or
/// deactivated device, and for a device whose `user_id` is still NULL (pre-migration
/// registration) — both are "not provably self", which is the safe answer here.
pub async fn device_belongs_to_user(db: &PgPool, device_id: &str, user_id: &str) -> Result<bool> {
    let Ok(uid) = uuid::Uuid::parse_str(user_id) else {
        return Ok(false);
    };
    let owns: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM devices
             WHERE device_id = $1 AND user_id = $2 AND is_active = true
         )",
    )
    .bind(device_id)
    .bind(uid)
    .fetch_one(db)
    .await?;
    Ok(owns)
}

pub async fn get_prekey_count(db: &PgPool, device_id: &str) -> Result<(u32, DateTime<Utc>)> {
    let row = sqlx::query_as::<_, PreKeyCountRow>(
        r#"
        SELECT COUNT(*) as count, MAX(uploaded_at) as last_upload
        FROM one_time_prekeys
        WHERE device_id = $1
          AND is_expired = false
        "#,
    )
    .bind(device_id)
    .fetch_one(db)
    .await?;

    Ok((
        row.count.unwrap_or(0) as u32,
        row.last_upload.unwrap_or_else(Utc::now),
    ))
}

/// Upload or replace the Kyber signed pre-key for a device.
/// Checked by [`check_kyber_prekey_v2`] before writing: 1568 bytes, a signed `created_at` no
/// older than `KYBER_SPK_MAX_AGE_SECS`, the Ed25519 signature over the v2 sign-message.
pub async fn upload_kyber_signed_prekey(
    db: &mut PgConnection,
    device_id: &str,
    key_id: u32,
    public_key: &[u8],
    signature: &[u8],
    created_at: u64,
    // Optional hybrid (ML-DSA) signature over the same v2 sign-message. When provided it is
    // verified against the device's hybrid identity key and stored ATOMICALLY with the rotated
    // Kyber SPK. None preserves the legacy clear-and-re-set-separately behaviour.
    hybrid_sig: Option<&[u8]>,
) -> Result<u32> {
    let (verifying_key, hybrid_identity_key): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT verifying_key, hybrid_identity_key FROM devices WHERE device_id = $1 AND is_active = true",
    )
    .bind(device_id)
    .fetch_one(&mut *db)
    .await
    .map_err(|_| anyhow::anyhow!("Failed to fetch device verifying key"))?;

    check_kyber_prekey_v2(
        &verifying_key,
        public_key,
        created_at,
        signature,
        now_secs(),
        Some(KYBER_SPK_MAX_AGE_SECS),
    )?;

    // Verify the hybrid Kyber SPK signature now so it can be written in the same UPDATE (atomic).
    if let Some(sig) = hybrid_sig {
        check_kyber_prekey_hybrid_v2(hybrid_identity_key.as_deref(), public_key, created_at, sig)?;
    }

    let new_epoch: i32 = sqlx::query_scalar(
        r#"
        UPDATE devices
        SET kyber_signed_pre_key           = $2,
            kyber_signed_pre_key_id        = $3,
            kyber_signed_pre_key_signature = $4,
            -- Atomic with rotation: store the verified hybrid signature when sent ($5), else clear.
            kyber_signed_pre_key_hybrid_signature = $5,
            kyber_signed_pre_key_created_at = $6,
            key_updated_at                 = NOW(),
            kyber_spk_uploaded_at          = NOW(),
            kyber_spk_rotation_epoch       = COALESCE(kyber_spk_rotation_epoch, 0) + 1
        WHERE device_id = $1 AND is_active = true
        RETURNING kyber_spk_rotation_epoch
        "#,
    )
    .bind(device_id)
    .bind(public_key)
    .bind(key_id as i32)
    .bind(signature)
    .bind(hybrid_sig)
    .bind(created_at as i64)
    .fetch_one(&mut *db)
    .await?;

    Ok(new_epoch as u32)
}

#[derive(sqlx::FromRow)]
struct PreKeyCountRow {
    count: Option<i64>,
    last_upload: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test_support::*;

    // ── Pure logic tests (no DB) ──────────────────────────────────────────────

    #[test]
    fn test_prekey_batch_not_empty() {
        let keys = make_prekeys(10);
        assert_eq!(keys.len(), 10);
        assert_eq!(keys[0].key_id, 1);
        assert_eq!(keys[9].key_id, 10);
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_device_belongs_to_user_gates_self_fetch() {
        // Guards the rule that a bundle fetch of your OWN account must not burn one of
        // your own one-time pre-keys (see `resolve_otpk_consumption` in main.rs). A wrong
        // answer here either re-opens the self-drain or hands a stranger a free bundle.
        let db = get_test_db().await;
        let (device_a, user_a) = insert_test_device_with_user(&db).await;
        let (device_b, user_b) = insert_test_device_with_user(&db).await;

        assert!(
            device_belongs_to_user(&db, &device_a, &user_a.to_string())
                .await
                .unwrap(),
            "own device must be recognised as self"
        );
        assert!(
            !device_belongs_to_user(&db, &device_a, &user_b.to_string())
                .await
                .unwrap(),
            "another user's device must NOT count as self"
        );
        assert!(
            !device_belongs_to_user(&db, "not-a-device", &user_a.to_string())
                .await
                .unwrap(),
            "unknown device must not count as self"
        );
        assert!(
            !device_belongs_to_user(&db, &device_a, "not-a-uuid")
                .await
                .unwrap(),
            "malformed user_id must be rejected, not error out"
        );

        // A deactivated device must lose self status (revoked device shouldn't get the
        // non-consuming path either).
        sqlx::query("UPDATE devices SET is_active = false WHERE device_id = $1")
            .bind(&device_a)
            .execute(&db)
            .await
            .unwrap();
        assert!(
            !device_belongs_to_user(&db, &device_a, &user_a.to_string())
                .await
                .unwrap(),
            "deactivated device must not count as self"
        );

        cleanup_device(&db, &device_a).await;
        cleanup_device(&db, &device_b).await;
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_upload_prekeys_replace_existing_soft_expires_old_keys() {
        let db = get_test_db().await;
        let device_id = insert_test_device(&db).await;

        // Upload initial batch of 10 keys
        let initial_keys = make_prekeys(10);
        upload_prekeys(&db, &device_id, &initial_keys, false, &[])
            .await
            .expect("Initial upload failed");

        // Verify 10 active keys exist
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1 AND is_expired = false",
        )
        .bind(&device_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            active_count, 10,
            "should have 10 active keys after initial upload"
        );

        // Upload 5 new keys with replace_existing=true
        let new_keys = (51..=55)
            .map(|i| OneTimePreKey {
                key_id: i,
                public_key: vec![i as u8; 32],
            })
            .collect::<Vec<_>>();
        upload_prekeys(&db, &device_id, &new_keys, true, &[])
            .await
            .expect("Replace upload failed");

        // Old keys must be soft-expired (is_expired=true), NOT hard-deleted
        let still_exist: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1 AND is_expired = true AND key_id <= 10",
        )
        .bind(&device_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            still_exist, 10,
            "old keys must be soft-expired, not hard-deleted"
        );

        // New keys must be active
        let new_active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1 AND is_expired = false AND key_id >= 51",
        )
        .bind(&device_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(new_active, 5, "new keys must be active");

        cleanup_device(&db, &device_id).await;
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_upload_prekeys_no_replace_keeps_old_keys_active() {
        let db = get_test_db().await;
        let device_id = insert_test_device(&db).await;

        let initial_keys = make_prekeys(5);
        upload_prekeys(&db, &device_id, &initial_keys, false, &[])
            .await
            .unwrap();

        // Upload more without replace_existing
        let more_keys = (6..=8)
            .map(|i| OneTimePreKey {
                key_id: i,
                public_key: vec![i as u8; 32],
            })
            .collect::<Vec<_>>();
        upload_prekeys(&db, &device_id, &more_keys, false, &[])
            .await
            .unwrap();

        // All 8 keys should be active (no soft-expiry)
        let expired_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1 AND is_expired = true",
        )
        .bind(&device_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            expired_count, 0,
            "replace_existing=false must not expire old keys"
        );

        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1")
                .bind(&device_id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(total, 8);

        cleanup_device(&db, &device_id).await;
    }

    /// A Kyber one-time key needs the hybrid identity it is signed with, on the row.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_kyber_one_time_keys_need_a_hybrid_identity() {
        let db = get_test_db().await;
        let device = SigningDevice::new();
        let (device_id, _) = insert_signing_device(&db, &device, false).await;
        let otpk = device.kyber_key(7, now_secs());
        assert!(
            upload_prekeys(&db, &device_id, &[], false, &[otpk])
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod upload_allowed_tests {
    use super::*;

    #[test]
    fn an_ordinary_upload_fits() {
        assert_eq!(upload_allowed(20, 20, 100, 50, false), Ok(()));
    }

    /// Mutation: drop the per-request check — a 201-key request passes.
    #[test]
    fn too_many_in_one_request_is_refused() {
        let over = MAX_PREKEYS_PER_UPLOAD + 1;
        assert_eq!(
            upload_allowed(0, 0, over, 0, false),
            Err(UploadRefusal::TooManyInRequest)
        );
        assert_eq!(
            upload_allowed(0, 0, 0, over, true),
            Err(UploadRefusal::TooManyInRequest)
        );
    }

    /// Mutation: drop the stored check — a device grows its rows without end.
    #[test]
    fn a_device_cannot_hold_more_than_the_ceiling() {
        assert_eq!(
            upload_allowed(MAX_STORED_PREKEYS - 10, 0, 11, 0, false),
            Err(UploadRefusal::TooManyStored)
        );
        assert_eq!(
            upload_allowed(MAX_STORED_PREKEYS - 10, 0, 10, 0, false),
            Ok(())
        );
        assert_eq!(
            upload_allowed(0, MAX_STORED_PREKEYS, 0, 1, false),
            Err(UploadRefusal::TooManyStored)
        );
    }

    /// Mutation: allow one more replace than the bound — this reddens.
    #[test]
    fn replacing_is_bounded_per_hour() {
        assert!(replace_allowed(1));
        assert!(replace_allowed(MAX_REPLACES_PER_HOUR));
        assert!(!replace_allowed(MAX_REPLACES_PER_HOUR + 1));
    }

    /// Replacing expires what is held first, so a full device can still start over.
    #[test]
    fn a_replacing_upload_counts_only_the_new_keys() {
        assert_eq!(
            upload_allowed(MAX_STORED_PREKEYS, MAX_STORED_PREKEYS, 100, 100, true),
            Ok(())
        );
    }
}
