use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use super::keys::{SignedPreKey, validate_hybrid_signature, verify_prekey_signature};

// ============================================================================
// Signed Pre-Key Operations
// ============================================================================

/// Rotate signed pre-key
pub async fn rotate_signed_prekey(
    db: &mut PgConnection,
    device_id: &str,
    new_key: &SignedPreKey,
    // Optional hybrid (ML-DSA) signature over new_key.public_key (suite 0x01). When provided it
    // is verified against the device's hybrid identity key and stored ATOMICALLY with the rotated
    // SPK (same UPDATE), so the bundle is never served with a hybrid identity but an unsigned SPK.
    // None preserves the legacy behaviour (clear the column; the caller re-sets it via a separate
    // UploadPreKeys/store_hybrid_identity call).
    spk_hybrid_sig: Option<&[u8]>,
) -> Result<(DateTime<Utc>, u32)> {
    // Verify Classic SPK signature before archiving or updating.
    // Kyber SPK is verified in upload_kyber_signed_prekey via check_kyber_prekey_v2 (0x11).
    // suite_id 0x01 = ClassicX25519 (see verify_prekey_signature header comment).
    let (verifying_key_bytes, hybrid_identity_key): (Vec<u8>, Option<Vec<u8>>) =
        sqlx::query_as(
            "SELECT verifying_key, hybrid_identity_key FROM devices WHERE device_id = $1 AND is_active = true",
        )
        .bind(device_id)
        .fetch_optional(&mut *db)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Device not found or inactive: {}", device_id))?;

    verify_prekey_signature(
        &verifying_key_bytes,
        0x01,
        &new_key.public_key,
        &new_key.signature,
    )
    .map_err(|e| anyhow::anyhow!("Classic SPK signature verification failed: {}", e))?;

    // If a hybrid SPK signature is provided, verify it over the NEW SPK now so it can be written
    // in the same UPDATE below (atomic rotation — no NULL/unsigned window).
    if let Some(sig) = spk_hybrid_sig {
        validate_hybrid_signature(sig)?;
        let hybrid_key = hybrid_identity_key.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "signed_pre_key_hybrid_signature provided but device has no hybrid identity key"
            )
        })?;
        let message = construct_crypto::pqc::build_prekey_sign_message(0x01, &new_key.public_key);
        construct_crypto::pqc::verify_hybrid_signature(hybrid_key, &message, sig)
            .map_err(|e| anyhow::anyhow!("SPK hybrid signature verification failed: {}", e))?;
    }

    // Update device with new signed prekey, upload timestamp, and incremented epoch
    let new_epoch: i32 = sqlx::query_scalar(
        r#"
        UPDATE devices
        SET signed_prekey_public = $2,
            signed_prekey_id = $3,
            signed_prekey_signature = $4,
            -- Atomic with rotation: store the verified hybrid signature when the client sent it
            -- ($5), otherwise clear it ($5 = NULL) for the caller to re-set via store_hybrid_identity.
            signed_prekey_hybrid_signature = $5,
            key_updated_at = NOW(),
            spk_uploaded_at = NOW(),
            spk_rotation_epoch = COALESCE(spk_rotation_epoch, 0) + 1
        WHERE device_id = $1
        RETURNING spk_rotation_epoch
        "#,
    )
    .bind(device_id)
    .bind(&new_key.public_key)
    .bind(new_key.key_id as i32)
    .bind(&new_key.signature)
    .bind(spk_hybrid_sig)
    .fetch_one(&mut *db)
    .await?;

    // How long the client should keep the old key's private half for in-flight messages.
    let expires_at = Utc::now() + chrono::Duration::hours(48);
    Ok((expires_at, new_epoch as u32))
}

/// Get signed pre-key age
pub async fn get_signed_prekey_age(
    db: &PgPool,
    device_id: &str,
) -> Result<Option<(u32, DateTime<Utc>, bool)>> {
    let row = sqlx::query_as::<_, SignedPreKeyAgeRow>(
        r#"
        SELECT signed_prekey_id, key_updated_at, registered_at
        FROM devices
        WHERE device_id = $1 AND is_active = true
        "#,
    )
    .bind(device_id)
    .fetch_optional(db)
    .await?;

    match row {
        Some(r) => {
            let uploaded_at = r.key_updated_at.unwrap_or(r.registered_at);
            let age = Utc::now() - uploaded_at;
            let should_rotate = age.num_days() >= 30;
            Ok(Some((
                r.signed_prekey_id as u32,
                uploaded_at,
                should_rotate,
            )))
        }
        None => Ok(None),
    }
}

#[derive(sqlx::FromRow)]
struct SignedPreKeyAgeRow {
    signed_prekey_id: i32,
    key_updated_at: Option<DateTime<Utc>>,
    registered_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keys::now_secs;
    use crate::core::prekeys::upload_kyber_signed_prekey;
    use crate::core::test_support::*;
    use ed25519_dalek::Signer;

    /// A Kyber SPK refused after the classic SPK was written in the same transaction leaves the
    /// classic SPK as it was once the transaction is dropped — the handlers rely on both writers
    /// running on the connection they are given.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_a_refused_kyber_spk_rolls_the_classic_spk_back() {
        let db = get_test_db().await;
        let device = SigningDevice::new();
        let (device_id, _) = insert_signing_device(&db, &device, true).await;
        let stored_spk = || async {
            sqlx::query_scalar::<_, Option<Vec<u8>>>(
                "SELECT signed_prekey_public FROM devices WHERE device_id = $1",
            )
            .bind(&device_id)
            .fetch_one(&db)
            .await
            .unwrap()
        };
        let before = stored_spk().await;

        let public_key = vec![0x42u8; 32];
        let mut message = b"KonstruktX3DH-v1".to_vec();
        message.extend_from_slice(&[0x00, 0x01]);
        message.extend_from_slice(&public_key);
        let new_spk = SignedPreKey {
            key_id: 77,
            signature: device.ed25519.sign(&message).to_bytes().to_vec(),
            public_key: public_key.clone(),
        };
        // An ML-KEM-768-sized key, as a build before PQXDH v2 would send.
        let mut legacy = device.kyber_key(2, now_secs() - 60);
        legacy.public_key.truncate(1184);

        let mut tx = db.begin().await.unwrap();
        rotate_signed_prekey(&mut tx, &device_id, &new_spk, None)
            .await
            .unwrap();
        let refused = upload_kyber_signed_prekey(
            &mut tx,
            &device_id,
            legacy.key_id,
            &legacy.public_key,
            &legacy.signature,
            legacy.created_at,
            None,
        )
        .await;
        assert!(refused.is_err(), "a 1184-byte Kyber key is refused");
        drop(tx);

        assert_eq!(
            stored_spk().await,
            before,
            "the classic SPK was rolled back with it"
        );
        assert_ne!(before, Some(public_key));
    }
}
