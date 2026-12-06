use anyhow::Result;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sqlx::PgPool;

use super::keys::{validate_ed25519_signature, validate_hybrid_signature};

// ============================================================================
// Hybrid PQ Identity (Ed25519 + ML-DSA-65) — migration 053
// ============================================================================

/// Domain-separation prologue for the Ed25519 cross-signature that binds a
/// device's hybrid identity key to its existing Ed25519 identity.
/// The cross-signed message is `HYBRID_ID_BIND_PROLOGUE || hybrid_identity_key`.
/// The client MUST sign the identical bytes with its device identity key.
const HYBRID_ID_BIND_PROLOGUE: &[u8] = b"KonstruktHybridId-v1";

/// Fields a client publishes (via UploadPreKeys) to register its hybrid PQ identity.
pub struct HybridIdentityUpload {
    /// Hybrid identity public key, 1984 bytes (required).
    pub hybrid_identity_key: Vec<u8>,
    /// Ed25519 cross-signature over the bind-message, 64 bytes (required).
    pub hybrid_identity_signature: Vec<u8>,
    /// Optional hybrid signature over the current SPK X3DH sign-message, 3373 bytes.
    pub signed_prekey_hybrid_signature: Option<Vec<u8>>,
    /// Optional hybrid signature over the current Kyber SPK X3DH sign-message, 3373 bytes.
    pub kyber_pre_key_hybrid_signature: Option<Vec<u8>>,
}

/// Verify the Ed25519 cross-signature binding `hybrid_identity_key` to the device's
/// existing Ed25519 identity (`verifying_key`). There is no `[0..32]` key-reuse
/// invariant: the hybrid key's Ed25519 half is independent and the binding is the
/// cross-signature alone.
fn verify_hybrid_identity_crosssign(
    verifying_key_bytes: &[u8],
    hybrid_identity_key: &[u8],
    cross_signature: &[u8],
) -> Result<()> {
    let vk_array: [u8; 32] = verifying_key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("verifying_key must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(&vk_array)
        .map_err(|e| anyhow::anyhow!("Invalid verifying key: {}", e))?;

    let sig_array: [u8; 64] = cross_signature
        .try_into()
        .map_err(|_| anyhow::anyhow!("hybrid_identity_signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_array);

    let mut message = Vec::with_capacity(HYBRID_ID_BIND_PROLOGUE.len() + hybrid_identity_key.len());
    message.extend_from_slice(HYBRID_ID_BIND_PROLOGUE);
    message.extend_from_slice(hybrid_identity_key);

    vk.verify(&message, &sig)
        .map_err(|_| anyhow::anyhow!("Hybrid identity cross-signature verification failed"))
}

/// Verify and persist a device's hybrid PQ identity key and (optionally) the hybrid
/// signatures over its current signed pre-keys.
///
/// Capability-gated: only invoked when the client sends a `hybrid_identity_key`.
/// Verification performed before any write:
/// - `hybrid_identity_key` is exactly 1984 bytes;
/// - the Ed25519 cross-signature is valid under the device's `verifying_key`;
/// - if a SPK hybrid signature is present, it verifies against the CURRENT
///   `signed_prekey_public` under the hybrid key;
/// - if a Kyber SPK hybrid signature is present, it verifies against the CURRENT
///   `kyber_signed_pre_key` under the hybrid key.
///
/// Call AFTER any SPK / Kyber SPK rotation in the same request so the hybrid
/// signatures bind the freshly-stored prekeys (lockstep).
pub async fn store_hybrid_identity(
    db: &PgPool,
    device_id: &str,
    upload: &HybridIdentityUpload,
) -> Result<()> {
    if upload.hybrid_identity_key.len() != construct_crypto::pqc::HYBRID_SIG_PUBLIC_KEY_SIZE {
        anyhow::bail!(
            "Invalid hybrid_identity_key size: expected {} bytes, got {}",
            construct_crypto::pqc::HYBRID_SIG_PUBLIC_KEY_SIZE,
            upload.hybrid_identity_key.len()
        );
    }
    validate_ed25519_signature(&upload.hybrid_identity_signature)?;

    // Fetch the device's Ed25519 identity and current signed pre-keys for verification.
    let row = sqlx::query_as::<_, HybridVerifyRow>(
        r#"
        SELECT verifying_key, signed_prekey_public, kyber_signed_pre_key,
               kyber_signed_pre_key_created_at
        FROM devices
        WHERE device_id = $1 AND is_active = true
        "#,
    )
    .bind(device_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| anyhow::anyhow!("Device not found or inactive: {}", device_id))?;

    // 1. Cross-signature binds the hybrid key to the device identity.
    verify_hybrid_identity_crosssign(
        &row.verifying_key,
        &upload.hybrid_identity_key,
        &upload.hybrid_identity_signature,
    )?;

    // 2. SPK hybrid signature (over the current classic SPK), if present.
    //
    // This signature is OPTIONAL and verified BEST-EFFORT. It is checked against the SPK the
    // server currently stores (`row.signed_prekey_public`); that can legitimately mismatch the
    // SPK the client signed over when the device's SPK is momentarily desynced from the server
    // (e.g. an SPK rotation whose RPC previously failed). Rejecting the whole upload in that case
    // is a DEADLOCK: the hybrid identity update (which is what SPK rotation later verifies its new
    // signature against) can never land, so the SPK can never re-sync, so the hybrid SPK signature
    // can never verify. Instead: verify best-effort, and on failure skip persisting THIS signature
    // while still updating the hybrid identity key — which the cross-signature above already bound
    // to the device. Once the identity is stored, a normal SPK rotation re-syncs the SPK and
    // re-attaches a fresh, verifying hybrid SPK signature. (A malformed/oversized signature is
    // still skipped, never persisted.) See otpk-session-init-deadlock (SPK↔hybrid deadlock).
    let spk_hybrid_sig_to_persist: Option<&[u8]> = match &upload.signed_prekey_hybrid_signature {
        Some(sig) if validate_hybrid_signature(sig).is_ok() => {
            let message =
                construct_crypto::pqc::build_prekey_sign_message(0x01, &row.signed_prekey_public);
            match construct_crypto::pqc::verify_hybrid_signature(
                &upload.hybrid_identity_key,
                &message,
                sig,
            ) {
                Ok(()) => Some(sig.as_slice()),
                Err(e) => {
                    tracing::warn!(device_hash = %construct_config::log_id(device_id), error = %e, "SPK hybrid signature did not verify over the stored SPK (likely SPK \
                         desync) — accepting the hybrid identity update and skipping this \
                         signature so the device can re-sync its SPK and re-attach");
                    None
                }
            }
        }
        Some(_) => {
            tracing::warn!(
                device_hash = %construct_config::log_id(device_id),
                "malformed SPK hybrid signature — skipping",
            );
            None
        }
        None => None,
    };

    // 3. Kyber SPK hybrid signature (over the current Kyber SPK), if present. Same best-effort
    //    treatment as the classic SPK signature above.
    let kyber_hybrid_sig_to_persist: Option<&[u8]> = match &upload.kyber_pre_key_hybrid_signature {
        Some(sig) if validate_hybrid_signature(sig).is_ok() => {
            match (
                row.kyber_signed_pre_key.as_ref(),
                row.kyber_signed_pre_key_created_at,
            ) {
                (Some(kyber), Some(created_at))
                    if construct_crypto::pqc::verify_hybrid_kyber_prekey_signature_v2(
                        &upload.hybrid_identity_key,
                        created_at.max(0) as u64,
                        kyber,
                        sig,
                    )
                    .is_ok() =>
                {
                    Some(sig.as_slice())
                }
                _ => {
                    tracing::warn!(device_hash = %construct_config::log_id(device_id), "Kyber SPK hybrid signature did not verify over the stored Kyber SPK \
                         (or no Kyber SPK stored) — accepting hybrid identity, skipping it");
                    None
                }
            }
        }
        Some(_) => {
            tracing::warn!(
                device_hash = %construct_config::log_id(device_id),
                "malformed Kyber SPK hybrid signature — skipping",
            );
            None
        }
        None => None,
    };

    // Persist. The hybrid identity key + cross-signature are always updated (the cross-signature
    // was verified against the device identity above).
    //
    // The prekey hybrid signatures are written OUTRIGHT (not COALESCE'd): a stored SPK hybrid
    // signature is only meaningful relative to a specific (hybrid_identity_key, signed_prekey)
    // pair, and we are advancing hybrid_identity_key here — so any previously-stored signature
    // (whether set by an earlier hybrid publish or by store_signed_prekey) is now under the OLD
    // hybrid key and is therefore STALE. Keeping it (the old COALESCE behaviour) served a
    // self-inconsistent bundle {new hybrid_key, old spkSig} that every peer hard-rejects as
    // "SPK hybrid signature invalid" and can never recover from (build 496 regression). So when
    // the upload's signature doesn't verify over the stored SPK ($4/$5 → NULL), we NULL the
    // column: the bundle is then honestly "hybrid identity present, SPK not yet hybrid-signed",
    // which a peer can degrade on (classic SPK signature) instead of hard-blocking. A subsequent
    // SPK rotation re-attaches a fresh, verifying signature. See otpk-session-init-deadlock.
    sqlx::query(
        r#"
        UPDATE devices
        SET hybrid_identity_key       = $2,
            hybrid_identity_signature = $3,
            signed_prekey_hybrid_signature        = $4,
            kyber_signed_pre_key_hybrid_signature = $5
        WHERE device_id = $1 AND is_active = true
        "#,
    )
    .bind(device_id)
    .bind(&upload.hybrid_identity_key)
    .bind(&upload.hybrid_identity_signature)
    .bind(spk_hybrid_sig_to_persist)
    .bind(kyber_hybrid_sig_to_persist)
    .execute(db)
    .await?;

    Ok(())
}

/// Persist the client's declaration of PQ_RATCHET support (SuiteID=3 capability).
/// Called from UploadPreKeys handler. This flag is then served in PreKeyBundles
/// so that peers can negotiate Suite 3 sessions (sparse continuous ratchet, no OTPK after bootstrap).
pub async fn set_device_supports_pq_ratchet(
    db: &PgPool,
    device_id: &str,
    supports: bool,
) -> Result<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE device_id = $1 AND is_active = true)",
    )
    .bind(device_id)
    .fetch_one(db)
    .await?;

    if !exists {
        anyhow::bail!("Device not found or inactive");
    }

    sqlx::query(
        "UPDATE devices SET supports_pq_ratchet = $2, key_updated_at = NOW() WHERE device_id = $1 AND is_active = true",
    )
    .bind(device_id)
    .bind(supports)
    .execute(db)
    .await?;

    Ok(())
}

/// Row used by `store_hybrid_identity` to verify hybrid signatures against the
/// device's current Ed25519 identity and signed pre-keys.
#[derive(sqlx::FromRow)]
struct HybridVerifyRow {
    verifying_key: Vec<u8>,
    signed_prekey_public: Vec<u8>,
    kyber_signed_pre_key: Option<Vec<u8>>,
    kyber_signed_pre_key_created_at: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // ── Hybrid PQ identity cross-signature (no DB) ───────────────────────────

    /// Build (device_verifying_key, hybrid_public_key, cross_signature) where the
    /// device Ed25519 identity cross-signs the bind-message over the hybrid key.
    fn make_crosssigned_hybrid() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let device = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = device.verifying_key().to_bytes().to_vec();
        let (_hybrid_sk, hybrid_pk) = construct_crypto::pqc::generate_hybrid_signature_keypair();
        let mut message = Vec::new();
        message.extend_from_slice(HYBRID_ID_BIND_PROLOGUE);
        message.extend_from_slice(&hybrid_pk);
        let cross_sig = device.sign(&message).to_bytes().to_vec();
        (verifying_key, hybrid_pk, cross_sig)
    }

    #[test]
    fn test_hybrid_identity_crosssign_roundtrip() {
        let (vk, hk, sig) = make_crosssigned_hybrid();
        assert_eq!(hk.len(), construct_crypto::pqc::HYBRID_SIG_PUBLIC_KEY_SIZE);
        assert!(verify_hybrid_identity_crosssign(&vk, &hk, &sig).is_ok());
    }

    #[test]
    fn test_hybrid_identity_crosssign_rejects_wrong_device_key() {
        let (_vk, hk, sig) = make_crosssigned_hybrid();
        // A different device identity must not validate the cross-signature.
        let other_vk = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        assert!(verify_hybrid_identity_crosssign(&other_vk, &hk, &sig).is_err());
    }

    #[test]
    fn test_hybrid_identity_crosssign_rejects_tampered_key() {
        let (vk, mut hk, sig) = make_crosssigned_hybrid();
        hk[0] ^= 0xFF; // flip a byte of the signed hybrid key
        assert!(verify_hybrid_identity_crosssign(&vk, &hk, &sig).is_err());
    }

    #[test]
    fn test_hybrid_identity_crosssign_rejects_bad_sizes() {
        let (vk, hk, sig) = make_crosssigned_hybrid();
        // Wrong verifying-key length.
        assert!(verify_hybrid_identity_crosssign(&vk[..31], &hk, &sig).is_err());
        // Wrong signature length.
        assert!(verify_hybrid_identity_crosssign(&vk, &hk, &sig[..63]).is_err());
    }
}
