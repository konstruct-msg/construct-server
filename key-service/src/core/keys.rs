use anyhow::Result;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

// ============================================================================
// Types
// ============================================================================

/// ML-KEM-1024 public key size in bytes (NIST FIPS 203). Until PQXDH v2 this constant said
/// "ML-KEM-1024" and held 1184 — the ML-KEM-768 size, which is what clients actually sent.
pub const KYBER_PUBLIC_KEY_SIZE: usize = 1568;
/// Ed25519 signature size in bytes
pub const ED25519_SIGNATURE_SIZE: usize = 64;

/// The oldest a Kyber signed pre-key may be, by its signed `created_at`, when it is uploaded.
///
/// construct-core's `KYBER_SPK_MAX_AGE_SECS`: an initiator refuses to encapsulate to an older
/// one, so storing it would publish a bundle every peer rejects.
pub const KYBER_SPK_MAX_AGE_SECS: u64 = 30 * 24 * 3600;

/// How far in the future a signed `created_at` may be (device clock skew).
pub const KYBER_CREATED_AT_MAX_SKEW_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone)]
pub struct PreKeyBundle {
    pub device_id: String,
    pub identity_key: Vec<u8>,
    pub verifying_key: Vec<u8>,
    pub signed_prekey: Vec<u8>,
    pub signed_prekey_id: u32,
    pub signed_prekey_signature: Vec<u8>,
    pub one_time_prekey: Option<Vec<u8>>,
    pub one_time_prekey_id: Option<u32>,
    pub crypto_suite: String,
    pub registered_at: DateTime<Utc>,
    // ---- Post-Quantum (ML-KEM-1024) fields — absent when device has no Kyber keys ----
    pub kyber_pre_key: Option<Vec<u8>>,
    pub kyber_pre_key_id: Option<u32>,
    pub kyber_pre_key_signature: Option<Vec<u8>>,
    pub kyber_one_time_pre_key: Option<Vec<u8>>,
    pub kyber_one_time_pre_key_id: Option<u32>,
    // ---- PQXDH v2 (migration 071): what the device signed alongside each Kyber key ----
    /// Signed creation time of the Kyber SPK (unix seconds), under both of its signatures.
    pub kyber_pre_key_created_at: Option<u64>,
    /// Ed25519 signature over the Kyber OTPK's v2 sign-message.
    pub kyber_one_time_pre_key_signature: Option<Vec<u8>>,
    /// Signed creation time of the Kyber OTPK.
    pub kyber_one_time_pre_key_created_at: Option<u64>,
    /// Hybrid signature over the Kyber OTPK's v2 sign-message.
    pub kyber_one_time_pre_key_hybrid_signature: Option<Vec<u8>>,
    // ---- SPK timestamps and rotation epochs (migration 031) ----
    pub spk_uploaded_at: Option<DateTime<Utc>>,
    pub spk_rotation_epoch: u32,
    pub kyber_spk_uploaded_at: Option<DateTime<Utc>>,
    pub kyber_spk_rotation_epoch: u32,
    /// Ed25519 signature over canonical bundle bytes (see `sign_bundle`).
    /// `None` when bundle signing key is not configured (dev/test environments).
    pub bundle_signature: Option<Vec<u8>>,
    /// Key Transparency inclusion proof. `None` when KT log is not populated
    /// (dev/test environments or first registration before the leaf is visible).
    pub kt_proof: Option<crate::kt::KtProof>,
    // ---- Hybrid PQ identity signatures (Ed25519 + ML-DSA-65) — migration 053 ----
    // All `None` for Ed25519-only devices. Served in PreKeyBundle proto fields 20-23.
    /// Hybrid identity public key (1984 bytes). Independent Ed25519 half bound to the
    /// device identity by `hybrid_identity_signature` (cross-sign, no 0..32 invariant).
    pub hybrid_identity_key: Option<Vec<u8>>,
    /// Ed25519 cross-signature over `"KonstruktHybridId-v1" || hybrid_identity_key` (64 bytes).
    pub hybrid_identity_signature: Option<Vec<u8>>,
    /// Hybrid signature over the SPK X3DH sign-message (3373 bytes).
    pub signed_prekey_hybrid_signature: Option<Vec<u8>>,
    /// Hybrid signature over the Kyber SPK X3DH sign-message (3373 bytes).
    pub kyber_pre_key_hybrid_signature: Option<Vec<u8>>,
    /// KT inclusion proof for the hybrid identity key (leaf kind 1). `None` when the device
    /// has no hybrid key or the KT log is not populated (dev/test).
    pub hybrid_kt_proof: Option<crate::kt::KtProof>,
    /// The tree head both proofs are relative to, signed by the delegated hybrid key. `None`
    /// without one.
    pub kt_tree_head: Option<crate::kt::SignedTreeHead>,

    /// Capability flag: device supports SuiteID::PQ_RATCHET (sparse continuous PQ ratchet).
    pub supports_pq_ratchet: bool,

    /// Certificate by which another device of the account vouches for this one (migration 074,
    /// `PublishDeviceCertificate`). Opaque here: peers verify it, the server only serves it.
    pub device_certificate: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct OneTimePreKey {
    pub key_id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SignedPreKey {
    pub key_id: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// ML-KEM-1024 one-time pre-key as a PQXDH v2 device uploads it: both signatures over
/// `"KonstruktX3DH-v1" || [0x00, 0x11] || created_at (u64 BE) || public_key`.
#[derive(Debug, Clone)]
pub struct KyberOneTimePreKey {
    pub key_id: u32,
    /// Exactly `KYBER_PUBLIC_KEY_SIZE` (1568) bytes
    pub public_key: Vec<u8>,
    /// Ed25519 signature, exactly `ED25519_SIGNATURE_SIZE` (64) bytes
    pub signature: Vec<u8>,
    /// Signed creation time, unix seconds
    pub created_at: u64,
    /// Hybrid signature (Ed25519 + ML-DSA-65), 3373 bytes
    pub hybrid_signature: Vec<u8>,
}

/// Validate ML-KEM-1024 public key size.
/// Returns `Err` if the key is not exactly 1568 bytes.
pub fn validate_kyber_public_key(key: &[u8]) -> Result<()> {
    if key.len() != KYBER_PUBLIC_KEY_SIZE {
        anyhow::bail!(
            "Invalid ML-KEM-1024 public key size: expected {} bytes, got {}",
            KYBER_PUBLIC_KEY_SIZE,
            key.len()
        );
    }
    Ok(())
}

/// Validate hybrid signature size (Ed25519 + ML-DSA-65 = 3373 bytes).
pub fn validate_hybrid_signature(sig: &[u8]) -> Result<()> {
    if sig.len() != construct_crypto::pqc::HYBRID_SIGNATURE_SIZE {
        anyhow::bail!(
            "Invalid hybrid signature size: expected {} bytes, got {}",
            construct_crypto::pqc::HYBRID_SIGNATURE_SIZE,
            sig.len()
        );
    }
    Ok(())
}

/// Validate Ed25519 signature size (used for Kyber key signatures).
/// Returns `Err` if the signature is not exactly 64 bytes.
pub fn validate_ed25519_signature(sig: &[u8]) -> Result<()> {
    if sig.len() != ED25519_SIGNATURE_SIZE {
        anyhow::bail!(
            "Invalid Ed25519 signature size: expected {} bytes, got {}",
            ED25519_SIGNATURE_SIZE,
            sig.len()
        );
    }
    Ok(())
}

/// Cryptographically verify a classic signed pre-key signature.
///
/// Message = `"KonstruktX3DH-v1" || [0x00, suite_id] || public_key`
///
/// `suite_id`: 0x01 = ClassicX25519. Kyber keys are checked by [`check_kyber_prekey_v2`].
pub fn verify_prekey_signature(
    verifying_key_bytes: &[u8],
    suite_id: u8,
    public_key: &[u8],
    signature_bytes: &[u8],
) -> Result<()> {
    let vk_array: [u8; 32] = verifying_key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("verifying_key must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(&vk_array)
        .map_err(|e| anyhow::anyhow!("Invalid verifying key: {}", e))?;

    let sig_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_array);

    let mut message = Vec::with_capacity(18 + public_key.len());
    message.extend_from_slice(b"KonstruktX3DH-v1");
    message.extend_from_slice(&[0x00, suite_id]);
    message.extend_from_slice(public_key);

    vk.verify(&message, &sig)
        .map_err(|_| anyhow::anyhow!("Prekey signature verification failed"))
}

/// The PQXDH v2 checks a Kyber prekey must pass before it is stored: size, a plausible signed
/// `created_at`, and the device's Ed25519 signature over the v2 sign-message.
///
/// `max_age_secs` is `Some(KYBER_SPK_MAX_AGE_SECS)` for a signed pre-key and `None` for a
/// one-time key, whose age decides nothing (a replayed, used one-time key meets a deleted
/// secret). The server checks what an initiator will check, so a key that every peer would
/// refuse is rejected here, where the device can hear about it, rather than served.
pub fn check_kyber_prekey_v2(
    verifying_key: &[u8],
    public_key: &[u8],
    created_at: u64,
    signature: &[u8],
    now: u64,
    max_age_secs: Option<u64>,
) -> Result<()> {
    validate_kyber_public_key(public_key)?;
    validate_ed25519_signature(signature)?;
    if created_at == 0 {
        anyhow::bail!("Kyber prekey created_at is required (PQXDH v2)");
    }
    if created_at > now.saturating_add(KYBER_CREATED_AT_MAX_SKEW_SECS) {
        anyhow::bail!("Kyber prekey created_at is in the future: {created_at} > {now}");
    }
    if let Some(max_age) = max_age_secs
        && now.saturating_sub(created_at) > max_age
    {
        anyhow::bail!(
            "Kyber signed pre-key is older than {} days by its signed created_at",
            max_age / 86400
        );
    }
    construct_crypto::pqc::verify_kyber_prekey_signature_v2(
        verifying_key,
        created_at,
        public_key,
        signature,
    )
}

/// The hybrid half of [`check_kyber_prekey_v2`]: the signature under the device's hybrid
/// identity key, over the same v2 sign-message.
pub fn check_kyber_prekey_hybrid_v2(
    hybrid_identity_key: Option<&[u8]>,
    public_key: &[u8],
    created_at: u64,
    hybrid_signature: &[u8],
) -> Result<()> {
    let hybrid_key = hybrid_identity_key.ok_or_else(|| {
        anyhow::anyhow!(
            "Kyber prekey hybrid signature provided but device has no hybrid identity key"
        )
    })?;
    validate_hybrid_signature(hybrid_signature)?;
    construct_crypto::pqc::verify_hybrid_kyber_prekey_signature_v2(
        hybrid_key,
        created_at,
        public_key,
        hybrid_signature,
    )
    .map_err(|e| anyhow::anyhow!("Kyber prekey hybrid signature verification failed: {e}"))
}

pub(super) fn now_secs() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test_support::*;
    use ed25519_dalek::{Signer, SigningKey};

    // ── PQC validation tests (no DB) ─────────────────────────────────────────

    #[test]
    fn test_validate_kyber_public_key_correct_size_accepted() {
        let key = vec![0xAB_u8; KYBER_PUBLIC_KEY_SIZE]; // exactly 1568 bytes
        assert!(validate_kyber_public_key(&key).is_ok());
    }

    #[test]
    fn test_validate_kyber_public_key_wrong_size_rejected() {
        let short = vec![0u8; 32]; // X25519 size — must be rejected
        let err = validate_kyber_public_key(&short).unwrap_err();
        assert!(
            err.to_string().contains("1568"),
            "error must mention expected size"
        );

        // The ML-KEM-768 size every pre-v2 client uploaded: no longer a Kyber key here.
        let ml_kem_768 = vec![0u8; 1184];
        assert!(validate_kyber_public_key(&ml_kem_768).is_err());

        assert!(validate_kyber_public_key(&[]).is_err());
    }

    #[test]
    fn test_validate_ed25519_signature_correct_size_accepted() {
        let sig = vec![0xFF_u8; ED25519_SIGNATURE_SIZE]; // exactly 64 bytes
        assert!(validate_ed25519_signature(&sig).is_ok());
    }

    #[test]
    fn test_validate_ed25519_signature_wrong_size_rejected() {
        assert!(validate_ed25519_signature(&[0u8; 32]).is_err()); // too short
        assert!(validate_ed25519_signature(&[0u8; 65]).is_err()); // too long
        assert!(validate_ed25519_signature(&[]).is_err());
    }

    #[test]
    fn test_kyber_public_key_size_constant() {
        // FIPS 203: an ML-KEM-1024 encapsulation key is 1568 bytes, as is its ciphertext.
        assert_eq!(KYBER_PUBLIC_KEY_SIZE, 1568);
        assert_eq!(ED25519_SIGNATURE_SIZE, 64);
    }

    // ── PQXDH v2 Kyber prekey checks (no DB) ─────────────────────────────────

    fn check(device: &SigningDevice, k: &KyberOneTimePreKey, max_age: Option<u64>) -> Result<()> {
        check_kyber_prekey_v2(
            &device.verifying_key(),
            &k.public_key,
            k.created_at,
            &k.signature,
            NOW,
            max_age,
        )
    }

    #[test]
    fn test_a_v2_kyber_prekey_passes_both_checks() {
        let device = SigningDevice::new();
        let k = device.kyber_key(1, NOW - 3600);
        check(&device, &k, Some(KYBER_SPK_MAX_AGE_SECS)).unwrap();
        check_kyber_prekey_hybrid_v2(
            Some(&device.hybrid_pk),
            &k.public_key,
            k.created_at,
            &k.hybrid_signature,
        )
        .unwrap();
    }

    /// The server cannot move a key's time: `created_at` is under both signatures.
    #[test]
    fn test_a_changed_created_at_breaks_both_signatures() {
        let device = SigningDevice::new();
        let mut k = device.kyber_key(1, NOW - 3600);
        k.created_at += 1;
        assert!(check(&device, &k, None).is_err());
        assert!(
            check_kyber_prekey_hybrid_v2(
                Some(&device.hybrid_pk),
                &k.public_key,
                k.created_at,
                &k.hybrid_signature
            )
            .is_err()
        );
    }

    #[test]
    fn test_a_v1_kyber_signature_is_refused() {
        let device = SigningDevice::new();
        let mut k = device.kyber_key(1, NOW - 3600);
        let v1 = construct_crypto::pqc::build_prekey_sign_message(0x10, &k.public_key);
        k.signature = device.ed25519.sign(&v1).to_bytes().to_vec();
        assert!(check(&device, &k, None).is_err());
    }

    #[test]
    fn test_kyber_prekey_times_are_checked() {
        let device = SigningDevice::new();
        // No time at all: a pre-v2 upload.
        assert!(check(&device, &device.kyber_key(1, 0), None).is_err());
        // Too far ahead of the server clock.
        let ahead = device.kyber_key(1, NOW + KYBER_CREATED_AT_MAX_SKEW_SECS + 1);
        assert!(check(&device, &ahead, None).is_err());
        // A signed pre-key older than an initiator accepts; a one-time key of that age is fine.
        let old = device.kyber_key(1, NOW - KYBER_SPK_MAX_AGE_SECS - 1);
        assert!(check(&device, &old, Some(KYBER_SPK_MAX_AGE_SECS)).is_err());
        check(&device, &old, None).unwrap();
    }

    #[test]
    fn test_a_kyber_prekey_hybrid_signature_needs_a_hybrid_identity() {
        let device = SigningDevice::new();
        let k = device.kyber_key(1, NOW);
        assert!(
            check_kyber_prekey_hybrid_v2(None, &k.public_key, k.created_at, &k.hybrid_signature)
                .is_err()
        );
        let (_, other) = construct_crypto::pqc::generate_hybrid_signature_keypair();
        assert!(
            check_kyber_prekey_hybrid_v2(
                Some(&other),
                &k.public_key,
                k.created_at,
                &k.hybrid_signature
            )
            .is_err()
        );
    }

    // ── Signed pre-key signature (no DB) ─────────────────────────────────────

    fn signed_spk(suite_id: u8, public_key: &[u8]) -> (SigningKey, Vec<u8>) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut message = b"KonstruktX3DH-v1".to_vec();
        message.extend_from_slice(&[0x00, suite_id]);
        message.extend_from_slice(public_key);
        let signature = key.sign(&message).to_bytes().to_vec();
        (key, signature)
    }

    #[test]
    fn a_signed_prekey_signature_verifies_and_every_altered_part_is_refused() {
        let spk = [9u8; 32];
        let (key, sig) = signed_spk(0x01, &spk);
        let vk = key.verifying_key().to_bytes();

        assert!(verify_prekey_signature(&vk, 0x01, &spk, &sig).is_ok());
        assert!(
            verify_prekey_signature(&vk, 0x02, &spk, &sig).is_err(),
            "suite is signed"
        );
        assert!(
            verify_prekey_signature(&vk, 0x01, &[8u8; 32], &sig).is_err(),
            "key is signed"
        );
        let other = SigningKey::from_bytes(&[6u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(
            verify_prekey_signature(&other, 0x01, &spk, &sig).is_err(),
            "signer is checked"
        );
        assert!(verify_prekey_signature(&vk, 0x01, &spk, &sig[..63]).is_err());
        assert!(verify_prekey_signature(&vk[..31], 0x01, &spk, &sig).is_err());
    }
}
