use anyhow::Result;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey};
use sqlx::PgPool;

use super::keys::PreKeyBundle;

/// Warn in logs when a served SPK is older than 8 days. Clients will reject at 10 days.
const SPK_WARN_AGE_SECS: i64 = 8 * 24 * 3600;

/// Fire a wake push when a served SPK is older than 21 days.
/// Sits below the client-side 30-day hard-reject limit, with margin for the
/// wake → rotate → re-publish round-trip. Well above the 8-day warn threshold
/// so active users who rotate on schedule are never woken.
const SPK_WAKE_AGE_SECS: i64 = 21 * 24 * 3600;

/// Build a canonical byte representation of the bundle for signing.
///
/// Canonical format (deterministic, length-prefixed):
/// `"KonstruktBundle-v1" || identity_key || signed_prekey || [optional: one_time_prekey] || [optional: kyber_pre_key]`
///
/// All optional fields are included only when present, each prefixed with a 4-byte big-endian length.
fn canonical_bundle_bytes(bundle: &PreKeyBundle) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"KonstruktBundle-v1");
    // identity_key (length-prefixed)
    let ik_len = bundle.identity_key.len() as u32;
    buf.extend_from_slice(&ik_len.to_be_bytes());
    buf.extend_from_slice(&bundle.identity_key);
    // signed_prekey (length-prefixed)
    let spk_len = bundle.signed_prekey.len() as u32;
    buf.extend_from_slice(&spk_len.to_be_bytes());
    buf.extend_from_slice(&bundle.signed_prekey);
    // signed_prekey_signature (length-prefixed)
    let spk_sig_len = bundle.signed_prekey_signature.len() as u32;
    buf.extend_from_slice(&spk_sig_len.to_be_bytes());
    buf.extend_from_slice(&bundle.signed_prekey_signature);
    // one_time_prekey (length-prefixed, present=1 absent=0 marker)
    if let Some(otp) = &bundle.one_time_prekey {
        buf.extend_from_slice(&(otp.len() as u32).to_be_bytes());
        buf.extend_from_slice(otp);
    } else {
        buf.extend_from_slice(&0u32.to_be_bytes());
    }
    // kyber_pre_key (length-prefixed, present=1 absent=0 marker)
    if let Some(kpk) = &bundle.kyber_pre_key {
        buf.extend_from_slice(&(kpk.len() as u32).to_be_bytes());
        buf.extend_from_slice(kpk);
    } else {
        buf.extend_from_slice(&0u32.to_be_bytes());
    }
    buf
}

/// Sign a pre-key bundle with the server's Ed25519 signing key.
///
/// Returns a 64-byte signature over the canonical bundle representation.
/// Clients SHOULD verify this signature against the server's public key
/// retrieved from `/.well-known/construct-server`.
pub fn sign_bundle(bundle: &PreKeyBundle, signing_key: &SigningKey) -> Vec<u8> {
    let canonical = canonical_bundle_bytes(bundle);
    let signature: Signature = signing_key.sign(&canonical);
    signature.to_bytes().to_vec()
}

/// Emit a warning when a bundle's SPK is older than `SPK_WARN_AGE_SECS` (8 days).
/// Clients will hard-reject at 10 days, so this gives a 2-day window to investigate.
/// Also warns when a PQ device has `kyber_spk_rotation_epoch == 0` (Kyber SPK never uploaded).
fn warn_if_spk_aging(bundle: &PreKeyBundle) {
    let now = Utc::now();
    let check = |uploaded_at: Option<DateTime<Utc>>, label: &str| {
        if let Some(ts) = uploaded_at {
            let age_secs = (now - ts).num_seconds();
            if age_secs > SPK_WARN_AGE_SECS {
                tracing::warn!(
                    device_hash = %construct_config::log_id(&bundle.device_id),
                    age_days = age_secs / 86400,
                    label,
                    "SPK aging: client will reject in <2 days if key not rotated",
                );
            }
        }
    };
    check(bundle.spk_uploaded_at, "spk");
    check(bundle.kyber_spk_uploaded_at, "kyber_spk");

    // PQ-hybrid devices (0x10) must always have a non-zero Kyber SPK epoch.
    // epoch == 0 means the Kyber SPK was never uploaded; the bundle is incomplete.
    // Clients will refuse to initiate a PQ session against such a bundle.
    if bundle.crypto_suite == "0x10" && bundle.kyber_spk_rotation_epoch == 0 {
        tracing::warn!(device_hash = %construct_config::log_id(&bundle.device_id), crypto_suite = %bundle.crypto_suite, "PQ device has kyber_spk_rotation_epoch=0 — Kyber SPK was never uploaded; \
             clients will reject this bundle for PQ session init");
    }
}

/// Returns `true` if any of the bundle's SPKs is old enough to warrant a
/// rotation wake push (> `SPK_WAKE_AGE_SECS`). Used by key-service main.rs
/// to decide whether to fire-and-forget a `SendKeyRotationWake`.
///
/// Always returns `false` when the bundle has no `spk_uploaded_at` timestamp
/// (shouldn't happen for active devices, but safe to skip).
pub fn spk_is_stale_enough_for_wake(bundle: &PreKeyBundle) -> bool {
    let now = Utc::now();
    let check = |ts: Option<DateTime<Utc>>| -> bool {
        ts.is_some_and(|t| (now - t).num_seconds() > SPK_WAKE_AGE_SECS)
    };
    check(bundle.spk_uploaded_at) || check(bundle.kyber_spk_uploaded_at)
}

/// Get pre-key bundle for a device (consumes one-time pre-key if available)
pub async fn get_prekey_bundle(
    db: &PgPool,
    user_id: &str,
    device_id: Option<&str>,
    bundle_signing_key: Option<&SigningKey>,
    kt_head_signer: Option<&construct_crypto::server_trust::DelegatedSigner>,
    // When false, serve an SPK-only bundle without consuming a one-time pre-key. Used by the
    // OTPK-drain guard: above the drain threshold we degrade to SPK-only (forward-secrecy
    // reduced but session init still works) instead of rejecting — this preserves availability
    // and removes the targeted-DoS amplification a hard reject would create. Mirrors the natural
    // fallback when a device's OTPKs are genuinely exhausted.
    consume_otpk: bool,
) -> Result<Option<PreKeyBundle>> {
    // First, get device info (including Kyber SPK columns added in migration 028)
    let device = if let Some(did) = device_id {
        sqlx::query_as::<_, DeviceRow>(
            r#"
            SELECT device_id, identity_public, verifying_key, signed_prekey_public,
                   signed_prekey_id, signed_prekey_signature, crypto_suites->>0 AS crypto_suite, registered_at,
                   kyber_signed_pre_key, kyber_signed_pre_key_id, kyber_signed_pre_key_signature,
                   kyber_signed_pre_key_created_at,
                   spk_uploaded_at, spk_rotation_epoch, kyber_spk_uploaded_at, kyber_spk_rotation_epoch,
                   hybrid_identity_key, hybrid_identity_signature,
                   signed_prekey_hybrid_signature, kyber_signed_pre_key_hybrid_signature,
                   supports_pq_ratchet, device_certificate
            FROM devices
            WHERE device_id = $1 AND user_id = $2::uuid AND is_active = true
            "#,
        )
        .bind(did)
        .bind(user_id)
        .fetch_optional(db)
        .await?
    } else {
        // Get primary device (first registered)
        sqlx::query_as::<_, DeviceRow>(
            r#"
            SELECT device_id, identity_public, verifying_key, signed_prekey_public,
                   signed_prekey_id, signed_prekey_signature, crypto_suites->>0 AS crypto_suite, registered_at,
                   kyber_signed_pre_key, kyber_signed_pre_key_id, kyber_signed_pre_key_signature,
                   kyber_signed_pre_key_created_at,
                   spk_uploaded_at, spk_rotation_epoch, kyber_spk_uploaded_at, kyber_spk_rotation_epoch,
                   hybrid_identity_key, hybrid_identity_signature,
                   signed_prekey_hybrid_signature, kyber_signed_pre_key_hybrid_signature,
                   supports_pq_ratchet, device_certificate
            FROM devices
            WHERE user_id = $1::uuid AND is_active = true
            ORDER BY registered_at ASC
            LIMIT 1
            "#,
        )
        .bind(user_id)
        .fetch_optional(db)
        .await?
    };

    let device = match device {
        Some(d) => d,
        None => return Ok(None),
    };

    // Try to consume a one-time pre-key (skip expired ones from a previous replace_existing).
    // FOR UPDATE SKIP LOCKED prevents two concurrent GetPreKeyBundle calls from burning the same key.
    // Skipped entirely when `consume_otpk` is false (drain guard → SPK-only bundle).
    let otp = if consume_otpk {
        sqlx::query_as::<_, OneTimePreKeyRow>(
            r#"
            DELETE FROM one_time_prekeys
            WHERE (device_id, key_id) = (
                SELECT device_id, key_id FROM one_time_prekeys
                WHERE device_id = $1
                  AND is_expired = false
                ORDER BY uploaded_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            RETURNING key_id, public_key
            "#,
        )
        .bind(&device.device_id)
        .fetch_optional(db)
        .await?
    } else {
        None
    };

    // Counted here rather than at the call site because this is the only place a
    // key actually leaves the pool: `consume_otpk` false (drain guard) and an
    // empty pool both land in the `None` branch, and neither is a consumption.
    if otp.is_some() {
        construct_metrics::OTPK_CONSUMED_TOTAL.inc();
    }

    // Try to consume a Kyber one-time pre-key (soft-delete, same pattern as classic OTPK)
    let mut kyber_otp = if consume_otpk {
        sqlx::query_as::<_, KyberOneTimePreKeyRow>(
            r#"
            UPDATE kyber_one_time_pre_keys
            SET is_expired = true, expired_at = NOW()
            WHERE (device_id, key_id) = (
                SELECT device_id, key_id FROM kyber_one_time_pre_keys
                WHERE device_id = $1
                  AND is_expired = false
                ORDER BY uploaded_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            RETURNING key_id, public_key, signature, created_at, hybrid_signature
            "#,
        )
        .bind(&device.device_id)
        .fetch_optional(db)
        .await?
    } else {
        None
    };

    let mut bundle = PreKeyBundle {
        device_id: device.device_id,
        identity_key: device.identity_public,
        verifying_key: device.verifying_key,
        signed_prekey: device.signed_prekey_public,
        signed_prekey_id: device.signed_prekey_id as u32,
        signed_prekey_signature: device.signed_prekey_signature.unwrap_or_default(),
        one_time_prekey_id: otp.as_ref().map(|k| k.key_id as u32),
        one_time_prekey: otp.map(|k| k.public_key),
        crypto_suite: device.crypto_suite,
        registered_at: device.registered_at,
        kyber_pre_key: device.kyber_signed_pre_key,
        kyber_pre_key_id: device.kyber_signed_pre_key_id.map(|id| id as u32),
        kyber_pre_key_signature: device.kyber_signed_pre_key_signature,
        kyber_one_time_pre_key: kyber_otp
            .as_mut()
            .map(|k| std::mem::take(&mut k.public_key)),
        kyber_one_time_pre_key_id: kyber_otp.as_ref().map(|k| k.key_id as u32),
        kyber_pre_key_created_at: device
            .kyber_signed_pre_key_created_at
            .map(|t| t.max(0) as u64),
        kyber_one_time_pre_key_signature: kyber_otp
            .as_mut()
            .map(|k| std::mem::take(&mut k.signature)),
        kyber_one_time_pre_key_created_at: kyber_otp
            .as_ref()
            .and_then(|k| k.created_at)
            .map(|t| t.max(0) as u64),
        kyber_one_time_pre_key_hybrid_signature: kyber_otp.and_then(|k| k.hybrid_signature),
        spk_uploaded_at: device.spk_uploaded_at,
        spk_rotation_epoch: device.spk_rotation_epoch as u32,
        kyber_spk_uploaded_at: device.kyber_spk_uploaded_at,
        kyber_spk_rotation_epoch: device.kyber_spk_rotation_epoch as u32,
        bundle_signature: None,
        kt_proof: None,
        hybrid_identity_key: device.hybrid_identity_key,
        hybrid_identity_signature: device.hybrid_identity_signature,
        signed_prekey_hybrid_signature: device.signed_prekey_hybrid_signature,
        kyber_pre_key_hybrid_signature: device.kyber_signed_pre_key_hybrid_signature,
        hybrid_kt_proof: None,
        kt_tree_head: None,
        supports_pq_ratchet: device.supports_pq_ratchet,
        device_certificate: device.device_certificate,
    };
    bundle.bundle_signature = bundle_signing_key.map(|sk| sign_bundle(&bundle, sk));
    if let Some(sk) = bundle_signing_key {
        attach_kt_proofs(db, &mut bundle, sk, kt_head_signer).await;
    }
    warn_if_spk_aging(&bundle);
    Ok(Some(bundle))
}

/// Attach the KT proofs and their signed head. KT is defense-in-depth, never fatal: a failure is
/// logged and the bundle goes without proofs.
async fn attach_kt_proofs(
    db: &PgPool,
    bundle: &mut PreKeyBundle,
    signing_key: &SigningKey,
    head_signer: Option<&construct_crypto::server_trust::DelegatedSigner>,
) {
    match crate::kt::build_kt_proofs(
        db,
        &bundle.device_id,
        &bundle.identity_key,
        bundle.hybrid_identity_key.as_deref(),
        signing_key,
        head_signer,
        Utc::now().timestamp(),
    )
    .await
    {
        Ok(proofs) => {
            bundle.kt_proof = Some(proofs.identity);
            bundle.hybrid_kt_proof = proofs.hybrid;
            bundle.kt_tree_head = proofs.head;
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                device_hash = %construct_config::log_id(&bundle.device_id),
                "KT proof generation failed",
            )
        }
    }
}

/// Get pre-key bundles for all devices of a user
/// What a batch bundle fetch answered.
///
/// Three lists that are **not** subsets of one another, which is why they are named rather than
/// returned as a tuple: `bundles` is what could be built, `unavailable` is what exists but had no
/// keys to give, and `active_devices` is the account's device set — the only one of the three a
/// caller may prune against. See `GetPreKeyBundlesResponse.active_devices` in construct-protos.
pub struct PreKeyBundleSet {
    pub bundles: Vec<PreKeyBundle>,
    pub unavailable: Vec<String>,
    pub active_devices: Vec<String>,
}

pub async fn get_prekey_bundles(
    db: &PgPool,
    user_id: &str,
    device_ids: Option<&[String]>,
    bundle_signing_key: Option<&SigningKey>,
    kt_head_signer: Option<&construct_crypto::server_trust::DelegatedSigner>,
    // See `get_prekey_bundle`: false ⇒ SPK-only bundles (drain guard), no OTPK consumed.
    consume_otpk: bool,
) -> Result<PreKeyBundleSet> {
    // The account's device set, asked separately and always — `device_ids` narrows the bundle
    // query below, and deriving the set from a narrowed answer would report "these are the only
    // devices" about a query that only asked after some of them. Cheap: one indexed column.
    let active_devices: Vec<String> = sqlx::query_scalar(
        "SELECT device_id FROM devices WHERE user_id = $1::uuid AND is_active = true",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;

    let devices: Vec<DeviceRow> = if let Some(ids) = device_ids {
        sqlx::query_as(
            r#"
            SELECT device_id, identity_public, verifying_key, signed_prekey_public,
                   signed_prekey_id, signed_prekey_signature, crypto_suites->>0 AS crypto_suite, registered_at,
                   kyber_signed_pre_key, kyber_signed_pre_key_id, kyber_signed_pre_key_signature,
                   kyber_signed_pre_key_created_at,
                   spk_uploaded_at, spk_rotation_epoch, kyber_spk_uploaded_at, kyber_spk_rotation_epoch,
                   hybrid_identity_key, hybrid_identity_signature,
                   signed_prekey_hybrid_signature, kyber_signed_pre_key_hybrid_signature,
                   supports_pq_ratchet, device_certificate
            FROM devices
            WHERE user_id = $1::uuid AND device_id = ANY($2) AND is_active = true
            "#,
        )
        .bind(user_id)
        .bind(ids)
        .fetch_all(db)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT device_id, identity_public, verifying_key, signed_prekey_public,
                   signed_prekey_id, signed_prekey_signature, crypto_suites->>0 AS crypto_suite, registered_at,
                   kyber_signed_pre_key, kyber_signed_pre_key_id, kyber_signed_pre_key_signature,
                   kyber_signed_pre_key_created_at,
                   spk_uploaded_at, spk_rotation_epoch, kyber_spk_uploaded_at, kyber_spk_rotation_epoch,
                   hybrid_identity_key, hybrid_identity_signature,
                   signed_prekey_hybrid_signature, kyber_signed_pre_key_hybrid_signature,
                   supports_pq_ratchet, device_certificate
            FROM devices
            WHERE user_id = $1::uuid AND is_active = true
            "#,
        )
        .bind(user_id)
        .fetch_all(db)
        .await?
    };

    let mut bundles = Vec::new();
    let mut unavailable = Vec::new();

    for device in devices {
        // Try to get one-time pre-key (skip expired ones from a previous replace_existing).
        // FOR UPDATE SKIP LOCKED prevents two concurrent requests from burning the same key.
        // Skipped when `consume_otpk` is false (drain guard → SPK-only bundle).
        let otp = if consume_otpk {
            sqlx::query_as::<_, OneTimePreKeyRow>(
                r#"
                DELETE FROM one_time_prekeys
                WHERE (device_id, key_id) = (
                    SELECT device_id, key_id FROM one_time_prekeys
                    WHERE device_id = $1
                      AND is_expired = false
                    ORDER BY uploaded_at ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING key_id, public_key
                "#,
            )
            .bind(&device.device_id)
            .fetch_optional(db)
            .await?
        } else {
            None
        };

        // Same count in the batch path. Two call sites is the price of the two
        // query shapes; missing this one would have made the metric read low by
        // however much of the fleet fetches bundles in batches.
        if otp.is_some() {
            construct_metrics::OTPK_CONSUMED_TOTAL.inc();
        }

        // Try to consume a Kyber OTPK for this device
        let mut kyber_otp = if consume_otpk {
            sqlx::query_as::<_, KyberOneTimePreKeyRow>(
                r#"
                UPDATE kyber_one_time_pre_keys
                SET is_expired = true, expired_at = NOW()
                WHERE (device_id, key_id) = (
                    SELECT device_id, key_id FROM kyber_one_time_pre_keys
                    WHERE device_id = $1
                      AND is_expired = false
                    ORDER BY uploaded_at ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING key_id, public_key, signature, created_at, hybrid_signature
                "#,
            )
            .bind(&device.device_id)
            .fetch_optional(db)
            .await?
        } else {
            None
        };

        let mut bundle = PreKeyBundle {
            device_id: device.device_id,
            identity_key: device.identity_public,
            verifying_key: device.verifying_key,
            signed_prekey: device.signed_prekey_public,
            signed_prekey_id: device.signed_prekey_id as u32,
            signed_prekey_signature: device.signed_prekey_signature.unwrap_or_default(),
            one_time_prekey_id: otp.as_ref().map(|k| k.key_id as u32),
            one_time_prekey: otp.map(|k| k.public_key),
            crypto_suite: device.crypto_suite,
            registered_at: device.registered_at,
            kyber_pre_key: device.kyber_signed_pre_key,
            kyber_pre_key_id: device.kyber_signed_pre_key_id.map(|id| id as u32),
            kyber_pre_key_signature: device.kyber_signed_pre_key_signature,
            kyber_one_time_pre_key: kyber_otp
                .as_mut()
                .map(|k| std::mem::take(&mut k.public_key)),
            kyber_one_time_pre_key_id: kyber_otp.as_ref().map(|k| k.key_id as u32),
            kyber_pre_key_created_at: device
                .kyber_signed_pre_key_created_at
                .map(|t| t.max(0) as u64),
            kyber_one_time_pre_key_signature: kyber_otp
                .as_mut()
                .map(|k| std::mem::take(&mut k.signature)),
            kyber_one_time_pre_key_created_at: kyber_otp
                .as_ref()
                .and_then(|k| k.created_at)
                .map(|t| t.max(0) as u64),
            kyber_one_time_pre_key_hybrid_signature: kyber_otp.and_then(|k| k.hybrid_signature),
            spk_uploaded_at: device.spk_uploaded_at,
            spk_rotation_epoch: device.spk_rotation_epoch as u32,
            kyber_spk_uploaded_at: device.kyber_spk_uploaded_at,
            kyber_spk_rotation_epoch: device.kyber_spk_rotation_epoch as u32,
            bundle_signature: None,
            kt_proof: None,
            hybrid_identity_key: device.hybrid_identity_key,
            hybrid_identity_signature: device.hybrid_identity_signature,
            signed_prekey_hybrid_signature: device.signed_prekey_hybrid_signature,
            kyber_pre_key_hybrid_signature: device.kyber_signed_pre_key_hybrid_signature,
            hybrid_kt_proof: None,
            kt_tree_head: None,
            supports_pq_ratchet: device.supports_pq_ratchet,
            device_certificate: device.device_certificate,
        };
        bundle.bundle_signature = bundle_signing_key.map(|sk| sign_bundle(&bundle, sk));
        if let Some(sk) = bundle_signing_key {
            attach_kt_proofs(db, &mut bundle, sk, kt_head_signer).await;
        }
        warn_if_spk_aging(&bundle);
        bundles.push(bundle);
    }

    // Check for requested but unavailable devices
    if let Some(ids) = device_ids {
        let found: std::collections::HashSet<_> = bundles.iter().map(|b| &b.device_id).collect();
        for id in ids {
            if !found.contains(id) {
                unavailable.push(id.clone());
            }
        }
    }

    Ok(PreKeyBundleSet {
        bundles,
        unavailable,
        active_devices,
    })
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    device_id: String,
    identity_public: Vec<u8>,
    verifying_key: Vec<u8>,
    signed_prekey_public: Vec<u8>,
    signed_prekey_id: i32,
    signed_prekey_signature: Option<Vec<u8>>,
    crypto_suite: String,
    registered_at: DateTime<Utc>,
    // Kyber SPK columns (nullable, added in migration 028)
    kyber_signed_pre_key: Option<Vec<u8>>,
    kyber_signed_pre_key_id: Option<i32>,
    kyber_signed_pre_key_signature: Option<Vec<u8>>,
    // Signed creation time of the Kyber SPK (migration 071)
    kyber_signed_pre_key_created_at: Option<i64>,
    // SPK timestamp and epoch columns (nullable, added in migration 031)
    spk_uploaded_at: Option<DateTime<Utc>>,
    spk_rotation_epoch: i32,
    kyber_spk_uploaded_at: Option<DateTime<Utc>>,
    kyber_spk_rotation_epoch: i32,
    // Hybrid PQ identity columns (nullable, added in migration 053)
    hybrid_identity_key: Option<Vec<u8>>,
    hybrid_identity_signature: Option<Vec<u8>>,
    signed_prekey_hybrid_signature: Option<Vec<u8>>,
    kyber_signed_pre_key_hybrid_signature: Option<Vec<u8>>,

    // PQ ratchet capability (additive, for Suite 3)
    supports_pq_ratchet: bool,

    // Another device of the account vouching for this one (migration 074)
    device_certificate: Option<Vec<u8>>,
}

#[derive(sqlx::FromRow)]
struct OneTimePreKeyRow {
    key_id: i32,
    public_key: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct KyberOneTimePreKeyRow {
    key_id: i32,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    // Migration 071. Nullable in the schema; every row written since carries both.
    created_at: Option<i64>,
    hybrid_signature: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keys::now_secs;
    use crate::core::prekeys::{upload_kyber_signed_prekey, upload_prekeys};
    use crate::core::test_support::*;

    #[cfg(all(unix, feature = "allocation-profile"))]
    mod bundle_profile;

    // ── SPK wake-push threshold tests (no DB) ────────────────────────────────

    fn make_bundle_for_wake_test(
        spk_age_days: Option<f64>,
        kyber_spk_age_days: Option<f64>,
    ) -> PreKeyBundle {
        let now = Utc::now();
        PreKeyBundle {
            device_id: "test-device".into(),
            identity_key: vec![],
            verifying_key: vec![],
            signed_prekey: vec![],
            signed_prekey_id: 0,
            signed_prekey_signature: vec![],
            one_time_prekey: None,
            one_time_prekey_id: None,
            crypto_suite: "Curve25519+Ed25519".into(),
            registered_at: now,
            kyber_pre_key: None,
            kyber_pre_key_id: None,
            kyber_pre_key_signature: None,
            kyber_one_time_pre_key: None,
            kyber_one_time_pre_key_id: None,
            kyber_pre_key_created_at: None,
            kyber_one_time_pre_key_signature: None,
            kyber_one_time_pre_key_created_at: None,
            kyber_one_time_pre_key_hybrid_signature: None,
            spk_uploaded_at: spk_age_days.map(|d| now - chrono::Duration::days(d as i64)),
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: kyber_spk_age_days
                .map(|d| now - chrono::Duration::days(d as i64)),
            kyber_spk_rotation_epoch: 0,
            bundle_signature: None,
            kt_proof: None,
            hybrid_identity_key: None,
            hybrid_identity_signature: None,
            signed_prekey_hybrid_signature: None,
            kyber_pre_key_hybrid_signature: None,
            hybrid_kt_proof: None,
            kt_tree_head: None,
            supports_pq_ratchet: false,
            device_certificate: None,
        }
    }

    #[test]
    fn test_spk_wake_fires_when_spk_age_exceeds_threshold() {
        let bundle = make_bundle_for_wake_test(Some(22.0), None);
        assert!(spk_is_stale_enough_for_wake(&bundle));
    }

    #[test]
    fn test_spk_wake_fires_when_kyber_spk_age_exceeds_threshold() {
        let bundle = make_bundle_for_wake_test(None, Some(22.0));
        assert!(spk_is_stale_enough_for_wake(&bundle));
    }

    #[test]
    fn test_spk_wake_does_not_fire_for_fresh_spk() {
        let bundle = make_bundle_for_wake_test(Some(5.0), None);
        assert!(!spk_is_stale_enough_for_wake(&bundle));
    }

    #[test]
    fn test_spk_wake_does_not_fire_for_no_timestamps() {
        let bundle = make_bundle_for_wake_test(None, None);
        assert!(!spk_is_stale_enough_for_wake(&bundle));
    }

    #[test]
    fn test_spk_wake_fires_when_either_spk_is_stale() {
        let bundle = make_bundle_for_wake_test(Some(5.0), Some(22.0));
        assert!(spk_is_stale_enough_for_wake(&bundle));
    }

    #[test]
    fn test_spk_wake_boundary_just_below_threshold() {
        let bundle = make_bundle_for_wake_test(Some(20.99), None);
        assert!(!spk_is_stale_enough_for_wake(&bundle));
    }

    // ── PQXDH v2 Kyber keys through the database ────────────────────────────

    /// Upload → bundle, for the fields PQXDH v2 added: what the device signed comes back exactly,
    /// and it verifies the way an initiator will verify it.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_pqxdh_v2_kyber_keys_round_trip_through_the_bundle() {
        let db = get_test_db().await;
        let device = SigningDevice::new();
        let (device_id, user_id) = insert_signing_device(&db, &device, true).await;
        let now = now_secs();

        let spk = device.kyber_key(1, now - 60);
        upload_kyber_signed_prekey(
            &mut db.acquire().await.unwrap(),
            &device_id,
            spk.key_id,
            &spk.public_key,
            &spk.signature,
            spk.created_at,
            Some(&spk.hybrid_signature),
        )
        .await
        .unwrap();

        let otpk = device.kyber_key(7, now - 30);
        upload_prekeys(&db, &device_id, &[], false, std::slice::from_ref(&otpk))
            .await
            .unwrap();

        // A key without a signed time is a pre-v2 upload, and nothing is stored for it.
        let mut unsigned_time = device.kyber_key(8, now);
        unsigned_time.created_at = 0;
        assert!(
            upload_prekeys(&db, &device_id, &[], false, &[unsigned_time])
                .await
                .is_err()
        );

        let bundle = get_prekey_bundle(
            &db,
            &user_id.to_string(),
            Some(&device_id),
            None,
            None,
            true,
        )
        .await
        .unwrap()
        .expect("bundle");

        assert_eq!(
            bundle.kyber_pre_key.as_deref(),
            Some(spk.public_key.as_slice())
        );
        assert_eq!(bundle.kyber_pre_key_created_at, Some(spk.created_at));
        assert_eq!(
            bundle.kyber_pre_key_hybrid_signature.as_deref(),
            Some(spk.hybrid_signature.as_slice())
        );
        assert_eq!(bundle.kyber_one_time_pre_key_id, Some(otpk.key_id));
        assert_eq!(
            bundle.kyber_one_time_pre_key_created_at,
            Some(otpk.created_at)
        );

        let served_otpk = bundle.kyber_one_time_pre_key.unwrap();
        let created_at = bundle.kyber_one_time_pre_key_created_at.unwrap();
        construct_crypto::pqc::verify_kyber_prekey_signature_v2(
            &bundle.verifying_key,
            created_at,
            &served_otpk,
            &bundle.kyber_one_time_pre_key_signature.unwrap(),
        )
        .unwrap();
        construct_crypto::pqc::verify_hybrid_kyber_prekey_signature_v2(
            bundle.hybrid_identity_key.as_deref().unwrap(),
            created_at,
            &served_otpk,
            &bundle.kyber_one_time_pre_key_hybrid_signature.unwrap(),
        )
        .unwrap();

        // Consumed: the next bundle has no one-time key left to give.
        let next = get_prekey_bundle(
            &db,
            &user_id.to_string(),
            Some(&device_id),
            None,
            None,
            true,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(next.kyber_one_time_pre_key.is_none());
        assert!(next.kyber_one_time_pre_key_signature.is_none());
    }

    // ── Key Transparency leaf positions (require PostgreSQL) ──────────────────

    /// A device row a leaf can reference — the schema as migrated today (`device_id` is 32
    /// characters; `insert_test_device` above predates that and no longer inserts).
    async fn insert_kt_test_device(db: &PgPool) -> String {
        let device_id = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO devices (device_id, server_hostname, verifying_key, identity_public, signed_prekey_public)
             VALUES ($1, 'test', $2, $2, $2)",
        )
        .bind(&device_id)
        .bind(device_id.as_bytes())
        .execute(db)
        .await
        .expect("insert device");
        device_id
    }

    /// Burn `n` values of the `kt_leaves.id` sequence — the hole a rolled-back insert leaves.
    async fn burn_kt_ids(db: &PgPool, n: usize) {
        for _ in 0..n {
            sqlx::query("SELECT nextval(pg_get_serial_sequence('kt_leaves', 'id'))")
                .execute(db)
                .await
                .expect("nextval");
        }
    }

    /// A leaf appended after a hole in the `id` sequence is proved at its own position.
    ///
    /// Until migration 073 the index was `id - 1` and the tree was the leaves in `id` order, so
    /// after a hole the proof named another leaf's position and every client rejected it
    /// (`inclusionProofInvalid`, 2026-10-13). Mutation: return `id - 1` again — this fails.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_kt_leaf_after_a_sequence_hole_is_proved_at_its_own_position() {
        let db = get_test_db().await;
        let before = insert_kt_test_device(&db).await;
        crate::kt::db_ensure_leaf(
            &db,
            &before,
            crate::kt::LEAF_KIND_IDENTITY,
            crate::kt::leaf_hash(&before, &[1u8; 32]),
        )
        .await
        .unwrap();

        burn_kt_ids(&db, 3).await;

        let after = insert_kt_test_device(&db).await;
        let key = [2u8; 32];
        let leaf = crate::kt::leaf_hash(&after, &key);
        let index = crate::kt::db_ensure_leaf(&db, &after, crate::kt::LEAF_KIND_IDENTITY, leaf)
            .await
            .unwrap();

        let leaves = crate::kt::db_get_all_leaves(&db).await.unwrap();
        assert_eq!(leaves[index as usize], leaf, "the index names this leaf");
        let (proof, root) = crate::kt::generate_inclusion_proof(&leaves, index as usize).unwrap();
        assert!(crate::kt::verify_inclusion(
            &leaf,
            &proof,
            index as usize,
            leaves.len(),
            &root
        ));
    }

    /// Two first fetches of a new device at once append its leaf once, at one position.
    ///
    /// Mutation: drop the advisory lock — the two appends race to the same `max + 1` and the
    /// unique index refuses one, or the check-then-insert appends the leaf twice.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_kt_concurrent_first_fetches_append_one_leaf() {
        let db = get_test_db().await;
        let device = insert_kt_test_device(&db).await;
        let leaf = crate::kt::leaf_hash(&device, &[3u8; 32]);

        let (a, b) = tokio::join!(
            crate::kt::db_ensure_leaf(&db, &device, crate::kt::LEAF_KIND_IDENTITY, leaf),
            crate::kt::db_ensure_leaf(&db, &device, crate::kt::LEAF_KIND_IDENTITY, leaf),
        );
        assert_eq!(a.unwrap(), b.unwrap());

        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM kt_leaves WHERE device_id = $1")
            .bind(&device)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    // ── One-time pre-key handout and sweep (DB) ──────────────────────────────

    /// FOR UPDATE SKIP LOCKED: a fetch never waits on, or gets, a key another fetch holds.
    /// The other fetch is a transaction holding the oldest key's row lock.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn a_fetch_skips_a_key_another_fetch_holds_and_none_is_handed_out_twice() {
        let db = get_test_db().await;
        let (device_id, user_id) = insert_test_device_with_user(&db).await;
        upload_prekeys(&db, &device_id, &make_prekeys(2), false, &[])
            .await
            .unwrap();
        let user_id = user_id.to_string();
        let fetch = || async {
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                get_prekey_bundle(&db, &user_id, Some(&device_id), None, None, true),
            )
            .await
            .expect("a fetch does not wait on a held key")
            .unwrap()
            .expect("bundle")
            .one_time_prekey_id
        };

        let mut holder = db.begin().await.unwrap();
        let held: i32 = sqlx::query_scalar(
            "SELECT key_id FROM one_time_prekeys WHERE device_id = $1
             ORDER BY uploaded_at ASC, key_id ASC LIMIT 1 FOR UPDATE",
        )
        .bind(&device_id)
        .fetch_one(&mut *holder)
        .await
        .unwrap();
        let while_held = fetch().await;
        holder.rollback().await.unwrap();
        let after = fetch().await;
        let empty = fetch().await;
        cleanup_device(&db, &device_id).await;

        let while_held = while_held.expect("the free key is handed out");
        assert_ne!(while_held as i32, held);
        assert_eq!(after, Some(held as u32));
        assert_eq!(empty, None);
    }
}
