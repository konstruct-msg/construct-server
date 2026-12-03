//! A device-link join request as it waits in Redis.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Pending device-link join request, held in Redis between `SubmitJoinRequest`
/// (joining device) and `ApproveJoinRequest` (approving phone).
///
/// Key material is `Vec<u8>` end-to-end: the wire carries proto `bytes`, so
/// re-encoding it as base64 just to sit in Redis would reintroduce the encoding
/// this migration removes. Serialized with MessagePack rather than JSON — JSON
/// has no binary type, so serde would base64 these fields right back.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct JoinRequestData {
    pub(crate) pending_device_id: String,
    pub(crate) identity_public: Vec<u8>,
    pub(crate) verifying_key: Vec<u8>,
    pub(crate) signed_prekey_public: Vec<u8>,
    pub(crate) signed_prekey_signature: Vec<u8>,
    pub(crate) device_name: String,
    pub(crate) platform: String,
}

/// Pre-migration Redis shape: JSON with the key material base64'd into strings.
/// Only used to read entries written by the previous build — a join request has a
/// 10-minute TTL, so this can be deleted one release after the rollout.
#[derive(Debug, Deserialize)]
struct LegacyJoinRequestData {
    pending_device_id: String,
    identity_public_b64: String,
    verifying_key_b64: String,
    signed_prekey_public_b64: String,
    signed_prekey_signature_b64: String,
    device_name: String,
    platform: String,
}

impl JoinRequestData {
    /// Decodes a stored join request, accepting both the current MessagePack shape
    /// and the legacy base64-in-JSON one so a rolling deploy does not strand the
    /// requests already sitting in Redis.
    pub(crate) fn decode_stored(payload: &[u8]) -> Result<Self, String> {
        if let Ok(data) = rmp_serde::from_slice::<Self>(payload) {
            return Ok(data);
        }

        let legacy: LegacyJoinRequestData = serde_json::from_slice(payload)
            .map_err(|e| format!("neither msgpack nor legacy json: {e}"))?;

        let b64 = base64::engine::general_purpose::STANDARD;
        let decode = |s: &str, field: &str| {
            b64.decode(s)
                .map_err(|_| format!("invalid base64 in legacy {field}"))
        };

        Ok(Self {
            pending_device_id: legacy.pending_device_id,
            identity_public: decode(&legacy.identity_public_b64, "identity_public_b64")?,
            verifying_key: decode(&legacy.verifying_key_b64, "verifying_key_b64")?,
            signed_prekey_public: decode(
                &legacy.signed_prekey_public_b64,
                "signed_prekey_public_b64",
            )?,
            signed_prekey_signature: decode(
                &legacy.signed_prekey_signature_b64,
                "signed_prekey_signature_b64",
            )?,
            device_name: legacy.device_name,
            platform: legacy.platform,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_join_request() -> JoinRequestData {
        JoinRequestData {
            pending_device_id: "4e1f9dbe209c1bedb33ee32dda5a28f0".to_string(),
            identity_public: vec![0x11; 32],
            verifying_key: vec![0x22; 32],
            signed_prekey_public: vec![0x33; 32],
            signed_prekey_signature: vec![0x44; 64],
            device_name: "MacBook Pro".to_string(),
            platform: "macos".to_string(),
        }
    }

    #[test]
    fn join_request_round_trips_through_msgpack() {
        let original = sample_join_request();
        let encoded = rmp_serde::to_vec_named(&original).expect("encode");
        let decoded = JoinRequestData::decode_stored(&encoded).expect("decode");

        assert_eq!(decoded.identity_public, original.identity_public);
        assert_eq!(decoded.verifying_key, original.verifying_key);
        assert_eq!(decoded.signed_prekey_public, original.signed_prekey_public);
        assert_eq!(
            decoded.signed_prekey_signature,
            original.signed_prekey_signature
        );
        assert_eq!(decoded.pending_device_id, original.pending_device_id);
        assert_eq!(decoded.platform, original.platform);
    }

    /// A rolling deploy leaves entries written by the previous build in Redis for up
    /// to the 10-minute TTL; they must still approve rather than 500.
    #[test]
    fn join_request_decodes_legacy_base64_json() {
        let original = sample_join_request();
        let b64 = base64::engine::general_purpose::STANDARD;
        let legacy = serde_json::json!({
            "pending_device_id": original.pending_device_id,
            "identity_public_b64": b64.encode(&original.identity_public),
            "verifying_key_b64": b64.encode(&original.verifying_key),
            "signed_prekey_public_b64": b64.encode(&original.signed_prekey_public),
            "signed_prekey_signature_b64": b64.encode(&original.signed_prekey_signature),
            "device_name": original.device_name,
            "platform": original.platform,
        })
        .to_string();

        let decoded = JoinRequestData::decode_stored(legacy.as_bytes()).expect("decode legacy");
        assert_eq!(decoded.identity_public, original.identity_public);
        assert_eq!(
            decoded.signed_prekey_signature,
            original.signed_prekey_signature
        );
        assert_eq!(decoded.device_name, original.device_name);
    }

    #[test]
    fn join_request_rejects_garbage() {
        assert!(JoinRequestData::decode_stored(b"not a payload").is_err());
        assert!(JoinRequestData::decode_stored(&[]).is_err());
    }
}
