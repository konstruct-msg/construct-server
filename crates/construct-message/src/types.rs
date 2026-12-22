use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Dual-format bytes for Redis MessagePack envelopes.
///
/// **Write:** MessagePack `bin` via `serde_bytes` (no base64).
/// **Read:** accept `bin` (new) or `str` (legacy). Legacy strings are base64-decoded
/// when valid; otherwise kept as UTF-8 bytes (control labels / receipt JSON).
/// See construct-docs `backend/SEALED_INNER_BINARY_STORAGE_SPEC.md`.
mod payload_bytes {
    use base64::Engine;
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub(super) fn decode_legacy_str(v: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(v)
            .unwrap_or_else(|_| v.as_bytes().to_vec())
    }

    pub fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde_bytes::serialize(value, serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DualVisitor;

        impl<'de> Visitor<'de> for DualVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("MessagePack bin, byte array, or legacy base64/UTF-8 string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
                Ok(decode_legacy_str(v))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Vec<u8>, E> {
                Ok(decode_legacy_str(&v))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Vec<u8>, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(DualVisitor)
    }
}

mod optional_payload_bytes {
    use super::payload_bytes;
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => payload_bytes::serialize(bytes, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptVisitor;

        impl<'de> Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("optional MessagePack bin or legacy base64 string")
            }

            fn visit_none<E: de::Error>(self) -> Result<Option<Vec<u8>>, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Option<Vec<u8>>, E> {
                Ok(None)
            }

            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Option<Vec<u8>>, D2::Error> {
                payload_bytes::deserialize(deserializer).map(Some)
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Option<Vec<u8>>, E> {
                Ok(Some(v.to_vec()))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Option<Vec<u8>>, E> {
                Ok(Some(v))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Option<Vec<u8>>, E> {
                Ok(Some(payload_bytes::decode_legacy_str(v)))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Option<Vec<u8>>, E> {
                Ok(Some(payload_bytes::decode_legacy_str(&v)))
            }

            fn visit_seq<A>(self, seq: A) -> Result<Option<Vec<u8>>, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                // Delegate to required dual visitor via deserialize_any on a seq —
                // reconstruct by re-using payload_bytes through a tiny adapter.
                let bytes = payload_bytes_seq(seq)?;
                Ok(Some(bytes))
            }
        }

        fn payload_bytes_seq<'de, A: de::SeqAccess<'de>>(mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }

        deserializer.deserialize_any(OptVisitor)
    }
}

/// Type of message being sent
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum MessageType {
    /// 1-on-1 chat using Double Ratchet protocol (current implementation)
    DirectMessage,

    /// Control message (END_SESSION, etc.) - Phase 4.5
    ControlMessage,

    /// MLS group message (application message)
    MLSMessage,

    /// MLS KeyPackage for adding user to group
    MLSKeyPackage,

    /// MLS Welcome message for new group members
    MLSWelcome,

    /// MLS Commit (group state change)
    MLSCommit,

    /// MLS Proposal (proposed group change)
    MLSProposal,

    /// Federated S2S message from another server
    FederatedMessage,

    /// Sealed sender message — sender identity is hidden from server.
    /// `sender_id` is empty; recipient extracted from SealedInner.recipient_user_id.
    SealedSender,

    /// Delivery receipt relayed from recipient back to original sender.
    /// `sender_id` = original message sender (receives the receipt).
    /// `recipient_id` = receipt sender (who acknowledged the message).
    /// `encrypted_payload` = JSON-serialized receipt info.
    Receipt,

    /// Sender sync copy delivered to the sender's own other devices.
    /// Same encrypted payload structure as DirectMessage but sent to a device
    /// belonging to the sender (same user_id, different device_id).
    /// Client displays it as a sent bubble, not an incoming message.
    SenderSync,
}

/// Message envelope containing all message types
///
/// This structure is serialized to JSON and stored in Redis streams.
/// The partition key is derived from `recipient_id` to ensure ordering per user/group.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageEnvelope {
    // ===== Identification =====
    /// Unique message ID (UUID v4)
    pub message_id: String,

    /// Sender ID (user UUID) or server name for S2S messages
    pub sender_id: String,

    /// Recipient ID (user UUID) or group ID
    /// Used as partition key for ordering guarantees
    pub recipient_id: String,

    /// Unix timestamp in seconds
    pub timestamp: i64,

    // ===== Message Type =====
    /// Type discriminator for routing and processing
    pub message_type: MessageType,

    // ===== Double Ratchet (DirectMessage) Fields =====
    /// Ephemeral public key for DH ratchet (32 bytes, base64-encoded)
    /// Only present for DirectMessage type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_key: Option<String>,

    /// Message number in symmetric-key ratchet chain
    /// Only present for DirectMessage type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_number: Option<u32>,

    // ===== MLS Fields =====
    /// MLS opaque payload (binary data, base64-encoded)
    /// Only present for MLS* types
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mls_payload: Option<String>,

    /// MLS group ID (UUID)
    /// Only present for MLS* types
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,

    // ===== Common Fields =====
    /// Encrypted / control payload bytes (MessagePack `bin`).
    /// For DirectMessage: raw ciphertext (not base64).
    /// For ControlMessage: UTF-8 label (`SESSION_RESET`, `KEY_SYNC`, `END_SESSION`).
    /// For Receipt: UTF-8 JSON.
    /// For SealedSender: empty — payload lives only in `sealed_inner`.
    /// Legacy Redis entries may still carry a base64/UTF-8 string; dual-deser
    /// normalizes them to bytes (`payload_bytes`).
    #[serde(with = "payload_bytes")]
    pub encrypted_payload: Vec<u8>,

    /// SHA-256 hash for deduplication (message_id + encrypted_payload + ephemeral_key)
    pub content_hash: String,

    /// Cryptographic suite identifier
    /// 0 = ChaCha20-Poly1305 (Double Ratchet)
    /// 1+ = MLS cipher suites (TBD)
    #[serde(default)]
    pub crypto_suite_id: u16,

    // ===== Federation Fields =====
    /// Origin server name (e.g., "server.example.com")
    /// Only present for FederatedMessage type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_server: Option<String>,

    /// Whether this message came from S2S API (true) or local client (false)
    #[serde(default)]
    pub federated: bool,

    /// Ed25519 signature from origin server
    /// Only present for FederatedMessage type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_signature: Option<String>,

    // ===== Sealed Sender Fields =====
    /// True when this is a sealed-sender message. `sender_id` will be empty.
    #[serde(default)]
    pub is_sealed_sender: bool,

    /// Serialized `SealedInner` protobuf bytes — opaque to server.
    /// Contains recipient_user_id (plaintext for routing) + E2EE payload (opaque).
    /// Written as MessagePack `bin`. Legacy field name `sealedInnerB64` (base64
    /// string) is still accepted by the dual-format deserializer.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "sealedInnerB64",
        with = "optional_payload_bytes"
    )]
    pub sealed_inner: Option<Vec<u8>>,

    // ===== Anti-Spam Fields =====
    /// Override MAXLEN for recipient's offline queue.
    /// None = use default (10,000). Set to 100 when sender is TrustLevel::New
    /// to prevent spam flooding of recipient queues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queue_len: Option<i64>,

    /// Original proto ContentType value (from Envelope.content_type).
    /// Preserved on the Redis stream so egress paths can reconstruct the exact
    /// content_type the client sent (e.g. SESSION_RESET_INIT=24, SENDER_SYNC=23).
    /// None for legacy envelopes created before this field existed — egress
    /// falls back to inferring content_type from message_type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto_content_type: Option<i32>,

    // ===== Delivery Addressing =====
    /// The one device this envelope is for, from `Envelope.recipient_device`.
    ///
    /// `None` means "every active device of `recipient_id`", which is what the
    /// server did for every envelope before this field existed and still does
    /// for every envelope that does not carry one. A sender that knows which
    /// device it encrypted for says so here, and `dispatch_envelope` writes one
    /// mailbox instead of all of them.
    ///
    /// **Every server-generated envelope leaves this `None` on purpose.**
    /// Receipts, KEY_SYNC and federation ingress address a person, not a device:
    /// the server has no session with anyone and cannot have encrypted for one
    /// device rather than another. The `None`s in the constructors below are
    /// that decision, not an oversight.
    ///
    /// Never delivered onward — `convert_envelope_to_proto` blanks it, like
    /// `sender_device`. It is delivery addressing, not end-to-end meaning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_device: Option<String>,

    // ===== Order =====
    /// Where this server placed the message among everything it accepted, stamped once by
    /// `dispatch_envelope` and delivered in every copy's `server_metadata`. The sender gets the
    /// same position in its acknowledgement, so both sides sort the message to one place.
    ///
    /// `None` on entries written before this field existed (gone with the 7-day retention) and
    /// on envelopes that have not been dispatched yet: a client then falls back to its own key,
    /// as every client did before. construct-docs decisions/order-position-stamped-once-by-server.md.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_position: Option<OrderPosition>,
}

/// A message's place in the server's order: the server clock in milliseconds when it accepted the
/// message, moved on by one past the last position when the clock has not advanced, so no two
/// messages share one. Not the sender's clock and not a mailbox cursor: one value per accepted
/// message, the same in the sender's acknowledgement and in each delivered copy
/// (`server_timestamp` in both).
///
/// No tie-break counter: a count of messages accepted in the same millisecond would tell each
/// recipient how much else the server was handling. The `message_number` beside
/// `server_timestamp` stays 0, as it always was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OrderPosition {
    /// Server clock in milliseconds since the epoch when the message was accepted, or one past the
    /// last position handed out when that is later.
    pub server_ms: i64,
}

impl OrderPosition {
    /// Prefix of [`Self::to_marker`]: a marker written before positions existed holds a bare `1`,
    /// which must not read as the position one millisecond after the epoch.
    const MARKER_PREFIX: &'static str = "pos:";

    /// The position after `last` when the clock reads `now_ms`: the clock, or one past `last` when
    /// the clock stands still or stepped back, so two messages accepted one after the other never
    /// swap places or share one. A burst of more than one message per millisecond runs ahead of
    /// the clock by at most its own length and falls back once the clock passes it.
    pub fn next_after(last: Option<OrderPosition>, now_ms: i64) -> OrderPosition {
        match last {
            Some(last) if now_ms <= last.server_ms => OrderPosition {
                server_ms: last.server_ms + 1,
            },
            _ => OrderPosition { server_ms: now_ms },
        }
    }

    /// The text form kept as a dedup marker's value: `pos:<server_ms>`.
    pub fn to_marker(self) -> String {
        format!("{}{}", Self::MARKER_PREFIX, self.server_ms)
    }

    /// Reads [`Self::to_marker`]'s form. `None` for anything else, including the bare `1` a marker
    /// written before positions existed holds.
    pub fn from_marker(marker: &str) -> Option<OrderPosition> {
        Some(OrderPosition {
            server_ms: marker.strip_prefix(Self::MARKER_PREFIX)?.parse().ok()?,
        })
    }
}

impl MessageEnvelope {
    /// Create a new DirectMessage envelope (for Phase 1-2 compatibility)
    pub fn new_direct_message(
        message_id: String,
        sender_id: String,
        recipient_id: String,
        ephemeral_public_key: Vec<u8>,
        message_number: u32,
        encrypted_payload: Vec<u8>,
        content_hash: String,
    ) -> Self {
        Self {
            message_id,
            sender_id,
            recipient_id,
            timestamp: chrono::Utc::now().timestamp(),
            message_type: MessageType::DirectMessage,
            ephemeral_public_key: Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                ephemeral_public_key,
            )),
            message_number: Some(message_number),
            mls_payload: None,
            group_id: None,
            encrypted_payload,
            content_hash,
            crypto_suite_id: 0, // ChaCha20-Poly1305
            origin_server: None,
            federated: false,
            server_signature: None,
            is_sealed_sender: false,
            sealed_inner: None,
            max_queue_len: None,
            proto_content_type: None,
            recipient_device: None,
            order_position: None,
        }
    }

    /// Create a MessageEnvelope for a sealed-sender message.
    ///
    /// The server does NOT know the sender. `recipient_id` is extracted from the
    /// plaintext `SealedInner.recipient_user_id` field before calling this.
    /// The full `sealed_inner` bytes are stored opaquely for delivery to the client.
    ///
    /// `encrypted_payload` is left empty on purpose: egress already zeros it for
    /// sealed messages, and duplicating `sealed_inner` only bloated Redis.
    /// See construct-docs `backend/SEALED_INNER_BINARY_STORAGE_SPEC.md`.
    ///
    /// `recipient_device` comes from `SealedInner.recipient_device`, which the caller has
    /// already decoded to read `recipient_user_id`. Passing it separately rather than
    /// re-decoding here keeps this constructor's contract — "the routing fields, plus the
    /// opaque blob" — and keeps the decode in the one place that is allowed to do it.
    pub fn from_sealed_sender(
        message_id: String,
        recipient_id: String,
        recipient_device: Option<String>,
        sealed_inner: Vec<u8>,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(message_id.as_bytes());
        hasher.update(&sealed_inner);
        let content_hash = hex::encode(hasher.finalize());

        Self {
            message_id,
            sender_id: String::new(), // intentionally empty — sealed sender
            recipient_id,
            timestamp: chrono::Utc::now().timestamp(),
            message_type: MessageType::SealedSender,
            ephemeral_public_key: None,
            message_number: None,
            mls_payload: None,
            group_id: None,
            // Unused on the sealed path (payload lives in sealed_inner).
            encrypted_payload: Vec::new(),
            content_hash,
            crypto_suite_id: 0,
            origin_server: None,
            federated: false,
            server_signature: None,
            is_sealed_sender: true,
            sealed_inner: Some(sealed_inner),
            max_queue_len: None,
            proto_content_type: None,
            recipient_device,
            order_position: None,
        }
    }

    /// Create a KEY_SYNC control envelope.
    /// Recipient will perform a full X3DH re-init with `sender_user_id`.
    pub fn new_key_sync(sender_user_id: String, recipient_id: String) -> Self {
        let message_id = uuid::Uuid::new_v4().to_string();
        let payload = b"KEY_SYNC".to_vec();

        let mut hasher = Sha256::new();
        hasher.update(message_id.as_bytes());
        hasher.update(&payload);
        let content_hash = hex::encode(hasher.finalize());

        Self {
            message_id,
            sender_id: sender_user_id,
            recipient_id,
            timestamp: chrono::Utc::now().timestamp(),
            message_type: MessageType::ControlMessage,
            ephemeral_public_key: None,
            message_number: None,
            mls_payload: None,
            group_id: None,
            encrypted_payload: payload,
            content_hash,
            crypto_suite_id: 0,
            origin_server: None,
            federated: false,
            server_signature: None,
            is_sealed_sender: false,
            sealed_inner: None,
            max_queue_len: None,
            proto_content_type: None,
            recipient_device: None,
            order_position: None,
        }
    }

    /// Validate message envelope structure
    pub fn validate(&self) -> Result<()> {
        // Check required fields
        if self.message_id.is_empty() {
            anyhow::bail!("message_id is required");
        }
        // sender_id is intentionally empty for sealed sender messages
        if !self.is_sealed_sender && self.sender_id.is_empty() {
            anyhow::bail!("sender_id is required");
        }
        if self.recipient_id.is_empty() {
            anyhow::bail!("recipient_id is required");
        }
        // Sealed sender carries its payload only in `sealed_inner`;
        // `encrypted_payload` is intentionally empty (no dual copy).
        if !self.is_sealed_sender
            && self.message_type != MessageType::SealedSender
            && self.encrypted_payload.is_empty()
        {
            anyhow::bail!("encrypted_payload is required");
        }
        if self.content_hash.is_empty() {
            anyhow::bail!("content_hash is required");
        }

        // Type-specific validation
        match self.message_type {
            MessageType::DirectMessage => {
                // Note: ephemeral_public_key and message_number are optional here.
                // For E2EE opaque payloads (gRPC path), these fields live inside
                // encrypted_payload and are NOT visible to the server.
                // Legacy fields remain readable from already stored envelopes.
            }
            MessageType::ControlMessage => {
                // Control messages (END_SESSION) have no encryption fields
                // Only basic fields (message_id, sender_id, recipient_id, timestamp) required
                // encrypted_payload is used for control message type/data
            }
            MessageType::MLSMessage
            | MessageType::MLSKeyPackage
            | MessageType::MLSWelcome
            | MessageType::MLSCommit
            | MessageType::MLSProposal => {
                if self.mls_payload.is_none() {
                    anyhow::bail!("mls_payload required for MLS messages");
                }
            }
            MessageType::FederatedMessage => {
                if self.origin_server.is_none() {
                    anyhow::bail!("origin_server required for FederatedMessage");
                }
                if self.server_signature.is_none() {
                    anyhow::bail!("server_signature required for FederatedMessage");
                }
            }
            MessageType::SealedSender => {
                if self.sealed_inner.is_none() {
                    anyhow::bail!("sealed_inner required for SealedSender");
                }
            }
            MessageType::Receipt => {
                // encrypted_payload contains receipt JSON — already checked above
            }
            MessageType::SenderSync => {
                // Treated identically to DirectMessage — opaque ciphertext bytes.
            }
        }

        Ok(())
    }

    /// Create a MessageEnvelope representing a delivery receipt.
    ///
    /// `original_sender_id` — who originally sent the message (receives this receipt).
    /// `receipt_sender_id` — who is sending the receipt (the message recipient).
    /// `message_ids` — the messages being acknowledged.
    /// `status` — receipt status string (e.g. "delivered", "read").
    pub fn from_receipt(
        original_sender_id: String,
        receipt_sender_id: String,
        message_ids: Vec<String>,
        status: &str,
    ) -> Self {
        let receipt_id = uuid::Uuid::new_v4().to_string();
        let payload = serde_json::json!({
            "message_ids": message_ids,
            "status": status,
            "timestamp": chrono::Utc::now().timestamp_millis(),
        })
        .to_string()
        .into_bytes();

        let mut hasher = Sha256::new();
        hasher.update(receipt_id.as_bytes());
        hasher.update(&payload);
        let content_hash = hex::encode(hasher.finalize());

        Self {
            message_id: receipt_id,
            // sender_id = who sent the receipt (device that acknowledged delivery).
            // recipient_id = who should receive this notification (original message sender).
            // parse_stream_message filters envelopes by `envelope.recipient_id == user_id`,
            // so recipient_id must match the stream owner (original_sender_id).
            sender_id: receipt_sender_id, // device that sent the receipt
            recipient_id: original_sender_id, // original sender who gets notified
            timestamp: chrono::Utc::now().timestamp(),
            message_type: MessageType::Receipt,
            ephemeral_public_key: None,
            message_number: None,
            mls_payload: None,
            group_id: None,
            encrypted_payload: payload,
            content_hash,
            crypto_suite_id: 0,
            origin_server: None,
            federated: false,
            server_signature: None,
            is_sealed_sender: false,
            sealed_inner: None,
            max_queue_len: None,
            proto_content_type: None,
            recipient_device: None,
            order_position: None,
        }
    }
}

/// Context for creating MessageEnvelope from a proto Envelope.
///
/// E2EE contract: encrypted_payload is opaque ciphertext — server never reads it.
/// All Signal Protocol parameters live inside the payload. Server only needs
/// routing fields (sender, recipient) and the opaque blob.
pub struct ProtoEnvelopeContext {
    pub sender_id: String,
    pub recipient_id: String,
    pub message_id: String,
    pub encrypted_payload: Vec<u8>, // opaque ciphertext bytes — NOT parsed
    /// Proto ContentType value (from Envelope.content_type).
    /// Used to classify control messages (SESSION_RESET=21, KEY_SYNC=22).
    pub content_type: i32,
    /// `Envelope.recipient_device`, when the sender named one. Routing only —
    /// see `MessageEnvelope::recipient_device`.
    pub recipient_device: Option<String>,
}

impl MessageEnvelope {
    /// Create a MessageEnvelope from a proto Envelope.
    ///
    /// The server stores `encrypted_payload` as raw bytes (MessagePack bin) and
    /// routes the message to the recipient. It never inspects the payload contents.
    pub fn from_proto_envelope(ctx: ProtoEnvelopeContext) -> Self {
        // Map proto ContentType to MessageType + payload representation.
        // SESSION_RESET=21 and KEY_SYNC=22 are control messages — store their type
        // as UTF-8 bytes so convert_envelope_to_proto can recover it.
        const CONTENT_TYPE_SESSION_RESET: i32 = 21;
        const CONTENT_TYPE_KEY_SYNC: i32 = 22;

        // Hash the original bytes even when a control label replaces them in storage.
        let mut hasher = Sha256::new();
        hasher.update(ctx.message_id.as_bytes());
        hasher.update(&ctx.encrypted_payload);
        let content_hash = hex::encode(hasher.finalize());

        let (message_type, encoded_payload) = match ctx.content_type {
            CONTENT_TYPE_SESSION_RESET => (MessageType::ControlMessage, b"SESSION_RESET".to_vec()),
            CONTENT_TYPE_KEY_SYNC => (MessageType::ControlMessage, b"KEY_SYNC".to_vec()),
            _ => (MessageType::DirectMessage, ctx.encrypted_payload),
        };

        Self {
            message_id: ctx.message_id,
            sender_id: ctx.sender_id,
            recipient_id: ctx.recipient_id,
            timestamp: chrono::Utc::now().timestamp(),
            message_type,
            ephemeral_public_key: None, // inside encrypted_payload
            message_number: None,       // inside encrypted_payload
            mls_payload: None,
            group_id: None,
            encrypted_payload: encoded_payload,
            content_hash,
            crypto_suite_id: 0, // unknown — inside encrypted_payload
            origin_server: None,
            federated: false,
            server_signature: None,
            is_sealed_sender: false,
            sealed_inner: None,
            max_queue_len: None,
            proto_content_type: Some(ctx.content_type),
            recipient_device: ctx.recipient_device,
            order_position: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_direct_message_envelope_creation() {
        let envelope = MessageEnvelope::new_direct_message(
            "msg-123".to_string(),
            "user-456".to_string(),
            "user-789".to_string(),
            vec![0u8; 32], // 32-byte ephemeral key
            42,            // message number
            b"encrypted".to_vec(),
            "hash123".to_string(),
        );

        assert_eq!(envelope.message_type, MessageType::DirectMessage);
        assert!(envelope.ephemeral_public_key.is_some());
        assert_eq!(envelope.message_number, Some(42));
        assert!(!envelope.federated);
    }

    #[test]
    fn test_from_proto_envelope_e2ee_opaque() {
        // Verify that from_proto_envelope stores encrypted_payload as raw bytes
        // without parsing — server never reads crypto params from the payload.
        let fake_ciphertext = b"this_is_not_json_it_is_opaque_bytes";
        let ctx = ProtoEnvelopeContext {
            sender_id: "sender-uuid".to_string(),
            recipient_id: "recipient-uuid".to_string(),
            message_id: "msg-uuid".to_string(),
            encrypted_payload: fake_ciphertext.to_vec(),
            content_type: 0,
            recipient_device: None,
        };

        let envelope = MessageEnvelope::from_proto_envelope(ctx);

        assert_eq!(envelope.sender_id, "sender-uuid");
        assert_eq!(envelope.recipient_id, "recipient-uuid");
        // Crypto params must NOT be exposed outside the payload
        assert!(
            envelope.ephemeral_public_key.is_none(),
            "ephemeral_public_key must not be visible to server"
        );
        assert!(
            envelope.message_number.is_none(),
            "message_number must not be visible to server"
        );
        assert_eq!(
            envelope.crypto_suite_id, 0,
            "crypto_suite_id must not be known to server"
        );

        assert_eq!(
            envelope.encrypted_payload, fake_ciphertext,
            "encrypted_payload must be stored as raw bytes, not base64"
        );
    }

    #[test]
    fn test_from_proto_envelope_session_reset_init_preserves_content_type() {
        let ctx = ProtoEnvelopeContext {
            sender_id: "alice".to_string(),
            recipient_id: "bob".to_string(),
            message_id: "reset-init-1".to_string(),
            encrypted_payload: b"x3dh-init-payload".to_vec(),
            content_type: 24, // SESSION_RESET_INIT
            recipient_device: None,
        };

        let env = MessageEnvelope::from_proto_envelope(ctx);

        // SESSION_RESET_INIT carries encrypted payload → DirectMessage, not ControlMessage
        assert_eq!(env.message_type, MessageType::DirectMessage);
        assert_eq!(
            env.proto_content_type,
            Some(24),
            "proto_content_type must preserve the original content_type=24"
        );
        assert_eq!(env.encrypted_payload, b"x3dh-init-payload");
    }

    #[test]
    fn test_serde_proto_content_type_absent_for_legacy() {
        // proto_content_type has skip_serializing_if = "Option::is_none"
        let env = MessageEnvelope::new_direct_message(
            "msg-1".to_string(),
            "alice".to_string(),
            "bob".to_string(),
            vec![0u8; 32],
            0,
            b"payload".to_vec(),
            "hash".to_string(),
        );

        let json = serde_json::to_string(&env).expect("serialize");
        assert!(
            !json.contains("protoContentType"),
            "protoContentType must be absent when None (backward compat)"
        );
    }

    #[test]
    fn test_serde_proto_content_type_round_trip() {
        let ctx = ProtoEnvelopeContext {
            sender_id: "alice".to_string(),
            recipient_id: "bob".to_string(),
            message_id: "msg-rt".to_string(),
            encrypted_payload: b"payload".to_vec(),
            content_type: 24,
            recipient_device: None,
        };
        let env = MessageEnvelope::from_proto_envelope(ctx);

        let json = serde_json::to_string(&env).unwrap();
        assert!(json.contains("protoContentType"));

        let restored: MessageEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.proto_content_type, Some(24));
    }

    // ── Serde round-trips ─────────────────────────────────────────────────────

    #[test]
    fn test_serde_direct_message_round_trip() {
        let env = MessageEnvelope::new_direct_message(
            "msg-rt".to_string(),
            "alice".to_string(),
            "bob".to_string(),
            vec![0xABu8; 32],
            7,
            b"encrypted-payload".to_vec(),
            "content-hash".to_string(),
        );

        let json = serde_json::to_string(&env).unwrap();
        let restored: MessageEnvelope = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.message_id, env.message_id);
        assert_eq!(restored.sender_id, env.sender_id);
        assert_eq!(restored.recipient_id, env.recipient_id);
        assert_eq!(restored.message_type, env.message_type);
        assert_eq!(restored.message_number, env.message_number);
        assert_eq!(restored.encrypted_payload, env.encrypted_payload);
    }

    #[test]
    fn test_serde_old_message_without_unknown_fields_deserializes() {
        // Simulate a JSON payload from an older server. Deserialization must succeed
        // even if the local struct no longer contains legacy fields.
        // Legacy encryptedPayload is a base64 string → dual-deser yields raw bytes.
        let json = r#"{
            "messageId": "old-msg",
            "senderId": "alice",
            "recipientId": "bob",
            "timestamp": 1700000000,
            "messageType": "directMessage",
            "encryptedPayload": "cGF5bG9hZA==",
            "contentHash": "abc123",
            "cryptoSuiteId": 0,
            "federated": false,
            "isSealedSender": false
        }"#;

        let env: MessageEnvelope = serde_json::from_str(json)
            .expect("old message JSON must deserialize without legacy fields");
        assert_eq!(env.message_id, "old-msg");
        assert_eq!(env.encrypted_payload, b"payload");
    }

    #[test]
    fn test_serde_receipt_round_trip() {
        let env = MessageEnvelope::from_receipt(
            "alice".to_string(),
            "bob".to_string(),
            vec!["msg-1".to_string(), "msg-2".to_string()],
            "delivered",
        );

        let json = serde_json::to_string(&env).unwrap();
        let restored: MessageEnvelope = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.message_type, MessageType::Receipt);
        // After the receipt routing fix: sender_id = who sent the receipt (bob),
        // recipient_id = original sender who gets notified (alice).
        assert_eq!(restored.sender_id, "bob");
        assert_eq!(restored.recipient_id, "alice");

        // The payload must be valid JSON containing message_ids and status
        let payload: serde_json::Value = serde_json::from_slice(&restored.encrypted_payload)
            .expect("receipt payload must be JSON");
        assert_eq!(payload["status"], "delivered");
        assert_eq!(
            payload["message_ids"],
            serde_json::json!(["msg-1", "msg-2"])
        );
    }

    #[test]
    fn test_msgpack_sealed_inner_bin_round_trip() {
        let env = MessageEnvelope::from_sealed_sender(
            "mid-bin".to_string(),
            "bob".to_string(),
            None,
            b"\x00\xffsealed-bytes".to_vec(),
        );
        let bytes = rmp_serde::encode::to_vec_named(&env).expect("to_vec_named");
        let back: MessageEnvelope = rmp_serde::from_slice(&bytes).expect("from_slice");
        assert_eq!(
            back.sealed_inner.as_deref(),
            Some(&b"\x00\xffsealed-bytes"[..])
        );
        assert!(back.encrypted_payload.is_empty());
    }

    #[test]
    fn test_dual_read_legacy_sealed_inner_b64_string() {
        // Legacy Redis/JSON form: sealedInnerB64 as base64 string, encryptedPayload as
        // a duplicate base64 string (pre-p.1). Reader must accept both.
        use base64::Engine;
        let sealed = b"opaque-sealed-inner";
        let sealed_b64 = base64::engine::general_purpose::STANDARD.encode(sealed);
        let json = format!(
            r#"{{
            "messageId": "legacy-sealed",
            "senderId": "",
            "recipientId": "bob",
            "timestamp": 1700000000,
            "messageType": "sealedSender",
            "encryptedPayload": "{sealed_b64}",
            "contentHash": "abc",
            "cryptoSuiteId": 0,
            "federated": false,
            "isSealedSender": true,
            "sealedInnerB64": "{sealed_b64}"
        }}"#
        );
        let env: MessageEnvelope =
            serde_json::from_str(&json).expect("legacy sealed form must dual-read");
        assert_eq!(env.sealed_inner.as_deref(), Some(sealed.as_slice()));
        assert!(env.is_sealed_sender);
    }

    #[test]
    fn test_dual_read_legacy_control_payload_string() {
        let json = r#"{
            "messageId": "ctrl-1",
            "senderId": "alice",
            "recipientId": "bob",
            "timestamp": 1700000000,
            "messageType": "controlMessage",
            "encryptedPayload": "SESSION_RESET",
            "contentHash": "abc",
            "cryptoSuiteId": 0,
            "federated": false,
            "isSealedSender": false
        }"#;
        let env: MessageEnvelope =
            serde_json::from_str(json).expect("legacy control string must dual-read");
        assert_eq!(env.encrypted_payload, b"SESSION_RESET");
    }

    /// The two tests above read JSON. The delivery queue does not use JSON.
    ///
    /// `construct-queue` writes named MessagePack; `parse_stream_message` reads it
    /// with `rmp_serde::from_slice`. JSON fixtures do not prove that old Redis
    /// entries can be delivered. A decode failure can skip an entry without
    /// deleting it from the stream.
    ///
    /// The legacy fixture uses string payload fields and the old `sealedInnerB64`
    /// key. It includes the duplicate payload written before `b0cd0d6`.
    #[test]
    fn legacy_messagepack_entry_still_reads() {
        use base64::Engine;

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct LegacyEnvelope {
            message_id: String,
            sender_id: String,
            recipient_id: String,
            timestamp: i64,
            message_type: MessageType,
            encrypted_payload: String,
            content_hash: String,
            crypto_suite_id: u16,
            federated: bool,
            is_sealed_sender: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            sealed_inner_b64: Option<String>,
        }

        let sealed = b"\x00\xffopaque-sealed-inner";
        let sealed_b64 = base64::engine::general_purpose::STANDARD.encode(sealed);

        let legacy = LegacyEnvelope {
            message_id: "legacy-mp".to_string(),
            sender_id: String::new(),
            recipient_id: "bob".to_string(),
            timestamp: 1_700_000_000,
            message_type: MessageType::SealedSender,
            encrypted_payload: sealed_b64.clone(),
            content_hash: "abc".to_string(),
            crypto_suite_id: 0,
            federated: false,
            is_sealed_sender: true,
            sealed_inner_b64: Some(sealed_b64),
        };

        let bytes = rmp_serde::encode::to_vec_named(&legacy).expect("legacy writer shape");
        let env: MessageEnvelope = rmp_serde::from_slice(&bytes)
            .expect("a MessagePack entry written before fe25e6e must still deserialise");

        assert_eq!(env.message_id, "legacy-mp");
        assert_eq!(env.encrypted_payload, sealed);
        assert_eq!(env.sealed_inner.as_deref(), Some(sealed.as_slice()));
        assert!(env.is_sealed_sender);
        assert!(env.sender_id.is_empty());
        assert_eq!(env.recipient_id, "bob");
    }

    /// Same question for a control label, which is not base64 and must survive as bytes.
    #[test]
    fn legacy_messagepack_control_label_still_reads() {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct LegacyControl {
            message_id: String,
            sender_id: String,
            recipient_id: String,
            timestamp: i64,
            message_type: MessageType,
            encrypted_payload: String,
            content_hash: String,
            crypto_suite_id: u16,
            federated: bool,
            is_sealed_sender: bool,
        }

        let legacy = LegacyControl {
            message_id: "ctrl-mp".to_string(),
            sender_id: "alice".to_string(),
            recipient_id: "bob".to_string(),
            timestamp: 1_700_000_000,
            message_type: MessageType::ControlMessage,
            encrypted_payload: "END_SESSION".to_string(),
            content_hash: "abc".to_string(),
            crypto_suite_id: 0,
            federated: false,
            is_sealed_sender: false,
        };

        let bytes = rmp_serde::encode::to_vec_named(&legacy).expect("legacy writer shape");
        let env: MessageEnvelope = rmp_serde::from_slice(&bytes)
            .expect("a MessagePack control entry written before fe25e6e must still deserialise");

        assert_eq!(env.encrypted_payload, b"END_SESSION");
    }

    // ── validate() ───────────────────────────────────────────────────────────

    #[test]
    fn test_validate_direct_message_passes() {
        let env = MessageEnvelope::from_proto_envelope(ProtoEnvelopeContext {
            sender_id: "alice".to_string(),
            recipient_id: "bob".to_string(),
            message_id: "msg-1".to_string(),
            encrypted_payload: b"payload".to_vec(),
            content_type: 0,
            recipient_device: None,
        });
        assert!(env.validate().is_ok());
    }

    #[test]
    fn test_validate_sealed_sender_passes_with_sealed_inner() {
        let env = MessageEnvelope::from_sealed_sender(
            "msg-s".to_string(),
            "bob".to_string(),
            None,
            b"sealed-inner-bytes".to_vec(),
        );
        assert!(env.validate().is_ok());
    }

    #[test]
    fn sealed_envelope_carries_the_device_it_was_encrypted_for() {
        let env = MessageEnvelope::from_sealed_sender(
            "mid-dev".to_string(),
            "recipient-uuid".to_string(),
            Some("6f5e37ac9b1d4e2f8a0c3b5d7e9f1a2b".to_string()),
            b"opaque".to_vec(),
        );
        assert_eq!(
            env.recipient_device.as_deref(),
            Some("6f5e37ac9b1d4e2f8a0c3b5d7e9f1a2b")
        );
    }

    #[test]
    fn sealed_device_survives_the_msgpack_round_trip() {
        // The envelope is serialized into the Redis mailbox between dispatch and delivery.
        // A field that is set on the way in and gone on the way out routes to every device
        // while every log line says it was targeted.
        let env = MessageEnvelope::from_sealed_sender(
            "mid-rt".to_string(),
            "bob".to_string(),
            Some("dev-abc".to_string()),
            b"opaque".to_vec(),
        );
        let bytes = rmp_serde::encode::to_vec_named(&env).expect("to_vec_named");
        let back: MessageEnvelope = rmp_serde::from_slice(&bytes).expect("from_slice");
        assert_eq!(back.recipient_device.as_deref(), Some("dev-abc"));
    }

    #[test]
    fn an_envelope_written_before_this_field_existed_still_deserializes() {
        // Mailbox entries outlive a deploy: a queued envelope was serialized by the previous
        // version, which had no such key at all. `skip_serializing_if` means an envelope with
        // no device named produces exactly those bytes, so this *is* the legacy shape.
        //
        // What actually carries the read-back is serde's own handling of `Option`, not the
        // `#[serde(default)]` on the field: a mutation removing `default` left this test green.
        // The attribute is kept for consistency with its neighbours, but nothing here proves it
        // is load-bearing, and a comment claiming otherwise would be the kind of reassurance
        // this repository keeps paying for. Removing `skip_serializing_if` *does* redden the
        // precondition below, which is the half this test really pins.
        let env = MessageEnvelope::from_sealed_sender(
            "mid-old".to_string(),
            "bob".to_string(),
            None,
            b"opaque".to_vec(),
        );
        let bytes = rmp_serde::encode::to_vec_named(&env).expect("to_vec_named");
        assert!(
            !bytes
                .windows(b"recipientDevice".len())
                .any(|w| w == b"recipientDevice"),
            "precondition: an unnamed device must not write the key at all, \
             otherwise this test is not exercising the legacy shape"
        );
        let back: MessageEnvelope =
            rmp_serde::from_slice(&bytes).expect("legacy entry must decode");
        assert_eq!(back.recipient_device, None);
    }

    /// U1 — sealed envelope must never carry a server-visible sender id.
    #[test]
    fn from_sealed_sender_empties_sender_and_marks_sealed() {
        let env = MessageEnvelope::from_sealed_sender(
            "mid-1".to_string(),
            "recipient-uuid".to_string(),
            None,
            b"opaque-sealed-inner".to_vec(),
        );
        assert!(
            env.sender_id.is_empty(),
            "sealed path must not store a sender_id (receipt maps / block use this)"
        );
        assert!(env.is_sealed_sender);
        assert_eq!(env.message_type, MessageType::SealedSender);
        assert_eq!(env.recipient_id, "recipient-uuid");
        assert_eq!(
            env.sealed_inner.as_deref(),
            Some(b"opaque-sealed-inner".as_slice()),
            "sealed_inner must be retained as raw bytes for delivery"
        );
        assert!(
            env.encrypted_payload.is_empty(),
            "sealed path must not duplicate sealed_inner into encrypted_payload (Redis bloat)"
        );
        assert!(
            env.proto_content_type.is_none(),
            "content type must not ride a server-visible envelope field for sealed"
        );
    }

    #[test]
    fn test_validate_mls_message_requires_mls_payload() {
        let mut env = MessageEnvelope::from_proto_envelope(ProtoEnvelopeContext {
            sender_id: "alice".to_string(),
            recipient_id: "group-1".to_string(),
            message_id: "mls-1".to_string(),
            encrypted_payload: b"mls-ciphertext".to_vec(),
            content_type: 0,
            recipient_device: None,
        });
        env.message_type = MessageType::MLSMessage;
        env.mls_payload = None; // missing required field

        assert!(
            env.validate().is_err(),
            "MLSMessage without mls_payload must fail validation"
        );
    }

    #[test]
    fn test_validate_federated_message_requires_origin_server() {
        let mut env = MessageEnvelope::from_proto_envelope(ProtoEnvelopeContext {
            sender_id: "alice".to_string(),
            recipient_id: "bob".to_string(),
            message_id: "fed-1".to_string(),
            encrypted_payload: b"payload".to_vec(),
            content_type: 0,
            recipient_device: None,
        });
        env.message_type = MessageType::FederatedMessage;
        env.server_signature = Some("sig".to_string());
        // origin_server still None

        assert!(
            env.validate().is_err(),
            "FederatedMessage without origin_server must fail validation"
        );
    }
}

#[cfg(test)]
mod order_position_tests {
    use super::*;

    fn at(server_ms: i64) -> OrderPosition {
        OrderPosition { server_ms }
    }

    /// The first position, and one after a clock that moved on, is the clock. Mutation: take
    /// `last + 1` when the clock moved forward.
    #[test]
    fn a_clock_that_moved_on_is_the_position() {
        assert_eq!(OrderPosition::next_after(None, 1_000), at(1_000));
        assert_eq!(OrderPosition::next_after(Some(at(1_000)), 1_005), at(1_005));
    }

    /// Two messages accepted in one millisecond, or across a clock that stepped back, still take
    /// strictly increasing positions. Mutation: `<` for `<=` in `next_after` (the same
    /// millisecond repeats a position); `last.server_ms` without `+ 1`.
    #[test]
    fn a_clock_that_stood_still_or_stepped_back_never_repeats_or_goes_back() {
        let first = at(1_000);
        let same_ms = OrderPosition::next_after(Some(first), 1_000);
        assert_eq!(same_ms, at(1_001));
        let stepped_back = OrderPosition::next_after(Some(same_ms), 900);
        assert_eq!(stepped_back, at(1_002));
        assert!(first < same_ms && same_ms < stepped_back);
    }

    /// A retry's answer comes from the marker, so the marker must read back as the same position;
    /// a marker from before positions (`1`) and anything malformed read as none. Mutation: drop
    /// the prefix (the old `1` reads as a position).
    #[test]
    fn a_marker_reads_back_as_the_position_it_was_written_from() {
        let position = at(1_797_076_502_546);
        assert_eq!(position.to_marker(), "pos:1797076502546");
        assert_eq!(
            OrderPosition::from_marker(&position.to_marker()),
            Some(position)
        );
        for legacy in ["1", "", "pos:", "pos:x", "1797076502546", "x:1"] {
            assert_eq!(OrderPosition::from_marker(legacy), None, "{legacy:?}");
        }
    }

    /// The position survives the mailbox's MessagePack, and an entry written before the field
    /// existed still reads, with no position. Mutation: `#[serde(skip)]` on the field.
    #[test]
    fn the_position_round_trips_and_an_older_entry_reads_without_one() {
        let mut envelope = MessageEnvelope::new_direct_message(
            "m".into(),
            "s".into(),
            "r".into(),
            vec![0; 32],
            0,
            b"c".to_vec(),
            String::new(),
        );
        let older = rmp_serde::encode::to_vec_named(&envelope).unwrap();
        let read: MessageEnvelope = rmp_serde::from_slice(&older).unwrap();
        assert_eq!(read.order_position, None);

        envelope.order_position = Some(at(1_000));
        let bytes = rmp_serde::encode::to_vec_named(&envelope).unwrap();
        let read: MessageEnvelope = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(read.order_position, Some(at(1_000)));
    }
}
