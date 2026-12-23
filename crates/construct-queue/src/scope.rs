use sha2::{Digest, Sha256};

/// Which delivery an envelope is a copy of: one sender's message to one account or device. The
/// mailbox merge folds copies of the same delivery by it. A client chooses its message ids, so the
/// id alone would let one sender's message hide another's.
///
/// Length prefixes keep field boundaries unambiguous. Empty and absent recipient devices both mean
/// account-wide delivery.
pub(crate) fn delivery_scope(envelope: &construct_message::MessageEnvelope) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in [
        envelope.sender_id.as_str(),
        envelope.recipient_id.as_str(),
        envelope.recipient_device.as_deref().unwrap_or(""),
        envelope.message_id.as_str(),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(sender: &str, recipient: &str, device: Option<&str>, id: &str) -> [u8; 32] {
        let mut envelope =
            construct_message::MessageEnvelope::new_key_sync(sender.into(), recipient.into());
        envelope.message_id = id.into();
        envelope.recipient_device = device.map(str::to_string);
        delivery_scope(&envelope)
    }

    #[test]
    fn scope_separates_routing_identities_and_unambiguous_boundaries() {
        let own = scope("alice", "bob", Some("device"), "message");
        assert_eq!(own, scope("alice", "bob", Some("device"), "message"));
        for other in [
            scope("eve", "bob", Some("device"), "message"),
            scope("alice", "carol", Some("device"), "message"),
            scope("alice", "bob", Some("sibling"), "message"),
            scope("alice", "bob", None, "message"),
            scope("alice", "bob", Some("device"), "another"),
        ] {
            assert_ne!(own, other);
        }
        assert_eq!(scope("a", "b", None, "m"), scope("a", "b", Some(""), "m"));
        assert_ne!(scope("ab", "c", None, "m"), scope("a", "bc", None, "m"));
    }
}
