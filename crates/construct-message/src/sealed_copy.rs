use sha2::{Digest, Sha256};

const ID_DOMAIN: &[u8] = b"konstruct/sealed-id/v1";

/// The id of a sealed copy, derived from the tag its sender gave it.
///
/// The sender computes the same id before it sends, so a lost answer leaves it knowing which
/// message a receipt names, and sending the copy again is the same message here. Both sides are
/// held to construct-protos `conformance/knst_sealed_copy.json`
/// (construct-docs `decisions/a-sealed-copy-has-one-id-known-before-it-is-sent.md`).
pub fn sealed_copy_id(delivery_tag: &[u8]) -> uuid::Uuid {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(ID_DOMAIN)
        .chain_update(delivery_tag)
        .finalize()
        .into();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    // Version 8: a UUID whose bits the application defines (RFC 9562).
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

#[cfg(test)]
mod tests {
    use super::sealed_copy_id;

    /// construct-protos `conformance/knst_sealed_copy.json`. The sender records this id before it
    /// sends; any other value here and no receipt finds its message.
    #[test]
    fn the_id_is_the_one_the_sender_computes() {
        for (tag, id) in [
            (
                "dd4a4e3baab9c003e811049fbb05cd6376d2840e2d36c24482671dd7a3e6786a",
                "817645d1-c8d4-83f4-9d5e-230451b6e203",
            ),
            (
                "5fc998530d784adb9f66d89e6a8f04b536dedb94b0858d6dc2047f86315c4674",
                "2a343342-d745-8833-9449-562150eee819",
            ),
            (
                "6cb14844dd53f878d60540ea42a9c7d543706566fae776bb72940a43dc34d11c",
                "5d6546d8-ca8e-8bfb-8b6c-712511d45b35",
            ),
        ] {
            assert_eq!(sealed_copy_id(&hex::decode(tag).unwrap()).to_string(), id);
        }
    }
}
