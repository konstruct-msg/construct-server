//! Methods that are not for the internet.

use tonic::Status;

/// Refuses a call that came in through the edge.
///
/// Two sets of methods ask. `SendBlindNotification`, `SendVoipIncomingCall` and
/// `SendKeyRotationWake` push to whatever account the request names. They are server-to-server:
/// group, key, identity and signaling call them over the internal network, after deciding a push
/// is due. Until 2026-10-04 the edge routed the whole service, these three included. Sentinel's
/// admin methods are for the operator, who reaches them from the host, through an SSH tunnel;
/// until 2026-12-27 `x-admin-token` alone stood between them and the internet.
///
/// The edge closes these paths itself (`ops/Caddyfile`); this is the second wall. Every
/// request Caddy proxies carries `X-Forwarded-For`, and no internal caller sets it — so its
/// presence means the request crossed the edge, whatever the edge was configured to do.
pub(crate) fn internal_only(metadata: &tonic::metadata::MetadataMap) -> Result<(), Status> {
    if metadata.contains_key("x-forwarded-for") {
        return Err(Status::permission_denied("internal method"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::internal_only;
    use tonic::metadata::MetadataMap;

    #[test]
    fn an_internal_call_passes() {
        assert!(internal_only(&MetadataMap::new()).is_ok());
    }

    /// Mutation: drop the check — a call proxied by the edge passes and this fails.
    #[test]
    fn a_call_through_the_edge_is_refused() {
        let mut metadata = MetadataMap::new();
        metadata.insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
        let status = internal_only(&metadata).unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }
}
