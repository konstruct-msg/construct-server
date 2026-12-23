//! The identity gRPC service and the checks more than one of its RPC modules share.

use std::sync::Arc;

use construct_server_shared::revocation::RevocationCheck;
use tonic::Status;

use crate::context::IdentityServiceContext;

#[derive(Clone)]
pub(crate) struct IdentityGrpcService {
    pub(crate) context: Arc<IdentityServiceContext>,
    pub(crate) revocation: RevocationCheck,
    pub(crate) veil_bridge_cert: Option<String>,
    pub(crate) token_issuer_key: Option<[u8; 32]>,
    /// Hourly Privacy Pass token issuance cap per user (`TOKEN_ISSUANCE_MAX_PER_HOUR`,
    /// default 120). Raised from the original hardcoded 20/hr for the per-message
    /// sealed-sender scope (stealth-sealed-sender-v2 Phase B): under `enforce` every
    /// sealed message spends a token, so 20/hr throttled active conversations. This is
    /// the effective sealed-send rate limit — the anti-abuse backstop. Per-call batch
    /// size stays bounded (≤20 blinded points) as a request-size guard.
    pub(crate) token_issuance_max_per_hour: u32,
    /// Reduced hourly cap for young accounts (`TOKEN_ISSUANCE_YOUNG_MAX_PER_HOUR`,
    /// default 30): an account younger than `token_issuance_maturity_hours` gets this
    /// cap instead of the full one. This — not registration PoW difficulty — is the
    /// scalable anti-Sybil lever: a datacenter attacker can mint accounts faster than
    /// any UX-acceptable PoW level can price out, but each fresh account's token
    /// throughput (= sealed-send throughput under enforce) stays throttled for its
    /// first day. See construct-docs decisions/sealed-sender-anti-abuse-economics.md.
    pub(crate) token_issuance_young_max_per_hour: u32,
    /// Account age (hours) after which the full cap applies
    /// (`TOKEN_ISSUANCE_MATURITY_HOURS`, default 24).
    pub(crate) token_issuance_maturity_hours: i64,
    /// Signs `SenderCertificate` (`BUNDLE_SIGNING_KEY`, same secret key-service
    /// signs prekey bundles / KT tree heads with). Clients verify certificates
    /// against `bundle_verification_key` from well-known, so certs must be
    /// signed by this key — NOT the federation signer (`SERVER_SIGNING_KEY`),
    /// whose public half clients never see. Falls back to the federation
    /// signer when unset (single-key dev setups).
    pub(crate) cert_signing_key: Option<ed25519_dalek::SigningKey>,
    /// The hybrid key the offline root delegated for sender certificates
    /// (`SERVER_TRUST_SENDER_CERT_KEY` + its delegation in `SERVER_TRUST_DIR`). When set, every
    /// certificate also carries `server_kid` + `server_signature_hybrid`, which clients check
    /// through the pinned root rather than through a key this server publishes. Absent → the
    /// Ed25519 signature alone, as before (decisions/server-keys-rooted-offline-and-hybrid.md).
    pub(crate) cert_hybrid_signer:
        Option<std::sync::Arc<construct_crypto::server_trust::DelegatedSigner>>,
}

pub(crate) fn app_error_to_status(e: construct_error::AppError) -> Status {
    use construct_error::AppError;
    match &e {
        AppError::Auth(msg) => Status::unauthenticated(msg.clone()),
        AppError::DeviceRefused(refusal) => {
            construct_server_shared::auth_utils::device_refusal_status(*refusal)
        }
        AppError::Validation(msg) => Status::invalid_argument(msg.clone()),
        AppError::NotFound(msg) => Status::not_found(msg.clone()),
        AppError::TooManyRequests(msg) => Status::resource_exhausted(msg.clone()),
        AppError::Forbidden(msg) => Status::permission_denied(msg.clone()),
        AppError::Conflict(msg) => Status::already_exists(msg.clone()),
        _ => {
            e.log();
            Status::internal("Internal server error")
        }
    }
}

pub(crate) fn request_token(metadata: &tonic::metadata::MetadataMap) -> Result<String, Status> {
    let auth = metadata
        .get("authorization")
        .or_else(|| metadata.get("Authorization"))
        .ok_or_else(|| Status::unauthenticated("missing authorization header"))?
        .to_str()
        .map_err(|_| Status::unauthenticated("invalid authorization header"))?;

    auth.strip_prefix("Bearer ")
        .map(|s| s.to_string())
        .ok_or_else(|| Status::unauthenticated("authorization must be Bearer token"))
}

pub(crate) fn extract_user_id_from_metadata(
    auth_manager: &Arc<construct_server_shared::auth::AuthManager>,
    metadata: &tonic::metadata::MetadataMap,
) -> Result<uuid::Uuid, Status> {
    construct_server_shared::auth_utils::extract_user_id(auth_manager, metadata)
}

impl IdentityGrpcService {
    pub(crate) async fn link_device(
        &self,
        user_id: uuid::Uuid,
        device_data: construct_db::CreateDeviceData,
    ) -> Result<(), tonic::Status> {
        use tonic::Status;
        let mut tx = construct_server_shared::auth_service::core::membership_change(
            &self.context.to_app_context(),
            &user_id,
        )
        .await
        .map_err(|_| Status::unavailable("Cannot invalidate delivery route"))?;
        construct_db::create_device_in(&mut tx, device_data, Some(user_id))
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("IDENTITY_KEY_CONFLICT") {
                    Status::already_exists("Identity key already registered by another device")
                } else {
                    Status::internal(format!("Failed to create device: {msg}"))
                }
            })?;
        tx.commit()
            .await
            .map_err(|_| Status::internal("Cannot commit linked device"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_239_app_error_statuses_preserve_codes_and_hide_internal_details() {
        use construct_error::{AppError as E, DeviceRefusal};
        use tonic::Code;
        for (error, code) in [
            (E::Auth("invalid credentials".into()), Code::Unauthenticated),
            (
                E::DeviceRefused(DeviceRefusal::Removed),
                Code::Unauthenticated,
            ),
            (
                E::DeviceRefused(DeviceRefusal::NotFound),
                Code::Unauthenticated,
            ),
            (E::Validation("invalid field".into()), Code::InvalidArgument),
            (E::NotFound("resource".into()), Code::NotFound),
            (
                E::TooManyRequests("limited".into()),
                Code::ResourceExhausted,
            ),
            (E::Forbidden("denied".into()), Code::PermissionDenied),
            (E::Conflict("duplicate".into()), Code::AlreadyExists),
        ] {
            assert_eq!(app_error_to_status(error).code(), code);
        }
        for error in [
            E::Internal("secret-239".into()),
            E::Config("secret-239".into()),
            E::Federation("secret-239".into()),
            E::Message("secret-239".into()),
            E::Unknown(anyhow::anyhow!("secret-239")),
            E::Io(std::io::Error::other("secret-239")),
            E::Database(sqlx::Error::Protocol("secret-239".into())),
        ] {
            let status = app_error_to_status(error);
            assert_eq!(status.code(), Code::Internal);
            assert_eq!(status.message(), "Internal server error");
            assert!(!status.message().contains("secret-239"));
        }
        let status = app_error_to_status(E::DeviceRefused(DeviceRefusal::Removed));
        assert_eq!(
            status.metadata().get(DeviceRefusal::METADATA_KEY).unwrap(),
            "1"
        );
    }
}
