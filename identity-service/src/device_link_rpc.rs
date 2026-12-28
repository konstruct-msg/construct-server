//! `DeviceLinkService`: adding a device to an account.

use tonic::{Request, Response, Status};

use construct_server_shared::auth_service::devices::{NewDeviceKeys, check_new_device};
use construct_server_shared::shared::proto::services::v1::{self as proto};

use base64::Engine as _;

use crate::join_request::JoinRequestData;
use crate::service::{IdentityGrpcService, app_error_to_status};

#[tonic::async_trait]
impl proto::device_link_service_server::DeviceLinkService for IdentityGrpcService {
    async fn confirm_device_link(
        &self,
        request: Request<proto::ConfirmDeviceLinkRequest>,
    ) -> Result<Response<proto::ConfirmDeviceLinkResponse>, Status> {
        let req = request.into_inner();

        if req.link_token.is_empty() {
            return Err(Status::invalid_argument("link_token is required"));
        }
        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        let public_keys = req
            .public_keys
            .ok_or_else(|| Status::invalid_argument("public_keys is required"))?;
        // Empty from clients older than device certificates; otherwise an HMAC-SHA256.
        if !req.link_key_proof.is_empty() && req.link_key_proof.len() != 32 {
            return Err(Status::invalid_argument("link_key_proof must be 32 bytes"));
        }

        check_new_device(&NewDeviceKeys {
            device_id: &req.device_id,
            verifying_key: &public_keys.verifying_key,
            identity_public: &public_keys.identity_public,
            signed_prekey_public: &public_keys.signed_prekey_public,
            signed_prekey_signature: &public_keys.signed_prekey_signature,
            crypto_suite: &public_keys.crypto_suite,
        })
        .map_err(app_error_to_status)?;

        let user_id_str = {
            let mut queue = self.context.queue.lock().await;
            queue
                .consume_device_link_token(&req.link_token)
                .await
                .map_err(|e| Status::internal(format!("Redis error: {e}")))?
        }
        .ok_or_else(|| Status::unauthenticated("invalid or expired link token"))?;

        let user_id = uuid::Uuid::parse_str(&user_id_str)
            .map_err(|_| Status::internal("invalid user id in link token"))?;

        if construct_db::device_exists(self.context.db_pool.as_ref(), &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
        {
            return Err(Status::already_exists("device_id already registered"));
        }

        let device_data = construct_db::CreateDeviceData {
            device_id: req.device_id.clone(),
            server_hostname: self.context.config.federation.instance_domain.clone(),
            verifying_key: public_keys.verifying_key,
            identity_public: public_keys.identity_public,
            signed_prekey_public: public_keys.signed_prekey_public,
            signed_prekey_signature: public_keys.signed_prekey_signature,
            crypto_suites: construct_db::crypto_suites_json(&public_keys.crypto_suite),
            supports_pq_ratchet: false,
        };

        construct_db::create_device(self.context.db_pool.as_ref(), device_data, Some(user_id))
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("IDENTITY_KEY_CONFLICT") {
                    Status::already_exists("Identity key already registered by another device")
                } else {
                    Status::internal(format!("Failed to create device: {msg}"))
                }
            })?;

        let (access_token, _, exp_timestamp) = self
            .context
            .auth_manager
            .create_token_for_device(&user_id, Some(&req.device_id))
            .map_err(|e| Status::internal(format!("Failed to create access token: {e}")))?;

        // For the issuing device to read (GetDeviceLinkResult): which device used its token and
        // the proof of keys, which it checks against the secret in its own QR before vouching for
        // the device. The server cannot check the proof — it never sees the secret. A failure to
        // store it costs the certificate, not the link: the device is created and stays.
        {
            let mut queue = self.context.queue.lock().await;
            if let Err(e) = queue
                .store_device_link_result(
                    &req.link_token,
                    &user_id_str,
                    &req.device_id,
                    &req.link_key_proof,
                )
                .await
            {
                tracing::warn!(error = %e, "Failed to store device link result");
            }
        }

        tracing::info!(
            user_hash = %construct_config::log_id(&user_id_str),
            device_hash = %construct_config::log_id(&req.device_id),
            "Device linked",
        );

        Ok(Response::new(proto::ConfirmDeviceLinkResponse {
            tokens: Some(proto::AuthTokensResponse {
                user_id: user_id_str,
                access_token,
                // None issued: access is renewed by `AuthenticateDevice`.
                refresh_token: String::new(),
                expires_at: exp_timestamp,
                veil_bridge_cert: self.veil_bridge_cert.clone(),
            }),
        }))
    }

    // Reads the deprecated `*_b64` fields on purpose: they are the compatibility
    // path for clients built before the binary fields existed.
    #[allow(deprecated)]
    async fn submit_join_request(
        &self,
        request: Request<proto::JoinRequestPayload>,
    ) -> Result<Response<proto::JoinRequestAck>, Status> {
        let req = request.into_inner();

        if req.pending_device_id.is_empty() {
            return Err(Status::invalid_argument("pending_device_id is required"));
        }

        // Prefer the binary fields; fall back to the deprecated base64 strings for
        // clients built before they existed. Once no released client populates the
        // `*_b64` fields, drop this fallback and mark those numbers reserved.
        let b64_dec = base64::engine::general_purpose::STANDARD;
        let take_key = |bin: Vec<u8>, b64: &str, field: &str| -> Result<Vec<u8>, Status> {
            if !bin.is_empty() {
                return Ok(bin);
            }
            if b64.is_empty() {
                return Err(Status::invalid_argument(format!("{field} is required")));
            }
            b64_dec
                .decode(b64)
                .map_err(|_| Status::invalid_argument(format!("invalid base64 in {field}_b64")))
        };

        let identity_public = take_key(
            req.identity_public,
            &req.identity_public_b64,
            "identity_public",
        )?;
        let verifying_key = take_key(req.verifying_key, &req.verifying_key_b64, "verifying_key")?;
        let signed_prekey_public = take_key(
            req.signed_prekey_public,
            &req.signed_prekey_public_b64,
            "signed_prekey_public",
        )?;
        let signed_prekey_signature = take_key(
            req.signed_prekey_signature,
            &req.signed_prekey_signature_b64,
            "signed_prekey_signature",
        )?;

        check_new_device(&NewDeviceKeys {
            device_id: &req.pending_device_id,
            verifying_key: &verifying_key,
            identity_public: &identity_public,
            signed_prekey_public: &signed_prekey_public,
            signed_prekey_signature: &signed_prekey_signature,
            crypto_suite: "", // named by the approving device
        })
        .map_err(app_error_to_status)?;

        if construct_db::device_exists(self.context.db_pool.as_ref(), &req.pending_device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
        {
            return Err(Status::already_exists("device_id already registered"));
        }

        let pending_device_id = req.pending_device_id.clone();
        let data = JoinRequestData {
            pending_device_id: req.pending_device_id,
            identity_public,
            verifying_key,
            signed_prekey_public,
            signed_prekey_signature,
            device_name: req.device_name,
            platform: req.platform,
        };

        let payload = rmp_serde::to_vec_named(&data)
            .map_err(|e| Status::internal(format!("serialize: {e}")))?;

        let held = {
            let mut queue = self.context.queue.lock().await;
            queue
                .store_join_request(&pending_device_id, &payload)
                .await
                .map_err(|e| Status::internal(format!("Failed to store join request: {e}")))?
        };
        // The id and the identity key are in the QR; the signing key the approver lets in is not.
        if !held {
            return Err(Status::already_exists(
                "a join request for this device_id is already waiting",
            ));
        }

        tracing::info!(
            pending_device_hash = %construct_config::log_id(&pending_device_id),
            "Join request stored (10 min TTL)",
        );

        Ok(Response::new(proto::JoinRequestAck { pending_device_id }))
    }

    async fn check_join_request_status(
        &self,
        request: Request<proto::CheckJoinRequestStatusRequest>,
    ) -> Result<Response<proto::CheckJoinRequestStatusResponse>, Status> {
        let req = request.into_inner();
        if req.pending_device_id.is_empty() {
            return Err(Status::invalid_argument("pending_device_id is required"));
        }

        let approval = {
            let mut queue = self.context.queue.lock().await;
            queue
                .join_approval(&req.pending_device_id)
                .await
                .map_err(|e| Status::internal(format!("Redis error: {e}")))?
        };
        // No tokens: the joined device signs in with its own key.
        if let Some(approver_proof) = approval {
            return Ok(Response::new(proto::CheckJoinRequestStatusResponse {
                status: proto::check_join_request_status_response::Status::Approved as i32,
                tokens: None,
                approver_proof,
            }));
        }

        let join_request_exists = {
            let mut queue = self.context.queue.lock().await;
            queue
                .get_join_request(&req.pending_device_id)
                .await
                .map_err(|e| Status::internal(format!("Redis error: {e}")))?
                .is_some()
        };

        let status = if join_request_exists {
            proto::check_join_request_status_response::Status::Pending
        } else {
            proto::check_join_request_status_response::Status::Expired
        };

        Ok(Response::new(proto::CheckJoinRequestStatusResponse {
            status: status as i32,
            tokens: None,
            approver_proof: Vec::new(),
        }))
    }
}
