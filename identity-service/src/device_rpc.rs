//! `DeviceService`: an account's devices.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use construct_server_shared::auth_service::core as auth_core;
use construct_server_shared::shared::proto::services::v1::{self as proto};

use crate::account_key;
use crate::service::{IdentityGrpcService, app_error_to_status, request_token};

/// Build the wire view of a device row.
///
/// Shared by ListDevices and GetDeviceInfo so the two cannot disagree about what a device
/// looks like — they did not exist together before, and a second hand-written copy is how
/// one of them ends up still reporting `is_primary: false` for every row.
///
/// `device_name` and `platform` stay empty here permanently. Migration 013 removed the
/// plaintext columns behind them as fingerprinting and an OS leak; clients read
/// `sealed_metadata`, which this server stores and returns but cannot open.
pub(crate) fn device_info(
    d: &construct_db::Device,
    current_device_id: Option<&str>,
    primary_device_id: Option<&str>,
) -> proto::DeviceInfo {
    // `last_seen` stays 0, permanently. The server necessarily observes when a device
    // makes a request; keeping the observation is what migration 013 removed, and a
    // coarser version of it is the same column. Liveness is settled between clients from
    // what actually gets delivered. See migration 068.
    let last_seen = 0;

    proto::DeviceInfo {
        device: Some(construct_server_shared::shared::proto::core::v1::DeviceId {
            user: None,
            device_id: d.device_id.clone(),
            platform: 0,
            device_name: None,
            registered_at: d.registered_at.timestamp(),
            last_seen,
            capabilities: 0,
        }),
        device_name: String::new(),
        platform: 0,
        last_seen,
        created_at: d.registered_at.timestamp(),
        push_provider: None,
        is_current: Some(d.device_id.as_str()) == current_device_id,
        capabilities: 0,
        is_primary: Some(d.device_id.as_str()) == primary_device_id,
        sealed_metadata: d.sealed_metadata.clone().unwrap_or_default(),
    }
}

/// Whether a device certificate is version 1 and names `signer` (lowercase hex) as its signer:
/// `0x01 ‖ signer_device_id (16) ‖ …` — construct-protos conformance/knst_device_certificate.json.
/// The only part of the certificate the server reads; the signature is the peers' to check.
pub(crate) fn certificate_names_signer(certificate: &[u8], signer: &str) -> bool {
    certificate.len() >= 17 && certificate[0] == 1 && hex::encode(&certificate[1..17]) == signer
}

#[tonic::async_trait]
impl proto::device_service_server::DeviceService for IdentityGrpcService {
    type ListDevicesStream = std::pin::Pin<
        Box<
            dyn tonic::codegen::tokio_stream::Stream<
                    Item = Result<proto::ListDevicesResponse, Status>,
                > + Send
                + 'static,
        >,
    >;

    async fn list_devices(
        &self,
        request: Request<proto::ListDevicesRequest>,
    ) -> Result<Response<Self::ListDevicesStream>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        // Device that owns the calling token — marked is_current so the client
        // can render it under "THIS DEVICE" instead of "OTHER DEVICES".
        let current_device_id = claims.device_id.clone();

        let devices = construct_db::get_devices_by_user_id(self.context.db_pool.as_ref(), &user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        // The primary device is the one RevokeDevice refuses to revoke. Reported here so the
        // client can grey out the action instead of discovering the rule from a failed call.
        let primary_device_id =
            construct_db::get_user_by_id(self.context.db_pool.as_ref(), &user_id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .and_then(|u| u.primary_device_id);

        let items: Vec<Result<proto::ListDevicesResponse, Status>> = devices
            .iter()
            .map(|d| {
                Ok(proto::ListDevicesResponse {
                    device: Some(device_info(
                        d,
                        current_device_id.as_deref(),
                        primary_device_id.as_deref(),
                    )),
                })
            })
            .collect();

        Ok(Response::new(Box::pin(tokio_stream::iter(items))))
    }

    async fn revoke_device(
        &self,
        request: Request<proto::RevokeDeviceRequest>,
    ) -> Result<Response<proto::RevokeDeviceResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let req = request.into_inner();
        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }

        let device = construct_db::get_device_by_id(self.context.db_pool.as_ref(), &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("device not found"))?;

        if device.user_id != Some(user_id) {
            return Err(Status::permission_denied(
                "device does not belong to this user",
            ));
        }
        let primary = construct_db::get_user_by_id(self.context.db_pool.as_ref(), &user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .and_then(|user| user.primary_device_id);
        if !auth_core::may_remove_device(
            claims.device_id.as_deref(),
            &req.device_id,
            primary.as_deref(),
        ) {
            return Err(Status::permission_denied(
                "only the primary device removes another device",
            ));
        }

        // Same door as `logout`. Deactivation is irreversible — nothing in this workspace sets
        // `is_active` back to TRUE, an inactive device cannot authenticate, and the key service
        // serves no bundles for one — so the account-owning primary device is refused here for
        // exactly the reason `logout` has always refused it. Until 2026-09-01 this handler called
        // `construct_db::deactivate_device` directly and asked nothing, which made revoking the
        // primary device from another device's Devices screen an unrecoverable account loss.
        let app_context = Arc::new(self.context.to_app_context());
        let outcome = auth_core::deactivate_device_unless_primary(
            &app_context,
            &user_id,
            &req.device_id,
            "revoke_device",
        )
        .await
        .map_err(app_error_to_status)?;

        let deactivated = match outcome {
            auth_core::DeviceDeactivation::Deactivated => true,
            auth_core::DeviceDeactivation::AlreadyInactive => false,
            // The device row was found and owned above, so the user must exist; treat a missing
            // row as the internal inconsistency it is rather than reporting a silent no-op.
            auth_core::DeviceDeactivation::NoSuchUser => {
                return Err(Status::internal("user not found for an owned device"));
            }
            auth_core::DeviceDeactivation::RefusedPrimary => {
                return Err(Status::failed_precondition(
                    "cannot revoke the account's primary device",
                ));
            }
        };

        // The caller's own access token, which `deactivate_device_unless_primary` does not know
        // about: it revokes the *device*, and this is the one caller that may be holding a live
        // token for the device it just revoked.
        if deactivated && claims.device_id.as_deref() == Some(req.device_id.as_str()) {
            let remaining = (claims.exp - chrono::Utc::now().timestamp()).max(0);
            if remaining > 0 {
                let mut queue = self.context.queue.lock().await;
                queue
                    .invalidate_access_token(&claims.jti, remaining)
                    .await
                    .map_err(|e| {
                        tracing::error!(
                            error = %e,
                            "Failed to blocklist access token after device revoke",
                        );
                        Status::internal("Failed to revoke device sessions")
                    })?;
            }
        }

        tracing::info!(caller_hash = %construct_config::log_id(user_id), "Device revoked");

        // The row as it was read above, before deactivation. Never the primary device — that
        // was refused above — so no primary id is needed to report it.
        Ok(Response::new(proto::RevokeDeviceResponse {
            success: deactivated,
            revoked_device: Some(device_info(&device, claims.device_id.as_deref(), None)),
        }))
    }

    async fn update_push_token(
        &self,
        request: Request<proto::UpdatePushTokenRequest>,
    ) -> Result<Response<proto::UpdatePushTokenResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let req = request.into_inner();
        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        if req.push_token.is_empty() {
            return Err(Status::invalid_argument("push_token is required"));
        }

        let provider = match req.provider {
            1 => "apns",
            2 => "fcm",
            _ => "apns",
        };
        let environment = match req.environment {
            2 => "production",
            _ => "sandbox",
        };

        use construct_server_shared::apns::DeviceTokenEncryption;
        let token_hash = DeviceTokenEncryption::hash_token(&req.push_token);
        let token_encryption =
            DeviceTokenEncryption::from_hex(&self.context.config.apns.device_token_encryption_key)
                .map_err(|e| Status::internal(format!("Token encryption unavailable: {e}")))?;
        let token_encrypted = token_encryption
            .encrypt(&req.push_token)
            .map_err(|e| Status::internal(format!("Failed to encrypt token: {e}")))?;

        sqlx::query(
            r#"
            INSERT INTO device_tokens
                (user_id, device_token_hash, device_token_encrypted, device_name_encrypted,
                 notification_filter, enabled, device_id, push_provider, push_environment)
            VALUES ($1, $2, $3, NULL, 'silent', TRUE, $4, $5, $6)
            ON CONFLICT (user_id, device_id) WHERE device_id IS NOT NULL
            DO UPDATE SET
                device_token_hash      = EXCLUDED.device_token_hash,
                device_token_encrypted = EXCLUDED.device_token_encrypted,
                push_provider          = EXCLUDED.push_provider,
                push_environment       = EXCLUDED.push_environment,
                enabled                = TRUE
            "#,
        )
        .bind(user_id)
        .bind(token_hash)
        .bind(token_encrypted)
        .bind(req.device_id.clone())
        .bind(provider)
        .bind(environment)
        .execute(self.context.db_pool.as_ref())
        .await
        .map_err(|e| Status::internal(format!("DB error: {e}")))?;

        tracing::info!(
            device_hash = %construct_config::log_id(&req.device_id),
            provider  = %provider,
            "Push token updated",
        );

        Ok(Response::new(proto::UpdatePushTokenResponse {
            success: true,
        }))
    }

    async fn unregister_push_token(
        &self,
        request: Request<proto::UnregisterPushTokenRequest>,
    ) -> Result<Response<proto::UnregisterPushTokenResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let req = request.into_inner();
        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }

        let result =
            sqlx::query(r#"DELETE FROM device_tokens WHERE user_id = $1 AND device_id = $2"#)
                .bind(user_id)
                .bind(&req.device_id)
                .execute(self.context.db_pool.as_ref())
                .await
                .map_err(|e| Status::internal(format!("DB error: {e}")))?;

        Ok(Response::new(proto::UnregisterPushTokenResponse {
            success: result.rows_affected() > 0,
        }))
    }

    async fn verify_device(
        &self,
        _request: Request<proto::VerifyDeviceRequest>,
    ) -> Result<Response<proto::VerifyDeviceResponse>, Status> {
        Err(Status::unimplemented("VerifyDevice not implemented"))
    }

    async fn get_device_info(
        &self,
        request: Request<proto::GetDeviceInfoRequest>,
    ) -> Result<Response<proto::GetDeviceInfoResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let req = request.into_inner();
        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }

        let device = construct_db::get_device_by_id(self.context.db_pool.as_ref(), &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        // A device belonging to another account, an inactive one, and one that does not exist
        // all answer the same way. Distinguishing them would turn this RPC into an oracle for
        // whether a given device id is registered anywhere on the server.
        let device = device
            .filter(|d| d.user_id == Some(user_id) && d.is_active)
            .ok_or_else(|| Status::not_found("device not found"))?;

        let primary_device_id =
            construct_db::get_user_by_id(self.context.db_pool.as_ref(), &user_id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .and_then(|u| u.primary_device_id);

        Ok(Response::new(proto::GetDeviceInfoResponse {
            device: Some(device_info(
                &device,
                claims.device_id.as_deref(),
                primary_device_id.as_deref(),
            )),
        }))
    }

    /// Store the calling device's sealed name/platform blob.
    ///
    /// The device_id comes from the verified token and nowhere else — there is no field for
    /// it in the request. A device can therefore only write its own row, which is what keeps
    /// "rename my Mac" from being "rename someone else's phone in my account".
    ///
    /// The bytes are never parsed here. The server holds no key for them, so a malformed blob
    /// is indistinguishable from a well-formed one and neither is the server's business.
    async fn set_device_metadata(
        &self,
        request: Request<proto::SetDeviceMetadataRequest>,
    ) -> Result<Response<proto::SetDeviceMetadataResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;

        let device_id = claims
            .device_id
            .ok_or_else(|| Status::failed_precondition("token names no device"))?;

        let req = request.into_inner();
        if req.sealed_metadata.len() > construct_db::SEALED_METADATA_MAX_BYTES {
            return Err(Status::invalid_argument(format!(
                "sealed_metadata is {} bytes, over the {} byte limit",
                req.sealed_metadata.len(),
                construct_db::SEALED_METADATA_MAX_BYTES
            )));
        }

        // Empty clears it. A client that wants no stored name sends no bytes rather than
        // sealing an empty string, which would be a blob every reader has to open to find
        // out means nothing.
        let data = (!req.sealed_metadata.is_empty()).then_some(req.sealed_metadata.as_slice());

        let updated = construct_db::set_device_sealed_metadata(
            self.context.db_pool.as_ref(),
            &device_id,
            data,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        if !updated {
            return Err(Status::not_found("no active device for this token"));
        }

        Ok(Response::new(proto::SetDeviceMetadataResponse {
            success: true,
        }))
    }

    async fn initiate_device_link(
        &self,
        request: Request<proto::InitiateDeviceLinkRequest>,
    ) -> Result<Response<proto::InitiateDeviceLinkResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;

        let issuer = construct_server_shared::queue::LinkIssuer {
            user_id: claims.sub,
            device_id: claims
                .device_id
                .ok_or_else(|| Status::failed_precondition("token names no device"))?,
        };
        use base64::Engine;
        let raw: [u8; 32] = rand::random();
        let link_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let expires_at = chrono::Utc::now().timestamp() + 15 * 60;

        let mut queue = self.context.queue.lock().await;
        queue
            .store_device_link_token(&link_token, &issuer)
            .await
            .map_err(|e| Status::internal(format!("Failed to store link token: {e}")))?;

        tracing::info!(
            user_hash = %construct_config::log_id(&issuer.user_id),
            "Device link initiated (15 min TTL)",
        );

        Ok(Response::new(proto::InitiateDeviceLinkResponse {
            link_token,
            expires_at,
        }))
    }

    /// Which device used the caller's link token, and its proof of keys (Flow A).
    ///
    /// Answers only the account that issued the token: a token of another account, an unknown
    /// one and an expired one all read as EXPIRED, so the RPC cannot be used to probe tokens.
    async fn get_device_link_result(
        &self,
        request: Request<proto::GetDeviceLinkResultRequest>,
    ) -> Result<Response<proto::GetDeviceLinkResultResponse>, Status> {
        use proto::get_device_link_result_response::Status as LinkStatus;

        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let req = request.into_inner();
        if req.link_token.is_empty() {
            return Err(Status::invalid_argument("link_token is required"));
        }

        let (result, pending_for) = {
            let mut queue = self.context.queue.lock().await;
            let result = queue
                .get_device_link_result(&req.link_token)
                .await
                .map_err(|e| Status::internal(format!("Redis error: {e}")))?;
            let pending_for = if result.is_none() {
                queue
                    .peek_device_link_token(&req.link_token)
                    .await
                    .map_err(|e| Status::internal(format!("Redis error: {e}")))?
            } else {
                None
            };
            (result, pending_for)
        };

        let response = match (result, pending_for) {
            (Some((user_id, device_id, link_key_proof)), _) if user_id == claims.sub => {
                proto::GetDeviceLinkResultResponse {
                    status: LinkStatus::Confirmed as i32,
                    device_id,
                    link_key_proof,
                }
            }
            (None, Some(issuer)) if issuer.user_id == claims.sub => {
                proto::GetDeviceLinkResultResponse {
                    status: LinkStatus::Pending as i32,
                    ..Default::default()
                }
            }
            _ => proto::GetDeviceLinkResultResponse {
                status: LinkStatus::Expired as i32,
                ..Default::default()
            },
        };
        Ok(Response::new(response))
    }

    /// Store a certificate by which the calling device vouches for another device of its account.
    ///
    /// The signer is the caller's own device, from the verified token, and the certificate must
    /// name it; the subject must be another active device of the same account (checked in the
    /// statement). The signature is not verified: peers do that, and a certificate this server
    /// altered would read to them as an unsigned device.
    async fn publish_device_certificate(
        &self,
        request: Request<proto::PublishDeviceCertificateRequest>,
    ) -> Result<Response<proto::PublishDeviceCertificateResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let signer = claims
            .device_id
            .ok_or_else(|| Status::failed_precondition("token names no device"))?;

        let req = request.into_inner();
        if req.certificate.len() != construct_db::DEVICE_CERTIFICATE_LEN {
            return Err(Status::invalid_argument(format!(
                "certificate is {} bytes, not {}",
                req.certificate.len(),
                construct_db::DEVICE_CERTIFICATE_LEN
            )));
        }
        if !certificate_names_signer(&req.certificate, &signer) {
            return Err(Status::invalid_argument(
                "certificate does not name the calling device as its signer",
            ));
        }

        let stored = construct_db::set_device_certificate(
            self.context.db_pool.as_ref(),
            &signer,
            &req.subject_device_id,
            &req.certificate,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        if !stored {
            return Err(Status::not_found(
                "subject is not another active device of this account",
            ));
        }

        tracing::info!(
            signer = %signer,
            subject = %req.subject_device_id,
            "Device certificate stored",
        );
        Ok(Response::new(proto::PublishDeviceCertificateResponse {
            success: true,
        }))
    }

    /// The account's first key, or a signature that was missing from the one it has.
    async fn publish_account_key(
        &self,
        request: Request<proto::PublishAccountKeyRequest>,
    ) -> Result<Response<proto::PublishAccountKeyResponse>, Status> {
        let token = request_token(request.metadata())?;
        let (user_id, caller) = self.account_and_device(&token)?;
        let upload = request
            .into_inner()
            .upload
            .ok_or_else(|| Status::invalid_argument("upload is required"))?;

        let mut tx = self.begin().await?;
        account_key::publish(&mut tx, user_id, &caller, &upload).await?;
        tx.commit()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(proto::PublishAccountKeyResponse {}))
    }

    /// The account's next key, by its phrase, and with it the devices that stay.
    async fn replace_account_key(
        &self,
        request: Request<proto::ReplaceAccountKeyRequest>,
    ) -> Result<Response<proto::ReplaceAccountKeyResponse>, Status> {
        let token = request_token(request.metadata())?;
        let (user_id, caller) = self.account_and_device(&token)?;
        let upload = request
            .into_inner()
            .upload
            .ok_or_else(|| Status::invalid_argument("upload is required"))?;

        let mut tx = self.begin().await?;
        let removed = account_key::replace(&mut tx, user_id, &caller, &upload).await?;
        // Messaging knows a removed device by its marker alone. Before the commit, as in
        // `recover_account`: if the store fails, the rows stay and the words work again at once.
        auth_core::mark_account_devices_revoked(&self.context.to_app_context(), &removed)
            .await
            .map_err(app_error_to_status)?;
        tx.commit()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        tracing::info!(
            caller_hash = %construct_config::log_id(user_id),
            removed = removed.len(),
            "Account key replaced",
        );
        Ok(Response::new(proto::ReplaceAccountKeyResponse {}))
    }
}

impl IdentityGrpcService {
    /// Whose token it is: the account and the device.
    fn account_and_device(&self, token: &str) -> Result<(uuid::Uuid, String), Status> {
        let claims = self
            .context
            .auth_manager
            .verify_access(token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;
        let device_id = claims
            .device_id
            .ok_or_else(|| Status::failed_precondition("token names no device"))?;
        Ok((user_id, device_id))
    }

    async fn begin(&self) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, Status> {
        self.context
            .db_pool
            .begin()
            .await
            .map_err(|e| Status::internal(e.to_string()))
    }
}

#[cfg(test)]
mod device_certificate_tests {
    use super::certificate_names_signer;

    const SIGNER: &str = "1a92f23852dc908d97316a3b13578281";

    fn cert(version: u8, signer: &str) -> Vec<u8> {
        let mut c = vec![version];
        c.extend(hex::decode(signer).unwrap());
        c.extend([0u8; 8]);
        c
    }

    #[test]
    fn the_certificate_must_name_the_calling_device() {
        assert!(certificate_names_signer(&cert(1, SIGNER), SIGNER));
        assert!(!certificate_names_signer(
            &cert(1, "cfa570c653bd212b10a9cb551fd7a1b4"),
            SIGNER
        ));
        assert!(!certificate_names_signer(&cert(2, SIGNER), SIGNER));
        assert!(!certificate_names_signer(&cert(1, SIGNER)[..16], SIGNER));
    }
}
