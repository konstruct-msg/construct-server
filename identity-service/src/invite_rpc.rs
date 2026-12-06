//! `InviteService`: one-time contact invites.

use tonic::{Request, Response, Status};

use construct_server_shared::shared::proto::services::v1::{
    self as proto, invite_service_server::InviteService,
};

use crate::invite_core;
use crate::service::{IdentityGrpcService, extract_user_id_from_metadata};

#[tonic::async_trait]
impl InviteService for IdentityGrpcService {
    async fn accept_invite(
        &self,
        request: Request<proto::AcceptInviteRequest>,
    ) -> Result<Response<proto::AcceptInviteResponse>, Status> {
        let metadata = request.metadata();
        let accepter_user_id = extract_user_id_from_metadata(&self.context.auth_manager, metadata)?;
        let req = request.into_inner();

        let invite_token = req
            .invite
            .ok_or_else(|| Status::invalid_argument("Missing invite token"))?;

        // v5 is the only version: every field below is required, and `eph_pub` (v1–v3) must be
        // empty. A field v5 does not carry is refused here rather than ignored, so an older
        // client's invite fails as "unsupported" and not as a signature over different bytes.
        if invite_token.v != crypto_agility::INVITE_VERSION as i32 {
            return Err(Status::invalid_argument(format!(
                "Unsupported invite version: {}",
                invite_token.v
            )));
        }
        if !invite_token.eph_pub.is_empty() {
            return Err(Status::invalid_argument("v5 invite must not carry eph_pub"));
        }
        let invite = crypto_agility::InviteToken {
            v: invite_token.v as u32,
            jti: uuid::Uuid::parse_str(&invite_token.jti)
                .map_err(|_| Status::invalid_argument("Invalid jti UUID"))?,
            uuid: uuid::Uuid::parse_str(&invite_token.uuid)
                .map_err(|_| Status::invalid_argument("Invalid user UUID"))?,
            device_id: invite_token
                .device_id
                .ok_or_else(|| Status::invalid_argument("Invite missing device_id"))?,
            server: invite_token.server,
            ts: invite_token.ts,
            sig: invite_token.sig,
            username: invite_token.un,
            ttl: invite_token
                .ttl
                .ok_or_else(|| Status::invalid_argument("Invite missing ttl"))?,
            addr: invite_token.addr,
        };

        let creator_user_id = invite.uuid;

        let output = invite_core::accept_invite(
            &self.context,
            invite_core::AcceptInviteInput {
                accepter_user_id,
                invite,
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to accept invite");
            Status::invalid_argument(format!("Failed to accept invite: {}", e))
        })?;

        // Wake the inviter so their client creates a local contact (isContact)
        // for call mutuality under sealed sender. conversation_id carries the
        // accepter's ServerUserId (transitional metadata; same class of leak as
        // AcceptInvite learning the edge). activity_type = invite_accepted.
        if let Some(notification_client) = &self.context.notification_client
            && !notification_client.is_circuit_open()
        {
            let mut notif = notification_client.get();
            let push_req = proto::SendBlindNotificationRequest {
                user_id: creator_user_id.to_string(),
                badge_count: None,
                activity_type: Some("invite_accepted".to_string()),
                conversation_id: Some(accepter_user_id.to_string()),
            };
            match notif.send_blind_notification(push_req).await {
                Ok(_) => {
                    notification_client.record_success();
                    tracing::info!(
                        creator_hash = %construct_config::log_id(creator_user_id),
                        "Sent invite_accepted push to inviter",
                    );
                }
                Err(e) => {
                    notification_client.record_failure();
                    tracing::warn!(
                        error = %e,
                        to_user_hash = %construct_config::log_id(creator_user_id),
                        "Failed to send invite_accepted push",
                    );
                }
            }
        }

        Ok(Response::new(proto::AcceptInviteResponse {
            user_id: output.user_id,
            device_id: output.device_id,
            server: output.server,
            message: output.message,
        }))
    }

    async fn revoke_invite(
        &self,
        request: Request<proto::RevokeInviteRequest>,
    ) -> Result<Response<proto::RevokeInviteResponse>, Status> {
        let user_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();

        // Business outcomes are in the response body (success false = already
        // used). Only real failures become Status::internal so the client can
        // retry transport errors without treating "already used" as retryable.
        let output = invite_core::revoke_invite(
            &self.context,
            invite_core::RevokeInviteInput {
                user_id,
                jti: req.jti,
            },
        )
        .await
        .map_err(|e| Status::internal(format!("Failed to revoke invite: {}", e)))?;

        Ok(Response::new(proto::RevokeInviteResponse {
            success: output.success,
            message: output.message,
        }))
    }
}
