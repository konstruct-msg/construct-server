//! `UserService`: profiles, usernames, contacts and blocks.

use tonic::{Request, Response, Status};

use construct_server_shared::shared::proto::services::v1::{
    self as proto, user_service_server::UserService,
};

use serde_json::json;

use crate::service::{IdentityGrpcService, extract_user_id_from_metadata};

/// Ids honoured from one `GetContactRequests.ack_accepted`. A sender has as many as it had
/// requests answered since its last poll; the rest of a longer list waits for the next one.
pub(crate) const MAX_ACKED_CONTACT_REQUESTS: usize = 100;

/// The account a request acts for: always the token's. A request field that names an account
/// (`user_id`, `blocker_user_id`) is accepted only when empty or equal to it.
///
/// Until 2026-10-04 the UserService handlers read the account from that field. The field stays in
/// the protos for the clients that fill it; it no longer decides anything.
pub(crate) fn acting_user(
    authed: uuid::Uuid,
    claimed: &str,
    field: &'static str,
) -> Result<uuid::Uuid, Status> {
    if claimed.is_empty() {
        return Ok(authed);
    }
    let claimed = uuid::Uuid::parse_str(claimed)
        .map_err(|_| Status::invalid_argument(format!("invalid {field}")))?;
    if claimed != authed {
        return Err(Status::permission_denied(format!(
            "{field} does not match the authenticated user"
        )));
    }
    Ok(authed)
}

#[tonic::async_trait]
impl UserService for IdentityGrpcService {
    async fn get_user_profile(
        &self,
        request: Request<proto::GetUserProfileRequest>,
    ) -> Result<Response<proto::GetUserProfileResponse>, Status> {
        // Any account may look another up; nobody unauthenticated may.
        extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let user_id = uuid::Uuid::parse_str(&req.user_id)
            .map_err(|_| Status::invalid_argument("invalid user_id"))?;

        let user = construct_server_shared::db::get_user_by_id(&self.context.db_pool, &user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("user not found"))?;

        Ok(Response::new(proto::GetUserProfileResponse {
            profile: Some(proto::UserProfile {
                user_id: user.id.to_string(),
                username: None,
                display_name: None,
                bio: None,
                profile_picture_url: None,
                email: None,
                phone: None,
                created_at: 0,
                last_seen: None,
                public_key_fingerprint: None,
                privacy: None,
                verified: false,
            }),
        }))
    }

    async fn update_user_profile(
        &self,
        request: Request<proto::UpdateUserProfileRequest>,
    ) -> Result<Response<proto::UpdateUserProfileResponse>, Status> {
        let authed = extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let user_id = acting_user(authed, &req.user_id, "user_id")?;

        let normalized_username = req.username.and_then(|u| {
            let trimmed = u.trim().to_lowercase();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });

        if let Some(ref username) = normalized_username {
            if username.len() < 3 || username.len() > 20 {
                return Err(Status::invalid_argument("username must be 3-20 characters"));
            }
            if !username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(Status::invalid_argument(
                    "username can only contain letters, numbers, and underscores",
                ));
            }

            let secret = &self.context.config.security.username_hmac_secret;
            let hash = construct_crypto::hash_username(secret, username);
            if let Some(existing) =
                construct_server_shared::db::get_user_by_username_hash(&self.context.db_pool, &hash)
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?
                && existing.id != user_id
            {
                return Err(Status::already_exists("username is already taken"));
            }
        }

        let username_hash_opt: Option<Vec<u8>> = normalized_username.as_ref().map(|u| {
            let secret = &self.context.config.security.username_hmac_secret;
            construct_crypto::hash_username(secret, u)
        });

        let updated = construct_server_shared::db::update_user_username(
            &self.context.db_pool,
            &user_id,
            username_hash_opt.as_deref(),
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::UpdateUserProfileResponse {
            profile: Some(proto::UserProfile {
                user_id: updated.id.to_string(),
                username: None,
                display_name: None,
                bio: None,
                profile_picture_url: None,
                email: None,
                phone: None,
                created_at: 0,
                last_seen: None,
                public_key_fingerprint: None,
                privacy: None,
                verified: false,
            }),
        }))
    }

    async fn update_profile_picture(
        &self,
        _request: Request<proto::UpdateProfilePictureRequest>,
    ) -> Result<Response<proto::UpdateProfilePictureResponse>, Status> {
        Err(Status::unimplemented(
            "update_profile_picture not implemented",
        ))
    }

    async fn get_user_capabilities(
        &self,
        request: Request<proto::GetUserCapabilitiesRequest>,
    ) -> Result<Response<proto::GetUserCapabilitiesResponse>, Status> {
        // Any account may ask about a peer's suites; nobody unauthenticated may.
        extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let user_id = uuid::Uuid::parse_str(&req.user_id)
            .map_err(|_| Status::invalid_argument("invalid user_id"))?;

        let caps = construct_db::get_user_capabilities(&self.context.db_pool, &user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("user not found"))?;

        let crypto_suites: Vec<String> = caps
            .crypto_suites
            .iter()
            .map(|s| format!("{:?}", s))
            .collect();
        let supports_pq = crypto_suites
            .iter()
            .any(|s| s.contains("Hybrid") || s.contains("Kyber"));

        Ok(Response::new(proto::GetUserCapabilitiesResponse {
            user_id: caps.user_id.to_string(),
            crypto_suites,
            supports_webrtc: false,
            supports_mls: false,
            supports_pq,
            device_capabilities: vec![],
        }))
    }

    async fn block_user(
        &self,
        request: Request<proto::BlockUserRequest>,
    ) -> Result<Response<proto::BlockUserResponse>, Status> {
        let authed = extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let blocker_id = acting_user(authed, &req.blocker_user_id, "blocker_user_id")?;
        let blocked_id = uuid::Uuid::parse_str(&req.user_id)
            .map_err(|_| Status::invalid_argument("invalid user_id"))?;

        if blocker_id == blocked_id {
            return Err(Status::invalid_argument("cannot block self"));
        }

        if construct_server_shared::db::get_user_by_id(&self.context.db_pool, &blocked_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .is_none()
        {
            return Err(Status::not_found("user not found"));
        }

        let blocked_at = construct_server_shared::db::block_user(
            &self.context.db_pool,
            &blocker_id,
            &blocked_id,
            req.reason.as_deref(),
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        {
            let blocker_str = blocker_id.to_string();
            let blocked_str = blocked_id.to_string();
            let queue = self.context.queue.clone();
            tokio::spawn(async move {
                let mut q = queue.lock().await;
                if let Err(e) = q
                    .purge_stream_messages_from_sender(&blocker_str, &blocked_str)
                    .await
                {
                    tracing::warn!(error = %e, "Stream purge on block failed");
                }
            });
        }

        Ok(Response::new(proto::BlockUserResponse {
            success: true,
            blocked_at: blocked_at.timestamp_millis(),
        }))
    }

    async fn unblock_user(
        &self,
        request: Request<proto::UnblockUserRequest>,
    ) -> Result<Response<proto::UnblockUserResponse>, Status> {
        let authed = extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let blocker_id = acting_user(authed, &req.blocker_user_id, "blocker_user_id")?;
        let blocked_id = uuid::Uuid::parse_str(&req.user_id)
            .map_err(|_| Status::invalid_argument("invalid user_id"))?;

        let success = construct_server_shared::db::unblock_user(
            &self.context.db_pool,
            &blocker_id,
            &blocked_id,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::UnblockUserResponse { success }))
    }

    async fn get_blocked_users(
        &self,
        request: Request<proto::GetBlockedUsersRequest>,
    ) -> Result<Response<proto::GetBlockedUsersResponse>, Status> {
        let authed = extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let user_id = acting_user(authed, &req.user_id, "user_id")?;

        let blocked_users =
            construct_server_shared::db::get_blocked_users(&self.context.db_pool, &user_id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

        let total_count = blocked_users.len() as u32;
        let blocked_users = blocked_users
            .into_iter()
            .map(|u| proto::BlockedUser {
                user_id: u.user_id.to_string(),
                username: String::new(),
                blocked_at: u.blocked_at.timestamp_millis(),
                reason: u.reason,
            })
            .collect();

        Ok(Response::new(proto::GetBlockedUsersResponse {
            blocked_users,
            total_count,
            next_cursor: None,
            has_more: false,
        }))
    }

    async fn delete_account(
        &self,
        request: Request<proto::DeleteAccountRequest>,
    ) -> Result<Response<proto::DeleteAccountResponse>, Status> {
        let user_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();

        if req.confirmation.trim().to_uppercase() != "DELETE" {
            return Err(Status::invalid_argument(
                "confirmation must be 'DELETE' to proceed with account deletion",
            ));
        }

        construct_server_shared::db::get_user_by_id(&self.context.db_pool, &user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("user not found"))?;

        {
            let mut queue = self.context.queue.lock().await;
            if let Err(e) = queue.revoke_all_user_tokens(&user_id.to_string()).await {
                tracing::warn!(error = %e, "Failed to revoke Redis tokens during account deletion");
            }
        }

        let devices = construct_server_shared::db::delete_user_account(
            &self.context.db_pool,
            &user_id,
            &self.context.config.security.contact_hmac_secret,
        )
        .await
        .map_err(|e| Status::internal(format!("Failed to delete account: {}", e)))?;

        // Logged, not returned: the account is gone, and a token of it finds nothing.
        if let Err(e) =
            construct_server_shared::auth_service::core::mark_deleted_account_devices_revoked(
                &self.context.to_app_context(),
                &devices,
            )
            .await
        {
            tracing::warn!(error = %e, "Failed to mark devices revoked after account deletion");
        }

        // The mailboxes are in Redis, not in the transaction above. A failure here is
        // logged, not returned: the account is already gone, a retry would answer
        // "user not found", and the age sweep removes what is left within
        // MAILBOX_MAX_AGE_DAYS.
        {
            let mut queue = self.context.queue.lock().await;
            match queue.delete_mailbox(&user_id.to_string()).await {
                Ok(streams) => tracing::info!(streams, "Account deletion: mailboxes deleted"),
                Err(e) => tracing::error!(
                    error = %e,
                    "Account deletion: mailboxes NOT deleted; the age sweep will remove them"
                ),
            }
            // The intake-key generation has no TTL (it must be monotonic for the account's
            // life), so this is the only thing that removes it. Its tag sets expire with their
            // epochs on their own.
            if let Err(e) = queue.delete_intake_generation(&user_id.to_string()).await {
                tracing::error!(
                    error = %e,
                    "Account deletion: intake generation NOT deleted; nothing else removes it"
                );
            }
        }

        tracing::info!(
            target: "audit",
            event_type = "ACCOUNT_DELETION",
            user_hash = %construct_config::log_id(user_id),
            reason = req.reason.as_deref().unwrap_or("user_request"),
            "GDPR: Account deleted",
        );

        Ok(Response::new(proto::DeleteAccountResponse {
            success: true,
            message: "Account and all associated data have been permanently deleted.".to_string(),
            scheduled_deletion_at: None,
        }))
    }

    async fn export_user_data(
        &self,
        request: Request<proto::ExportUserDataRequest>,
    ) -> Result<Response<proto::ExportUserDataResponse>, Status> {
        let user_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;

        let user = construct_server_shared::db::get_user_by_id(&self.context.db_pool, &user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("user not found"))?;

        let devices =
            construct_server_shared::db::get_devices_by_user_id(&self.context.db_pool, &user_id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

        let device_list: Vec<serde_json::Value> = devices
            .iter()
            .map(|d| {
                json!({
                    "device_id": d.device_id,
                    "registered_at": d.registered_at.to_rfc3339(),
                    "is_active": d.is_active,
                })
            })
            .collect();

        let export_data = json!({
            "export_version": "1.0",
            "exported_at": chrono::Utc::now().to_rfc3339(),
            "data_notice": "Construct is a privacy-first messenger. Message content is never stored on the server.",
            "profile": { "user_id": user.id.to_string(), "username": null, "account_created": null },
            "devices": device_list,
        });

        tracing::info!(
            target: "audit",
            event_type = "DATA_EXPORT",
            user_hash = %construct_config::log_id(user_id),
            "GDPR: User data exported",
        );

        Ok(Response::new(proto::ExportUserDataResponse {
            data: export_data.to_string(),
            format: "json".to_string(),
            exported_at: chrono::Utc::now().timestamp_millis(),
        }))
    }

    async fn check_username_availability(
        &self,
        request: Request<proto::CheckUsernameAvailabilityRequest>,
    ) -> Result<Response<proto::CheckUsernameAvailabilityResponse>, Status> {
        let req = request.into_inner();
        if req.username.is_empty() {
            return Err(Status::invalid_argument("username is required"));
        }

        let normalized = req.username.to_lowercase();
        let valid_format = normalized.len() >= 3
            && normalized.len() <= 30
            && normalized
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');

        if !valid_format {
            return Ok(Response::new(proto::CheckUsernameAvailabilityResponse {
                available: false,
                reason: Some("invalid_format".to_string()),
            }));
        }

        let secret = &self.context.config.security.username_hmac_secret;
        let hash = construct_crypto::hash_username(secret, &normalized);
        match construct_server_shared::db::get_user_by_username_hash(&self.context.db_pool, &hash)
            .await
        {
            Ok(None) => Ok(Response::new(proto::CheckUsernameAvailabilityResponse {
                available: true,
                reason: None,
            })),
            Ok(Some(_)) => Ok(Response::new(proto::CheckUsernameAvailabilityResponse {
                available: false,
                reason: Some("taken".to_string()),
            })),
            Err(e) => Err(Status::internal(format!("Database error: {}", e))),
        }
    }

    async fn set_discoverable(
        &self,
        request: Request<proto::SetDiscoverableRequest>,
    ) -> Result<Response<proto::SetDiscoverableResponse>, Status> {
        let user_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let discoverable = request.into_inner().discoverable;

        if discoverable {
            let user = construct_server_shared::db::get_user_by_id(&self.context.db_pool, &user_id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .ok_or_else(|| Status::not_found("user not found"))?;

            if user.username_hash.is_none() {
                return Err(Status::failed_precondition(
                    "A username must be set before enabling discoverability",
                ));
            }
        }

        construct_server_shared::db::set_user_searchable(
            &self.context.db_pool,
            &user_id,
            discoverable,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::SetDiscoverableResponse {
            discoverable,
        }))
    }

    async fn find_user(
        &self,
        request: Request<proto::FindUserRequest>,
    ) -> Result<Response<proto::FindUserResponse>, Status> {
        let caller_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        if req.username.is_empty() {
            return Err(Status::invalid_argument("username is required"));
        }

        const MAX_SEARCHES_PER_HOUR: i64 = 5;
        const WINDOW_SECONDS: i64 = 3600;
        let rate_key = format!("rate:find_user:{}:hour", caller_id);
        {
            let mut queue = self.context.queue.lock().await;
            let count = queue
                .increment_rate_limit(&rate_key, WINDOW_SECONDS)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            if count > MAX_SEARCHES_PER_HOUR {
                return Err(Status::resource_exhausted(
                    "Search rate limit exceeded. Try again later.",
                ));
            }
        }

        let normalized = req.username.trim().to_lowercase();
        let valid_format = normalized.len() >= 3
            && normalized.len() <= 30
            && normalized
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_format {
            return Err(Status::not_found("user not found"));
        }

        let secret = &self.context.config.security.username_hmac_secret;
        let hash = construct_crypto::hash_username(secret, &normalized);

        match construct_server_shared::db::find_discoverable_user_by_username_hash(
            &self.context.db_pool,
            &hash,
        )
        .await
        {
            Ok(Some(found_id)) => Ok(Response::new(proto::FindUserResponse {
                user_id: found_id.to_string(),
            })),
            Ok(None) => Err(Status::not_found("user not found")),
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    async fn send_contact_request(
        &self,
        request: Request<proto::SendContactRequestRequest>,
    ) -> Result<Response<proto::SendContactRequestResponse>, Status> {
        let caller_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let req = request.into_inner();
        let to_user_id = uuid::Uuid::parse_str(&req.to_user_id)
            .map_err(|_| Status::invalid_argument("Invalid to_user_id"))?;

        if caller_id == to_user_id {
            return Err(Status::invalid_argument("Cannot send request to yourself"));
        }

        // Cheap guards first — no rate-limit burn on blocked / non-searchable targets.
        let searchable = construct_db::is_user_searchable(&self.context.db_pool, &to_user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if !searchable {
            return Err(Status::not_found("user not found"));
        }

        let is_blocked = construct_server_shared::db::is_blocked_by(
            &self.context.db_pool,
            &to_user_id,
            &caller_id,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        if is_blocked {
            return Err(Status::not_found("user not found"));
        }

        let sec = &self.context.config.security;

        // Idempotent re-send: return existing pending id WITHOUT burning the daily quota
        // and WITHOUT re-pushing the recipient (client transport retries land here).
        if let Some(existing_id) = construct_db::get_pending_contact_request_id(
            &self.context.db_pool,
            caller_id,
            to_user_id,
            &sec.contact_hmac_secret,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        {
            return Ok(Response::new(proto::SendContactRequestResponse {
                request_id: existing_id.to_string(),
                status: proto::ContactRequestStatus::Pending as i32,
            }));
        }

        // Rate limit only applies to *new* inserts. Place after dedup so flaky clients
        // that retry SendContactRequest do not exhaust the 5/day budget on no-ops.
        const MAX_REQUESTS_PER_DAY: i64 = 5;
        const WINDOW_SECONDS: i64 = 86400;
        let rate_key = format!("rate:contact_request:{}:day", caller_id);
        {
            let mut queue = self.context.queue.lock().await;
            let count = queue
                .increment_rate_limit(&rate_key, WINDOW_SECONDS)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            if count > MAX_REQUESTS_PER_DAY {
                return Err(Status::resource_exhausted(
                    "Contact request rate limit exceeded. Try again later.",
                ));
            }
        }

        let from_identity_enc = match req.from_identity {
            Some(identity) => {
                let normalized_username = identity.username.trim().to_lowercase();
                let snapshot_username = if !normalized_username.is_empty() {
                    let caller = construct_db::get_user_by_id(&self.context.db_pool, &caller_id)
                        .await
                        .map_err(|e| Status::internal(e.to_string()))?
                        .ok_or_else(|| Status::internal("Caller user not found"))?;

                    if let Some(ref stored_hash) = caller.username_hash {
                        let supplied_hash = construct_crypto::hash_username(
                            &sec.username_hmac_secret,
                            &normalized_username,
                        );
                        if supplied_hash != *stored_hash {
                            return Err(Status::invalid_argument(
                                "from_identity.username does not match caller's username",
                            ));
                        }
                        normalized_username
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };

                let display_name = {
                    let trimmed = identity.display_name.trim().to_string();
                    if trimmed.len() > 128 {
                        return Err(Status::invalid_argument(
                            "from_identity.display_name too long (max 128 bytes)",
                        ));
                    }
                    trimmed
                };

                let snapshot = construct_db::ContactIdentitySnapshot {
                    username: snapshot_username,
                    display_name,
                };
                let json_bytes =
                    serde_json::to_vec(&snapshot).map_err(|e| Status::internal(e.to_string()))?;
                let enc =
                    construct_crypto::envelope_encrypt(&sec.request_envelope_key, &json_bytes)
                        .map_err(|e| Status::internal(e.to_string()))?;
                Some(enc)
            }
            None => None,
        };

        let outcome = construct_db::create_contact_request(
            &self.context.db_pool,
            caller_id,
            to_user_id,
            &sec.contact_hmac_secret,
            &sec.request_envelope_key,
            from_identity_enc.as_deref(),
        )
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("already resolved") {
                // Prior accept/decline for this pair (UNIQUE holds forever). Do not leak
                // recipient status beyond a generic already-exists.
                Status::already_exists("contact request already exists for this user")
            } else {
                Status::internal(msg)
            }
        })?;

        let (request_id, is_new) = match outcome {
            construct_db::CreateContactRequestOutcome::Created(id) => (id, true),
            construct_db::CreateContactRequestOutcome::AlreadyPending(id) => (id, false),
        };

        // Wake recipient only for a freshly created request. Silent push —
        // clients that understand `contact_request_received` refresh the inbox;
        // older clients ignore the activity_type and fall through (harmless).
        if is_new
            && let Some(notification_client) = &self.context.notification_client
            && !notification_client.is_circuit_open()
        {
            let mut notif = notification_client.get();
            let push_req = proto::SendBlindNotificationRequest {
                user_id: to_user_id.to_string(),
                badge_count: None,
                activity_type: Some("contact_request_received".to_string()),
                conversation_id: Some(request_id.to_string()),
            };
            match notif.send_blind_notification(push_req).await {
                Ok(_) => {
                    notification_client.record_success();
                }
                Err(e) => {
                    notification_client.record_failure();
                    tracing::warn!(
                        error = %e,
                        to_user_hash = %construct_config::log_id(to_user_id),
                        "Failed to send contact_request_received push",
                    );
                }
            }
        }

        Ok(Response::new(proto::SendContactRequestResponse {
            request_id: request_id.to_string(),
            status: proto::ContactRequestStatus::Pending as i32,
        }))
    }

    async fn get_contact_requests(
        &self,
        request: Request<proto::GetContactRequestsRequest>,
    ) -> Result<Response<proto::GetContactRequestsResponse>, Status> {
        let caller_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let sec = &self.context.config.security;

        // Accepted requests the sender has made contacts from: their rows go before the answer,
        // so the answer no longer lists them. A failure is not the caller's problem — it resends
        // until an answer arrives, and the sweep is the backstop.
        let acked: Vec<uuid::Uuid> = request
            .get_ref()
            .ack_accepted
            .iter()
            .take(MAX_ACKED_CONTACT_REQUESTS)
            .filter_map(|id| uuid::Uuid::parse_str(id).ok())
            .collect();
        if let Err(e) = construct_db::delete_acknowledged_contact_requests(
            &self.context.db_pool,
            caller_id,
            &acked,
            &sec.contact_hmac_secret,
        )
        .await
        {
            tracing::warn!(error = %e, "acknowledged contact requests not deleted");
        }

        let incoming_raw = construct_db::get_pending_contact_requests(
            &self.context.db_pool,
            caller_id,
            &sec.contact_hmac_secret,
            &sec.request_envelope_key,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        let incoming = incoming_raw
            .into_iter()
            .map(|cr| proto::IncomingContactRequest {
                request_id: cr.id.to_string(),
                from_user_id: cr.from_user_id.to_string(),
                from_display_name: cr.from_display_name,
                from_username: cr.from_username,
                created_at: cr.created_at.timestamp(),
            })
            .collect();

        let sent_raw = construct_db::get_sent_contact_requests(
            &self.context.db_pool,
            caller_id,
            &sec.contact_hmac_secret,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        let sent = sent_raw
            .into_iter()
            .map(|cr| proto::SentContactRequest {
                request_id: cr.id.to_string(),
                status: match cr.status.as_str() {
                    "accepted" => proto::ContactRequestStatus::Accepted as i32,
                    "declined_blocked" => proto::ContactRequestStatus::DeclinedBlocked as i32,
                    "spam_blocked" => proto::ContactRequestStatus::SpamBlocked as i32,
                    _ => proto::ContactRequestStatus::Pending as i32,
                },
                created_at: cr.created_at.timestamp(),
            })
            .collect();

        Ok(Response::new(proto::GetContactRequestsResponse {
            incoming,
            sent,
        }))
    }

    async fn respond_to_contact_request(
        &self,
        request: Request<proto::RespondToContactRequestRequest>,
    ) -> Result<Response<proto::RespondToContactRequestResponse>, Status> {
        let caller = construct_server_shared::auth_utils::extract_authed_caller(
            &self.context.auth_manager,
            request.metadata(),
        )?;
        let caller_id = caller.user_id;
        let req = request.into_inner();
        let request_id = uuid::Uuid::parse_str(&req.request_id)
            .map_err(|_| Status::invalid_argument("Invalid request_id"))?;

        let action = proto::ContactRequestAction::try_from(req.action)
            .map_err(|_| Status::invalid_argument("Invalid action"))?;

        if action == proto::ContactRequestAction::Unspecified {
            return Err(Status::invalid_argument("Action must be specified"));
        }

        let sec = &self.context.config.security;

        let from_user_id = if action == proto::ContactRequestAction::Accept {
            Some(
                construct_db::get_contact_request_sender(
                    &self.context.db_pool,
                    request_id,
                    caller_id,
                    &sec.contact_hmac_secret,
                    &sec.request_envelope_key,
                )
                .await
                .map_err(|e| Status::not_found(e.to_string()))?,
            )
        } else {
            None
        };

        if action == proto::ContactRequestAction::Accept {
            if let Some(sender_id) = from_user_id {
                // Row scrub and both contact_links edges commit together.
                construct_db::accept_contact_request(
                    &self.context.db_pool,
                    request_id,
                    caller_id,
                    sender_id,
                    &sec.contact_hmac_secret,
                )
                .await
                .map_err(|e| Status::not_found(e.to_string()))?;

                if let Some(notification_client) = &self.context.notification_client
                    && !notification_client.is_circuit_open()
                {
                    let mut notif = notification_client.get();
                    let push_req = proto::SendBlindNotificationRequest {
                        user_id: sender_id.to_string(),
                        badge_count: None,
                        activity_type: Some("contact_request_accepted".to_string()),
                        conversation_id: Some(req.request_id.clone()),
                    };
                    match notif.send_blind_notification(push_req).await {
                        Ok(_) => {
                            notification_client.record_success();
                        }
                        Err(e) => {
                            notification_client.record_failure();
                            tracing::warn!(
                                error = %e,
                                to_user_hash = %construct_config::log_id(sender_id),
                                "Failed to send contact_request_accepted push",
                            );
                        }
                    }
                }
            }
        } else {
            let sender_id = construct_db::get_contact_request_sender(
                &self.context.db_pool,
                request_id,
                caller_id,
                &sec.contact_hmac_secret,
                &sec.request_envelope_key,
            )
            .await
            .map_err(|e| Status::not_found(e.to_string()))?;

            // The block, not the request row, is what stops a repeat request, so it is
            // written first; the row is then deleted and the sender sees nothing of it.
            construct_server_shared::db::block_user(
                &self.context.db_pool,
                &caller_id,
                &sender_id,
                None,
            )
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

            let mut tx = self
                .context
                .db_pool
                .begin()
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            construct_db::decline_contact_request(
                &mut *tx,
                request_id,
                caller_id,
                &sec.contact_hmac_secret,
            )
            .await
            .map_err(|e| Status::not_found(e.to_string()))?;
            let report = action == proto::ContactRequestAction::SpamBlock;
            if report {
                let rows = construct_db::report_contact_request_sender(
                    &mut *tx,
                    caller.device_id.as_deref(),
                    sender_id,
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
                if rows == 0 {
                    tracing::warn!("A report on a contact request left no row: a device is gone");
                }
            }
            tx.commit()
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

            if report {
                construct_server_shared::metrics::record_user_report(
                    construct_server_shared::metrics::ReportSource::ContactRequest,
                );
            }
        }

        Ok(Response::new(proto::RespondToContactRequestResponse {
            status: match action {
                proto::ContactRequestAction::Accept => proto::ContactRequestStatus::Accepted,
                proto::ContactRequestAction::DeclineBlock => {
                    proto::ContactRequestStatus::DeclinedBlocked
                }
                proto::ContactRequestAction::SpamBlock => proto::ContactRequestStatus::SpamBlocked,
                proto::ContactRequestAction::Unspecified => unreachable!(),
            } as i32,
        }))
    }

    async fn set_group_invite_policy(
        &self,
        request: Request<proto::SetGroupInvitePolicyRequest>,
    ) -> Result<Response<proto::SetGroupInvitePolicyResponse>, Status> {
        let user_id =
            extract_user_id_from_metadata(&self.context.auth_manager, request.metadata())?;
        let allow = request.into_inner().allow_contact_invites;

        construct_server_shared::db::set_user_group_invite_policy(
            &self.context.db_pool,
            &user_id,
            allow,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::SetGroupInvitePolicyResponse {
            allow_contact_invites: allow,
        }))
    }
}

#[cfg(test)]
mod acting_user_tests {
    use super::acting_user;

    fn id(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(n)
    }

    #[test]
    fn an_empty_field_acts_for_the_token() {
        assert_eq!(acting_user(id(1), "", "user_id").unwrap(), id(1));
    }

    #[test]
    fn the_same_account_in_the_field_is_accepted() {
        assert_eq!(
            acting_user(id(1), &id(1).to_string(), "user_id").unwrap(),
            id(1)
        );
    }

    /// Mutation: return `claimed` instead of refusing — acting for another account passes.
    #[test]
    fn another_account_in_the_field_is_refused() {
        let status = acting_user(id(1), &id(2).to_string(), "blocker_user_id").unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn a_malformed_field_is_refused() {
        let status = acting_user(id(1), "not-a-uuid", "user_id").unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }
}
