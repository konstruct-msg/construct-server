//! `AuthService`: sign-up, sign-in, tokens, recovery, sender certificates and Privacy Pass issuance.

use std::sync::Arc;
use std::time::Duration;

use tonic::{Request, Response, Status};

use construct_server_shared::auth_service::devices::{NewDeviceKeys, check_new_device};
use construct_server_shared::revocation::Standing;
use construct_server_shared::shared::proto::services::v1::{
    self as proto, auth_service_server::AuthService,
};

use ed25519_dalek::Signer;

use crate::join_request::JoinRequestData;
use crate::recovery;
use crate::service::{IdentityGrpcService, app_error_to_status, request_token};

/// Pick the hourly Privacy Pass issuance cap for an account by age.
///
/// `registered_at` = earliest device registration (account birth); `None` means the
/// account has no device row (or the lookup failed upstream) — fail-safe to the young
/// cap, never the full one. The young cap is clamped to the full cap so a
/// misconfiguration (young > full) cannot *raise* the limit.
pub(crate) fn effective_issuance_cap(
    registered_at: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
    maturity_hours: i64,
    young_cap: u32,
    full_cap: u32,
) -> (u32, bool) {
    let mature = registered_at
        .map(|t| now - t >= chrono::Duration::hours(maturity_hours))
        .unwrap_or(false);
    if mature {
        (full_cap, true)
    } else {
        (young_cap.min(full_cap), false)
    }
}

/// How many of this request still fit under the hourly cap.
///
/// The old issuer incremented by the whole request and then rejected it, so a
/// young account at 20/30 (or a mature one at 110/120) burned the remainder:
/// the batch was refused, the counter moved past the cap, and the client
/// backed off for the hour. A batch that does not fit is shortened to the
/// room that is left, and a full window grants nothing — it does not borrow
/// from the next one.
pub(crate) fn issuance_grant(already: u32, want: u32, cap: u32) -> u32 {
    cap.saturating_sub(already).min(want)
}

pub(crate) fn recovery_status(e: anyhow::Error) -> Status {
    if let Some(refusal) = construct_db::device_conflict(&e) {
        return Status::already_exists(refusal);
    }
    let msg = e.to_string();
    if msg.contains("not found") {
        Status::not_found(msg)
    } else if msg.contains("not set up") {
        Status::failed_precondition(msg)
    } else if msg.contains("cooldown") {
        Status::resource_exhausted(msg)
    } else if msg.contains("Invalid") {
        Status::permission_denied(msg)
    } else {
        Status::internal(msg)
    }
}

/// `(server_kid, server_signature_hybrid)` for a certificate, or two empty fields when there is
/// no delegated key or it cannot sign now (logged — the Ed25519 signature still goes out, and a
/// client that has moved to the hybrid one refuses this certificate, which is what should happen
/// to a key whose delegation lapsed).
pub(crate) fn hybrid_cert_signature(
    signer: Option<&construct_crypto::server_trust::DelegatedSigner>,
    user_id: &str,
    domain: &str,
    identity_key: &[u8],
    device_id: &str,
    issued_at: i64,
    expires_at: i64,
) -> (Vec<u8>, Vec<u8>) {
    let Some(signer) = signer else {
        return (Vec::new(), Vec::new());
    };
    let signed = construct_crypto::server_trust::sender_cert_body(
        user_id,
        domain,
        identity_key,
        device_id,
        issued_at,
        expires_at,
    )
    .map_err(anyhow::Error::from)
    .and_then(|body| signer.sign(&body, issued_at));
    match signed {
        Ok(signature) => (signer.kid().to_vec(), signature),
        Err(e) => {
            tracing::error!(
                error = %format!("{e:#}"),
                "hybrid sender-certificate signature failed — issuing the Ed25519 signature only"
            );
            (Vec::new(), Vec::new())
        }
    }
}

#[cfg(test)]
mod hybrid_cert_tests {
    use super::hybrid_cert_signature;
    use construct_crypto::pqc::hybrid::{
        hybrid_sign, hybrid_signature_keypair_from_seeds, verify_hybrid_signature,
    };
    use construct_crypto::server_trust::{
        DelegatedSigner, Delegation, Purpose, kid_of, sender_cert_body, server_signable,
    };

    const T0: i64 = 1_800_000_000;

    fn signer() -> (DelegatedSigner, Vec<u8>) {
        let (root_sk, root_pk) = hybrid_signature_keypair_from_seeds(&[1; 32], &[2; 32]);
        let seeds = [7u8; 64];
        let (_, key) = hybrid_signature_keypair_from_seeds(&[7; 32], &[7; 32]);
        let mut d = Delegation {
            purpose: Purpose::SenderCert,
            not_before: T0,
            not_after: T0 + 90 * 86_400,
            public_key: key.clone(),
            root_signature: Vec::new(),
        };
        d.root_signature = hybrid_sign(&root_sk, &d.signable()).unwrap();
        let s = DelegatedSigner::new(Purpose::SenderCert, &seeds, &[d], &[root_pk]).unwrap();
        (s, key)
    }

    #[test]
    fn a_certificate_carries_a_hybrid_signature_over_its_own_fields() {
        let (s, key) = signer();
        let (kid, sig) =
            hybrid_cert_signature(Some(&s), "u", "konstruct.cc", &[9; 32], "d", T0 + 5, T0 + 9);
        assert_eq!(kid, kid_of(&key).to_vec());
        let body = sender_cert_body("u", "konstruct.cc", &[9; 32], "d", T0 + 5, T0 + 9).unwrap();
        let signed = server_signable(Purpose::SenderCert, &kid_of(&key), &body);
        assert!(verify_hybrid_signature(&key, &signed, &sig).is_ok());
        let other = sender_cert_body("u", "konstruct.cc", &[9; 32], "e", T0 + 5, T0 + 9).unwrap();
        let other = server_signable(Purpose::SenderCert, &kid_of(&key), &other);
        assert!(verify_hybrid_signature(&key, &other, &sig).is_err());
    }

    #[test]
    fn no_signer_or_a_lapsed_delegation_leaves_both_fields_empty() {
        assert_eq!(
            hybrid_cert_signature(None, "u", "d", &[9; 32], "d", T0, T0 + 1),
            (Vec::new(), Vec::new())
        );
        let (s, _) = signer();
        let late = T0 + 91 * 86_400;
        assert_eq!(
            hybrid_cert_signature(Some(&s), "u", "d", &[9; 32], "d", late, late + 1),
            (Vec::new(), Vec::new())
        );
    }
}

/// Canonical `SenderCertificate.server_signature` payload — stealth-sealed-sender-v2
/// Phase 3: direct concatenation, no separators, `issued_at`/`expires_at` as raw
/// big-endian 8-byte integers. Must match the iOS client's
/// `StealthSenderService.buildCertPayload` exactly.
pub(crate) fn build_sender_cert_sign_payload(
    user_id: &str,
    domain: &str,
    identity_key: &[u8],
    device_id: &str,
    issued_at: i64,
    expires_at: i64,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(user_id.as_bytes());
    payload.extend_from_slice(domain.as_bytes());
    payload.extend_from_slice(identity_key);
    payload.extend_from_slice(device_id.as_bytes());
    payload.extend_from_slice(&issued_at.to_be_bytes());
    payload.extend_from_slice(&expires_at.to_be_bytes());
    payload
}

impl IdentityGrpcService {
    /// For the tokens that arrive in a request body, past the revocation layer. `Err` when the
    /// database could not say; a token naming no device has no row to ask about.
    async fn token_device_is_active(
        &self,
        claims: &construct_server_shared::auth::Claims,
    ) -> Result<bool, ()> {
        let Some(device_id) = claims.device_id.as_deref() else {
            return Ok(true);
        };
        match construct_db::device_is_active(self.context.db_pool.as_ref(), device_id).await {
            Ok(active) => Ok(active == Some(true)),
            Err(e) => {
                tracing::error!(error = %e, "Device check failed — closing");
                Err(())
            }
        }
    }
}

#[tonic::async_trait]
impl AuthService for IdentityGrpcService {
    async fn get_pow_challenge(
        &self,
        _request: Request<proto::GetPowChallengeRequest>,
    ) -> Result<Response<proto::GetPowChallengeResponse>, Status> {
        let app_context = Arc::new(self.context.to_app_context());
        let axum::Json(challenge) =
            construct_server_shared::auth_service::core::get_pow_challenge(app_context)
                .await
                .map_err(app_error_to_status)?;
        Ok(Response::new(proto::GetPowChallengeResponse {
            challenge: challenge.challenge,
            difficulty: challenge.difficulty,
            expires_at: challenge.expires_at,
        }))
    }

    async fn register_device(
        &self,
        request: Request<proto::RegisterDeviceRequest>,
    ) -> Result<Response<proto::RegisterDeviceResponse>, Status> {
        let req = request.into_inner();
        let public_keys = req
            .public_keys
            .ok_or_else(|| Status::invalid_argument("public_keys is required"))?;
        let pow_solution = req
            .pow_solution
            .ok_or_else(|| Status::invalid_argument("pow_solution is required"))?;
        let app_context = Arc::new(self.context.to_app_context());
        let (_status, axum::Json(response)) =
            construct_server_shared::auth_service::core::register_device(
                app_context,
                construct_server_shared::auth_service::core::RegisterDeviceInput {
                    username: req.username,
                    device_id: req.device_id,
                    public_keys:
                        construct_server_shared::auth_service::core::DevicePublicKeysInput {
                            verifying_key: public_keys.verifying_key,
                            identity_public: public_keys.identity_public,
                            signed_prekey_public: public_keys.signed_prekey_public,
                            signed_prekey_signature: public_keys.signed_prekey_signature,
                            crypto_suite: public_keys.crypto_suite,
                            supports_pq_ratchet: public_keys.supports_pq_ratchet,
                        },
                    pow_solution: construct_server_shared::auth_service::core::PowSolutionInput {
                        challenge: pow_solution.challenge,
                        nonce: pow_solution.nonce,
                        hash: pow_solution.hash,
                    },
                },
            )
            .await
            .map_err(app_error_to_status)?;

        Ok(Response::new(proto::RegisterDeviceResponse {
            tokens: Some(proto::AuthTokensResponse {
                user_id: response.user_id,
                access_token: response.access_token,
                refresh_token: response.refresh_token,
                expires_at: chrono::Utc::now().timestamp() + response.expires_in as i64,
                veil_bridge_cert: self.veil_bridge_cert.clone(),
            }),
        }))
    }

    async fn authenticate_device(
        &self,
        request: Request<proto::AuthenticateDeviceRequest>,
    ) -> Result<Response<proto::AuthenticateDeviceResponse>, Status> {
        let req = request.into_inner();
        let app_context = Arc::new(self.context.to_app_context());
        let (_status, axum::Json(response)) =
            construct_server_shared::auth_service::core::authenticate_device(
                app_context,
                construct_server_shared::auth_service::core::AuthenticateDeviceInput {
                    device_id: req.device_id,
                    timestamp: req.timestamp,
                    signature: req.signature,
                },
            )
            .await
            .map_err(app_error_to_status)?;

        Ok(Response::new(proto::AuthenticateDeviceResponse {
            tokens: Some(proto::AuthTokensResponse {
                user_id: response.user_id,
                access_token: response.access_token,
                refresh_token: response.refresh_token,
                expires_at: chrono::Utc::now().timestamp() + response.expires_in as i64,
                veil_bridge_cert: self.veil_bridge_cert.clone(),
            }),
        }))
    }

    async fn refresh_token(
        &self,
        request: Request<proto::RefreshTokenRequest>,
    ) -> Result<Response<proto::RefreshTokenResponse>, Status> {
        let app_context = Arc::new(self.context.to_app_context());
        let response = construct_server_shared::auth_service::core::refresh_tokens_proto(
            app_context,
            request.into_inner(),
        )
        .await
        .map_err(app_error_to_status)?;
        Ok(Response::new(response))
    }

    async fn verify_token(
        &self,
        request: Request<proto::VerifyTokenRequest>,
    ) -> Result<Response<proto::VerifyTokenResponse>, Status> {
        let token = request.into_inner().access_token;
        let claims = match self.context.auth_manager.verify_access(&token) {
            Ok(c) => c,
            Err(_) => return Ok(Response::new(proto::VerifyTokenResponse::default())),
        };

        // Bound time in both Redis reconnect and Postgres pool acquisition.
        // The shared check uses a multiplexed connection without locking the queue.
        let standing = tokio::time::timeout(
            Duration::from_secs(1),
            self.revocation
                .standing(&claims.jti, claims.device_id.as_deref()),
        )
        .await
        .unwrap_or(Standing::Unknown);
        if standing == Standing::Revoked {
            return Ok(Response::new(proto::VerifyTokenResponse::default()));
        }
        // A banned account's token is as valid as any: what the ban closes is not asked here.
        if standing != Standing::Suspended {
            standing.into_result()?;
        }

        Ok(Response::new(proto::VerifyTokenResponse {
            valid: true,
            user_id: Some(claims.sub),
            device_id: claims.device_id,
            expires_at: Some(claims.exp),
        }))
    }

    async fn logout(
        &self,
        request: Request<proto::LogoutRequest>,
    ) -> Result<Response<proto::LogoutResponse>, Status> {
        let req = request.into_inner();
        if req.access_token.is_empty() {
            return Err(Status::invalid_argument("access_token is required"));
        }
        let claims = self
            .context
            .auth_manager
            .verify_access(&req.access_token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        // This token arrives in the body, past the revocation layer. A removed device has nothing
        // left to sign out of, and must not get to sign the account's other devices out with
        // `all_devices`. Success, because the sign-out it asks for has already happened.
        let active = self
            .token_device_is_active(&claims)
            .await
            .map_err(|_| Status::unavailable("Cannot verify token"))?;
        if !active {
            return Ok(Response::new(proto::LogoutResponse { success: true }));
        }

        let app_context = Arc::new(self.context.to_app_context());
        construct_server_shared::auth_service::core::logout_user(
            app_context,
            user_id,
            req.all_devices,
            Some(&claims.jti),
            Some(claims.exp),
            claims.device_id.as_deref(),
        )
        .await
        .map_err(app_error_to_status)?;

        Ok(Response::new(proto::LogoutResponse { success: true }))
    }

    async fn set_recovery_key(
        &self,
        request: Request<proto::SetRecoveryKeyRequest>,
    ) -> Result<Response<proto::SetRecoveryKeyResponse>, Status> {
        let token = request_token(request.metadata())?;
        let req = request.into_inner();

        if req.recovery_public_key.is_empty() {
            return Err(Status::invalid_argument("recovery_public_key is required"));
        }
        if req.setup_signature.is_empty() {
            return Err(Status::invalid_argument("setup_signature is required"));
        }
        if req.timestamp == 0 {
            return Err(Status::invalid_argument("timestamp is required"));
        }

        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let fingerprint = recovery::set_recovery_key(
            self.context.db_pool.as_ref(),
            user_id,
            &req.recovery_public_key,
            &req.setup_signature,
            req.timestamp,
            req.encrypted_backup.as_deref(),
        )
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("already set") {
                Status::already_exists(msg)
            } else if msg.contains("expired") || msg.contains("Invalid") {
                Status::invalid_argument(msg)
            } else {
                Status::internal(msg)
            }
        })?;

        Ok(Response::new(proto::SetRecoveryKeyResponse {
            success: true,
            fingerprint,
            setup_at: chrono::Utc::now().timestamp(),
            error: None,
        }))
    }

    async fn get_recovery_status(
        &self,
        request: Request<proto::GetRecoveryStatusRequest>,
    ) -> Result<Response<proto::GetRecoveryStatusResponse>, Status> {
        let token = request_token(request.metadata())?;
        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let status = recovery::get_recovery_status(self.context.db_pool.as_ref(), user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::GetRecoveryStatusResponse {
            is_setup: status.is_setup,
            fingerprint: status.fingerprint,
            setup_at: status.setup_at.map(|t| t.timestamp()),
            last_used_at: status.last_used_at.map(|t| t.timestamp()),
            has_backup: status.has_backup,
            is_hybrid: status.is_hybrid,
        }))
    }

    async fn recover_account(
        &self,
        request: Request<proto::RecoverAccountRequest>,
    ) -> Result<Response<proto::RecoverAccountResponse>, Status> {
        let req = request.into_inner();

        if req.recovery_public_key.is_empty() {
            return Err(Status::invalid_argument(
                "hybrid recovery_public_key is required",
            ));
        }
        if req.recovery_signature.is_empty() {
            return Err(Status::invalid_argument("recovery_signature is required"));
        }
        let new_device = req
            .new_device
            .ok_or_else(|| Status::invalid_argument("new_device is required"))?;
        let public_keys = new_device
            .public_keys
            .ok_or_else(|| Status::invalid_argument("new_device.public_keys is required"))?;

        // Everything the request can be refused for by itself comes before the account is touched.
        check_new_device(&NewDeviceKeys {
            device_id: &new_device.device_id,
            verifying_key: &public_keys.verifying_key,
            identity_public: &public_keys.identity_public,
            signed_prekey_public: &public_keys.signed_prekey_public,
            signed_prekey_signature: &public_keys.signed_prekey_signature,
            crypto_suite: &public_keys.crypto_suite,
        })
        .map_err(app_error_to_status)?;

        let db = self.context.db_pool.as_ref();

        // The legacy challenge field stays on the wire for schema compatibility, but
        // cannot authorize recovery. Every proof binds the hybrid key and this device.
        let claim = recovery::RecoveryClaim {
            public_key: &req.recovery_public_key,
            timestamp: req.timestamp,
            signature: &req.recovery_signature,
            device_id: &new_device.device_id,
            verifying_key: &public_keys.verifying_key,
            identity_public: &public_keys.identity_public,
        };
        let user_id = recovery::verify_recovery_signature(
            db,
            &req.identifier,
            claim,
            &self.context.config.security.username_hmac_secret,
        )
        .await
        .map_err(recovery_status)?;

        let device_id = new_device.device_id;
        let mut tx = db
            .begin()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let taken = recovery::take_account(
            &mut tx,
            user_id,
            construct_db::CreateDeviceData {
                device_id: device_id.clone(),
                server_hostname: self.context.config.federation.instance_domain.clone(),
                verifying_key: public_keys.verifying_key,
                identity_public: public_keys.identity_public,
                signed_prekey_public: public_keys.signed_prekey_public,
                signed_prekey_signature: public_keys.signed_prekey_signature,
                crypto_suites: construct_db::crypto_suites_json(&public_keys.crypto_suite),
                supports_pq_ratchet: false,
            },
        )
        .await
        .map_err(recovery_status)?;

        // The other store, before the commit: if it fails, the rows stay as they were and the
        // phrase works again at once. After the commit the caller would be told "failed" about an
        // account it has, and wait out the cooldown to try again.
        let app_context = Arc::new(self.context.to_app_context());
        construct_server_shared::auth_service::core::logout_user(
            app_context.clone(),
            user_id,
            true,
            None,
            None,
            None,
        )
        .await
        .map_err(app_error_to_status)?;

        let (access_token, _, exp_timestamp) = app_context
            .auth_manager
            .create_token_for_device(&user_id, Some(&device_id))
            .map_err(|e| Status::internal(e.to_string()))?;

        // Recovery exists for the stolen phone: its token must stop reading the mailbox now. Last,
        // because a marker outlives a rollback and a device that kept its row would be out of
        // messaging until the recovery is repeated.
        construct_server_shared::auth_service::core::mark_account_devices_revoked(
            &app_context,
            &taken.old_devices,
        )
        .await
        .map_err(app_error_to_status)?;

        tx.commit()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let now = chrono::Utc::now().timestamp();
        Ok(Response::new(proto::RecoverAccountResponse {
            success: true,
            user_id: user_id.to_string(),
            tokens: Some(proto::AuthTokensResponse {
                user_id: user_id.to_string(),
                access_token,
                // None issued: access is renewed by `AuthenticateDevice`.
                refresh_token: String::new(),
                expires_at: exp_timestamp,
                veil_bridge_cert: self.veil_bridge_cert.clone(),
            }),
            devices_revoked: taken.devices_revoked,
            recovered_at: now,
            warnings: vec!["All existing sessions have been terminated".to_string()],
            error: None,
        }))
    }

    async fn store_recovery_bundle(
        &self,
        request: Request<proto::StoreRecoveryBundleRequest>,
    ) -> Result<Response<proto::StoreRecoveryBundleResponse>, Status> {
        let token = request_token(request.metadata())?;
        let req = request.into_inner();

        if req.bundle_ciphertext.is_empty() {
            return Err(Status::invalid_argument("bundle_ciphertext is required"));
        }
        if req.bundle_ciphertext.len() > 4096 {
            return Err(Status::invalid_argument(
                "bundle_ciphertext exceeds maximum size of 4096 bytes",
            ));
        }

        let claims = self
            .context
            .auth_manager
            .verify_access(&token)
            .map_err(|_| Status::unauthenticated("invalid access token"))?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        sqlx::query(
            "UPDATE users SET social_recovery_bundle = $1, social_recovery_bundle_set_at = NOW() WHERE id = $2",
        )
        .bind(&req.bundle_ciphertext)
        .bind(user_id)
        .execute(self.context.db_pool.as_ref())
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::StoreRecoveryBundleResponse {
            success: true,
        }))
    }

    async fn get_recovery_bundle(
        &self,
        request: Request<proto::GetRecoveryBundleRequest>,
    ) -> Result<Response<proto::GetRecoveryBundleResponse>, Status> {
        let req = request.into_inner();
        if req.username.is_empty() {
            return Err(Status::invalid_argument("username is required"));
        }

        let hash = construct_crypto::hash_username(
            &self.context.config.security.username_hmac_secret,
            &req.username,
        );

        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT social_recovery_bundle FROM users WHERE username_hash = $1")
                .bind(&hash)
                .fetch_optional(self.context.db_pool.as_ref())
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

        match row {
            Some((Some(bundle),)) => Ok(Response::new(proto::GetRecoveryBundleResponse {
                bundle_ciphertext: bundle,
                bundle_exists: true,
            })),
            _ => Ok(Response::new(proto::GetRecoveryBundleResponse {
                bundle_ciphertext: vec![],
                bundle_exists: false,
            })),
        }
    }

    async fn get_sender_certificate(
        &self,
        request: Request<proto::GetSenderCertificateRequest>,
    ) -> Result<Response<proto::GetSenderCertificateResponse>, Status> {
        use construct_server_shared::shared::proto::core::v1::SenderCertificate;
        use prost::Message;

        // Fail closed (sealed-sender-resilience C′): sign ONLY with the dedicated bundle
        // key clients verify against. The old federation-signer fallback produced
        // certificates that were valid *only if* the federation key happened to equal the
        // published bundle_verification_key — a condition never checked, so on any real
        // deployment it silently yielded 100% unverifiable certs (dropped at every
        // recipient). Refusing here surfaces the misconfiguration at issuance (the client's
        // degraded-send path engages, counted) instead of downstream as silent message loss.
        if self.cert_signing_key.is_none() {
            return Err(Status::unavailable(
                "sealed sender not available: BUNDLE_SIGNING_KEY not configured — refusing \
                 to sign sender certificates with the federation signer (they would fail \
                 client verification against bundle_verification_key)",
            ));
        }

        let claims = construct_server_shared::auth_utils::verify_access_token(
            &self.context.auth_manager,
            request.metadata(),
        )?;
        let user_id = &claims.sub;

        let device_id = request
            .metadata()
            .get("x-device-id")
            .ok_or_else(|| Status::invalid_argument("x-device-id header required"))?
            .to_str()
            .map_err(|_| Status::invalid_argument("invalid x-device-id header"))?
            .to_string();

        let user_uuid = uuid::Uuid::parse_str(user_id)
            .map_err(|_| Status::internal("invalid user_id in token"))?;

        let identity_key: Vec<u8> = sqlx::query_scalar(
            "SELECT identity_public FROM devices WHERE user_id = $1 AND device_id = $2 AND is_active = true",
        )
        .bind(user_uuid)
        .bind(&device_id)
        .fetch_optional(self.context.db_pool.as_ref())
        .await
        .map_err(|e| Status::internal(format!("database error: {}", e)))?
        .ok_or_else(|| Status::not_found("device not found or inactive"))?;

        let now = chrono::Utc::now().timestamp();
        let expires_at = now + construct_crypto::server_trust::SENDER_CERT_MAX_LIFETIME_SECS;
        let domain = self.context.config.federation.instance_domain.clone();
        let (server_kid, server_signature_hybrid) = hybrid_cert_signature(
            self.cert_hybrid_signer.as_deref(),
            user_id,
            &domain,
            &identity_key,
            &device_id,
            now,
            expires_at,
        );

        let sign_payload = build_sender_cert_sign_payload(
            user_id,
            &domain,
            &identity_key,
            &device_id,
            now,
            expires_at,
        );

        let signature = self
            .cert_signing_key
            .as_ref()
            .expect("checked above")
            .sign(&sign_payload)
            .to_bytes()
            .to_vec();
        let cert = SenderCertificate {
            sender_user_id: user_id.to_string(),
            sender_domain: domain,
            sender_identity_key: identity_key,
            sender_device_id: device_id,
            issued_at: now,
            expires_at,
            server_signature: signature,
            server_kid,
            server_signature_hybrid,
        };

        tracing::info!(
            user_hash = %construct_config::log_id(user_id),
            expires_at = %expires_at,
            "Issued sender certificate",
        );

        Ok(Response::new(proto::GetSenderCertificateResponse {
            certificate: cert.encode_to_vec(),
            expires_at,
            // Piggyback the static X25519 token-encryption public key onto the cert the
            // client already fetches before every sealed send (same 24h lifecycle, same
            // authenticated channel). Lets clients that cannot reach the HTTP well-known
            // still seal Privacy Pass tokens. Empty vec when unconfigured — the client
            // keeps its prior cache / HTTP fallback and degrades to a token-less send.
            token_encryption_key: self
                .context
                .token_enc_pub
                .map(|k| k.to_vec())
                .unwrap_or_default(),
        }))
    }

    async fn approve_join_request(
        &self,
        request: Request<proto::ApproveJoinRequestRequest>,
    ) -> Result<Response<proto::ApproveJoinRequestResponse>, Status> {
        let claims = construct_server_shared::auth_utils::verify_access_token(
            &self.context.auth_manager,
            request.metadata(),
        )?;
        let req = request.into_inner();

        if req.pending_device_id.is_empty() {
            return Err(Status::invalid_argument("pending_device_id is required"));
        }
        // Empty from an app that found no secret in the code; otherwise an HMAC-SHA256, for the new
        // device to check: this server never sees the secret.
        if !req.approver_proof.is_empty() && req.approver_proof.len() != 32 {
            return Err(Status::invalid_argument("approver_proof must be 32 bytes"));
        }

        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| Status::internal("invalid user id in token"))?;

        let stored_payload = {
            let mut queue = self.context.queue.lock().await;
            queue
                .consume_join_request(&req.pending_device_id)
                .await
                .map_err(|e| Status::internal(format!("Redis error: {e}")))?
        }
        .ok_or_else(|| Status::not_found("join request not found or expired"))?;

        let join_data = JoinRequestData::decode_stored(&stored_payload)
            .map_err(|e| Status::internal(format!("invalid join request data: {e}")))?;

        if construct_db::device_exists(self.context.db_pool.as_ref(), &req.pending_device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
        {
            return Err(Status::already_exists("device_id already registered"));
        }

        let verifying_key = join_data.verifying_key;
        let identity_public = join_data.identity_public;
        let signed_prekey_public = join_data.signed_prekey_public;
        let signed_prekey_signature = join_data.signed_prekey_signature;

        let hostname = self.context.config.federation.instance_domain.clone();
        let crypto_suite = if req.crypto_suite.is_empty() {
            "Curve25519+Ed25519".to_string()
        } else {
            req.crypto_suite
        };

        // Asked when the request was stored; asked again of one stored by an older server.
        check_new_device(&NewDeviceKeys {
            device_id: &req.pending_device_id,
            verifying_key: &verifying_key,
            identity_public: &identity_public,
            signed_prekey_public: &signed_prekey_public,
            signed_prekey_signature: &signed_prekey_signature,
            crypto_suite: &crypto_suite,
        })
        .map_err(app_error_to_status)?;

        let device_data = construct_db::CreateDeviceData {
            device_id: req.pending_device_id.clone(),
            server_hostname: hostname,
            verifying_key,
            identity_public,
            signed_prekey_public,
            signed_prekey_signature,
            crypto_suites: construct_db::crypto_suites_json(&crypto_suite),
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

        // Only "approved" is kept: the new device signs in with its own key (`AuthenticateDevice`),
        // and the status is asked by id, which the QR and the bundle directory show to anyone.
        {
            let mut queue = self.context.queue.lock().await;
            queue
                .store_join_approved(&req.pending_device_id, &req.approver_proof)
                .await
                .map_err(|e| Status::internal(format!("Failed to store approval: {e}")))?;
        }

        tracing::info!(
            approver_hash = %construct_config::log_id(user_id),
            "Join request approved — device linked",
        );

        // The tokens are the new device's; the approver has its own.
        Ok(Response::new(proto::ApproveJoinRequestResponse {
            tokens: None,
        }))
    }

    async fn issue_tokens(
        &self,
        request: Request<proto::IssueTokensRequest>,
    ) -> Result<Response<proto::IssueTokensResponse>, Status> {
        use curve25519_dalek::{
            RistrettoPoint, Scalar, ristretto::CompressedRistretto, traits::IsIdentity,
        };

        let k_bytes = self
            .token_issuer_key
            .ok_or_else(|| Status::unavailable("privacy pass: token issuance not configured"))?;
        let k = Scalar::from_bytes_mod_order(k_bytes);

        let claims = construct_server_shared::auth_utils::verify_access_token(
            &self.context.auth_manager,
            request.metadata(),
        )?;
        let user_id = claims.sub.clone();

        let blinded_points = &request.get_ref().blinded_points;
        if blinded_points.is_empty() || blinded_points.len() > 20 {
            return Err(Status::invalid_argument(
                "blinded_points: must have 1–20 entries",
            ));
        }

        // Age-tiered cap: young accounts (< maturity) get the reduced cap. Account age
        // = earliest device registration. Lookup failure or no device row → young cap
        // (fail-safe: degrade to the stricter tier, never fail issuance outright).
        let registered_at: Option<chrono::DateTime<chrono::Utc>> =
            match uuid::Uuid::parse_str(&user_id) {
                Ok(uid) => {
                    sqlx::query_scalar("SELECT MIN(registered_at) FROM devices WHERE user_id = $1")
                        .bind(uid)
                        .fetch_one(self.context.db_pool.as_ref())
                        .await
                        .unwrap_or_else(|e| {
                            tracing::warn!(
                                user_hash = %construct_config::log_id(&user_id),
                                "issue_tokens: account-age lookup failed — applying young cap: {}",
                                e,
                            );
                            None
                        })
                }
                Err(_) => None,
            };
        let (effective_cap, mature) = effective_issuance_cap(
            registered_at,
            chrono::Utc::now(),
            self.token_issuance_maturity_hours,
            self.token_issuance_young_max_per_hour,
            self.token_issuance_max_per_hour,
        );

        // Validate before reserving. A malformed point must not spend cap: the
        // reservation is the hourly counter, and a reject after it is how the
        // remainder of the window used to disappear.
        let mut decoded: Vec<(RistrettoPoint, [u8; 32])> = Vec::with_capacity(blinded_points.len());
        for raw in blinded_points {
            if raw.len() != 32 {
                return Err(Status::invalid_argument(
                    "each blinded point must be exactly 32 bytes",
                ));
            }
            let compressed = CompressedRistretto::from_slice(raw)
                .map_err(|_| Status::invalid_argument("blinded point: wrong length"))?;
            let point = compressed
                .decompress()
                .ok_or_else(|| Status::invalid_argument("blinded point: not on ristretto255"))?;
            if point.is_identity() {
                return Err(Status::invalid_argument(
                    "blinded point: identity point not allowed",
                ));
            }
            let raw32: [u8; 32] = raw.as_slice().try_into().expect("len checked == 32");
            decoded.push((point, raw32));
        }

        let grant = {
            let mut queue = self.context.queue.lock().await;
            let mut reserved = 0u32;
            // A lost compare-and-swap is a race with another issuance, not a
            // refusal. Re-read and try again; three attempts is the whole window
            // in which two batches can pass each other.
            for _ in 0..3 {
                let already = queue
                    .token_issuance_count(&user_id)
                    .await
                    .map_err(|e| Status::resource_exhausted(format!("rate limit error: {}", e)))?;
                let want = issuance_grant(already, decoded.len() as u32, effective_cap);
                if want == 0 {
                    break;
                }
                let got = queue
                    .try_reserve_token_issuance(&user_id, want, effective_cap)
                    .await
                    .map_err(|e| Status::resource_exhausted(format!("rate limit error: {}", e)))?;
                if got > 0 {
                    reserved = got;
                    break;
                }
            }
            reserved
        };
        if grant == 0 {
            tracing::info!(
                user_hash = %construct_config::log_id(&user_id),
                cap = effective_cap,
                tier = if mature { "full" } else { "young" },
                "issue_tokens: hourly cap reached",
            );
            return Err(Status::resource_exhausted(format!(
                "token issuance rate limit exceeded ({}/hr{})",
                effective_cap,
                if mature { "" } else { ", new-account tier" }
            )));
        }
        let decoded = &decoded[..grant as usize];

        let mut evaluated_points: Vec<Vec<u8>> = Vec::with_capacity(decoded.len());
        // 32-byte arrays for the DLEQ proof (batched over what we actually issued,
        // which may be a prefix of the request when the hour had less room than
        // the client asked for).
        let mut blinded32: Vec<[u8; 32]> = Vec::with_capacity(decoded.len());
        let mut evaluated32: Vec<[u8; 32]> = Vec::with_capacity(decoded.len());
        for (point, raw32) in decoded {
            let z: RistrettoPoint = k * *point;
            let z_bytes = z.compress().to_bytes();
            evaluated_points.push(z_bytes.to_vec());
            blinded32.push(*raw32);
            evaluated32.push(z_bytes);
        }

        // Verifiable VOPRF (Phase C): commitment K = k·G + a batched DLEQ proof that every
        // evaluation used this same k. Clients pin K from well-known and reject any per-user key.
        let server_pubkey = construct_crypto::privacy_pass::issuer_public_key(&k_bytes).to_vec();
        let dleq_proof = match construct_crypto::privacy_pass::generate_dleq_proof(
            &k_bytes,
            &blinded32,
            &evaluated32,
        ) {
            Some(p) => p.to_vec(),
            None => {
                // All points were already validated non-identity/on-curve above, so this is
                // unreachable in practice — but never fail issuance on a proof glitch (enforce
                // is off; an empty proof degrades to warn, delivery is unaffected).
                tracing::error!("issue_tokens: DLEQ proof generation returned None unexpectedly");
                Vec::new()
            }
        };

        Ok(Response::new(proto::IssueTokensResponse {
            evaluated_points,
            server_pubkey,
            dleq_proof,
            issuer_key_version: self.context.token_issuer_key_version,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuance_cap_mature_account_gets_full_cap() {
        let now = chrono::Utc::now();
        let born = now - chrono::Duration::hours(25);
        assert_eq!(
            effective_issuance_cap(Some(born), now, 24, 30, 120),
            (120, true)
        );
    }

    #[test]
    fn issuance_cap_young_account_gets_young_cap() {
        let now = chrono::Utc::now();
        let born = now - chrono::Duration::hours(1);
        assert_eq!(
            effective_issuance_cap(Some(born), now, 24, 30, 120),
            (30, false)
        );
    }

    #[test]
    fn issuance_cap_unknown_age_fails_safe_to_young() {
        let now = chrono::Utc::now();
        assert_eq!(effective_issuance_cap(None, now, 24, 30, 120), (30, false));
    }

    #[test]
    fn issuance_cap_young_clamped_to_full() {
        // Misconfiguration (young > full) must not RAISE the limit.
        let now = chrono::Utc::now();
        assert_eq!(
            effective_issuance_cap(None, now, 24, 500, 120),
            (120, false)
        );
    }

    /// The 2026-08-04 album. A young account at 20 of 30 asked for another 20.
    /// Increment-then-reject moved the counter to 40 and issued nothing, so the
    /// last 10 tokens of the hour did not exist. The grant is the room, not the ask.
    #[test]
    fn issuance_grant_keeps_the_remainder_of_a_young_window() {
        assert_eq!(issuance_grant(20, 20, 30), 10);
    }

    #[test]
    fn issuance_grant_keeps_the_remainder_of_a_full_window() {
        assert_eq!(issuance_grant(110, 20, 120), 10);
    }

    #[test]
    fn issuance_grant_of_a_full_window_is_zero() {
        assert_eq!(issuance_grant(30, 20, 30), 0);
        assert_eq!(issuance_grant(120, 20, 120), 0);
        assert_eq!(issuance_grant(140, 20, 120), 0);
    }

    #[test]
    fn issuance_grant_of_an_empty_window_is_the_request() {
        assert_eq!(issuance_grant(0, 20, 120), 20);
        assert_eq!(issuance_grant(0, 0, 120), 0);
    }

    #[test]
    fn issuance_cap_exact_maturity_boundary_is_mature() {
        let now = chrono::Utc::now();
        let born = now - chrono::Duration::hours(24);
        assert_eq!(
            effective_issuance_cap(Some(born), now, 24, 30, 120),
            (120, true)
        );
    }

    #[test]
    fn build_sender_cert_sign_payload_is_direct_concat_no_separators_be_times() {
        let payload = build_sender_cert_sign_payload(
            "user-123",
            "construct.example",
            &[0xAB; 32],
            "device-1",
            1_000,
            2_000,
        );

        let mut expected = Vec::new();
        expected.extend_from_slice(b"user-123");
        expected.extend_from_slice(b"construct.example");
        expected.extend_from_slice(&[0xAB; 32]);
        expected.extend_from_slice(b"device-1");
        expected.extend_from_slice(&1_000i64.to_be_bytes());
        expected.extend_from_slice(&2_000i64.to_be_bytes());

        assert_eq!(payload, expected);
        // No colon separators anywhere in the payload (old variant 2 used ':').
        assert!(!payload.contains(&b':'));
    }
}
