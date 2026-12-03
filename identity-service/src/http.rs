//! HTTP on port 8081: health and `.well-known` discovery.

use std::sync::Arc;

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use base64::{Engine as _, engine::general_purpose as b64};
use serde_json::json;

use crate::context::IdentityServiceContext;

pub(crate) async fn health_check() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({"status": "ok"})))
}

pub(crate) async fn well_known_construct_server(
    State(context): State<Arc<IdentityServiceContext>>,
) -> impl IntoResponse {
    use axum::http::header;

    let public_key = context
        .server_signer
        .as_ref()
        .map(|signer| signer.public_key_base64());

    let token_encryption_key = context
        .token_enc_pub
        .as_ref()
        .map(|bytes| b64::STANDARD.encode(bytes));

    // Privacy Pass issuer commitment K = k·G (Phase C) — clients pin this per version and verify the
    // DLEQ proof returned by IssueTokens against it.
    let token_issuer_public = context
        .token_issuer_pub
        .as_ref()
        .map(|bytes| b64::STANDARD.encode(bytes));

    let paseto_public_key = context.config.paseto_public_key.as_ref().and_then(|pem| {
        let pem = pem.replace("\\n", "\n");
        ed25519_compact::PublicKey::from_pem(pem.as_str())
            .ok()
            .map(|pk| b64::URL_SAFE_NO_PAD.encode(pk.as_ref()))
    });

    let domain = &context.config.federation.instance_domain;
    let tls_enabled = public_key.is_some();

    let discovery_info = json!({
        "version": "1.0",
        "protocol": "grpc",
        "server": {
            "domain": domain,
            "version": env!("CARGO_PKG_VERSION"),
            "public_key": public_key,
            "token_encryption_key": token_encryption_key,
            "token_issuer_public": token_issuer_public,
            "token_issuer_key_version": context.token_issuer_key_version,
            "paseto_public_key": paseto_public_key,
        },
        "grpc_endpoint": format!("{}:443", domain),
        "services": [
            "auth.AuthService", "user.UserService", "messaging.MessagingService",
            "notification.NotificationService", "invite.InviteService", "media.MediaService"
        ],
        "federation": {
            "enabled": context.config.federation.enabled,
            "protocol_version": "1.0",
            "public_key": public_key,
            "s2s_endpoint": format!("{}:443", domain),
            "tls": tls_enabled
        },
        "capabilities": {
            "max_message_size_bytes": 100_000,
            "max_file_size_bytes": 100_000_000,
            "supports_streaming": true,
            "supports_grpc_web": true,
            "supports_pq_crypto": false
        },
        "limits": {
            "max_message_size_bytes": 100_000,
            "max_media_size_bytes": 100_000_000,
            "rate_limit_messages_per_hour": context.config.security.max_messages_per_hour
        }
    });

    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "public, max-age=3600")],
        Json(discovery_info),
    )
}
