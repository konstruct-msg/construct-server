// ============================================================================
// API Gateway Service
// ============================================================================
//
// This service is the entry point for obfuscated (VEIL/obfs4) traffic and
// provides health + metrics endpoints used by the monitoring stack.
//
// All gRPC traffic is routed through Envoy → tonic services directly.
// This gateway no longer performs REST proxying.
//
// IMPORTANT: The /.well-known/construct-server endpoint MUST return 200 for
// the client DPI detector to work correctly. If it returns 404 (not found),
// clients falsely detect DPI interference and switch to VEIL unnecessarily,
// adding 5-8 seconds to every connection attempt.
//
// ============================================================================

use anyhow::{Context, Result};
use axum::{Json, Router, extract::State, http::StatusCode, response::Response};
use construct_config::Config;
use construct_federation::ServerSigner;
use construct_server_shared::metrics;
use serde_json::json;
use std::sync::Arc;
use tower_http::trace::TraceLayer;
use tracing::{debug, info};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// State served by the HTTP discovery routes, without startup-only configuration.
struct GatewayState {
    instance_domain: String,
    veil_relay_addresses: Vec<String>,
    /// Base64-encoded Ed25519 public key for verifying PreKeyBundle server signatures.
    /// Populated from `BUNDLE_SIGNING_PUBLIC_KEY` env var. Optional — absent in dev.
    bundle_verification_key: Option<String>,
    /// Base64-encoded X25519 public key used by clients to encrypt Privacy Pass tokens
    /// inside SealedInner (so VEIL relays can't read them).
    /// Derived from `SERVER_SIGNING_KEY` via HKDF(info="construct-token-enc-v1").
    /// Matches the value published by auth-service/identity-service.
    token_encryption_key: Option<String>,
    /// Base64-encoded Ed25519 public key for S2S federation signature verification.
    /// Derived from SERVER_SIGNING_KEY. None if federation is disabled.
    federation_public_key: Option<String>,
    /// Base64-encoded VOPRF issuer commitment `K = k·G`, and the version it belongs to.
    ///
    /// identity-service builds these into a discovery document in `http.rs` — but that handler
    /// is not the one clients reach: this one answers `/.well-known/*`, with its own schema, and
    /// the two fields were simply absent from it. So a client could not learn the commitment and
    /// had to carry the pin as a compiled-in constant (`BlindTokenService.issuerKeyPins`), which
    /// makes every rotation a flag-day — the opposite of what `token_issuer_key_version` exists
    /// for. Publishing them here is what lets a client pin by version and a rotation land without
    /// an app release.
    token_issuer_public: Option<String>,
    token_issuer_key_version: u32,
    /// The delegations of the server's hybrid keys, read from `SERVER_TRUST_DIR` — each signed by
    /// the offline root, so serving them gives this server no say over which keys clients accept
    /// (decisions/server-keys-rooted-offline-and-hybrid.md). Cached: the directory changes once a
    /// quarter, `/.well-known` is read on every connect.
    server_trust: ServerTrustCache,
}

/// `SERVER_TRUST_DIR`, read at most once per `SERVER_TRUST_REFRESH`.
struct ServerTrustCache {
    dir: std::path::PathBuf,
    cached: tokio::sync::RwLock<Option<(std::time::Instant, Vec<String>)>>,
}

const SERVER_TRUST_REFRESH: std::time::Duration = std::time::Duration::from_secs(300);

impl ServerTrustCache {
    /// Base64 of every delegation a client may still need. A directory that cannot be read
    /// serves nothing and logs — clients then keep the delegations they cached.
    async fn delegations(&self) -> Vec<String> {
        if let Some((at, list)) = self.cached.read().await.as_ref()
            && at.elapsed() < SERVER_TRUST_REFRESH
        {
            return list.clone();
        }
        use base64::Engine as _;
        let now = chrono::Utc::now().timestamp();
        let list = match construct_crypto::server_trust::load_delegations(&self.dir) {
            Ok(all) => construct_crypto::server_trust::servable_delegations(all, now)
                .iter()
                .map(|d| base64::engine::general_purpose::STANDARD.encode(d.encode()))
                .collect(),
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    "SERVER_TRUST_DIR unreadable — serving no delegations",
                );
                Vec::new()
            }
        };
        *self.cached.write().await = Some((std::time::Instant::now(), list.clone()));
        list
    }
}

/// Derive the X25519 token-encryption public key from an optional base64 seed.
///
/// The same HKDF derivation is used by auth-service and identity-service so
/// that clients always fetch a key that matches the server's private half.
fn derive_token_encryption_key_from_seed(seed: Option<&str>) -> Option<String> {
    seed.and_then(construct_crypto::privacy_pass::derive_token_enc_public_key_base64)
}

/// Derive the X25519 token-encryption public key from `SERVER_SIGNING_KEY`.
///
/// If the legacy `TOKEN_ENCRYPTION_PUBLIC_KEY` env var is still set, we compare
/// it with the derived value and warn on mismatch, but always prefer the
/// derived key.
fn derive_token_encryption_key(config: &Config) -> Option<String> {
    let derived =
        derive_token_encryption_key_from_seed(config.federation.signing_key_seed.as_deref());

    if let Some(env_key) = std::env::var("TOKEN_ENCRYPTION_PUBLIC_KEY")
        .ok()
        .filter(|k| !k.is_empty())
    {
        match &derived {
            Some(d) if d == &env_key => {
                info!("TOKEN_ENCRYPTION_PUBLIC_KEY env var matches derived key");
            }
            Some(d) => {
                tracing::warn!(
                    derived_prefix = %&d[..8.min(d.len())],
                    env_prefix = %&env_key[..8.min(env_key.len())],
                    "TOKEN_ENCRYPTION_PUBLIC_KEY env var mismatches derived key; using derived key"
                );
            }
            None => {
                tracing::warn!(
                    "TOKEN_ENCRYPTION_PUBLIC_KEY env var is set but SERVER_SIGNING_KEY is missing or invalid; env var ignored"
                );
            }
        }
    }

    derived
}

#[tokio::main]
async fn main() -> Result<()> {
    // Logging first: what the config loader warns about is lost otherwise.
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            construct_config::log_filter(),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env_for(construct_config::SecretNeeds::GATEWAY)?;

    info!("=== API Gateway Service Starting ===");
    info!("Port: {}", config.port);

    let bundle_verification_key = std::env::var("BUNDLE_SIGNING_PUBLIC_KEY").ok();
    if bundle_verification_key.is_some() {
        info!("Bundle verification key loaded — .well-known will advertise it");
    }

    let token_encryption_key = derive_token_encryption_key(&config);
    if token_encryption_key.is_some() {
        info!(
            "Token encryption public key derived — .well-known will advertise token_encryption_key for sealed sender / Privacy Pass"
        );
    }

    let federation_public_key = if config.federation.enabled {
        config.federation.signing_key_seed.as_ref().and_then(|seed| {
            match ServerSigner::from_seed_base64(seed, config.federation.instance_domain.clone()) {
                Ok(signer) => {
                    let pk = signer.public_key_base64();
                    info!(
                        public_key = %pk,
                        "Federation public key derived for .well-known/konstruct",
                    );
                    Some(pk)
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Federation enabled but SERVER_SIGNING_KEY is invalid — omitting public_key from .well-known"
                    );
                    None
                }
            }
        })
    } else {
        None
    };

    // The commitment is a PUBLIC value derived from the issuer scalar. It is computed here and
    // not fetched from identity-service because this process already reads the same `app.env`,
    // so `TOKEN_ISSUER_KEY` is in its environment either way — deriving `K = k·G` adds no
    // exposure that the shared secrets file has not already granted. (That every service shares
    // one env_file is worth revisiting on its own; it is not something this change introduces.)
    let token_issuer_public = std::env::var("TOKEN_ISSUER_KEY")
        .ok()
        .and_then(|hex| construct_crypto::privacy_pass::issuer_public_key_base64(&hex));
    let token_issuer_key_version: u32 = std::env::var("TOKEN_ISSUER_KEY_VERSION")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(1);
    match &token_issuer_public {
        Some(pk) => info!(
            issuer_public = %pk,
            version = token_issuer_key_version,
            "Privacy Pass issuer commitment will be advertised in .well-known"
        ),
        None => {
            info!("TOKEN_ISSUER_KEY unset or malformed — .well-known omits the issuer commitment")
        }
    }

    let state = GatewayState {
        instance_domain: config.federation.instance_domain.clone(),
        veil_relay_addresses: config.veil_relay_addresses.clone(),
        bundle_verification_key,
        token_encryption_key,
        federation_public_key,
        token_issuer_public,
        token_issuer_key_version,
        server_trust: ServerTrustCache {
            dir: construct_crypto::server_trust::trust_dir(),
            cached: tokio::sync::RwLock::new(None),
        },
    };

    let app = gateway_router(state);

    // Start plain listener
    info!("API Gateway listening on {}", config.bind_address);
    let listener = construct_server_shared::mptcp_or_tcp_listener(&config.bind_address)
        .await
        .context("Failed to bind to address")?;

    // Start VEIL (obfs4) listener if enabled — accepts obfuscated traffic on a
    // separate port, strips obfuscation, and TCP-proxies to the gRPC upstream
    // (Envoy by default). This makes VEIL a transparent tunnel: the client's
    // H2/gRPC frames reach the upstream unchanged.
    //
    // If VEIL_TLS_CERT_PATH + VEIL_TLS_KEY_PATH are set, obfs4 runs inside TLS
    // (VEIL-over-TLS mode): DPI sees standard HTTPS on port 443, inside is obfs4.
    if config.veil_enabled {
        let ice_server_cfg = veil_load_or_generate(&config)?;
        let ice_addr = format!("0.0.0.0:{}", config.veil_port);

        // Try to load TLS config — enables VEIL-over-TLS mode
        let tls_acceptor = match (&config.veil_tls_cert_path, &config.veil_tls_key_path) {
            (Some(cert_path), Some(key_path)) => {
                let acceptor = ice_tls_acceptor(cert_path, key_path)
                    .context("Failed to load VEIL TLS certificate")?;
                info!(cert = %cert_path, "VEIL-over-TLS enabled — obfs4 wrapped in TLS");
                Some(Arc::new(acceptor))
            }
            _ => {
                debug!(
                    "VEIL TLS not configured — Traefik handles TLS termination (set ICE_TLS_CERT_PATH + ICE_TLS_KEY_PATH for standalone mode)"
                );
                None
            }
        };

        // Cover proxy config — only active when no gateway-managed TLS (i.e. Traefik terminates
        // TLS before us).  When set, connections that look like TLS ClientHello or HTTP are
        // transparently forwarded to the upstream site; real obfs4 clients are unaffected.
        let cover_cfg: Option<construct_veil::transport::cover::CoverProxyConfig> =
            if tls_acceptor.is_none() {
                config.veil_cover_upstream.as_deref().map(|addr| {
                    info!(
                        upstream = %addr,
                        "VEIL cover proxy enabled — active probers forwarded to cover site",
                    );
                    construct_veil::transport::cover::CoverProxyConfig::new(addr)
                })
            } else {
                if config.veil_cover_upstream.is_some() {
                    tracing::warn!(
                        "VEIL_COVER_UPSTREAM is set but VEIL-over-TLS is also active — \
                        cover proxy disabled (peek happens before gateway TLS, not after)"
                    );
                }
                None
            };

        let tcp_listener = tokio::net::TcpListener::bind(&ice_addr)
            .await
            .context("Failed to bind VEIL listener")?;
        let ice_listener = Arc::new(construct_veil::Obfs4Listener::from_listener(
            tcp_listener,
            ice_server_cfg,
        ));

        info!(
            port = config.veil_port,
            upstream = %config.veil_upstream,
            tls = tls_acceptor.is_some(),
            cover = config.veil_cover_upstream.as_deref().unwrap_or("disabled"),
            "VEIL listener started — obfuscated traffic accepted"
        );
        let upstream = config.veil_upstream.clone();
        tokio::spawn(async move {
            loop {
                // ── Cover proxy path (no gateway TLS) ────────────────────────────────
                // peek() classifies the first bytes as TLS/HTTP → forward to cover site,
                // or as obfs4 noise → proceed with normal handshake below.
                if let Some(ref ccfg) = cover_cfg {
                    match ice_listener.accept_obfs4_or_proxy(ccfg.clone()).await {
                        Ok((
                            construct_veil::transport::cover::MixedAccept::Proxied(handle),
                            peer,
                        )) => {
                            tracing::debug!(
                                peer = %peer,
                                "VEIL cover: TLS/HTTP probe forwarded to cover upstream",
                            );
                            tokio::spawn(async move {
                                if let Err(e) = handle.await {
                                    tracing::debug!(
                                        peer = %peer,
                                        error = %e,
                                        "VEIL cover proxy task error",
                                    );
                                }
                            });
                            continue;
                        }
                        Ok((
                            construct_veil::transport::cover::MixedAccept::Obfs4(ice_stream),
                            peer,
                        )) => {
                            let upstream = upstream.clone();
                            tokio::spawn(async move {
                                if let Err(e) =
                                    proxy_to_upstream(*ice_stream, &upstream, peer).await
                                {
                                    tracing::debug!(peer = %peer, error = %e, "VEIL tunnel closed");
                                }
                            });
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "VEIL accept error (cover path)");
                            continue;
                        }
                    }
                }

                // ── Standard path (no cover proxy) ───────────────────────────────────
                match ice_listener.accept_tcp().await {
                    Ok((tcp, peer)) => {
                        let upstream = upstream.clone();
                        let ice_listener = Arc::clone(&ice_listener);
                        let tls_acceptor = tls_acceptor.clone();
                        tokio::spawn(async move {
                            // If TLS configured: wrap TCP in TLS first, then obfs4
                            // If no TLS: plain obfs4 over TCP (Traefik terminates TLS upstream)
                            let proxy_result = if let Some(acceptor) = tls_acceptor {
                                match acceptor.accept(tcp).await {
                                    Ok(tls_stream) => {
                                        match ice_listener.accept_stream(tls_stream).await {
                                            Ok(ice_stream) => {
                                                proxy_to_upstream(ice_stream, &upstream, peer).await
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    peer_hash = %construct_config::log_id(peer),
                                                    error = %e,
                                                    "VEIL-over-TLS: obfs4 handshake failed",
                                                );
                                                Ok(())
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            peer_hash = %construct_config::log_id(peer),
                                            error = %e,
                                            "VEIL-over-TLS: TLS handshake failed",
                                        );
                                        Ok(())
                                    }
                                }
                            } else {
                                match ice_listener.accept_stream(tcp).await {
                                    Ok(ice_stream) => {
                                        proxy_to_upstream(ice_stream, &upstream, peer).await
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            peer_hash = %construct_config::log_id(peer),
                                            error = %e,
                                            "VEIL: obfs4 handshake failed",
                                        );
                                        Ok(())
                                    }
                                }
                            };
                            if let Err(e) = proxy_result {
                                tracing::debug!(peer = %peer, error = %e, "VEIL tunnel closed");
                            }
                        });
                    }
                    Err(e) => tracing::warn!(error = %e, "VEIL accept error"),
                }
            }
        });
    } else {
        info!("VEIL transport disabled (set VEIL_ENABLED=true to activate)");
    }

    axum::serve(listener, app)
        .await
        .context("Failed to start server")?;

    Ok(())
}

/// Load `ServerConfig` from `ICE_SERVER_KEY` env var, or generate an ephemeral one.
///
/// If the key is ephemeral (not persisted), clients need a new bridge cert after
/// every gateway restart.  For production: generate once and set `ICE_SERVER_KEY`.
fn veil_load_or_generate(
    config: &construct_config::Config,
) -> anyhow::Result<construct_veil::ServerConfig> {
    use base64::Engine;

    let server_cfg = if let Some(key_b64) = &config.veil_server_key {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .context("VEIL_SERVER_KEY: invalid base64")?;
        let cfg = construct_veil::ServerConfig::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("VEIL_SERVER_KEY: {}", e))?;
        let iat = construct_veil::IatMode::from_u8(config.veil_iat_mode).unwrap_or_default();
        cfg.with_iat(iat)
    } else {
        let cfg = construct_veil::ServerConfig::generate();
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(cfg.to_bytes());
        tracing::warn!(
            key = %key_b64,
            "VEIL_SERVER_KEY not set — using ephemeral key. \
             Set VEIL_SERVER_KEY={} to persist across restarts.",
            key_b64
        );
        let iat = construct_veil::IatMode::from_u8(config.veil_iat_mode).unwrap_or_default();
        cfg.with_iat(iat)
    };

    info!(bridge_line = %server_cfg.bridge_line(), "VEIL server identity loaded");
    Ok(server_cfg)
}

/// Build a `TlsAcceptor` from PEM cert + key files.
fn ice_tls_acceptor(cert_path: &str, key_path: &str) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    use rustls::ServerConfig as TlsServerConfig;
    use rustls_pemfile::{certs, private_key};
    use std::{fs::File, io::BufReader};

    let cert_file = File::open(cert_path)
        .with_context(|| format!("Failed to open VEIL TLS cert: {cert_path}"))?;
    let key_file =
        File::open(key_path).with_context(|| format!("Failed to open VEIL TLS key: {key_path}"))?;

    let certs: Vec<_> = certs(&mut BufReader::new(cert_file))
        .collect::<std::result::Result<_, _>>()
        .context("Failed to parse VEIL TLS certificate")?;

    let key = private_key(&mut BufReader::new(key_file))
        .context("Failed to read VEIL TLS private key")?
        .context("No private key found in VEIL TLS key file")?;

    let tls_config = TlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Failed to build TLS server config")?;

    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(tls_config)))
}

/// Proxy an obfs4 stream bidirectionally to the upstream (Envoy/gRPC).
async fn proxy_to_upstream<S>(
    ice_stream: construct_veil::Obfs4Stream<S>,
    upstream: &str,
    peer: std::net::SocketAddr,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match tokio::net::TcpStream::connect(upstream).await {
        Ok(mut envoy_stream) => {
            tracing::info!(
                peer_hash = %construct_config::log_id(peer),
                upstream = %upstream,
                "VEIL connection proxying",
            );
            let mut ice_pinned = Box::pin(ice_stream);
            tokio::io::copy_bidirectional(&mut ice_pinned, &mut envoy_stream).await?;
        }
        Err(e) => {
            tracing::warn!(
                peer_hash = %construct_config::log_id(peer),
                upstream = %upstream,
                error = %e,
                "VEIL: failed to connect to upstream",
            )
        }
    }
    Ok(())
}

fn gateway_router(state: GatewayState) -> Router {
    // .well-known must return 200: clients use it to detect DPI interference.
    Router::new()
        .route("/health", axum::routing::get(health_check))
        .route("/health/ready", axum::routing::get(health_check))
        .route("/health/live", axum::routing::get(health_check))
        .route("/metrics", axum::routing::get(metrics_endpoint))
        .route(
            "/.well-known/construct-server",
            axum::routing::get(well_known_construct_server),
        )
        .route(
            "/.well-known/konstruct",
            axum::routing::get(well_known_construct_server),
        )
        .with_state(Arc::new(state))
        .layer(TraceLayer::new_for_http())
}

/// The fixed part of the discovery document: what a client needs to find the services.
///
/// No version, commit or build. This document is public, and "which build of the server is
/// this" is an answer for whoever operates it, not for whoever asks: it told a passer-by which
/// release they were looking at, and when it changed (vault TODO 162 C.4, unobservability map
/// P3). What is deployed is read from `construct_build_info` on the metrics port, which Caddy
/// does not expose.
fn discovery_body(domain: &str, relays: &[String]) -> serde_json::Value {
    json!({
        "version": "1.0",
        "protocol": "grpc",
        "server": {
            "domain": domain,
        },
        "grpc_endpoint": format!("{}:443", domain),
        "signaling_endpoint": format!("{}:443", domain),
        "services": [
            "auth.AuthService",
            "user.UserService",
            "messaging.MessagingService",
            "notification.NotificationService",
            "invite.InviteService",
            "media.MediaService",
            "signaling.SignalingService"
        ],
        "veil": {
            "primary": format!("veil.{}:443", domain),
            "relays": relays,
        },
        "capabilities": {
            "max_message_size_bytes": 100_000,
            "max_file_size_bytes": 100_000_000,
            "supports_streaming": true,
            "supports_grpc_web": true,
        },
    })
}

/// GET /.well-known/construct-server
/// GET /.well-known/konstruct
///
/// Server discovery endpoint for DPI detection and VEIL endpoint configuration.
/// MUST return 200 — the client DPI detector calls this; a 404 causes a false-positive
/// DPI detection, triggering VEIL auto-start and adding 5-8 seconds to every connection.
async fn well_known_construct_server(
    State(state): State<Arc<GatewayState>>,
) -> (
    StatusCode,
    [(axum::http::header::HeaderName, &'static str); 1],
    Json<serde_json::Value>,
) {
    let mut body = discovery_body(&state.instance_domain, &state.veil_relay_addresses);
    // Expose bundle verification key when configured so clients can verify server-signed bundles.
    if let Some(vk) = &state.bundle_verification_key {
        body["bundle_verification_key"] = json!(vk);
    }

    // Delegations of the server's hybrid signing keys. Roots are never served: a client takes
    // them from its own build, which is the point.
    let delegations = state.server_trust.delegations().await;
    if !delegations.is_empty() {
        body["server_trust"] = json!({ "delegations": delegations });
    }

    // The Privacy Pass issuer commitment, so a client can verify the batched DLEQ proof against
    // a key it fetched rather than one compiled into it. Absent when issuance is not configured —
    // the same shape as every other optional field here, and a client with no pin for the
    // returned version skips verification rather than rejecting the batch.
    if let Some(pk) = &state.token_issuer_public {
        body["server"]["token_issuer_public"] = json!(pk);
        body["server"]["token_issuer_key_version"] = json!(state.token_issuer_key_version);
    }

    // Expose token encryption key (X25519) for clients to seal Privacy Pass tokens in SealedInner.
    // This prevents VEIL relay operators from seeing the tokens.
    if let Some(tk) = &state.token_encryption_key {
        body["token_encryption_key"] = json!(tk);
        // Also publish under server section for compatibility with some client parsers.
        if let Some(server_obj) = body.get_mut("server").and_then(|s| s.as_object_mut()) {
            server_obj.insert("token_encryption_key".to_string(), json!(tk));
        }
    }

    // Expose federation section when federation is enabled.
    // Remote servers use this to discover our public key and S2S endpoints.
    if let Some(pk) = &state.federation_public_key {
        body["public_key"] = json!(pk);
        body["federation"] = json!({
            "enabled": true,
            "public_key": pk,
            "protocol_version": "1.0",
            "endpoints": {
                "messages": "/federation/v1/messages",
                "sealed": "/federation/v1/sealed",
                "health": "/health"
            }
        });
    }
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "public, max-age=3600")],
        Json(body),
    )
}

/// Health check endpoint
async fn health_check() -> &'static str {
    "ok"
}

/// Metrics endpoint (Prometheus format)
async fn metrics_endpoint() -> Result<Response<String>, StatusCode> {
    metrics::record_log_debug_until();
    match metrics::gather_metrics() {
        Ok(metrics_data) => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "text/plain; version=0.0.4")
            .body(metrics_data)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?),
        Err(e) => {
            tracing::error!("Failed to gather metrics: {}", e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[cfg(test)]
mod http_contracts;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn test_derive_token_encryption_key_from_seed_produces_valid_base64() {
        let seed = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        let key = derive_token_encryption_key_from_seed(Some(&seed));
        assert!(key.is_some(), "valid seed must produce a key");

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(key.unwrap())
            .expect("key must be valid base64");
        assert_eq!(decoded.len(), 32, "X25519 public key must be 32 bytes");
    }

    #[test]
    fn test_derive_token_encryption_key_from_seed_is_consistent() {
        let seed = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let a = derive_token_encryption_key_from_seed(Some(&seed));
        let b = derive_token_encryption_key_from_seed(Some(&seed));
        assert_eq!(a, b, "same seed must produce same public key");
    }

    #[test]
    fn test_derive_token_encryption_key_from_seed_none_or_invalid() {
        assert!(
            derive_token_encryption_key_from_seed(None).is_none(),
            "missing seed must produce no key"
        );
        assert!(
            derive_token_encryption_key_from_seed(Some("not-base64!!!")).is_none(),
            "invalid base64 must produce no key"
        );
    }

    #[test]
    fn test_derive_token_encryption_key_matches_privacy_pass_derivation() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let seed = STANDARD.encode([42u8; 32]);
        let derived =
            derive_token_encryption_key_from_seed(Some(&seed)).expect("seed must be valid");

        // Independently derive the public key using the same primitives as
        // auth-service / identity-service.
        let static_secret = construct_crypto::privacy_pass::derive_token_enc_static_secret(&seed)
            .expect("seed must derive a static secret");
        let public_key = x25519_dalek::PublicKey::from(&static_secret);
        let expected = STANDARD.encode(public_key.as_bytes());

        assert_eq!(
            derived, expected,
            "derived public key must match independent derivation"
        );
    }

    /// The public discovery document names no build. Mutation: put `CARGO_PKG_VERSION` or the
    /// commit back into `server` — this fails.
    #[test]
    fn discovery_says_nothing_about_the_build() {
        let body = discovery_body("example.test", &["relay.example.test:443".to_string()]);
        let text = body.to_string();
        assert!(
            !text.contains(env!("CARGO_PKG_VERSION")),
            "server version in {text}"
        );
        assert!(
            !text.contains(construct_server_shared::build_info::GIT_SHA_SHORT),
            "commit in {text}"
        );
        let server = body["server"].as_object().expect("server section");
        for key in ["version", "commit", "build"] {
            assert!(!server.contains_key(key), "server.{key} is public again");
        }
        assert_eq!(body["server"]["domain"], "example.test");
        assert_eq!(body["veil"]["relays"][0], "relay.example.test:443");
    }
}
