// ============================================================================
// Identity Service — merged auth + user + invite (Phase 2.7)
// ============================================================================
//
// gRPC services (all on port 50051):
//   AuthService, DeviceService, DeviceLinkService  ← from auth-service
//   UserService, InviteService                     ← from user-service
//
// HTTP (port 8081):
//   /health*, /metrics         — ops probes
//   /.well-known/* — discovery
// Client auth/user/invite are gRPC only (port 50051).
// ============================================================================

mod account_key;
mod auth_rpc;
mod context;
mod device_link_rpc;
mod device_rpc;
mod http;
mod invite_core;
mod invite_rpc;
mod join_request;
mod recovery;
mod server_trust_rpc;
mod service;
mod user_rpc;

use anyhow::{Context, Result};
use axum::{Router, routing::get};
use base64::{Engine as _, engine::general_purpose as b64};
use construct_config::Config;
use construct_server_shared::{db::DbPool, queue::MessageQueue};
use context::IdentityServiceContext;
use ed25519_dalek::SigningKey;
use http::{health_check, well_known_construct_server};
use service::IdentityGrpcService;
use std::{env, sync::Arc};
use tokio::sync::Mutex;
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use x25519_dalek::PublicKey as X25519PublicKey;

use construct_server_shared::shared::proto::services::v1::{
    auth_service_server::AuthServiceServer, device_link_service_server::DeviceLinkServiceServer,
    device_service_server::DeviceServiceServer, invite_service_server::InviteServiceServer,
    server_trust_service_server::ServerTrustServiceServer, user_service_server::UserServiceServer,
};

/// The identity RPCs whose handlers never read the bearer: the revocation layer leaves them alone,
/// because they must answer whatever token a client happens to attach. `RefreshToken` and
/// `AuthenticateDevice` are how a removed device learns it was removed, `RecoverAccount` is how an
/// account comes back. `contract_tests` checks this list against the handlers.
const RPCS_THAT_DO_NOT_READ_THE_BEARER: &[&str] = &[
    "GetPowChallenge",
    "RegisterDevice",
    "AuthenticateDevice",
    "RefreshToken",
    "VerifyToken",
    "Logout",
    "RecoverAccount",
    "GetRecoveryBundle",
    "VerifyDevice",
    "ConfirmDeviceLink",
    "SubmitJoinRequest",
    "CheckJoinRequestStatus",
    "UpdateProfilePicture",
    "CheckUsernameAvailability",
    "GetServerTrust",
];

const IDENTITY_DECODE: usize = construct_server_shared::decode_limits::IDENTITY;

// ============================================================================
// main
// ============================================================================

#[tokio::main]
async fn main() -> Result<()> {
    // Logging first: what the config loader warns about is lost otherwise.
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            construct_config::log_filter(),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env_for(construct_config::SecretNeeds::IDENTITY)?;
    let config = Arc::new(config);

    info!("=== Identity Service Starting (auth + user + invite) ===");
    info!("Port: {}", config.port);

    info!("Connecting to database...");
    let db_pool = Arc::new(
        DbPool::connect(&config.database_url)
            .await
            .context("Failed to connect to database")?,
    );
    info!("Connected to database");

    info!("Applying database migrations...");
    sqlx::migrate!("../shared/migrations")
        .run(&*db_pool)
        .await
        .context("Failed to apply database migrations")?;
    info!("Database migrations applied");

    // Accounts whose recovery key predates its address being written with it. Idempotent; a
    // failure leaves those addresses unresolvable, not the service unusable.
    match construct_db::backfill_account_addresses(&db_pool).await {
        Ok(0) => {}
        Ok(n) => info!(
            accounts = n,
            "account addresses backfilled from recovery keys"
        ),
        Err(e) => tracing::warn!(error = %e, "account address backfill failed"),
    }

    info!("Connecting to Redis...");
    let queue = Arc::new(Mutex::new(
        MessageQueue::new(config.queue_config())
            .await
            .context("Failed to create message queue")?,
    ));
    info!("Connected to Redis");

    let auth_manager = Arc::new(
        construct_server_shared::auth::AuthManager::new(&config)
            .context("Failed to initialize auth manager")?,
    );

    let server_signer = config
        .federation
        .signing_key_seed
        .as_ref()
        .and_then(|seed| {
            construct_server_shared::federation::ServerSigner::from_seed_base64(
                seed,
                config.federation.instance_domain.clone(),
            )
            .map(Arc::new)
            .map_err(
                |e| tracing::warn!(error = %e, "Failed to init server signer for sealed sender"),
            )
            .ok()
        });

    let token_enc_pub: Option<[u8; 32]> = config
        .federation
        .signing_key_seed
        .as_ref()
        .and_then(|seed_b64| {
            construct_crypto::privacy_pass::derive_token_enc_static_secret(seed_b64)
        })
        .map(|priv_key| {
            let pub_key = X25519PublicKey::from(&priv_key);
            tracing::info!(
                public_key = %b64::STANDARD.encode(pub_key.as_bytes()),
                "Token encryption key initialized"
            );
            *pub_key.as_bytes()
        });

    // Privacy Pass token issuer key + its public commitment (Phase C verifiable VOPRF). Loaded
    // before the context so the derived commitment K = k·G can be published in well-known and
    // pinned by clients.
    let token_issuer_key = construct_config::load_token_issuer_key()?;
    if token_issuer_key.is_some() {
        info!("Privacy Pass token issuer key loaded — IssueTokens enabled");
    }
    let token_issuer_key_version: u32 = env::var("TOKEN_ISSUER_KEY_VERSION")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(1);
    let token_issuer_pub: Option<[u8; 32]> =
        token_issuer_key.map(|k| construct_crypto::privacy_pass::issuer_public_key(&k));
    if let Some(pub_bytes) = token_issuer_pub {
        info!(
            issuer_public = %b64::STANDARD.encode(pub_bytes),
            version = token_issuer_key_version,
            "Privacy Pass issuer commitment initialized (DLEQ verifiable)"
        );
    }

    let notification_url = env::var("NOTIFICATION_SERVICE_URL")
        .unwrap_or_else(|_| "http://messaging:50053".to_string());
    let notification_client =
        match construct_server_shared::clients::notification::NotificationClient::new(
            &notification_url,
        ) {
            Ok(client) => {
                info!(url = %notification_url, "Notification gRPC client initialized");
                Some(client)
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to create notification gRPC client — contact-accepted push disabled");
                None
            }
        };

    let identity_ctx = Arc::new(IdentityServiceContext {
        db_pool,
        queue,
        auth_manager,
        config: config.clone(),
        server_signer,
        token_enc_pub,
        token_issuer_pub,
        token_issuer_key_version,
        notification_client,
    });

    // VEIL bridge cert
    let veil_bridge_cert: Option<String> = if config.veil_enabled {
        config.veil_server_key.as_ref().and_then(|key_b64| {
            let bytes = b64::STANDARD
                .decode(key_b64)
                .map_err(|e| tracing::warn!(error = %e, "VEIL_SERVER_KEY: invalid base64"))
                .ok()?;
            let server_cfg = construct_veil::ServerConfig::from_bytes(&bytes)
                .map_err(|e| tracing::warn!(error = %e, "VEIL_SERVER_KEY: failed to parse"))
                .ok()?;
            let cert = server_cfg.bridge_cert();
            info!(cert = %cert, "VEIL bridge cert ready");
            Some(cert)
        })
    } else {
        None
    };

    // (Privacy Pass token issuer key + commitment loaded earlier, before context construction.)

    // Hourly Privacy Pass issuance cap (default 120). Raised from 20 for per-message
    // sealed sending (Phase B) — this is the effective sealed-send rate limit.
    let token_issuance_max_per_hour: u32 = env::var("TOKEN_ISSUANCE_MAX_PER_HOUR")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(120);
    // Age-tiered issuance: young accounts (< maturity) get a reduced cap — the
    // scalable anti-Sybil lever (see decisions/sealed-sender-anti-abuse-economics.md).
    let token_issuance_young_max_per_hour: u32 = env::var("TOKEN_ISSUANCE_YOUNG_MAX_PER_HOUR")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(30);
    let token_issuance_maturity_hours: i64 = env::var("TOKEN_ISSUANCE_MATURITY_HOURS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(24);
    info!(
        "Privacy Pass issuance cap: {}/hr per user ({}/hr for accounts younger than {}h)",
        token_issuance_max_per_hour,
        token_issuance_young_max_per_hour,
        token_issuance_maturity_hours
    );

    // Sender-certificate signing key — same BUNDLE_SIGNING_KEY key-service signs
    // prekey bundles / KT tree heads with, so clients can verify certificates
    // against the bundle_verification_key they already cache from well-known.
    let cert_signing_key: Option<SigningKey> = match env::var("BUNDLE_SIGNING_KEY") {
        Ok(b64_str) => match b64::STANDARD.decode(b64_str.trim()) {
            Ok(bytes) => match <[u8; 32]>::try_from(bytes) {
                Ok(seed) => {
                    let sk = SigningKey::from_bytes(&seed);
                    info!(
                        public_key = %b64::STANDARD.encode(sk.verifying_key().to_bytes()),
                        "BUNDLE_SIGNING_KEY loaded — sender certificates signed with bundle key"
                    );
                    Some(sk)
                }
                Err(_) => {
                    tracing::warn!(
                        "BUNDLE_SIGNING_KEY must be 32 bytes — sender certificates will be UNAVAILABLE (sealed sender disabled) until it is fixed"
                    );
                    None
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "Failed to decode BUNDLE_SIGNING_KEY — sender certificates will be UNAVAILABLE (sealed sender disabled) until it is fixed");
                None
            }
        },
        Err(_) => {
            tracing::warn!(
                "BUNDLE_SIGNING_KEY not set — sender certificates will be UNAVAILABLE (sealed sender disabled). Set it to the same 32-byte seed key-service uses; the service now refuses to sign with the federation signer rather than issue certs that fail client verification"
            );
            None
        }
    };

    let cert_hybrid_signer = match construct_crypto::server_trust::DelegatedSigner::from_env(
        construct_crypto::server_trust::Purpose::SenderCert,
    ) {
        Ok(Some(signer)) => {
            info!(
                kid = %hex::encode(signer.kid()),
                not_after = signer.not_after(),
                "delegated hybrid key loaded — sender certificates carry the hybrid signature too"
            );
            construct_server_shared::metrics::SERVER_KEY_DELEGATION_END_SECONDS
                .with_label_values(&[signer.purpose().name()])
                .set(signer.not_after() as f64);
            Some(std::sync::Arc::new(signer))
        }
        Ok(None) => {
            info!(
                "SERVER_TRUST_SENDER_CERT_KEY not set — sender certificates carry the Ed25519 signature only"
            );
            None
        }
        Err(e) => {
            tracing::error!(
                error = %format!("{e:#}"),
                "delegated sender-certificate key unusable — Ed25519 signature only until it is fixed"
            );
            None
        }
    };

    // Cross-service consistency guard (sealed-sender-resilience C′): if the deployment also
    // hands this service the gateway's published bundle key (BUNDLE_SIGNING_PUBLIC_KEY, what
    // clients verify certs/KT against), assert the key we SIGN with equals it. A mismatch is
    // the silent 100%-sealed-drop failure mode — fail fast at boot instead of shipping
    // unverifiable certificates. No-op when the public var isn't provided to this service.
    if let (Some(sk), Ok(published)) = (&cert_signing_key, env::var("BUNDLE_SIGNING_PUBLIC_KEY")) {
        let signing_pub = b64::STANDARD.encode(sk.verifying_key().to_bytes());
        if signing_pub != published.trim() {
            tracing::error!(
                signing_public_key = %signing_pub,
                published_public_key = %published.trim(),
                "BUNDLE_SIGNING_KEY does not match BUNDLE_SIGNING_PUBLIC_KEY — sender certificates would fail client verification against the published bundle key. Refusing to start."
            );
            std::process::exit(1);
        }
        info!("BUNDLE_SIGNING_KEY matches published BUNDLE_SIGNING_PUBLIC_KEY ✓");
    }

    // Start gRPC server (all 5 services on one port)
    let grpc_bind_address =
        env::var("IDENTITY_GRPC_BIND_ADDRESS").unwrap_or_else(|_| "[::]:50051".to_string());
    let grpc_incoming = construct_server_shared::mptcp_incoming(&grpc_bind_address).await?;
    let grpc_keepalive_secs = config.grpc_keepalive_interval_secs;
    let grpc_keepalive_timeout_secs = config.grpc_keepalive_timeout_secs;

    // Hourly sweep of contact requests nobody answered (or whose answer was never read).
    // Non-critical: a failure is logged and the next tick retries.
    {
        let sweep_pool = identity_ctx.db_pool.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                match construct_db::delete_stale_contact_requests(&sweep_pool).await {
                    Ok(n) if n > 0 => {
                        info!(deleted = n, "Contact request sweep: removed stale rows");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "Contact request sweep failed (non-critical)");
                    }
                }
            }
        });
    }

    let grpc_ctx = identity_ctx.clone();
    let grpc_veil = veil_bridge_cert.clone();
    let revocation_check = construct_server_shared::revocation::RevocationCheck::new(
        grpc_ctx.db_pool.clone(),
        Some(
            construct_redis::manager_for(redis::Client::open(grpc_ctx.config.redis_url.as_str())?)
                .await?,
        ),
    );
    let revocation = construct_server_shared::revocation::RevocationLayer::new(
        grpc_ctx.auth_manager.clone(),
        revocation_check.clone(),
    )
    .with_open_methods(RPCS_THAT_DO_NOT_READ_THE_BEARER);
    tokio::spawn(async move {
        let svc = IdentityGrpcService {
            context: grpc_ctx,
            revocation: revocation_check,
            veil_bridge_cert: grpc_veil,
            token_issuer_key,
            token_issuance_max_per_hour,
            token_issuance_young_max_per_hour,
            token_issuance_maturity_hours,
            cert_signing_key,
            cert_hybrid_signer,
        };
        if let Err(e) = construct_server_shared::revocation::guarded_grpc_server(
            grpc_keepalive_secs,
            grpc_keepalive_timeout_secs,
            revocation,
        )
        .add_service(AuthServiceServer::new(svc.clone()).max_decoding_message_size(IDENTITY_DECODE))
        .add_service(
            DeviceServiceServer::new(svc.clone()).max_decoding_message_size(IDENTITY_DECODE),
        )
        .add_service(
            DeviceLinkServiceServer::new(svc.clone()).max_decoding_message_size(IDENTITY_DECODE),
        )
        .add_service(UserServiceServer::new(svc.clone()).max_decoding_message_size(IDENTITY_DECODE))
        .add_service(InviteServiceServer::new(svc).max_decoding_message_size(IDENTITY_DECODE))
        // Unauthenticated, like AuthService: a client asks before it has a session.
        .add_service(ServerTrustServiceServer::new(
            server_trust_rpc::ServerTrustGrpc::new(construct_crypto::server_trust::trust_dir()),
        ))
        .serve_with_incoming_shutdown(grpc_incoming, construct_server_shared::shutdown_signal())
        .await
        {
            tracing::error!(error = %e, "Identity gRPC server failed");
        }
    });
    info!(
        "Identity gRPC listening on {} (AuthService + DeviceService + DeviceLinkService + UserService + InviteService + ServerTrustService)",
        grpc_bind_address
    );

    // HTTP: health/metrics + public key discovery only.
    // Auth / user / invite client APIs are gRPC on IDENTITY_GRPC_BIND_ADDRESS.
    let app = Router::new()
        .route("/health", get(health_check))
        .route("/health/ready", get(health_check))
        .route("/health/live", get(health_check))
        .route(
            "/metrics",
            get(construct_server_shared::metrics::metrics_handler),
        )
        .route(
            "/.well-known/construct-server",
            get(well_known_construct_server),
        )
        .with_state(identity_ctx)
        .layer(
            ServiceBuilder::new()
                .layer(TraceLayer::new_for_http())
                .into_inner(),
        );

    info!(
        "Identity Service HTTP listening on {} (health/metrics + well-known)",
        config.bind_address
    );

    let listener = construct_server_shared::mptcp_or_tcp_listener(&config.bind_address)
        .await
        .context("Failed to bind to address")?;

    axum::serve(listener, app)
        .with_graceful_shutdown(construct_server_shared::shutdown_signal())
        .await
        .context("Failed to start HTTP server")?;

    Ok(())
}

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod test_config;
