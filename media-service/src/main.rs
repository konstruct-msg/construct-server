// Media Service - gRPC Implementation
//
// SCALING NOTE: Currently shares the main PostgreSQL instance.
// When user growth justifies it, move media-service to a dedicated VPS with:
//   - SQLite (WAL mode) as the metadata store — single table, UUID lookups, TTL cleanup
//   - A large fast NVMe disk for file storage (replace local filesystem or MinIO)
//   - sqlx supports SQLite with minimal code changes (update PgPool → SqlitePool,
//     rewrite EXTRACT(EPOCH...) → strftime('%s',...), change UUID columns to TEXT)
// Multi-instance (load balancer) is only needed at ~10k+ concurrent uploads;
// until then a single dedicated instance with SQLite is sufficient.
//
// SECURITY (media blobs):
// - Clients upload E2E-encrypted ciphertext. The server never decrypts, parses,
//   or executes object bytes (no image codecs, no archive extraction, no scripts).
// - Objects are UUID-named files mode 0600 under MEDIA_STORAGE_DIR; served only as
//   application/octet-stream over gRPC. A planted binary/script cannot RCE the
//   server unless something else later executes that path — which this service
//   never does.
// - REST upload/download paths are retired; only gRPC MediaService is public via Caddy.

use anyhow::{Context as _, Result};
use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use chrono::{DateTime, Utc};
use construct_auth::AuthManager;
use construct_config::Config;
use construct_server_shared::db::DbPool;
use serde_json::json;
use std::{env, sync::Arc, time::Duration};
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use uuid::Uuid;

use construct_server_shared::shared::proto::services::v1 as proto;
use proto::media_service_server::{MediaService, MediaServiceServer};
use proto::sticker_service_server::StickerServiceServer;

// The binary links the library rather than re-declaring its modules: `sticker-publish`
// (src/bin) shares `stickers` with the service, and one compilation of each module is what
// keeps the two binaries agreeing on what a pack is.
use media_service::{config, core, rate_limit, sticker_grpc};

use config::MediaConfig;
use rate_limit::SlidingWindowLimiter;

pub struct MediaServiceContext {
    pub db_pool: Arc<DbPool>,
    pub media_config: Arc<MediaConfig>,
    pub public_host: String,
    /// Verifies Bearer access tokens for upload-token minting.
    pub auth: Arc<AuthManager>,
    /// Per-user mint rate limit (GenerateUploadToken).
    pub mint_limiter: Arc<SlidingWindowLimiter>,
}

fn upload_storage_status(error: anyhow::Error) -> Status {
    if error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
    {
        Status::already_exists("Upload token already consumed (media exists)")
    } else {
        error!(error = %error, "Upload storage operation failed");
        Status::internal("Upload storage operation failed")
    }
}

#[derive(Clone)]
struct MediaGrpcService {
    context: Arc<MediaServiceContext>,
}

/// Require a cryptographically verified access token. Used for GenerateUploadToken
/// (and any future user-scoped media RPCs). Download remains capability-style
/// (media_id) by design — blobs are E2E ciphertext.
fn require_authed_user(
    auth: &AuthManager,
    metadata: &tonic::metadata::MetadataMap,
) -> Result<Uuid, Status> {
    construct_server_shared::auth_utils::extract_authed_caller(auth, metadata).map(|c| c.user_id)
}

#[tonic::async_trait]
impl MediaService for MediaGrpcService {
    // =========================================================================
    // Handler 1: GenerateUploadToken
    // =========================================================================
    async fn generate_upload_token(
        &self,
        request: Request<proto::GenerateUploadTokenRequest>,
    ) -> Result<Response<proto::GenerateUploadTokenResponse>, Status> {
        let user_id = require_authed_user(self.context.auth.as_ref(), request.metadata())?;
        let req = request.into_inner();

        if !self.context.mint_limiter.check_and_record(user_id) {
            warn!(
                user_hash = %construct_config::log_id(user_id),
                "Media upload token rate limit exceeded",
            );
            return Err(Status::resource_exhausted(format!(
                "Upload token rate limit exceeded (max {} per hour)",
                self.context.media_config.rate_limit_per_hour
            )));
        }

        // Cap for this token: min(requested, configured max), bound into HMAC.
        let configured_max = self.context.media_config.max_file_size as i64;
        let max_size = match req.expected_size {
            Some(expected) => {
                if expected <= 0 {
                    return Err(Status::invalid_argument("Expected size must be positive"));
                }
                if expected > configured_max {
                    return Err(Status::invalid_argument(format!(
                        "Expected size {} exceeds maximum {}",
                        expected, configured_max
                    )));
                }
                expected
            }
            None => configured_max,
        };

        let token =
            core::generate_upload_token(&self.context.media_config.hmac_secret, user_id, max_size)
                .map_err(|e| Status::internal(format!("Failed to generate token: {}", e)))?;

        let upload_token = core::format_upload_token(&token);

        let expires_at = DateTime::from_timestamp(token.expires_at, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();

        // The uploader or the object, never both: together they are the owner column the schema
        // does not keep (vault task 391).
        info!(
            user_hash = %construct_config::log_id(user_id),
            max_size = max_size,
            "Issued media upload token",
        );

        Ok(Response::new(proto::GenerateUploadTokenResponse {
            upload_token,
            upload_url: format!(
                "grpc://{}/MediaService/UploadMedia",
                self.context.public_host
            ),
            max_file_size: max_size,
            expires_at,
        }))
    }

    // =========================================================================
    // Handler 2: UploadMedia (client streaming)
    // =========================================================================
    async fn upload_media(
        &self,
        request: Request<tonic::Streaming<proto::UploadMediaRequest>>,
    ) -> Result<Response<proto::UploadMediaResponse>, Status> {
        let mut stream = request.into_inner();
        let mut upload_state: Option<core::UploadState> = None;
        let mut media_id = String::new();
        let mut declared_size = None;

        let expected_hash = loop {
            let Some(chunk_msg) = stream.message().await? else {
                return Err(Status::invalid_argument(if upload_state.is_some() {
                    "Upload ended before the last chunk"
                } else {
                    "No chunks received"
                }));
            };
            if upload_state.is_none() {
                let token = chunk_msg.upload_token.ok_or_else(|| {
                    Status::invalid_argument("First chunk must contain upload_token")
                })?;

                let claims =
                    core::validate_upload_token(&token, &self.context.media_config.hmac_secret)
                        .map_err(|e| Status::permission_denied(format!("Invalid token: {}", e)))?;

                // One-time: reject if metadata already exists for this media_id.
                if core::get_metadata(&self.context.db_pool, &claims.media_id)
                    .await
                    .map_err(|e| Status::internal(format!("Database error: {}", e)))?
                    .is_some()
                {
                    return Err(Status::already_exists(
                        "Upload token already consumed (media exists)",
                    ));
                }

                // Never allow token max above server config (defense if config lowered).
                let token_max_size = claims
                    .max_size
                    .min(self.context.media_config.max_file_size as i64);

                if let Some(size) = chunk_msg.total_size {
                    if size <= 0 {
                        return Err(Status::invalid_argument("total_size must be positive"));
                    }
                    if size > token_max_size {
                        return Err(Status::resource_exhausted("File size limit exceeded"));
                    }
                    declared_size = Some(size as u64);
                }

                media_id = claims.media_id;
                upload_state = Some(
                    core::UploadState::new(
                        &self.context.media_config.storage_dir,
                        media_id.clone(),
                        token_max_size,
                    )
                    .await
                    .map_err(upload_storage_status)?,
                );
            }

            if !chunk_msg.chunk.is_empty() {
                let state = upload_state.as_mut().expect("upload state initialized");
                state.write_chunk(&chunk_msg.chunk).await.map_err(|e| {
                    let msg = e.to_string();
                    if msg.contains("size limit") {
                        Status::resource_exhausted(msg)
                    } else {
                        upload_storage_status(e)
                    }
                })?;
            }

            if chunk_msg.is_last {
                break chunk_msg.file_hash;
            }
        };

        let state = upload_state.expect("last chunk has upload state");
        let total_size = state.total_received;
        if total_size == 0 {
            return Err(Status::invalid_argument("Empty upload rejected"));
        }
        if declared_size.is_some_and(|size| size != total_size as u64) {
            return Err(Status::invalid_argument("Upload does not match total_size"));
        }
        let computed_hash = state.file_hash();
        if expected_hash.is_some_and(|hash| hash != computed_hash) {
            return Err(Status::data_loss("Upload hash mismatch"));
        }

        // After the complete upload is validated, the file/metadata pair must finish
        // publishing (or be cleaned up) even if the caller stops awaiting the reply.
        let context = self.context.clone();
        let mid = media_id;
        let publish_id = mid.clone();
        let hash = computed_hash.clone();
        let metadata = tokio::spawn(async move {
            let file_path = state.finalize().await.map_err(upload_storage_status)?;
            match core::save_metadata(
                &context.db_pool,
                &publish_id,
                total_size as i64,
                "local",
                &publish_id,
                &hash,
                context.media_config.file_ttl_seconds as i64,
            )
            .await
            {
                Ok(metadata) => Ok(metadata),
                Err(e) => {
                    if let Err(cleanup) = tokio::fs::remove_file(&file_path).await {
                        warn!(error = %cleanup, "Failed to clean up an unpublished media object");
                    }
                    error!(error = %e, "Failed to save upload metadata");
                    Err(Status::internal("Failed to save media metadata"))
                }
            }
        })
        .await
        .map_err(|_| Status::internal("Media publication task failed"))??;

        let expires_at = DateTime::from_timestamp(metadata.expires_at, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();

        info!(
            media_hash = %construct_config::log_id(&mid),
            size = total_size,
            "Media uploaded successfully",
        );

        Ok(Response::new(proto::UploadMediaResponse {
            media_id: mid,
            download_url: format!(
                "grpc://{}/MediaService/DownloadMedia",
                self.context.public_host
            ),
            file_size: total_size as i64,
            file_hash: computed_hash,
            expires_at,
        }))
    }

    // =========================================================================
    // Handler 3: DownloadMedia (server streaming)
    // =========================================================================
    type DownloadMediaStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::DownloadMediaResponse, Status>>;

    async fn download_media(
        &self,
        request: Request<proto::DownloadMediaRequest>,
    ) -> Result<Response<Self::DownloadMediaStream>, Status> {
        let req = request.into_inner();
        let media_id = req.media_id;

        if media_id.is_empty() {
            return Err(Status::invalid_argument("media_id is required"));
        }
        // Reject non-UUID early (blocks path-ish probes before DB).
        if Uuid::parse_str(&media_id).is_err() {
            return Err(Status::invalid_argument("media_id must be a UUID"));
        }

        let metadata = core::get_metadata(&self.context.db_pool, &media_id)
            .await
            .map_err(|e| Status::internal(format!("Database error: {}", e)))?
            .ok_or_else(|| Status::not_found("Media not found"))?;

        let now = Utc::now().timestamp();
        if metadata.expires_at < now {
            return Err(Status::not_found("Media expired"));
        }

        let file_path = core::safe_object_path(
            &self.context.media_config.storage_dir,
            &metadata.storage_key,
        )
        .map_err(|_| Status::not_found("Media file not found"))?;

        if !file_path.exists() {
            return Err(Status::not_found("Media file not found on disk"));
        }

        let mut download_stream = core::DownloadStream::new(&file_path, core::DOWNLOAD_CHUNK_SIZE)
            .await
            .map_err(|e| Status::internal(format!("Failed to open file: {}", e)))?;

        let total_size = download_stream.total_size();
        let (tx, rx) = tokio::sync::mpsc::channel(4);

        tokio::spawn(async move {
            let mut chunk_number = 0i32;

            loop {
                match download_stream.read_chunk().await {
                    Ok(Some(data)) => {
                        let is_last = download_stream.is_complete();

                        let response = proto::DownloadMediaResponse {
                            chunk: data,
                            chunk_number,
                            is_last,
                            total_size: if chunk_number == 0 {
                                Some(total_size as i64)
                            } else {
                                None
                            },
                            // Never advertise executable or HTML types — always opaque blob.
                            content_type: if chunk_number == 0 {
                                Some("application/octet-stream".to_string())
                            } else {
                                None
                            },
                        };

                        if tx.send(Ok(response)).await.is_err() {
                            break;
                        }

                        chunk_number += 1;

                        if is_last {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx
                            .send(Err(Status::internal(format!("Read error: {}", e))))
                            .await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    // =========================================================================
    // Handler 4: DeleteMedia
    // =========================================================================
    async fn delete_media(
        &self,
        request: Request<proto::DeleteMediaRequest>,
    ) -> Result<Response<proto::DeleteMediaResponse>, Status> {
        let _ = request;
        Err(Status::unimplemented(
            "DeleteMedia is retired; media expires through retention cleanup",
        ))
    }

    // =========================================================================
    // Handler 5: GetMediaMetadata
    // =========================================================================
    async fn get_media_metadata(
        &self,
        request: Request<proto::GetMediaMetadataRequest>,
    ) -> Result<Response<proto::GetMediaMetadataResponse>, Status> {
        let req = request.into_inner();

        if req.media_id.is_empty() {
            return Err(Status::invalid_argument("media_id is required"));
        }
        if Uuid::parse_str(&req.media_id).is_err() {
            return Err(Status::invalid_argument("media_id must be a UUID"));
        }

        let metadata = core::get_metadata(&self.context.db_pool, &req.media_id)
            .await
            .map_err(|e| Status::internal(format!("Database error: {}", e)))?
            .ok_or_else(|| Status::not_found("Media not found"))?;

        let now = Utc::now().timestamp();
        if metadata.expires_at < now {
            return Err(Status::not_found("Media expired"));
        }

        let file_path = core::safe_object_path(
            &self.context.media_config.storage_dir,
            &metadata.storage_key,
        )
        .map(|p| p.exists())
        .unwrap_or(false);

        let created_at = DateTime::from_timestamp(metadata.created_at, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();
        let expires_at = DateTime::from_timestamp(metadata.expires_at, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();

        Ok(Response::new(proto::GetMediaMetadataResponse {
            media_id: metadata.media_id,
            file_size: metadata.size_bytes,
            file_hash: metadata.file_hash,
            content_type: Some("application/octet-stream".to_string()),
            created_at,
            expires_at,
            exists: file_path,
        }))
    }
}

async fn health_check() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({"status": "ok", "service": "media"})),
    )
}

async fn run_cleanup_loop(pool: Arc<DbPool>, config: Arc<MediaConfig>) {
    let mut interval = tokio::time::interval(Duration::from_secs(3600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        match core::cleanup_expired_media(&pool, &config.storage_dir).await {
            Ok(n) if n > 0 => info!(deleted = n, "Media TTL cleanup removed expired objects"),
            Ok(_) => {}
            Err(e) => error!(error = %e, "Media TTL cleanup failed"),
        }
    }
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

    let main_config = Config::from_env_for(construct_config::SecretNeeds::MEDIA)?;
    let media_config = Arc::new(MediaConfig::from_env().context(
        "Invalid media configuration — set MEDIA_UPLOAD_TOKEN_SECRET or MEDIA_HMAC_SECRET",
    )?);

    info!("=== Media Service Starting ===");
    info!("Storage: {}", media_config.storage_dir.display());
    info!(
        "Max file size: {} bytes, mint rate limit: {}/hour",
        media_config.max_file_size, media_config.rate_limit_per_hour
    );

    tokio::fs::create_dir_all(&media_config.storage_dir).await?;
    // Ensure storage dir itself is not world-writable/executable where possible.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            &media_config.storage_dir,
            std::fs::Permissions::from_mode(0o700),
        );
    }

    let db_pool = Arc::new(DbPool::connect(&main_config.database_url).await?);
    sqlx::migrate!("../shared/migrations")
        .run(&*db_pool)
        .await?;

    let public_host =
        env::var("MEDIA_PUBLIC_HOST").unwrap_or_else(|_| "localhost:50056".to_string());

    let auth = Arc::new(
        AuthManager::new(&main_config)
            .context("Failed to initialize AuthManager (set PASETO public keys)")?,
    );
    info!("PASETO verification enabled for media-service");

    let mint_limiter = Arc::new(SlidingWindowLimiter::new(
        media_config.rate_limit_per_hour,
        Duration::from_secs(3600),
    ));
    // StickerService is unauthenticated, so its window is per client IP, not per user.
    let sticker_limiter = Arc::new(SlidingWindowLimiter::<String>::new(
        media_config.sticker_rate_limit_per_hour,
        Duration::from_secs(3600),
    ));

    // Background TTL cleanup (DB expires_at + orphan .partial files).
    {
        let pool = Arc::clone(&db_pool);
        let cfg = Arc::clone(&media_config);
        tokio::spawn(async move {
            run_cleanup_loop(pool, cfg).await;
        });
    }

    let context = Arc::new(MediaServiceContext {
        db_pool,
        media_config: media_config.clone(),
        public_host,
        auth,
        mint_limiter,
    });

    let grpc_context = context.clone();
    let sticker_service =
        sticker_grpc::StickerGrpcService::new(Arc::clone(&context.db_pool), sticker_limiter);
    let grpc_bind_address =
        env::var("MEDIA_GRPC_BIND_ADDRESS").unwrap_or_else(|_| "[::]:50056".to_string());
    let grpc_incoming = construct_server_shared::mptcp_incoming(&grpc_bind_address).await?;

    tokio::spawn(async move {
        // No blocklist: this service is given no Redis. The device row is the part that counts.
        let revocation = construct_server_shared::revocation::RevocationLayer::new(
            grpc_context.auth.clone(),
            construct_server_shared::revocation::RevocationCheck::new(
                grpc_context.db_pool.clone(),
                None,
            ),
        );
        let service = MediaGrpcService {
            context: grpc_context,
        };
        if let Err(e) = construct_server_shared::revocation::guarded_grpc_server(
            main_config.grpc_keepalive_interval_secs,
            main_config.grpc_keepalive_timeout_secs,
            revocation,
        )
        .add_service(
            // 2 MB max per message — bounds memory even if a client lies about size
            // until the stream-level max_file_size check fires.
            MediaServiceServer::new(service).max_decoding_message_size(2 * 1024 * 1024),
        )
        // Public sticker packs on the same port: Caddy routes by proto path. Requests are
        // tiny (a hash, a list of hashes); the 2 MB bound is a formality here.
        .add_service(
            StickerServiceServer::new(sticker_service).max_decoding_message_size(2 * 1024 * 1024),
        )
        .serve_with_incoming_shutdown(grpc_incoming, construct_server_shared::shutdown_signal())
        .await
        {
            tracing::error!(error = %e, "gRPC server failed");
        }
    });
    info!("Media gRPC listening on {grpc_bind_address}");

    // HTTP: health + metrics only. No REST upload/download (retired).
    let app = Router::new()
        .route("/health", get(health_check))
        .route("/health/ready", get(health_check))
        .route("/health/live", get(health_check))
        .route(
            "/metrics",
            get(construct_server_shared::metrics::metrics_handler),
        );

    let listener =
        construct_server_shared::mptcp_or_tcp_listener(&media_config.bind_address).await?;
    info!(
        "Media health/metrics listening on {}",
        media_config.bind_address
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(construct_server_shared::shutdown_signal())
        .await?;
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod upload_contract;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn audit_239_retired_delete_media_is_explicitly_unimplemented() {
        let auth = Arc::new(make_auth());
        let svc = MediaGrpcService {
            context: Arc::new(MediaServiceContext {
                db_pool: Arc::new(
                    sqlx::postgres::PgPoolOptions::new()
                        .connect_lazy("postgres://unused:unused@127.0.0.1/unused")
                        .unwrap(),
                ),
                media_config: Arc::new(MediaConfig::default()),
                public_host: String::new(),
                auth: auth.clone(),
                mint_limiter: Arc::new(SlidingWindowLimiter::new(50, Duration::from_secs(3600))),
            }),
        };
        for authed in [false, true] {
            let mut req = Request::new(proto::DeleteMediaRequest {
                media_id: Uuid::new_v4().to_string(),
                admin_token: "unused".into(),
            });
            if authed {
                let (token, _, _) = auth.create_token(&Uuid::new_v4()).unwrap();
                req.metadata_mut()
                    .insert("authorization", format!("Bearer {token}").parse().unwrap());
            }
            assert_eq!(
                svc.delete_media(req).await.unwrap_err().code(),
                tonic::Code::Unimplemented
            );
        }
    }
    use construct_config::{
        ApnsConfig, ApnsEnvironment, Config, DbConfig, FederationConfig, LoggingConfig,
        MediaConfig as CfgMedia, MtlsConfig, RedisKeyPrefixes, SecurityConfig,
    };

    pub(super) fn make_auth() -> AuthManager {
        let kp = ed25519_compact::KeyPair::generate();
        let priv_pem = String::from_utf8(kp.sk.to_pem().as_bytes().to_vec()).unwrap();
        let pub_pem = String::from_utf8(kp.pk.to_pem().as_bytes().to_vec()).unwrap();
        let config = Config {
            database_url: String::new(),
            redis_url: String::new(),
            paseto_private_key: Some(priv_pem),
            paseto_public_key: Some(pub_pem),
            paseto_public_key_previous: vec![],
            port: 0,
            bind_address: "127.0.0.1".into(),
            health_port: 0,
            heartbeat_interval_secs: 60,
            server_registry_ttl_secs: 120,
            dedup_safety_margin_hours: 2,
            access_token_ttl_hours: 24,
            session_ttl_days: 30,
            token_issuer: "construct-test".into(),

            delivery_queue_prefix: "delivery:".into(),

            grpc_keepalive_interval_secs: 45,
            grpc_keepalive_timeout_secs: 5,
            logging: LoggingConfig {
                redactor: construct_config::LogRedactor::new("test"),
            },
            security: SecurityConfig {
                prekey_ttl_days: 30,
                prekey_min_ttl_days: 7,
                prekey_max_ttl_days: 90,
                max_messages_per_hour: 1000,
                max_messages_per_ip_per_hour: 5000,
                max_key_rotations_per_day: 10,
                max_password_changes_per_day: 5,
                max_connections_per_user: 5,
                key_bundle_cache_hours: 1,
                ip_rate_limiting_enabled: false,
                max_requests_per_ip_per_hour: 1000,
                combined_rate_limiting_enabled: false,
                max_requests_per_user_ip_per_hour: 500,
                max_long_poll_requests_per_window: 100,
                long_poll_rate_limit_window_secs: 60,

                metrics_auth_enabled: false,
                metrics_ip_whitelist: vec![],
                metrics_bearer_token: None,
                pow_difficulty: 1,
                username_hmac_secret: vec![0u8; 32],
                contact_hmac_secret: vec![0u8; 32],
                request_envelope_key: vec![0u8; 32],
            },
            apns: ApnsConfig {
                enabled: false,
                environment: ApnsEnvironment::Development,
                key_path: String::new(),
                key_id: String::new(),
                team_id: String::new(),
                bundle_id: String::new(),
                topic: String::new(),
                voip_topic: None,
                device_token_encryption_key: "0".repeat(64),
            },
            federation: FederationConfig {
                enabled: false,
                instance_domain: "test.local".into(),
                base_domain: "test.local".into(),
                signing_key_seed: None,
                max_requests_per_origin_per_hour: 1000,
                mtls: MtlsConfig {
                    required: false,
                    client_cert_path: None,
                    client_key_path: None,
                    verify_server_cert: false,
                    pinned_certs: Default::default(),
                },
            },
            db: DbConfig {
                max_connections: 1,
                min_connections: 0,
                acquire_timeout_secs: 5,
                idle_timeout_secs: 60,
            },
            redis_key_prefixes: RedisKeyPrefixes {
                user: "user:".into(),
            },
            media: CfgMedia {
                enabled: false,
                base_url: String::new(),
                upload_token_secret: String::new(),
                max_file_size: 10 * 1024 * 1024,
                rate_limit_per_hour: 100,
            },

            messaging: Default::default(),

            veil_enabled: false,
            veil_port: 9443,
            veil_server_key: None,
            veil_iat_mode: 0,
            veil_upstream: "envoy:8080".into(),
            veil_tls_cert_path: None,
            veil_tls_key_path: None,
            veil_cover_upstream: None,
            veil_relay_addresses: vec![],
        };
        AuthManager::new(&config).expect("test auth")
    }

    #[test]
    fn require_authed_user_rejects_missing_bearer() {
        let auth = make_auth();
        let meta = tonic::metadata::MetadataMap::new();
        let err = require_authed_user(&auth, &meta).expect_err("must reject");
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn require_authed_user_rejects_header_only_spoof() {
        let auth = make_auth();
        let uid = Uuid::new_v4();
        let mut meta = tonic::metadata::MetadataMap::new();
        meta.insert("x-user-id", uid.to_string().parse().unwrap());
        let err = require_authed_user(&auth, &meta).expect_err("header-only must fail");
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn require_authed_user_accepts_valid_bearer() {
        let auth = make_auth();
        let uid = Uuid::new_v4();
        let (token, _, _) = auth.create_token_for_device(&uid, Some("device")).unwrap();
        let mut meta = tonic::metadata::MetadataMap::new();
        meta.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let got = require_authed_user(&auth, &meta).expect("valid token");
        assert_eq!(got, uid);
    }

    #[test]
    fn upload_token_v2_roundtrip_binds_user_and_size() {
        let secret = "test-media-hmac-secret-32chars!!";
        let uid = Uuid::new_v4();
        let token = core::generate_upload_token(secret, uid, 4096).unwrap();
        let wire = core::format_upload_token(&token);
        let claims = core::validate_upload_token(&wire, secret).unwrap();
        assert_eq!(claims.media_id, token.media_id);
        assert_eq!(claims.user_id, uid);
        assert_eq!(claims.max_size, 4096);
    }
}
