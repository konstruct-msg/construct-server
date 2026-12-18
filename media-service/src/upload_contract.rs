use super::*;
use proto::media_service_client::MediaServiceClient;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Code, transport::Channel, transport::Server};

#[path = "../../shared/test_support/postgres.rs"]
mod postgres;

static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../shared/migrations");
const SECRET: &str = "test-media-upload-contract-secret";

struct Fixture {
    db: postgres::Database,
    dir: tempfile::TempDir,
    shutdown: oneshot::Sender<()>,
    client: MediaServiceClient<Channel>,
    id: String,
    token: String,
}

impl Fixture {
    async fn new() -> Self {
        let db = postgres::Database::new(&MIGRATIONS).await;
        let dir = tempfile::tempdir().unwrap();
        let service = MediaGrpcService {
            context: Arc::new(MediaServiceContext {
                db_pool: Arc::new(db.pool.clone()),
                media_config: Arc::new(MediaConfig {
                    storage_dir: dir.path().to_path_buf(),
                    hmac_secret: SECRET.into(),
                    ..MediaConfig::default()
                }),
                public_host: "media.test".into(),
                auth: Arc::new(tests::make_auth()),
                mint_limiter: Arc::new(SlidingWindowLimiter::new(1, Duration::from_secs(60))),
            }),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (shutdown, stopped) = oneshot::channel();
        tokio::spawn(async move {
            Server::builder()
                .add_service(MediaServiceServer::new(service))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let client = MediaServiceClient::connect(endpoint).await.unwrap();
        let token = core::generate_upload_token(SECRET, Uuid::new_v4(), 32).unwrap();
        Self {
            db,
            dir,
            shutdown,
            client,
            id: token.media_id.clone(),
            token: core::format_upload_token(&token),
        }
    }

    fn chunk(&self, last: bool, size: Option<i64>) -> proto::UploadMediaRequest {
        proto::UploadMediaRequest {
            chunk: b"abcd".to_vec(),
            upload_token: Some(self.token.clone()),
            is_last: last,
            total_size: size,
            ..Default::default()
        }
    }

    async fn check_absent(&mut self) {
        assert!(
            core::get_metadata(&self.db.pool, &self.id)
                .await
                .unwrap()
                .is_none()
        );
        let status = self
            .client
            .download_media(proto::DownloadMediaRequest {
                media_id: self.id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::NotFound);
        assert!(std::fs::read_dir(self.dir.path()).unwrap().next().is_none());
    }

    async fn wait_for_bytes(&self) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if std::fs::read_dir(self.dir.path())
                    .unwrap()
                    .any(|entry| entry.unwrap().metadata().unwrap().len() > 0)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server started writing the upload");
    }

    async fn cleanup(self) {
        let _ = self.shutdown.send(());
        self.db.cleanup().await;
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn half_close_before_last_chunk_does_not_publish_and_token_can_be_retried() {
    let mut f = Fixture::new().await;
    let first = f.chunk(false, None);
    let status = f
        .client
        .upload_media(tokio_stream::iter([first]))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    f.check_absent().await;
    let retry = f.chunk(true, None);
    let answer = f
        .client
        .upload_media(tokio_stream::iter([retry]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.file_size, 4);
    assert_eq!(std::fs::read(f.dir.path().join(&f.id)).unwrap(), b"abcd");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn closing_chunk_must_match_declared_size() {
    let mut f = Fixture::new().await;
    let short = f.chunk(true, Some(8));
    let status = f
        .client
        .upload_media(tokio_stream::iter([short]))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    f.check_absent().await;

    let first = f.chunk(false, Some(8));
    let last = f.chunk(true, Some(8));
    let answer = f
        .client
        .upload_media(tokio_stream::iter([first, last]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.file_size, 8);
    let mut download = f
        .client
        .download_media(proto::DownloadMediaRequest {
            media_id: f.id.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let message = download.message().await.unwrap().unwrap();
    assert_eq!(message.chunk, b"abcdabcd");
    assert!(message.is_last);
    assert!(download.message().await.unwrap().is_none());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn cancelled_upload_discards_partial_file() {
    let mut f = Fixture::new().await;
    let (tx, rx) = mpsc::channel(1);
    tx.send(f.chunk(false, Some(8))).await.unwrap();
    let mut client = f.client.clone();
    let call = tokio::spawn(async move { client.upload_media(ReceiverStream::new(rx)).await });
    f.wait_for_bytes().await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(5), async {
        while std::fs::read_dir(f.dir.path()).unwrap().next().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancellation removed the partial file");
    f.check_absent().await;
    drop(tx);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bad_hash_does_not_publish() {
    let mut f = Fixture::new().await;
    let mut chunk = f.chunk(true, Some(4));
    chunk.file_hash = Some("0".repeat(64));
    let status = f
        .client
        .upload_media(tokio_stream::iter([chunk]))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::DataLoss);
    f.check_absent().await;
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn metadata_insert_failure_removes_file_and_allows_retry() {
    let mut f = Fixture::new().await;
    sqlx::query("ALTER TABLE media_files ADD CONSTRAINT forced_failure CHECK (false)")
        .execute(&f.db.pool)
        .await
        .unwrap();
    let complete = f.chunk(true, Some(4));
    let status = f
        .client
        .upload_media(tokio_stream::iter([complete.clone()]))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Internal);
    f.check_absent().await;

    sqlx::query("ALTER TABLE media_files DROP CONSTRAINT forced_failure")
        .execute(&f.db.pool)
        .await
        .unwrap();
    let answer = f
        .client
        .upload_media(tokio_stream::iter([complete]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.file_size, 4);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn overlapping_uploads_cannot_replace_the_winner() {
    let mut f = Fixture::new().await;
    let (tx, rx) = mpsc::channel(1);
    tx.send(f.chunk(false, Some(4))).await.unwrap();
    let mut client = f.client.clone();
    let first = tokio::spawn(async move { client.upload_media(ReceiverStream::new(rx)).await });
    f.wait_for_bytes().await;

    let mut winner = f.chunk(true, Some(4));
    winner.chunk = b"wins".to_vec();
    f.client
        .upload_media(tokio_stream::iter([winner]))
        .await
        .unwrap();
    tx.send(proto::UploadMediaRequest {
        is_last: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        first.await.unwrap().unwrap_err().code(),
        Code::AlreadyExists
    );
    assert_eq!(std::fs::read(f.dir.path().join(&f.id)).unwrap(), b"wins");
    assert_eq!(std::fs::read_dir(f.dir.path()).unwrap().count(), 1);
    drop(tx);
    f.cleanup().await;
}
