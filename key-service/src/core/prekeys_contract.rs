use super::*;
use crate::core::test_support::{SigningDevice, insert_signing_device, postgres};
use std::time::Duration;

static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../shared/migrations");
const FIRST: i32 = 1;
const LEFT: i32 = 20;
const RIGHT: i32 = 30;

struct Fixture {
    db: postgres::Database,
    device: String,
    signing: SigningDevice,
    created_at: u64,
}

impl Fixture {
    async fn new() -> Self {
        let db = postgres::Database::new(&MIGRATIONS).await;
        let signing = SigningDevice::new();
        let (device, _) = insert_signing_device(&db.pool, &signing, true).await;
        let stand = Self {
            db,
            device,
            signing,
            created_at: now_secs(),
        };
        assert_eq!(stand.replace(FIRST).await.unwrap(), (1, 1));
        stand
    }

    fn classic(id: i32) -> OneTimePreKey {
        OneTimePreKey {
            key_id: id as u32,
            public_key: vec![id as u8; 32],
        }
    }

    async fn replace(&self, id: i32) -> Result<(u32, u32)> {
        upload_prekeys(
            &self.db.pool,
            &self.device,
            &[Self::classic(id)],
            true,
            &[self.signing.kyber_key(id as u32, self.created_at)],
        )
        .await
    }

    async fn active(&self) -> (Vec<i32>, Vec<i32>) {
        sqlx::query_as(
            "SELECT
                ARRAY(SELECT key_id FROM one_time_prekeys
                      WHERE device_id = $1 AND NOT is_expired ORDER BY key_id),
                ARRAY(SELECT key_id FROM kyber_one_time_pre_keys
                      WHERE device_id = $1 AND NOT is_expired ORDER BY key_id)",
        )
        .bind(&self.device)
        .fetch_one(&self.db.pool)
        .await
        .unwrap()
    }

    async fn available_for_claim(&self) -> (Vec<i32>, Vec<i32>) {
        sqlx::query_as(
            "SELECT
                ARRAY(SELECT key_id FROM one_time_prekeys
                      WHERE device_id = $1 AND NOT is_expired FOR UPDATE SKIP LOCKED),
                ARRAY(SELECT key_id FROM kyber_one_time_pre_keys
                      WHERE device_id = $1 AND NOT is_expired FOR UPDATE SKIP LOCKED)",
        )
        .bind(&self.device)
        .fetch_one(&self.db.pool)
        .await
        .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn failed_kyber_write_keeps_both_old_pools() {
    let f = Fixture::new().await;
    sqlx::query(
        "ALTER TABLE kyber_one_time_pre_keys ADD CONSTRAINT force_failure CHECK (key_id <> 20)",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();

    assert!(f.replace(LEFT).await.is_err());
    assert_eq!(f.active().await, (vec![FIRST], vec![FIRST]));
    f.db.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn concurrent_replacements_never_expose_empty_or_mixed_pools() {
    let f = Fixture::new().await;
    // Block the first replacement immediately before its classic insert. Readers
    // remain free to see the last committed version while both uploads are in flight.
    sqlx::raw_sql(
        "CREATE FUNCTION wait_at_classic_insert() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF NEW.key_id = 20 THEN PERFORM pg_advisory_xact_lock(1727291); END IF;
           RETURN NEW;
         END
         $$;
         CREATE TRIGGER wait_at_classic_insert BEFORE INSERT ON one_time_prekeys
         FOR EACH ROW EXECUTE FUNCTION wait_at_classic_insert();",
    )
    .execute(&f.db.pool)
    .await
    .unwrap();
    let mut gate = f.db.pool.begin().await.unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1727291)")
        .execute(&mut *gate)
        .await
        .unwrap();

    let run = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                     WHERE datname=current_database() AND $1 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(gate_pid)
                .fetch_one(&f.db.pool)
                .await
                .unwrap();
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replacement paused at its first insert");
        let before_commit = f.active().await;
        let available = f.available_for_claim().await;
        // Poll the other upload while the first is blocked. On the fixed path the
        // device lock prevents it from finishing until the gate opens.
        let second = f.replace(RIGHT);
        tokio::pin!(second);
        let early = tokio::time::timeout(Duration::from_millis(250), &mut second).await;
        let second_finished_early = early.is_ok();
        gate.commit().await.unwrap();
        let after = match early {
            Ok(result) => result.unwrap(),
            Err(_) => second.await.unwrap(),
        };
        (before_commit, available, second_finished_early, after)
    };
    let (left, (visible, available, second_finished_early, right)) =
        tokio::join!(f.replace(LEFT), run);
    left.unwrap();

    assert_eq!(visible, (vec![FIRST], vec![FIRST]));
    assert_eq!(available, (vec![FIRST], vec![FIRST]));
    assert!(!second_finished_early);
    assert_eq!(right, (1, 1));
    assert_eq!(f.active().await, (vec![RIGHT], vec![RIGHT]));
    f.db.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn identical_replacement_retry_keeps_keys_active() {
    let f = Fixture::new().await;
    let classic = [Fixture::classic(LEFT)];
    let kyber = [f.signing.kyber_key(LEFT as u32, f.created_at)];
    for _ in 0..2 {
        assert_eq!(
            upload_prekeys(&f.db.pool, &f.device, &classic, true, &kyber)
                .await
                .unwrap(),
            (1, 1)
        );
    }
    assert_eq!(f.active().await, (vec![LEFT], vec![LEFT]));
    f.db.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn conflicting_id_rejects_replacement_without_retiring_the_pool() {
    let f = Fixture::new().await;
    let mut conflict = Fixture::classic(FIRST);
    conflict.public_key[0] = 0xff;
    let result = upload_prekeys(
        &f.db.pool,
        &f.device,
        &[conflict],
        true,
        &[f.signing.kyber_key(RIGHT as u32, f.created_at)],
    )
    .await;
    assert_eq!(
        result.unwrap_err().downcast::<UploadRefusal>().unwrap(),
        UploadRefusal::ConflictingKeyId,
    );
    assert_eq!(f.active().await, (vec![FIRST], vec![FIRST]));
    f.db.cleanup().await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn concurrent_appends_share_the_storage_limit() {
    let f = Fixture::new().await;
    sqlx::query(
        "INSERT INTO one_time_prekeys (device_id, key_id, public_key)
         SELECT $1, n, $2 FROM generate_series(2, $3) AS n",
    )
    .bind(&f.device)
    .bind(vec![3_u8; 32])
    .bind((MAX_STORED_PREKEYS - 1) as i32)
    .execute(&f.db.pool)
    .await
    .unwrap();
    let pool = &f.db.pool;
    let device = f.device.as_str();
    let append =
        |id| async move { upload_prekeys(pool, device, &[Fixture::classic(id)], false, &[]).await };
    let (a, b) = tokio::join!(append(2001), append(2002));
    let (accepted, refused) = match (a, b) {
        (Ok(count), Err(error)) | (Err(error), Ok(count)) => (count, error),
        pair => panic!("expected exactly one accepted append, got {pair:?}"),
    };
    assert_eq!(accepted, (MAX_STORED_PREKEYS as u32, 1));
    assert_eq!(
        refused.downcast::<UploadRefusal>().unwrap(),
        UploadRefusal::TooManyStored,
    );
    assert_eq!(
        active_prekey_counts(&f.db.pool, &f.device).await.unwrap(),
        (MAX_STORED_PREKEYS, 1)
    );
    f.db.cleanup().await;
}
