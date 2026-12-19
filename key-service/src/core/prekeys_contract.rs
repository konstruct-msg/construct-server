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

/// A device that lost its one-time keys but kept its identity numbers from the start again: the
/// ids are the old ones, the keys are not. The server must end up with what the device holds now.
/// Refusing left the old pool in service, and nobody could open a first message written to it
/// (vault todo 436). The old rows are both kinds a replacement can meet: still served, and retired.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_replacement_takes_over_the_ids_it_reuses() {
    for retired in [false, true] {
        let f = Fixture::new().await;
        if retired {
            f.replace(LEFT).await.unwrap();
        }
        let mut classic = Fixture::classic(FIRST);
        classic.public_key[0] = 0xff;
        // The signatures do not cover the id, so this is a valid key under the old number.
        let kyber = KyberOneTimePreKey {
            key_id: FIRST as u32,
            ..f.signing.kyber_key(RIGHT as u32, f.created_at)
        };
        // The old rows look long uploaded, so a key that kept its place in the queue shows.
        for table in ["one_time_prekeys", "kyber_one_time_pre_keys"] {
            sqlx::query(&format!(
                "UPDATE {table} SET uploaded_at = NOW() - INTERVAL '1 day'"
            ))
            .execute(&f.db.pool)
            .await
            .unwrap();
        }

        let counts = upload_prekeys(
            &f.db.pool,
            &f.device,
            std::slice::from_ref(&classic),
            true,
            std::slice::from_ref(&kyber),
        )
        .await
        .expect("the device's keys are the ones to serve");

        assert_eq!(counts, (1, 1), "retired={retired}");
        assert_eq!(f.active().await, (vec![FIRST], vec![FIRST]));
        let held: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, bool) = sqlx::query_as(
            "SELECT c.public_key, k.public_key, k.signature, k.hybrid_signature,
                    c.expired_at IS NULL AND k.expired_at IS NULL
                    AND c.uploaded_at > NOW() - INTERVAL '1 hour'
                    AND k.uploaded_at > NOW() - INTERVAL '1 hour'
             FROM one_time_prekeys c JOIN kyber_one_time_pre_keys k USING (device_id, key_id)
             WHERE device_id = $1 AND key_id = $2",
        )
        .bind(&f.device)
        .bind(FIRST)
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
        assert_eq!(
            held,
            (
                classic.public_key,
                kyber.public_key,
                kyber.signature,
                kyber.hybrid_signature,
                true
            )
        );
        f.db.cleanup().await;
    }
}

/// The answer to a replacement was lost and the device sends the same batch again, but its keys
/// have left service meanwhile. The batch is accepted and they stay out: a one-time key is given
/// to one peer. A Kyber key is out once handed out (the classic row is deleted then), either kind
/// once a later replacement retired it.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_retried_replacement_does_not_serve_a_used_key_again() {
    let f = Fixture::new().await;
    for (table, left) in [
        ("kyber_one_time_pre_keys", (vec![FIRST], vec![])),
        ("one_time_prekeys", (vec![], vec![])),
    ] {
        sqlx::query(&format!(
            "UPDATE {table} SET is_expired = true, expired_at = NOW()"
        ))
        .execute(&f.db.pool)
        .await
        .unwrap();
        let counts = (left.0.len() as u32, left.1.len() as u32);
        assert_eq!(f.replace(FIRST).await.unwrap(), counts, "{table}");
        assert_eq!(f.active().await, left, "{table}");
    }
    f.db.cleanup().await;
}

/// Only a replacement takes an id over. An append adds keys beside the held ones, and the held
/// key may be in a bundle a peer has not used yet.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_append_leaves_the_key_that_holds_its_id() {
    let f = Fixture::new().await;
    let mut classic = Fixture::classic(FIRST);
    classic.public_key[0] = 0xff;
    let kyber = KyberOneTimePreKey {
        key_id: FIRST as u32,
        ..f.signing.kyber_key(RIGHT as u32, f.created_at)
    };
    let counts = upload_prekeys(&f.db.pool, &f.device, &[classic], false, &[kyber]).await;
    let held: (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT c.public_key, k.public_key
         FROM one_time_prekeys c JOIN kyber_one_time_pre_keys k USING (device_id, key_id)
         WHERE device_id = $1 AND key_id = $2",
    )
    .bind(&f.device)
    .bind(FIRST)
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert_eq!(counts.unwrap(), (1, 1));
    assert_eq!(
        held,
        (
            Fixture::classic(FIRST).public_key,
            f.signing.kyber_key(FIRST as u32, f.created_at).public_key
        )
    );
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
