use super::*;
use crate::core::test_support::postgres;

static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../shared/migrations");

const PUBLIC: [u8; 1984] = [7; 1984];
const ROOT: [u8; 3373] = [8; 3373];

struct Fixture {
    db: postgres::Database,
    user: Uuid,
}

impl Fixture {
    async fn new() -> Self {
        let db = postgres::Database::new(&MIGRATIONS).await;
        let user = sqlx::query_scalar(
            "INSERT INTO users (recovery_public_key, recovery_mldsa_public_key) \
             VALUES ($1, $2) RETURNING id",
        )
        .bind(vec![1u8; 32])
        .bind(vec![2u8; 1952])
        .fetch_one(&db.pool)
        .await
        .unwrap();
        Self { db, user }
    }

    async fn key(&self, root: Option<&[u8]>) {
        sqlx::query(
            "INSERT INTO account_keys (user_id, generation, public_key, root_signature) \
             VALUES ($1, 1, $2, $3)",
        )
        .bind(self.user)
        .bind(PUBLIC.as_slice())
        .bind(root)
        .execute(&self.db.pool)
        .await
        .unwrap();
    }

    async fn device(&self, id: &str, active: bool, by: Option<u8>, signs: Option<u8>) {
        sqlx::query(
            "INSERT INTO devices (device_id, user_id, server_hostname, verifying_key,
                                  identity_public, signed_prekey_public, is_active,
                                  signed_by_account, signs_account)
             VALUES ($1, $2, 'test', $3, $3, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(self.user)
        .bind(id.as_bytes())
        .bind(active)
        .bind(by.map(|b| vec![b; 3373]))
        .bind(signs.map(|b| vec![b; 3373]))
        .execute(&self.db.pool)
        .await
        .unwrap();
    }

    async fn listing(&self) -> Option<AccountKeyListing> {
        account_key_listing(&self.db.pool, self.user).await.unwrap()
    }
}

/// An account without a key answers "none", also when its devices are many, and one with a key gives
/// it when nothing is signed yet.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_account_has_no_key_or_has_it_with_what_is_signed() {
    let f = Fixture::new().await;
    f.device("a", true, None, None).await;
    let hint = |f: &Fixture| {
        let (pool, user) = (f.db.pool.clone(), f.user.to_string());
        async move { account_key_hint(&pool, &user).await.unwrap() }
    };
    assert_eq!((f.listing().await, hint(&f).await), (None, None));

    f.key(None).await;
    let listing = f.listing().await.unwrap();
    assert_eq!((listing.generation, listing.root), (1, None));
    assert!(listing.public_key == PUBLIC);
    assert_eq!(listing.devices, []);
    assert_eq!(
        hint(&f).await,
        Some(AccountKeyHint {
            generation: 1,
            fingerprint: fingerprint(&PUBLIC),
        })
    );
    f.db.cleanup().await;
}

/// The devices there are now, each with what it has; the phrase's key whole.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_listing_gives_active_signed_devices_and_the_phrases_whole_key() {
    let f = Fixture::new().await;
    f.key(Some(&ROOT)).await;
    f.device("a", true, Some(3), Some(4)).await;
    f.device("b", true, Some(5), None).await;
    f.device("c", true, None, Some(6)).await;
    f.device("d", true, None, None).await;
    f.device("gone", false, Some(9), Some(9)).await;

    let listing = f.listing().await.unwrap();
    f.db.cleanup().await;
    let (recovery_public, signature) = listing.root.unwrap();
    assert!(recovery_public == [vec![1u8; 32], vec![2; 1952]].concat());
    assert!(signature == ROOT);
    let first = |s: &Option<Vec<u8>>| s.as_ref().map(|s| (s[0], s.len()));
    let devices: Vec<_> = listing
        .devices
        .iter()
        .map(|d| {
            (
                d.device_id.as_str(),
                first(&d.signed_by_account),
                first(&d.signs_account),
            )
        })
        .collect();
    assert_eq!(
        devices,
        [
            ("a", Some((3, 3373)), Some((4, 3373))),
            ("b", Some((5, 3373)), None),
            ("c", None, Some((6, 3373))),
        ]
    );
}
