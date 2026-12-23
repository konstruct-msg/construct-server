//! Sends with the route cache on (`MSG_ROUTE_CACHE_ACCOUNTS`), against a real Postgres. A lookup is
//! shown to come from memory by taking the database away.
use super::*;
use crate::routes::Routes;
use std::time::Duration;

/// Short enough for a test to see a silent connection found out.
const QUIET: Duration = Duration::from_millis(200);

struct Stand {
    h: TestHarness,
    user: uuid::Uuid,
    devices: Vec<String>,
    address: String,
}

/// The cache listens to `listen_on`, or straight to the database.
async fn stand(listen_on: Option<&str>) -> Option<Stand> {
    let mut h = build_harness(StealthTokenPolicy::Off).await?;
    // Before anyone listens: its own announcements would empty what the test has just warmed.
    let (user, devices, address) = account_addressed_by_key(&h).await;
    let ctx = Arc::get_mut(&mut h.ctx).expect("sole owner of the context");
    let mut config = (*ctx.config).clone();
    config.messaging.mailbox_user_write = false;
    ctx.queue = MessageQueue::new(config.queue_config())
        .await
        .expect("queue");
    ctx.config = Arc::new(config);
    ctx.routes = Routes::start_with(listen_on.unwrap_or(&database_url()), 100, QUIET);
    let stand = Stand {
        h,
        user,
        devices,
        address,
    };
    stand.until_heard(true).await;
    Some(stand)
}

impl Stand {
    async fn until_heard(&self, heard: bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.h.ctx.routes.heard() != heard {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("announcements heard: expected {heard}"));
    }

    async fn send(&self, to: &str, device: &str) -> anyhow::Result<()> {
        dispatch_sealed_sender(&self.h.ctx, &sealed_to_device(to, device))
            .await
            .map(|response| assert!(response.success))
    }

    /// Everything a send reads from Postgres fails from here on.
    fn take_the_database_away(&mut self) -> Arc<DbPool> {
        let ctx = Arc::get_mut(&mut self.h.ctx).expect("sole owner of the context");
        std::mem::replace(
            &mut ctx.db_pool,
            Arc::new(
                sqlx::postgres::PgPoolOptions::new()
                    .acquire_timeout(Duration::from_millis(300))
                    .connect_lazy("postgres://nobody@127.0.0.1:1/none")
                    .expect("a pool that connects to nothing"),
            ),
        )
    }

    fn give_it_back(&mut self, pool: Arc<DbPool>) {
        Arc::get_mut(&mut self.h.ctx).expect("sole owner").db_pool = pool;
    }

    async fn copies(&self, device: &str) -> i64 {
        redis::cmd("XLEN")
            .arg(format!("delivery:offline:{}:{device}", self.user))
            .query_async(&mut self.h.ctx.redis_conn.clone())
            .await
            .expect("mailbox length")
    }

    async fn link(&self) -> String {
        self.link_with(true).await
    }

    /// Links a device; without `announced` its triggers do not run.
    async fn link_with(&self, announced: bool) -> String {
        let device = random_device();
        let mut tx = self.h.ctx.db_pool.begin().await.expect("transaction");
        if !announced {
            sqlx::query("SET LOCAL session_replication_role = 'replica'")
                .execute(&mut *tx)
                .await
                .expect("silence the triggers");
        }
        sqlx::query(
            "INSERT INTO devices (device_id, user_id, server_hostname, verifying_key,
                                  identity_public, signed_prekey_public, signed_prekey_signature,
                                  crypto_suites, registered_at, is_active)
             SELECT $1, user_id, server_hostname, $3, $3, $3, signed_prekey_signature,
                    crypto_suites, NOW(), TRUE FROM devices WHERE device_id = $2",
        )
        .bind(&device)
        .bind(&self.devices[0])
        .bind(random_bytes32().as_slice())
        .execute(&mut *tx)
        .await
        .expect("link a device");
        tx.commit().await.expect("commit");
        device
    }

    async fn devices_told(&self) -> Vec<String> {
        crate::core::recipient_devices(&self.h.ctx, &self.user.to_string(), None)
            .await
            .expect("devices")
    }

    async fn forget(self, linked: &[String]) {
        let all: Vec<String> = self.devices.iter().chain(linked).cloned().collect();
        forget_account(&self.h, self.user, &all).await;
    }
}

/// Mutation: never remember.
#[tokio::test]
#[serial]
async fn c1_a_known_recipient_costs_no_query() {
    let Some(mut s) = stand(None).await else {
        return;
    };
    let (user, device) = (s.user.to_string(), s.devices[0].clone());
    s.send(&s.address, &device).await.expect("first send");
    let pool = s.take_the_database_away();
    let by_key = s.send(&s.address, &device).await;
    let by_id = s.send(&user, &device).await;
    let unknown = s
        .send(&uuid::Uuid::new_v4().to_string(), &random_device())
        .await;
    s.give_it_back(pool);
    let stored = s.copies(&device).await;
    s.forget(&[]).await;
    by_key.expect("by key");
    by_id.expect("by account id");
    assert!(
        unknown.is_err(),
        "the database was away, so the others were answered from memory"
    );
    assert_eq!(stored, 3);
}

/// The first send after a device is linked names it and lands in its mailbox, whether or not the
/// announcement has arrived: here none ever does. Mutation: answer whatever the send names.
#[tokio::test]
#[serial]
async fn c2_a_device_linked_a_moment_ago_gets_the_copy_made_for_it() {
    let Some(s) = stand(None).await else {
        return;
    };
    s.send(&s.address, &s.devices[0]).await.expect("warm");
    let linked = s.link_with(false).await;
    let sent = (
        s.send(&s.address, &linked).await,
        s.send(&s.user.to_string(), &linked).await,
    );
    let stored = (s.copies(&linked).await, s.copies(&s.devices[0]).await);
    s.forget(&[linked]).await;
    sent.0.expect("by key");
    sent.1.expect("by account id");
    assert_eq!(stored, (2, 1), "(linked, the device warmed with)");
}

/// A send that names no device follows the announcement. Mutation: ignore announcements.
#[tokio::test]
#[serial]
async fn c3_an_announced_change_is_followed() {
    let Some(s) = stand(None).await else {
        return;
    };
    let until = async |wanted: Vec<String>| {
        let started = std::time::Instant::now();
        loop {
            let mut told = s.devices_told().await;
            told.sort();
            if told == wanted {
                return started.elapsed();
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{told:?}, wanted {wanted:?}"
            );
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
    };
    until(s.devices.clone()).await;
    let linked = s.link().await;
    let mut three = s.devices.clone();
    three.push(linked.clone());
    three.sort();
    let after_link = until(three).await;
    sqlx::query("UPDATE devices SET is_active = FALSE WHERE device_id = $1")
        .bind(&linked)
        .execute(&*s.h.ctx.db_pool)
        .await
        .expect("sign it out");
    let after_sign_out = until(s.devices.clone()).await;
    eprintln!("followed after {after_link:?} and {after_sign_out:?}");
    s.forget(&[linked]).await;
}

/// With the announcements lost, by a closed connection or by one that went silent, memory is not
/// used: the send asks the database, and is told to come back when that is away too. A change made
/// meanwhile is seen. Mutations: keep the cache when the connection is lost; do not ask a quiet
/// connection.
#[tokio::test]
#[serial]
async fn c4_lost_announcements_empty_the_cache() {
    let direct = database_url();
    let host = direct
        .rsplit('@')
        .next()
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    for silent in [false, true] {
        let proxy = FaultyRedis::start(&format!("redis://{host}")).await;
        let through = direct.replace(host, proxy.url.trim_start_matches("redis://"));
        let Some(mut s) = stand(Some(&through)).await else {
            return;
        };
        let device = s.devices[0].clone();
        s.send(&s.address, &device).await.expect("warm");
        if silent {
            proxy.stall_everything();
        } else {
            proxy.stop();
        }
        s.until_heard(false).await;
        let pool = s.take_the_database_away();
        let refused = s.send(&s.address, &device).await;
        s.give_it_back(pool);
        let linked = s.link().await;
        let told = s.devices_told().await;
        proxy.recover();
        s.until_heard(true).await;
        s.send(&s.address, &device).await.expect("heard again");
        let pool = s.take_the_database_away();
        let remembered = s.send(&s.address, &device).await;
        s.give_it_back(pool);
        s.forget(std::slice::from_ref(&linked)).await;
        assert!(
            refused
                .expect_err("nothing to answer from")
                .is::<construct_queue::MailboxUnavailable>(),
            "silent={silent}"
        );
        assert!(told.contains(&linked), "silent={silent}");
        remembered.expect("remembers again");
    }
}
