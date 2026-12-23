//! Recovery hands the account to a new device in one step: all of it, or none of it.
use super::faulty_redis::FaultyRedis;
use super::*;

fn new_device() -> (String, proto::DevicePublicKeys) {
    let (_, keys) = device_keys();
    (device_id(&keys.identity_public), keys)
}

/// What a refused recovery must not touch.
#[derive(Debug, PartialEq)]
struct Account {
    active: Vec<String>,
    primary: Option<String>,
    recovered: bool,
    ml_dsa_key: Option<Vec<u8>>,
    marked: bool,
    signed_in: bool,
}

async fn account(f: &Fixture, user: Uuid, device: &str, refresh_jti: &str) -> Account {
    let db = f.service.context.db_pool.as_ref();
    let (primary, recovered, ml_dsa_key) = sqlx::query_as(
        "SELECT primary_device_id, last_recovery_at IS NOT NULL, recovery_mldsa_public_key \
         FROM users WHERE id = $1",
    )
    .bind(user)
    .fetch_one(db)
    .await
    .unwrap();
    let active = sqlx::query_scalar(
        "SELECT device_id FROM devices WHERE user_id = $1 AND is_active ORDER BY 1",
    )
    .bind(user)
    .fetch_all(db)
    .await
    .unwrap();
    let mut redis = redis::Client::open(f.service.context.config.redis_url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let signed_in = redis::cmd("EXISTS")
        .arg(format!("refresh_token:{refresh_jti}"))
        .query_async(&mut redis)
        .await
        .unwrap();
    let mut queue = f.service.context.queue.lock().await;
    Account {
        active,
        primary,
        recovered,
        ml_dsa_key,
        marked: queue.is_device_revoked(device).await.unwrap(),
        signed_in,
    }
}

/// An account with one signed-in primary device. Returns the device and its refresh token's id.
async fn signed_in_account(f: &mut Fixture) -> (Uuid, String, String, proto::DevicePublicKeys) {
    let user = f.user().await;
    let (device, _, keys) = f.device(user).await;
    f.keys.push(format!("revoked_device:{device}"));
    construct_db::set_primary_device(f.service.context.db_pool.as_ref(), &user, &device)
        .await
        .unwrap();
    let jti = Uuid::new_v4().to_string();
    f.service
        .context
        .queue
        .lock()
        .await
        .store_refresh_token(&jti, &user.to_string(), 600)
        .await
        .unwrap();
    (user, device, jti, keys)
}

/// Everything a recovery is refused for is found before it takes the account's devices away.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_refused_recovery_leaves_the_account_as_it_was() {
    let mut f = Fixture::new().await;
    let (user, device, jti, device_public) = signed_in_account(&mut f).await;
    // Removed before it had a marker, or after its marker ran out.
    let (removed_earlier, _, _) = f.device(user).await;
    f.keys.push(format!("revoked_device:{removed_earlier}"));
    sqlx::query("UPDATE devices SET is_active = FALSE WHERE device_id = $1")
        .bind(&removed_earlier)
        .execute(f.service.context.db_pool.as_ref())
        .await
        .unwrap();
    let neighbour = f.user().await;
    let (taken_id, _, taken_keys) = f.device(neighbour).await;
    let phrase = Phrase::of(&f, user).await;
    let before = account(&f, user, &device, &jti).await;

    let (unsigned_id, mut unsigned_prekey) = new_device();
    unsigned_prekey.signed_prekey_signature = vec![0; 64];
    let mut outcomes = Vec::new();
    for (case, id, keys) in [
        (
            "prekey not signed by the device",
            unsigned_id,
            unsigned_prekey,
        ),
        (
            "another device's id under its own key",
            taken_id.clone(),
            new_device().1,
        ),
        ("a device of another account", taken_id, taken_keys),
        ("the device it already has", device.clone(), device_public),
    ] {
        let code = f
            .service
            .recover_account(Request::new(phrase.claim(user, &id, keys)))
            .await
            .map_or_else(|e| e.code(), |_| Code::Ok);
        outcomes.push((case, code, account(&f, user, &device, &jti).await == before));
    }

    let (id, keys) = new_device();
    let recovered = f
        .service
        .recover_account(Request::new(phrase.claim(user, &id, keys)))
        .await
        .map(Response::into_inner);
    let after = account(&f, user, &device, &jti).await;
    let hostname: Option<String> =
        sqlx::query_scalar("SELECT server_hostname FROM devices WHERE device_id = $1")
            .bind(&id)
            .fetch_optional(f.service.context.db_pool.as_ref())
            .await
            .unwrap();
    let earlier_marked = f
        .service
        .context
        .queue
        .lock()
        .await
        .is_device_revoked(&removed_earlier)
        .await
        .unwrap();
    let domain = f.service.context.config.federation.instance_domain.clone();
    f.cleanup().await;

    assert_eq!(
        outcomes,
        [
            (
                "prekey not signed by the device",
                Code::InvalidArgument,
                true
            ),
            (
                "another device's id under its own key",
                Code::InvalidArgument,
                true
            ),
            ("a device of another account", Code::AlreadyExists, true),
            ("the device it already has", Code::AlreadyExists, true),
        ]
    );
    assert_eq!(
        recovered.expect("the phrase still works").devices_revoked,
        1
    );
    assert_eq!(
        after,
        Account {
            active: vec![id.clone()],
            primary: Some(id),
            recovered: true,
            ml_dsa_key: before.ml_dsa_key,
            marked: true,
            signed_in: false,
        }
    );
    assert!(earlier_marked);
    assert_eq!(hostname, Some(domain));
}

/// A store that fails on the way leaves the rows as they were, so the phrase works again: the
/// seven days' wait starts with a recovery that happened.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_recovery_the_store_interrupts_can_be_tried_again() {
    for (failing, has_session) in [
        ("route:version:", true),
        ("revoked_device:", true),
        ("user_tokens:", true),
        ("refresh_token:", true),
        // Not knowing which sessions there are is not having ended them.
        ("SMEMBERS", true),
        // Even without a session to end, writing the revocation marker can fail.
        ("revoked_device:", false),
    ] {
        let mut config = test_config::config();
        let proxy = FaultyRedis::start(&config.redis_url).await;
        config.redis_url = proxy.url.clone();
        let mut f = Fixture::on(config).await;
        let (user, device, jti, _) = signed_in_account(&mut f).await;
        if !has_session {
            f.service
                .context
                .queue
                .lock()
                .await
                .revoke_all_user_tokens(&user.to_string())
                .await
                .unwrap();
        }
        let phrase = Phrase::of(&f, user).await;
        let before = account(&f, user, &device, &jti).await;

        proxy.fail_commands_naming(failing);
        let refused = f
            .service
            .recover_account(Request::new({
                let (id, keys) = new_device();
                phrase.claim(user, &id, keys)
            }))
            .await
            .map_or_else(|e| e.code(), |_| Code::Ok);
        proxy.recover();
        let between = account(&f, user, &device, &jti).await;

        let (id, keys) = new_device();
        let again = f
            .service
            .recover_account(Request::new(phrase.claim(user, &id, keys)))
            .await
            .map_or_else(|e| e.code(), |_| Code::Ok);
        let after = account(&f, user, &device, &jti).await;
        f.cleanup().await;

        let expected = match failing {
            "route:version:" => Code::Unavailable,
            _ => Code::Internal,
        };
        assert_eq!(refused, expected, "{failing} {has_session}");
        assert_eq!(between.active, before.active, "{failing} {has_session}");
        assert_eq!(between.primary, before.primary, "{failing} {has_session}");
        assert!(!between.recovered, "{failing} {has_session}");
        assert_eq!(again, Code::Ok, "{failing} {has_session}");
        assert_eq!(after.active, [id], "{failing} {has_session}");
        assert!(after.marked && !after.signed_in, "{failing}: {after:?}");
    }
}

/// Two devices with the same phrase at the same moment: one has the account, the other is told
/// to wait, and the account's device is the one that was told it has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn one_of_several_recoveries_at_once_gets_the_account() {
    let mut f = Fixture::new().await;
    let (user, _, _, _) = signed_in_account(&mut f).await;
    let phrase = Phrase::of(&f, user).await;
    let start = Arc::new(tokio::sync::Barrier::new(6));
    let mut calls = Vec::new();
    for _ in 0..6 {
        let (id, keys) = new_device();
        f.keys.push(format!("revoked_device:{id}"));
        let claim = phrase.claim(user, &id, keys);
        let (other, start) = (Fixture::new().await, start.clone());
        calls.push(tokio::spawn(async move {
            start.wait().await;
            let code = other
                .service
                .recover_account(Request::new(claim))
                .await
                .map_or_else(|e| e.code(), |_| Code::Ok);
            (code, id)
        }));
    }
    let mut won = Vec::new();
    let mut refused = Vec::new();
    for call in calls {
        match call.await.unwrap() {
            (Code::Ok, id) => won.push(id),
            (code, _) => refused.push(code),
        }
    }
    let active: Vec<String> =
        sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1 AND is_active")
            .bind(user)
            .fetch_all(f.service.context.db_pool.as_ref())
            .await
            .unwrap();
    let mut marked = false;
    for id in &won {
        marked |= f
            .service
            .context
            .queue
            .lock()
            .await
            .is_device_revoked(id)
            .await
            .unwrap();
    }
    f.cleanup().await;

    assert_eq!(refused, [Code::ResourceExhausted; 5]);
    assert_eq!(won.len(), 1);
    assert_eq!(active, won);
    assert!(!marked, "the new device is out of messaging");
}

/// The stolen-phone case: after recovery the old device is out everywhere, the new one is in.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn recovery_takes_every_old_device_out_of_messaging_and_the_rest() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (old, _, _) = f.device(user).await;
    f.keys.push(format!("revoked_device:{old}"));
    let old_token = f
        .service
        .context
        .auth_manager
        .create_token_for_device(&user, Some(&old))
        .unwrap()
        .0;

    let route = seed_route(&f, user).await;
    let recovered = recover(&f, user).await.expect("recovery succeeds");
    assert_invalidated(route).await;
    assert_eq!(recovered.devices_revoked, 1);
    assert_eq!(
        recovered.tokens.as_ref().map(|t| t.refresh_token.as_str()),
        Some(""),
        "the recovered device renews its access with its key"
    );

    let marked = f
        .service
        .context
        .queue
        .lock()
        .await
        .is_device_revoked(&old)
        .await
        .unwrap();
    assert!(
        marked,
        "messaging reads this marker: without it the old device's token still reads the mailbox"
    );

    let users = guard(&f).layer(UserServiceServer::new(f.service.clone()));
    let export = proto::ExportUserDataRequest::default();
    let path = format!("{USER}/ExportUserData");
    assert_eq!(
        grpc_support::call(users.clone(), &path, Some(&old_token), &export)
            .await
            .0,
        Code::Unauthenticated
    );
    let new_token = recovered.tokens.expect("tokens").access_token;
    assert_eq!(
        grpc_support::call(users, &path, Some(&new_token), &export)
            .await
            .0,
        Code::Ok
    );
    f.cleanup().await;
}
