use super::*;
use std::time::Duration;

#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn verification_does_not_wait_for_the_shared_queue_lock() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (device, _, _) = f.device(user).await;
    let (token, _, _) = f
        .service
        .context
        .auth_manager
        .create_token_for_device(&user, Some(&device))
        .unwrap();
    let queue = f.service.context.queue.lock().await;
    let verify = || {
        f.service
            .verify_token(Request::new(proto::VerifyTokenRequest {
                access_token: token.clone(),
            }))
    };
    let replies = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(verify(), verify(), verify())
    })
    .await;
    drop(queue);
    f.cleanup().await;
    let (first, second, third) = replies.expect("verification stalled behind the shared queue");
    for reply in [first, second, third] {
        let body = reply.unwrap().into_inner();
        assert!(body.valid);
        assert_eq!(body.user_id.as_deref(), Some(user.to_string().as_str()));
        assert_eq!(body.device_id.as_deref(), Some(device.as_str()));
    }
}

#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_blocklist_outage_is_retryable_and_a_revoked_token_is_invalid() {
    let mut config = test_config::config();
    let redis = faulty_redis::FaultyRedis::start(&config.redis_url).await;
    config.redis_url = redis.url.clone();
    let mut f = Fixture::on(config).await;
    let user = f.user().await;
    let (device, _, _) = f.device(user).await;
    let (access_token, jti, _) = f
        .service
        .context
        .auth_manager
        .create_token_for_device(&user, Some(&device))
        .unwrap();
    let key = construct_server_shared::queue::invalidated_token_key(&jti);
    f.keys.push(key.clone());
    let verify = || {
        f.service
            .verify_token(Request::new(proto::VerifyTokenRequest {
                access_token: access_token.clone(),
            }))
    };
    redis.fail_commands_naming(&key);
    let outage = verify().await;
    redis.recover();
    let recovered = verify().await;
    f.service
        .context
        .queue
        .lock()
        .await
        .invalidate_access_token(&jti, 60)
        .await
        .unwrap();
    let revoked = verify().await;
    f.cleanup().await;

    let status = outage.expect_err("an unchecked token must return a retryable status");
    assert_eq!(status.code(), Code::Unavailable);
    assert!(status.metadata().get("construct-device-refusal").is_none());
    assert!(recovered.unwrap().into_inner().valid);
    let body = revoked.unwrap().into_inner();
    assert!(!body.valid);
    assert!(body.user_id.is_none());
    assert!(body.device_id.is_none());
    assert!(body.expires_at.is_none());
}

#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn verification_has_a_deadline_when_postgres_cannot_answer() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (device, _, _) = f.device(user).await;
    let (token, _, _) = f
        .service
        .context
        .auth_manager
        .create_token_for_device(&user, Some(&device))
        .unwrap();
    let pool = &f.service.context.db_pool;
    let mut connections = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        connections.push(pool.acquire().await.unwrap());
    }
    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        f.service
            .verify_token(Request::new(proto::VerifyTokenRequest {
                access_token: token,
            })),
    )
    .await;
    drop(connections);
    f.cleanup().await;

    let status = reply
        .expect("verification stalled waiting for the database pool")
        .expect_err("an unchecked token must return a retryable status");
    assert_eq!(status.code(), Code::Unavailable);
}
