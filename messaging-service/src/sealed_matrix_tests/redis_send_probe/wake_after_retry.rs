//! A retry of a message whose first call never learned that it was written pushes the offline
//! device, once, without writing the message again.
use super::*;
use crate::notification_context::NotificationServiceContext;
use construct_apns::{ApnsClient, DeviceTokenEncryption};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Clone, Copy)]
enum SendDoor {
    Identified,
    Sealed,
}

impl SendDoor {
    fn receipt_key(self, identified: &construct_queue::MessageDedupKey, tag: &[u8]) -> String {
        match self {
            Self::Identified => identified.as_str().into(),
            Self::Sealed => {
                let [_, seen] = delivery_tag_keys(tag);
                seen
            }
        }
    }

    async fn send(
        self,
        test: &TestHarness,
        sender: (uuid::Uuid, &str),
        ip: &str,
        direct: &core_proto::Envelope,
        sealed: &core_proto::SealedSenderEnvelope,
    ) -> Result<proto::SendMessageResponse, tonic::Status> {
        match self {
            Self::Identified => unary_send(test, sender.0, sender.1, direct.clone()).await,
            Self::Sealed => sealed_rpc_send(test, ip, sealed.clone()).await,
        }
    }
}

#[tokio::test]
#[serial]
async fn identified_lost_reply_retry_wakes_only_the_offline_device() {
    lost_reply_retry_wakes_only_the_offline_device(SendDoor::Identified).await;
}

#[tokio::test]
#[serial]
async fn sealed_lost_reply_retry_wakes_only_the_offline_device() {
    lost_reply_retry_wakes_only_the_offline_device(SendDoor::Sealed).await;
}

async fn lost_reply_retry_wakes_only_the_offline_device(door: SendDoor) {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(mut h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &redis_url()).await
    else {
        return;
    };
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let (live, offline) = (&targets[0], &targets[1]);
    let mut pushes = record_blind_pushes(&mut h);
    let offline_token = install_silent_token(&h, recipient, Some(offline)).await;
    install_silent_token(&h, recipient, Some(live)).await;
    let recipient_str = recipient.to_string();
    let mut stream = redis::Client::open(redis_url())
        .unwrap()
        .get_async_pubsub()
        .await
        .unwrap();
    stream
        .subscribe(construct_queue::wakeup_channel(&recipient_str))
        .await
        .unwrap();
    stream
        .subscribe(construct_queue::live_channel(&recipient_str, live))
        .await
        .unwrap();

    let sender = uuid::Uuid::new_v4();
    let sender_device = random_device();
    let (ip, window) = fresh_address();
    let mailboxes = mailbox_keys(recipient, &targets);
    let mut conn = h.ctx.redis_conn.clone();

    // Warm the script cache and prove a normal send reaches the recorder, for exactly one token.
    let direct = direct_envelope(&sender, &recipient, vec![7], None);
    let tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &tag, None, None);
    let key = dedup_key(&direct, sender, recipient);
    assert!(
        door.send(&h, (sender, &sender_device), &ip, &direct, &sealed)
            .await
            .unwrap()
            .success
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), pushes.recv())
            .await
            .unwrap(),
        Some(offline_token.clone()),
        "normal delivery must reach the APNs recorder for the offline token"
    );
    assert!(
        wait_until_settled(&mut conn, &door.receipt_key(&key, &tag)).await,
        "an ordinary send settles its own push"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), pushes.recv())
            .await
            .is_err(),
        "live device must not get APNs on the control send"
    );
    assert!(
        door.send(&h, (sender, &sender_device), &ip, &direct, &sealed)
            .await
            .unwrap()
            .success
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), pushes.recv())
            .await
            .is_err(),
        "a retry of a pushed message must not push again"
    );
    del(&mut conn, &mailboxes).await;
    del(&mut conn, &[key.as_str().into()]).await;
    del(&mut conn, &delivery_tag_keys(&tag)).await;

    let direct = direct_envelope(&sender, &recipient, vec![1, 0, 5], None);
    let tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &tag, None, None);
    let key = dedup_key(&direct, sender, recipient);
    let send = || door.send(&h, (sender, &sender_device), &ip, &direct, &sealed);
    proxy.hold_replies();
    let first = send();
    tokio::pin!(first);
    // Observe the actual XADDs on a separate socket before discarding the reply.
    let after_commit = tokio::select! {
        result = &mut first => panic!("the first call returned before its write was observed: {result:?}"),
        lengths = async {
            loop {
                let lengths = mailbox_lengths(&mut conn, &mailboxes).await;
                if lengths.iter().all(|length| *length > 0) {
                    break lengths;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => lengths,
    };
    proxy.drop_held_replies();
    let first = first.await.unwrap_err();
    assert_eq!(
        first.code(),
        tonic::Code::Internal,
        "this work does not change RPC status mapping"
    );
    proxy.recover();
    let receipt = door.receipt_key(&key, &tag);
    let owed = receipt_value(&mut conn, &receipt).await;
    let unasked = tokio::time::timeout(Duration::from_millis(150), pushes.recv()).await;
    assert!(send().await.unwrap().success);
    let pushed = tokio::time::timeout(Duration::from_secs(2), pushes.recv()).await;
    let settled = wait_until_settled(&mut conn, &receipt).await;
    let after_retry = mailbox_lengths(&mut conn, &mailboxes).await;
    assert!(send().await.unwrap().success);
    let extra = tokio::time::timeout(Duration::from_millis(150), pushes.recv()).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
    del(&mut conn, &[window, key.as_str().into()]).await;
    del(&mut conn, &delivery_tag_keys(&tag)).await;

    assert_eq!(after_commit, [1, 1, 1], "Redis committed before replying");
    assert_eq!(
        after_retry, after_commit,
        "pushing again must not write the message again"
    );
    assert_eq!(owed.as_deref(), Some("push-owed"));
    assert!(
        unasked.is_err(),
        "the fixture must reproduce a first call that pushes nobody"
    );
    assert!(
        pushed.ok().flatten().as_deref() == Some(offline_token.as_str()),
        "the retry must push the offline device"
    );
    assert!(settled, "an attempted push must be settled on its receipt");
    assert!(
        extra.is_err(),
        "no push for the live device, and a second retry must not push again"
    );
}

/// Between the write and the retry the device came online: it reads its mailbox and is not pushed,
/// and the receipt stops owing. A message that was never written owes nothing.
#[tokio::test]
#[serial]
async fn a_device_that_connected_before_the_retry_is_not_pushed() {
    let Some(mut h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let target = &targets[0];
    let mut pushes = record_blind_pushes(&mut h);
    for device in &targets {
        install_silent_token(&h, recipient, Some(device)).await;
    }
    let sender = uuid::Uuid::new_v4();
    let sender_device = random_device();
    let mut env = direct_envelope(&sender, &recipient, vec![7], None);
    env.recipient_device = Some(core_proto::DeviceId {
        device_id: target.clone(),
        ..Default::default()
    });
    let key = dedup_key(&env, sender, recipient);
    let mut conn = h.ctx.redis_conn.clone();
    let blocked = mailbox_keys(recipient, std::slice::from_ref(target));
    for key in &blocked {
        let _: () = redis::cmd("SET")
            .arg(key)
            .arg("not a stream")
            .query_async(&mut conn)
            .await
            .unwrap();
    }
    let refused = unary_send(&h, sender, &sender_device, env.clone())
        .await
        .unwrap_err();
    let unwritten = receipt_value(&mut conn, key.as_str()).await;
    del(&mut conn, &blocked).await;

    // The write whose reply was lost: the same commit, with nobody to act on its outcome.
    let envelope =
        construct_message::MessageEnvelope::new_key_sync(sender.to_string(), recipient.to_string());
    h.ctx
        .queue
        .lock()
        .await
        .commit_to_device_streams(
            &recipient.to_string(),
            std::slice::from_ref(target),
            &envelope,
            &key.clone().into(),
            true,
        )
        .await
        .unwrap();
    let owed = receipt_value(&mut conn, key.as_str()).await;

    let mut live = redis::Client::open(redis_url())
        .unwrap()
        .get_async_pubsub()
        .await
        .unwrap();
    live.subscribe(construct_queue::wakeup_channel(&recipient.to_string()))
        .await
        .unwrap();
    live.subscribe(construct_queue::live_channel(
        &recipient.to_string(),
        target,
    ))
    .await
    .unwrap();
    let retry = unary_send(&h, sender, &sender_device, env).await;
    let settled = wait_until_settled(&mut conn, key.as_str()).await;
    let pushed = pushes.try_recv();
    del(&mut conn, &[key.as_str().into()]).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;

    assert_eq!(refused.code(), tonic::Code::Internal);
    assert_eq!(
        unwritten, None,
        "a message that was not written owes nothing"
    );
    assert_eq!(owed.as_deref(), Some("push-owed"));
    assert!(retry.unwrap().success);
    assert!(settled, "nobody is left to push");
    assert!(
        pushed.is_err(),
        "neither the now-live target nor an unrelated sibling should be pushed"
    );
}

async fn receipt_value(conn: &mut redis::aio::ConnectionManager, key: &str) -> Option<String> {
    redis::cmd("GET").arg(key).query_async(conn).await.unwrap()
}

async fn wait_until_settled(conn: &mut redis::aio::ConnectionManager, key: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        while receipt_value(conn, key).await.as_deref() != Some("1") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

fn record_blind_pushes(h: &mut TestHarness) -> mpsc::UnboundedReceiver<String> {
    let (recorder, pushes) = mpsc::unbounded_channel();
    let context = Arc::get_mut(&mut h.ctx).expect("test owns its messaging context");
    let mut disabled = context.config.apns.clone();
    disabled.enabled = false; // The fixture must not call Apple, even without the recorder.
    let client = Arc::new(ApnsClient::new(disabled).unwrap());
    context.notification_context = Some(Arc::new(NotificationServiceContext {
        db_pool: context.db_pool.clone(),
        queue: context.queue.clone(),
        apns_client: client.clone(),
        apns_sandbox_client: client,
        token_encryption: Arc::new(DeviceTokenEncryption::new(&random_bytes32()).unwrap()),
        config: context.config.clone(),
        apns_probe: Some(recorder),
    }));
    pushes
}

async fn install_silent_token(h: &TestHarness, user: uuid::Uuid, device: Option<&str>) -> String {
    let encryption = &h
        .ctx
        .notification_context
        .as_ref()
        .unwrap()
        .token_encryption;
    let token = hex::encode(random_bytes32());
    // Silent wakes deliberately bypass push:outstanding so that this test can catch a
    // duplicate scheduling decision instead of relying on the visible-banner coalescer.
    sqlx::query(
        "INSERT INTO device_tokens (user_id, device_id, device_token_hash,
                 device_token_encrypted, notification_filter, push_environment)
                 VALUES ($1, $2, $3, $4, 'silent', 'sandbox')",
    )
    .bind(user)
    .bind(device)
    .bind(DeviceTokenEncryption::hash_token(&token))
    .bind(encryption.encrypt(&token).unwrap())
    .execute(&*h.ctx.db_pool)
    .await
    .expect("register one test APNs token");
    token
}
