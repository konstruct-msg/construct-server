//! A committed retry must still wake the offline device, without re-appending its copy.
use super::*;
use crate::notification_context::{ApnsProbe, NotificationServiceContext};
use construct_apns::{ApnsClient, DeviceTokenEncryption};
use std::{num::NonZeroUsize, time::Duration};
use tokio::sync::mpsc;

mod load_profile;

const STAND_CAPACITY: NonZeroUsize = NonZeroUsize::new(16).unwrap();

#[derive(Clone, Copy)]
enum SendDoor {
    Identified,
    Sealed,
}

impl SendDoor {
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
    let mut pushes = record_blind_pushes(&mut h, STAND_CAPACITY);
    let ctx = h.ctx.notification_context.clone().unwrap();
    let stream_key = ctx.wake_outbox.as_ref().unwrap().stream().to_owned();
    let worker = tokio::spawn(async move {
        crate::wake_outbox::run(ctx, &redis_url(), NonZeroUsize::new(2).unwrap()).await
    });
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
        tokio::time::timeout(Duration::from_millis(100), pushes.recv())
            .await
            .is_err(),
        "live device must not get APNs on the control send"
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
    // A replay cannot be a prerequisite for waking the offline recipient.
    let attempt = tokio::time::timeout(Duration::from_secs(2), pushes.recv()).await;
    proxy.recover();
    assert!(send().await.unwrap().success);
    let after_retry = mailbox_lengths(&mut conn, &mailboxes).await;
    assert!(send().await.unwrap().success);
    let extra = tokio::time::timeout(Duration::from_millis(150), pushes.recv()).await;
    worker.abort();
    let _ = worker.await;
    del(&mut conn, &[stream_key]).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
    del(&mut conn, &[window, key.as_str().into()]).await;
    del(&mut conn, &delivery_tag_keys(&tag)).await;

    assert_eq!(after_commit, [1, 1, 1], "Redis committed before replying");
    assert_eq!(
        after_retry, after_commit,
        "recovering the wake must not re-append the message"
    );
    assert!(
        attempt.ok().flatten().as_deref() == Some(offline_token.as_str()),
        "the offline device was not woken independently of the RPC retry"
    );
    assert!(
        extra.is_err(),
        "no wake for the live device, and a second retry must not push again"
    );
}

#[tokio::test]
#[serial]
async fn wake_reader_resumes_a_pending_job_after_losing_the_read_reply() {
    use crate::wake_outbox::{GROUP, ensure_group, read_one};
    let Some(mut h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let mut pushes = record_blind_pushes(&mut h, STAND_CAPACITY);
    let token = install_silent_token(&h, recipient, Some(&targets[0])).await;
    let sender = uuid::Uuid::new_v4();
    let sender_device = random_device();
    let env = direct_envelope(&sender, &recipient, vec![7], None);
    let key = dedup_key(&env, sender, recipient);
    let ctx = h.ctx.notification_context.clone().unwrap();
    let stream = ctx.wake_outbox.as_ref().unwrap().stream();
    let mut conn = h.ctx.redis_conn.clone();
    ensure_group(stream, &mut conn).await.unwrap();
    assert!(
        unary_send(&h, sender, &sender_device, env)
            .await
            .unwrap()
            .success
    );
    assert_eq!(mailbox_lengths(&mut conn, &[stream.into()]).await, [1]);
    assert!(
        pushes.try_recv().is_err(),
        "queued wake must not also go inline"
    );

    let proxy = FaultyRedis::start(&redis_url()).await;
    let mut proxied = construct_redis::connect_manager(&proxy.url).await.unwrap();
    proxy.hold_replies();
    let reading = read_one(stream, &mut proxied, "messaging:1", false);
    tokio::pin!(reading);
    tokio::select! {
        reply = &mut reading => panic!("the XREADGROUP answer wasn't held: {reply:?}"),
        () = async {
            loop {
                let pending: redis::streams::StreamPendingReply = redis::cmd("XPENDING")
                    .arg(stream).arg(GROUP).query_async(&mut conn).await.unwrap();
                if pending.count() == 1 { break }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
    }
    proxy.drop_held_replies();
    assert!(reading.await.is_err());

    let runner = ctx.clone();
    let worker = tokio::spawn(async move {
        crate::wake_outbox::run(runner, &redis_url(), NonZeroUsize::new(2).unwrap()).await
    });
    let delivered = tokio::time::timeout(Duration::from_secs(2), pushes.recv()).await;
    wait_until_wake_drained(&mut conn, stream).await;
    let pending: redis::streams::StreamPendingReply = redis::cmd("XPENDING")
        .arg(stream)
        .arg(GROUP)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        pending.count(),
        0,
        "successful wake must leave no PEL entry"
    );
    assert!(
        pushes.try_recv().is_err(),
        "one job must not call APNs twice"
    );
    worker.abort();
    let _ = worker.await;
    del(&mut conn, &[stream.into(), key.as_str().into()]).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
    assert!(
        delivered.ok().flatten().as_deref() == Some(token.as_str()),
        "the pending job must reach APNs"
    );
}

#[tokio::test]
#[serial]
async fn wake_requires_a_commit_and_rechecks_the_target_after_it_connects() {
    let Some(mut h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let target = &targets[0];
    let mut pushes = record_blind_pushes(&mut h, STAND_CAPACITY);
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
    let ctx = h.ctx.notification_context.clone().unwrap();
    let stream = ctx.wake_outbox.as_ref().unwrap().stream();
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
    assert_eq!(
        unary_send(&h, sender, &sender_device, env.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Internal
    );
    assert_eq!(
        mailbox_lengths(&mut conn, &[stream.into()]).await,
        [0],
        "a send with no XADD must not create a wake"
    );
    del(&mut conn, &blocked).await;
    assert!(
        unary_send(&h, sender, &sender_device, env)
            .await
            .unwrap()
            .success
    );
    assert_eq!(mailbox_lengths(&mut conn, &[stream.into()]).await, [1]);

    // The target went live after the commit. The other active (offline) device was not a target.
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
    let runner = ctx.clone();
    let worker = tokio::spawn(async move {
        crate::wake_outbox::run(runner, &redis_url(), NonZeroUsize::MIN).await
    });
    wait_until_wake_drained(&mut conn, stream).await;
    worker.abort();
    let _ = worker.await;
    del(&mut conn, &[stream.into(), key.as_str().into()]).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
    assert!(
        pushes.try_recv().is_err(),
        "neither the now-live target nor an unrelated sibling should be pushed"
    );
}

#[tokio::test]
#[serial]
async fn wake_reader_retries_refused_or_ambiguous_ack_without_repeating_apns() {
    use crate::wake_outbox::GROUP;
    let Some(mut h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let mut pushes = record_blind_pushes(&mut h, STAND_CAPACITY);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let ctx = Arc::get_mut(&mut h.ctx).unwrap();
    Arc::get_mut(ctx.notification_context.as_mut().unwrap())
        .unwrap()
        .apns_probe
        .as_mut()
        .unwrap()
        .gate = Some(gate.clone());
    let token = install_silent_token(&h, recipient, Some(&targets[0])).await;
    let ctx = h.ctx.notification_context.clone().unwrap();
    let stream = ctx.wake_outbox.as_ref().unwrap().stream();
    let proxy = FaultyRedis::start(&redis_url()).await;
    let proxy_url = proxy.url.clone();
    let runner = ctx.clone();
    let worker = tokio::spawn(async move {
        crate::wake_outbox::run(runner, &proxy_url, NonZeroUsize::MIN).await
    });
    let sender = uuid::Uuid::new_v4();
    let device = random_device();
    let mut cleanup = vec![stream.into()];
    let mut conn = h.ctx.redis_conn.clone();

    for ordinal in 0..3 {
        let env = direct_envelope(&sender, &recipient, vec![ordinal], None);
        cleanup.push(dedup_key(&env, sender, recipient).as_str().into());
        assert!(unary_send(&h, sender, &device, env).await.unwrap().success);
        let observed = tokio::time::timeout(Duration::from_secs(3), pushes.recv()).await;
        assert!(
            observed.ok().flatten().as_deref() == Some(token.as_str()),
            "attempt {ordinal} must reach APNs"
        );
        match ordinal {
            0 => {
                // The worker is blocked in the fake APNs response: its next command
                // naming this stream is ACK, not XREADGROUP or a presence read.
                proxy.fail_commands_naming(stream);
                gate.add_permits(1);
                tokio::time::timeout(Duration::from_secs(2), proxy.wait_for_rejection())
                    .await
                    .expect("Redis must refuse the ACK before executing it");
                let pending: redis::streams::StreamPendingReply = redis::cmd("XPENDING")
                    .arg(stream)
                    .arg(GROUP)
                    .query_async(&mut conn)
                    .await
                    .unwrap();
                assert_eq!(pending.count(), 1);
                proxy.recover();
                wait_until_wake_drained(&mut conn, stream).await;
            }
            1 => {
                // The ACK now executes, but its actual reply never reaches the worker.
                proxy.hold_replies();
                gate.add_permits(1);
                wait_until_wake_drained(&mut conn, stream).await;
                proxy.drop_held_replies();
                // The third send proves the reader moved on after the completed ACK.
            }
            _ => {
                gate.add_permits(1);
                wait_until_wake_drained(&mut conn, stream).await;
            }
        }
        assert!(
            pushes.try_recv().is_err(),
            "an ACK retry must never call APNs a second time"
        );
    }
    worker.abort();
    let _ = worker.await;
    del(&mut conn, &cleanup).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
}

#[tokio::test]
#[serial]
async fn a_slow_apns_response_does_not_hold_up_an_unrelated_recipient() {
    let Some(mut h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let mut pushes = record_blind_pushes(&mut h, STAND_CAPACITY);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let ctx = Arc::get_mut(&mut h.ctx).unwrap();
    let notifications = Arc::get_mut(ctx.notification_context.as_mut().unwrap()).unwrap();
    notifications.apns_probe.as_mut().unwrap().gate = Some(gate.clone());
    let stream = notifications
        .wake_outbox
        .as_ref()
        .unwrap()
        .stream()
        .to_owned();
    let mut routes = Vec::new();
    for _ in 0..2 {
        let (recipient, devices) =
            account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
        let token = install_silent_token(&h, recipient, Some(&devices[0])).await;
        routes.push((recipient, devices, token));
    }
    let runner = h.ctx.notification_context.clone().unwrap();
    let worker = tokio::spawn(async move {
        crate::wake_outbox::run(runner, &redis_url(), NonZeroUsize::new(2).unwrap()).await
    });
    let sender = uuid::Uuid::new_v4();
    let device = random_device();
    let (first, second) = (&routes[0], &routes[1]);
    let mut cleanup = vec![stream.clone()];
    for (recipient, _, _) in [first, second] {
        let env = direct_envelope(&sender, recipient, vec![1], None);
        cleanup.push(dedup_key(&env, sender, *recipient).as_str().into());
        assert!(unary_send(&h, sender, &device, env).await.unwrap().success);
        if *recipient == first.0 {
            let push = tokio::time::timeout(Duration::from_secs(2), pushes.recv()).await;
            assert!(
                push.ok().flatten().as_deref() == Some(first.2.as_str()),
                "the first recipient must enter APNs and wait for its response"
            );
        }
    }
    // Do not open the first call's response gate until the independent wake had a chance to start.
    let second_started = tokio::time::timeout(Duration::from_secs(1), pushes.recv()).await;
    gate.add_permits(2);
    let mut conn = h.ctx.redis_conn.clone();
    wait_until_wake_drained(&mut conn, &stream).await;
    worker.abort();
    let _ = worker.await;
    for (recipient, devices, _) in routes.iter() {
        assert_eq!(
            mailbox_lengths(&mut conn, &mailbox_keys(*recipient, devices)).await,
            [1, 1, 1]
        );
        forget_account(&h, *recipient, devices).await;
    }
    del(&mut conn, &cleanup).await;
    cleanup_sender(&mut conn, &sender).await;
    assert!(
        second_started.ok().flatten().as_deref() == Some(second.2.as_str()),
        "a slow APNs response blocked a different recipient"
    );
    assert!(
        pushes.try_recv().is_err(),
        "queue must not duplicate either wake"
    );
}

#[tokio::test]
#[serial]
async fn full_wake_queue_preserves_pending_work_and_falls_back_to_inline() {
    let Some(mut h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let recipient: uuid::Uuid =
        sqlx::query_scalar("INSERT INTO users (id) VALUES (gen_random_uuid()) RETURNING id")
            .fetch_one(&*h.ctx.db_pool)
            .await
            .unwrap();
    let mut pushes = record_blind_pushes(&mut h, NonZeroUsize::MIN);
    let token = install_silent_token(&h, recipient, None).await;
    let sender = uuid::Uuid::new_v4();
    let device = random_device();
    let ctx = h.ctx.notification_context.clone().unwrap();
    let stream = ctx.wake_outbox.as_ref().unwrap().stream();
    let mut conn = h.ctx.redis_conn.clone();
    let mut keys = vec![stream.into()];
    for message in [vec![1], vec![2]] {
        let env = direct_envelope(&sender, &recipient, message, None);
        keys.push(dedup_key(&env, sender, recipient).as_str().into());
        assert!(unary_send(&h, sender, &device, env).await.unwrap().success);
        assert_eq!(mailbox_lengths(&mut conn, &[stream.into()]).await, [1]);
    }
    let fallback = tokio::time::timeout(Duration::from_secs(2), pushes.recv()).await;
    assert!(
        fallback.ok().flatten().as_deref() == Some(token.as_str()),
        "the second send fell back to inline wake without making room by deleting the first"
    );
    assert_eq!(stream_len(&mut conn, &recipient).await, 2);
    let runner = ctx.clone();
    let worker = tokio::spawn(async move {
        crate::wake_outbox::run(runner, &redis_url(), NonZeroUsize::MIN).await
    });
    let queued = tokio::time::timeout(Duration::from_secs(2), pushes.recv()).await;
    wait_until_wake_drained(&mut conn, stream).await;
    assert!(
        queued.ok().flatten().as_deref() == Some(token.as_str()),
        "a legacy-only job still reaches the unaddressed APNs token"
    );
    worker.abort();
    let _ = worker.await;
    del(&mut conn, &keys).await;
    forget_account(&h, recipient, &[]).await;
    cleanup_sender(&mut conn, &sender).await;
}

async fn wait_until_wake_drained(conn: &mut redis::aio::ConnectionManager, stream: &str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while mailbox_lengths(conn, &[stream.into()]).await != [0] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the wake reader must acknowledge and remove the job");
}

fn record_blind_pushes(
    h: &mut TestHarness,
    capacity: NonZeroUsize,
) -> mpsc::UnboundedReceiver<String> {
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
        wake_outbox: Some(construct_queue::WakeOutbox::new(
            &format!("lab:wake-{}", uuid::Uuid::new_v4()),
            capacity,
        )),
        apns_probe: Some(ApnsProbe {
            recorder,
            gate: None,
            delay: Duration::ZERO,
            slow_token: None,
        }),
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
