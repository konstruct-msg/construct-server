//! Sends when the account mailbox is not written (`MSG_MAILBOX_USER_WRITE=0`): the devices' own
//! mailboxes are the only ones, so what the directory says decides whether a message has a place.
use super::*;
use construct_server_shared::shared::proto::services::v1::{
    SendSealedMessageRequest, messaging_service_server::MessagingService,
};

/// The harness with the account mailbox on or off, and optionally a directory that cannot be read.
async fn harness(account_mailbox: bool, directory: bool) -> Option<TestHarness> {
    let mut h = build_harness(StealthTokenPolicy::Warn).await?;
    let ctx = Arc::get_mut(&mut h.ctx).expect("sole owner of the context");
    let mut config = (*ctx.config).clone();
    config.messaging.mailbox_user_write = account_mailbox;
    ctx.queue = Arc::new(Mutex::new(
        MessageQueue::new(config.queue_config())
            .await
            .expect("queue"),
    ));
    ctx.config = Arc::new(config);
    if !directory {
        ctx.db_pool = Arc::new(
            sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_millis(300))
                .connect_lazy("postgres://nobody@127.0.0.1:1/none")
                .expect("a pool that connects to nothing"),
        );
    }
    Some(h)
}

async fn send(h: &TestHarness, sealed: &core_proto::SealedSenderEnvelope) -> tonic::Code {
    let mut request = tonic::Request::new(SendSealedMessageRequest {
        sealed_sender: Some(sealed.clone()),
        ..Default::default()
    });
    let ip = format!("2001:db8:{:x}::1", rand::random::<u16>());
    request
        .metadata_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    crate::grpc::MessagingGrpcService {
        context: h.ctx.clone(),
    }
    .send_sealed_message(request)
    .await
    .map_or_else(|status| status.code(), |_| tonic::Code::Ok)
}

async fn copies(h: &TestHarness, mailbox: String) -> i64 {
    redis::cmd("XLEN")
        .arg(format!("delivery:offline:{mailbox}"))
        .query_async(&mut h.ctx.redis_conn.clone())
        .await
        .expect("mailbox length")
}

/// The copy goes to the device it names and nowhere else, whichever way the account is addressed.
/// Mutation: write the user stream regardless of the flag.
#[tokio::test]
#[serial]
async fn m1_without_the_account_mailbox_the_named_device_gets_the_only_copy() {
    let Some(h) = harness(false, true).await else {
        return;
    };
    let (user, devices, address) = account_addressed_by_key(&h).await;
    let mut codes = Vec::new();
    for to in [&address, &user.to_string()] {
        codes.push(send(&h, &sealed_to_device(to, &devices[0])).await);
    }
    let stored = (
        copies(&h, user.to_string()).await,
        copies(&h, format!("{user}:{}", devices[0])).await,
        copies(&h, format!("{user}:{}", devices[1])).await,
    );
    forget_account(&h, user, &devices).await;
    assert_eq!(codes, [tonic::Code::Ok; 2]);
    assert_eq!(stored, (0, 2, 0), "(account, named device, sibling)");
}

/// A key whose account has no active device is answered as a key without an account. An error would
/// tell a holder of the key alone which keys have accounts. Mutation: drop `no_mailbox_for_key`.
#[tokio::test]
#[serial]
async fn m2_a_key_with_no_active_device_is_answered_as_an_unknown_key() {
    let Some(h) = harness(false, true).await else {
        return;
    };
    let (user, devices, address) = account_addressed_by_key(&h).await;
    sqlx::query("UPDATE devices SET is_active = FALSE WHERE user_id = $1")
        .bind(user)
        .execute(&*h.ctx.db_pool)
        .await
        .expect("sign the devices out");
    let unknown = format!("ed25519:{}", hex::encode(random_bytes32()));
    let known = answer(&h, &sealed_to_device(&address, &devices[0])).await;
    let absent = answer(&h, &sealed_to_device(&unknown, &devices[0])).await;
    forget_account(&h, user, &devices).await;
    assert_eq!(known, absent);
}

/// The directory cannot be read. That says nothing about the message, so the phone is told to send
/// it again: CANCELLED queues it, INTERNAL would fail it for good (construct-rules
/// `send_failure::after`). While the account mailbox is written, a send to an account id still
/// lands there. Mutations: drop `.context(MailboxUnavailable)` from either read; return an empty
/// list on a failed read whatever the flag says.
#[tokio::test]
#[serial]
async fn m3_an_unreadable_directory_queues_the_send() {
    for account_mailbox in [false, true] {
        let Some(h) = harness(account_mailbox, false).await else {
            return;
        };
        let user = uuid::Uuid::new_v4();
        let by_id = send(
            &h,
            &build_sealed_envelope(&user, &random_bytes32(), None, None),
        )
        .await;
        let key = format!("ed25519:{}", hex::encode(random_bytes32()));
        let by_key = send(&h, &build_sealed_envelope_to(&key, &random_bytes32())).await;
        let stored = copies(&h, user.to_string()).await;
        del(
            &mut h.ctx.redis_conn.clone(),
            &[format!("delivery:offline:{user}")],
        )
        .await;
        assert_eq!(by_key, tonic::Code::Cancelled, "{account_mailbox}");
        let expected = if account_mailbox {
            (tonic::Code::Ok, 1)
        } else {
            (tonic::Code::Cancelled, 0)
        };
        assert_eq!((by_id, stored), expected, "{account_mailbox}");
    }
}

/// An identified send and a KEY_SYNC name no device: each active device gets a copy of its own.
/// Mutation: write only the first device.
#[tokio::test]
#[serial]
async fn m4_a_send_that_names_no_device_reaches_every_device() {
    let Some(h) = harness(false, true).await else {
        return;
    };
    let (user, devices, _) = account_addressed_by_key(&h).await;
    let (sender, device) = (uuid::Uuid::new_v4(), random_device());
    let sent = unary_send(
        &h,
        sender,
        &device,
        direct_envelope(&sender, &user, vec![1], None),
    )
    .await;
    let mut request = tonic::Request::new(
        construct_server_shared::shared::proto::services::v1::RequestKeySyncRequest {
            recipient_user_id: user.to_string(),
        },
    );
    let (token, _, _) = h
        .ctx
        .auth_manager
        .create_token_for_device(&sender, Some(&device))
        .expect("token");
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let synced = crate::grpc::MessagingGrpcService {
        context: h.ctx.clone(),
    }
    .request_key_sync(request)
    .await;
    let stored = (
        copies(&h, user.to_string()).await,
        copies(&h, format!("{user}:{}", devices[0])).await,
        copies(&h, format!("{user}:{}", devices[1])).await,
    );
    forget_account(&h, user, &devices).await;
    cleanup_sender(&mut h.ctx.redis_conn.clone(), &sender).await;
    assert!(sent.expect("sent").success);
    synced.expect("key sync");
    assert_eq!(stored, (0, 2, 2), "(account, first, second)");
}

/// Redis takes the copy of one device and refuses the other's. Answering "sent" would leave that
/// device without the message and nobody would know; CANCELLED makes the phone send again.
/// Mutation: accept the send when any device took it.
#[tokio::test]
#[serial]
async fn m5_a_send_one_device_did_not_get_is_queued_and_the_retry_reaches_it() {
    let Some(h) = harness(false, true).await else {
        return;
    };
    let (user, devices, _) = account_addressed_by_key(&h).await;
    let (sender, device) = (uuid::Uuid::new_v4(), random_device());
    let mut conn = h.ctx.redis_conn.clone();
    let refusing = format!("delivery:offline:{user}:{}", devices[1]);
    // XADD on a string is refused; the other device's XADD in the same pipeline is not.
    let _: () = redis::cmd("SET")
        .arg(&refusing)
        .arg("not a stream")
        .query_async(&mut conn)
        .await
        .expect("block one mailbox");
    let envelope = direct_envelope(&sender, &user, vec![1], None);
    let during = unary_send(&h, sender, &device, envelope.clone()).await;
    del(&mut conn, &[refusing]).await;
    let after = unary_send(&h, sender, &device, envelope).await;
    let second = copies(&h, format!("{user}:{}", devices[1])).await;
    forget_account(&h, user, &devices).await;
    cleanup_sender(&mut conn, &sender).await;
    assert_eq!(
        during.expect_err("one device has no copy").code(),
        tonic::Code::Cancelled
    );
    assert!(after.expect("the retry").success);
    assert_eq!(second, 1);
}
