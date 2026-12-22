//! What a sender is told when Redis does not take its message (vault todo 390). The status is
//! the contract with clients: construct-core `rules/src/send_failure.rs` queues CANCELLED and
//! fails INTERNAL.
use super::*;

async fn sealed_send(
    h: &TestHarness,
    ip: &str,
    sealed: &core_proto::SealedSenderEnvelope,
) -> Result<(), tonic::Status> {
    use construct_server_shared::shared::proto::services::v1::{
        SendSealedMessageRequest, messaging_service_server::MessagingService,
    };
    let mut request = tonic::Request::new(SendSealedMessageRequest {
        sealed_sender: Some(sealed.clone()),
        ..Default::default()
    });
    request
        .metadata_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    crate::grpc::MessagingGrpcService {
        context: h.ctx.clone(),
    }
    .send_sealed_message(request)
    .await
    .map(|response| assert!(response.into_inner().success))
}

/// Redis stops answering, then comes back. Both doors, through the real handlers: CANCELLED
/// while it is silent, and the same bytes are delivered by the retry the client makes of it.
#[tokio::test]
#[serial]
async fn r1_a_silent_redis_queues_the_send_and_the_retry_delivers() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &redis_url()).await else {
        return;
    };
    let mut conn = h.ctx.redis_conn.clone();
    for sealed in [true, false] {
        let (recipient, sender) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let device = random_device();
        let (ip, window) = fresh_address();
        let tag = random_bytes32();
        let sealed_envelope = build_sealed_envelope(&recipient, &tag, None, None);
        let direct = direct_envelope(&sender, &recipient, vec![1], None);
        let send = async || {
            if sealed {
                sealed_send(&h, &ip, &sealed_envelope).await
            } else {
                unary_send(&h, sender, &device, direct.clone())
                    .await
                    .map(|response| assert!(response.success))
            }
        };

        proxy.stall_everything();
        let during = send().await;
        proxy.recover();
        let after = send().await;
        let copies = stream_len(&mut conn, &recipient).await;

        let Some(core_proto::envelope::MessageIdType::MessageId(id)) = &direct.message_id_type
        else {
            panic!("the fixture names its message");
        };
        let dedup = construct_queue::MessageDedupKey::new(
            &sender.to_string(),
            &recipient.to_string(),
            None,
            id,
        );
        del(
            &mut conn,
            &[
                format!("delivery:offline:{recipient}"),
                sealed_marker(&recipient.to_string(), "", &tag),
                dedup.as_str().into(),
                window,
            ],
        )
        .await;
        cleanup_sender(&mut conn, &sender).await;

        let refused = during.expect_err("Redis did not answer");
        assert_eq!(refused.code(), tonic::Code::Cancelled, "sealed={sealed}");
        assert!(after.is_ok(), "sealed={sealed}: {after:?}");
        // One, or two: the first write may have landed after its caller gave up.
        assert!((1..=2).contains(&copies), "sealed={sealed}: {copies}");
    }
}

/// Redis answers, and refuses the write — as it does while loading or out of memory.
#[tokio::test]
#[serial]
async fn r2_a_write_redis_refuses_queues_the_send() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let mut conn = h.ctx.redis_conn.clone();
    let recipient = uuid::Uuid::new_v4();
    let (ip, window) = fresh_address();
    let mailbox = format!("delivery:offline:{recipient}");
    let _: () = redis::cmd("SET")
        .arg(&mailbox)
        .arg("not a stream")
        .query_async(&mut conn)
        .await
        .unwrap();
    let sealed = build_sealed_envelope(&recipient, &random_bytes32(), None, None);
    let refused = sealed_send(&h, &ip, &sealed).await;
    del(&mut conn, &[mailbox, window]).await;
    assert_eq!(
        refused.expect_err("the write was refused").code(),
        tonic::Code::Cancelled
    );
}

/// What each call that needs a token answers, through the real handlers.
async fn answers(
    h: &TestHarness,
    user: uuid::Uuid,
    token: Option<&str>,
) -> Vec<(&'static str, Result<(), tonic::Code>)> {
    use construct_server_shared::shared::proto::services::v1::{
        EditMessageRequest, GetIntakeStateRequest, GetPendingMessagesRequest,
        PublishIntakeTagsRequest, RequestKeySyncRequest, SendMessageRequest,
        messaging_service_server::MessagingService,
    };
    fn with<T>(body: T, token: Option<&str>) -> tonic::Request<T> {
        let mut request = tonic::Request::new(body);
        if let Some(token) = token {
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
        }
        request
    }
    fn code<T>(answer: Result<T, tonic::Status>) -> Result<(), tonic::Code> {
        answer.map(|_| ()).map_err(|status| status.code())
    }
    let service = crate::grpc::MessagingGrpcService {
        context: h.ctx.clone(),
    };
    let recipient = uuid::Uuid::new_v4();
    let direct = SendMessageRequest {
        message: Some(direct_envelope(&user, &recipient, vec![1], None)),
        ..Default::default()
    };
    let sealed = SendMessageRequest {
        message: Some(core_proto::Envelope {
            sealed_sender: Some(build_sealed_envelope(
                &recipient,
                &random_bytes32(),
                None,
                None,
            )),
            ..Default::default()
        }),
        ..Default::default()
    };
    let key_sync = RequestKeySyncRequest {
        recipient_user_id: recipient.to_string(),
    };
    let answers = vec![
        (
            "SendMessage",
            code(service.send_message(with(direct, token)).await),
        ),
        (
            "SendMessage, sealed",
            code(service.send_message(with(sealed, token)).await),
        ),
        (
            "GetPendingMessages",
            code(
                service
                    .get_pending_messages(with(GetPendingMessagesRequest::default(), token))
                    .await,
            ),
        ),
        (
            "PublishIntakeTags",
            code(
                service
                    .publish_intake_tags(with(PublishIntakeTagsRequest::default(), token))
                    .await,
            ),
        ),
        (
            "GetIntakeState",
            code(
                service
                    .get_intake_state(with(GetIntakeStateRequest::default(), token))
                    .await,
            ),
        ),
        (
            "EditMessage",
            code(
                service
                    .edit_message(with(EditMessageRequest::default(), token))
                    .await,
            ),
        ),
        (
            "RequestKeySync",
            code(service.request_key_sync(with(key_sync, token)).await),
        ),
    ];
    let mut conn = h.ctx.redis_conn.clone();
    if answers[0].1.is_ok() {
        del(&mut conn, &[format!("delivery:offline:{recipient}")]).await;
        cleanup_sender(&mut conn, &user).await;
    }
    answers
}

/// A blocklist that cannot be read says nothing about the token: CANCELLED, on which a client
/// queues the message and keeps its sign-in. UNAUTHENTICATED stays what it was, the answer to a
/// token that is worth nothing, or to none.
#[tokio::test]
#[serial]
async fn r3_an_unreadable_blocklist_is_not_a_refused_token() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &redis_url(), &proxy.url).await else {
        return;
    };
    let user = uuid::Uuid::new_v4();
    let device = random_device();
    let token = |device: &str| {
        h.ctx
            .auth_manager
            .create_token_for_device(&user, Some(device))
            .expect("token")
            .0
    };
    let good = token(&device);
    let all = |answers: Vec<(&'static str, Result<(), tonic::Code>)>, expected: tonic::Code| {
        for (rpc, answer) in answers {
            assert_eq!(answer, Err(expected), "{rpc}");
        }
    };

    for (rpc, answer) in answers(&h, user, Some(&good)).await {
        assert!(
            !matches!(
                answer,
                Err(tonic::Code::Cancelled | tonic::Code::Unauthenticated)
            ),
            "before the fault {rpc} got past the token: {answer:?}"
        );
    }
    for marker in ["invalidated_token:", "revoked_device:"] {
        proxy.fail_commands_naming(marker);
        let during = answers(&h, user, Some(&good)).await;
        let without = answers(&h, user, None).await;
        proxy.recover();
        all(during, tonic::Code::Cancelled);
        all(without, tonic::Code::Unauthenticated);
    }

    let removed = random_device();
    let (logged_out, jti, _) = h
        .ctx
        .auth_manager
        .create_token_for_device(&user, Some(&device))
        .expect("token");
    let mut conn = h.ctx.redis_conn.clone();
    let markers = [
        construct_queue::revoked_device_key(&removed),
        construct_queue::invalidated_token_key(&jti),
    ];
    for marker in &markers {
        let _: () = redis::cmd("SET")
            .arg(&[marker, "1", "EX", "60"])
            .query_async(&mut conn)
            .await
            .expect("mark");
    }
    let of_removed = answers(&h, user, Some(&token(&removed))).await;
    let of_logged_out = answers(&h, user, Some(&logged_out)).await;
    del(&mut conn, &markers).await;
    all(of_removed, tonic::Code::Unauthenticated);
    all(of_logged_out, tonic::Code::Unauthenticated);
}

/// The whole of Redis stops answering: the send stops at the token check, before the mailbox that
/// `r1` silences, and the retry the client makes is delivered.
#[tokio::test]
#[serial]
async fn r4_a_send_while_the_token_check_hangs_is_queued_and_the_retry_delivers() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &redis_url(), &proxy.url).await else {
        return;
    };
    let mut conn = h.ctx.redis_conn.clone();
    let (sender, recipient) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let device = random_device();
    let envelope = direct_envelope(&sender, &recipient, vec![1], None);

    proxy.stall_everything();
    let during = unary_send(&h, sender, &device, envelope.clone()).await;
    proxy.recover();
    let held = stream_len(&mut conn, &recipient).await;
    let after = unary_send(&h, sender, &device, envelope).await;
    let copies = stream_len(&mut conn, &recipient).await;
    del(&mut conn, &[format!("delivery:offline:{recipient}")]).await;
    cleanup_sender(&mut conn, &sender).await;

    assert_eq!(
        during.expect_err("Redis did not answer").code(),
        tonic::Code::Cancelled
    );
    assert_eq!(held, 0, "a send that was not let through wrote nothing");
    assert!(after.is_ok(), "{after:?}");
    assert_eq!(copies, 1);
}

/// Redis is gone: connections are refused, not left silent. Phones 390, 2026-12-22: every command
/// waited out the reconnect backoff of about 7.5 s, a sealed send runs several, and CANCELLED came
/// after 36 s to an iPhone that gives up at 21 s and had already blamed the route. The answer has to
/// come while someone is still listening for it.
#[tokio::test]
#[serial]
async fn r5_a_stopped_redis_is_answered_while_the_phone_still_waits() {
    const ANSWERED_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &proxy.url).await else {
        return;
    };
    let mut conn = try_redis().await.expect("the Redis behind the proxy");
    for sealed in [true, false] {
        let (recipient, sender) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let device = random_device();
        let (ip, window) = fresh_address();
        let tag = random_bytes32();
        let sealed_envelope = build_sealed_envelope(&recipient, &tag, None, None);
        let direct = direct_envelope(&sender, &recipient, vec![1], None);
        let send = async || {
            if sealed {
                sealed_send(&h, &ip, &sealed_envelope).await
            } else {
                unary_send(&h, sender, &device, direct.clone())
                    .await
                    .map(|response| assert!(response.success))
            }
        };

        proxy.stop();
        let asked = std::time::Instant::now();
        let during = send().await;
        let answered = asked.elapsed();
        proxy.recover();
        // The phone's first retry is 5 s away; the connection has to be back well before it.
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        let after = send().await;
        let copies = stream_len(&mut conn, &recipient).await;

        let Some(core_proto::envelope::MessageIdType::MessageId(id)) = &direct.message_id_type
        else {
            panic!("the fixture names its message");
        };
        let dedup = construct_queue::MessageDedupKey::new(
            &sender.to_string(),
            &recipient.to_string(),
            None,
            id,
        );
        del(
            &mut conn,
            &[
                format!("delivery:offline:{recipient}"),
                sealed_marker(&recipient.to_string(), "", &tag),
                dedup.as_str().into(),
                window,
            ],
        )
        .await;
        cleanup_sender(&mut conn, &sender).await;

        let refused = during.expect_err("Redis is stopped");
        assert_eq!(refused.code(), tonic::Code::Cancelled, "sealed={sealed}");
        assert!(
            answered < ANSWERED_WITHIN,
            "sealed={sealed}: answered after {answered:?}"
        );
        assert!(after.is_ok(), "sealed={sealed}: {after:?}");
        assert_eq!(
            copies, 1,
            "sealed={sealed}: nothing was written while it was gone"
        );
    }
}

/// A lost clock reply must not send a locally stamped copy. A retry can still deliver.
#[tokio::test]
#[serial]
async fn r6_no_shared_order_position_queues_the_send_without_writing() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &proxy.url).await else {
        return;
    };
    let recipient = uuid::Uuid::new_v4();
    let tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &tag, None, None);
    let (ip, window) = fresh_address();
    let mut conn = h.ctx.redis_conn.clone();
    proxy.fail_commands_naming("msg:order:us");
    let refused = sealed_send(&h, &ip, &sealed).await.unwrap_err();
    proxy.recover();
    assert_eq!(refused.code(), tonic::Code::Cancelled);
    assert_eq!(stream_len(&mut conn, &recipient).await, 0);
    sealed_send(&h, &ip, &sealed).await.unwrap();
    assert_eq!(stream_len(&mut conn, &recipient).await, 1);
    del(
        &mut conn,
        &[
            format!("delivery:offline:{recipient}"),
            sealed_marker(&recipient.to_string(), "", &tag),
            window,
        ],
    )
    .await;
}
