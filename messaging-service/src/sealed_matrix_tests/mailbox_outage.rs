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

        let tag = hex::encode(Sha256::digest(tag));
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
                format!("sealed:exact:{tag}"),
                format!("sealed:seen:{tag}"),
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
