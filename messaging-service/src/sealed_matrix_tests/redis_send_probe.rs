//! Real send handlers with Redis faults at the mailbox boundary, after admission.
use super::*;
use construct_server_shared::shared::proto::services::v1::{
    self as proto, messaging_service_server::MessagingService,
};

mod wake_after_retry;

async fn mailbox_lengths(conn: &mut redis::aio::ConnectionManager, keys: &[String]) -> Vec<u64> {
    let mut pipe = redis::pipe();
    for key in keys {
        pipe.cmd("XLEN").arg(key);
    }
    pipe.query_async(conn).await.unwrap()
}

#[tokio::test]
#[serial]
async fn identified_send_retry_after_lost_reply_does_not_append_again() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &redis_url()).await else {
        return;
    };
    let sender = uuid::Uuid::new_v4();
    let device = random_device();
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let direct = direct_envelope(&sender, &recipient, vec![1, 0, 5], None);
    let key = dedup_key(&direct, sender, recipient);
    let mailboxes = mailbox_keys(recipient, &targets);
    let mut conn = h.ctx.redis_conn.clone();

    // On a cold Redis, EVALSHA first receives NOSCRIPT. Warm the cache through
    // production code so the reply we hold is the write's, not that lookup's.
    let warmup = direct_envelope(&sender, &recipient, vec![7], None);
    let warmup_key = dedup_key(&warmup, sender, recipient);
    assert!(
        unary_send(&h, sender, &device, warmup)
            .await
            .unwrap()
            .success
    );
    del(&mut conn, &mailboxes).await;
    del(&mut conn, &[warmup_key.as_str().into()]).await;

    // Auth/dedup/abuse are on another connection. Redis executes the write, but
    // the sender's RPC does not read the outcome of that write.
    proxy.hold_replies();
    let first = unary_send(&h, sender, &device, direct.clone())
        .await
        .unwrap_err();
    assert_eq!(
        first.code(),
        tonic::Code::Internal,
        "status mapping is unchanged"
    );
    let before = mailbox_lengths(&mut conn, &mailboxes).await;
    let committed = construct_queue::is_message_duplicate(&mut conn, &key)
        .await
        .unwrap();
    proxy.recover();
    assert!(
        unary_send(&h, sender, &device, direct)
            .await
            .unwrap()
            .success
    );
    let after = mailbox_lengths(&mut conn, &mailboxes).await;
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
    del(&mut conn, &[key.as_str().into()]).await;

    assert_eq!(
        before,
        [1, 1, 1],
        "the first write landed despite the timeout"
    );
    assert_eq!(after, before, "retry duplicated the committed send");
    assert!(
        committed,
        "Redis must have marked the write before replying"
    );
}

#[tokio::test]
#[serial]
async fn identified_send_retry_fills_only_missing_mailboxes() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let sender = uuid::Uuid::new_v4();
    let device = random_device();
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let mailboxes = mailbox_keys(recipient, &targets);
    let mut conn = h.ctx.redis_conn.clone();

    for partially_written in [false, true] {
        let direct = direct_envelope(&sender, &recipient, vec![1, 0, 5], None);
        let key = dedup_key(&direct, sender, recipient);
        let blocked = &mailboxes[..if partially_written { 2 } else { 3 }];
        for stream in blocked {
            let _: () = redis::cmd("SET")
                .arg(stream)
                .arg("not a stream")
                .query_async(&mut conn)
                .await
                .unwrap();
        }
        let refused = unary_send(&h, sender, &device, direct.clone())
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Internal);
        assert!(
            !construct_queue::is_message_duplicate(&mut conn, &key)
                .await
                .unwrap(),
            "no commit marker when the required user copy could not land"
        );
        if partially_written {
            assert_eq!(mailbox_lengths(&mut conn, &mailboxes[2..]).await, [1]);
        }
        del(&mut conn, blocked).await;
        assert!(
            unary_send(&h, sender, &device, direct)
                .await
                .unwrap()
                .success
        );
        let after = mailbox_lengths(&mut conn, &mailboxes).await;
        del(&mut conn, &mailboxes).await;
        del(&mut conn, &[key.as_str().into()]).await;
        assert_eq!(
            after,
            [1, 1, 1],
            "partial={partially_written}: retry must fill only absent writes"
        );
    }
    forget_account(&h, recipient, &targets).await;
    cleanup_sender(&mut conn, &sender).await;
}

fn mailbox_keys(recipient: uuid::Uuid, devices: &[String]) -> Vec<String> {
    std::iter::once(format!("delivery:offline:{recipient}"))
        .chain(
            devices
                .iter()
                .map(|device| format!("delivery:offline:{recipient}:{device}")),
        )
        .collect()
}

fn dedup_key(
    direct: &core_proto::Envelope,
    sender: uuid::Uuid,
    recipient: uuid::Uuid,
) -> construct_queue::MessageDedupKey {
    let Some(core_proto::envelope::MessageIdType::MessageId(id)) = &direct.message_id_type else {
        panic!("test fixture must carry a stable client message_id");
    };
    construct_queue::MessageDedupKey::new(
        &sender.to_string(),
        &recipient.to_string(),
        crate::core::named_recipient_device(direct.recipient_device.as_ref()).as_deref(),
        id,
    )
}

#[tokio::test]
#[serial]
async fn sealed_send_retry_after_lost_reply_does_not_append_again() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &redis_url()).await else {
        return;
    };
    let recipient = uuid::Uuid::new_v4();
    let delivery_tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &delivery_tag, None, None);
    let (ip, window) = fresh_address();
    // Warm the script cache without writing to the measured mailbox.
    let warm_recipient = uuid::Uuid::new_v4();
    let warm_tag = random_bytes32();
    assert!(
        sealed_rpc_send(
            &h,
            &ip,
            build_sealed_envelope(&warm_recipient, &warm_tag, None, None)
        )
        .await
        .unwrap()
        .success
    );
    let mut conn = h.ctx.redis_conn.clone();
    let mut warm_keys = delivery_tag_keys(&warm_tag).to_vec();
    warm_keys.push(format!("delivery:offline:{warm_recipient}"));
    del(&mut conn, &warm_keys).await;

    proxy.hold_replies();
    let first = sealed_rpc_send(&h, &ip, sealed.clone()).await.unwrap_err();
    let before = stream_len(&mut conn, &recipient).await;
    let committed: usize = redis::cmd("EXISTS")
        .arg(delivery_tag_keys(&delivery_tag).as_slice())
        .query_async(&mut conn)
        .await
        .unwrap();
    proxy.recover();
    assert!(sealed_rpc_send(&h, &ip, sealed).await.unwrap().success);
    let after = stream_len(&mut conn, &recipient).await;
    let tag = hex::encode(Sha256::digest(delivery_tag));
    del(
        &mut conn,
        &[
            format!("delivery:offline:{recipient}"),
            window,
            format!("sealed:exact:{tag}"),
            format!("sealed:seen:{tag}"),
        ],
    )
    .await;
    assert_eq!(first.code(), tonic::Code::Internal);
    assert_eq!(before, 1, "the first write landed despite the timeout");
    assert_eq!(after, before, "retry duplicated the committed sealed send");
    assert_eq!(
        committed, 2,
        "both replay markers are written before Redis replies"
    );
}

async fn sealed_rpc_send(
    h: &TestHarness,
    ip: &str,
    sealed: core_proto::SealedSenderEnvelope,
) -> Result<proto::SendMessageResponse, tonic::Status> {
    let service = crate::grpc::MessagingGrpcService {
        context: h.ctx.clone(),
    };
    let mut request = tonic::Request::new(proto::SendSealedMessageRequest {
        sealed_sender: Some(sealed),
        ..Default::default()
    });
    request
        .metadata_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    service
        .send_sealed_message(request)
        .await
        .map(tonic::Response::into_inner)
}

#[tokio::test]
#[serial]
async fn sealed_send_retry_with_a_fresh_token_completes_partial_fanout_under_one_id() {
    let Some(h) = build_harness(StealthTokenPolicy::Enforce).await else {
        return;
    };
    let (recipient, targets) = account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
    let mailboxes = mailbox_keys(recipient, &targets);
    let mut conn = h.ctx.redis_conn.clone();
    let (ip, window) = fresh_address();

    for partially_written in [false, true] {
        let tag = random_bytes32();
        let nonces = [random_bytes32(), random_bytes32(), random_bytes32()];
        let build = |nonce: &[u8; 32]| {
            let token = issue_client_token(&h.token_issuer_key, nonce);
            build_sealed_envelope(
                &recipient,
                &tag,
                Some(nonce),
                Some(&seal_token_for_server(&token, &h.token_enc_secret)),
            )
        };
        let first = build(&nonces[0]);
        let retry = build(&nonces[1]);
        let blocked = &mailboxes[..if partially_written { 2 } else { 3 }];
        for stream in blocked {
            let _: () = redis::cmd("SET")
                .arg(stream)
                .arg("not a stream")
                .query_async(&mut conn)
                .await
                .unwrap();
        }
        let refused = sealed_rpc_send(&h, &ip, first.clone()).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Internal);
        let markers: usize = redis::cmd("EXISTS")
            .arg(delivery_tag_keys(&tag).as_slice())
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            markers, 0,
            "no replay marker before required user copy exists"
        );
        let already_written = if partially_written {
            Some(first_mailbox_copy(&mut conn, &mailboxes[2]).await)
        } else {
            None
        };
        del(&mut conn, blocked).await;
        let bad_retry = sealed_rpc_send(&h, &ip, first).await.unwrap_err();
        assert_eq!(
            bad_retry.code(),
            tonic::Code::FailedPrecondition,
            "the original token stays spent"
        );
        assert!(bad_retry.message().starts_with("privacy_pass:"));
        if partially_written {
            use prost::Message;
            let mut changed = build(&nonces[2]);
            let mut inner =
                core_proto::SealedInner::decode(changed.sealed_inner.as_slice()).unwrap();
            inner.encrypted_payload.push(0xff);
            changed.sealed_inner = inner.encode_to_vec();
            let err = sealed_rpc_send(&h, &ip, changed)
                .await
                .expect_err("a tag cannot join different ciphertext to the partial delivery");
            assert_eq!(err.code(), tonic::Code::Internal);
            assert_eq!(mailbox_lengths(&mut conn, &mailboxes).await, [0, 0, 1]);
        }
        let accepted = sealed_rpc_send(&h, &ip, retry).await.unwrap();
        assert!(accepted.success);
        let lengths = mailbox_lengths(&mut conn, &mailboxes).await;
        let user_copy = first_mailbox_copy(&mut conn, &mailboxes[0]).await;
        let recovered_device = first_mailbox_copy(&mut conn, &mailboxes[1]).await;
        del(&mut conn, &mailboxes).await;
        del(&mut conn, &delivery_tag_keys(&tag)).await;
        del(
            &mut conn,
            &nonces.map(|nonce| format!("spent:{}", hex::encode(Sha256::digest(nonce)))),
        )
        .await;
        assert_eq!(
            lengths,
            [1, 1, 1],
            "partial={partially_written}: no duplicate appends"
        );
        assert_eq!(user_copy.message_id, accepted.message_id);
        assert_eq!(recovered_device.message_id, accepted.message_id);
        if let Some(prior) = already_written {
            assert_eq!(
                prior.message_id, accepted.message_id,
                "the merge must see both copies as one delivery"
            );
        }
    }
    forget_account(&h, recipient, &targets).await;
    del(&mut conn, &[window]).await;
}

async fn first_mailbox_copy(
    conn: &mut redis::aio::ConnectionManager,
    stream: &str,
) -> construct_message::MessageEnvelope {
    let reply: redis::streams::StreamRangeReply = redis::cmd("XRANGE")
        .arg(stream)
        .arg("-")
        .arg("+")
        .arg("COUNT")
        .arg(1)
        .query_async(conn)
        .await
        .unwrap();
    let entry = &reply.ids[0];
    let payload = entry
        .get::<Vec<u8>>("payload")
        .expect("opaque messagepack payload");
    let copy: construct_message::MessageEnvelope = rmp_serde::from_slice(&payload).unwrap();
    assert_eq!(
        entry.get::<String>("message_id").as_deref(),
        Some(copy.message_id.as_str())
    );
    assert!(copy.sender_id.is_empty() && copy.encrypted_payload.is_empty());
    copy
}
