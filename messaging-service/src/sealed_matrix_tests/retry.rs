//! A sealed copy sent again after its answer was lost (vault todo 435,
//! `decisions/a-sealed-copy-has-one-id-known-before-it-is-sent.md`).
use super::*;

/// The sender's connection dies while its copy waits for the mailbox, and tonic drops the
/// handler there. Nothing was written, so sending the same bytes again must deliver them. The
/// mailbox mutex is held to stop the request at that point. Mutation: remember the copy before the
/// write and refuse it the second time.
#[tokio::test]
#[serial]
async fn q1_a_request_cut_before_the_write_does_not_turn_its_retry_into_silence() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let recipient = uuid::Uuid::new_v4();
    let tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &tag, None, None);
    let mut conn = h.ctx.redis_conn.clone();

    {
        let proxy = FaultyRedis::start(&redis_url()).await;
        let mut interrupted = (*h.ctx).clone();
        interrupted.queue = MessageQueue::new(construct_config::QueueConfig {
            redis_url: &proxy.url,
            ..h.ctx.config.queue_config()
        })
        .await
        .expect("mailbox through proxy");
        let ctx = Arc::new(interrupted);
        let held = proxy.hold_commands_naming("XADD");
        tokio::select! {
            result = dispatch_sealed_sender(&ctx, &sealed) => panic!("answered before cancellation: {result:?}"),
            () = held.notified() => {}
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("no XADD"),
        }
    }
    assert_eq!(stream_len(&mut conn, &recipient).await, 0);

    let retry = dispatch_sealed_sender(&h.ctx, &sealed).await;
    let copies = stream_len(&mut conn, &recipient).await;
    del(&mut conn, &[format!("delivery:offline:{recipient}")]).await;
    assert!(retry.expect("the retry is accepted").success);
    assert_eq!(copies, 1, "an accepted copy is in the mailbox");
}

/// What a sender can rely on after a lost answer: the id is the one its tag gives, in both
/// answers and in the mailbox, so a receipt for the stored copy names a message it knows.
/// Mutation: any other id in the answer or in the envelope handed to dispatch.
#[tokio::test]
#[serial]
async fn q2_the_stored_copy_and_both_answers_carry_the_id_the_tag_gives() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let recipient = uuid::Uuid::new_v4();
    let tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &tag, None, None);
    let first = dispatch_sealed_sender(&h.ctx, &sealed).await;
    let repeat = dispatch_sealed_sender(&h.ctx, &sealed).await;

    let mut conn = h.ctx.redis_conn.clone();
    let stream = format!("delivery:offline:{recipient}");
    let stored: redis::streams::StreamRangeReply = redis::cmd("XRANGE")
        .arg(&stream)
        .arg("-")
        .arg("+")
        .query_async(&mut conn)
        .await
        .expect("mailbox entries");
    del(&mut conn, &[stream]).await;

    let expected = construct_message::sealed_copy_id(&tag).to_string();
    assert_eq!(first.expect("delivered").message_id, expected);
    assert_eq!(repeat.expect("answered").message_id, expected);
    assert_eq!(stored.ids.len(), 2, "the repeat is stored too");
    for entry in &stored.ids {
        assert_eq!(entry.get::<String>("message_id"), Some(expected.clone()));
        let payload: Vec<u8> = entry.get("payload").expect("payload field");
        let envelope: construct_message::MessageEnvelope =
            rmp_serde::from_slice(&payload).expect("stored envelope");
        assert_eq!(envelope.message_id, expected);
    }
}
