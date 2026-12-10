//! Actual gRPC contracts: unary mailbox paging, MessageStream reconnect and the sealed ingress
//! boundary. No duplicate dispatcher/merger, no client-side interpretation of the resume token.

use super::*;
use construct_server_shared::shared::proto::services::v1::{
    self as proto, messaging_service_client::MessagingServiceClient,
    messaging_service_server::MessagingServiceServer,
};
use std::time::Duration;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};

struct RpcStand {
    client: MessagingServiceClient<tonic::transport::Channel>,
    server: tokio::task::JoinHandle<()>,
}

impl RpcStand {
    async fn start(h: &TestHarness) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = crate::grpc::MessagingGrpcService {
            context: h.ctx.clone(),
        };
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(MessagingServiceServer::new(service))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let client = MessagingServiceClient::connect(format!("http://{address}"))
            .await
            .unwrap();
        Self { client, server }
    }
}

impl Drop for RpcStand {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Fixture {
    user: uuid::Uuid,
    user_key: String,
    device_key: String,
    token: String,
    legacy_token: String,
}

impl Fixture {
    async fn new(h: &TestHarness) -> Self {
        let user = uuid::Uuid::new_v4();
        let device = random_device();
        let user_key = format!("delivery:offline:{user}");
        let device_key = format!("{user_key}:{device}");
        let (token, _, _) = h
            .ctx
            .auth_manager
            .create_token_for_device(&user, Some(&device))
            .unwrap();
        let (legacy_token, _, _) = h.ctx.auth_manager.create_token(&user).unwrap();
        let fixture = Self {
            user,
            user_key,
            device_key,
            token,
            legacy_token,
        };
        // Different envelopes with exactly equal Redis IDs at both possible cut points.
        for (device, id, message) in [
            (true, "100-0", "first"),
            (true, "200-0", "device-peer"),
            (true, "300-0", "device-late"),
            (false, "200-0", "user-peer"),
            (false, "300-0", "user-late"),
        ] {
            fixture.insert(h, device, id, message).await;
        }
        fixture
    }

    async fn insert(&self, h: &TestHarness, device: bool, id: &str, message: &str) {
        let payload = [vec![0, 255, 128], message.as_bytes().to_vec()].concat();
        let envelope = construct_message::MessageEnvelope::new_direct_message(
            message.into(),
            "alice".into(),
            self.user.to_string(),
            vec![0; 32],
            0,
            payload,
            String::new(),
        );
        let mut conn = h.ctx.redis_conn.clone();
        let inserted: String = redis::cmd("XADD")
            .arg(if device {
                &self.device_key
            } else {
                &self.user_key
            })
            .arg(id)
            .arg("message_id")
            .arg(message)
            .arg("payload")
            .arg(rmp_serde::encode::to_vec_named(&envelope).unwrap())
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(inserted, id);
    }

    async fn clear(&self, h: &TestHarness) {
        let mut conn = h.ctx.redis_conn.clone();
        del(&mut conn, &[self.user_key.clone(), self.device_key.clone()]).await;
    }

    async fn unchanged(&self, h: &TestHarness) {
        let mut conn = h.ctx.redis_conn.clone();
        for (key, expected) in [(&self.device_key, 3_i64), (&self.user_key, 2_i64)] {
            let n: i64 = redis::cmd("XLEN")
                .arg(key)
                .query_async(&mut conn)
                .await
                .unwrap();
            assert_eq!(n, expected, "reading/reconnect must not trim a mailbox");
        }
    }
}

fn authorized<T>(body: T, token: &str) -> tonic::Request<T> {
    let mut request = tonic::Request::new(body);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

async fn pending(
    stand: &mut RpcStand,
    token: &str,
    cursor: Option<String>,
    limit: i32,
) -> proto::GetPendingMessagesResponse {
    tokio::time::timeout(
        Duration::from_secs(5),
        stand.client.get_pending_messages(authorized(
            proto::GetPendingMessagesRequest {
                since_cursor: cursor,
                limit: Some(limit),
            },
            token,
        )),
    )
    .await
    .expect("pending RPC stalled")
    .unwrap()
    .into_inner()
}

fn verify_payload(id: &str, bytes: &[u8]) {
    assert_eq!(bytes, [vec![0, 255, 128], id.as_bytes().to_vec()].concat());
}

#[tokio::test]
#[serial]
async fn sealed_stream_send_does_not_dispatch() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let mut stand = RpcStand::start(&h).await;
    let (sender, recipient) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let (token, _, _) = h
        .ctx
        .auth_manager
        .create_token_for_device(&sender, Some(&random_device()))
        .unwrap();
    let tag = random_bytes32();
    let sealed = build_sealed_envelope(&recipient, &tag, None, None);
    // The presence of an identified payload must not turn a refused sealed send into a send.
    let mut envelope = direct_envelope(&sender, &recipient, vec![1, 2, 3], None);
    envelope.sealed_sender = Some(sealed.clone());
    let (ip, window) = fresh_address();
    let counter = &construct_metrics::MSG_SEALED_STREAM_REJECTED_TOTAL;
    let before = counter.get();
    let mut outcomes = Vec::new();
    for bearer in [None, Some(token.as_str())] {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(proto::MessageStreamRequest {
            request: Some(proto::message_stream_request::Request::Send(
                envelope.clone(),
            )),
            request_id: "old-sealed-send".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let body = ReceiverStream::new(rx);
        let mut stream = match bearer {
            Some(token) => authorized(body, token),
            None => tonic::Request::new(body),
        };
        stream
            .metadata_mut()
            .insert("x-forwarded-for", ip.parse().unwrap());
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut responses = stand.client.message_stream(stream).await?.into_inner();
            loop {
                match responses.message().await? {
                    Some(frame)
                        if matches!(
                            frame.response,
                            Some(proto::message_stream_response::Response::HeartbeatAck(_))
                        ) => {}
                    other => return Ok(other),
                }
            }
        })
        .await
        .expect("MessageStream neither answered the send nor returned a status");
        drop(tx);
        outcomes.push((result, counter.get() - before, u64::from(bearer.is_some())));
    }
    let mut conn = h.ctx.redis_conn.clone();
    let mailbox = format!("delivery:offline:{recipient}");
    let entries_after_stream: i64 = redis::cmd("XLEN")
        .arg(&mailbox)
        .query_async(&mut conn)
        .await
        .unwrap();

    // Positive control: the same seal must write once through the unauthenticated RPC.
    // This also proves the rejected stream did not consume the delivery tag.
    let mut unary = tonic::Request::new(proto::SendSealedMessageRequest {
        sealed_sender: Some(sealed),
        ..Default::default()
    });
    unary
        .metadata_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    let unary_result = stand.client.send_sealed_message(unary).await;
    let entries_after_unary: i64 = redis::cmd("XLEN")
        .arg(&mailbox)
        .query_async(&mut conn)
        .await
        .unwrap();
    let tag_hash = hex::encode(Sha256::digest(tag));
    del(
        &mut conn,
        &[
            mailbox,
            window,
            format!("sealed:exact:{tag_hash}"),
            format!("sealed:seen:{tag_hash}"),
        ],
    )
    .await;
    cleanup_sender(&mut conn, &sender).await;

    assert_eq!(
        entries_after_stream, 0,
        "sealed stream send wrote a mailbox entry"
    );
    for (result, counted, expected) in outcomes {
        let status: tonic::Status = result.expect_err("MessageStream accepted a sealed send");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), "sealed_sender must use SendSealedMessage");
        assert_eq!(counted, expected, "only authenticated attempts are counted");
    }
    assert!(unary_result.unwrap().into_inner().success);
    assert_eq!(entries_after_unary, 1);
}

#[tokio::test]
#[serial]
async fn cursor_rpc_strict_pages_deliver_equal_id_peers_and_legacy_reads() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let fixture = Fixture::new(&h).await;
    let mut stand = RpcStand::start(&h).await;
    for (token, expected) in [
        (
            &fixture.token,
            vec![
                "device-late",
                "device-peer",
                "first",
                "user-late",
                "user-peer",
            ],
        ),
        (&fixture.legacy_token, vec!["user-late", "user-peer"]),
    ] {
        let zero = pending(&mut stand, token, None, 0).await;
        assert!(
            zero.messages.is_empty(),
            "Redis COUNT 0 must not become an unbounded fetch"
        );
        assert!(zero.has_more, "zero did not consume the queued messages");
        assert_eq!(
            zero.next_cursor,
            construct_queue::MailboxCursor::default().to_string()
        );
        for limit in [1, 2] {
            // A legacy stored bookmark is accepted, then the client only echoes opaque strings.
            let mut cursor = "0-0".to_string();
            let mut received = Vec::new();
            let mut complete = false;
            for _ in 0..16 {
                let page = pending(&mut stand, token, Some(cursor.clone()), limit).await;
                assert!(
                    page.messages.len() <= limit as usize,
                    "maximum is not a soft target"
                );
                assert!(page.gap.is_none());
                for message in page.messages {
                    verify_payload(&message.message_id, &message.encrypted_payload);
                    received.push(message.message_id);
                }
                if !page.has_more {
                    complete = true;
                    break;
                }
                assert_ne!(page.next_cursor, cursor, "paging stalled");
                cursor = page.next_cursor;
            }
            assert!(complete);
            received.sort();
            received.dedup();
            assert_eq!(received, expected, "limit={limit}");
        }
    }
    // Modern malformed/unsupported cursors must be an explicit error, not a hidden rewind.
    for cursor in ["mc1:bad", "mc2:unsupported"] {
        let error = stand
            .client
            .get_pending_messages(authorized(
                proto::GetPendingMessagesRequest {
                    since_cursor: Some(cursor.into()),
                    limit: Some(1),
                },
                &fixture.token,
            ))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        let (commands, mut stream) =
            open_stream(&mut stand, &fixture.token, Some(cursor.into())).await;
        let status = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match stream.message().await {
                    Err(status) => break status,
                    Ok(Some(frame))
                        if matches!(
                            frame.response,
                            Some(proto::message_stream_response::Response::HeartbeatAck(_))
                        ) =>
                    {
                        continue;
                    }
                    other => panic!("bad Subscribe must fail before any delivery, got {other:?}"),
                }
            }
        })
        .await
        .expect("malformed Subscribe did not fail");
        assert_eq!(
            status.code(),
            tonic::Code::InvalidArgument,
            "same refusal on both carriers"
        );
        drop(commands);
    }
    let error = stand
        .client
        .get_pending_messages(authorized(
            proto::GetPendingMessagesRequest {
                since_cursor: None,
                limit: Some(-1),
            },
            &fixture.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    let error = stand
        .client
        .get_pending_messages(tonic::Request::new(proto::GetPendingMessagesRequest {
            since_cursor: Some("mc1:bad".into()),
            limit: Some(1),
        }))
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        tonic::Code::Unauthenticated,
        "auth precedes cursor parsing"
    );
    fixture.unchanged(&h).await;
    fixture.clear(&h).await;
}

async fn open_stream(
    stand: &mut RpcStand,
    token: &str,
    cursor: Option<String>,
) -> (
    tokio::sync::mpsc::Sender<proto::MessageStreamRequest>,
    tonic::Streaming<proto::MessageStreamResponse>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(proto::MessageStreamRequest {
        request: Some(proto::message_stream_request::Request::Subscribe(
            proto::SubscribeRequest {
                since_cursor: cursor,
                ..Default::default()
            },
        )),
        ..Default::default()
    })
    .await
    .unwrap();
    let stream = stand
        .client
        .message_stream(authorized(ReceiverStream::new(rx), token))
        .await
        .unwrap()
        .into_inner();
    (tx, stream)
}

async fn next_message(
    stream: &mut tonic::Streaming<proto::MessageStreamResponse>,
) -> (String, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = stream
                .message()
                .await
                .unwrap()
                .expect("stream ended before backlog drained");
            if let Some(proto::message_stream_response::Response::Message(env)) = frame.response {
                let Some(core_proto::envelope::MessageIdType::MessageId(id)) = env.message_id_type
                else {
                    panic!("message id missing");
                };
                verify_payload(&id, &env.encrypted_payload);
                return (
                    id,
                    frame
                        .stream_cursor
                        .expect("frame must carry a reconnect checkpoint"),
                );
            }
        }
    })
    .await
    .expect("message stream stalled")
}

#[tokio::test]
#[serial]
async fn cursor_rpc_reconnect_after_every_frame_does_not_commit_the_rest_of_the_page() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let fixture = Fixture::new(&h).await;
    let mut stand = RpcStand::start(&h).await;
    let expected = [
        "device-late",
        "device-peer",
        "first",
        "user-late",
        "user-peer",
    ];
    // In particular, cuts 2 and 4 fall BETWEEN distinct messages at one Redis ID.
    for cut in 1..5 {
        let (commands, mut stream) =
            open_stream(&mut stand, &fixture.token, Some("0-0".into())).await;
        let mut received = Vec::new();
        let mut committed = String::new();
        for _ in 0..cut {
            let (id, checkpoint) = next_message(&mut stream).await;
            received.push(id);
            committed = checkpoint; // Fake client's durable FIFO completion, not server queue state.
        }
        drop(stream);
        drop(commands);
        let (commands, mut resumed) =
            open_stream(&mut stand, &fixture.token, Some(committed)).await;
        for _ in cut..5 {
            let (id, _) = next_message(&mut resumed).await;
            received.push(id);
        }
        drop(resumed);
        drop(commands);
        received.sort();
        assert_eq!(received, expected, "disconnect after frame {cut}");
    }
    fixture.unchanged(&h).await;
    fixture.clear(&h).await;
}

#[tokio::test]
#[serial]
async fn cursor_rpc_gap_uses_the_offset_of_the_source_that_actually_lost_data() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let mut stand = RpcStand::start(&h).await;
    for lost_device in [false, true] {
        let fixture = Fixture::new(&h).await;
        let mut conn = h.ctx.redis_conn.clone();
        let removed: i64 = redis::cmd("XDEL")
            .arg(if lost_device {
                &fixture.device_key
            } else {
                &fixture.user_key
            })
            .arg("100-0")
            .arg("200-0")
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(removed, if lost_device { 2 } else { 1 });
        let cursor = if lost_device {
            "mc1:00000000000000000100-00000000000000000000:00000000000000000300-00000000000000000000"
        } else {
            "mc1:00000000000000000300-00000000000000000000:00000000000000000100-00000000000000000000"
        };
        let response = pending(&mut stand, &fixture.token, Some(cursor.into()), 10).await;
        assert_eq!(response.messages.len(), 1);
        let gap = response
            .gap
            .expect("the other source's later watermark must not hide this gap");
        // Existing core/iOS/Android gap readers consume numeric diagnostic intervals, not mc1.
        assert_eq!(gap.after_cursor, "100-0");
        assert_eq!(gap.resumes_at, "300-0");
        let (commands, mut stream) =
            open_stream(&mut stand, &fixture.token, Some(cursor.into())).await;
        let gap = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let frame = stream.message().await.unwrap().expect("gap stream ended");
                match frame.response {
                    Some(proto::message_stream_response::Response::HeartbeatAck(_)) => continue,
                    Some(proto::message_stream_response::Response::MailboxGap(g)) => break g,
                    other => panic!("gap must precede delivery, got {other:?}"),
                }
            }
        })
        .await
        .expect("gap event missing");
        assert_eq!(gap.after_cursor, "100-0");
        assert_eq!(gap.resumes_at, "300-0");
        drop(stream);
        drop(commands);
        // A lagging HEALTHY source must not invent a gap in the already-read damaged source.
        let caught_up = if lost_device {
            "mc1:00000000000000000300-00000000000000000000:00000000000000000100-00000000000000000000"
        } else {
            "mc1:00000000000000000100-00000000000000000000:00000000000000000300-00000000000000000000"
        };
        assert!(
            pending(&mut stand, &fixture.token, Some(caught_up.into()), 10)
                .await
                .gap
                .is_none()
        );
        fixture.clear(&h).await;
    }
}

#[tokio::test]
#[serial]
async fn cursor_rpc_tail_keeps_the_healthy_source_when_its_peer_is_missing_or_wrongtype() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let mut stand = RpcStand::start(&h).await;
    for bad_device in [false, true] {
        for wrongtype in [false, true] {
            let fixture = Fixture::new(&h).await;
            let bad_key = if bad_device {
                &fixture.device_key
            } else {
                &fixture.user_key
            };
            let mut conn = h.ctx.redis_conn.clone();
            if wrongtype {
                let _: () = redis::cmd("SET")
                    .arg(bad_key)
                    .arg("wrong type")
                    .query_async(&mut conn)
                    .await
                    .unwrap();
            } else {
                let _: i64 = redis::cmd("DEL")
                    .arg(bad_key)
                    .query_async(&mut conn)
                    .await
                    .unwrap();
            }
            let tail = pending(&mut stand, &fixture.token, Some("$".into()), 1).await;
            assert!(tail.messages.is_empty());
            assert!(!tail.has_more);
            fixture
                .insert(&h, !bad_device, "400-0", "healthy-after-tail")
                .await;
            let response = pending(&mut stand, &fixture.token, Some(tail.next_cursor), 1).await;
            assert_eq!(
                response.messages.len(),
                1,
                "bad_device={bad_device}, wrongtype={wrongtype}"
            );
            assert_eq!(response.messages[0].message_id, "healthy-after-tail");
            verify_payload(
                "healthy-after-tail",
                &response.messages[0].encrypted_payload,
            );
            fixture.clear(&h).await;
        }
    }
}

#[tokio::test]
#[serial]
async fn cursor_rpc_tail_is_resolved_once_even_when_all_old_entries_were_deleted() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let mut stand = RpcStand::start(&h).await;
    for delete_old in [false, true] {
        let fixture = Fixture::new(&h).await;
        if delete_old {
            let mut conn = h.ctx.redis_conn.clone();
            for key in [&fixture.user_key, &fixture.device_key] {
                let _: i64 = redis::cmd("XDEL")
                    .arg(key)
                    .arg("100-0")
                    .arg("200-0")
                    .arg("300-0")
                    .query_async(&mut conn)
                    .await
                    .unwrap();
            }
        }
        let tail = pending(&mut stand, &fixture.token, Some("$".into()), 1).await;
        assert!(tail.messages.is_empty());
        assert!(!tail.has_more);
        assert!(tail.gap.is_none());
        assert_eq!(
            tail.next_cursor,
            "mc1:00000000000000000300-00000000000000000000:00000000000000000300-00000000000000000000"
        );
        let (commands, mut live) = open_stream(&mut stand, &fixture.token, Some("$".into())).await;
        // FIFO heartbeat response is a processing barrier AFTER Subscribe, not a sleep or the
        // initial connection ack (which is sent before the tail snapshot has run).
        commands
            .send(proto::MessageStreamRequest {
                request_id: "tail-applied".into(),
                request: Some(proto::message_stream_request::Request::Heartbeat(
                    proto::Heartbeat { timestamp: 7 },
                )),
                ..Default::default()
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let frame = live.message().await.unwrap().expect("tail stream ended");
                assert!(
                    matches!(
                        frame.response,
                        Some(proto::message_stream_response::Response::HeartbeatAck(_))
                    ),
                    "old backlog or a spurious gap leaked before the processing barrier"
                );
                if frame.response_id.as_deref() == Some("tail-applied") {
                    break;
                }
            }
        })
        .await
        .expect("Subscribe processing barrier stalled");
        fixture.insert(&h, true, "400-0", "after-tail-device").await;
        fixture.insert(&h, false, "400-0", "after-tail-user").await;
        let _: i64 = redis::cmd("PUBLISH")
            .arg(format!("inbox:wakeup:{}", fixture.user))
            .arg("1")
            .query_async(&mut h.ctx.redis_conn.clone())
            .await
            .unwrap();
        let mut cursor = tail.next_cursor;
        let mut received = Vec::new();
        let mut finished = false;
        for _ in 0..8 {
            let page = pending(&mut stand, &fixture.token, Some(cursor), 1).await;
            assert!(page.messages.len() <= 1);
            assert!(
                page.gap.is_none(),
                "tail already passed the deleted entries"
            );
            received.extend(page.messages.into_iter().map(|e| e.message_id));
            if !page.has_more {
                finished = true;
                break;
            }
            cursor = page.next_cursor;
        }
        assert!(finished);
        received.sort();
        assert_eq!(received, ["after-tail-device", "after-tail-user"]);
        let mut streamed = vec![
            next_message(&mut live).await.0,
            next_message(&mut live).await.0,
        ];
        streamed.sort();
        assert_eq!(
            streamed,
            ["after-tail-device", "after-tail-user"],
            "Subscribe $ must not move its tail again"
        );
        drop(live);
        drop(commands);
        fixture.clear(&h).await;
    }
}

/// A message whose wakeup is lost still reaches an open stream, by the fallback poll, within one
/// `STREAM_POLL_FALLBACK` (vault todo 019, phase D: "missed wakeup"). An XADD with no
/// `inbox:wakeup` publish is exactly what a stream sees when pub/sub drops the publish.
/// Mutation: drop the `poll_interval.tick()` arm, or make `STREAM_POLL_FALLBACK` an hour.
#[tokio::test]
#[serial]
async fn a_message_whose_wakeup_is_lost_arrives_by_the_fallback_poll() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let user = uuid::Uuid::new_v4();
    let device = random_device();
    let user_key = format!("delivery:offline:{user}");
    let device_key = format!("{user_key}:{device}");
    let (token, _, _) = h
        .ctx
        .auth_manager
        .create_token_for_device(&user, Some(&device))
        .unwrap();
    let mut stand = RpcStand::start(&h).await;
    let (commands, mut stream) = open_stream(&mut stand, &token, Some("0-0".into())).await;
    // The empty catch-up and the synthetic wakeup after SUBSCRIBE (`wakeups::WakeupHub`, `Confirmed`) come
    // and go first, so only the fallback poll can find what is written next.
    tokio::time::sleep(Duration::from_millis(700)).await;

    let id = "lost-wakeup";
    let envelope = construct_message::MessageEnvelope::new_direct_message(
        id.into(),
        "alice".into(),
        user.to_string(),
        vec![0; 32],
        0,
        [vec![0, 255, 128], id.as_bytes().to_vec()].concat(),
        String::new(),
    );
    let mut conn = h.ctx.redis_conn.clone();
    let _: String = redis::cmd("XADD")
        .arg(&device_key)
        .arg("*")
        .arg("message_id")
        .arg(id)
        .arg("payload")
        .arg(rmp_serde::encode::to_vec_named(&envelope).unwrap())
        .query_async(&mut conn)
        .await
        .unwrap();
    let written = std::time::Instant::now();
    let (received, _) = next_message(&mut stream).await;
    let waited = written.elapsed();
    drop(stream);
    drop(commands);
    del(&mut conn, &[user_key, device_key]).await;

    assert_eq!(received, id);
    assert!(
        waited <= crate::stream::STREAM_POLL_FALLBACK + Duration::from_millis(500),
        "a lost wakeup cost {waited:?}, more than one fallback poll"
    );
}

/// The report of 2026-11-25 (vault todo 343): a phone with a live stream was pushed for every
/// message once another stream of the account had closed. Through the RPC, so it holds the stream
/// to subscribing as the device its token names.
/// Mutations: subscribe to the account channel only; clear presence when a stream closes.
#[tokio::test]
#[serial]
async fn closing_one_stream_leaves_the_others_live() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let user = uuid::Uuid::new_v4();
    let (phone, mac) = (random_device(), random_device());
    let all = [phone.clone(), mac.clone()];
    let token = |device: &str| {
        h.ctx
            .auth_manager
            .create_token_for_device(&user, Some(device))
            .unwrap()
            .0
    };
    let (phone_token, mac_token) = (token(&phone), token(&mac));
    let mut stand = RpcStand::start(&h).await;
    let old = open_stream(&mut stand, &phone_token, Some("0-0".into())).await;
    let current = open_stream(&mut stand, &phone_token, Some("0-0".into())).await;
    let desktop = open_stream(&mut stand, &mac_token, Some("0-0".into())).await;

    let envelope =
        construct_message::MessageEnvelope::new_key_sync("alice".into(), user.to_string());
    let mut queue = h.ctx.queue.lock().await.clone();
    let mut live = async |want: &[&String]| {
        let mut seen = construct_queue::LiveStreams::default();
        for _ in 0..100 {
            seen = queue
                .write_message_to_device_streams(&user.to_string(), &all, &envelope)
                .await
                .unwrap()
                .live;
            if seen.devices.iter().collect::<Vec<_>>() == want {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("wanted {want:?}, Redis says {seen:?}");
    };
    live(&[&phone, &mac]).await;

    drop(old);
    tokio::time::sleep(Duration::from_millis(500)).await;
    live(&[&phone, &mac]).await;

    drop(current);
    let seen = live(&[&mac]).await;
    assert!(seen.account);
    let wake = crate::core::wake_push(&all, &all, &seen).expect("the phone has no stream left");
    assert!(wake.reaches(Some(&phone)));
    assert!(!wake.reaches(Some(&mac)));

    drop(desktop);
    assert!(!live(&[]).await.account);

    let mut conn = h.ctx.redis_conn.clone();
    let user_key = format!("delivery:offline:{user}");
    del(
        &mut conn,
        &[
            format!("{user_key}:{phone}"),
            format!("{user_key}:{mac}"),
            user_key,
        ],
    )
    .await;
}

/// Stand 380, 2026-12-05 (vault 386). During a Redis restart every stream's loop sat in a poll
/// waiting on Redis timeouts and read nothing from its client. h2 lets a connection hold only
/// about a hundred small unread DATA frames (`too_many_data_frames`), and a heartbeat is one: 128
/// streams sharing Caddy's upstream connection each sent one, and messaging answered with
/// GOAWAY ENHANCE_YOUR_CALM, ending all 128 at once with INTERNAL. A stalled Redis must cost the
/// streams their messages for the stall, not their connection. Four streams on one connection,
/// each well inside `PENDING_REQUESTS`, together past h2's budget.
/// Mutation: read client requests in the stream loop again instead of beside it.
#[tokio::test]
#[serial]
async fn a_stalled_redis_does_not_cost_the_connection_its_streams() {
    const STREAMS: usize = 4;
    const HEARTBEATS: i64 = 40;
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &proxy.url, &redis_url()).await else {
        return;
    };
    let mut stand = RpcStand::start(&h).await;
    let mut streams = Vec::new();
    for _ in 0..STREAMS {
        let user = uuid::Uuid::new_v4();
        let (token, _, _) = h
            .ctx
            .auth_manager
            .create_token_for_device(&user, Some(&random_device()))
            .unwrap();
        let (commands, mut stream) = open_stream(&mut stand, &token, Some("0-0".into())).await;
        // The client reads every answer as it comes, so the only unread frames are the server's.
        let (frames_tx, frames) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let frame = stream.message().await;
                let last = !matches!(frame, Ok(Some(_)));
                if frames_tx.send(frame).is_err() || last {
                    return;
                }
            }
        });
        streams.push((commands, frames));
    }
    tokio::time::sleep(Duration::from_millis(700)).await;

    proxy.stall_everything();
    // The next fallback poll of every stream is now waiting on Redis.
    tokio::time::sleep(crate::stream::STREAM_POLL_FALLBACK + Duration::from_millis(200)).await;
    let heartbeat = |timestamp| proto::MessageStreamRequest {
        request: Some(proto::message_stream_request::Request::Heartbeat(
            proto::Heartbeat { timestamp },
        )),
        ..Default::default()
    };
    for i in 0..HEARTBEATS {
        for (n, (commands, frames)) in streams.iter_mut().enumerate() {
            if commands.send(heartbeat(i)).await.is_err() {
                let mut last = None;
                while let Ok(frame) = frames.try_recv() {
                    last = Some(frame);
                }
                panic!("stream {n} closed during a Redis stall at heartbeat {i}: {last:?}");
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    proxy.recover();

    for (n, (commands, frames)) in streams.iter_mut().enumerate() {
        commands
            .send(heartbeat(-1))
            .await
            .unwrap_or_else(|_| panic!("stream {n} accepts requests after the stall"));
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match frames
                    .recv()
                    .await
                    .expect("the reader reports how the stream ended")
                {
                    Ok(Some(frame)) => {
                        if let Some(proto::message_stream_response::Response::HeartbeatAck(ack)) =
                            frame.response
                            && ack.timestamp == -1
                        {
                            return;
                        }
                    }
                    Ok(None) => panic!("stream {n} ended during a Redis stall"),
                    Err(status) => panic!("stream {n} failed during a Redis stall: {status}"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("stream {n}: the heartbeat after the stall is answered"));
    }
}

/// A stream is bound to its account when it opens and never again. Opened while the token could
/// not be checked, it used to belong to no one: heartbeats came, messages did not, and neither the
/// client nor Redis coming back ended it. It is refused instead, and the client opens another.
#[tokio::test]
#[serial]
async fn a_stream_opened_while_the_blocklist_is_unreadable_is_refused_and_not_deaf() {
    let proxy = FaultyRedis::start(&redis_url()).await;
    let Some(h) = build_harness_on(StealthTokenPolicy::Off, &redis_url(), &proxy.url).await else {
        return;
    };
    let fixture = Fixture::new(&h).await;
    let mut stand = RpcStand::start(&h).await;

    proxy.fail_commands_naming("invalidated_token:");
    let (_commands, requests) = tokio::sync::mpsc::channel(1);
    let refused = stand
        .client
        .message_stream(authorized(ReceiverStream::new(requests), &fixture.token))
        .await
        .map(|_| ());
    proxy.recover();

    let (_commands, mut stream) = open_stream(&mut stand, &fixture.token, Some("0-0".into())).await;
    let mut received = Vec::new();
    for _ in 0..5 {
        received.push(next_message(&mut stream).await.0);
    }
    fixture.clear(&h).await;

    assert_eq!(
        refused.expect_err("no one's stream was opened").code(),
        tonic::Code::Cancelled
    );
    assert!(received.contains(&"first".to_string()), "{received:?}");
}

/// A token known to be worth nothing is not an outage: its stream opens as it always has, and
/// carries none of the account's messages.
#[tokio::test]
#[serial]
async fn a_stream_of_a_logged_out_token_opens_and_carries_no_message() {
    let Some(h) = build_harness(StealthTokenPolicy::Off).await else {
        return;
    };
    let fixture = Fixture::new(&h).await;
    let mut stand = RpcStand::start(&h).await;
    let claims = h.ctx.auth_manager.verify_access(&fixture.token).unwrap();
    let mut frames = async |window| {
        let (_commands, mut stream) =
            open_stream(&mut stand, &fixture.token, Some("0-0".into())).await;
        let (mut heartbeats, mut messages) = (0, 0);
        let _ = tokio::time::timeout(window, async {
            while let Some(frame) = stream.message().await.unwrap() {
                match frame.response {
                    Some(proto::message_stream_response::Response::Message(_)) => messages += 1,
                    Some(proto::message_stream_response::Response::HeartbeatAck(_)) => {
                        heartbeats += 1
                    }
                    other => panic!("unexpected frame {other:?}"),
                }
            }
            panic!("the stream ended");
        })
        .await;
        (heartbeats, messages)
    };

    let before = frames(Duration::from_secs(3)).await;
    let marker = construct_queue::invalidated_token_key(&claims.jti);
    let mut conn = h.ctx.redis_conn.clone();
    let _: () = redis::cmd("SET")
        .arg(&[&marker, "1", "EX", "60"])
        .query_async(&mut conn)
        .await
        .unwrap();
    let after = frames(Duration::from_secs(3)).await;
    del(&mut conn, &[marker]).await;
    fixture.clear(&h).await;

    assert_eq!(before.1, 5, "the window is long enough to see the backlog");
    assert!(after.0 >= 1, "it is open");
    assert_eq!(after.1, 0);
}
