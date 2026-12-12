use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::context::MessagingServiceContext;
use crate::core;
use crate::envelope::{TokenRejected, dispatch_sealed_sender};
use crate::sealed_ip::{SealedIpDecision, check_sealed_ip_limit, extract_client_ip};
use crate::send_checks::{sentinel_sender_device, validate_payload};
use crate::stream::{
    PENDING_REQUESTS, STREAM_POLL_FALLBACK, SUBSCRIBE_CATCHUP_GRACE, StreamCatchupState,
    handle_stream_request, is_valid_mailbox_cursor, poll_messages, read_requests,
};
use construct_server_shared::shared::proto::services::v1::{
    self as proto, messaging_service_server::MessagingService,
};

#[derive(Clone)]
pub(crate) struct MessagingGrpcService {
    pub(crate) context: Arc<MessagingServiceContext>,
}

/// Map a failed dispatch, sealed or not, to a gRPC status. Privacy Pass rejection
/// under enforce becomes FAILED_PRECONDITION "privacy_pass:{label}" (a stable,
/// client-parseable contract — the client replenishes and retries sealed once).
///
/// A mailbox that did not confirm the write becomes CANCELLED: a client queues the message on
/// it and sends it again, where INTERNAL marks it failed (construct-core
/// `rules/src/send_failure.rs`). UNAVAILABLE queues too, but both phones also read it as a
/// broken route and may leave a healthy one; that is what keeps this off the obvious code
/// (vault todo 390).
///
/// Everything else stays a generic internal error.
fn dispatch_status(e: anyhow::Error) -> Status {
    if let Some(rejected) = e.downcast_ref::<TokenRejected>() {
        Status::failed_precondition(rejected.to_string())
    } else if e.is::<construct_queue::MailboxUnavailable>() {
        tracing::warn!(
            error = format!("{e:#}"),
            "A send reached no mailbox — the client retries"
        );
        Status::cancelled("mailbox unavailable")
    } else {
        Status::internal(e.to_string())
    }
}

fn heartbeat_ack_response() -> proto::MessageStreamResponse {
    proto::MessageStreamResponse {
        response_id: None,
        stream_cursor: None,
        attempt_id: None,
        response: Some(proto::message_stream_response::Response::HeartbeatAck(
            proto::HeartbeatAck {
                timestamp: 0, // server-initiated; no prior client ping to echo
                server_timestamp: chrono::Utc::now().timestamp_millis(),
            },
        )),
    }
}

/// One wait between server heartbeats: uniform in [2/3, 4/3] of `base` (20–40 s for 30 s).
///
/// The upper end stays far inside the clients' stale-stream watchdog (iOS: 3 × 25 s).
fn jittered_heartbeat(base: std::time::Duration) -> std::time::Duration {
    use rand::RngExt;
    let ms = base.as_millis() as u64;
    if ms == 0 {
        return base;
    }
    std::time::Duration::from_millis(rand::rng().random_range(ms * 2 / 3..=ms * 4 / 3))
}

/// Whether a failed read of the client's side is an ordinary goodbye (backgrounding, keepalive
/// timeout, client restart) rather than something to look at.
///
/// `ResourceExhausted` is never ordinary: it is h2's own abuse guard ending the connection, as
/// GOAWAY ENHANCE_YOUR_CALM did to 128 streams at a time on stand 380 (vault 386). Its message
/// starts "h2 protocol error", so the substring test alone filed it as normal and kept it out of
/// sight.
fn disconnect_is_normal(code: tonic::Code, message: &str) -> bool {
    if code == tonic::Code::ResourceExhausted {
        return false;
    }
    message.contains("h2 protocol")
        || message.contains("connection closed")
        || message.contains("broken pipe")
        || message.contains("reset by peer")
        || code == tonic::Code::Cancelled
}

async fn send_initial_heartbeat_ack(
    tx: &mpsc::Sender<Result<proto::MessageStreamResponse, Status>>,
    stream_conn_id: uuid::Uuid,
) -> bool {
    let initial_ack_sent = tx.send(Ok(heartbeat_ack_response())).await.is_ok();
    tracing::info!(
        stream_conn_id = %stream_conn_id,
        initial_ack_sent,
        "initial HeartbeatAck dispatched"
    );
    initial_ack_sent
}

#[tonic::async_trait]
impl MessagingService for MessagingGrpcService {
    type MessageStreamStream =
        Pin<Box<dyn Stream<Item = Result<proto::MessageStreamResponse, Status>> + Send + 'static>>;

    async fn message_stream(
        &self,
        request: Request<tonic::Streaming<proto::MessageStreamRequest>>,
    ) -> Result<Response<Self::MessageStreamStream>, Status> {
        let (auth_user_id, auth_device_id) =
            match authed_identity_if_any(request.metadata(), &self.context).await? {
                Some((uid, did)) => (Some(uid), did),
                None => (None, None),
            };
        let in_stream = request.into_inner();
        let context = self.context.clone();

        let channel_capacity = 128;
        #[cfg(all(test, unix, feature = "allocation-profile"))]
        let channel_capacity = crate::sealed_matrix_tests::stream_profile::test_channel_capacity(
            auth_user_id,
            channel_capacity,
        );
        let (tx, rx) = mpsc::channel(channel_capacity);

        tokio::spawn(async move {
            // Per-stream queue clone — avoids contention on the global context.queue mutex.
            // ConnectionManager is Clone and pipelines commands internally, so concurrent
            // XREAD calls from different stream tasks can proceed in parallel.
            let mut stream_queue = context.queue.lock().await.clone();

            // Initialise from auth metadata (Bearer); envelope.sender is never trusted.
            let mut user_id: Option<uuid::Uuid> = auth_user_id;
            // Token device_id selects the per-device mailbox (dual-read with user stream
            // during minimal-server-delivery step 3). None → legacy user-stream only.
            let device_id: Option<String> = auth_device_id;
            // last_stream_id stays None until Subscribe applies since_cursor (or
            // subscribe-grace expires) so the first XREAD does not replay the
            // whole offline retention window. Wakeup/interval polls stay gated
            // until initial_catchup_done.
            let mut catchup = StreamCatchupState::default();

            // Unique ID for this stream connection — used to correlate open/close log lines
            let stream_conn_id = uuid::Uuid::new_v4();
            let stream_opened_at = std::time::Instant::now();
            tracing::info!(
                stream_conn_id = %stream_conn_id,
                user_hash = %construct_config::log_id(user_id.map(|u| u.to_string()).unwrap_or_default()),
                "MessageStream opened",
            );

            // Immediately emit the first stream item so tonic/h2 sends initial
            // response HEADERS at accept time. For server-streaming/bidi RPCs,
            // tonic may otherwise defer HEADERS until the first DATA frame; when
            // the inbox is empty that can be as late as the heartbeat interval.
            if !send_initial_heartbeat_ack(&tx, stream_conn_id).await {
                return;
            }

            // Wakeup channel: Redis pub/sub listener signals us when a new message
            // arrives so we can deliver immediately without waiting for the next poll.
            let (wakeup_tx, mut wakeup_rx) = mpsc::channel::<()>(4);
            // Held for the life of the stream; dropping it releases the channels (`wakeups.rs`).
            let mut wakeup_registration: Option<crate::wakeups::Registration> = None;

            // Fallback poll interval — safety net for any missed pub/sub wakeup.
            // Real-time delivery is handled by the process's WakeupHub (one Redis pub/sub
            // connection with auto-reconnect). This fallback caps worst-case delay if a wakeup signal
            // is missed during the pub/sub subscribe race window (~50ms at stream open).
            let mut poll_interval = tokio::time::interval(STREAM_POLL_FALLBACK);

            // Server-initiated keepalive: send a HeartbeatAck to the client about every
            // `stream_heartbeat_interval_secs`. This keeps the H2 stream active so that
            // the HTTP/2 PING frames fire and NAT/firewalls/VEIL proxies do not silently
            // drop the connection. tonic 0.14 does not expose keepalive_while_idle, so
            // application-level traffic is the only way to maintain idle streams.
            //
            // About, not exactly: each wait is drawn anew (`jittered_heartbeat`). A record
            // every 30.0 s on an otherwise quiet connection is a period an observer can
            // match without reading anything. Since 2026-10-13 this is the only periodic
            // heartbeat on the stream — clients send one at open and no more.
            let heartbeat_base = tokio::time::Duration::from_secs(
                context.config.messaging.stream_heartbeat_interval_secs,
            );
            let heartbeat_sleep = tokio::time::sleep(jittered_heartbeat(heartbeat_base));
            tokio::pin!(heartbeat_sleep);

            // Wait for Subscribe (with optional since_cursor) before the first
            // offline XREAD. iOS sends Subscribe immediately after open; grace
            // covers clients that never Subscribe (poll from stream start).
            let subscribe_grace = tokio::time::sleep(SUBSCRIBE_CATCHUP_GRACE);
            tokio::pin!(subscribe_grace);

            // If user_id is already known from auth metadata, arm inbox wakeup and
            // go live — but do NOT poll yet (wait for Subscribe or grace).
            if let Some(uid) = user_id {
                wakeup_registration = Some(context.wakeups.register(
                    &uid.to_string(),
                    device_id.as_deref(),
                    wakeup_tx.clone(),
                ));
            }

            // Open/close are counted around the loop, not at the RPC entry, so the
            // gauge tracks streams that are actually running rather than requests
            // that arrived. Every exit from the loop below falls through to the
            // decrement — there is no early return between here and there.
            construct_metrics::GRPC_STREAMS_ACTIVE.inc();
            construct_metrics::GRPC_STREAMS_OPENED_TOTAL.inc();

            // The client's frames are read beside this loop, never only when it is free
            // (`stream::read_requests`): a loop waiting on Redis must not leave them in h2.
            let (requests_tx, mut requests) = mpsc::channel(PENDING_REQUESTS);
            let reader = tokio::spawn(read_requests(in_stream, requests_tx));

            let close_reason = 'stream: loop {
                // Lazy inbox wakeup: arm as soon as user_id becomes known.
                // Catch-up poll still waits for Subscribe or grace (not here).
                if wakeup_registration.is_none()
                    && let Some(uid) = user_id
                {
                    wakeup_registration = Some(context.wakeups.register(
                        &uid.to_string(),
                        device_id.as_deref(),
                        wakeup_tx.clone(),
                    ));
                }

                tokio::select! {
                    // Handle incoming requests from client — also catches None (graceful close)
                    result = requests.recv() => {
                        match result {
                            Some(Ok(req)) => {
                                if let Err(e) = handle_stream_request(
                                    req,
                                    &context,
                                    &tx,
                                    &mut user_id,
                                    device_id.as_deref(),
                                    &mut stream_queue,
                                    &mut catchup,
                                ).await {
                                    let status = e.downcast::<Status>().unwrap_or_else(|error| {
                                        tracing::warn!(%error, "Error handling stream request");
                                        if error.is::<construct_queue::InvalidMailboxCursor>() {
                                            Status::invalid_argument(error.to_string())
                                        } else {
                                            Status::internal(error.to_string())
                                        }
                                    });
                                    let _ = tx.send(Err(status)).await;
                                    break 'stream "handler_error";
                                }
                            }
                            Some(Err(e)) => {
                                // Classify the disconnect so we know what's normal vs unexpected
                                let msg = e.message();
                                if disconnect_is_normal(e.code(), msg) {
                                    // Normal: iOS backgrounding / keepalive timeout / client restart
                                    tracing::info!(
                                        code = ?e.code(),
                                        message = %msg,
                                        "MessageStream: client disconnected (normal)"
                                    );
                                    break 'stream "client_disconnect";
                                } else {
                                    tracing::warn!(
                                        code = ?e.code(),
                                        error = %e,
                                        "MessageStream: unexpected stream error"
                                    );
                                    if e.code() == tonic::Code::ResourceExhausted {
                                        // `read_requests` refused the client; it should hear why.
                                        let _ = tx.try_send(Err(e));
                                    }
                                    break 'stream "stream_error";
                                }
                            }
                            None => {
                                // Client closed the request side of the stream gracefully
                                tracing::info!(
                                    "MessageStream: client closed input stream (graceful)",
                                );
                                break 'stream "client_eof";
                            }
                        }
                    }

                    // Subscribe never arrived: catch up from current cursor (usually None
                    // → stream start). Only clients that skip Subscribe take this path.
                    _ = &mut subscribe_grace, if !catchup.initial_catchup_done && user_id.is_some() => {
                        if let Some(uid) = user_id {
                            tracing::debug!(
                                user_id = %uid,
                                last_stream_id = ?catchup.last_stream_id,
                                "Subscribe grace elapsed without Subscribe — offline catch-up"
                            );
                            let resume_with_cursor = catchup.subscribe_with_cursor_seen;
                            if let Err(e) = poll_messages(
                                &mut stream_queue,
                                &context.config.messaging,
                                uid,
                                device_id.as_deref(),
                                &mut catchup,
                                &tx,
                                resume_with_cursor,
                            )
                            .await
                            {
                                tracing::warn!("Grace catch-up poll error: {}", e);
                            }
                        }
                        catchup.initial_catchup_done = true;
                    }

                    // Push: new message arrived — deliver immediately (after initial catch-up)
                    Some(()) = wakeup_rx.recv(), if catchup.initial_catchup_done => {
                        if let Some(uid) = user_id
                            && let Err(e) = poll_messages(
                                &mut stream_queue,
                                &context.config.messaging,
                                uid,
                                device_id.as_deref(),
                                &mut catchup,
                                &tx,
                                false, // routine wakeup, not a resume catch-up
                            )
                            .await
                        {
                            tracing::warn!("Error polling messages after wakeup: {}", e);
                        }
                    }

                    // Fallback poll (covers missed pub/sub events and reconnects)
                    _ = poll_interval.tick(), if catchup.initial_catchup_done => {
                        if let Some(uid) = user_id && let Err(e) = poll_messages(
                                &mut stream_queue,
                                &context.config.messaging,
                                uid,
                                device_id.as_deref(),
                                &mut catchup,
                                &tx,
                                false, // fallback tick, not a resume catch-up
                            ).await {
                                tracing::warn!("Error polling messages: {}", e);
                            }
                        }

                    // Server-initiated keepalive: send a HeartbeatAck so the H2 stream
                    // stays active and tonic's keepalive PINGs are triggered even during
                    // periods with no user messages (idle chats, background app state).
                    _ = &mut heartbeat_sleep => {
                        if tx.send(Ok(heartbeat_ack_response())).await.is_err() {
                            break 'stream "heartbeat_tx_closed";
                        }
                        heartbeat_sleep.as_mut().reset(
                            tokio::time::Instant::now() + jittered_heartbeat(heartbeat_base),
                        );
                    }

                    else => break 'stream "all_channels_closed",
                }
            };

            reader.abort();
            construct_metrics::GRPC_STREAMS_ACTIVE.dec();
            construct_metrics::GRPC_STREAMS_CLOSED_TOTAL
                .with_label_values(&[close_reason])
                .inc();

            let lifetime_secs = stream_opened_at.elapsed().as_secs();
            tracing::info!(
                stream_conn_id = %stream_conn_id,
                user_hash = %construct_config::log_id(user_id.map(|u| u.to_string()).unwrap_or_default()),
                reason = close_reason,
                lifetime_secs,
                "MessageStream closed",
            );
        });

        let output_stream = ReceiverStream::new(rx);
        #[cfg(all(test, unix, feature = "allocation-profile"))]
        if let Some(probe) =
            auth_user_id.and_then(crate::sealed_matrix_tests::stream_profile::OutputProbe::start)
        {
            return Ok(Response::new(Box::pin(tokio_stream::StreamExt::map(
                output_stream,
                move |item| {
                    probe.pulled(&item);
                    item
                },
            )) as Self::MessageStreamStream));
        }
        Ok(Response::new(
            Box::pin(output_stream) as Self::MessageStreamStream
        ))
    }

    async fn send_message(
        &self,
        request: Request<proto::SendMessageRequest>,
    ) -> Result<Response<proto::SendMessageResponse>, Status> {
        // Authenticate the caller before consuming the request body.
        // Legacy sealed sender over SendMessage stays auth-gated until the old
        // transport is fully sunset. The dedicated SendSealedMessage RPC is the
        // only intentional unauthenticated ingress for sealed traffic.
        let authed = authed_identity_if_any(request.metadata(), &self.context).await?;
        let authed_user_id = authed.as_ref().map(|(uid, _)| *uid);
        let authed_device_id = authed.and_then(|(_, device)| device);

        let req = request.into_inner();
        let attempt_id = req.attempt_id.clone();
        let envelope = req
            .message
            .ok_or_else(|| Status::invalid_argument("message is required"))?;

        // ── Sealed Sender path ──────────────────────────────────────────────
        if let Some(sealed) = envelope.sealed_sender {
            require_legacy_sealed_sender_auth(authed_user_id)?;
            if self.context.config.messaging.reject_legacy_sealed_sender {
                construct_metrics::MSG_SEALED_LEGACY_REJECTED_TOTAL.inc();
                return Err(crate::send_checks::sealed_send_requires_unary());
            }
            // The cutover gate (55.1a). Both doors lead to `dispatch_sealed_sender`, so the
            // distinction exists only here — counting inside the dispatch would answer a
            // different question than the one the flip turns on.
            construct_metrics::MSG_SEALED_INGRESS_TOTAL
                .with_label_values(&["legacy_send_message"])
                .inc();
            let resp = dispatch_sealed_sender(&self.context, sealed)
                .await
                .map_err(dispatch_status)?;
            return Ok(Response::new(resp));
        }

        // ── Regular (local) message path ────────────────────────────────────
        let sender = envelope
            .sender
            .ok_or_else(|| Status::invalid_argument("sender is required"))?;
        let sender_id = uuid::Uuid::parse_str(&sender.user_id)
            .map_err(|_| Status::invalid_argument("invalid sender.user_id"))?;

        // Verify that the sender in the envelope matches the authenticated user.
        // Prevents a device from spoofing another user's identity in the message body.
        let authed_id = authed_user_id.ok_or(AuthRefusal::Invalid)?;
        if authed_id != sender_id {
            return Err(Status::permission_denied(
                "sender.user_id does not match authenticated user",
            ));
        }
        let sender_device_id = sentinel_sender_device(
            authed_device_id.as_deref(),
            envelope
                .sender_device
                .as_ref()
                .map(|d| d.device_id.as_str()),
        )?;

        let recipient = envelope
            .recipient
            .ok_or_else(|| Status::invalid_argument("recipient is required"))?;

        validate_payload(&envelope.encrypted_payload).map_err(Status::invalid_argument)?;

        // Use client-provided message_id (echo back per proto contract).
        // Priority: envelope.message_id → idempotency_key → generated UUID.
        let message_id = {
            use construct_server_shared::shared::proto::core::v1 as core;
            match &envelope.message_id_type {
                Some(core::envelope::MessageIdType::MessageId(id)) if !id.is_empty() => id.clone(),
                _ => req
                    .idempotency_key
                    .as_deref()
                    .filter(|k| !k.is_empty())
                    .map(|k| k.to_string())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            }
        };

        use construct_server_shared::message::types::{MessageEnvelope, ProtoEnvelopeContext};
        let recipient_device = core::named_recipient_device(envelope.recipient_device.as_ref());
        let dedup_key = construct_queue::MessageDedupKey::new(
            &sender_id.to_string(),
            &recipient.user_id,
            recipient_device.as_deref(),
            &message_id,
        );

        // ── Early idempotency fast-path ─────────────────────────────────────────
        // Check if this message_id was already dispatched BEFORE touching rate
        // counters.  Client retries after a disconnect share the same message_id,
        // so without this check every retry inflates the hourly rate counter.
        {
            let mut conn = self.context.redis_conn.clone();
            match construct_queue::dispatched_position(&mut conn, &dedup_key).await {
                Ok(dispatched) => {
                    // First time: proceed to the rate check. A retry is answered with the
                    // position the first send was given, so the sender keeps its place.
                    if let Some(position) = core::position_for_retry(dispatched) {
                        tracing::debug!(
                            message_id = %message_id,
                            "send_message: duplicate retry — returning cached success"
                        );
                        construct_metrics::MSG_DEDUP_HIT_TOTAL
                            .with_label_values(&["unary"])
                            .inc();
                        return Ok(Response::new(proto::SendMessageResponse {
                            message_id,
                            message_number: 0,
                            server_timestamp: position.server_ms,
                            success: true,
                            error: None,
                            attempt_id: attempt_id.clone(),
                            intake_verdict: proto::IntakeVerdict::Unspecified as i32,
                            recipient_active_devices: Vec::new(),
                        }));
                    }
                }
                Err(_) => {
                    // Fail-open: Redis unavailable — proceed (may double-count rate).
                    construct_metrics::record_abuse_fail_open("send_dedup");
                }
            }
        }

        // Block check: if recipient has blocked sender → return BLOCKED (not an error status).
        let recipient_id_uuid = uuid::Uuid::parse_str(&recipient.user_id)
            .map_err(|_| Status::invalid_argument("invalid recipient.user_id"))?;
        let blocked = construct_server_shared::db::is_blocked_by(
            &self.context.db_pool,
            &recipient_id_uuid,
            &sender_id,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        if blocked {
            return Ok(Response::new(proto::SendMessageResponse {
                message_id: message_id.clone(),
                message_number: 0,
                server_timestamp: chrono::Utc::now().timestamp_millis(),
                success: false,
                error: Some(proto::MessageError {
                    message_id,
                    error_code: proto::ErrorCode::Blocked.into(),
                    error_message: "Recipient has blocked you".to_string(),
                    retryable: false,
                    retry_after_ms: None,
                }),
                attempt_id: attempt_id.clone(),
                intake_verdict: proto::IntakeVerdict::Unspecified as i32,
                recipient_active_devices: Vec::new(),
            }));
        }

        // Sentinel check: rate limits and spam/ban enforcement, charged to the token's device
        // (`sentinel_sender_device`). Uses device_id (not user_id): sentinel keys are
        // SHA256(pubkey)[0..16].
        let recipient_device_id = envelope
            .recipient_device
            .as_ref()
            .map(|d| d.device_id.as_str())
            .unwrap_or("");

        if let Some(ref sentinel) = self.context.sentinel {
            let target = if !recipient_device_id.is_empty() {
                recipient_device_id
            } else {
                // Recipient device unknown: skip block check, only enforce sender limits.
                sender_device_id
            };
            // In-process call to SentinelCore — no gRPC hop.
            //
            // This fail-open branch is narrower than it looks: a Redis failure in the quota
            // path does not surface here as `Err`. `charge_window` degrades to per-instance
            // limits instead (sends continue, counted as `sentinel_degraded*` fail-opens), so
            // only errors before that point (trust lookup, block lookup) reach this arm.
            let (allowed, reason, retry_after) = match core::send_permission(
                sentinel,
                sender_device_id,
                target,
                &sender_id.to_string(),
                &recipient.user_id,
            )
            .await
            {
                Ok(perm) => (perm.allowed, perm.denial_reason, perm.retry_after_seconds),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "SentinelCore::check_send_permission failed — failing open"
                    );
                    construct_metrics::record_abuse_fail_open("sentinel");
                    (true, String::new(), 0)
                }
            };

            if !allowed {
                if retry_after > 0 {
                    tracing::info!(
                        sender_hash = %construct_config::log_id(sender_id),
                        retry_after_secs = retry_after,
                        reason = %reason,
                        "Sentinel: send denied (rate limited)",
                    );
                    return Ok(Response::new(proto::SendMessageResponse {
                        message_id: message_id.clone(),
                        message_number: 0,
                        server_timestamp: chrono::Utc::now().timestamp_millis(),
                        success: false,
                        error: Some(proto::MessageError {
                            message_id,
                            error_code: proto::ErrorCode::RateLimit.into(),
                            error_message: reason,
                            retryable: true,
                            retry_after_ms: Some((retry_after * 1000).into()),
                        }),
                        attempt_id: attempt_id.clone(),
                        intake_verdict: proto::IntakeVerdict::Unspecified as i32,
                        recipient_active_devices: Vec::new(),
                    }));
                } else {
                    tracing::info!(
                        sender_hash = %construct_config::log_id(sender_id),
                        reason = %reason,
                        "Sentinel: send denied (banned or blocked)",
                    );
                    return Ok(Response::new(proto::SendMessageResponse {
                        message_id: message_id.clone(),
                        message_number: 0,
                        server_timestamp: chrono::Utc::now().timestamp_millis(),
                        success: false,
                        error: Some(proto::MessageError {
                            message_id,
                            error_code: proto::ErrorCode::Blocked.into(),
                            error_message: reason,
                            retryable: false,
                            retry_after_ms: None,
                        }),
                        attempt_id: attempt_id.clone(),
                        intake_verdict: proto::IntakeVerdict::Unspecified as i32,
                        recipient_active_devices: Vec::new(),
                    }));
                }
            }
        }

        // ── TrustLevel + rate limiting ─────────────────────────────────────────
        // Fail-open: if Redis is unavailable we skip rate checks and default to
        // TrustLevel::Trusted so no messages are lost due to a Redis hiccup.
        let t_rate = std::time::Instant::now();
        if let Ok(mut redis_conn) = self.context.redis_conn().await {
            let trust = crate::trust::get_trust_level(
                &mut redis_conn,
                &self.context.db_pool,
                sender_id,
                &self.context.config.messaging,
            )
            .await;

            let limited = crate::trust::check_send_limits(
                &mut redis_conn,
                trust,
                &self.context.config.messaging,
                &sender_id.to_string(),
                &recipient.user_id,
            )
            .await;

            if let Some((limit, retry)) = limited {
                return Ok(Response::new(proto::SendMessageResponse {
                    message_id: message_id.clone(),
                    message_number: 0,
                    server_timestamp: chrono::Utc::now().timestamp_millis(),
                    success: false,
                    error: Some(crate::trust::rate_limited_error(
                        &message_id,
                        &sender_id.to_string(),
                        limit,
                        retry,
                    )),
                    attempt_id: attempt_id.clone(),
                    intake_verdict: proto::IntakeVerdict::Unspecified as i32,
                    recipient_active_devices: Vec::new(),
                }));
            }
        } else {
            // Redis connect failed — trust defaults to Trusted, limits skipped.
            construct_metrics::record_abuse_fail_open("rate_trust");
            tracing::warn!("Redis unavailable for trust/rate checks — failing open (Trusted)");
        }

        let t_dispatch = std::time::Instant::now();
        let rate_ms = t_dispatch.duration_since(t_rate).as_millis();
        let msg_envelope = MessageEnvelope::from_proto_envelope(&ProtoEnvelopeContext {
            sender_id: sender_id.to_string(),
            recipient_id: recipient.user_id.clone(),
            message_id: message_id.clone(),
            encrypted_payload: envelope.encrypted_payload.to_vec(),
            content_type: envelope.content_type,
            // Carried across the boundary rather than dropped: until now the only
            // reader of this field was the Sentinel check above, so a sender that
            // named a device was answered by a write to every device of the account.
            recipient_device,
        });
        // Do not set max_queue_len from sender trust. Redis MAXLEN trims the
        // recipient's whole inbox; new-account volume is hourly_limit_*.

        let position = core::dispatch_envelope(
            &self.context,
            msg_envelope,
            self.context.notification_context.clone(),
            // Nothing has read this account's devices: the unsealed path answers no device list.
            core::DeviceTargets::LookUp,
        )
        .await
        .map_err(dispatch_status)?;

        let dispatch_inner_ms = t_dispatch.elapsed().as_millis();
        tracing::info!(
            rate_ms,
            dispatch_ms = dispatch_inner_ms,
            total_ms = t_rate.elapsed().as_millis(),
            "send_message dispatch complete"
        );

        Ok(Response::new(proto::SendMessageResponse {
            message_id,
            message_number: 0,
            server_timestamp: position.server_ms,
            success: true,
            error: None,
            attempt_id,
            intake_verdict: proto::IntakeVerdict::Unspecified as i32,
            recipient_active_devices: Vec::new(),
        }))
    }

    /// SendSealedMessage — stealth-sealed-sender-v2 Phase 2: unauthenticated sealed
    /// send. Deliberately does NOT call `extract_authed_user_id` — anti-abuse is
    /// per-IP rate limiting here plus Privacy Pass token redemption + delivery-tag
    /// replay checking inside `dispatch_sealed_sender` (Phase 1, unchanged).
    async fn send_sealed_message(
        &self,
        request: Request<proto::SendSealedMessageRequest>,
    ) -> Result<Response<proto::SendMessageResponse>, Status> {
        let client_ip = extract_client_ip(request.metadata());
        if check_sealed_ip_limit(&self.context, &client_ip).await == SealedIpDecision::Limited {
            return Err(Status::resource_exhausted(
                "sealed-sender rate limit exceeded for this IP",
            ));
        }

        let req = request.into_inner();
        let attempt_id = req.attempt_id.clone();
        let sealed = req
            .sealed_sender
            .ok_or_else(|| Status::invalid_argument("sealed_sender is required"))?;

        // Counted at the same point as the legacy door above — payload in hand, before
        // dispatch — so the two labels are comparable. A request refused by the per-IP limit
        // above never reaches here, and it is not a sealed send that arrived.
        construct_metrics::MSG_SEALED_INGRESS_TOTAL
            .with_label_values(&["sealed_rpc"])
            .inc();

        let mut resp = dispatch_sealed_sender(&self.context, sealed)
            .await
            .map_err(dispatch_status)?;
        resp.attempt_id = attempt_id;
        Ok(Response::new(resp))
    }

    /// PublishIntakeTags — the recipient tells this server which intake tags its account
    /// accepts, so envelopes from vouched contacts owe no Privacy Pass token.
    ///
    /// The account comes from the caller's own credentials and never from the request body.
    /// A request-supplied id would make publishing a way to vouch for someone *else's*
    /// incoming traffic — the one thing this RPC must not permit.
    ///
    /// Entries are dropped individually rather than failing the call: an epoch already past
    /// its grace, a tag of the wrong length, or a window longer than the cap each land as a
    /// smaller `accepted` count. A publish that is partly usable beats one that is refused,
    /// because the cost of refusing is that the client's contacts pay tokens. The generation
    /// decides replace / add / refuse (`intake::publish_tags`).
    async fn publish_intake_tags(
        &self,
        request: Request<proto::PublishIntakeTagsRequest>,
    ) -> Result<Response<proto::PublishIntakeTagsResponse>, Status> {
        let user_id = extract_authed_user_id(request.metadata(), &self.context).await?;

        let req = request.into_inner();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // The publisher's id arrives as a `Uuid` and the sender's arrives as a wire `String`, and
        // they have to meet at one Redis key. `Uuid::to_string` is lowercase hyphenated, which is
        // the canonical form `tag_key` normalises both sides to — so the two spellings converge
        // rather than silently producing two keyspaces, one written and one read.
        let account = user_id.to_string();
        let tags = crate::intake::publishable_tags(
            req.tags.into_iter().map(|entry| (entry.epoch, entry.tag)),
            now_unix,
        );
        let mut conn = self.context.redis_conn.clone();
        // One script, so it either landed or it did not: an error is reported, not a partial
        // count, and the caller's retry (a whole window, idempotent) is the recovery.
        let (current_generation, accepted, outcome) =
            crate::intake::publish_tags(&mut conn, &account, req.generation, &tags)
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "intake tag publish failed");
                    Status::unavailable("intake tag store unavailable")
                })?;
        construct_metrics::MSG_INTAKE_PUBLISH_TOTAL
            .with_label_values(&[outcome.as_label()])
            .inc();
        if current_generation > req.generation {
            tracing::info!(
                sent = req.generation,
                current = current_generation,
                "intake publish below the account's generation — nothing stored"
            );
        }

        Ok(Response::new(proto::PublishIntakeTagsResponse {
            accepted,
            current_generation,
        }))
    }

    /// GetIntakeState — the caller's own account: the generation the server holds and whether
    /// any tag is live for the current epoch. Own account only, from the credentials: another
    /// account's generation would say when it last rotated, i.e. when it last blocked someone.
    async fn get_intake_state(
        &self,
        request: Request<proto::GetIntakeStateRequest>,
    ) -> Result<Response<proto::GetIntakeStateResponse>, Status> {
        let user_id = extract_authed_user_id(request.metadata(), &self.context).await?;
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut conn = self.context.redis_conn.clone();
        let (generation, has_tags_for_current_epoch) =
            crate::intake::intake_state(&mut conn, &user_id.to_string(), now_unix)
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "intake state read failed");
                    Status::unavailable("intake tag store unavailable")
                })?;
        Ok(Response::new(proto::GetIntakeStateResponse {
            generation,
            has_tags_for_current_epoch,
        }))
    }

    async fn edit_message(
        &self,
        request: Request<proto::EditMessageRequest>,
    ) -> Result<Response<proto::EditMessageResponse>, Status> {
        // Extract authenticated sender_id from x-user-id header or Bearer token (+ blocklist check)
        let sender_id = extract_authed_user_id(request.metadata(), &self.context).await?;

        let _req = request.into_inner();

        // Telemetry: detect usage of the deprecated EditMessage RPC before removal.
        construct_metrics::LEGACY_EDIT_USAGE_TOTAL
            .with_label_values(&["edit_message_rpc"])
            .inc();
        tracing::warn!(
            sender_hash = %construct_config::log_id(sender_id),
            "Deprecated EditMessage RPC called; edits should be sent as encrypted MessageContent.edit",
        );

        Err(Status::unimplemented(
            "EditMessage is deprecated: embed the edit reference inside the encrypted MessageContent.edit payload",
        ))
    }

    // =========================================================================
    // Reactions RPCs (Stubs)
    // =========================================================================

    async fn add_reaction(
        &self,
        _request: Request<proto::AddReactionRequest>,
    ) -> Result<Response<proto::AddReactionResponse>, Status> {
        Err(Status::unimplemented(
            "AddReaction is deprecated: send reactions as encrypted MessageContent.reaction messages",
        ))
    }

    async fn remove_reaction(
        &self,
        _request: Request<proto::RemoveReactionRequest>,
    ) -> Result<Response<proto::RemoveReactionResponse>, Status> {
        Err(Status::unimplemented(
            "RemoveReaction is deprecated: send reactions as encrypted MessageContent.reaction messages",
        ))
    }

    async fn get_pending_messages(
        &self,
        request: Request<proto::GetPendingMessagesRequest>,
    ) -> Result<Response<proto::GetPendingMessagesResponse>, Status> {
        let (user_uuid, device_id) =
            extract_authed_identity(request.metadata(), &self.context).await?;
        let user_id = user_uuid.to_string();

        let req = request.into_inner();
        let limit = usize::try_from(req.limit.unwrap_or(50).min(100))
            .map_err(|_| Status::invalid_argument("limit must not be negative"))?;
        let since = req.since_cursor.as_deref();

        // Hold the lock only for XREAD — release immediately after so other handlers
        // are not blocked during the message-building loop below.
        //
        // since_cursor is a *read offset only* (no XTRIM). With device_id, dual-read
        // merges device + user streams (minimal-server-delivery step 3).
        if let Some(cursor) = since
            && !cursor.is_empty()
            && !is_valid_mailbox_cursor(cursor)
        {
            if cursor.starts_with("mc") {
                return Err(Status::invalid_argument("invalid mailbox cursor"));
            }
            tracing::warn!(
                cursor = %cursor,
                "Ignoring invalid legacy since_cursor on GetPendingMessages (expected mailbox cursor)"
            );
        }
        let since = since.filter(|c| !c.is_empty() && is_valid_mailbox_cursor(c));

        let mode = if device_id.as_deref().filter(|d| !d.is_empty()).is_some() {
            "device_merge"
        } else {
            "user_only"
        };
        let page = {
            let mut queue = self.context.queue.lock().await;
            queue
                .read_mailbox_messages(&user_id, device_id.as_deref(), since, since, limit)
                .await
                .map_err(|e| Status::internal(format!("Failed to read messages: {}", e)))?
        };
        // The device is reading its mailbox: whatever push announced these messages is consumed,
        // so the next envelope may push again. Failure is harmless — the marker expires.
        if let Some(device) = device_id.as_deref().filter(|d| !d.is_empty()) {
            let _ = self
                .context
                .queue
                .lock()
                .await
                .clear_push_outstanding(device)
                .await;
        }
        // Taken from the page, not from what survives the receipt filter below: a full page of
        // receipts used to report has_more=false and stall offline catch-up, and a page stopped
        // at a sibling-filled user read is short and still not the end.
        let next_cursor = page.resume_cursor().encode();
        let has_more = page.has_more;
        let stream_messages = page.entries;
        construct_metrics::MSG_MAILBOX_READ_TOTAL
            .with_label_values(&["pending", mode])
            .inc();
        if !page.user_only_ids.is_empty() {
            construct_metrics::MSG_MAILBOX_USER_ONLY_ENTRIES_TOTAL
                .with_label_values(&["pending"])
                .inc_by(page.user_only_ids.len() as u64);
            // See the twin in `stream.rs`: the ids are the finding, the count only says there
            // was one.
            tracing::warn!(
                user_hash = %construct_config::log_id(&user_id),
                device_hash = %construct_config::log_id(device_id.as_deref().unwrap_or("")),
                mailbox_mode = mode,
                "mailbox cutover blocker: delivered from the user stream, absent from the device stream",
            );
        }
        if page.sibling_skipped > 0 {
            construct_metrics::MSG_MAILBOX_SIBLING_ENTRIES_SKIPPED_TOTAL
                .with_label_values(&["pending"])
                .inc_by(page.sibling_skipped as u64);
        }

        // encrypted_payload is opaque — server never reads crypto params from it.
        // Sort is by server timestamp (already chronological from Redis stream). The cursor is
        // a Redis stream ID (millisecond timestamp), not env.timestamp (Unix seconds) — using
        // seconds caused all messages to be re-delivered on every GetPendingMessages call.
        let messages: Vec<proto::PendingMessage> = stream_messages
            .into_iter()
            .filter_map(|(_, env)| {
                let env = env?; // skip corrupt / wrong-recipient entries
                use construct_server_shared::message::types::MessageType;
                use construct_server_shared::shared::proto::core::v1 as core;

                // Receipts are ephemeral and must be delivered via active MessageStream only.
                // Returning stale receipts here would confuse clients (undecryptable payload).
                if matches!(env.message_type, MessageType::Receipt) {
                    return None;
                }

                let content_type = if let Some(ct) = env.proto_content_type {
                    core::ContentType::try_from(ct).unwrap_or(core::ContentType::E2eeSignal)
                } else {
                    match env.message_type {
                        MessageType::ControlMessage => {
                            match std::str::from_utf8(&env.encrypted_payload).unwrap_or("") {
                                "SESSION_RESET" | "END_SESSION" => core::ContentType::SessionReset,
                                "KEY_SYNC" => core::ContentType::KeySync,
                                _ => core::ContentType::E2eeSignal,
                            }
                        }
                        _ => core::ContentType::E2eeSignal,
                    }
                };

                // Control labels are not ciphertext — send empty bytes to the client.
                // E2EE path: encrypted_payload is already raw bytes after dual-deser.
                let payload_bytes = match content_type {
                    core::ContentType::SessionReset | core::ContentType::KeySync => vec![],
                    _ => env.encrypted_payload,
                };

                Some(proto::PendingMessage {
                    message_id: env.message_id,
                    sender_id: if env.is_sealed_sender {
                        String::new()
                    } else {
                        env.sender_id
                    },
                    encrypted_payload: if env.is_sealed_sender {
                        vec![]
                    } else {
                        payload_bytes
                    },
                    timestamp: env.timestamp,
                    content_type: content_type.into(),
                    sealed_inner_data: if env.is_sealed_sender {
                        env.sealed_inner.unwrap_or_default()
                    } else {
                        vec![]
                    },
                })
            })
            .collect();

        // Said, not hidden: what the queue trimmed after this cursor never arrives
        // (decisions/mailbox-gap-is-reported.md). Best effort — a failed check is no gap.
        let gap = match since {
            Some(cursor) => {
                let mut queue = self.context.queue.lock().await;
                match queue
                    .mailbox_gap(&user_id, device_id.as_deref(), cursor)
                    .await
                {
                    Ok(gap) => gap,
                    Err(e) => {
                        tracing::warn!(error = %e, "mailbox gap check failed");
                        None
                    }
                }
            }
            None => None,
        };
        if gap.is_some() {
            construct_metrics::MSG_MAILBOX_GAP_REPORTED_TOTAL
                .with_label_values(&["pending"])
                .inc();
        }

        Ok(Response::new(proto::GetPendingMessagesResponse {
            messages,
            next_cursor,
            has_more,
            gap: gap.map(|g| proto::MailboxGap {
                after_cursor: g.after_cursor,
                resumes_at: g.resumes_at,
            }),
        }))
    }

    async fn request_key_sync(
        &self,
        request: Request<proto::RequestKeySyncRequest>,
    ) -> Result<Response<proto::RequestKeySyncResponse>, Status> {
        let sender_id = extract_authed_user_id(request.metadata(), &self.context).await?;

        let recipient_user_id = request.into_inner().recipient_user_id;
        if recipient_user_id.is_empty() {
            return Err(Status::invalid_argument("recipient_user_id is required"));
        }

        use construct_server_shared::message::types::MessageEnvelope;
        let envelope =
            MessageEnvelope::new_key_sync(sender_id.to_string(), recipient_user_id.clone());

        // Fan out like every other delivery. Writing the user stream directly was the last
        // path that bypassed the mailbox: it survives today only because dual-read still
        // reads that stream, and `MSG_MAILBOX_USER_WRITE=0` would make KEY_SYNC undeliverable
        // without a single error — the flag exists to be flipped by ops, so this cannot
        // depend on it staying on.
        let device_ids =
            core::fetch_recipient_device_ids_for_user(&self.context.db_pool, &recipient_user_id)
                .await;
        let mut queue = self.context.queue.lock().await;
        queue
            .write_message_to_device_streams(&recipient_user_id, &device_ids, &envelope)
            .await
            .map_err(|e| Status::internal(format!("Failed to queue KEY_SYNC: {e}")))?;

        // One person per line: who asked whom is an edge (vault task 391).
        tracing::info!(
            recipient_hash = %construct_config::log_id(&recipient_user_id),
            devices = device_ids.len(),
            "KEY_SYNC queued",
        );

        Ok(Response::new(proto::RequestKeySyncResponse {}))
    }
}

// ============================================================================
// Auth Helpers
// ============================================================================

fn require_legacy_sealed_sender_auth(authed_user_id: Option<uuid::Uuid>) -> Result<(), Status> {
    if authed_user_id.is_some() {
        Ok(())
    } else {
        Err(Status::unauthenticated(
            "legacy sealed sender over SendMessage requires authentication; use SendSealedMessage for unauthenticated sealed transport",
        ))
    }
}

/// What the blocklist says about a credential that verified.
///
/// Separate from [`extract_authed_identity`] so the decision can be tested without Redis: the
/// reads answer two booleans or fail, and what that means for the caller is this table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlocklistRefusal {
    /// `invalidated_token:{jti}` is set — the token was logged out.
    TokenInvalidated,
    /// `revoked_device:{device}` is set — every token of that device is dead.
    DeviceRevoked,
    /// The markers could not be read. Refused, with the reason carried out so it can be logged:
    /// an unreadable blocklist is not a clean one.
    Unavailable(String),
}

/// Refuse unless both markers were read and neither is set.
///
/// The token's own blocklist entry is reported first when both are set, which is the order the two
/// separate reads used to be made in — a logged-out token on a revoked device is named as logged
/// out, and no refusal turns into an acceptance because of which key was written.
pub(crate) fn blocklist_refusal(
    standing: Result<construct_queue::BlocklistStanding, String>,
) -> Option<BlocklistRefusal> {
    match standing {
        Err(e) => Some(BlocklistRefusal::Unavailable(e)),
        Ok(s) if s.token_invalidated => Some(BlocklistRefusal::TokenInvalidated),
        Ok(s) if s.device_revoked => Some(BlocklistRefusal::DeviceRevoked),
        Ok(_) => None,
    }
}

/// Why a caller has no identity. The two are told apart because the client acts on the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthRefusal {
    /// No token, or one that is worth nothing.
    Invalid,
    /// The blocklist could not be read, so nothing is known about the token.
    Unchecked,
}

impl From<AuthRefusal> for Status {
    /// `UNAUTHENTICATED` on an outage fails the message for good and starts a sign-in
    /// (construct-core `rules/src/send_failure.rs`). `CANCELLED` queues it, for the reason in
    /// [`dispatch_status`] (vault todo 390).
    fn from(refusal: AuthRefusal) -> Self {
        match refusal {
            AuthRefusal::Invalid => Status::unauthenticated("Missing or invalid authentication"),
            AuthRefusal::Unchecked => Status::cancelled("cannot verify token"),
        }
    }
}

/// Extract the authenticated user UUID from gRPC request metadata.
///
/// Requires a cryptographically verified Bearer access token (PASETO).
/// Optional `x-user-id` must match `claims.sub` when present (spoof guard).
/// Always checks the Redis revocation blocklist (fail-closed on Redis error).
///
/// Returns `(user_id, device_id_from_claims)`; `device_id` selects the per-device mailbox.
/// Refuses with `Invalid` when auth is missing, invalid or revoked, and with `Unchecked` when
/// Redis did not answer. Neither lets the caller in.
///
/// **Not trusted:** client-supplied `x-user-id` alone (Caddy does not inject
/// or strip this header — treating it as identity was an auth bypass).
pub(crate) async fn extract_authed_identity(
    metadata: &tonic::metadata::MetadataMap,
    context: &MessagingServiceContext,
) -> Result<(uuid::Uuid, Option<String>), AuthRefusal> {
    let claims =
        construct_server_shared::auth_utils::verify_access_token(&context.auth_manager, metadata)
            .map_err(|_| AuthRefusal::Invalid)?;
    let user_id = uuid::Uuid::parse_str(&claims.sub).map_err(|_| AuthRefusal::Invalid)?;

    // Fail-closed: reject if Redis is unavailable, the JTI is blocklisted, or the device was
    // revoked (covers all outstanding tokens for that device_id).
    //
    // Both markers in one `MGET`, and on the lock-free connection rather than `context.queue`:
    // this is the only Redis work every authenticated call does, so a queue mutex held here would
    // make the cheapest check the most contended one — an authenticated send would wait behind
    // another send's mailbox fan-out before it was even allowed to look at the blocklist.
    let mut conn = context.redis_conn.clone();
    let standing =
        construct_queue::blocklist_standing(&mut conn, &claims.jti, claims.device_id.as_deref())
            .await
            .map_err(|e| e.to_string());

    match blocklist_refusal(standing) {
        None => Ok((user_id, claims.device_id.clone())),
        Some(BlocklistRefusal::TokenInvalidated) => {
            tracing::warn!("Rejected revoked access token in gRPC auth");
            Err(AuthRefusal::Invalid)
        }
        Some(BlocklistRefusal::DeviceRevoked) => {
            tracing::warn!(
                device_hash = %construct_config::log_id(claims.device_id.as_deref().unwrap_or("")),
                "Rejected access token for revoked device",
            );
            Err(AuthRefusal::Invalid)
        }
        Some(BlocklistRefusal::Unavailable(error)) => {
            construct_metrics::AUTH_FAILURES_TOTAL
                .with_label_values(&["revocation_unavailable"])
                .inc();
            tracing::warn!(error = %error, "Blocklist check failed — the caller is told to retry");
            Err(AuthRefusal::Unchecked)
        }
    }
}

/// [`extract_authed_identity`] for a call that decides itself what a caller without a token may
/// do. An outage is not such a caller: taken for one, it opened `MessageStream`s bound to no
/// account, which get heartbeats and no messages for as long as they live.
async fn authed_identity_if_any(
    metadata: &tonic::metadata::MetadataMap,
    context: &MessagingServiceContext,
) -> Result<Option<(uuid::Uuid, Option<String>)>, AuthRefusal> {
    match extract_authed_identity(metadata, context).await {
        Ok(identity) => Ok(Some(identity)),
        Err(AuthRefusal::Invalid) => Ok(None),
        Err(refusal @ AuthRefusal::Unchecked) => Err(refusal),
    }
}

async fn extract_authed_user_id(
    metadata: &tonic::metadata::MetadataMap,
    context: &MessagingServiceContext,
) -> Result<uuid::Uuid, AuthRefusal> {
    extract_authed_identity(metadata, context)
        .await
        .map(|(uid, _)| uid)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    /// The two messages seen on stand 380 (vault 386) and the ordinary goodbyes.
    #[test]
    fn h2_abuse_guard_is_not_a_normal_disconnect() {
        use super::disconnect_is_normal;
        use tonic::Code;
        assert!(!disconnect_is_normal(
            Code::ResourceExhausted,
            "h2 protocol error: error reading a body from connection"
        ));
        assert!(disconnect_is_normal(
            Code::Cancelled,
            "operation was canceled"
        ));
        assert!(disconnect_is_normal(
            Code::Unknown,
            "h2 protocol error: stream no longer needed"
        ));
        assert!(disconnect_is_normal(
            Code::Unavailable,
            "connection reset by peer"
        ));
        assert!(!disconnect_is_normal(Code::Internal, "decode error"));
    }

    #[test]
    fn heartbeat_waits_vary_and_stay_inside_two_thirds_to_four_thirds() {
        let base = std::time::Duration::from_secs(30);
        let waits: Vec<_> = (0..200).map(|_| super::jittered_heartbeat(base)).collect();
        assert!(
            waits
                .iter()
                .all(|w| *w >= std::time::Duration::from_secs(20)
                    && *w <= std::time::Duration::from_secs(40))
        );
        let distinct: std::collections::HashSet<_> = waits.iter().collect();
        assert!(distinct.len() > 50, "a fixed period is what this removes");
    }

    #[test]
    fn a_zero_base_is_not_a_panic() {
        assert_eq!(
            super::jittered_heartbeat(std::time::Duration::ZERO),
            std::time::Duration::ZERO
        );
    }

    use super::*;

    #[tokio::test]
    async fn test_send_initial_heartbeat_ack_dispatches_immediately() {
        let (tx, mut rx) = mpsc::channel(1);
        let stream_conn_id = uuid::Uuid::new_v4();

        assert!(send_initial_heartbeat_ack(&tx, stream_conn_id).await);

        let item = tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv())
            .await
            .expect("initial HeartbeatAck must be queued without waiting for heartbeat interval")
            .expect("channel must contain one item")
            .expect("initial HeartbeatAck must be Ok");

        match item.response {
            Some(proto::message_stream_response::Response::HeartbeatAck(ack)) => {
                assert_eq!(ack.timestamp, 0);
                assert!(ack.server_timestamp > 0);
            }
            other => panic!("expected initial HeartbeatAck, got {other:?}"),
        }
    }

    #[test]
    fn test_legacy_sealed_sender_requires_auth() {
        let err = require_legacy_sealed_sender_auth(None).expect_err("auth must be required");
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn test_legacy_sealed_sender_accepts_authenticated_user() {
        require_legacy_sealed_sender_auth(Some(uuid::Uuid::new_v4()))
            .expect("authenticated legacy sealed sender must be allowed");
    }
}

#[cfg(test)]
mod sealed_dispatch_error_tests {
    use super::*;

    #[test]
    fn token_rejected_maps_to_failed_precondition_with_prefix() {
        let err = anyhow::Error::new(TokenRejected {
            label: "missing_token",
        });
        let status = dispatch_status(err);
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), "privacy_pass:missing_token");
    }

    /// U3 — every redeem label must surface as a stable `privacy_pass:{label}` status.
    #[test]
    fn all_token_rejected_labels_map_to_failed_precondition() {
        for label in [
            "missing_token",
            "invalid_token",
            "double_spent",
            "decrypt_failed",
            "redis_error",
            "not_configured",
            "unit_exhausted",
        ] {
            let status = dispatch_status(anyhow::Error::new(TokenRejected { label }));
            assert_eq!(
                status.code(),
                tonic::Code::FailedPrecondition,
                "label {label}"
            );
            assert_eq!(
                status.message(),
                format!("privacy_pass:{label}"),
                "label {label}"
            );
        }
    }

    /// The client's queue-or-fail decision hangs on this code. Through the context the dispatch
    /// adds, and only for the mailbox: a fault of ours that a retry cannot cure must not wait
    /// in a queue for ever.
    #[test]
    fn an_unconfirmed_mailbox_write_is_cancelled_and_names_no_cause() {
        let status = dispatch_status(
            anyhow::anyhow!("connection refused (127.0.0.1:6379)")
                .context(construct_queue::MailboxUnavailable)
                .context("Failed to deliver message"),
        );
        assert_eq!(status.code(), tonic::Code::Cancelled);
        assert_eq!(status.message(), "mailbox unavailable");
    }

    #[test]
    fn other_errors_stay_internal() {
        let status = dispatch_status(anyhow::anyhow!("redis down"));
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.message(), "redis down");
    }

    /// The blocklist is the one check every authenticated call pays for, so the table that turns
    /// its two reads into a decision is here rather than behind a live Redis. Each row is a
    /// mutation: flipping any arm accepts a credential the old two-`EXISTS` pair refused.
    #[test]
    fn a_revoked_credential_is_refused_and_a_clear_one_is_not() {
        use super::{BlocklistRefusal, blocklist_refusal};
        use construct_queue::BlocklistStanding;

        let clear = |token_invalidated, device_revoked| BlocklistStanding {
            token_invalidated,
            device_revoked,
        };

        assert_eq!(
            blocklist_refusal(Ok(clear(false, false))),
            None,
            "nothing set"
        );
        assert_eq!(
            blocklist_refusal(Ok(clear(true, false))),
            Some(BlocklistRefusal::TokenInvalidated)
        );
        assert_eq!(
            blocklist_refusal(Ok(clear(false, true))),
            Some(BlocklistRefusal::DeviceRevoked)
        );
        assert_eq!(
            blocklist_refusal(Ok(clear(true, true))),
            Some(BlocklistRefusal::TokenInvalidated),
            "both set: named as logged out, the order the two separate reads made it"
        );
    }

    /// A Redis error is a refusal, not a pass. This is the arm that a mutation to `Ok(_) => None`
    /// would silently turn into "any token is valid while Redis is down".
    #[test]
    fn an_unreadable_blocklist_refuses_the_credential() {
        use super::{BlocklistRefusal, blocklist_refusal};

        match blocklist_refusal(Err("connection refused".to_string())) {
            Some(BlocklistRefusal::Unavailable(reason)) => {
                assert_eq!(
                    reason, "connection refused",
                    "the reason is carried for the log"
                )
            }
            other => panic!("an unreadable blocklist must refuse, got {other:?}"),
        }
    }

    #[test]
    fn token_rejected_display_prefix_survives_anyhow_to_string() {
        // The stream path sends `e.to_string()` in MessageError.error_message —
        // the client parses the "privacy_pass:" prefix there.
        let err = anyhow::Error::new(TokenRejected {
            label: "double_spent",
        });
        assert_eq!(err.to_string(), "privacy_pass:double_spent");
    }
}
