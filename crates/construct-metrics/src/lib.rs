//! Prometheus metrics for Construct server
//!
//! Provides centralized metrics collection for monitoring:
//! - Message delivery
//! - Service health and build identity
//! - OTPK inventory across the fleet
//! - Active gRPC message streams
//!
//! What is deliberately NOT here: anything only a client can observe. Session
//! setup, healing, END_SESSION and Key Transparency proofs all happen inside
//! the E2EE envelope, and a server-side counter for them could only be filled
//! by clients reporting on themselves. Declarations for those existed here
//! until 2026-08-13 with no producer, and a Grafana row was built on them.

use anyhow::Result;
use once_cell::sync::Lazy;
use prometheus::{
    Encoder, GaugeVec, Histogram, IntCounter, IntCounterVec, IntGauge, TextEncoder, opts,
    register_gauge_vec, register_histogram, register_int_counter, register_int_counter_vec,
    register_int_gauge,
};

// ============================================================================
// Message Metrics
// ============================================================================

/// Total number of messages sent
pub static MESSAGES_SENT_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_messages_sent_total",
        "Total number of messages sent"
    ))
    .expect("Failed to register MESSAGES_SENT_TOTAL metric")
});

/// Legacy edit RPC usage counter.
/// Incremented when a client calls the deprecated EditMessage RPC.
/// Used to gauge fleet migration before the RPC is fully removed.
pub static LEGACY_EDIT_USAGE_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_legacy_edit_usage_total",
            "Deprecated EditMessage RPC usage by source"
        ),
        &["source"]
    )
    .expect("Failed to register LEGACY_EDIT_USAGE_TOTAL metric")
});

/// Histogram of message delivery times
pub static MESSAGE_DELIVERY_TIME: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "construct_message_delivery_time_seconds",
        "Histogram of message delivery times"
    )
    .expect("Failed to register MESSAGE_DELIVERY_TIME metric")
});

// ============================================================================
// Gateway Metrics
// ============================================================================

// `gateway_requests_total`, `gateway_request_duration_seconds` and
// `gateway_circuit_breaker_state` were removed on 2026-08-13. They were declared
// when the gateway proxied the API; it no longer does — its router serves
// /health, /metrics and /.well-known, and every real request goes
// client → Caddy → service over h2c. Instrumenting them would have measured
// health checks and called it request latency.
//
// Per-request latency and errors now come from Caddy itself
// (`caddy_http_requests_total`, `caddy_http_request_duration_seconds`), which is
// the only process that sees them. See the `metrics` global option and the
// `:2020` block in ops/Caddyfile, and the `caddy` scrape job.

/// Service health status (1=healthy, 0=unhealthy)
/// Which build is running, as labels on a constant 1.
///
/// The standard Prometheus `*_build_info` pattern: the value carries no
/// information, the labels do. It exists because the workspace semver could not
/// answer "what is deployed?" — it only moves on a manual bump, so many commits
/// share one number. `count(count by (commit) (construct_build_info)) > 1` then
/// means a partial rollout: some containers on the old image, some on the new.
pub static BUILD_INFO: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        opts!(
            "construct_build_info",
            "Build identity of the running binary (always 1; read the labels)"
        ),
        &["service", "version", "commit"]
    )
    .expect("Failed to register BUILD_INFO metric")
});

/// Until when this process may log at `debug` in production (Unix seconds); 0 when it does not.
/// Production applies `debug` only with `LOG_DEBUG_UNTIL` at most a day ahead and reads the filter
/// once, at start, so a process still exporting a past value is still writing debug lines:
/// `LogDebugPastDeadline` (ops/prometheus/alerts.yml). construct_config::log_level, vault 391.
pub static LOG_DEBUG_UNTIL_SECONDS: Lazy<prometheus::Gauge> = Lazy::new(|| {
    prometheus::register_gauge!(
        "construct_log_debug_until_seconds",
        "Unix time at which this process's production debug logging must end; 0 when it logs at info"
    )
    .expect("Failed to register LOG_DEBUG_UNTIL_SECONDS metric")
});

/// When the delegation of the hybrid key this process signs with ends (Unix seconds), by purpose.
/// Set from the signer in memory, not from the files in `SERVER_TRUST_DIR`: a renewed delegation
/// counts once the service signs with it. No series without a key. Read by
/// `ServerKeyDelegationEndsSoon` and `ServerKeyDelegationGone` (ops/prometheus/alerts.yml), vault 479.
pub static SERVER_KEY_DELEGATION_END_SECONDS: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        opts!(
            "construct_server_key_delegation_end_seconds",
            "Unix time at which the delegation of the loaded hybrid signing key ends"
        ),
        &["purpose"]
    )
    .expect("Failed to register SERVER_KEY_DELEGATION_END_SECONDS metric")
});

pub static GATEWAY_SERVICE_HEALTH: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        opts!(
            "gateway_service_health",
            "Service health status (1=healthy, 0=unhealthy)"
        ),
        &["service"]
    )
    .expect("Failed to register GATEWAY_SERVICE_HEALTH metric")
});

// ============================================================================
// Calls / Signaling Metrics
// ============================================================================

/// Total initiated calls (offer received).
pub static CALLS_INITIATED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_calls_initiated_total",
            "Total number of calls initiated (offer received)"
        ),
        &["type"]
    )
    .expect("Failed to register CALLS_INITIATED_TOTAL metric")
});

/// Total missed calls (ringing -> timeout without answer).
pub static CALLS_MISSED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_calls_missed_total",
        "Total number of calls missed (timeout without answer)"
    ))
    .expect("Failed to register CALLS_MISSED_TOTAL metric")
});

/// Total declined calls (hangup declined).
pub static CALLS_DECLINED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_calls_declined_total",
        "Total number of calls declined (hangup declined)"
    ))
    .expect("Failed to register CALLS_DECLINED_TOTAL metric")
});

/// Total failed calls (connection failed / keepalive timeout).
pub static CALLS_FAILED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_calls_failed_total",
        "Total number of calls failed (connection failed)"
    ))
    .expect("Failed to register CALLS_FAILED_TOTAL metric")
});

/// Total signaling errors returned to clients.
pub static SIGNALING_ERRORS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_signaling_errors_total",
            "Total number of signaling errors returned"
        ),
        &["code"]
    )
    .expect("Failed to register SIGNALING_ERRORS_TOTAL metric")
});

/// SDP refused on the signaling stream, labelled by which signal carried it.
///
/// The `Offer` and `Answer` arms of `handle_outbound_signal` used to accept SDP and only emit a
/// `tracing::warn!` about the deprecated path. That made "does any client still send SDP here"
/// answerable only by grepping logs across every replica — asked on 2026-08-21, it could not be
/// answered at all, which is the same shape as `construct_auth_token_verify_format_total` counting
/// prefix-misses instead of the thing it is named for. A counter answers it; a log line does not.
///
/// Expected to stay at zero: no shipped client sends SDP on this stream. A non-zero value means
/// either a client older than the E2EE call path, or something writing to the stream that is not a
/// client at all — both worth knowing, and neither visible before.
pub static SIGNALING_SDP_REFUSED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_signaling_sdp_refused_total",
            "SDP signals refused on the signaling stream (offers/answers travel E2EE only)"
        ),
        &["signal"]
    )
    .expect("Failed to register SIGNALING_SDP_REFUSED_TOTAL metric")
});

/// Current number of active calls (including pending attempts).
pub static ACTIVE_CALLS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "construct_active_calls",
        "Current number of active calls (including pending attempts)"
    )
    .expect("Failed to register ACTIVE_CALLS metric")
});

// TURN metrics (`construct_calls_turn_relayed_total`,
// `construct_turn_active_allocations`) were removed on 2026-08-13. They were
// declared as placeholders for "the TURN service later"; allocation counts live
// inside coturn, so the way to get them is a coturn exporter as a scrape target,
// not a Rust static nothing can reach.

// ============================================================================
// Session Lifecycle Metrics — REMOVED 2026-08-13
// ============================================================================
//
// construct_session_init_{success,failure}_total, construct_end_session_sent_total
// and construct_session_heal_{attempts,success}_total lived here for months with
// no producer, and the Grafana overview had a whole row built on them showing
// "No data".
//
// They cannot be produced. Session setup, healing and END_SESSION are decisions
// made between two clients inside the E2EE envelope; the server relays sealed
// payloads and cannot observe any of it — that is the property being sold. The
// only way to fill these would be for clients to report their session state,
// which is telemetry, and the product's answer to telemetry is that there is
// none.

// ============================================================================
// OTPK / Key Inventory Metrics
// ============================================================================
//
// Fleet-wide counts, never per device. A gauge labelled by device_id would put
// an identifier for every account into a metrics endpoint — precisely the shape
// of data this product exists not to hold — and it would be unbounded
// cardinality besides. These three answer the operational question ("can devices
// still start new sessions?") without naming anyone.
//
// The first reading, 2026-08-13: 123 active devices, 76 of them at zero — but
// read that with its denominator. `devices` has no last-seen column, so every
// device ever registered and not deactivated is counted forever. By month of
// registration: March 35 of 35 exhausted, April 26 of 29, June 3 of 21, August
// 1 of 5. The 76 is mostly abandoned test registrations from before the fleet
// replenished properly, not live devices failing now. The slope is the signal;
// the absolute number will stay pessimistic until there is a last-seen column.

/// Active devices known to the server, denominator for the two below.
pub static OTPK_DEVICES_TOTAL: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "construct_otpk_devices_total",
        "Active devices, as the denominator for OTPK inventory"
    )
    .expect("Failed to register OTPK_DEVICES_TOTAL metric")
});

/// Devices under the low-water mark — they still work, but not for long.
pub static OTPK_DEVICES_LOW: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "construct_otpk_devices_low",
        "Active devices with fewer than 10 unexpired one-time pre-keys"
    )
    .expect("Failed to register OTPK_DEVICES_LOW metric")
});

/// Devices with none left. A peer contacting one of these gets an SPK-only
/// bundle: the session still establishes, but without the one-time key, so the
/// initial message loses the forward secrecy that key provides. Silent, and
/// invisible to both users.
pub static OTPK_DEVICES_EXHAUSTED: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "construct_otpk_devices_exhausted",
        "Active devices with zero unexpired one-time pre-keys"
    )
    .expect("Failed to register OTPK_DEVICES_EXHAUSTED metric")
});

/// Total OTPKs uploaded to the server (cumulative).
pub static OTPK_UPLOADED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_otpk_uploaded_total",
        "Total one-time pre-keys uploaded to key service"
    ))
    .expect("Failed to register OTPK_UPLOADED_TOTAL metric")
});

/// Total OTPKs consumed by incoming session initialisations (cumulative).
pub static OTPK_CONSUMED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_otpk_consumed_total",
        "Total one-time pre-keys consumed by incoming session initialisations"
    ))
    .expect("Failed to register OTPK_CONSUMED_TOTAL metric")
});

// ============================================================================
// gRPC Stream Metrics
// ============================================================================

/// Current number of open gRPC message-stream connections.
pub static GRPC_STREAMS_ACTIVE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "construct_grpc_streams_active",
        "Current number of active gRPC message-stream (subscribe) connections"
    )
    .expect("Failed to register GRPC_STREAMS_ACTIVE metric")
});

/// 1 while messaging's one pub/sub connection (`wakeups.rs`) is subscribed, 0 while it is
/// connecting. Every MessageStream's wakeup and presence ride on it; while it is 0, streams fall
/// back to polling and every device counts as offline for push. Read by `WakeupHubDisconnected`.
pub static MSG_WAKEUP_HUB_CONNECTED: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "construct_msg_wakeup_hub_connected",
        "1 while the process's pub/sub connection for stream wakeups and presence is subscribed"
    )
    .expect("Failed to register MSG_WAKEUP_HUB_CONNECTED metric")
});

/// Message streams opened. Together with the gauge above this is churn: a high
/// open rate against a flat active count means clients are reconnecting in a
/// loop, which has cost real incidents here (signalling slowed by MessageStream
/// churn) and is invisible from the gauge alone.
pub static GRPC_STREAMS_OPENED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_grpc_streams_opened_total",
        "Message streams opened since process start"
    ))
    .expect("Failed to register GRPC_STREAMS_OPENED_TOTAL metric")
});

/// Message streams closed, by reason.
///
/// The reasons are the ones the stream loop already computes for its closing log
/// line — `client_disconnect`, `client_eof`, `handler_error`, `stream_error`,
/// `heartbeat_tx_closed`, `all_channels_closed`. Naming this "reconnects", as
/// the previous declaration did, would have hidden the only distinction that
/// matters: whether the client left or the server dropped it.
pub static GRPC_STREAMS_CLOSED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_grpc_streams_closed_total",
            "Message streams closed, by close reason"
        ),
        &["reason"]
    )
    .expect("Failed to register GRPC_STREAMS_CLOSED_TOTAL metric")
});

/// Poll started with `last_stream_id = None` after Subscribe already carried a
/// `since_cursor`. After the catch-up-after-subscribe fix this must stay at zero —
/// a non-zero value means the open-time race (or a similar ordering bug) regressed.
pub static MSG_POLL_MISSING_CURSOR_AFTER_SUBSCRIBE_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_msg_poll_missing_cursor_after_subscribe_total",
        "MessageStream poll started without cursor after Subscribe carried since_cursor (regression canary)"
    ))
    .expect("Failed to register MSG_POLL_MISSING_CURSOR_AFTER_SUBSCRIBE_TOTAL metric")
});

/// APNs `new_message` push skipped because every device the envelope was written to
/// holds an active MessageStream (`inbox:live:{user}:{device}`). Realtime delivery
/// uses Redis `inbox:wakeup` — pushing while online causes client reconnect storms
/// and full offline-stream redelivery.
pub static MSG_PUSH_SKIPPED_ONLINE_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_msg_push_skipped_online_total",
        "Blind new_message pushes skipped because recipient has an active MessageStream"
    ))
    .expect("Failed to register MSG_PUSH_SKIPPED_ONLINE_TOTAL metric")
});

// construct_msg_offline_trim_total removed with minimal-server-delivery step 2:
// client-cursor XTRIM is retired. Retention is MAXLEN + age sweep; a counter that
// only counted forbidden deletes would be a permanent zero and a false dashboard.

/// Mailbox reads for cutover gates (minimal-server-delivery step 4).
/// Labels: `path` = `stream` | `pending`; `mode` = `device_merge` | `user_only`.
pub static MSG_MAILBOX_READ_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_mailbox_read_total",
            "Offline mailbox reads by transport path and device-id mode"
        ),
        &["path", "mode"]
    )
    .expect("Failed to register MSG_MAILBOX_READ_TOTAL metric")
});

/// Lookups of a recipient's account and devices on the send path, by where the answer came from.
///
/// `database` is the query load that `RouteLookupsHigh` watches: it says when to set
/// `MSG_ROUTE_CACHE_ACCOUNTS`. With it set, `memory` against `database` is the hit share, and
/// `memory` standing still means the membership announcements are not heard.
pub static MSG_ROUTE_LOOKUP_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_route_lookup_total",
            "Lookups of a recipient's account and devices, by source of the answer"
        ),
        &["source"]
    )
    .expect("Failed to register MSG_ROUTE_LOOKUP_TOTAL metric")
});

/// Delivered mailbox entries that the **device** stream did not have — they survived
/// only because the legacy user stream is still read.
///
/// This is the gate for removing that read (and was the gate for no longer writing the stream,
/// `MSG_MAILBOX_USER_WRITE`), and `MSG_MAILBOX_READ_TOTAL` is not: counting reads that *used*
/// dual-read says clients send a `device_id`, and says nothing about whether the device streams
/// are complete. Completeness is the entire question, because every message counted here is one
/// that would be lost without the read.
pub static MSG_MAILBOX_USER_ONLY_ENTRIES_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_mailbox_user_only_entries_total",
            "Delivered mailbox entries missing from the per-device stream (cutover blocker)"
        ),
        &["path"]
    )
    .expect("Failed to register MSG_MAILBOX_USER_ONLY_ENTRIES_TOTAL metric")
});

/// User-stream mailbox entries named to a different device of the same account, left
/// out of a device's page by the dual-read merge.
///
/// Before the merge filtered them (2026-09-21) every such entry reached the wrong device
/// too and was counted as `user_only`, which kept the cutover gate above zero for any
/// account with two devices. This counts what the filter removes, so the cost the
/// legacy user stream still imposes is a number and the moment it stops being one is
/// visible. Expected to track the clients' `stealth_copy_for_sibling` going to zero.
pub static MSG_MAILBOX_SIBLING_ENTRIES_SKIPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_mailbox_sibling_entries_skipped_total",
            "User-stream mailbox entries named to another device of the account, skipped at merge"
        ),
        &["path"]
    )
    .expect("Failed to register MSG_MAILBOX_SIBLING_ENTRIES_SKIPPED_TOTAL metric")
});

/// Mailbox reads that told the device its queue trimmed messages after its cursor, undelivered
/// (decisions/mailbox-gap-is-reported.md). Labels: `path` = `stream` | `pending`. How often
/// people come back to a mailbox that kept less than they missed.
pub static MSG_MAILBOX_GAP_REPORTED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_mailbox_gap_reported_total",
            "Mailbox reads that reported entries trimmed after the reader's cursor"
        ),
        &["path"]
    )
    .expect("Failed to register MSG_MAILBOX_GAP_REPORTED_TOTAL metric")
});

/// Sealed sends accepted for dispatch, by the door they came in through.
/// Labels: `ingress` = `sealed_rpc` (`SendSealedMessage`, unauthenticated) |
/// `legacy_send_message` (a sealed payload on the authenticated `SendMessage`).
///
/// This is the gate for flipping `sealedSenderUnauthenticatedTransport`
/// (`harden-in-place-execution-plan`, rung A/55.1). That flip is what stops the operator
/// seeing `(sender, recipient, time)` live, and its exit criterion is "the share moved" —
/// which nothing could answer, because both doors led to the same `dispatch_sealed_sender`
/// and neither was counted. The flag is compile-time, so the flip is a release and cannot be
/// rolled back by config; going in without the baseline means finding out from user reports.
///
/// Counted where the sealed payload is in hand and before dispatch, identically on both
/// paths, so the two labels mean the same thing. Deliberately not counted on success:
/// success would fold a rise in rejections into a fall in traffic, and rejections have their
/// own counters. A per-IP rate-limited `SendSealedMessage` is refused before this point and
/// is not a sealed send that arrived — it is one that was never accepted.
pub static MSG_SEALED_INGRESS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_sealed_ingress_total",
            "Sealed sends accepted for dispatch, by ingress RPC (unauthenticated-transport cutover gate)"
        ),
        &["ingress"]
    )
    .expect("Failed to register MSG_SEALED_INGRESS_TOTAL metric")
});

/// Sealed sends refused by the per-address window on `SendSealedMessage`. Everyone behind
/// one relay front, QUIC gateway or carrier NAT shares a window. The `sealed_rpc` ingress label
/// keeps the series continuous across the removal of stream sends. No address, no bucket.
pub static MSG_SEALED_IP_LIMITED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_sealed_ip_limited_total",
            "Sealed sends refused by the per-address window, by ingress RPC"
        ),
        &["ingress"]
    )
    .expect("Failed to register MSG_SEALED_IP_LIMITED_TOTAL metric")
});

/// Identified sends refused by a per-sender limit (`hourly` count, daily `fanout` of unique
/// recipients), answered `RATE_LIMIT` with `retry_after_ms`. The hourly limit refused nothing
/// from 2026-04-06 until todo 249; this is the series that says whom it now refuses.
pub static MSG_SEND_RATE_LIMITED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_send_rate_limited_total",
            "Identified sends refused by a per-sender limit, by limit"
        ),
        &["limit"]
    )
    .expect("Failed to register MSG_SEND_RATE_LIMITED_TOTAL metric")
});

/// Sealed envelopes addressed by key (`ed25519:<hex>`), by whether the key named an account here.
/// Label `result` = `resolved` | `unresolved`. An unresolved one is answered like a send to an
/// unknown UUID — accepted and dropped — so this counter is the only place the difference shows.
pub static MSG_SEALED_KEY_ADDRESS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_sealed_key_address_total",
            "Sealed sends addressed by account key, by whether the key resolved to an account"
        ),
        &["result"]
    )
    .expect("Failed to register MSG_SEALED_KEY_ADDRESS_TOTAL metric")
});

/// Authenticated legacy sealed envelopes refused after the unauthenticated transport cutover.
pub static MSG_SEALED_LEGACY_REJECTED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_msg_sealed_legacy_rejected_total",
        "Sealed sends refused on authenticated SendMessage after the transport cutover"
    ))
    .expect("Failed to register MSG_SEALED_LEGACY_REJECTED_TOTAL metric")
});

/// Authenticated MessageStream send frames refused because they carry a sealed envelope.
/// This is an attempted use of the retired carrier, not a send accepted for dispatch.
pub static MSG_SEALED_STREAM_REJECTED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_msg_sealed_stream_rejected_total",
        "Sealed sends refused on authenticated MessageStream"
    ))
    .expect("Failed to register MSG_SEALED_STREAM_REJECTED_TOTAL metric")
});

/// Mailbox writes for cutover gates.
/// Label: `target` = `user` | `device`.
pub static MSG_MAILBOX_WRITE_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_mailbox_write_total",
            "Offline mailbox XADD writes by target stream kind"
        ),
        &["target"]
    )
    .expect("Failed to register MSG_MAILBOX_WRITE_TOTAL metric")
});

/// How `dispatch_envelope` chose the mailboxes for one envelope.
///
/// Label `routing`:
/// - `named` — the envelope named a device, and that device is active for the
///   recipient; one device stream written instead of all of them.
/// - `unnamed` — no device named; every active device written, as before.
/// - `unknown_device` — a device was named and it is **not** in the recipient's
///   active set, so the write fell back to every device rather than dropping the
///   message. This is the sender's device view disagreeing with the server's, and
///   it is the number that says whether a device-set mismatch has to be answered
///   to the sender rather than absorbed here.
pub static MSG_DELIVERY_ROUTING_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_delivery_routing_total",
            "Envelope deliveries by how the target device set was chosen"
        ),
        &["routing"]
    )
    .expect("Failed to register MSG_DELIVERY_ROUTING_TOTAL metric")
});

// ============================================================================
// Security / Key Transparency Metrics
// ============================================================================

// construct_kt_proof_failures_total was removed on 2026-08-13, for the same
// reason as the session metrics: KT inclusion and consistency proofs are
// verified by the client against the log. A proof failing is exactly the case
// where the server is the suspect, so a server-side counter for it would be
// evidence supplied by the accused.

/// Authentication failures (token validation, device not found, etc.).
/// Label `reason`: "invalid_token" | "expired" | "device_not_found" | "permission_denied"
///   | "refresh_token_consumed" | "refresh_token_revoked" | "redis_unavailable"
///   | "device_signature" | "device_timestamp" (outside the ±5 min window: a device clock)
pub static AUTH_FAILURES_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_auth_failures_total",
            "Authentication failures by reason"
        ),
        &["reason"]
    )
    .expect("Failed to register AUTH_FAILURES_TOTAL metric")
});

/// Account registrations (`RegisterDevice`). Label `result`: "registered" | "refused" (the
/// request was) | "failed" (the server was). Linked and recovered devices are not registrations.
/// Registration has no rule by address, so this series is what notices a campaign.
pub static ACCOUNT_REGISTRATIONS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_account_registrations_total",
            "Account registrations, by result"
        ),
        &["result"]
    )
    .expect("Failed to register ACCOUNT_REGISTRATIONS_TOTAL metric")
});

/// Proof-of-work challenges handed out. Read against registrations: many challenges and few
/// registrations is someone writing to Redis, not someone registering.
pub static POW_CHALLENGES_ISSUED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_pow_challenges_issued_total",
        "Registration proof-of-work challenges issued"
    ))
    .expect("Failed to register POW_CHALLENGES_ISSUED_TOTAL metric")
});

// ============================================================================
// Stealth Sealed Sender — Privacy Pass Redemption (Phase 1)
// ============================================================================

/// Sealed-sender messages dispatched locally (i.e. actually decoded and
/// evaluated for token redemption — excludes opaque cross-server forwards).
pub static STEALTH_SEALED_LOCAL_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_stealth_sealed_local_total",
        "Sealed-sender messages dispatched to a local recipient"
    ))
    .expect("Failed to register STEALTH_SEALED_LOCAL_TOTAL metric")
});

/// Whether a locally-dispatched sealed message carried a Privacy Pass token.
/// Label `presence`: "present" | "absent"
pub static STEALTH_TOKEN_PRESENT_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_stealth_token_present_total",
            "Sealed-sender messages by whether a Privacy Pass token was attached"
        ),
        &["presence"]
    )
    .expect("Failed to register STEALTH_TOKEN_PRESENT_TOTAL metric")
});

/// Result of a Privacy Pass token redemption attempt.
/// Label `mode`: "warn" | "enforce"
/// Label `result`: "ok" | "unit_covered" | "missing_token" | "decrypt_failed"
///   | "invalid_token" | "double_spent" | "unit_exhausted" | "redis_error"
///   | "not_configured"
pub static STEALTH_TOKEN_CHECK_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_stealth_token_check_total",
            "Privacy Pass token redemption outcomes for sealed-sender messages"
        ),
        &["mode", "result"]
    )
    .expect("Failed to register STEALTH_TOKEN_CHECK_TOTAL metric")
});

/// Whether a sealed envelope arrived with a valid intake credential, and therefore owed no
/// Privacy Pass token.
///
/// Label `result`: "vouched" | "absent" | "unrecognised" | "unavailable"
///
/// This is the number the rollout is steered by. Traffic between established contacts should
/// converge on `vouched` as clients ship the credential; `absent` is the untouched population plus
/// genuine strangers, and it is expected to stay non-zero forever. `unrecognised` is the one to
/// watch: a credential that was presented and did not match means a clock, a rotation, or a
/// publishing gap, and unlike the other two it is a client trying and failing rather than not
/// trying. A rising `unrecognised` is the signal to stop before flipping enforce.
pub static MSG_INTAKE_CHECK_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_intake_check_total",
            "Intake credential outcomes for sealed-sender messages"
        ),
        &["result"]
    )
    .expect("Failed to register MSG_INTAKE_CHECK_TOTAL metric")
});

/// Why an `unrecognised` intake credential was not honoured — one increment per
/// `construct_msg_intake_check_total{result="unrecognised"}`, so the two always add up.
///
/// Label `reason`: "no_server_key" | "unseal_failed" | "wrong_length" | "nothing_published" |
/// "no_match". A separate counter rather than a second label on the one above, so that series
/// and every query and dashboard reading it stay continuous across the deploy.
///
/// Split because on 2026-10-29 `unrecognised` was 30% of a day and the one number could not say
/// whose bug it was: `unseal_failed` is a sender sealing to a stale server key,
/// `nothing_published` is a recipient whose devices all let their tag window lapse, `no_match` is
/// a sender holding a key the recipient no longer publishes for.
pub static MSG_INTAKE_UNRECOGNISED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_intake_unrecognised_total",
            "Why sealed-sender intake credentials were not recognised"
        ),
        &["reason"]
    )
    .expect("Failed to register MSG_INTAKE_UNRECOGNISED_TOTAL metric")
});

/// What each `PublishIntakeTags` did to the account's key generation.
///
/// Label `outcome`: "first_generation" | "rotated" | "added" | "added_pre_generation" |
/// "refused_pre_generation" | "refused_stale".
///
/// Read beside `construct_msg_intake_unrecognised_total{reason="no_match"}`. A `no_match` follows
/// both a recipient that just replaced its set (`first_generation`, `rotated` — the sender's card
/// lags by up to an hour, an expected cost) and a sender holding a key nobody publishes; without
/// this the 2026-10-30 09:07–11:07 burst of 37 could not be told apart. `refused_pre_generation`
/// is a device on a build from before generations whose key will not be accepted again.
pub static MSG_INTAKE_PUBLISH_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_intake_publish_total",
            "Intake tag publishes by what they did to the account's key generation"
        ),
        &["outcome"]
    )
    .expect("Failed to register MSG_INTAKE_PUBLISH_TOTAL metric")
});

// ============================================================================
// Abuse-control fail-open (messaging availability bias)
// ============================================================================
//
// Messaging prefers delivery over hard-blocking when Redis (or related) is
// unavailable. Each intentional fail-open branch increments this counter so
// operators can alert when abuse controls are degraded.
//
// Label `control` (stable names — do not rename without dashboard updates):
//   sentinel            — SentinelCore::check_send_permission outer Err
//   rate_trust          — TrustLevel + hourly/fanout limits skipped (Redis down)
//   sealed_ip           — RETIRED 2026-09-13. Meant "the per-IP window was skipped";
//                         that branch no longer exists, the window degrades instead.
//   delivery_tag, send_dedup, dispatch_dedup
//                       — RETIRED 2026-12. The server no longer looks for repeated sends; the
//                         recipient drops them by id.
//   federation_origin   — federation per-origin rate limit
//   otpk_drain_check    — key-service OTPK drain threshold (Redis GET)
//   otpk_drain_record   — key-service OTPK drain counter (Redis INCR)
//   voip_push           — VoIP push recipient/peer rate limit (Redis)
//   sealed_ip_degraded  — sealed-sender per-IP window running on the per-instance
//                         fallback counter (Redis unreachable, breaker open)
//   sealed_ip_untracked — the fallback table is full, so that window counts nothing
//   stealth_token       — Privacy Pass redemption could not be checked (Redis) and
//                         enforce allowed the envelope rather than refusing it
//
// Policy (launch): fail-open remains intentional. Alert when rate of any label
// is non-zero for sustained periods (Redis outage or misconfig).

/// Local sealed sends without a delivery tag: their copies cannot be recognised when repeated. Kept separate
/// from infrastructure fail-open: this is a client compatibility path, not a Redis failure.
pub static MSG_SEALED_DELIVERY_TAG_MISSING_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_msg_sealed_delivery_tag_missing_total",
        "Local sealed send attempts without a delivery tag"
    ))
    .expect("Failed to register MSG_SEALED_DELIVERY_TAG_MISSING_TOTAL metric")
});

/// Abuse / anti-spam controls skipped due to infrastructure error (fail-open).
pub static MSG_ABUSE_FAIL_OPEN_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_msg_abuse_fail_open_total",
            "Messaging abuse controls skipped (fail-open) by control name"
        ),
        &["control"]
    )
    .expect("Failed to register MSG_ABUSE_FAIL_OPEN_TOTAL metric")
});

/// Record that an abuse control was skipped (fail-open). Prefer stable `control` labels.
#[inline]
pub fn record_abuse_fail_open(control: &'static str) {
    MSG_ABUSE_FAIL_OPEN_TOTAL
        .with_label_values(&[control])
        .inc();
}

/// Reports one person made about another. The operator has to act on them in time, so each
/// one raises an alert (`UserReported`). `source` is where the report was made, never who.
pub static USER_REPORTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_user_reports_total",
            "Accepted reports about a user, by the place the report was made"
        ),
        &["source"]
    )
    .expect("Failed to register USER_REPORTS_TOTAL metric")
});

/// Where a report was made. Closed set: `init_registry` creates every child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportSource {
    /// A contact's profile (`SentinelService.ReportSpam`); leaves a row in `spam_reports`.
    Profile,
    /// "Report spam" on a contact request (`SPAM_BLOCK`); leaves a row for each device of the
    /// reported account and does not count towards the automatic flag and ban.
    ContactRequest,
}

impl ReportSource {
    pub const ALL: [Self; 2] = [Self::Profile, Self::ContactRequest];

    pub fn label(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::ContactRequest => "contact_request",
        }
    }
}

/// Count a report the server accepted. Call it once the report has taken effect.
pub fn record_user_report(source: ReportSource) {
    USER_REPORTS_TOTAL
        .with_label_values(&[source.label()])
        .inc();
}

// ============================================================================
// VEIL bootstrap vouchers (veil-service only)
// ============================================================================
//
// Do not Lazy::force these in init_registry — that runs in all seven services
// and would make identity/messaging export a lying 0. veil-service main forces
// them after boot via force_veil_bootstrap_voucher_metrics.

/// Issued user-vouched bootstrap vouchers. Label `pool` is constant `user-voucher`.
pub static VEIL_BOOTSTRAP_VOUCHERS_ISSUED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_veil_bootstrap_vouchers_issued_total",
            "Issued user-vouched VEIL bootstrap vouchers by pool"
        ),
        &["pool"]
    )
    .expect("Failed to register VEIL_BOOTSTRAP_VOUCHERS_ISSUED_TOTAL metric")
});

/// IssueBootstrapVoucher rejected by the 3/24h issuance quota.
pub static VEIL_BOOTSTRAP_VOUCHERS_RATE_LIMITED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_veil_bootstrap_vouchers_rate_limited_total",
        "IssueBootstrapVoucher requests rejected by issuance quota"
    ))
    .expect("Failed to register VEIL_BOOTSTRAP_VOUCHERS_RATE_LIMITED_TOTAL metric")
});

/// IssueBootstrapVoucher rejected because VEIL_BOOTSTRAP_VOUCHER is off.
pub static VEIL_BOOTSTRAP_VOUCHERS_FLAG_REJECTED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_veil_bootstrap_vouchers_flag_rejected_total",
        "IssueBootstrapVoucher requests rejected because the mint flag is off"
    ))
    .expect("Failed to register VEIL_BOOTSTRAP_VOUCHERS_FLAG_REJECTED_TOTAL metric")
});

/// Issued while only one VEIL_RELAYS front is configured (N=1 dogfood).
pub static VEIL_BOOTSTRAP_VOUCHERS_N1_ISSUED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(opts!(
        "construct_veil_bootstrap_vouchers_n1_issued_total",
        "Bootstrap vouchers issued while only one VEIL front is configured"
    ))
    .expect("Failed to register VEIL_BOOTSTRAP_VOUCHERS_N1_ISSUED_TOTAL metric")
});

/// Register veil-only voucher counters. Call from veil-service main, not init_registry.
pub fn force_veil_bootstrap_voucher_metrics() {
    Lazy::force(&VEIL_BOOTSTRAP_VOUCHERS_ISSUED_TOTAL);
    VEIL_BOOTSTRAP_VOUCHERS_ISSUED_TOTAL.with_label_values(&["user-voucher"]);
    Lazy::force(&VEIL_BOOTSTRAP_VOUCHERS_RATE_LIMITED_TOTAL);
    Lazy::force(&VEIL_BOOTSTRAP_VOUCHERS_FLAG_REJECTED_TOTAL);
    Lazy::force(&VEIL_BOOTSTRAP_VOUCHERS_N1_ISSUED_TOTAL);
}

// ============================================================================
// Metrics Collection
// ============================================================================

/// Force every metric that something can actually write into the registry.
///
/// `Lazy` registers on first deref, so a counter that has not yet been
/// incremented does not exist as far as Prometheus is concerned — and a missing
/// series is not zero, it is *nothing*. Grafana prints "No data" over a red
/// background, which is what an outage looks like, for the ordinary state of an
/// idle server. Worse, it resets on restart: a counter that only appears after
/// the first write vanishes again after redeploy until something increments it.
///
/// Called once from the shared `/metrics` handler, so every service gets it
/// without eight separate places to forget it.
///
/// Only metrics with a real producer are listed. Registering the rest would put
/// a permanent, authoritative-looking `0` on screen for something nothing can
/// ever increment — a worse lie than the blank. `*Vec` metrics register the
/// family but emit no sample until a label set exists, which is correct: we do
/// not know the labels in advance and inventing one would fabricate a series.
///
/// Nor is every real metric listed. This function runs in all seven services, so
/// forcing one here makes all seven report it. That is right for a metric about
/// the process ("this service has 0 active streams" is true) and wrong for one
/// about global state: `construct_otpk_devices_exhausted` is computed by
/// key-service from the database, and media-service reporting 0 is not a low
/// reading, it is a service answering a question it was never asked. Six flat
/// zeros beside one real line is the same false reassurance as a blank panel,
/// only harder to notice. The fleet gauges are therefore left to appear when
/// key-service's inventory poll first sets them, within a minute of boot.
pub fn init_registry() {
    Lazy::force(&MESSAGES_SENT_TOTAL);
    Lazy::force(&MESSAGE_DELIVERY_TIME);
    Lazy::force(&CALLS_MISSED_TOTAL);
    Lazy::force(&CALLS_DECLINED_TOTAL);
    Lazy::force(&CALLS_FAILED_TOTAL);
    Lazy::force(&ACTIVE_CALLS);
    Lazy::force(&MSG_POLL_MISSING_CURSOR_AFTER_SUBSCRIBE_TOTAL);
    Lazy::force(&MSG_PUSH_SKIPPED_ONLINE_TOTAL);
    Lazy::force(&STEALTH_SEALED_LOCAL_TOTAL);
    Lazy::force(&OTPK_UPLOADED_TOTAL);
    Lazy::force(&OTPK_CONSUMED_TOTAL);
    Lazy::force(&GRPC_STREAMS_ACTIVE);
    Lazy::force(&GRPC_STREAMS_OPENED_TOTAL);
    Lazy::force(&MSG_WAKEUP_HUB_CONNECTED);

    // Families only — no children until a label set is produced.
    Lazy::force(&LEGACY_EDIT_USAGE_TOTAL);
    Lazy::force(&CALLS_INITIATED_TOTAL);
    Lazy::force(&SIGNALING_ERRORS_TOTAL);
    Lazy::force(&SIGNALING_SDP_REFUSED_TOTAL);
    Lazy::force(&MSG_MAILBOX_READ_TOTAL);
    Lazy::force(&MSG_MAILBOX_WRITE_TOTAL);
    for source in ["memory", "database"] {
        MSG_ROUTE_LOOKUP_TOTAL.with_label_values(&[source]);
    }
    // Both children, for the same reason as the two sets below, and with more at stake than
    // either. This is the gate for `MSG_MAILBOX_USER_WRITE=0`, a flag that drops every message
    // this counter would have caught — and its increment sits behind `if page.user_only > 0`, so
    // until the first divergence there was no series at all. "No divergence yet" and "nobody
    // wired the counter up" were the same reading, on the one number that decides whether a
    // lossy cutover is safe.
    //
    // Found 2026-09-02 while taking a release baseline: the query returned an empty vector, and
    // the only thing that distinguished the two meanings was that the companion
    // `MSG_MAILBOX_READ_TOTAL` was empty too, so no mailbox had been read since the deploy. That
    // is a proof by coincidence, and it does not survive the next run.
    //
    // The label set is closed: `path` is `stream` (the live subscription) or `pending` (the
    // catch-up page), the two call sites in messaging-service. Nothing else produces it.
    for path in ["stream", "pending"] {
        MSG_MAILBOX_USER_ONLY_ENTRIES_TOTAL.with_label_values(&[path]);
        MSG_MAILBOX_SIBLING_ENTRIES_SKIPPED_TOTAL.with_label_values(&[path]);
        MSG_MAILBOX_GAP_REPORTED_TOTAL.with_label_values(&[path]);
    }
    // Both children, not just the family. This label set is closed — a sealed send arrives by
    // one of exactly two doors — and the whole point of the counter is the *ratio* between them.
    // Left to appear on first use, the gate reads `absent / present` before the flip and
    // `present / absent` long after it, and neither is a number: the same "missing is not zero"
    // trap this function exists for, one level down at the child.
    for ingress in ["sealed_rpc", "legacy_send_message"] {
        MSG_SEALED_INGRESS_TOTAL.with_label_values(&[ingress]);
    }
    MSG_SEALED_IP_LIMITED_TOTAL.with_label_values(&["sealed_rpc"]);
    for limit in ["hourly", "fanout"] {
        MSG_SEND_RATE_LIMITED_TOTAL.with_label_values(&[limit]);
    }
    Lazy::force(&MSG_SEALED_LEGACY_REJECTED_TOTAL);
    Lazy::force(&MSG_SEALED_STREAM_REJECTED_TOTAL);
    for result in ["resolved", "unresolved"] {
        MSG_SEALED_KEY_ADDRESS_TOTAL.with_label_values(&[result]);
    }
    // All three children up front, same reason as the two above: the label set is
    // closed, and every question asked of this counter is a ratio. `unknown_device`
    // in particular is expected to be zero for long stretches, and a zero that is
    // absent instead of zero cannot be told from a counter nobody wired up.
    for routing in ["named", "unnamed", "unknown_device"] {
        MSG_DELIVERY_ROUTING_TOTAL.with_label_values(&[routing]);
    }
    // Closed label set, and the question asked of it is a ratio — how much traffic is
    // already vouched. A `vouched` that is absent rather than zero is exactly the shape
    // that would be read as "the rollout has not started" when it has and is failing.
    for result in ["vouched", "absent", "unrecognised", "unavailable"] {
        MSG_INTAKE_CHECK_TOTAL.with_label_values(&[result]);
    }
    // Same reason: the question is which share of `unrecognised` each cause is.
    for reason in [
        "no_server_key",
        "unseal_failed",
        "wrong_length",
        "nothing_published",
        "no_match",
    ] {
        MSG_INTAKE_UNRECOGNISED_TOTAL.with_label_values(&[reason]);
    }
    // A rotation is rare; a series that does not exist until the first one reads as "never".
    for outcome in [
        "first_generation",
        "rotated",
        "added",
        "added_pre_generation",
        "refused_pre_generation",
        "refused_stale",
    ] {
        MSG_INTAKE_PUBLISH_TOTAL.with_label_values(&[outcome]);
    }
    Lazy::force(&AUTH_FAILURES_TOTAL);
    for result in ["registered", "refused", "failed"] {
        ACCOUNT_REGISTRATIONS_TOTAL.with_label_values(&[result]);
    }
    Lazy::force(&POW_CHALLENGES_ISSUED_TOTAL);
    Lazy::force(&STEALTH_TOKEN_PRESENT_TOTAL);
    Lazy::force(&STEALTH_TOKEN_CHECK_TOTAL);
    Lazy::force(&GRPC_STREAMS_CLOSED_TOTAL);
    Lazy::force(&MSG_ABUSE_FAIL_OPEN_TOTAL);
    // `increase()` does not see a series that is born at 1, so without the zero the first
    // report after every restart would raise no alert.
    for source in ReportSource::ALL {
        USER_REPORTS_TOTAL.with_label_values(&[source.label()]);
    }
    Lazy::force(&MSG_SEALED_DELIVERY_TAG_MISSING_TOTAL);
}

#[cfg(test)]
mod audit_239 {
    #[test]
    fn registry_does_not_publish_unobservable_call_connection_series() {
        super::init_registry();
        let names: Vec<String> = prometheus::gather()
            .iter()
            .map(|f| f.name().to_owned())
            .collect();
        for name in [
            "construct_calls_connected_total",
            "construct_call_setup_duration_seconds",
        ] {
            assert!(
                !names.iter().any(|n| n == name),
                "{name} has no producer; a registered zero would mislead operators"
            );
        }
    }
}

/// Gather all registered metrics and encode as Prometheus text format
pub fn gather_metrics() -> Result<String> {
    let mut buffer = vec![];
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    encoder.encode(&metric_families, &mut buffer)?;

    Ok(String::from_utf8(buffer)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gather_metrics() {
        // Increment a counter to ensure metrics are registered
        MESSAGES_SENT_TOTAL.inc();

        let result = gather_metrics();
        assert!(result.is_ok());

        let metrics_text = result.unwrap();
        assert!(metrics_text.contains("construct_messages_sent_total"));
    }

    #[test]
    fn test_abuse_fail_open_metric() {
        record_abuse_fail_open("sentinel");
        record_abuse_fail_open("sealed_ip");
        let text = gather_metrics().unwrap();
        assert!(text.contains("construct_msg_abuse_fail_open_total"));
        assert!(text.contains("control=\"sentinel\"") || text.contains("sentinel"));
    }

    /// The distinction this whole function exists for: after init, an untouched
    /// counter must be present with the value 0, not absent.
    ///
    /// Written against a real symptom. On 2026-08-13 the Grafana overview was
    /// almost entirely "No data" — nineteen panels — and the natural reading was
    /// that the server was broken. It was idle. A counter at 0 says "measured,
    /// nothing happened"; a missing series says nothing at all, and the two are
    /// indistinguishable on screen.
    ///
    /// Note the counter chosen: MSG_PUSH_SKIPPED_ONLINE_TOTAL is incremented
    /// nowhere in this test file, so if `init_registry` stops forcing it the
    /// assertion fails. Using MESSAGES_SENT_TOTAL would have passed regardless,
    /// because test_gather_metrics increments it — tests in one binary share the
    /// default registry.
    #[test]
    fn test_init_registry_makes_untouched_counters_visible_as_zero() {
        init_registry();
        let text = gather_metrics().unwrap();
        assert!(
            text.contains("construct_msg_push_skipped_online_total 0"),
            "expected an untouched counter to report 0, got:\n{}",
            text.lines()
                .filter(|l| l.contains("push_skipped"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// The other half of the rule: metrics nothing can write must NOT be
    /// registered. A permanent, authoritative 0 for something no code path
    /// increments is a worse lie than a blank panel — it looks measured.
    #[test]
    fn test_init_registry_does_not_register_unproduced_metrics() {
        init_registry();
        let text = gather_metrics().unwrap();
        for orphan in [
            // Removed entirely on 2026-08-13 — see the comments where each used
            // to be declared. Named here so that reintroducing one without a
            // producer fails loudly instead of reappearing on a dashboard.
            "construct_otpk_remaining",
            // Real metrics, but only key-service can answer them — see the note
            // on init_registry. Present here because a service that does not
            // compute a fleet number must not publish a zero for it.
            "construct_otpk_devices_exhausted",
            "construct_otpk_devices_total",
            "construct_session_heal_attempts_total",
            "construct_turn_active_allocations",
            "construct_kt_proof_failures_total",
            "gateway_requests_total",
            // veil-service only — forced from that binary's main, not here.
            "construct_veil_bootstrap_vouchers_issued_total",
            "construct_veil_bootstrap_vouchers_rate_limited_total",
            "construct_veil_bootstrap_vouchers_flag_rejected_total",
            "construct_veil_bootstrap_vouchers_n1_issued_total",
        ] {
            assert!(
                !text.contains(orphan),
                "{orphan} must not be registered by init_registry: it either has \
                 no producer at all, or has one in a single service — and this \
                 function runs in all seven. Both cases put a zero on the \
                 dashboard that nothing stands behind."
            );
        }
    }

    /// The cutover gate must be a ratio from the first scrape, which means **both** children
    /// exist at zero — not just the family.
    ///
    /// The flip it gates (`sealedSenderUnauthenticatedTransport`) is compile-time, so it ships
    /// as a release and cannot be undone by config. Its exit criterion is "the share moved".
    /// With children created on first use, the reading before the flip is `absent / present`
    /// and long after it `present / absent`, and neither is a number — the same "missing is not
    /// zero" trap `init_registry` exists for, one level down.
    #[test]
    fn test_sealed_ingress_gate_has_both_doors_at_zero() {
        init_registry();
        let text = gather_metrics().unwrap();
        for ingress in ["sealed_rpc", "legacy_send_message"] {
            let series = format!("construct_msg_sealed_ingress_total{{ingress=\"{ingress}\"}} 0");
            assert!(
                text.contains(&series),
                "expected `{series}`, got:\n{}",
                text.lines()
                    .filter(|l| l.contains("sealed_ingress"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
    }

    /// `UserReported` is `increase() > 0`: the first report counts only from an exported zero.
    #[test]
    fn test_user_reports_are_exported_before_the_first_report() {
        init_registry();
        let text = gather_metrics().unwrap();
        for source in ["profile", "contact_request"] {
            let series = format!("construct_user_reports_total{{source=\"{source}\"}} 0");
            assert!(
                text.lines().any(|line| line == series),
                "missing `{series}`"
            );
        }
    }

    #[test]
    fn test_sealed_stream_refusal_is_exported_before_the_first_attempt() {
        init_registry();
        assert!(
            gather_metrics()
                .unwrap()
                .lines()
                .any(|line| line == "construct_msg_sealed_stream_rejected_total 0")
        );
    }

    /// The mailbox cutover gate must read as a number from the first scrape.
    ///
    /// `MSG_MAILBOX_USER_WRITE=0` drops every entry this counter exists to catch, so "flat zero
    /// for the gate window" is the whole exit criterion — and the increment sits behind
    /// `if page.user_only > 0`, which means an untripped counter produced no series at all.
    /// A query then returned an empty vector for both "no divergence" and "nobody wired it up".
    ///
    /// Taking the release baseline on 2026-09-02 hit exactly that: the vector was empty, and the
    /// only thing separating the two meanings was that `MSG_MAILBOX_READ_TOTAL` happened to be
    /// empty too. That is a proof by coincidence and it does not survive a second run.
    #[test]
    fn test_mailbox_cutover_gate_has_both_paths_at_zero() {
        init_registry();
        let text = gather_metrics().unwrap();
        for path in ["stream", "pending"] {
            for family in [
                "construct_msg_mailbox_user_only_entries_total",
                "construct_msg_mailbox_sibling_entries_skipped_total",
            ] {
                let series = format!("{family}{{path=\"{path}\"}} 0");
                assert!(
                    text.contains(&series),
                    "expected `{series}`, got:\n{}",
                    text.lines()
                        .filter(|l| l.contains("mailbox_"))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
        }
    }

    /// Every `path` the two call sites can produce is pre-created above, or the gate is back to
    /// reading an absence as a zero for whichever one was forgotten.
    ///
    /// A list in a comment is a promise; this is the check. It reads the call sites rather than
    /// trusting them, so adding a third `path` in messaging-service reddens here instead of
    /// silently reintroducing the trap for the new value only.
    #[test]
    fn every_user_only_path_label_is_preinitialised() {
        let mut found: Vec<String> = Vec::new();
        for file in [
            "../../messaging-service/src/stream.rs",
            "../../messaging-service/src/grpc.rs",
        ] {
            let text =
                std::fs::read_to_string(file).unwrap_or_else(|e| panic!("cannot read {file}: {e}"));
            let Some(idx) = text.find("MSG_MAILBOX_USER_ONLY_ENTRIES_TOTAL") else {
                panic!("{file} no longer increments the gate counter — did a call site move?");
            };
            // `.with_label_values(&["<path>"])` on the lines that follow the counter name.
            let tail = &text[idx..];
            let start = tail
                .find("with_label_values(&[\"")
                .expect("no label on the increment");
            let rest = &tail[start + "with_label_values(&[\"".len()..];
            let end = rest.find('"').expect("unterminated label literal");
            found.push(rest[..end].to_string());
        }
        assert_eq!(
            found.len(),
            2,
            "expected one increment per call site, found {found:?}"
        );
        for path in &found {
            assert!(
                ["stream", "pending"].contains(&path.as_str()),
                "call site produces path=`{path}`, which init_registry does not pre-create"
            );
        }
    }
}
