//! Open-loop sealed sends at a fixed rate.

use crate::Account;
use crate::args::Args;
use crate::core::{SealedInner, SealedSenderEnvelope};
use crate::report::Steps;
use crate::services::{SendSealedMessageRequest, messaging_service_client::MessagingServiceClient};
use prost::Message;
use rand::Rng;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::time::MissedTickBehavior;
use tonic::transport::Channel;

const MAGIC: &[u8; 4] = b"KLG1";
pub const HEADER_LEN: usize = 22;
/// A send that has not answered by then counts as `DeadlineExceeded` instead of holding the step.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// What a payload says about itself: which step sent it, its number, and when (µs since epoch).
#[derive(Clone, Copy)]
pub struct Header {
    pub step: u16,
    pub seq: u64,
    pub sent_micros: u64,
}

impl Header {
    fn write(&self, payload_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload_len);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.step.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.sent_micros.to_be_bytes());
        out.resize(payload_len.max(HEADER_LEN), 0);
        out
    }

    pub fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN || &bytes[..4] != MAGIC {
            return None;
        }
        Some(Header {
            step: u16::from_be_bytes(bytes[4..6].try_into().ok()?),
            seq: u64::from_be_bytes(bytes[6..14].try_into().ok()?),
            sent_micros: u64::from_be_bytes(bytes[14..22].try_into().ok()?),
        })
    }
}

pub fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

pub async fn run_step(
    channels: &[Channel],
    accounts: &[Account],
    steps: &Arc<Steps>,
    args: &Args,
    index: usize,
    rate: f64,
) {
    let in_flight = Arc::new(Semaphore::new(args.max_in_flight));
    let seq = Arc::new(AtomicU64::new(0));
    let mut ticks = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
    // A late tick is sent at once, so the offered rate holds when the scheduler falls behind.
    ticks.set_missed_tick_behavior(MissedTickBehavior::Burst);
    let end = Instant::now() + Duration::from_secs(args.step_secs);
    let mut sends = tokio::task::JoinSet::new();
    let mut next_channel = 0usize;
    while Instant::now() < end {
        ticks.tick().await;
        let Ok(permit) = in_flight.clone().try_acquire_owned() else {
            steps.generator_saturated(index);
            continue;
        };
        let recipient = accounts[rand::thread_rng().gen_range(0..accounts.len())]
            .user_id
            .clone();
        let header = Header {
            step: index as u16,
            seq: seq.fetch_add(1, Ordering::Relaxed),
            sent_micros: now_micros(),
        };
        let mut request = tonic::Request::new(sealed_request(recipient, header, args.payload));
        request.set_timeout(SEND_TIMEOUT);
        let mut client =
            MessagingServiceClient::new(channels[next_channel % channels.len()].clone());
        next_channel += 1;
        let steps = steps.clone();
        sends.spawn(async move {
            let started = Instant::now();
            let result = client.send_sealed_message(request).await;
            steps.sent(index, started.elapsed(), result.err().map(|s| s.code()));
            drop(permit);
        });
    }
    while sends.join_next().await.is_some() {}
}

/// A sealed send as the server routes it: a random delivery tag, the recipient account, and
/// opaque payload bytes. Nothing in it is checked cryptographically by the server.
pub fn sealed_request(
    recipient_user_id: String,
    header: Header,
    payload_len: usize,
) -> SendSealedMessageRequest {
    let inner = SealedInner {
        recipient_user_id,
        delivery_tag: rand::random::<[u8; 32]>().to_vec(),
        encrypted_payload: header.write(payload_len),
        ..Default::default()
    };
    SendSealedMessageRequest {
        sealed_sender: Some(SealedSenderEnvelope {
            recipient_server: String::new(),
            sealed_inner: inner.encode_to_vec(),
            timestamp: (header.sent_micros / 1000) as i64,
            ..Default::default()
        }),
        ..Default::default()
    }
}
