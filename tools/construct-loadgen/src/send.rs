//! Open-loop sends at a fixed rate.

use crate::Account;
use crate::args::Args;
use crate::core::{ContentType, DeviceId, Envelope, SealedInner, SealedSenderEnvelope, UserId};
use crate::report::Steps;
use crate::services::{
    ErrorCode, SendMessageRequest, SendMessageResponse, SendSealedMessageRequest,
    messaging_service_client::MessagingServiceClient,
};
use prost::Message;
use rand::Rng;
use std::sync::Arc;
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
    let mut ticks = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
    // A late tick is sent at once, so the offered rate holds when the scheduler falls behind.
    ticks.set_missed_tick_behavior(MissedTickBehavior::Burst);
    let end = Instant::now() + Duration::from_secs(args.step_secs);
    let mut sends = tokio::task::JoinSet::new();
    let mut next_channel = 0usize;
    while Instant::now() < end {
        ticks.tick().await;
        if Instant::now() >= end {
            break;
        }
        let Ok(permit) = in_flight.clone().try_acquire_owned() else {
            steps.generator_saturated(index);
            continue;
        };
        let target_stream = rand::thread_rng().gen_range(0..accounts.len());
        let recipient = accounts[target_stream].clone();
        let sender = if args.identified {
            let recipient_account = target_stream / args.devices_per_account;
            let offset = rand::thread_rng().gen_range(1..args.users);
            let sender_account = (recipient_account + offset) % args.users;
            Some(accounts[sender_account * args.devices_per_account].clone())
        } else {
            None
        };
        let target_device = args.devices_per_account > 1;
        let payload = args.payload;
        let header = Header {
            step: index as u16,
            seq: steps.offer(index, target_stream),
            sent_micros: now_micros(),
        };
        let mut client =
            MessagingServiceClient::new(channels[next_channel % channels.len()].clone());
        next_channel += 1;
        let steps = steps.clone();
        sends.spawn(async move {
            let started = Instant::now();
            let result = if let Some(sender) = sender {
                let mut request = crate::authed(
                    identified_request(&sender, &recipient, header, payload),
                    &sender,
                );
                request.set_timeout(SEND_TIMEOUT);
                client.send_message(request).await
            } else {
                let device = if target_device {
                    recipient.device_id
                } else {
                    String::new()
                };
                let mut request = tonic::Request::new(sealed_request_to_device(
                    recipient.user_id,
                    device,
                    header,
                    payload,
                ));
                request.set_timeout(SEND_TIMEOUT);
                client.send_sealed_message(request).await
            };
            steps.sent(index, header.seq, started.elapsed(), refusal(result));
            drop(permit);
        });
    }
    while sends.join_next().await.is_some() {}
}

fn refusal(result: Result<tonic::Response<SendMessageResponse>, tonic::Status>) -> Option<String> {
    match result {
        Err(status) => Some(format!("{:?}", status.code())),
        Ok(response) => {
            let response = response.into_inner();
            if response.success {
                None
            } else {
                Some(response.error.map_or_else(
                    || "SendRejected".to_string(),
                    |e| {
                        format!(
                            "SendRejected:{}",
                            ErrorCode::try_from(e.error_code)
                                .unwrap_or_default()
                                .as_str_name()
                        )
                    },
                ))
            }
        }
    }
}

fn identified_request(
    sender: &Account,
    recipient: &Account,
    header: Header,
    payload_len: usize,
) -> SendMessageRequest {
    fn user(account: &Account) -> UserId {
        UserId {
            user_id: account.user_id.clone(),
            ..Default::default()
        }
    }
    fn device(account: &Account) -> DeviceId {
        DeviceId {
            user: Some(user(account)),
            device_id: account.device_id.clone(),
            ..Default::default()
        }
    }
    SendMessageRequest {
        message: Some(Envelope {
            sender: Some(user(sender)),
            sender_device: Some(device(sender)),
            recipient: Some(user(recipient)),
            recipient_device: Some(device(recipient)),
            content_type: ContentType::E2eeSignal.into(),
            encrypted_payload: header.write(payload_len),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A sealed send as the server routes it: a random delivery tag, the recipient account, and
/// opaque payload bytes. Nothing in it is checked cryptographically by the server.
pub fn sealed_request(
    recipient_user_id: String,
    header: Header,
    payload_len: usize,
) -> SendSealedMessageRequest {
    sealed_request_to_device(recipient_user_id, String::new(), header, payload_len)
}

fn sealed_request_to_device(
    recipient_user_id: String,
    recipient_device: String,
    header: Header,
    payload_len: usize,
) -> SendSealedMessageRequest {
    let inner = SealedInner {
        recipient_user_id,
        recipient_device,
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
