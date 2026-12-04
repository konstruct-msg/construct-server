//! One MessageStream per account, open for the whole run; each frame with our header is a delivery.

use crate::core::{Envelope, SealedInner};
use crate::report::Steps;
use crate::services::{
    Heartbeat, MessageStreamRequest, SubscribeRequest, message_stream_request,
    message_stream_response, messaging_service_client::MessagingServiceClient,
};
use crate::{Account, authed, send};
use anyhow::{Context, Result};
use prost::Message;
use std::sync::Arc;
use std::time::Duration;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

/// Opens every stream and returns how many are open; a refused one stops the run.
pub async fn open_all(
    channels: &[Channel],
    accounts: &[Account],
    steps: Arc<Steps>,
) -> Result<usize> {
    for (i, account) in accounts.iter().enumerate() {
        open(
            channels[i % channels.len()].clone(),
            account.clone(),
            steps.clone(),
        )
        .await
        .with_context(|| format!("MessageStream for account {i}"))?;
    }
    Ok(accounts.len())
}

async fn open(channel: Channel, account: Account, steps: Arc<Steps>) -> Result<()> {
    let (tx, rx) = tokio::sync::mpsc::channel::<MessageStreamRequest>(16);
    tx.send(request(message_stream_request::Request::Subscribe(
        SubscribeRequest::default(),
    )))
    .await?;
    let mut client = MessagingServiceClient::new(channel);
    let mut inbound = client
        .message_stream(authed(ReceiverStream::new(rx), &account))
        .await?
        .into_inner();

    // The app's heartbeat is the keepalive (AGENTS.md: tonic 0.14 has no idle keepalive).
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let beat = request(message_stream_request::Request::Heartbeat(
                Heartbeat::default(),
            ));
            if tx.send(beat).await.is_err() {
                break;
            }
        }
    });

    tokio::spawn(async move {
        loop {
            match inbound.message().await {
                Ok(Some(frame)) => {
                    if let Some(message_stream_response::Response::Message(envelope)) =
                        frame.response
                        && let Some(header) = header_of(&envelope)
                    {
                        steps.delivered(header);
                    }
                }
                Ok(None) => {
                    steps.stream_closed(None);
                    break;
                }
                Err(status) => {
                    steps.stream_closed(Some(status.code()));
                    break;
                }
            }
        }
    });
    Ok(())
}

fn request(request: message_stream_request::Request) -> MessageStreamRequest {
    MessageStreamRequest {
        request: Some(request),
        request_id: uuid::Uuid::new_v4().to_string(),
        ..Default::default()
    }
}

/// Our header, wherever the server put the sealed bytes it received.
fn header_of(envelope: &Envelope) -> Option<send::Header> {
    let inner_bytes = envelope
        .sealed_sender
        .as_ref()
        .map(|sealed| sealed.sealed_inner.as_slice())
        .unwrap_or(envelope.encrypted_payload.as_slice());
    SealedInner::decode(inner_bytes)
        .ok()
        .and_then(|inner| send::Header::read(&inner.encrypted_payload))
        .or_else(|| send::Header::read(&envelope.encrypted_payload))
}
