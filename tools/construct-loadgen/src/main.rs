//! Load generator for a Construct stand (vault task 380).
//!
//! 1. Registers `--users` test accounts through the real RPCs (PoW challenge, RegisterDevice).
//! 2. Opens a MessageStream for each, as a phone in the foreground does.
//! 3. For each rate in `--rates`, sends sealed messages to random accounts for `--step-secs`,
//!    open-loop: a slow reply does not slow the schedule, so a saturated server shows up as
//!    latency and errors instead of a lower offered rate.
//! 4. Reports per step: offered and achieved rate, refusals by gRPC code, send RPC latency, and
//!    delivery latency from the send to the frame on the recipient's stream.
//!
//! Each payload carries a 22-byte header (magic, step, sequence, send time), so delivery is
//! matched without trusting server ids and a frame that arrives before its send reply counts.
//! The server never reads the payload: it is opaque bytes inside `SealedInner`.
//!
//! Point it only at a stand you own. It creates accounts and needs the stand's limits raised
//! (see README.md); it is not a tool for production.

pub mod shared {
    pub mod proto {
        pub mod core {
            pub mod v1 {
                tonic::include_proto!("shared.proto.core.v1");
            }
        }
        pub mod services {
            pub mod v1 {
                tonic::include_proto!("shared.proto.services.v1");
            }
        }
        pub mod messaging {
            pub mod v1 {
                tonic::include_proto!("shared.proto.messaging.v1");
            }
        }
        pub mod signaling {
            pub mod v1 {
                tonic::include_proto!("shared.proto.signaling.v1");
            }
        }
    }
}

mod args;
mod register;
mod report;
mod send;
mod storm;
mod stream;

use anyhow::{Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

pub use shared::proto::core::v1 as core;
pub use shared::proto::services::v1 as services;

/// One registered test account and the token its stream and sends use.
#[derive(Clone)]
pub struct Account {
    pub user_id: String,
    pub device_id: String,
    pub access_token: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = args::Args::parse()?;
    let channels = connect(&args, args.channels).await?;
    eprintln!("loadgen: {} channel(s) to {}", channels.len(), args.target);
    if args.mode == args::Mode::Storm {
        return storm_mode(&args, &channels).await;
    }

    let started = std::time::Instant::now();
    let accounts = register::accounts(
        &channels,
        args.users,
        args.register_concurrency,
        args.devices_per_account,
    )
    .await?;
    eprintln!(
        "loadgen: {} accounts and {} devices registered in {:.1} s",
        args.users,
        accounts.len(),
        started.elapsed().as_secs_f64()
    );

    let steps = Arc::new(report::Steps::new(args.rates.len()));
    let stream_channels = connect(&args, accounts.len().div_ceil(args.streams_per_channel)).await?;
    let streams = stream::open_all(&stream_channels, &accounts, steps.clone()).await?;
    eprintln!(
        "loadgen: {streams} streams open over {} connection(s)",
        stream_channels.len()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;

    let mut results = Vec::new();
    for (index, rate) in args.rates.iter().copied().enumerate() {
        eprintln!(
            "loadgen: step {index}: {rate} msg/s for {} s",
            args.step_secs
        );
        send::run_step(&channels, &accounts, &steps, &args, index, rate).await;
        tokio::time::sleep(Duration::from_secs(args.drain_secs)).await;
        let summary = steps.summary(index, rate, args.step_secs);
        eprintln!("{}", report::line(&summary));
        results.push(summary);
    }

    let json = serde_json::to_string_pretty(&serde_json::json!({
        "target": args.target,
        "users": args.users,
        "devices_per_account": args.devices_per_account,
        "send_mode": if args.identified { "identified" } else { "sealed" },
        "drain_secs": args.drain_secs,
        "streams": streams,
        "payload_bytes": args.payload,
        "step_secs": args.step_secs,
        "steps": results,
    }))?;
    match &args.out {
        Some(path) => std::fs::write(path, json).with_context(|| format!("write {path}"))?,
        None => println!("{json}"),
    }
    Ok(())
}

async fn storm_mode(args: &args::Args, channels: &[Channel]) -> Result<()> {
    // The sealed-send probe needs a recipient account; it holds no stream, so each probe is
    // one mailbox write.
    let recipient = register::one(channels[0].clone())
        .await
        .context("register the probe recipient")?;
    let probe_channel = connect(args, 1).await?.remove(0);
    let result = storm::run(probe_channel, channels, &recipient, args).await;
    eprint!("{}", storm::lines(&result));
    let json = serde_json::to_string_pretty(&serde_json::json!({
        "mode": "storm",
        "target": args.target,
        "register_concurrency": args.register_concurrency,
        "probe_rate": args.probe_rate,
        "max_probe_p99_increase_ms": args.max_p99_increase_ms,
        "phases": result,
    }))?;
    match &args.out {
        Some(path) => std::fs::write(path, json).with_context(|| format!("write {path}"))?,
        None => println!("{json}"),
    }
    if let Some(limit) = args.max_p99_increase_ms {
        storm::check(&result, limit)?;
        eprintln!("loadgen: the storm raised no probe p99 by more than {limit} ms");
    }
    Ok(())
}

/// `count` HTTP/2 connections; requests are spread over them round-robin.
async fn connect(args: &args::Args, count: usize) -> Result<Vec<Channel>> {
    let mut tls = ClientTlsConfig::new().domain_name(args.authority.clone());
    tls = match &args.ca {
        Some(path) => tls.ca_certificate(Certificate::from_pem(
            std::fs::read(path).with_context(|| format!("read CA {path}"))?,
        )),
        None => tls.with_native_roots(),
    };
    let origin: tonic::codegen::http::Uri = format!("https://{}", args.authority).parse()?;
    let mut channels = Vec::with_capacity(count);
    for _ in 0..count {
        let channel = Endpoint::from_shared(args.target.clone())?
            .origin(origin.clone())
            .tls_config(tls.clone())?
            .connect_timeout(Duration::from_secs(5))
            .http2_keep_alive_interval(Duration::from_secs(20));
        // connect_timeout covers TCP only; a path that accepts TCP and then says nothing would
        // hold the TLS handshake forever.
        let channel = tokio::time::timeout(Duration::from_secs(15), channel.connect())
            .await
            .with_context(|| format!("connect {}: no TLS handshake in 15 s", args.target))?
            .with_context(|| format!("connect {}", args.target))?;
        channels.push(channel);
    }
    Ok(channels)
}

/// Bearer metadata a stream or identified call carries.
pub fn authed<T>(message: T, account: &Account) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    let metadata = request.metadata_mut();
    metadata.insert(
        "authorization",
        format!("Bearer {}", account.access_token)
            .parse()
            .expect("token is ASCII"),
    );
    metadata.insert(
        "x-device-id",
        account.device_id.parse().expect("device id is hex"),
    );
    request
}
