//! Cheap-RPC latency while registrations saturate the node (vault 384, stage 1).
//!
//! In one process every service shares the runtime and the CPU, so the question is whether a
//! burst of the most expensive request a stranger can make (RegisterDevice: one Argon2id over
//! 32 MiB on the server) delays the cheap requests everyone else makes. Three phases:
//!
//! 1. `baseline`: probes only.
//! 2. `storm`: probes, and `--register-concurrency` workers registering back to back.
//! 3. `after`: probes only, to see the node recover.
//!
//! Probes run on their own connection at `--probe-rate` per second:
//! - `GetPowChallenge` is served by the process the storm loads (identity);
//! - `SendSealedMessage` is served by another process today (messaging) and by the same one
//!   after `construct-node`.
//!
//! The same run before and after `construct-node` shows what one process costs.

use crate::args::Args;
use crate::report::percentiles;
use crate::services::messaging_service_client::MessagingServiceClient;
use crate::services::{GetPowChallengeRequest, auth_service_client::AuthServiceClient};
use crate::{Account, register, send};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::MissedTickBehavior;
use tonic::transport::Channel;

const PHASES: [&str; 3] = ["baseline", "storm", "after"];
const PROBES: [&str; 2] = ["get_pow_challenge", "send_sealed"];
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Series {
    micros: Vec<u64>,
    errors: BTreeMap<String, u64>,
}

impl Series {
    fn record(&mut self, took: Duration, error: Option<String>) {
        match error {
            None => self.micros.push(took.as_micros() as u64),
            Some(code) => *self.errors.entry(code).or_default() += 1,
        }
    }

    fn summary(&mut self, secs: u64) -> Value {
        json!({
            "ok": self.micros.len(),
            "ok_per_sec": self.micros.len() as f64 / secs.max(1) as f64,
            "errors": self.errors,
            "ms": percentiles(&mut self.micros),
        })
    }
}

/// Samples by phase; a request belongs to the phase it started in.
struct Record {
    phase: AtomicUsize,
    probes: Vec<Vec<Mutex<Series>>>,
    registrations: Vec<Mutex<Series>>,
}

impl Record {
    fn new() -> Self {
        let series = |n| (0..n).map(|_| Mutex::new(Series::default())).collect();
        Record {
            phase: AtomicUsize::new(0),
            probes: (0..PHASES.len()).map(|_| series(PROBES.len())).collect(),
            registrations: series(PHASES.len()),
        }
    }
}

fn code_of(error: &anyhow::Error) -> String {
    error
        .downcast_ref::<tonic::Status>()
        .map_or_else(|| "transport".to_string(), |s| format!("{:?}", s.code()))
}

pub async fn run(
    probe_channel: Channel,
    storm_channels: &[Channel],
    recipient: &Account,
    args: &Args,
) -> Value {
    if let Some(start) = args.start_at {
        let wait = start.saturating_sub(send::now_micros() / 1_000_000);
        eprintln!("loadgen: waiting {wait} s for --start-at {start}");
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
    let record = Arc::new(Record::new());
    let stop = Arc::new(AtomicBool::new(false));
    let probes = tokio::spawn(probe_loop(
        probe_channel,
        recipient.user_id.clone(),
        args.probe_rate,
        record.clone(),
        stop.clone(),
    ));

    let durations = [args.baseline_secs, args.storm_secs, args.after_secs];
    for (phase, secs) in durations.iter().copied().enumerate() {
        record.phase.store(phase, Ordering::Relaxed);
        eprintln!("loadgen: phase {} for {secs} s", PHASES[phase]);
        if PHASES[phase] == "storm" {
            storm(storm_channels, args.register_concurrency, secs, &record).await;
        } else {
            tokio::time::sleep(Duration::from_secs(secs)).await;
        }
    }
    stop.store(true, Ordering::Relaxed);
    probes.await.expect("probe loop");

    let mut phases = serde_json::Map::new();
    for (phase, secs) in durations.iter().copied().enumerate() {
        let mut probes = serde_json::Map::new();
        for (probe, name) in PROBES.iter().enumerate() {
            probes.insert(
                (*name).into(),
                record.probes[phase][probe].lock().unwrap().summary(secs),
            );
        }
        phases.insert(
            PHASES[phase].into(),
            json!({
                "secs": secs,
                "probes": probes,
                "registrations": record.registrations[phase].lock().unwrap().summary(secs),
            }),
        );
    }
    Value::Object(phases)
}

/// Both probes on every tick, each in its own task, so a slow answer never delays the next.
async fn probe_loop(
    channel: Channel,
    recipient: String,
    rate: f64,
    record: Arc<Record>,
    stop: Arc<AtomicBool>,
) {
    let mut ticks = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Burst);
    let mut tasks = tokio::task::JoinSet::new();
    let mut seq = 0u64;
    while !stop.load(Ordering::Relaxed) {
        ticks.tick().await;
        let phase = record.phase.load(Ordering::Relaxed);

        let (mut auth, record_auth) = (AuthServiceClient::new(channel.clone()), record.clone());
        tasks.spawn(async move {
            let mut request = tonic::Request::new(GetPowChallengeRequest::default());
            request.set_timeout(PROBE_TIMEOUT);
            let started = Instant::now();
            let result = auth.get_pow_challenge(request).await;
            record_auth.probes[phase][0].lock().unwrap().record(
                started.elapsed(),
                result.err().map(|s| format!("{:?}", s.code())),
            );
        });

        let mut messaging = MessagingServiceClient::new(channel.clone());
        let (record_send, header) = (
            record.clone(),
            send::Header {
                step: u16::MAX,
                seq,
                sent_micros: send::now_micros(),
            },
        );
        seq += 1;
        let mut request = tonic::Request::new(send::sealed_request(recipient.clone(), header, 256));
        request.set_timeout(PROBE_TIMEOUT);
        tasks.spawn(async move {
            let started = Instant::now();
            let result = messaging.send_sealed_message(request).await;
            record_send.probes[phase][1].lock().unwrap().record(
                started.elapsed(),
                result.err().map(|s| format!("{:?}", s.code())),
            );
        });

        while tasks.try_join_next().is_some() {}
    }
    while tasks.join_next().await.is_some() {}
}

/// `workers` registrations back to back until the phase ends; closed loop, so the rate is
/// whatever the node (and the generator's own PoW solving) sustains.
async fn storm(channels: &[Channel], workers: usize, secs: u64, record: &Arc<Record>) {
    let end = Instant::now() + Duration::from_secs(secs);
    let mut tasks = tokio::task::JoinSet::new();
    for worker in 0..workers {
        let channel = channels[worker % channels.len()].clone();
        let record = record.clone();
        tasks.spawn(async move {
            while Instant::now() < end {
                let phase = record.phase.load(Ordering::Relaxed);
                let started = Instant::now();
                let result = register::one(channel.clone()).await;
                record.registrations[phase]
                    .lock()
                    .unwrap()
                    .record(started.elapsed(), result.err().map(|e| code_of(&e)));
            }
        });
    }
    while tasks.join_next().await.is_some() {}
    // With no workers (a probing-only generator) the phase still lasts its seconds.
    tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
}

/// The run fails when the storm raises any probe's p99 above the same run's baseline p99 by
/// more than `limit_ms`, or when a probe has no successful sample in either phase (a node that
/// refuses everything has no latency to compare).
pub fn check(result: &Value, limit_ms: f64) -> anyhow::Result<()> {
    for name in PROBES {
        let p99 = |phase: &str| result[phase]["probes"][name]["ms"]["p99"].as_f64();
        let (Some(baseline), Some(storm)) = (p99("baseline"), p99("storm")) else {
            anyhow::bail!("{name}: no successful probe in the baseline or the storm");
        };
        let increase = storm - baseline;
        if increase > limit_ms {
            anyhow::bail!(
                "{name}: the storm raised p99 by {increase:.1} ms ({baseline:.1} -> {storm:.1}), \
                 more than {limit_ms} ms"
            );
        }
    }
    Ok(())
}

pub fn lines(result: &Value) -> String {
    let mut out = String::new();
    for phase in PHASES {
        let p = &result[phase];
        let ms = |v: &Value, k: &str| {
            v["ms"][k]
                .as_f64()
                .map_or("-".into(), |x| format!("{x:.1}"))
        };
        out.push_str(&format!("{phase}:"));
        for name in PROBES {
            let probe = &p["probes"][name];
            out.push_str(&format!(
                " | {name} ok {} err {} p50/p99/max {}/{}/{} ms",
                probe["ok"],
                probe["errors"],
                ms(probe, "p50"),
                ms(probe, "p99"),
                ms(probe, "max"),
            ));
        }
        let reg = &p["registrations"];
        if reg["ok"].as_u64().unwrap_or(0) > 0 || reg["errors"] != json!({}) {
            out.push_str(&format!(
                " | registrations {:.1}/s err {} p50/p99 {}/{} ms",
                reg["ok_per_sec"].as_f64().unwrap_or(0.0),
                reg["errors"],
                ms(reg, "p50"),
                ms(reg, "p99"),
            ));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (baseline p99, storm p99) per probe: get_pow_challenge, send_sealed.
    fn result(pow: (Option<f64>, Option<f64>), send: (Option<f64>, Option<f64>)) -> Value {
        let ms = |p99: Option<f64>| p99.map_or(Value::Null, |v| json!({ "p99": v }));
        let phase = |pow: Option<f64>, send: Option<f64>| {
            json!({ "probes": {
                "get_pow_challenge": { "ms": ms(pow) },
                "send_sealed": { "ms": ms(send) },
            }})
        };
        json!({ "baseline": phase(pow.0, send.0), "storm": phase(pow.1, send.1) })
    }

    #[test]
    fn an_increase_within_the_limit_passes_whatever_the_rtt() {
        let r = result((Some(100.0), Some(140.0)), (Some(300.0), Some(350.0)));
        assert!(check(&r, 50.0).is_ok());
    }

    #[test]
    fn one_probe_over_the_limit_fails_and_names_it() {
        let r = result((Some(100.0), Some(120.0)), (Some(100.0), Some(150.1)));
        let err = check(&r, 50.0).unwrap_err();
        assert!(err.to_string().contains("send_sealed"), "{err}");
        let r = result((Some(100.0), Some(151.0)), (Some(100.0), Some(101.0)));
        let err = check(&r, 50.0).unwrap_err();
        assert!(err.to_string().contains("get_pow_challenge"), "{err}");
    }

    #[test]
    fn a_probe_with_no_success_in_either_phase_fails() {
        assert!(check(&result((Some(1.0), Some(1.0)), (Some(1.0), None)), 50.0).is_err());
        assert!(check(&result((None, Some(1.0)), (Some(1.0), Some(1.0))), 50.0).is_err());
    }
}
