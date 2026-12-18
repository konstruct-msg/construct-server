//! Command line: `--key value` pairs, every one optional.

use anyhow::{Context, Result, bail};

#[derive(PartialEq)]
pub enum Mode {
    /// Rate steps of sends to devices with open streams.
    Steps,
    /// Cheap-RPC probes before, during and after a registration storm (`storm.rs`).
    Storm,
}

pub struct Args {
    pub mode: Mode,
    pub identified: bool,
    pub devices_per_account: usize,
    /// Where to connect, e.g. `https://127.0.0.1:443`.
    pub target: String,
    /// TLS name and `:authority` Caddy routes on, e.g. `relay.localhost`.
    pub authority: String,
    /// PEM of the CA that signed the stand's certificate; native roots when absent.
    pub ca: Option<String>,
    pub users: usize,
    /// Connections for registration and sends.
    pub channels: usize,
    /// Streams per connection. HTTP/2 servers cap concurrent streams per connection (Go, and so
    /// Caddy: 250); a phone has its own connection, so the generator spreads streams thin.
    pub streams_per_channel: usize,
    pub register_concurrency: usize,
    /// Offered send rates, messages per second, one step each.
    pub rates: Vec<f64>,
    pub step_secs: u64,
    /// Wait after a step before it is summarised, for late deliveries.
    pub drain_secs: u64,
    /// Bytes in each `encrypted_payload`, header included.
    pub payload: usize,
    /// Sends in flight at once; past it the generator itself is the bottleneck and says so.
    pub max_in_flight: usize,
    pub out: Option<String>,
    /// Storm mode: phase lengths, probe rate, and how much the storm may raise a probe's p99
    /// over the same run's baseline before the run fails (an increase, so the generator's
    /// network RTT cancels out).
    pub baseline_secs: u64,
    pub storm_secs: u64,
    pub after_secs: u64,
    pub probe_rate: f64,
    pub max_p99_increase_ms: Option<f64>,
    /// Storm mode: unix time to begin the baseline, so generators on two machines share phases
    /// (one storming with `--register-concurrency N`, one probing with `0`).
    pub start_at: Option<u64>,
}

impl Args {
    pub fn parse() -> Result<Self> {
        let mut args = Args {
            mode: Mode::Steps,
            identified: false,
            devices_per_account: 1,
            target: "https://127.0.0.1:443".into(),
            authority: "relay.localhost".into(),
            ca: None,
            users: 50,
            channels: 4,
            streams_per_channel: 100,
            register_concurrency: 8,
            rates: vec![1.0, 10.0],
            step_secs: 30,
            drain_secs: 10,
            payload: 1024,
            max_in_flight: 2000,
            out: None,
            baseline_secs: 30,
            storm_secs: 60,
            after_secs: 20,
            probe_rate: 10.0,
            max_p99_increase_ms: None,
            start_at: None,
        };
        let raw: Vec<String> = std::env::args().skip(1).collect();
        for pair in raw.chunks(2) {
            let [key, value] = pair else {
                bail!("{} needs a value", pair[0]);
            };
            let number = || {
                value
                    .parse::<usize>()
                    .with_context(|| format!("{key} {value}"))
            };
            match key.as_str() {
                "--target" => args.target = value.clone(),
                "--authority" => args.authority = value.clone(),
                "--ca" => args.ca = Some(value.clone()),
                "--users" => args.users = number()?,
                "--devices-per-account" => args.devices_per_account = number()?,
                "--send" => {
                    args.identified = match value.as_str() {
                        "sealed" => false,
                        "identified" => true,
                        _ => bail!("--send expects sealed or identified"),
                    }
                }
                "--channels" => args.channels = number()?.max(1),
                "--streams-per-channel" => args.streams_per_channel = number()?.clamp(1, 200),
                "--register-concurrency" => args.register_concurrency = number()?,
                "--rates" => {
                    args.rates = value
                        .split(',')
                        .map(|r| r.trim().parse::<f64>().with_context(|| format!("rate {r}")))
                        .collect::<Result<_>>()?
                }
                "--step-secs" => args.step_secs = number()? as u64,
                "--drain-secs" => args.drain_secs = number()? as u64,
                "--payload" => args.payload = number()?.max(crate::send::HEADER_LEN),
                "--max-in-flight" => args.max_in_flight = number()?.max(1),
                "--out" => args.out = Some(value.clone()),
                "--mode" => {
                    args.mode = match value.as_str() {
                        "steps" => Mode::Steps,
                        "storm" => Mode::Storm,
                        other => bail!("--mode {other}: steps or storm"),
                    }
                }
                "--baseline-secs" => args.baseline_secs = number()? as u64,
                "--storm-secs" => args.storm_secs = number()? as u64,
                "--after-secs" => args.after_secs = number()? as u64,
                "--probe-rate" => {
                    args.probe_rate = value.parse().with_context(|| format!("{key} {value}"))?
                }
                "--start-at" => args.start_at = Some(number()? as u64),
                "--max-probe-p99-increase-ms" => {
                    args.max_p99_increase_ms =
                        Some(value.parse().with_context(|| format!("{key} {value}"))?)
                }
                other => bail!("unknown option {other}"),
            }
        }
        if args.register_concurrency == 0 && args.mode == Mode::Steps {
            bail!("--register-concurrency 0 is only for --mode storm (a probing-only generator)");
        }
        if !(1..=4).contains(&args.devices_per_account) {
            bail!("--devices-per-account expects 1 to 4");
        }
        if args.mode == Mode::Storm && (args.identified || args.devices_per_account != 1) {
            bail!("--send and --devices-per-account configure steps mode");
        }
        if args.probe_rate.is_nan() || args.probe_rate <= 0.0 {
            bail!("--probe-rate must be positive");
        }
        if args.users < 2 && args.mode == Mode::Steps {
            bail!("--users must be at least 2: a message needs another account to go to");
        }
        if args.rates.iter().any(|r| r.is_nan() || *r <= 0.0) {
            bail!("every rate must be positive");
        }
        Ok(args)
    }
}
