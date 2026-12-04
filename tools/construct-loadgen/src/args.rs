//! Command line: `--key value` pairs, every one optional.

use anyhow::{Context, Result, bail};

pub struct Args {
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
}

impl Args {
    pub fn parse() -> Result<Self> {
        let mut args = Args {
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
                "--channels" => args.channels = number()?.max(1),
                "--streams-per-channel" => args.streams_per_channel = number()?.clamp(1, 200),
                "--register-concurrency" => args.register_concurrency = number()?.max(1),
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
                other => bail!("unknown option {other}"),
            }
        }
        if args.users < 2 {
            bail!("--users must be at least 2: a message needs another account to go to");
        }
        if args.rates.iter().any(|r| r.is_nan() || *r <= 0.0) {
            bail!("every rate must be positive");
        }
        Ok(args)
    }
}
