//! Per-step counters and latency samples, and their summary.

use crate::send::{Header, now_micros};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tonic::Code;

#[derive(Default)]
struct Step {
    send_micros: Vec<u64>,
    delivery_micros: Vec<u64>,
    ok: u64,
    refused: BTreeMap<String, u64>,
    saturated: u64,
}

pub struct Steps {
    steps: Vec<Mutex<Step>>,
    streams_closed: AtomicU64,
    stream_close_codes: Mutex<BTreeMap<String, u64>>,
}

impl Steps {
    pub fn new(count: usize) -> Self {
        Steps {
            steps: (0..count).map(|_| Mutex::new(Step::default())).collect(),
            streams_closed: AtomicU64::new(0),
            stream_close_codes: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn sent(&self, index: usize, took: Duration, refused: Option<Code>) {
        let mut step = self.steps[index].lock().unwrap();
        step.send_micros.push(took.as_micros() as u64);
        match refused {
            None => step.ok += 1,
            Some(code) => *step.refused.entry(format!("{code:?}")).or_default() += 1,
        }
    }

    pub fn generator_saturated(&self, index: usize) {
        self.steps[index].lock().unwrap().saturated += 1;
    }

    pub fn delivered(&self, header: Header) {
        let took = now_micros().saturating_sub(header.sent_micros);
        if let Some(step) = self.steps.get(header.step as usize) {
            step.lock().unwrap().delivery_micros.push(took);
        }
    }

    pub fn stream_closed(&self, code: Option<Code>) {
        self.streams_closed.fetch_add(1, Ordering::Relaxed);
        let key = code.map_or("closed".to_string(), |c| format!("{c:?}"));
        *self
            .stream_close_codes
            .lock()
            .unwrap()
            .entry(key)
            .or_default() += 1;
    }

    pub fn summary(&self, index: usize, rate: f64, step_secs: u64) -> Value {
        let mut step = self.steps[index].lock().unwrap();
        let attempted = step.send_micros.len() as u64;
        let delivered = step.delivery_micros.len() as u64;
        json!({
            "step": index,
            "offered_per_sec": rate,
            "attempted": attempted,
            "accepted": step.ok,
            "accepted_per_sec": step.ok as f64 / step_secs as f64,
            "refused": step.refused,
            "generator_saturated": step.saturated,
            "delivered": delivered,
            // A message the server accepted but no stream received, after the drain wait.
            "undelivered": step.ok.saturating_sub(delivered),
            "send_ms": percentiles(&mut step.send_micros),
            "delivery_ms": percentiles(&mut step.delivery_micros),
            "streams_closed_so_far": self.streams_closed.load(Ordering::Relaxed),
            "stream_close_codes": *self.stream_close_codes.lock().unwrap(),
        })
    }
}

pub fn percentiles(samples: &mut [u64]) -> Value {
    if samples.is_empty() {
        return Value::Null;
    }
    samples.sort_unstable();
    let at = |p: f64| {
        let i = ((samples.len() as f64 - 1.0) * p).round() as usize;
        samples[i] as f64 / 1000.0
    };
    json!({ "p50": at(0.50), "p95": at(0.95), "p99": at(0.99), "max": at(1.0) })
}

pub fn line(summary: &Value) -> String {
    let ms = |key: &str, p: &str| {
        summary[key][p]
            .as_f64()
            .map_or("-".into(), |v| format!("{v:.1}"))
    };
    format!(
        "step {}: offered {}/s accepted {:.1}/s refused {} saturated {} delivered {} undelivered {} streams closed {} | send p50/p99 {}/{} ms | delivery p50/p95/p99/max {}/{}/{}/{} ms",
        summary["step"],
        summary["offered_per_sec"],
        summary["accepted_per_sec"].as_f64().unwrap_or(0.0),
        summary["refused"],
        summary["generator_saturated"],
        summary["delivered"],
        summary["undelivered"],
        summary["streams_closed_so_far"],
        ms("send_ms", "p50"),
        ms("send_ms", "p99"),
        ms("delivery_ms", "p50"),
        ms("delivery_ms", "p95"),
        ms("delivery_ms", "p99"),
        ms("delivery_ms", "max"),
    )
}
