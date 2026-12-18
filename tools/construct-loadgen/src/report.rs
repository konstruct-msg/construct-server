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
    attempts: Vec<Attempt>,
    duplicates: u64,
    wrong_stream: u64,
}

struct Attempt {
    stream: usize,
    delivered: bool,
    accepted: bool,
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

    pub fn offer(&self, index: usize, stream: usize) -> u64 {
        let mut step = self.steps[index].lock().unwrap();
        let sequence = step.attempts.len() as u64;
        step.attempts.push(Attempt {
            stream,
            delivered: false,
            accepted: false,
        });
        sequence
    }

    pub fn sent(&self, index: usize, seq: u64, took: Duration, refused: Option<String>) {
        let mut step = self.steps[index].lock().unwrap();
        step.send_micros.push(took.as_micros() as u64);
        match refused {
            None => {
                step.ok += 1;
                step.attempts[seq as usize].accepted = true;
            }
            Some(code) => *step.refused.entry(code).or_default() += 1,
        }
    }

    pub fn generator_saturated(&self, index: usize) {
        self.steps[index].lock().unwrap().saturated += 1;
    }

    pub fn delivered(&self, header: Header, stream: usize) {
        let took = now_micros().saturating_sub(header.sent_micros);
        let Some(step) = self.steps.get(header.step as usize) else {
            return;
        };
        let mut step = step.lock().unwrap();
        let Some(attempt) = step.attempts.get_mut(header.seq as usize) else {
            return;
        };
        if attempt.stream != stream {
            step.wrong_stream += 1;
        } else if attempt.delivered {
            step.duplicates += 1;
        } else {
            attempt.delivered = true;
            step.delivery_micros.push(took);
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
        let attempted = step.attempts.len();
        let delivered = step.delivery_micros.len() as u64;
        let undelivered = step
            .attempts
            .iter()
            .filter(|a| a.accepted && !a.delivered)
            .count();
        let delivered_without_accept = step
            .attempts
            .iter()
            .filter(|a| !a.accepted && a.delivered)
            .count();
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
            "undelivered": undelivered,
            "duplicates": step.duplicates,
            "wrong_stream": step.wrong_stream,
            "delivered_without_accept": delivered_without_accept,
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
        "step {}: offered {}/s accepted {:.1}/s refused {} saturated {} delivered {} undelivered {} duplicate {} wrong stream {} streams closed {} | send p50/p99 {}/{} ms | delivery p50/p95/p99/max {}/{}/{}/{} ms",
        summary["step"],
        summary["offered_per_sec"],
        summary["accepted_per_sec"].as_f64().unwrap_or(0.0),
        summary["refused"],
        summary["generator_saturated"],
        summary["delivered"],
        summary["undelivered"],
        summary["duplicates"],
        summary["wrong_stream"],
        summary["streams_closed_so_far"],
        ms("send_ms", "p50"),
        ms("send_ms", "p99"),
        ms("delivery_ms", "p50"),
        ms("delivery_ms", "p95"),
        ms("delivery_ms", "p99"),
        ms("delivery_ms", "max"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duplicate_or_delivery_to_a_sibling_cannot_hide_a_missing_message() {
        let steps = Steps::new(1);
        for expected_stream in [2, 2, 3] {
            let seq = steps.offer(0, expected_stream);
            steps.sent(0, seq, Duration::ZERO, None);
        }
        let frame = |seq| Header {
            step: 0,
            seq,
            sent_micros: now_micros(),
        };
        steps.delivered(frame(0), 2);
        steps.delivered(frame(0), 2);
        steps.delivered(frame(2), 4);
        let out = steps.summary(0, 3.0, 1);
        assert_eq!(out["delivered"], 1);
        assert_eq!(out["undelivered"], 2);
        assert_eq!(out["duplicates"], 1);
        assert_eq!(out["wrong_stream"], 1);
    }

    #[test]
    fn a_delivered_send_without_acknowledgment_does_not_cover_an_accepted_send() {
        let steps = Steps::new(1);
        let accepted = steps.offer(0, 2);
        steps.sent(0, accepted, Duration::ZERO, None);
        let timed_out = steps.offer(0, 2);
        steps.delivered(
            Header {
                step: 0,
                seq: timed_out,
                sent_micros: now_micros(),
            },
            2,
        );
        steps.sent(
            0,
            timed_out,
            Duration::ZERO,
            Some("DeadlineExceeded".into()),
        );
        let out = steps.summary(0, 2.0, 1);
        assert_eq!(out["delivered_without_accept"], 1);
        assert_eq!(out["undelivered"], 1);
    }
}
