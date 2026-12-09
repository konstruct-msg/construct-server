//! Local open-loop comparison of inline and queued APNs wakes. No traffic goes to Apple.
use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::{task::JoinSet, time::Instant};

const SENDS: usize = 120;
const OFFERED_PER_SECOND: u64 = 60;
const UNIFORM_RESPONSE: Duration = Duration::from_millis(100);
const FIRST_SLOW_RESPONSE: Duration = Duration::from_secs(2);
const TRIAL_SLOTS: NonZeroUsize = NonZeroUsize::new(8).unwrap();

#[derive(Clone, Copy)]
enum WakePath {
    Inline,
    Queued(NonZeroUsize),
}

#[derive(Clone, Copy)]
enum Provider {
    Immediate,
    Uniform,
    FirstSlow,
}

struct Sample {
    recipient: uuid::Uuid,
    devices: Vec<String>,
    sender: uuid::Uuid,
    sender_device: String,
    envelope: core_proto::Envelope,
    token: String,
}

#[tokio::test]
#[serial]
#[ignore = "opt-in load probe on disposable loopback Redis and PostgreSQL"]
async fn profile_local_wake_with_slow_apns() {
    // CI also runs the generic --ignored DB/Redis suite. This is a measurement,
    // not part of that suite: opt in only with a disposable loopback stand.
    if std::env::var("PROFILE_LOCAL_REDIS").as_deref() != Ok("1") {
        eprintln!("APNs load measurement not requested: set PROFILE_LOCAL_REDIS=1");
        return;
    }
    require_loopback();
    let mut cases = [
        ("inline / 100ms", WakePath::Inline, Provider::Uniform),
        (
            "outbox x1 / 0ms",
            WakePath::Queued(NonZeroUsize::MIN),
            Provider::Immediate,
        ),
        (
            "outbox x1 / 100ms",
            WakePath::Queued(NonZeroUsize::MIN),
            Provider::Uniform,
        ),
        (
            "outbox x8 / 100ms",
            WakePath::Queued(TRIAL_SLOTS),
            Provider::Uniform,
        ),
        ("inline / first 2s", WakePath::Inline, Provider::FirstSlow),
        (
            "outbox x1 / first 2s",
            WakePath::Queued(NonZeroUsize::MIN),
            Provider::FirstSlow,
        ),
        (
            "outbox x8 / first 2s",
            WakePath::Queued(TRIAL_SLOTS),
            Provider::FirstSlow,
        ),
    ];
    if std::env::var("PROFILE_WAKE_REVERSE").as_deref() == Ok("1") {
        cases.reverse();
    }
    for (name, path, provider) in cases {
        run_case(name, path, provider).await;
    }
}

fn require_loopback() {
    fn local(host: &str) -> bool {
        host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
    let cache = redis::Client::open(redis_url()).expect("loopback Redis URL");
    assert!(
        matches!(cache.get_connection_info().addr(), redis::ConnectionAddr::Tcp(host, _) if local(host)),
        "load probe needs loopback TCP Redis"
    );
    let database: sqlx::postgres::PgConnectOptions =
        database_url().parse().expect("loopback PostgreSQL URL");
    assert!(
        local(database.get_host()),
        "load probe needs loopback PostgreSQL"
    );
}

async fn run_case(name: &str, path: WakePath, provider: Provider) {
    let mut h = build_harness(StealthTokenPolicy::Off)
        .await
        .expect("Redis and Postgres for load probe");
    let mut pushes = record_blind_pushes(&mut h, NonZeroUsize::new(SENDS).unwrap());
    let mut samples = Vec::with_capacity(SENDS);
    for _ in 0..SENDS {
        let (recipient, devices) =
            account_with_two_devices(&h.ctx.db_pool, &random_bytes32()).await;
        let token = install_silent_token(&h, recipient, Some(&devices[0])).await;
        let sender = uuid::Uuid::new_v4();
        let sender_device = random_device();
        let envelope = direct_envelope(&sender, &recipient, vec![7; 1024], None);
        samples.push(Sample {
            recipient,
            devices,
            sender,
            sender_device,
            envelope,
            token,
        });
    }
    let context = Arc::get_mut(&mut h.ctx).unwrap();
    let notification = Arc::get_mut(context.notification_context.as_mut().unwrap()).unwrap();
    let probe = notification.apns_probe.as_mut().unwrap();
    match provider {
        Provider::Immediate => {}
        Provider::Uniform => probe.delay = UNIFORM_RESPONSE,
        Provider::FirstSlow => {
            probe.slow_token = Some((samples[0].token.clone(), FIRST_SLOW_RESPONSE))
        }
    }
    if matches!(path, WakePath::Inline) {
        notification.wake_outbox = None;
    }
    let mut conn = h.ctx.redis_conn.clone();
    let notification = h.ctx.notification_context.clone().unwrap();
    let stream = notification
        .wake_outbox
        .as_ref()
        .map(|outbox| outbox.stream().to_owned());
    let sampled_peak = Arc::new(AtomicU64::new(0));
    let (worker, sampler) = if let (WakePath::Queued(slots), Some(stream)) = (path, &stream) {
        crate::wake_outbox::ensure_group(stream, &mut conn)
            .await
            .unwrap();
        let worker = tokio::spawn(async move {
            crate::wake_outbox::run(notification, &redis_url(), slots).await
        });
        let stream = stream.clone();
        let mut sample_conn = conn.clone();
        let peak = sampled_peak.clone();
        let sampler = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let depth: u64 = redis::cmd("XLEN")
                    .arg(&stream)
                    .query_async(&mut sample_conn)
                    .await
                    .unwrap();
                peak.fetch_max(depth, Ordering::Relaxed);
            }
        });
        (Some(worker), Some(sampler))
    } else {
        (None, None)
    };
    let observer = tokio::spawn(async move {
        let mut seen = HashMap::with_capacity(SENDS);
        while seen.len() < SENDS {
            let token = pushes.recv().await.expect("APNs recorder disconnected");
            assert!(
                seen.insert(token, Instant::now()).is_none(),
                "duplicate APNs attempt"
            );
        }
        (seen, pushes)
    });
    let h = Arc::new(h);
    let mut sends = JoinSet::new();
    let launch = Instant::now();
    // Commit the first request before launching the rest so a stalled first response names
    // the front of the actual queue, not merely the first task to be created by the generator.
    let mut sent = vec![send(&h, 0, &samples[0]).await];
    for (i, sample) in samples.iter().enumerate().skip(1) {
        let due = launch + Duration::from_nanos(i as u64 * 1_000_000_000 / OFFERED_PER_SECOND);
        tokio::time::sleep_until(due).await;
        let h = h.clone();
        let env = sample.envelope.clone();
        let sender = sample.sender;
        let device = sample.sender_device.clone();
        sends.spawn(async move {
            let started = Instant::now();
            let response = unary_send(&h, sender, &device, env)
                .await
                .expect("accepted send RPC");
            assert!(response.success, "send {i} must be accepted");
            (i, started, started.elapsed())
        });
    }
    while let Some(done) = sends.join_next().await {
        sent.push(done.unwrap());
    }
    let offered_span = sent.iter().map(|s| s.1).max().unwrap() - launch;
    let (mut attempted_at, mut pushes) = tokio::time::timeout(Duration::from_secs(30), observer)
        .await
        .expect("did not observe all APNs attempts")
        .unwrap();
    if let Some(stream) = &stream {
        wait_until_wake_drained(&mut conn, stream).await;
    }
    assert!(pushes.try_recv().is_err(), "extra wake after drain");
    if let Some(sampler) = sampler {
        sampler.abort();
        let ended = sampler
            .await
            .expect_err("sampler should only stop on cancellation");
        assert!(
            ended.is_cancelled(),
            "Redis backlog sampler failed: {ended}"
        );
    }
    if let Some(worker) = worker {
        worker.abort();
        let _ = worker.await;
    }

    let mut rpcs = Vec::with_capacity(SENDS);
    let mut wakes = Vec::with_capacity(SENDS);
    for (index, started, duration) in sent {
        let sample = &samples[index];
        let timestamp = attempted_at
            .remove(&sample.token)
            .expect("wake for addressed token");
        wakes.push(
            timestamp
                .checked_duration_since(started)
                .expect("APNs cannot precede its send"),
        );
        rpcs.push(duration);
        assert_eq!(
            mailbox_lengths(&mut conn, &mailbox_keys(sample.recipient, &sample.devices)).await,
            [1, 1, 1]
        );
        let key = dedup_key(&sample.envelope, sample.sender, sample.recipient);
        del(&mut conn, &[key.as_str().into()]).await;
        forget_account(&h, sample.recipient, &sample.devices).await;
        cleanup_sender(&mut conn, &sample.sender).await;
    }
    assert!(attempted_at.is_empty());
    if let Some(stream) = stream {
        del(&mut conn, &[stream]).await;
    }
    println!(
        "{name}: {SENDS} accepted and woken, launch_span={:.1}ms, rpc p50/p95/p99={}, wake p50/p95/p99={}, sampled_depth={}",
        offered_span.as_secs_f64() * 1000.0,
        latency(&mut rpcs),
        latency(&mut wakes),
        sampled_peak.load(Ordering::Relaxed)
    );
}

async fn send(h: &TestHarness, index: usize, sample: &Sample) -> (usize, Instant, Duration) {
    let started = Instant::now();
    let response = unary_send(
        h,
        sample.sender,
        &sample.sender_device,
        sample.envelope.clone(),
    )
    .await
    .expect("accepted first send RPC");
    assert!(response.success, "send {index} must be accepted");
    (index, started, started.elapsed())
}

fn latency(samples: &mut [Duration]) -> String {
    samples.sort_unstable();
    let ms = |p: usize| samples[(p * samples.len()).div_ceil(100) - 1].as_secs_f64() * 1_000.0;
    format!("{:.1}/{:.1}/{:.1}ms", ms(50), ms(95), ms(99))
}
