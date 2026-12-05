//! One Redis pub/sub connection per process for every `MessageStream`
//! (`decisions/one-pubsub-connection-per-process.md`, vault 383).
//!
//! A stream registers its two channels when it opens and releases them when its [`Registration`]
//! is dropped:
//! - `inbox:wakeup:{user}`: the stream is woken on every publish there;
//! - `inbox:live:{user}:{device}`: nothing is published there. Being subscribed is what makes the
//!   device live for the push decision (`decisions/presence-is-a-subscription.md`).
//!
//! Until 2026-12 every stream opened its own connection: 3000 streams were 3005 Redis clients,
//! against a `maxclients` of 10000 shared by every messaging replica.
//!
//! Rules (each one has a test):
//! - A channel is subscribed while at least one registration holds it. Two streams of one device
//!   are one subscription, so `PUBSUB NUMSUB` > 0 still means "a live stream of this device".
//! - Commands are queued under the lock that changes the table, and one task runs them in order.
//!   The subscriptions on the connection therefore end as the table says, however opens and
//!   closes interleave.
//! - A registration is woken once Redis has confirmed its subscription. The stream then reads its
//!   mailbox, so a message written between open and subscribe is not missed.
//! - After a lost connection every channel is subscribed again and every registration is woken.
//!   Publishes during the gap are gone, and the stream reads what it missed.
//! - A wake is `try_send`. A full buffer means a wake is already pending, and one slow stream
//!   never delays the others.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::StreamExt;

/// Pause before reconnecting after a failed connect or a lost connection.
const RECONNECT_DELAY: Duration = Duration::from_millis(500);
/// Channels per `SUBSCRIBE` when a new connection subscribes the whole table.
const RESUBSCRIBE_BATCH: usize = 512;

/// Who holds which channel. Pure: no Redis, no tasks.
#[derive(Default)]
pub(crate) struct Table {
    /// Every channel → how many registrations hold it.
    holders: HashMap<String, usize>,
    /// Wakeup channel → the streams to wake, by registration id.
    wakers: HashMap<String, Vec<(u64, mpsc::Sender<()>)>>,
    next_id: u64,
}

impl Table {
    /// Adds a registration holding `channels`, the first of which is its wakeup channel. Returns
    /// its id and the channels it is the first to hold, in order: the caller subscribes those.
    pub(crate) fn add(
        &mut self,
        channels: &[String],
        wake: mpsc::Sender<()>,
    ) -> (u64, Vec<String>) {
        let id = self.next_id;
        self.next_id += 1;
        self.wakers
            .entry(channels[0].clone())
            .or_default()
            .push((id, wake));
        let first = channels
            .iter()
            .filter(|channel| self.hold(channel))
            .cloned()
            .collect();
        (id, first)
    }

    /// Removes registration `id`. Returns the channels it was the last to hold: the caller
    /// unsubscribes those.
    pub(crate) fn remove(&mut self, id: u64, channels: &[String]) -> Vec<String> {
        if let Some(wakers) = self.wakers.get_mut(&channels[0]) {
            wakers.retain(|(holder, _)| *holder != id);
            if wakers.is_empty() {
                self.wakers.remove(&channels[0]);
            }
        }
        channels
            .iter()
            .filter(|channel| self.release(channel))
            .cloned()
            .collect()
    }

    /// One more holder of `channel`. True when it is the first: the caller subscribes.
    fn hold(&mut self, channel: &str) -> bool {
        let count = self.holders.entry(channel.to_owned()).or_insert(0);
        *count += 1;
        *count == 1
    }

    /// One fewer holder of `channel`. True when that was the last: the caller unsubscribes.
    fn release(&mut self, channel: &str) -> bool {
        match self.holders.get_mut(channel) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => {
                self.holders.remove(channel);
                true
            }
            None => false,
        }
    }

    pub(crate) fn channels(&self) -> Vec<String> {
        self.holders.keys().cloned().collect()
    }

    fn wake(&self, channel: &str) {
        for (_, tx) in self.wakers.get(channel).into_iter().flatten() {
            let _ = tx.try_send(());
        }
    }

    fn wake_one(&self, id: u64) {
        for wakers in self.wakers.values() {
            if let Some((_, tx)) = wakers.iter().find(|(i, _)| *i == id) {
                let _ = tx.try_send(());
                return;
            }
        }
    }

    fn wake_all(&self) {
        for (_, tx) in self.wakers.values().flatten() {
            let _ = tx.try_send(());
        }
    }
}

enum Command {
    Subscribe(String),
    Unsubscribe(String),
    /// Wake one registration. Queued after its subscriptions, so it runs once they are confirmed.
    Confirmed(u64),
}

struct Inner {
    table: Mutex<Table>,
    commands: mpsc::UnboundedSender<Command>,
}

/// The process's subscriber. Cheap to clone; the connection task ends with the last clone.
#[derive(Clone)]
pub struct WakeupHub {
    inner: Arc<Inner>,
}

impl WakeupHub {
    /// Starts the connection task. It connects in the background and retries until it can, so
    /// a process starts even while Redis is down; streams then poll (`STREAM_POLL_FALLBACK`).
    pub fn start(redis_url: &str) -> anyhow::Result<Self> {
        let client = redis::Client::open(redis_url)?;
        let (commands, receiver) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            table: Mutex::new(Table::default()),
            commands,
        });
        tokio::spawn(run(client, Arc::downgrade(&inner), receiver));
        Ok(WakeupHub { inner })
    }

    /// Registers a stream of `user_id` (and its device, when the token names one). `wake` gets a
    /// wakeup once the subscriptions are confirmed, on every publish to the account's wakeup
    /// channel, and after every reconnect.
    pub fn register(
        &self,
        user_id: &str,
        device_id: Option<&str>,
        wake: mpsc::Sender<()>,
    ) -> Registration {
        let mut channels = vec![construct_queue::wakeup_channel(user_id)];
        if let Some(device) = device_id.filter(|d| !d.is_empty()) {
            channels.push(construct_queue::live_channel(user_id, device));
        }
        // Wakeups first: a device counts as live only once it hears them.
        let mut table = self.inner.table.lock().expect("wakeup table");
        let (id, first) = table.add(&channels, wake);
        for channel in first {
            let _ = self.inner.commands.send(Command::Subscribe(channel));
        }
        let _ = self.inner.commands.send(Command::Confirmed(id));
        drop(table);
        Registration {
            inner: self.inner.clone(),
            id,
            channels,
        }
    }
}

/// A stream's hold on its channels. Dropping it releases them; the last holder unsubscribes.
pub struct Registration {
    inner: Arc<Inner>,
    id: u64,
    channels: Vec<String>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut table = match self.inner.table.lock() {
            Ok(table) => table,
            Err(poisoned) => poisoned.into_inner(),
        };
        for channel in table.remove(self.id, &self.channels) {
            let _ = self.inner.commands.send(Command::Unsubscribe(channel));
        }
    }
}

/// The connection task: connect, subscribe the whole table, wake everyone, then run commands
/// and forward publishes until the connection drops; again. Ends when the hub is dropped.
async fn run(
    client: redis::Client,
    inner: std::sync::Weak<Inner>,
    mut commands: mpsc::UnboundedReceiver<Command>,
) {
    let connected = &construct_metrics::MSG_WAKEUP_HUB_CONNECTED;
    loop {
        connected.set(0);
        let (mut sink, mut messages) = match client.get_async_pubsub().await {
            Ok(pubsub) => pubsub.split(),
            Err(e) => {
                tracing::warn!(error = %e, "wakeup hub: connect failed, retrying");
                tokio::time::sleep(RECONNECT_DELAY).await;
                continue;
            }
        };
        let Some(hub) = inner.upgrade() else { return };
        let channels = hub.table.lock().expect("wakeup table").channels();
        drop(hub);
        let mut resubscribed = true;
        for batch in channels.chunks(RESUBSCRIBE_BATCH) {
            if let Err(e) = sink.subscribe(batch).await {
                tracing::warn!(error = %e, "wakeup hub: resubscribe failed, reconnecting");
                resubscribed = false;
                break;
            }
        }
        if !resubscribed {
            tokio::time::sleep(RECONNECT_DELAY).await;
            continue;
        }
        let Some(hub) = inner.upgrade() else { return };
        connected.set(1);
        tracing::info!(channels = channels.len(), "wakeup hub: subscribed");
        // Publishes while there was no connection are lost: every stream reads its mailbox.
        hub.table.lock().expect("wakeup table").wake_all();
        drop(hub);

        loop {
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else { return };
                    let applied = match command {
                        Command::Subscribe(channel) => sink.subscribe(&channel).await,
                        Command::Unsubscribe(channel) => sink.unsubscribe(&channel).await,
                        Command::Confirmed(id) => {
                            let Some(hub) = inner.upgrade() else { return };
                            hub.table.lock().expect("wakeup table").wake_one(id);
                            Ok(())
                        }
                    };
                    if let Err(e) = applied {
                        // The new connection subscribes the whole table, this command included.
                        tracing::warn!(error = %e, "wakeup hub: command failed, reconnecting");
                        break;
                    }
                }
                message = messages.next() => {
                    let Some(message) = message else {
                        tracing::warn!("wakeup hub: connection lost, reconnecting");
                        break;
                    };
                    let Some(hub) = inner.upgrade() else { return };
                    hub.table.lock().expect("wakeup table").wake(message.get_channel_name());
                }
            }
        }
        connected.set(0);
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channels(device: &str) -> Vec<String> {
        vec!["wake:a".to_string(), format!("live:a:{device}")]
    }

    #[test]
    fn the_first_holder_subscribes_and_the_last_unsubscribes() {
        let mut table = Table::default();
        let (tx, _rx) = mpsc::channel(1);
        let (one, first) = table.add(&channels("d1"), tx.clone());
        assert_eq!(
            first,
            channels("d1"),
            "the first stream subscribes both, wakeup first"
        );
        let (two, first) = table.add(&channels("d1"), tx.clone());
        assert!(
            first.is_empty(),
            "a second stream of the device subscribes nothing"
        );
        let (three, first) = table.add(&channels("d2"), tx);
        assert_eq!(
            first,
            vec!["live:a:d2".to_string()],
            "another device: its live channel only"
        );

        assert!(
            table.remove(one, &channels("d1")).is_empty(),
            "one stream of d1 remains"
        );
        assert_eq!(
            table.remove(two, &channels("d1")),
            vec!["live:a:d1".to_string()]
        );
        assert_eq!(
            table.remove(three, &channels("d2")),
            channels("d2"),
            "the account's last"
        );
        assert!(table.channels().is_empty());
        assert!(
            table.remove(three, &channels("d2")).is_empty(),
            "removed once, not twice"
        );
    }

    #[test]
    fn a_publish_wakes_the_streams_of_its_channel_and_only_those() {
        let mut table = Table::default();
        let (a, mut a_rx) = mpsc::channel(1);
        let (b, mut b_rx) = mpsc::channel(1);
        table.add(&["wake:a".to_string()], a);
        table.add(&["wake:b".to_string()], b);
        table.wake("wake:a");
        assert!(a_rx.try_recv().is_ok());
        assert!(b_rx.try_recv().is_err());
    }

    #[test]
    fn a_removed_stream_is_not_woken() {
        let mut table = Table::default();
        let (a, mut a_rx) = mpsc::channel(1);
        let (id, _) = table.add(&["wake:a".to_string()], a);
        table.remove(id, &["wake:a".to_string()]);
        table.wake_all();
        assert!(a_rx.try_recv().is_err());
    }

    #[test]
    fn a_full_stream_does_not_stop_the_wake_of_the_next() {
        let mut table = Table::default();
        let (slow, _slow_rx) = mpsc::channel(1);
        slow.try_send(()).unwrap();
        let (next, mut next_rx) = mpsc::channel(1);
        table.add(&["wake:a".to_string()], slow);
        table.add(&["wake:a".to_string()], next);
        table.wake("wake:a");
        assert!(next_rx.try_recv().is_ok());
    }

    // ── With Redis ─────────────────────────────────────────────────────────────────────────
    // Each test uses channels of a fresh account, so it never reads another test's counts.

    fn redis_url() -> String {
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string())
    }

    async fn numsub(channel: &str) -> i64 {
        let client = redis::Client::open(redis_url()).unwrap();
        let mut conn = client.get_multiplexed_async_connection().await.unwrap();
        let reply: (String, i64) = redis::cmd("PUBSUB")
            .arg("NUMSUB")
            .arg(channel)
            .query_async(&mut conn)
            .await
            .unwrap();
        reply.1
    }

    async fn publish(channel: &str) {
        let client = redis::Client::open(redis_url()).unwrap();
        let mut conn = client.get_multiplexed_async_connection().await.unwrap();
        let _: i64 = redis::cmd("PUBLISH")
            .arg(channel)
            .arg("x")
            .query_async(&mut conn)
            .await
            .unwrap();
    }

    /// Waits up to 3 s for `channel` to have `want` subscribers; panics with `what` otherwise.
    async fn until_numsub(channel: &str, want: i64, what: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let got = numsub(channel).await;
            if got == want {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{what}: NUMSUB {channel} = {got}, want {want}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn woken(rx: &mut mpsc::Receiver<()>, what: &str) {
        tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}: no wakeup within 3 s"))
            .expect("sender alive");
    }

    /// Empties the wakes already sent. A stream registered before the hub's first connection is
    /// woken twice at the start (the reconnect wake and its own confirmation); an extra wake costs
    /// one mailbox read, and a test that counts wakes must not take it for the next event's.
    async fn settle(rx: &mut mpsc::Receiver<()>) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        while rx.try_recv().is_ok() {}
    }

    fn account() -> (String, String) {
        (
            uuid::Uuid::new_v4().to_string(),
            hex::encode(rand::random::<[u8; 16]>()),
        )
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn two_streams_of_one_device_are_one_subscription_until_the_last_closes() {
        let hub = WakeupHub::start(&redis_url()).unwrap();
        let (user, device) = account();
        let live = construct_queue::live_channel(&user, &device);
        let (tx1, mut rx1) = mpsc::channel(4);
        let (tx2, mut rx2) = mpsc::channel(4);
        let first = hub.register(&user, Some(&device), tx1);
        let second = hub.register(&user, Some(&device), tx2);
        woken(&mut rx1, "first stream confirmed").await;
        woken(&mut rx2, "second stream confirmed").await;
        assert_eq!(numsub(&live).await, 1, "one process, one subscription");

        drop(first);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            numsub(&live).await,
            1,
            "the device is live while a stream remains"
        );

        drop(second);
        until_numsub(&live, 0, "the last stream closed").await;
        let wakeup = construct_queue::wakeup_channel(&user);
        until_numsub(&wakeup, 0, "nobody listens to the account").await;
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_stream_is_woken_once_subscribed_and_on_each_publish_to_its_account_only() {
        let hub = WakeupHub::start(&redis_url()).unwrap();
        let (user, device) = account();
        let (other, other_device) = account();
        let wakeup = construct_queue::wakeup_channel(&user);
        let (tx, mut rx) = mpsc::channel(4);
        let (other_tx, mut other_rx) = mpsc::channel(4);
        let _mine = hub.register(&user, Some(&device), tx);
        let _theirs = hub.register(&other, Some(&other_device), other_tx);

        woken(&mut rx, "subscription confirmed").await;
        // The confirmation wake promises the stream that a publish from now on reaches it.
        assert_eq!(
            numsub(&wakeup).await,
            1,
            "woken before Redis confirmed the subscription"
        );
        woken(&mut other_rx, "other stream confirmed").await;
        settle(&mut rx).await;
        settle(&mut other_rx).await;

        publish(&wakeup).await;
        woken(&mut rx, "a publish to the account").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(other_rx.try_recv().is_err(), "another account was woken");
    }

    /// A TCP relay to Redis whose connections the test can cut, as a network fault would.
    async fn relay() -> (String, Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = redis_url()
            .trim_start_matches("redis://")
            .trim_end_matches('/')
            .to_string();
        let links = Arc::new(Mutex::new(Vec::new()));
        let held = links.clone();
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let upstream = upstream.clone();
                let link = tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(&upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                held.lock().unwrap().push(link);
            }
        });
        (format!("redis://127.0.0.1:{port}"), links)
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_lost_connection_resubscribes_and_wakes_every_stream() {
        let (url, links) = relay().await;
        let hub = WakeupHub::start(&url).unwrap();
        let (user, device) = account();
        let live = construct_queue::live_channel(&user, &device);
        let wakeup = construct_queue::wakeup_channel(&user);
        let (tx, mut rx) = mpsc::channel(4);
        let _stream = hub.register(&user, Some(&device), tx);
        woken(&mut rx, "subscription confirmed").await;
        assert_eq!(numsub(&live).await, 1);
        settle(&mut rx).await;

        for link in links.lock().unwrap().drain(..) {
            link.abort();
        }
        until_numsub(&live, 0, "the cut connection is gone from Redis").await;
        // No publish: the wake comes from the reconnect, because publishes in the gap are lost.
        woken(&mut rx, "woken after the reconnect").await;
        assert_eq!(numsub(&live).await, 1, "the device is live again");

        publish(&wakeup).await;
        woken(&mut rx, "a publish on the new connection").await;
    }
}
