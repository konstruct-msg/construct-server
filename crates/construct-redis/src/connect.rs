//! One place where every Redis connection in this server gets its timings.
//!
//! ## Why this exists
//!
//! Four production call sites built a `ConnectionManager` — `construct-redis`,
//! `construct-queue`, `key-service`, `signaling-service` — and not one of them passed a
//! config. They therefore ran on whatever `redis-rs` happens to default to, which is a
//! thing that can change in a patch release of a dependency.
//!
//! That mattered more than it looks, because on 2026-09-13 the sealed-sender door was
//! given a circuit breaker: on a Redis outage the per-IP window degrades to a per-instance
//! counter and the Privacy Pass check is skipped rather than failed. **The breaker trips on
//! errors**, and the worst way Redis fails is not refusal but slowness — a server that is
//! swapping, blocked on an AOF fsync, or behind a partition answers nothing and returns
//! nothing. Without a response timeout there is no error, so the breaker never opens and
//! every send hangs instead: worse than either failing open or failing closed.
//!
//! It works today. `redis-rs` 1.2.0 defaults to a 500 ms response timeout and a 1 s
//! connection timeout (`src/client.rs:180-182`), so a hang does surface as an error. The
//! point of this module is that it works *because we chose it*, not because a dependency
//! currently agrees with us.
//!
//! ## The values
//!
//! `RESPONSE_TIMEOUT` and `CONNECT_TIMEOUT` are pinned at the values that were already in
//! effect, so adopting this module changes no behaviour — it only stops the behaviour from
//! being someone else's decision. Changing them is a separate, measured decision.
//!
//! ## No retries inside a request
//!
//! When the socket is gone, every command waits for one shared reconnect, and the library
//! retries that reconnect 6 times with a growing delay: about 7.5 s per command while Redis
//! refuses connections. A sealed send runs several commands in a row, so on 2026-12-22 a
//! stopped Redis was answered `CANCELLED` after 36 s, to a phone that gives up at 21 s and had
//! already counted the silence against a healthy route (vault 390).
//!
//! So a reconnect is one attempt, at most `CONNECT_TIMEOUT` long, and a command that finds
//! Redis gone says so. Bringing the connection back is the job of the [`LIVENESS_INTERVAL`]
//! ping, which asks for a new attempt every second. Only start-up waits for Redis, because
//! there nobody is waiting for an answer.

use std::time::Duration;

use redis::aio::{ConnectionManager, ConnectionManagerConfig};

/// How long one command may take before it is an error.
///
/// Load-bearing for the sealed-door circuit breaker: this is the longest a hung Redis can
/// hold a send before the failure becomes visible as a failure.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_millis(500);

/// How long a single connection attempt may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// How often a connection checks that Redis is still there.
///
/// `ConnectionManager` over RESP2 notices a dead socket only when a command fails on it.
/// A busy connection finds out within a request; an idle one keeps the dead socket until
/// its next user, which on 2026-12-05 was a registration hours after a Redis restart,
/// answered INTERNAL "broken pipe" (vault 386). A `PING` this often fails in the user's
/// place, and that failure is what makes the manager reconnect. One second matches the
/// stream poll fallback: the window in which a command can still meet the dead socket.
pub const LIVENESS_INTERVAL: Duration = Duration::from_secs(1);

/// How many times start-up tries to reach Redis, [`LIVENESS_INTERVAL`] apart, before the
/// process exits and its supervisor decides.
const START_ATTEMPTS: u32 = 8;

/// The connection settings every Redis client in this server uses.
pub fn connection_config() -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_response_timeout(Some(RESPONSE_TIMEOUT))
        .set_connection_timeout(Some(CONNECT_TIMEOUT))
        .set_number_of_retries(0)
}

fn socket_config() -> redis::AsyncConnectionConfig {
    redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Some(CONNECT_TIMEOUT))
        .set_response_timeout(Some(RESPONSE_TIMEOUT))
}

/// A cache tied to a single Redis process must discard its contents when
/// the socket breaks, before reconnecting. Use the same timeouts as a manager.
pub async fn single_connection(url: &str) -> redis::RedisResult<redis::aio::MultiplexedConnection> {
    redis::Client::open(url)?
        .get_multiplexed_async_connection_with_config(&socket_config())
        .await
}

/// Connect to `url` with those settings.
///
/// Use this rather than `ConnectionManager::new` or `Client::get_connection_manager`:
/// both take the library's defaults, and a connection whose timeouts came from a
/// dependency's default is a connection nobody decided the timeouts for.
pub async fn connect(url: &str) -> redis::RedisResult<ConnectionManager> {
    let client = redis::Client::open(url)?;
    manager_for(client).await
}

/// Same, for callers that need to keep the `Client` (PubSub, which `ConnectionManager`
/// does not support).
///
/// Every manager made here is kept alive by [`LIVENESS_INTERVAL`] pings for the life of the
/// process: production makes them once at start-up.
pub async fn manager_for(client: redis::Client) -> redis::RedisResult<ConnectionManager> {
    let mut attempt = 1;
    let manager = loop {
        match ConnectionManager::new_with_config(client.clone(), connection_config()).await {
            Ok(manager) => break manager,
            Err(error) if attempt == START_ATTEMPTS => return Err(error),
            Err(_) => {
                attempt += 1;
                tokio::time::sleep(LIVENESS_INTERVAL).await;
            }
        }
    };
    tokio::spawn(keep_alive(manager.clone()));
    Ok(manager)
}

/// Pings forever. A failed ping is the point: it is the command that finds the dead socket,
/// so that a real one does not.
async fn keep_alive(mut manager: ConnectionManager) {
    let mut tick = tokio::time::interval(LIVENESS_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tick.tick().await;
        let _: redis::RedisResult<()> = redis::cmd("PING").query_async(&mut manager).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The response timeout is the sealed door's circuit breaker made possible: without a
    /// finite one, a hung Redis produces no error, the breaker never opens, and sends hang
    /// rather than degrade. `Some(_)` is the whole claim — the exact number is a judgement,
    /// its existence is not.
    #[test]
    fn a_command_can_always_time_out() {
        let config = connection_config();
        assert_eq!(
            config.response_timeout(),
            Some(RESPONSE_TIMEOUT),
            "a connection with no response timeout cannot fail, only hang"
        );
    }

    /// Pinned at what was already in effect, so adopting this changed nothing. If these
    /// ever need to move, this test is the place that says the move was deliberate.
    #[test]
    fn the_pinned_values_match_what_was_previously_inherited() {
        assert_eq!(RESPONSE_TIMEOUT, Duration::from_millis(500));
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(1));
    }

    /// Long enough that an ordinary command under load is not cut off, short enough that a
    /// hang is visible inside one send rather than a few.
    #[test]
    fn the_timeouts_are_within_a_sane_band() {
        assert!(RESPONSE_TIMEOUT >= Duration::from_millis(100));
        assert!(RESPONSE_TIMEOUT <= Duration::from_secs(2));
        assert!(CONNECT_TIMEOUT >= RESPONSE_TIMEOUT);
    }

    // ── With Redis ───────────────────────────────────────────────────────────────

    fn redis_url() -> String {
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into())
    }

    /// A TCP relay in front of Redis whose links the test can cut: what a Redis restart
    /// does to every client, without restarting the Redis other tests use.
    async fn relay() -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    ) {
        relay_on(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap())
    }

    fn relay_on(
        listener: tokio::net::TcpListener,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    ) {
        let port = listener.local_addr().unwrap().port();
        let upstream = redis_url()
            .trim_start_matches("redis://")
            .trim_end_matches('/')
            .to_string();
        let links = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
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

    /// Stand 380, 2026-12-05 (vault 386): identity's connection sat idle through a Redis
    /// restart and stayed dead until a command failed on it, hours later, as a registration
    /// answered INTERNAL "broken pipe". A connection that lost Redis while idle must be live
    /// again by the time the next command arrives.
    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_connection_lost_while_idle_serves_the_next_command() {
        use redis::AsyncCommands;
        let (url, links) = relay().await;
        let mut conn = connect(&url).await.expect("connect through the relay");
        let key = crate::test_support::key("idle-reconnect");
        let _: () = conn.set_ex(&key, "before", 60).await.unwrap();

        for link in links.lock().unwrap().drain(..) {
            link.abort();
        }
        // Idle, as identity was between registrations; long enough for a reconnect.
        tokio::time::sleep(Duration::from_secs(3)).await;

        let value: Option<String> = conn
            .get(&key)
            .await
            .expect("the first command after an idle disconnect succeeds");
        assert_eq!(value.as_deref(), Some("before"));
        let _: () = conn.del(&key).await.unwrap();
    }

    /// A reconnect inside a request does not wait for Redis, so start-up has to do it: a box that
    /// boots brings services up beside Redis, not after it.
    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_service_that_starts_before_redis_waits_for_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let redis_starts = async {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            relay_on(tokio::net::TcpListener::bind(address).await.unwrap())
        };
        let url = format!("redis://{address}");
        let (connected, _relay) = tokio::join!(connect(&url), redis_starts);
        let mut conn = connected.expect("start-up outlives a late Redis");
        let pong: String = redis::cmd("PING").query_async(&mut conn).await.unwrap();
        assert_eq!(pong, "PONG");
    }
}
