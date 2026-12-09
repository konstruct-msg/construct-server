//! A Redis that fails the commands a test names, shared by the services that must survive it.
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Replies {
    Forward,
    Hold,
    CloseIfHeld,
}

/// A TCP forwarder to the test Redis that answers `-ERR` to any command naming the armed key
/// fragment and forwards everything else. Isolates one read from others on the same connection,
/// which `CuttableRedis` cannot. Commands on a connection here are one at a time.
///
/// It can also stall: hold every command until `recover`, then pass them on, as a Redis that is
/// swapping or blocked does. The client sees its response timeouts, and every command still gets
/// its answer in order — dropping commands instead would shift a multiplexed client's replies
/// onto the wrong requests for good, which no real Redis does.
pub(crate) struct FaultyRedis {
    pub(crate) url: String,
    armed: tokio::sync::watch::Sender<Option<Vec<u8>>>,
    stalled: tokio::sync::watch::Sender<bool>,
    replies: tokio::sync::watch::Sender<Replies>,
    rejected: Arc<Notify>,
}

impl FaultyRedis {
    pub(crate) async fn start(redis_url: &str) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = redis_url
            .trim_start_matches("redis://")
            .trim_end_matches('/')
            .to_string();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local port");
        let url = format!("redis://{}", listener.local_addr().expect("local addr"));
        let (armed, armed_rx) = tokio::sync::watch::channel(None::<Vec<u8>>);
        let (stalled, stalled_rx) = tokio::sync::watch::channel(false);
        let (replies, replies_rx) = tokio::sync::watch::channel(Replies::Forward);
        let rejected = Arc::new(Notify::new());
        let rejected_in_loop = rejected.clone();
        tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                let target = target.clone();
                let armed_rx = armed_rx.clone();
                let rejected = rejected_in_loop.clone();
                let mut stalled_rx = stalled_rx.clone();
                let mut replies_rx = replies_rx.clone();
                // Ignore a close of the previous socket on subsequent reconnects.
                replies_rx.mark_unchanged();
                tokio::spawn(async move {
                    let Ok(outbound) = tokio::net::TcpStream::connect(&target).await else {
                        return;
                    };
                    let (mut client_read, client_write) = inbound.into_split();
                    let (mut server_read, mut server_write) = outbound.into_split();
                    let client_write = Arc::new(Mutex::new(client_write));
                    let to_client = client_write.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        while let Ok(n) = server_read.read(&mut buf).await {
                            if n == 0 {
                                return;
                            }
                            let changed = replies_rx.has_changed().unwrap_or(false);
                            let mode = *replies_rx.borrow_and_update();
                            if mode == Replies::Hold || (changed && mode == Replies::CloseIfHeld) {
                                let released = replies_rx
                                    .wait_for(|mode| *mode != Replies::Hold)
                                    .await
                                    .map(|mode| *mode);
                                match released {
                                    Ok(Replies::CloseIfHeld) => {
                                        let _ = to_client.lock().await.shutdown().await;
                                        return;
                                    }
                                    Ok(_) => {}
                                    Err(_) => return,
                                }
                            }
                            if to_client.lock().await.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    });
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = client_read.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        let hit = armed_rx.borrow().as_ref().is_some_and(|needle| {
                            buf[..n]
                                .windows(needle.len())
                                .any(|w| w == needle.as_slice())
                        });
                        if stalled_rx.wait_for(|stalled| !*stalled).await.is_err() {
                            return;
                        }
                        let sent = if hit {
                            client_write
                                .lock()
                                .await
                                .write_all(b"-ERR injected by FaultyRedis\r\n")
                                .await
                        } else {
                            server_write.write_all(&buf[..n]).await
                        };
                        if sent.is_err() {
                            return;
                        }
                        if hit {
                            rejected.notify_one();
                        }
                    }
                });
            }
        });
        Self {
            url,
            armed,
            stalled,
            replies,
            rejected,
        }
    }

    #[allow(dead_code)] // not every service that uses it stalls it
    pub(crate) fn stall_everything(&self) {
        let _ = self.stalled.send(true);
    }

    pub(crate) fn fail_commands_naming(&self, fragment: &str) {
        let _ = self.armed.send(Some(fragment.as_bytes().to_vec()));
    }

    #[allow(dead_code)] // not every service that fails it brings it back
    pub(crate) fn recover(&self) {
        let _ = self.armed.send(None);
        let _ = self.stalled.send(false);
        let _ = self.replies.send(Replies::Forward);
    }

    /// Wait for evidence that the armed fault refused a command before Redis saw it.
    #[allow(dead_code)] // Only messaging tests ACK recovery.
    pub(crate) async fn wait_for_rejection(&self) {
        self.rejected.notified().await;
    }

    /// Execute commands on Redis, but don't forward their replies until recovered.
    #[allow(dead_code)] // Only messaging tests ambiguous writes.
    pub(crate) fn hold_replies(&self) {
        let _ = self.replies.send(Replies::Hold);
    }

    /// Lose the held/in-flight replies and close those sockets instead of releasing them.
    /// A socket opened after this fault is not blocked.
    #[allow(dead_code)] // Only messaging tests ambiguous writes.
    pub(crate) fn drop_held_replies(&self) {
        let _ = self.replies.send(Replies::CloseIfHeld);
    }
}
