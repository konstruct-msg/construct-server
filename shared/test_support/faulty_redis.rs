//! A Redis that fails the commands a test names, shared by the services that must survive it.
use tokio::sync::Mutex;

/// A TCP forwarder to the test Redis that answers `-ERR` to any command naming the armed key
/// fragment and forwards everything else. Isolates one read from others on the same connection,
/// which `CuttableRedis` cannot. Commands on a connection here are one at a time.
///
/// It can also stall: hold every command until `recover`, then pass them on, as a Redis that is
/// swapping or blocked does. The client sees its response timeouts, and every command still gets
/// its answer in order — dropping commands instead would shift a multiplexed client's replies
/// onto the wrong requests for good, which no real Redis does.
///
/// And it can stop: every link is cut and the port refuses connections until `recover`, as when
/// the Redis process is gone.
pub(crate) struct FaultyRedis {
    pub(crate) url: String,
    armed: tokio::sync::watch::Sender<Option<Vec<u8>>>,
    stalled: tokio::sync::watch::Sender<bool>,
    stopped: tokio::sync::watch::Sender<bool>,
}

impl FaultyRedis {
    pub(crate) async fn start(redis_url: &str) -> Self {
        let target = redis_url
            .trim_start_matches("redis://")
            .trim_end_matches('/')
            .to_string();
        let mut listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local port");
        let address = listener.local_addr().expect("local addr");
        let url = format!("redis://{address}");
        let (armed, armed_rx) = tokio::sync::watch::channel(None::<Vec<u8>>);
        let (stalled, stalled_rx) = tokio::sync::watch::channel(false);
        let (stopped, mut stopped_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => Some(accepted),
                    () = is(&mut stopped_rx, true) => None,
                };
                match accepted {
                    Some(Ok((inbound, _))) => {
                        let (target, armed_rx) = (target.clone(), armed_rx.clone());
                        let (stalled_rx, mut stopped_rx) = (stalled_rx.clone(), stopped_rx.clone());
                        tokio::spawn(async move {
                            tokio::select! {
                                () = forward(inbound, target, armed_rx, stalled_rx) => {}
                                () = is(&mut stopped_rx, true) => {}
                            }
                        });
                    }
                    Some(Err(_)) => return,
                    None => {
                        drop(listener);
                        is(&mut stopped_rx, false).await;
                        listener = tokio::net::TcpListener::bind(address)
                            .await
                            .expect("bind the same port again");
                    }
                }
            }
        });
        Self {
            url,
            armed,
            stalled,
            stopped,
        }
    }

    #[allow(dead_code)] // not every service that uses it stops it
    pub(crate) fn stop(&self) {
        let _ = self.stopped.send(true);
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
        let _ = self.stopped.send(false);
    }
}

/// Resolves when the switch has this value; never, once the proxy that owns it is dropped.
async fn is(switch: &mut tokio::sync::watch::Receiver<bool>, value: bool) {
    if switch.wait_for(|now| *now == value).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// One link, until either side closes it.
async fn forward(
    inbound: tokio::net::TcpStream,
    target: String,
    armed: tokio::sync::watch::Receiver<Option<Vec<u8>>>,
    mut stalled: tokio::sync::watch::Receiver<bool>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(outbound) = tokio::net::TcpStream::connect(&target).await else {
        return;
    };
    let (mut client_read, client_write) = inbound.into_split();
    let (mut server_read, mut server_write) = outbound.into_split();
    let client_write = Mutex::new(client_write);
    let replies = async {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = server_read.read(&mut buf).await {
            if n == 0
                || client_write
                    .lock()
                    .await
                    .write_all(&buf[..n])
                    .await
                    .is_err()
            {
                return;
            }
        }
    };
    let commands = async {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = client_read.read(&mut buf).await {
            if n == 0 {
                return;
            }
            let hit = armed.borrow().as_ref().is_some_and(|needle| {
                buf[..n]
                    .windows(needle.len())
                    .any(|w| w == needle.as_slice())
            });
            if stalled.wait_for(|stalled| !*stalled).await.is_err() {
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
        }
    };
    tokio::select! {
        () = replies => {}
        () = commands => {}
    }
}
