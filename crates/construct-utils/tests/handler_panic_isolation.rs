//! A handler that panics fails its own request with `INTERNAL`, is counted, and costs nothing
//! else (vault task 384, stage 1).
//!
//! Caddy multiplexes many clients over a few HTTP/2 connections to a service. If a panic in one
//! handler took its connection down, every client on that connection would lose its call or its
//! MessageStream. In one process per node (`decisions/one-node-one-process.md`) it would take
//! every service's clients down with it. So the check is on the effect: after the panic, another
//! call answers **on the same connection** — the server counts connections it accepted, because
//! a tonic `Channel` reconnects on its own and would otherwise hide a dropped one.
//!
//! Two shapes: a unary handler, and a server stream that panics after its first message — the
//! shape of `MessageStream`, which every online device holds open. Before `PanicGuardLayer` the
//! first ended `CANCELLED` and the second ended cleanly, as if the server had finished: a bug
//! that looked like a normal end.

use std::convert::Infallible;
use std::future::{Future, Ready, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use construct_utils::net::grpc_server;
use construct_utils::panic_guard::HANDLER_PANICS_TOTAL;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::body::Body;
use tonic::server::{NamedService, ServerStreamingService, UnaryService};
use tonic::service::Routes;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status};
use tonic_prost::ProstCodec;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// `test.Probe`: `Ping` answers, `Boom` panics inside its handler future, the way a handler's
/// `unwrap()` or an out-of-bounds index would; `Drip` streams one message and then panics.
#[derive(Clone)]
struct Probe;

impl NamedService for Probe {
    const NAME: &'static str = "test.Probe";
}

struct Ping;
impl UnaryService<()> for Ping {
    type Response = ();
    type Future = Ready<Result<Response<()>, Status>>;
    fn call(&mut self, _: Request<()>) -> Self::Future {
        ready(Ok(Response::new(())))
    }
}

struct Boom;
impl UnaryService<()> for Boom {
    type Response = ();
    type Future = BoxFuture<Result<Response<()>, Status>>;
    fn call(&mut self, _: Request<()>) -> Self::Future {
        Box::pin(async { panic!("a handler bug") })
    }
}

/// One message, then a panic once that message has had time to leave: a stream that dies
/// mid-life, not one that never started.
struct Drip;
impl ServerStreamingService<()> for Drip {
    type Response = ();
    type ResponseStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<(), Status>> + Send>>;
    type Future = Ready<Result<Response<Self::ResponseStream>, Status>>;
    fn call(&mut self, _: Request<()>) -> Self::Future {
        let stream = DripStream {
            sent: false,
            pause: Box::pin(tokio::time::sleep(Duration::from_millis(100))),
        };
        ready(Ok(Response::new(Box::pin(stream) as Self::ResponseStream)))
    }
}

struct DripStream {
    sent: bool,
    pause: Pin<Box<tokio::time::Sleep>>,
}

impl tokio_stream::Stream for DripStream {
    type Item = Result<(), Status>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if !self.sent {
            self.sent = true;
            return Poll::Ready(Some(Ok(())));
        }
        match self.pause.as_mut().poll(cx) {
            Poll::Ready(()) => panic!("a bug while streaming"),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl tower::Service<http::Request<Body>> for Probe {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(ProstCodec::<(), ()>::default());
            Ok(match request.uri().path() {
                "/test.Probe/Boom" => grpc.unary(Boom, request).await,
                "/test.Probe/Drip" => grpc.server_streaming(Drip, request).await,
                _ => grpc.unary(Ping, request).await,
            })
        })
    }
}

/// The production server builder on a loopback port; returns its address and a count of the
/// connections it has accepted.
async fn serve() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let incoming = TcpListenerStream::new(listener).map(move |connection| {
        counter.fetch_add(1, Ordering::SeqCst);
        connection
    });
    tokio::spawn(async move {
        grpc_server(45, 20)
            .serve_with_incoming(Routes::new(Probe), incoming)
            .await
            .expect("serve");
    });
    (address, accepted)
}

async fn call(channel: &Channel, method: &'static str) -> Result<(), Status> {
    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready()
        .await
        .map_err(|e| Status::unavailable(e.to_string()))?;
    grpc.unary(
        Request::new(()),
        http::uri::PathAndQuery::from_static(method),
        ProstCodec::<(), ()>::default(),
    )
    .await
    .map(|_| ())
}

#[tokio::test]
async fn a_panicking_handler_fails_its_call_and_the_connection_keeps_serving() {
    let (address, accepted) = serve().await;
    let channel = Endpoint::from_shared(address)
        .unwrap()
        .connect()
        .await
        .expect("connect");

    call(&channel, "/test.Probe/Ping")
        .await
        .expect("ping before");
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "one connection so far");

    let counted = HANDLER_PANICS_TOTAL.with_label_values(&["call"]).get();
    let refused = tokio::time::timeout(Duration::from_secs(5), call(&channel, "/test.Probe/Boom"))
        .await
        .expect("the panicking call ends instead of hanging")
        .expect_err("a panicking handler cannot answer OK");
    assert_eq!(
        refused.code(),
        Code::Internal,
        "a server bug, not a cancelled call: {refused:?}"
    );
    assert_eq!(
        HANDLER_PANICS_TOTAL.with_label_values(&["call"]).get(),
        counted + 1,
        "the panic is counted"
    );

    tokio::time::timeout(Duration::from_secs(5), call(&channel, "/test.Probe/Ping"))
        .await
        .expect("ping after answers in time")
        .expect("ping after the panic");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the panic must not cost the connection: a reconnect means every client on it lost its call"
    );
}

#[tokio::test]
async fn a_stream_that_panics_ends_alone_and_the_connection_keeps_serving() {
    let (address, accepted) = serve().await;
    let channel = Endpoint::from_shared(address)
        .unwrap()
        .connect()
        .await
        .expect("connect");

    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready().await.expect("ready");
    let mut stream = grpc
        .server_streaming(
            Request::new(()),
            http::uri::PathAndQuery::from_static("/test.Probe/Drip"),
            ProstCodec::<(), ()>::default(),
        )
        .await
        .expect("the stream opens")
        .into_inner();
    stream
        .message()
        .await
        .expect("the first message arrives")
        .expect("one message before the panic");
    let counted = HANDLER_PANICS_TOTAL.with_label_values(&["stream"]).get();
    let ended = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("the panicking stream ends instead of hanging");
    match ended {
        Err(status) => assert_eq!(status.code(), Code::Internal, "{status:?}"),
        other => panic!("a stream killed by a bug must not end like a finished one: {other:?}"),
    }
    assert_eq!(
        HANDLER_PANICS_TOTAL.with_label_values(&["stream"]).get(),
        counted + 1,
        "the panic is counted"
    );

    tokio::time::timeout(Duration::from_secs(5), call(&channel, "/test.Probe/Ping"))
        .await
        .expect("ping after answers in time")
        .expect("ping after the stream panicked");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "a panicking stream must not cost the connection the other devices share"
    );
}

/// Unwinding is what keeps a panic inside its request. `panic = "abort"` in a profile, or
/// `-C panic=abort` in rustflags, would turn every caught panic above into a dead process —
/// every service of the node at once (`decisions/one-node-one-process.md`).
#[test]
fn the_build_keeps_panics_unwinding() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in ["Cargo.toml", ".cargo/config.toml", "ops/Dockerfile"] {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|e| panic!("{file} must exist for this check: {e}"));
        assert!(!text.trim().is_empty(), "{file} is empty");
        let squeezed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        for abort in ["panic=\"abort\"", "panic='abort'", "panic=abort"] {
            assert!(
                !squeezed.contains(abort),
                "{file} switches panics to abort: a handler bug would kill the whole process"
            );
        }
    }
}
