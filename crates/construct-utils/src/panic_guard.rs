//! A panic in a gRPC handler answers `INTERNAL`, is logged and counted.
//!
//! Without this layer a panic already stays inside its request: tonic serves each HTTP/2 stream
//! in its own task, and `tests/handler_panic_isolation.rs` proves the connection — which Caddy
//! shares between many clients — keeps serving. What the client saw was wrong, though:
//!
//! - a unary call ended `CANCELLED` ("h2 protocol error"), which reads as "you gave up";
//! - a server stream (`MessageStream`) ended **cleanly**, as if the server had finished.
//!
//! A bug that looks like a normal end is the silent failure the rules forbid. Here both shapes
//! end with `grpc-status: 13`, the server logs the panic with its RPC path, and
//! `construct_grpc_handler_panics_total{phase}` counts it for the `GrpcHandlerPanicked` alert.
//! The default panic hook still prints the location to stderr.
//!
//! The label is the phase only. The path goes to the log: a label taken from the request would
//! let any caller mint new series.

use std::any::Any;
use std::future::{Future, poll_fn, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use http_body::{Body, Frame, SizeHint};
use once_cell::sync::Lazy;
use prometheus::{IntCounterVec, opts, register_int_counter_vec};
/// What tonic accepts as a body error.
type BoxError = Box<dyn std::error::Error + Send + Sync>;
use tower::{Layer, Service};

/// Panics caught in gRPC handlers. `phase`: `call` (before or while producing the response
/// head) or `stream` (while producing the body, e.g. a `MessageStream` frame).
pub static HANDLER_PANICS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        opts!(
            "construct_grpc_handler_panics_total",
            "gRPC handler panics, answered INTERNAL instead of a cancelled or silently ended call"
        ),
        &["phase"]
    )
    .expect("register construct_grpc_handler_panics_total")
});

const MESSAGE: &str = "internal error";

/// Outermost layer of [`crate::net::grpc_server`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PanicGuardLayer;

impl<S> Layer<S> for PanicGuardLayer {
    type Service = PanicGuard<S>;
    fn layer(&self, inner: S) -> PanicGuard<S> {
        PanicGuard { inner }
    }
}

#[derive(Clone, Debug)]
pub struct PanicGuard<S> {
    inner: S,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

impl<S, B, R> Service<http::Request<B>> for PanicGuard<S>
where
    S: Service<http::Request<B>, Response = http::Response<R>>,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    R: Body<Data = Bytes> + Send + 'static,
    R::Error: Into<BoxError>,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = BoxFuture<Result<Self::Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let path = request.uri().path().to_owned();
        let future = match catch_unwind(AssertUnwindSafe(|| self.inner.call(request))) {
            Ok(future) => future,
            Err(panic) => {
                report("call", &path, panic.as_ref());
                return Box::pin(ready(Ok(internal())));
            }
        };
        let mut future = Box::pin(future);
        Box::pin(poll_fn(move |cx| {
            match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
                Ok(Poll::Pending) => Poll::Pending,
                Ok(Poll::Ready(Ok(response))) => {
                    let path = path.clone();
                    Poll::Ready(Ok(response.map(|body| {
                        tonic::body::Body::new(GuardedBody {
                            inner: Box::pin(body),
                            path,
                            done: false,
                        })
                    })))
                }
                Ok(Poll::Ready(Err(error))) => Poll::Ready(Err(error)),
                Err(panic) => {
                    report("call", &path, panic.as_ref());
                    Poll::Ready(Ok(internal()))
                }
            }
        }))
    }
}

/// A trailers-only `INTERNAL` response.
fn internal() -> http::Response<tonic::body::Body> {
    tonic::Status::internal(MESSAGE).into_http()
}

/// The response body, with a panic while producing a frame turned into `INTERNAL` trailers.
struct GuardedBody<R> {
    inner: Pin<Box<R>>,
    path: String,
    done: bool,
}

impl<R> Body for GuardedBody<R>
where
    R: Body<Data = Bytes>,
    R::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        match catch_unwind(AssertUnwindSafe(|| this.inner.as_mut().poll_frame(cx))) {
            Ok(polled) => polled.map(|frame| frame.map(|result| result.map_err(Into::into))),
            Err(panic) => {
                // The inner body's state is unknown after a panic: it is never polled again.
                this.done = true;
                report("stream", &this.path, panic.as_ref());
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("13"));
                trailers.insert("grpc-message", HeaderValue::from_static(MESSAGE));
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.done {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}

fn report(phase: &'static str, path: &str, panic: &(dyn Any + Send)) {
    let message = panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload");
    HANDLER_PANICS_TOTAL.with_label_values(&[phase]).inc();
    tracing::error!(
        phase,
        path,
        panic = message,
        "gRPC handler panicked; answered INTERNAL"
    );
}
