// Sentinel: trust levels, send limits, device blocks, spam reports and admin
// ban/flag/clear. `core` holds the decisions and has no proto dependency;
// `grpc` is the embedded SentinelService transport over it.
//
// Lived in its own crate, `construct-sentinel-service`, until task 358: messaging
// was its only consumer, so it lives here.

pub(crate) mod core;
mod grpc;
#[cfg(test)]
mod moderation_tests;

pub use self::core::{SendPermission, SentinelCore};
pub use grpc::SentinelGrpcService;
