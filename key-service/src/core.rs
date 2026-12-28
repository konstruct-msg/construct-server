// ============================================================================
// KeyService Core - Database Operations
// ============================================================================
//
// One module per section; the handlers in `main.rs` reach every item as
// `core::X` through the re-exports below. `keys` is the leaf: the key types,
// their size and signature checks. Every other module may import from it,
// and none imports from another section.
//
// Tests marked #[ignore] require a running PostgreSQL instance.
// Run all: cargo test --package key-service
// Run DB tests: cargo test --package key-service -- --ignored
// Run DB tests with real DB: DATABASE_URL=postgres://... cargo test --package key-service -- --ignored
// ============================================================================

mod account_key;
mod bundle;
mod cleanup;
mod hybrid_identity;
mod identity_key;
mod keys;
mod prekeys;
mod signed_prekey;
#[cfg(test)]
mod test_support;

pub use account_key::*;
pub use bundle::*;
pub use cleanup::*;
pub use hybrid_identity::*;
pub use identity_key::*;
pub use keys::*;
pub use prekeys::*;
pub use signed_prekey::*;
