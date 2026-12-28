use sqlx::{Pool, Postgres};

pub type DbPool = Pool<Postgres>;

mod account_keys;
mod blocks;
mod capabilities;
pub mod channel;
mod contact_links;
mod contact_requests;
mod devices;
mod invites;
pub mod mls;
#[cfg(test)]
mod test_db;
mod users;

pub use account_keys::*;
pub use blocks::*;
pub use capabilities::*;
pub use contact_links::*;
pub use contact_requests::*;
pub use devices::*;
pub use invites::*;
pub use users::*;
