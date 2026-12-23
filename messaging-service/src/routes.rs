//! Which account a delivery address names and which of its devices are active, remembered in this
//! process (vault: `decisions/membership-changes-are-announced-by-postgres.md`).
//!
//! Off unless `MSG_ROUTE_CACHE_ACCOUNTS` is set; every lookup is then one query. Rules, each with a
//! test:
//! - A miss costs what no cache costs: the same one query, no transaction, no Redis.
//! - Postgres announces every change of an account's devices or address in the transaction that
//!   makes it (migration 081). The announcement removes the account from here.
//! - Nothing is remembered and nothing is answered from memory while the announcements are not
//!   heard. Losing them empties the cache.
//! - A read that began before an announcement is not remembered: it may have seen the old rows.
//! - A send naming a device that is not in the remembered list reads the database. So a copy made
//!   for a device linked a moment ago does not depend on the announcement having arrived.
//! - Only accounts with an active device are remembered: unknown addresses must not fill it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use anyhow::Result;
use construct_db::DbPool;
use hashlink::LruCache;
use sqlx::postgres::PgListener;
use uuid::Uuid;

/// The channel migration 081 announces on. The payload is the account id.
const CHANNEL: &str = "delivery_route";
/// Pause before listening again after the connection was lost.
const RECONNECT_DELAY: Duration = Duration::from_millis(500);
/// A connection this long without an announcement is asked whether it is still there.
const QUIET: Duration = Duration::from_secs(5);
/// How long it may take to answer that, or to be opened.
const ANSWER: Duration = Duration::from_secs(2);

struct Account {
    /// The address it was looked up by, when it was looked up by one.
    key: Option<Arc<str>>,
    devices: Vec<String>,
}

/// What is remembered. Pure: no database, no tasks.
struct Known {
    capacity: usize,
    /// Whether announcements are being heard.
    heard: bool,
    /// Changes with every announcement and every loss of them.
    epoch: u64,
    accounts: LruCache<Uuid, Account>,
    /// Address → account, for the accounts in `accounts` that have one.
    keys: HashMap<Arc<str>, Uuid>,
}

impl Known {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            heard: false,
            epoch: 0,
            accounts: LruCache::new(capacity),
            keys: HashMap::new(),
        }
    }

    fn devices(&mut self, account: &Uuid, named: Option<&str>) -> Option<Vec<String>> {
        let known = &self.accounts.get(account)?.devices;
        named
            .is_none_or(|named| known.iter().any(|device| device == named))
            .then(|| known.clone())
    }

    fn by_key(&mut self, key: &str, named: Option<&str>) -> Option<(Uuid, Vec<String>)> {
        let account = *self.keys.get(key)?;
        Some((account, self.devices(&account, named)?))
    }

    /// Taken before a read; [`Known::remember`] needs it. `None` while announcements are not heard.
    fn begin(&self) -> Option<u64> {
        self.heard.then_some(self.epoch)
    }

    fn remember(
        &mut self,
        begun: Option<u64>,
        account: Uuid,
        key: Option<&str>,
        devices: &[String],
    ) {
        if begun.is_none() || begun != self.begin() || devices.is_empty() {
            return;
        }
        // A read by account id does not know the address; the one already known still holds.
        let key = key
            .map(Arc::from)
            .or_else(|| self.accounts.get(&account).and_then(|a| a.key.clone()));
        self.forget(&account);
        if self.accounts.len() >= self.capacity
            && let Some((_, Account { key: Some(key), .. })) = self.accounts.remove_lru()
        {
            self.keys.remove(&key);
        }
        if let Some(key) = &key {
            self.keys.insert(key.clone(), account);
        }
        let devices = devices.to_vec();
        self.accounts.insert(account, Account { key, devices });
    }

    fn forget(&mut self, account: &Uuid) {
        if let Some(Account { key: Some(key), .. }) = self.accounts.remove(account) {
            self.keys.remove(&key);
        }
    }

    fn announced(&mut self, payload: &str) {
        self.epoch += 1;
        match Uuid::parse_str(payload) {
            Ok(account) => self.forget(&account),
            Err(_) => self.clear(),
        }
    }

    fn hearing(&mut self, heard: bool) {
        self.epoch += 1;
        self.heard = heard;
        self.clear();
    }

    fn clear(&mut self) {
        self.accounts.clear();
        self.keys.clear();
    }
}

fn lock(known: &Mutex<Known>) -> MutexGuard<'_, Known> {
    known.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Cheap to clone; the listening task ends with the last clone.
#[derive(Clone)]
pub struct Routes {
    known: Option<Arc<Mutex<Known>>>,
}

impl Routes {
    /// `accounts` is how many to remember; 0 remembers none and opens no connection.
    pub fn start(database_url: &str, accounts: usize) -> Self {
        Self::start_with(database_url, accounts, QUIET)
    }

    pub(crate) fn start_with(database_url: &str, accounts: usize, quiet: Duration) -> Self {
        if accounts == 0 {
            return Self { known: None };
        }
        let known = Arc::new(Mutex::new(Known::new(accounts)));
        tokio::spawn(run(database_url.to_owned(), Arc::downgrade(&known), quiet));
        Self { known: Some(known) }
    }

    #[cfg(test)]
    pub(crate) fn heard(&self) -> bool {
        self.known.as_ref().is_some_and(|known| lock(known).heard)
    }

    /// The account a delivery address names and its active devices, newest first. `named` is the
    /// device the send names.
    pub(crate) async fn by_key(
        &self,
        pool: &DbPool,
        route_id: &str,
        named: Option<&str>,
    ) -> Result<Option<(Uuid, Vec<String>)>> {
        let begun = match self.look(|known| known.by_key(route_id, named)) {
            Ok(found) => return Ok(Some(found)),
            Err(begun) => begun,
        };
        let found = construct_db::get_route(pool, route_id).await?;
        if let Some((account, devices)) = &found {
            self.remember(begun, *account, Some(route_id), devices);
        }
        Ok(found)
    }

    /// The active devices of an account, newest first. `named` is the device the send names.
    pub(crate) async fn devices(
        &self,
        pool: &DbPool,
        account: &Uuid,
        named: Option<&str>,
    ) -> Result<Vec<String>> {
        let begun = match self.look(|known| known.devices(account, named)) {
            Ok(found) => return Ok(found),
            Err(begun) => begun,
        };
        let found = construct_db::get_active_device_ids(pool, account).await?;
        self.remember(begun, *account, None, &found);
        Ok(found)
    }

    /// What is remembered, or what [`Known::begin`] gave for the read that has to follow.
    fn look<T>(&self, find: impl FnOnce(&mut Known) -> Option<T>) -> Result<T, Option<u64>> {
        let answer = match &self.known {
            Some(known) => {
                let mut known = lock(known);
                find(&mut known).ok_or_else(|| known.begin())
            }
            None => Err(None),
        };
        let source = if answer.is_ok() { "memory" } else { "database" };
        construct_metrics::MSG_ROUTE_LOOKUP_TOTAL
            .with_label_values(&[source])
            .inc();
        answer
    }

    fn remember(&self, begun: Option<u64>, account: Uuid, key: Option<&str>, devices: &[String]) {
        if let Some(known) = &self.known {
            lock(known).remember(begun, account, key, devices);
        }
    }
}

async fn run(database_url: String, known: Weak<Mutex<Known>>, quiet: Duration) {
    while known.strong_count() > 0 {
        if let Err(e) = follow(&database_url, &known, quiet).await {
            tracing::warn!(error = %e, "Membership announcements are not heard — routes are read from the database");
        }
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

/// Empties the cache however [`follow`] ends, a panic included.
struct Hearing<'a>(&'a Weak<Mutex<Known>>);

impl<'a> Hearing<'a> {
    fn start(known: &'a Weak<Mutex<Known>>) -> Self {
        Self::set(known, true);
        Self(known)
    }

    fn set(known: &Weak<Mutex<Known>>, heard: bool) {
        if let Some(known) = known.upgrade() {
            lock(&known).hearing(heard);
        }
    }
}

impl Drop for Hearing<'_> {
    fn drop(&mut self) {
        Self::set(self.0, false);
    }
}

/// Listens until the connection is lost (an error) or the cache is gone (`Ok`).
async fn follow(
    database_url: &str,
    known: &Weak<Mutex<Known>>,
    quiet: Duration,
) -> Result<(), sqlx::Error> {
    let no_answer = |_| sqlx::Error::Io(std::io::ErrorKind::TimedOut.into());
    let mut listener = tokio::time::timeout(ANSWER, async {
        let mut listener = PgListener::connect(database_url).await?;
        // Reconnecting is for `run`, after the cache is emptied.
        listener.eager_reconnect(false);
        listener.listen(CHANNEL).await?;
        Ok::<_, sqlx::Error>(listener)
    })
    .await
    .map_err(no_answer)??;

    let _hearing = Hearing::start(known);
    loop {
        match tokio::time::timeout(quiet, listener.try_recv()).await {
            Ok(Ok(Some(announcement))) => match known.upgrade() {
                Some(known) => lock(&known).announced(announcement.payload()),
                None => return Ok(()),
            },
            Ok(Ok(None)) => return Err(sqlx::Error::Io(std::io::ErrorKind::UnexpectedEof.into())),
            Ok(Err(e)) => return Err(e),
            // A connection cut without a word looks like a quiet one.
            Err(_) if known.strong_count() == 0 => return Ok(()),
            Err(_) => {
                tokio::time::timeout(ANSWER, sqlx::query("SELECT 1").execute(&mut listener))
                    .await
                    .map_err(no_answer)??;
            }
        }
    }
}

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;
