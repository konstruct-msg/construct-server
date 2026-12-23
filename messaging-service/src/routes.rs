//! Only positive directory answers live here. Redis holds an opaque version, never
//! the mapping between a key address, an account and its devices. A lost version
//! costs a database read. No negative answers or authorization decisions are cached.
use construct_db::DbPool;
use hashlink::LruCache;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

struct Entry {
    user: Uuid,
    version: String,
    devices: Vec<String>,
}

// A plain connection cannot reconnect to an older Redis snapshot behind
// our back. Replace it together with its entire local directory on any error.
#[derive(Default)]
pub(crate) struct Routes(Mutex<Arc<Directory>>);

struct Directory {
    socket: tokio::sync::OnceCell<Option<redis::aio::MultiplexedConnection>>,
    entries: Mutex<LruCache<String, Arc<Entry>>>,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            socket: Default::default(),
            // Count aliases against the same budget. Eviction only costs a read.
            entries: Mutex::new(LruCache::new(8192)),
        }
    }
}

impl Routes {
    fn directory(&self) -> Arc<Directory> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn discard(&self, failed: &Arc<Directory>) {
        let mut current = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if Arc::ptr_eq(&current, failed) {
            *current = Arc::default();
        }
    }

    async fn lookup(&self, key: &str) -> Option<Arc<Entry>> {
        let directory = self.directory();
        let entry = directory.entries.lock().ok()?.get(key)?.clone();
        let mut socket = directory.socket.get()?.clone()?;
        match redis::cmd("GET")
            .arg(construct_queue::route_version_key(&entry.user.to_string()))
            .query_async::<Option<String>>(&mut socket)
            .await
        {
            Ok(Some(current)) if current == entry.version => Some(entry),
            Ok(_) => None,
            Err(_) => {
                self.discard(&directory);
                None
            }
        }
    }

    async fn remember(
        &self,
        redis_url: &str,
        user: Uuid,
        alias: Option<String>,
        devices: &[String],
    ) {
        let directory = self.directory();
        let Some(socket) = directory
            .socket
            .get_or_init(|| async {
                construct_redis::connect::single_connection(redis_url)
                    .await
                    .ok()
            })
            .await
        else {
            self.discard(&directory);
            return;
        };
        let id = user.to_string();
        let proposed = Uuid::new_v4().to_string();
        // SET NX GET returns the existing version, or nil after installing
        // ours. Expiry bounds storage for inactive accounts, never freshness.
        let result = redis::cmd("SET")
            .arg(construct_queue::route_version_key(&id))
            .arg(&proposed)
            .arg("NX")
            .arg("GET")
            .arg("EX")
            .arg(construct_config::SECONDS_PER_DAY)
            .query_async::<Option<String>>(&mut socket.clone())
            .await;
        let Ok(existing) = result else {
            self.discard(&directory);
            return;
        };
        let entry = Arc::new(Entry {
            user,
            version: existing.unwrap_or(proposed),
            devices: devices.to_vec(),
        });
        if let Ok(mut cache) = directory.entries.lock() {
            cache.insert(id, entry.clone());
            if let Some(alias) = alias {
                cache.insert(alias, entry);
            }
        }
    }

    pub(crate) async fn account(&self, db: &DbPool, route: &str) -> anyhow::Result<Option<Uuid>> {
        if let Some(hit) = self.lookup(route).await {
            return Ok(Some(hit.user));
        }
        construct_db::get_user_id_by_route_id(db, route).await
    }

    pub(crate) async fn devices(
        &self,
        db: &DbPool,
        redis_url: &str,
        user: Uuid,
    ) -> anyhow::Result<Vec<String>> {
        let id = user.to_string();
        if let Some(hit) = self.lookup(&id).await {
            return Ok(hit.devices.clone());
        }
        // Never let an old snapshot refill a new version. Writers hold the
        // conflicting user lock across DEL and commit. A fill delayed after
        // releasing the lock can publish only the version it read under lock.
        let mut tx = db.begin().await?;
        let route = construct_db::lock_delivery_route(&mut tx, &user).await?;
        let devices = construct_db::get_active_device_ids(&mut *tx, &user).await?;
        if let Some(alias) = route
            && !devices.is_empty()
        {
            self.remember(redis_url, user, alias, &devices).await;
        }
        tx.commit().await?;
        Ok(devices)
    }
}
