//! What belongs to one client and ends with it: its sessions and its prompts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use operculum_transport::Transport;
use zbus::names::UniqueName;

use crate::error::Error;

/// The number of entries that one client can have in one table.
///
/// `secret-tool`, Git and Chromium open one session. A script with `secretstorage` opens one
/// for each item that it reads from a search, and closes none. So the limit is above the
/// number of items in a large keyring. This many entries take about 1 MiB.
const LIMIT: usize = 4096;

/// The open sessions and prompts of all clients.
///
/// A client is the unique name that the bus put into its message. It needs no
/// registration, so its first call is like each other call (ADR 0006).
#[derive(Default)]
pub struct Clients {
    /// The sessions, each with its algorithm and its key.
    pub sessions: Table<Arc<Transport>>,
    /// The prompts. Each one asks to open collections, and nothing can grant that yet.
    pub prompts: Table<()>,
}

impl Clients {
    /// Forget all that belongs to `client`, because it left the bus.
    pub fn forget(&self, client: &UniqueName<'_>) {
        self.sessions.forget(client);
        self.prompts.forget(client);
    }
}

/// Entries that only their client can reach.
pub struct Table<T>(Mutex<Entries<T>>);

struct Entries<T> {
    /// The number of entries that the table ever had. No name comes back.
    added: u64,
    /// The entries of each client, by their names.
    by_client: HashMap<String, HashMap<String, T>>,
}

impl<T> Default for Table<T> {
    fn default() -> Self {
        Self(Mutex::new(Entries {
            added: 0,
            by_client: HashMap::new(),
        }))
    }
}

impl<T: Clone> Table<T> {
    /// Add an entry of `client`, and return its name. A client at its limit gets an error.
    pub fn add(&self, client: &UniqueName<'_>, value: T) -> Result<String, Error> {
        let mut entries = self.entries();
        let Entries { added, by_client } = &mut *entries;
        let own = by_client.entry(client.to_string()).or_default();
        if own.len() >= LIMIT {
            return Err(Error::limit(
                "the client has too many open sessions or prompts",
            ));
        }

        *added += 1;
        let name = added.to_string();
        own.insert(name.clone(), value);

        Ok(name)
    }

    /// The entry with this name, when it belongs to `client`.
    pub fn get(&self, client: &UniqueName<'_>, name: &str) -> Option<T> {
        self.entries()
            .by_client
            .get(client.as_str())?
            .get(name)
            .cloned()
    }

    /// Remove the entry with this name, when it belongs to `client`.
    pub fn remove(&self, client: &UniqueName<'_>, name: &str) -> Option<T> {
        self.entries()
            .by_client
            .get_mut(client.as_str())?
            .remove(name)
    }

    fn forget(&self, client: &UniqueName<'_>) {
        self.entries().by_client.remove(client.as_str());
    }

    /// No code panics while it holds the lock, so a poisoned table is whole.
    fn entries(&self) -> MutexGuard<'_, Entries<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
