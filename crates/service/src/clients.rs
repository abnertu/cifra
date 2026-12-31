//! What belongs to one client and ends with it: its sessions and its prompts.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cifra_transport::Transport;
use zbus::OwnedObjectPath;
use zbus::names::{OwnedUniqueName, UniqueName};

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
pub struct Clients {
    /// The sessions, each with its algorithm and its key.
    pub sessions: Table<Arc<Transport>>,
    /// The prompts. Each one waits until an unlock opens one of its objects.
    pub prompts: Table<Wait>,
}

/// What a prompt waits for.
#[derive(Clone)]
pub struct Wait {
    /// The objects that the client wants to open, with the paths that it sent.
    pub objects: Vec<OwnedObjectPath>,
    /// Whether the client called `Prompt`. Before that, it does not wait yet.
    pub is_asked: bool,
}

impl Default for Clients {
    fn default() -> Self {
        // A client can wait on the path of a prompt while the daemon starts again. A path of the new
        // daemon must not be the same.
        let start = RandomState::new().hash_one(0);

        Self {
            sessions: Table::new(String::new()),
            prompts: Table::new(format!("{start:016x}_")),
        }
    }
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
    /// The first part of each name.
    prefix: String,
    /// The number of entries that the table ever had. No name comes back.
    added: u64,
    /// The entries of each client, by their names.
    by_client: HashMap<String, HashMap<String, T>>,
}

impl<T> Table<T> {
    fn new(prefix: String) -> Self {
        Self(Mutex::new(Entries {
            prefix,
            added: 0,
            by_client: HashMap::new(),
        }))
    }
}

impl<T: Clone> Table<T> {
    /// Add an entry of `client`, and return its name. A client at its limit gets an error.
    pub fn add(&self, client: &UniqueName<'_>, value: T) -> Result<String, Error> {
        let mut entries = self.entries();
        let Entries {
            prefix,
            added,
            by_client,
        } = &mut *entries;
        let own = by_client.entry(client.to_string()).or_default();
        if own.len() >= LIMIT {
            return Err(Error::limit(
                "the client has too many open sessions or prompts",
            ));
        }

        *added += 1;
        let name = format!("{prefix}{added}");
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

    /// Change the entry with this name, when it belongs to `client`. Return whether it exists.
    pub fn change(&self, client: &UniqueName<'_>, name: &str, change: impl FnOnce(&mut T)) -> bool {
        let mut entries = self.entries();
        let entry = entries
            .by_client
            .get_mut(client.as_str())
            .and_then(|own| own.get_mut(name));

        entry.map(change).is_some()
    }

    /// Each entry, with its client and its name.
    pub fn all(&self) -> Vec<(OwnedUniqueName, String, T)> {
        let entries = self.entries();
        let of_client = entries.by_client.iter().filter_map(|(client, own)| {
            let client = OwnedUniqueName::try_from(client.as_str()).ok()?;

            Some((client, own))
        });

        of_client
            .flat_map(|(client, own)| {
                own.iter()
                    .map(move |(name, value)| (client.clone(), name.clone(), value.clone()))
            })
            .collect()
    }

    fn forget(&self, client: &UniqueName<'_>) {
        self.entries().by_client.remove(client.as_str());
    }

    /// No code panics while it holds the lock, so a poisoned table is whole.
    fn entries(&self) -> MutexGuard<'_, Entries<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
