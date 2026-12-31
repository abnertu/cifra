//! What belongs to one client and ends with it: its sessions and its prompts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use operculum_transport::Transport;
use zbus::names::{OwnedUniqueName, UniqueName};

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
    by_name: HashMap<String, (OwnedUniqueName, T)>,
}

impl<T> Default for Table<T> {
    fn default() -> Self {
        Self(Mutex::new(Entries {
            added: 0,
            by_name: HashMap::new(),
        }))
    }
}

impl<T: Clone> Table<T> {
    /// Add an entry of `client`, and return its name.
    pub fn add(&self, client: &UniqueName<'_>, value: T) -> String {
        let mut entries = self.entries();
        entries.added += 1;
        let name = entries.added.to_string();
        entries
            .by_name
            .insert(name.clone(), (client.to_owned().into(), value));

        name
    }

    /// The entry with this name, when it belongs to `client`.
    pub fn get(&self, client: &UniqueName<'_>, name: &str) -> Option<T> {
        let entries = self.entries();
        let (owner, value) = entries.by_name.get(name)?;

        (owner == client).then(|| value.clone())
    }

    /// Remove the entry with this name, when it belongs to `client`.
    pub fn remove(&self, client: &UniqueName<'_>, name: &str) -> Option<T> {
        let mut entries = self.entries();
        if entries.by_name.get(name)?.0 != *client {
            return None;
        }

        entries.by_name.remove(name).map(|(_, value)| value)
    }

    fn forget(&self, client: &UniqueName<'_>) {
        self.entries()
            .by_name
            .retain(|_, (owner, _)| owner != client);
    }

    /// No code panics while it holds the lock, so a poisoned table is whole.
    fn entries(&self) -> MutexGuard<'_, Entries<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
