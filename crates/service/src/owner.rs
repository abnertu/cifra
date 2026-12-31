//! The task that owns the keyring (ADR 0006).

use tokio::sync::{mpsc, oneshot};

use cifra_store::Unlocked;

use crate::control::{Ended, Gate};
use crate::error::Error;
use crate::keyring::{
    Act, Applied, Edit, ItemId, Keyring, NewItem, OpenFault, Proof, Refusal, StorageFault, Stored,
};

/// The number of calls that wait before a further one waits for its place.
const QUEUE: usize = 64;

type Job = Box<dyn FnOnce(&mut Owned) + Send>;

/// A change that the clients hear of.
pub enum Change {
    /// The label or the lock of a collection.
    Collection(String),
    /// A collection that is served again.
    Served(String),
    /// A collection that a fault stopped.
    Stopped(String),
    /// A new item.
    Created(ItemId),
    /// A part of an item.
    Changed(ItemId),
    /// The end of an item.
    Deleted(ItemId),
}

/// The keyring in the hands of its task. Each change goes through a method that announces it.
pub struct Owned {
    keyring: Box<dyn Keyring>,
    /// It has no limit, so the owner never waits for the bus.
    changes: mpsc::UnboundedSender<Change>,
    /// The number of times that a client asked for a lock.
    locks: u64,
}

impl Owned {
    /// The keyring, to read from it.
    pub fn keyring(&self) -> &dyn Keyring {
        &*self.keyring
    }

    /// Put another keyring in the place of this one.
    pub fn replace(&mut self, keyring: Box<dyn Keyring>) {
        let before = self.states();
        self.keyring = keyring;
        self.announce_states(&before);
    }

    /// The number of locks so far. An unlock compares it before and after its hash.
    pub fn locks(&self) -> u64 {
        self.locks
    }

    /// Lock a collection. Return whether it is locked now.
    pub fn lock(&mut self, collection: &str) -> Result<bool, Refusal> {
        let before = self.states();
        let result = self.keyring.lock(collection);
        // A stopped collection stays stopped, and an unlock that runs must not open it.
        if matches!(result, Ok(true) | Err(Refusal::Storage(_))) {
            self.locks = self.locks.saturating_add(1);
        }

        self.announce_states(&before);

        result
    }

    /// Lock each collection that has a password.
    pub fn lock_all(&mut self) {
        self.locks = self.locks.saturating_add(1);
        for collection in self.keyring.collections() {
            // Only a stopped collection refuses, and it holds no key.
            let _ = self.lock(&collection);
        }
    }

    /// Open the keyring with the result of a password hash.
    pub fn open(&mut self, hashed: Result<Unlocked, cifra_store::Error>) -> Result<(), OpenFault> {
        let before = self.states();
        let result = self.keyring.open(hashed);
        self.announce_states(&before);

        result
    }

    /// Take the password of the login, after its hash.
    pub fn take_password(
        &mut self,
        act: Act,
        proof: Result<Proof, cifra_store::Error>,
    ) -> Result<(), OpenFault> {
        let before = self.states();
        let result = self.keyring.take_password(act, proof);
        self.announce_states(&before);

        result
    }

    /// Each collection that is served, and whether it is locked.
    fn states(&self) -> Vec<(String, bool)> {
        self.keyring
            .collections()
            .into_iter()
            .filter_map(|name| {
                let locked = self.keyring.collection(&name).ok()?.locked;

                Some((name, locked))
            })
            .collect()
    }

    /// Announce what a lock or an unlock changed.
    fn announce_states(&self, before: &[(String, bool)]) {
        let after = self.states();
        let find = |states: &[(String, bool)], name: &str| {
            states
                .iter()
                .find(|(known, _)| known == name)
                .map(|(_, locked)| *locked)
        };
        for (name, _) in before {
            if find(&after, name).is_none() {
                self.announce(Change::Stopped(name.clone()));
            }
        }

        for (name, locked) in &after {
            match find(before, name) {
                None => self.announce(Change::Served(name.clone())),
                Some(old) if old != *locked => self.announce(Change::Collection(name.clone())),
                Some(_) => {}
            }
        }
    }

    /// Set the label of a collection.
    pub fn rename(&mut self, collection: &str, label: String) -> Result<(), Refusal> {
        let applied = self.keyring.rename(collection, label)?;

        self.finish(applied, |()| Change::Collection(collection.to_owned()))
    }

    /// Store an item, and return its place.
    pub fn store(
        &mut self,
        collection: &str,
        item: NewItem,
        replace: bool,
    ) -> Result<ItemId, Refusal> {
        let stored = self.keyring.store(collection, item, replace)?;
        let id = match &stored.value {
            Stored::Created(id) | Stored::Replaced(id) => id.clone(),
        };
        self.finish(stored, |stored| match stored {
            Stored::Created(id) => Change::Created(id),
            Stored::Replaced(id) => Change::Changed(id),
        })?;

        Ok(id)
    }

    /// Change one part of an item.
    pub fn edit(&mut self, id: ItemId, edit: Edit) -> Result<(), Refusal> {
        let applied = self.keyring.edit(&id, edit)?;

        self.finish(applied, |()| Change::Changed(id))
    }

    /// Remove an item.
    pub fn delete(&mut self, id: ItemId) -> Result<(), Refusal> {
        let applied = self.keyring.delete(&id)?;

        self.finish(applied, |()| Change::Deleted(id))
    }

    /// Announce a change that is in place. Its client gets no success when a power loss can take
    /// the change back.
    fn finish<T>(
        &self,
        applied: Applied<T>,
        change: impl FnOnce(T) -> Change,
    ) -> Result<(), Refusal> {
        self.announce(change(applied.value));

        if applied.durable {
            Ok(())
        } else {
            Err(Refusal::Storage(StorageFault::NotDurable))
        }
    }

    fn announce(&self, change: Change) {
        // The receiver ends only with the daemon, and then nobody listens.
        let _ = self.changes.send(change);
    }
}

/// The way to the task. Each clone reaches the same keyring.
#[derive(Clone)]
pub struct Owner(mpsc::Sender<Job>);

impl Owner {
    /// Make the task that owns a keyring. Returns the way to it, its future, the gate and the
    /// changes that it makes.
    ///
    /// The task waits for its keyring at the gate, and each call waits behind it.
    pub fn new() -> (
        Self,
        impl Future<Output = ()> + Send,
        Gate,
        mpsc::UnboundedReceiver<Change>,
    ) {
        let (jobs, mut queue) = mpsc::channel::<Job>(QUEUE);
        let (changes, heard) = mpsc::unbounded_channel();
        let (gate, opened) = oneshot::channel();
        let task = async move {
            let Ok(keyring) = opened.await else {
                return;
            };
            let mut owned = Owned {
                keyring,
                changes,
                locks: 0,
            };
            while let Some(job) = queue.recv().await {
                job(&mut owned);
            }
        };

        (Self(jobs), task, gate, heard)
    }

    /// Send one message to the owner, and wait for its answer.
    pub async fn send<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Owned) -> T + Send + 'static,
    ) -> Result<T, Ended> {
        let (reply, answer) = oneshot::channel();
        let job: Job = Box::new(move |owned| {
            // A client that left waits for no answer.
            let _ = reply.send(job(owned));
        });
        self.0.send(job).await.map_err(|_| Ended)?;

        answer.await.map_err(|_| Ended)
    }

    /// Send one message of a call of the bus, and wait for its answer.
    pub async fn ask<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Owned) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Error> {
        let result = self.send(job).await;

        Ok(result.map_err(|Ended| Error::fault("the keyring ended"))??)
    }
}
