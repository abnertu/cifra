//! The task that owns the keyring (ADR 0006).

use std::io::{self, Write};
use std::sync::Arc;

use cifra_store::Unlocked;
use tokio::sync::{mpsc, oneshot};
use zbus::OwnedObjectPath;
use zbus::names::{OwnedUniqueName, UniqueName};

use crate::clients::Clients;
use crate::control::{Ended, Gate};
use crate::error::Error;
use crate::keyring::{
    Act, Applied, Attributes, Edit, ItemId, Keyring, NewItem, OpenFault, Proof, Refusal,
    StorageFault, Stored,
};
use crate::path;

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
    /// The labels and the attributes of these items after an unlock.
    Readable(Vec<ItemId>),
    /// The end of a prompt, with the objects that are open now. Without one, it is dismissed.
    Unlocked {
        client: OwnedUniqueName,
        prompt: String,
        opened: Vec<OwnedObjectPath>,
    },
}

/// The keyring in the hands of its task. Each change goes through a method that announces it.
pub struct Owned {
    keyring: Box<dyn Keyring>,
    /// It has no limit, so the owner never waits for the bus.
    changes: mpsc::UnboundedSender<Change>,
    /// The prompts of the clients.
    clients: Arc<Clients>,
    /// Whether the log has its line about a program that waits for this unlock.
    is_wait_told: bool,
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
    fn announce_states(&mut self, before: &[(String, bool)]) {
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
                None => {
                    self.announce(Change::Served(name.clone()));
                    // libsecret keeps a collection that went away, and reads it again at this signal.
                    self.announce(Change::Collection(name.clone()));
                }
                Some(old) if old != *locked => self.announce(Change::Collection(name.clone())),
                Some(_) => {}
            }
        }

        self.end_prompts();

        // libsecret has no other way to read the labels again: at a signal of the collection, it keeps
        // the items that it has. A client that waits goes first, because these signals take a while.
        for (name, _) in after.iter().filter(|(_, locked)| !locked) {
            if find(before, name) == Some(false) {
                continue;
            }

            self.is_wait_told = false;
            if let Ok(items) = self.keyring.search(name, &Attributes::new()) {
                let items = items.into_iter().map(|item| item.id).collect();
                self.announce(Change::Readable(items));
            }
        }
    }

    /// The collection at `object`, or the collection of the item there.
    pub fn collection_of(&self, object: &str) -> Result<String, Refusal> {
        path::parse_collection(self.keyring(), object).or_else(|_| {
            let id = path::parse_item(object)?;
            match self.keyring.item(&id) {
                // Nobody knows the items of a stopped collection, so a client waits for each.
                Ok(_) | Err(Refusal::Storage(_)) => Ok(id.collection),
                Err(refusal) => Err(refusal),
            }
        })
    }

    /// Whether the collection of `object` is locked.
    pub fn is_locked(&self, object: &str) -> Result<bool, Refusal> {
        let collection = self.collection_of(object)?;

        Ok(self.keyring.front(&collection)?.1)
    }

    /// Let a prompt of `client` wait, or end it when one of its objects is open. Return whether the
    /// prompt exists.
    pub fn wait_for_unlock(&mut self, client: &UniqueName<'_>, prompt: &str) -> bool {
        let clients = self.clients.clone();
        let exists = clients
            .prompts
            .change(client, prompt, |wait| wait.is_asked = true);
        self.end_prompts();
        if self.waiting() > 0 && !self.is_wait_told {
            self.is_wait_told = true;
            // `eprintln` would panic without a reader.
            let _ = writeln!(
                io::stderr(),
                "cifrad: a program waits for the keyring. Lock and unlock the screen, or run \
                 `cifra unlock`. When it still waits, run `cifra status`"
            );
        }

        exists
    }

    /// The number of prompts that wait.
    pub fn waiting(&self) -> usize {
        let prompts = self.clients.prompts.all();

        prompts.iter().filter(|(_, _, wait)| wait.is_asked).count()
    }

    /// End each prompt that waits and has an open object. A prompt without any object left ends as
    /// dismissed, because no unlock would end it.
    fn end_prompts(&mut self) {
        for (client, prompt, wait) in self.clients.prompts.all() {
            if !wait.is_asked {
                continue;
            }

            let mut is_waiting = false;
            let mut opened = Vec::new();
            for object in wait.objects {
                match self.is_locked(&object) {
                    Ok(false) => opened.push(object),
                    Err(Refusal::NoSuchObject) => {}
                    Ok(true) | Err(_) => is_waiting = true,
                }
            }

            if opened.is_empty() && is_waiting {
                continue;
            }

            // Without its entry, the client dismissed the prompt or left.
            if self.clients.prompts.remove(&client, &prompt).is_some() {
                self.announce(Change::Unlocked {
                    client,
                    prompt,
                    opened,
                });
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
    pub fn new(
        clients: Arc<Clients>,
    ) -> (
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
                clients,
                is_wait_told: false,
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
