//! The task that owns the keyring (ADR 0006).

use tokio::sync::{mpsc, oneshot};

use crate::error::Error;
use crate::keyring::{Edit, ItemId, Keyring, NewItem, Refusal, Stored};

/// The number of calls that wait before a further one waits for its place.
const QUEUE: usize = 64;

type Job = Box<dyn FnOnce(&mut Owned) + Send>;

/// A change that the clients hear of.
pub enum Change {
    /// The label or the lock of a collection.
    Collection(String),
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
}

impl Owned {
    /// The keyring, to read from it.
    pub fn keyring(&self) -> &dyn Keyring {
        &*self.keyring
    }

    /// Lock a collection. Return whether it is locked now.
    pub fn lock(&mut self, collection: &str) -> Result<bool, Refusal> {
        let before = self.keyring.collection(collection)?.locked;
        let after = self.keyring.lock(collection)?;
        if before != after {
            self.announce(Change::Collection(collection.to_owned()));
        }

        Ok(after)
    }

    /// Set the label of a collection.
    pub fn rename(&mut self, collection: &str, label: String) -> Result<(), Refusal> {
        self.keyring.rename(collection, label)?;
        self.announce(Change::Collection(collection.to_owned()));

        Ok(())
    }

    /// Store an item, and return its place.
    pub fn store(
        &mut self,
        collection: &str,
        item: NewItem,
        replace: bool,
    ) -> Result<ItemId, Refusal> {
        let (id, change) = match self.keyring.store(collection, item, replace)? {
            Stored::Created(id) => (id.clone(), Change::Created(id)),
            Stored::Replaced(id) => (id.clone(), Change::Changed(id)),
        };
        self.announce(change);

        Ok(id)
    }

    /// Change one part of an item.
    pub fn edit(&mut self, id: ItemId, edit: Edit) -> Result<(), Refusal> {
        self.keyring.edit(&id, edit)?;
        self.announce(Change::Changed(id));

        Ok(())
    }

    /// Remove an item.
    pub fn delete(&mut self, id: ItemId) -> Result<(), Refusal> {
        self.keyring.delete(&id)?;
        self.announce(Change::Deleted(id));

        Ok(())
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
    /// Give `keyring` to a task. Returns the way to it, its future and the changes that it makes.
    pub fn new(
        keyring: impl Keyring,
    ) -> (
        Self,
        impl Future<Output = ()> + Send,
        mpsc::UnboundedReceiver<Change>,
    ) {
        let (jobs, mut queue) = mpsc::channel::<Job>(QUEUE);
        let (changes, heard) = mpsc::unbounded_channel();
        let mut owned = Owned {
            keyring: Box::new(keyring),
            changes,
        };
        let task = async move {
            while let Some(job) = queue.recv().await {
                job(&mut owned);
            }
        };

        (Self(jobs), task, heard)
    }

    /// Send one message to the owner, and wait for its answer.
    pub async fn ask<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Owned) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Error> {
        let (reply, answer) = oneshot::channel();
        let job: Job = Box::new(move |owned| {
            // A client that left waits for no answer.
            let _ = reply.send(job(owned));
        });
        let ended = || Error::fault("the keyring ended");
        self.0.send(job).await.map_err(|_| ended())?;

        Ok(answer.await.map_err(|_| ended())??)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryKeyring;

    #[tokio::test]
    async fn a_panic_ends_the_task_and_answers_each_call() {
        let (owner, task, _changes) = Owner::new(MemoryKeyring::new());
        let task = tokio::spawn(task);

        let first = owner.ask(|_| -> Result<(), Refusal> { panic!("synthetic") });
        let second = owner.ask(|owned| Ok(owned.keyring().collections()));
        let (first, second) = tokio::join!(first, second);

        assert!(first.is_err());
        assert!(second.is_err());
        assert!(task.await.unwrap_err().is_panic());
    }
}
