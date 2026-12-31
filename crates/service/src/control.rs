//! The way from the control socket to the keyring.

use std::sync::{Arc, Mutex, PoisonError};

use cifra_control::Code;
use cifra_store::{Error, Unlocked};
use tokio::sync::oneshot;

use crate::keyring::{Act, KeyState, Keyring, OpenFault, Proof, StoreReport};
use crate::owner::{Owned, Owner};

/// The way of the keyring to its task.
pub type Gate = oneshot::Sender<Box<dyn Keyring>>;

/// The keyring is gone, because its task ended.
#[derive(Clone, Copy, Debug)]
pub struct Ended;

/// The count of the locks at one moment. [`Control::open`] compares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locks(pub(crate) u64);

/// What the daemon asks of its keyring, beside the calls of the bus.
#[derive(Clone)]
pub struct Control {
    owner: Owner,
    gate: Arc<Mutex<Option<Gate>>>,
}

impl Control {
    pub(crate) fn new(owner: Owner, gate: Gate) -> Self {
        Self {
            owner,
            gate: Arc::new(Mutex::new(Some(gate))),
        }
    }

    /// Give the keyring to its task, which then answers the calls that wait. A later keyring
    /// takes the place of the first one.
    pub async fn set_keyring(&self, keyring: impl Keyring) {
        let keyring = Box::new(keyring);
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // Without its task, nobody needs a keyring, and the daemon ends.
        if let Some(gate) = gate {
            let _ = gate.send(keyring);
        } else {
            let _ = self.owner.send(|owned| owned.replace(keyring)).await;
        }
    }

    /// The count of the locks. Ask for it when a request with a password arrives.
    ///
    /// # Errors
    ///
    /// `Ended`.
    pub async fn locks(&self) -> Result<Locks, Ended> {
        self.owner.send(|owned| Locks(owned.locks())).await
    }

    /// Open the keyring with the key file that a password opened, or record why none opened.
    ///
    /// # Errors
    ///
    /// The code and the text for the client. `Code::Superseded` when a lock arrived after `seen`.
    pub async fn open(
        &self,
        hashed: Result<Unlocked, Error>,
        seen: Locks,
    ) -> Result<(), OpenFault> {
        self.unless_locked(seen, |owned| owned.open(hashed)).await
    }

    /// The state of the key file. Ask for it before the hash of a password of the login.
    ///
    /// # Errors
    ///
    /// `Ended`.
    pub async fn key_state(&self) -> Result<KeyState, Ended> {
        self.owner.send(|owned| owned.keyring().key_state()).await
    }

    /// Take the password of the login, after its hash.
    ///
    /// # Errors
    ///
    /// Those of [`Control::open`].
    pub async fn take_password(
        &self,
        act: Act,
        proof: Result<Proof, Error>,
        seen: Locks,
    ) -> Result<(), OpenFault> {
        self.unless_locked(seen, move |owned| owned.take_password(act, proof))
            .await
    }

    /// Refuse a password whose hash would run for nothing: a lock arrived after `seen`, or
    /// another program is in the place of the keyring.
    ///
    /// # Errors
    ///
    /// `Code::Superseded` after a lock, and otherwise the reason of the keyring.
    pub async fn require_use(&self, seen: Locks) -> Result<(), OpenFault> {
        self.unless_locked(seen, |owned| owned.keyring().require_store())
            .await
    }

    async fn unless_locked(
        &self,
        seen: Locks,
        act: impl FnOnce(&mut Owned) -> Result<(), OpenFault> + Send + 'static,
    ) -> Result<(), OpenFault> {
        self.owner
            .send(move |owned| {
                if owned.locks() == seen.0 {
                    act(owned)
                } else {
                    Err(OpenFault {
                        code: Code::Superseded,
                        text: "superseded: a lock arrived after the unlock began".to_owned(),
                    })
                }
            })
            .await
            .unwrap_or_else(|Ended| {
                Err(OpenFault {
                    code: Code::Fault,
                    text: "the keyring ended".to_owned(),
                })
            })
    }

    /// Lock each collection that has a password.
    ///
    /// # Errors
    ///
    /// `Ended`.
    pub async fn lock_all(&self) -> Result<(), Ended> {
        self.owner.send(Owned::lock_all).await
    }

    /// Lock each collection before the daemon ends, because the memory can hold the only good
    /// copy of a file. A keyring that never started has nothing to lock.
    pub async fn close(&self) {
        let is_waiting = self
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        if !is_waiting {
            // Without its task, the keyring is gone already.
            let _ = self.lock_all().await;
        }
    }

    /// The state of the store. `None` for a keyring without one.
    ///
    /// # Errors
    ///
    /// `Ended`.
    pub async fn report(&self) -> Result<Option<StoreReport>, Ended> {
        self.owner.send(|owned| owned.keyring().report()).await
    }

    /// The number of prompts that wait for an unlock.
    ///
    /// # Errors
    ///
    /// `Ended`.
    pub async fn waiting(&self) -> Result<usize, Ended> {
        self.owner.send(|owned| owned.waiting()).await
    }
}
