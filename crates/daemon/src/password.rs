//! The password hashes of the control socket. Each one takes a part of a second and much memory,
//! so it runs on its own thread, and the task of the keyring checks the files again after it.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use cifra_crypto::{Cost, Guarded};
use cifra_service::keyring::{Act, KeyState, Proof};
use cifra_store::{Error, NewStore, Store};

/// The passwords of one request.
pub struct Passwords {
    pub act: Act,
    /// The last password that opened the keyring, for a repair.
    pub old: Option<Guarded>,
    /// The password of the login.
    pub login: Guarded,
}

impl Passwords {
    /// Compute the hashes. An open keyring counts as it is in memory, and a locked one as it is
    /// at the path. With `keep_all`, a password that opens a slot removes no other one.
    pub fn prove(&self, state: KeyState, store: &Path, keep_all: bool) -> Result<Proof, Error> {
        let has_no_store = matches!(state, KeyState::NoStore);
        let known = match state {
            KeyState::Open(unlocked) => Some(unlocked),
            _ => None,
        };
        let change = match (&self.old, known) {
            (Some(old), Some(known)) => known.opened_by(old)?.add_password(&self.login)?,
            (Some(old), None) => Store::open(store)?.unlock(old)?.add_password(&self.login)?,
            (None, Some(known)) if self.act == Act::Add => known.add_password(&self.login)?,
            (None, Some(known)) => known.log_in(&self.login, keep_all)?,
            (None, None) => {
                let store = Store::open(store)?;
                match store.allow_creation() {
                    Ok(()) => {
                        let new = NewStore::make(&self.login, Cost::DEFAULT, now())?;

                        return Ok(Proof::NewStore(new));
                    }
                    // Without a file of a store, the foreign file is the reason.
                    Err(error @ Error::NotEmpty { .. }) if has_no_store => return Err(error),
                    Err(Error::NotEmpty { .. }) => {}
                    Err(error) => return Err(error),
                }

                let opened = store.unlock(&self.login)?;
                if keep_all {
                    opened.keep_all()
                } else {
                    opened.keep_only()?
                }
            }
        };

        Ok(Proof::Change(change))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}
