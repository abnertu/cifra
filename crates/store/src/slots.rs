//! The passwords of an open key file: one more, or only the one that opened.
//!
//! A password hash runs beside the task that owns the files. So a [`KeyChange`] is made there,
//! and [`Held::change_keys`] compares the files before it writes. `docs/durability.md` holds the
//! rules.

use std::sync::Arc;

use cifra_crypto::Guarded;

use rustix::io::Errno;

use crate::error::Error;
use crate::store::{Candidate, KEY_FILES, KeyFileName, NewStore, Pair};
use crate::{Collection, CollectionFile, FileState, Held, KeyFile, Reason, Store, Unlocked};

/// The collection file of a new store.
const LOGIN: &str = "login.collection";
/// The files that a write leaves when it stops in the middle.
const RESTS: [&str; 3] = [".keys.new", ".keys.copy.new", ".login.collection.new"];

/// The next key file of an open store, from a thread that computed the password hash.
#[derive(Clone)]
pub struct KeyChange {
    from: Unlocked,
    /// The new file. `None` when the present one is right already.
    to: Option<KeyFile>,
    /// The slot that opened, as its place in the new file.
    slot: usize,
    is_addition: bool,
}

impl KeyChange {
    /// The key file before the change.
    #[must_use]
    pub fn unlocked(&self) -> &Unlocked {
        &self.from
    }

    /// Whether this brings a password to the store. Nobody proved yet that the bytes in use are
    /// the newest ones, so it writes over no refused `keys`.
    #[must_use]
    pub fn is_addition(&self) -> bool {
        self.is_addition
    }
}

impl Unlocked {
    /// The number of passwords that open the key file.
    #[must_use]
    pub fn slots(&self) -> usize {
        self.chosen.file.slots()
    }

    /// The same key file, with the slot that `password` opens as the one to keep.
    ///
    /// # Errors
    ///
    /// `Error::Refused` with `Reason::Password`, and `Error::Fault`.
    pub fn opened_by(mut self, password: &Guarded) -> Result<Self, Error> {
        let (master, slot) = self.with_name(self.chosen.file.unlock(password))?;
        self.master = Arc::new(master);
        self.slot = slot;

        Ok(self)
    }

    /// Keep only the slot that opened. Its password must be the one of the login, because each
    /// other one stops to open the store.
    ///
    /// # Errors
    ///
    /// `Error::Limit` for the last generation, and `Error::Fault`.
    pub fn keep_only(self) -> Result<KeyChange, Error> {
        let to = if self.chosen.file.slots() > 1 {
            Some(self.with_name(self.chosen.file.with_only_slot(&self.master, self.slot))?)
        } else {
            None
        };

        Ok(KeyChange {
            to,
            slot: 0,
            is_addition: false,
            from: self,
        })
    }

    /// Keep each slot, and only bring both names in order.
    #[must_use]
    pub fn keep_all(self) -> KeyChange {
        KeyChange {
            to: None,
            slot: self.slot,
            is_addition: false,
            from: self,
        }
    }

    /// Take the password of the login: keep only its slot, or add it when it opens none.
    ///
    /// The addition removes no slot. A later unlock from the disk proves the new one first. With
    /// `keep_all`, a password that opens a slot removes none either.
    ///
    /// # Errors
    ///
    /// Those of [`Unlocked::add_password`].
    pub fn log_in(self, password: &Guarded, keep_all: bool) -> Result<KeyChange, Error> {
        match self.clone().opened_by(password) {
            Ok(opened) if keep_all => Ok(opened.keep_all()),
            Ok(opened) => opened.keep_only(),
            Err(error) if error.is_password() => self.with_new_slot(password),
            Err(error) => Err(error),
        }
    }

    /// Add a slot for `password`, unless it opens one already. The new slot has the cost of the
    /// one that opened.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for another password length, `Error::Limit` for the last generation, and
    /// `Error::Fault`.
    pub fn add_password(self, password: &Guarded) -> Result<KeyChange, Error> {
        match self.clone().opened_by(password) {
            Ok(_) => Ok(KeyChange {
                to: None,
                slot: self.slot,
                is_addition: true,
                from: self,
            }),
            Err(error) if error.is_password() => self.with_new_slot(password),
            Err(error) => Err(error),
        }
    }

    fn with_new_slot(self, password: &Guarded) -> Result<KeyChange, Error> {
        let file = &self.chosen.file;
        let (to, slot) = self.with_name(file.with_password(&self.master, self.slot, password))?;

        Ok(KeyChange {
            to: Some(to),
            slot,
            is_addition: true,
            from: self,
        })
    }

    fn with_name<T>(&self, result: Result<T, crate::Failure>) -> Result<T, Error> {
        result.map_err(|failure| Error::of_file(self.chosen.name.as_str(), failure))
    }
}

impl Pair {
    /// Whether a reader would choose the file with these bytes.
    fn chooses(&self, bytes: &[u8]) -> bool {
        let chosen = match &self.keys {
            Candidate::Whole(_) | Candidate::Refused(Reason::Version) => &self.keys,
            _ => &self.copy,
        };

        matches!(chosen, Candidate::Whole(file) if file.bytes() == bytes)
    }

    /// Refuse to write over a file that can be better than `used`, or that nobody can judge.
    ///
    /// A crash leaves only an older `keys.copy`, because `keys` comes first.
    fn allow_repair(&self, used: &KeyFile) -> Result<(), Error> {
        self.allow_write()?;
        let is_foreign = match &self.copy {
            Candidate::Whole(file) if file.bytes() == used.bytes() => false,
            Candidate::Whole(file) => {
                file.store_id() != used.store_id() || file.generation() >= used.generation()
            }
            Candidate::Refused(reason) => *reason == Reason::Unreadable,
            Candidate::Missing => false,
        };

        if is_foreign {
            Err(Error::Occupied {
                file: "keys.copy".to_owned(),
            })
        } else {
            Ok(())
        }
    }
}

impl Store {
    /// Refuse a new store unless the directory is empty, or holds only what a creation leaves
    /// that stopped before its key file. Nothing is lost with these files, because no password was
    /// accepted.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty`, and a failed call of the system.
    pub fn allow_creation(&self) -> Result<(), Error> {
        let names = self.names()?;
        let is_rest = |name: &Vec<u8>| RESTS.iter().any(|rest| rest.as_bytes() == name);
        let mut others = names.iter().filter(|name| !is_rest(name));
        let is_free = match (others.next(), others.next()) {
            (None, _) => return Ok(()),
            (Some(name), None) if name == LOGIN.as_bytes() => self.is_untouched()?,
            _ => false,
        };
        if is_free {
            return Ok(());
        }

        // The rest of a creation is not the reason when there is another file.
        let mut others = names.iter().filter(|name| !is_rest(name));
        let first = others.clone().find(|name| *name != LOGIN.as_bytes());

        Err(Error::NotEmpty {
            file: first
                .or_else(|| others.next())
                .map(|name| name.escape_ascii().to_string())
                .unwrap_or_default(),
        })
    }

    /// Whether the collection file is the first one of a store, without an item.
    fn is_untouched(&self) -> Result<bool, Error> {
        let bytes = match self.read_collection("login") {
            Ok((_, bytes, _)) => bytes,
            Err(Error::Refused { .. } | Error::Missing { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };

        Ok(CollectionFile::parse(&bytes).is_ok_and(|file| {
            file.check_place("login", file.store_id()).is_ok()
                && file.generation() == 1
                && file.items() == 0
        }))
    }
}

impl Held {
    /// Write a new store, and open its key file.
    ///
    /// The second result is `Error::CopyStale` when only `keys` is safe. The store then opens.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty` unless [`Store::allow_creation`] agrees, and each error of a write.
    pub fn fill_new(&self, new: NewStore) -> Result<(Unlocked, Result<(), Error>), Error> {
        let master = Arc::clone(&new.master);
        let keys = new.keys.clone();
        let written = match self.fill_with(new) {
            Ok(()) => Ok(()),
            Err(error @ Error::CopyStale(_)) => Err(error),
            Err(error) => return Err(error),
        };
        let chosen = self.read_pair()?.choose()?;
        if chosen.file.bytes() != keys.bytes() {
            return Err(Error::Changed);
        }

        Ok((
            Unlocked {
                master,
                slot: 0,
                chosen,
            },
            written,
        ))
    }

    /// Remove what a creation left that stopped, so that a new one starts from nothing.
    pub(crate) fn clear_rest(&self) -> Result<(), Error> {
        self.allow_creation()?;

        match self.files.unlink(LOGIN) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(Error::at("remove the rest of an old write")(error)),
        }
    }

    /// Write the next key file of an open collection, and bring both names in order.
    ///
    /// Returns the key file that is in use after this. The collection knows it too, so a later
    /// write-back does not bring a removed slot back.
    ///
    /// # Errors
    ///
    /// Inside the result: `Error::Changed` when a reader would not choose the file that opened.
    /// `Error::Occupied` for a `keys.copy` that can be better or that the system cannot read,
    /// `Reason::Version` and `Error::KeysUnreadable`. An addition also refuses each other `keys`
    /// that is refused, with its reason. The files keep their bytes after these.
    /// `Error::CopyStale` when only `keys` is safe, and each other error of a write.
    pub fn change_keys(
        &self,
        collection: &mut Collection,
        change: KeyChange,
    ) -> (Unlocked, Result<(), Error>) {
        let KeyChange {
            from: mut unlocked,
            to,
            slot,
            is_addition,
        } = change;
        let result = self.try_change_keys(collection, &mut unlocked, to, slot, is_addition);

        (unlocked, result)
    }

    fn try_change_keys(
        &self,
        collection: &mut Collection,
        unlocked: &mut Unlocked,
        to: Option<KeyFile>,
        slot: usize,
        is_addition: bool,
    ) -> Result<(), Error> {
        self.require_place()?;
        // One request with a password runs at a time, and a lock stops it before this place. So
        // nothing should come here with an older key file. This check keeps a slot when it does.
        let is_known = collection
            .source_keys()
            .is_some_and(|keys| keys.bytes == unlocked.chosen.file.bytes());
        if !is_known {
            return Err(Error::Changed);
        }

        let mut pair = self.read_pair()?;
        if !pair.chooses(unlocked.chosen.file.bytes()) {
            // The disk lost a file that the memory has.
            self.write_back_keys(collection)?;
            pair = self.read_pair()?;
        }

        if is_addition && matches!(pair.keys, Candidate::Refused(_)) {
            // The memory has the bytes of a file that decayed since the unlock.
            self.write_back_keys(collection)?;
            pair = self.read_pair()?;
        }

        pair.allow_repair(&unlocked.chosen.file)?;
        if is_addition && let Candidate::Refused(reason) = pair.keys {
            // A password from a terminal can open an old copy beside a newer broken `keys`.
            return Err(Error::of_file(KeyFileName::Keys.as_str(), reason));
        }

        let is_new = to.is_some();
        let next = to.unwrap_or_else(|| unlocked.chosen.file.clone());
        let is_right = |file: &Candidate| matches!(file, Candidate::Whole(file) if file.bytes() == next.bytes());
        let right = [is_right(&pair.keys), is_right(&pair.copy)];
        // Only a name with the bytes in use has a stamp.
        let [keys, copy] = pair.stamps;
        let mut stamps = [keys.filter(|_| right[0]), copy.filter(|_| right[1])];
        let stale = |error| Error::CopyStale(Box::new(error));
        for (place, (name, is_right)) in KEY_FILES.into_iter().zip(right).enumerate() {
            if is_right {
                continue;
            }

            let replaced = match self.replace(name.as_str(), next.bytes()) {
                Ok(replaced) => replaced,
                // The old key file is in use on the disk and in memory.
                Err(error) if place == 0 => return Err(error),
                Err(error) => return Err(stale(error)),
            };
            if let Some(stamp) = stamps.get_mut(place) {
                *stamp = replaced.stamp;
            }

            // A reader chooses the new file from here on, also when its sync failed.
            unlocked.chosen.file = next.clone();
            unlocked.chosen.stamps = stamps;
            unlocked.slot = slot;
            collection.set_keys(next.bytes(), stamps);
            replaced
                .durable
                .map_err(|error| stale(Error::NotDurable(error)))?;
        }

        if !is_new && is_addition {
            // The write that brought this slot can have failed at its last sync.
            self.sync().map_err(Error::NotDurable)?;
        }

        unlocked.slot = slot;
        unlocked.chosen.other = FileState::Same;

        Ok(())
    }
}
