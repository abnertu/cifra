//! A new store that is made beside its place. `docs/durability.md` gives the reason of each step.
//!
//! An import has many items, and no reader may find a part of them. So the store gets its name only
//! when it is whole.

use std::path::{Path, PathBuf};

use rustix::io::Errno;

use crate::error::Error;
use crate::slots::{LOGIN, RESTS};
use crate::store::{Held, NewStore, Store, make_directory};

/// The end of the name of the directory in which the store is made.
const BESIDE: &str = "import";
/// The key files go first, so that no rest opens as a store.
const FILES: [&str; 3] = ["keys", "keys.copy", LOGIN];

/// A directory that takes a new store: it is missing, or it is empty and no daemon uses it.
pub struct Place {
    path: PathBuf,
    /// The lock of an empty directory. A daemon that runs on it would go on with that directory
    /// after the new one has its name.
    empty: Option<Held>,
}

impl Place {
    /// Look at the directory of the store, and take the lock of an empty one. This writes nothing.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty` for a directory with a file, `Error::InUse` while a daemon runs on an empty
    /// one, and `Error::Directory` as for each store.
    pub fn take(path: &Path) -> Result<Self, Error> {
        let empty = match Store::open(path) {
            Err(Error::Io { error, .. }) if error.kind() == std::io::ErrorKind::NotFound => None,
            store => Some(store?),
        };
        if let Some(store) = &empty {
            store.require_empty()?;
        }

        Ok(Self {
            path: path.to_owned(),
            empty: empty.map(Store::hold).transpose()?,
        })
    }

    /// Make the whole store in a directory beside this one, and give it this name in one step.
    ///
    /// # Errors
    ///
    /// No store is there after an error, with one exception: `Error::NotDurable` tells that a power
    /// loss can take the store away again.
    pub fn fill(self, new: NewStore) -> Result<(), Error> {
        let Some(name) = self.path.file_name().and_then(|name| name.to_str()) else {
            return Err(Error::Directory);
        };
        // A daemon that starts from here on finds a lock, and waits or ends.
        let _empty = if let Some(empty) = self.empty {
            empty
        } else {
            make_directory(&self.path)?;

            Store::open(&self.path)?.hold()?
        };
        let beside = self.path.with_file_name(format!("{name}.{BESIDE}"));
        make_directory(&beside)?;

        Store::open(&beside)?.hold()?.publish(new, name)
    }
}

impl Store {
    /// Refuse a directory with a file, also with one that a stopped creation left.
    fn require_empty(&self) -> Result<(), Error> {
        self.names()?.first().map_or(Ok(()), |name| {
            Err(Error::NotEmpty {
                file: name.escape_ascii().to_string(),
            })
        })
    }
}

impl Held {
    /// Write a whole store into this directory, and then give the directory the name `name` beside
    /// its own. The name can be that of an empty directory.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty` when this directory has a file that no stopped call left. `Error::NotDurable`
    /// when the store has its name, and a power loss can take it away. Each other error of a write
    /// leaves the name as it was.
    pub fn publish(self, new: NewStore, name: &str) -> Result<(), Error> {
        self.clear()?;
        self.fill_with(new)?;
        self.files
            .take_place(name)
            .map_err(Error::at("give the new store its name"))?;

        self.files
            .sync_parent()
            .map_err(|error| Error::NotDurable(error.into()))
    }

    /// Remove what a stopped call left. Nobody used these files, because they never had their place.
    fn clear(&self) -> Result<(), Error> {
        let is_known = |name: &[u8]| {
            let mut known = FILES.iter().chain(&RESTS);

            known.any(|known| known.as_bytes() == name)
        };
        if let Some(other) = self.names()?.iter().find(|name| !is_known(name)) {
            return Err(Error::NotEmpty {
                file: other.escape_ascii().to_string(),
            });
        }

        for name in FILES.iter().chain(&RESTS) {
            match self.files.unlink(name) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(error) => return Err(Error::at("remove the rest of an old import")(error)),
            }
        }

        Ok(())
    }
}
