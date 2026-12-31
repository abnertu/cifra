//! The directory of a store: which file to read, and how to replace one in one step.

use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use cifra_crypto::{Cost, Guarded, MasterKey};
use rustix::io::Errno;

use crate::error::Error;
use crate::vfs::{Found, RealFs, Vfs};
use crate::{
    Collection, CollectionFile, KeyFile, Reason, collection_file, envelope, key_file, limits,
};

const LOCK: &str = "lock";
const SUFFIX: &str = ".collection";

/// One of the two key files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFileName {
    /// `keys`, which a reader prefers.
    Keys,
    /// `keys.copy`, for a `keys` that is missing or broken.
    Copy,
}

impl KeyFileName {
    /// The name of the file.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keys => "keys",
            Self::Copy => "keys.copy",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Keys => Self::Copy,
            Self::Copy => Self::Keys,
        }
    }
}

/// What a check found in one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    /// The file passed each check that ran.
    Whole {
        /// The count of the writes.
        generation: u64,
        /// The slots of a key file or the items of a collection.
        count: usize,
    },
    /// The key file that was not used has the bytes of the other one.
    Same,
    /// The key file that was not used is whole and has other bytes.
    Differs,
    /// No such key file.
    Missing,
    /// The file breaks a rule of the format.
    Refused(Reason),
}

impl FileState {
    /// Whether the file needs no attention.
    #[must_use]
    pub fn is_good(self) -> bool {
        matches!(self, Self::Whole { .. } | Self::Same)
    }
}

/// A file of the store and its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The name, with each unusual character escaped.
    pub file: String,
    /// What the check found.
    pub state: FileState,
}

/// One key file as it is on the disk.
enum Candidate {
    Whole(KeyFile),
    Refused(Reason),
    Missing,
}

impl Candidate {
    /// The state beside a `used` file.
    fn beside(&self, used: &KeyFile) -> FileState {
        match self {
            Self::Whole(file) if file.bytes() == used.bytes() => FileState::Same,
            Self::Whole(_) => FileState::Differs,
            Self::Refused(reason) => FileState::Refused(*reason),
            Self::Missing => FileState::Missing,
        }
    }
}

/// The key file that a reader uses, and the state of the other one.
struct Chosen {
    file: KeyFile,
    name: KeyFileName,
    other: FileState,
}

/// Both key files as they are on the disk.
struct Pair {
    keys: Candidate,
    copy: Candidate,
}

impl Pair {
    /// Choose the file to use.
    ///
    /// The copy is for a `keys` that is missing or broken. It never stands in for a `keys` of a
    /// later version, and no caller tries it after a wrong password: an old copy would open
    /// with a removed password.
    fn choose(self) -> Result<Chosen, Error> {
        let (name, file, other) = match (self.keys, self.copy) {
            (Candidate::Whole(file), copy) => (KeyFileName::Keys, file, copy),
            (Candidate::Refused(Reason::Version), _) => {
                return Err(Error::of_file("keys", Reason::Version));
            }
            (keys, Candidate::Whole(file)) => (KeyFileName::Copy, file, keys),
            (Candidate::Refused(reason), _) => return Err(Error::of_file("keys", reason)),
            (Candidate::Missing, _) => return Err(Error::NoKeyFile),
        };
        let other = other.beside(&file);

        Ok(Chosen { file, name, other })
    }

    /// Refuse a change while one of the files is of a later version, or while `keys` is
    /// unreadable. The change would write over it.
    fn allow_write(&self) -> Result<(), Error> {
        // The error can pass, and the file can be newer than the copy in use.
        if matches!(self.keys, Candidate::Refused(Reason::Unreadable)) {
            return Err(Error::KeysUnreadable);
        }

        for (name, file) in [("keys", &self.keys), ("keys.copy", &self.copy)] {
            if matches!(file, Candidate::Refused(Reason::Version)) {
                return Err(Error::of_file(name, Reason::Version));
            }
        }

        Ok(())
    }
}

/// The open key file.
pub struct Unlocked {
    master: MasterKey,
    slot: usize,
    chosen: Chosen,
}

impl Unlocked {
    /// The key of the store.
    #[must_use]
    pub fn master(&self) -> &MasterKey {
        &self.master
    }

    /// The key file that opened.
    #[must_use]
    pub fn used(&self) -> KeyFileName {
        self.chosen.name
    }

    /// The state of the other key file.
    #[must_use]
    pub fn other(&self) -> FileState {
        self.chosen.other
    }
}

/// The first files of a store.
struct NewStore {
    keys: KeyFile,
    login: Collection,
}

impl NewStore {
    fn make(password: &Guarded, cost: Cost, time: u64) -> Result<Self, Error> {
        let (keys, master) =
            KeyFile::create(password, cost).map_err(|failure| Error::of_file("keys", failure))?;
        let login = Collection::create("login", "Login", keys.store_id(), &master, time)
            .map_err(|failure| Error::of_file("login.collection", failure))?;

        Ok(Self { keys, login })
    }
}

/// The directory of a store.
pub struct Store {
    files: Box<dyn Vfs>,
}

impl Store {
    /// Make a store with one password and the empty collection `login`.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty` and `Error::Directory` for a directory that cannot take a store. This
    /// leaves it as it was. Each error of a write.
    pub fn create(path: &Path, password: &Guarded, cost: Cost, time: u64) -> Result<Self, Error> {
        // The hash comes first. A system without the memory for it then keeps no directory.
        let new = NewStore::make(password, cost, time)?;
        make_directory(path)?;
        let store = Self::open(path)?;
        store.fill_with(new)?;

        Ok(store)
    }

    /// Make a store in this directory, as [`Store::create`] does.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty`, and each error of a write.
    pub fn fill(&self, password: &Guarded, cost: Cost, time: u64) -> Result<(), Error> {
        self.fill_with(NewStore::make(password, cost, time)?)
    }

    fn fill_with(&self, NewStore { keys, mut login }: NewStore) -> Result<(), Error> {
        // The first look keeps the lock file out of a directory that has other files. The
        // second one sees what another `init` did before this one had the lock.
        self.require_empty()?;
        let _lock = self.lock()?;
        self.require_empty()?;

        self.write_collection_locked(&mut login)?;

        self.write_keys(&keys)
    }

    /// Open the directory of a store. This reads no file.
    ///
    /// # Errors
    ///
    /// `Error::Directory` for a link, another owner, or a mode with a bit for others.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Ok(Self::on(RealFs::open(path)?))
    }

    /// Use another directory than one on the disk, such as the model of the tests.
    #[must_use]
    pub fn on(files: impl Vfs + 'static) -> Self {
        Self {
            files: Box::new(files),
        }
    }

    /// Run the checks without a key on each file: first both key files, then the collections in
    /// the order of their names.
    ///
    /// # Errors
    ///
    /// Only a failed call of the system. A refused file is in its report.
    pub fn check(&self) -> Result<Vec<Report>, Error> {
        let pair = self.read_pair()?;
        let states = |keys: FileState, copy: FileState| {
            [(KeyFileName::Keys, keys), (KeyFileName::Copy, copy)].map(|(name, state)| Report {
                file: name.as_str().to_owned(),
                state,
            })
        };
        let alone = |file: &Candidate| match file {
            Candidate::Whole(file) => whole(file),
            Candidate::Refused(reason) => FileState::Refused(*reason),
            Candidate::Missing => FileState::Missing,
        };
        let unused = states(alone(&pair.keys), alone(&pair.copy));
        let (mut reports, store_id) = match pair.choose() {
            Ok(chosen) => (chosen.reports().into(), Some(*chosen.file.store_id())),
            Err(_) => (Vec::from(unused), None),
        };
        reports.extend(self.check_collections(|name, bytes| {
            let file = CollectionFile::parse(bytes)?;
            // Without a key file, nothing tells the ID of the store.
            let store_id = store_id.as_ref().unwrap_or(file.store_id());
            file.check_place(name, store_id)?;

            Ok(FileState::Whole {
                generation: file.generation(),
                count: file.items(),
            })
        })?);

        Ok(reports)
    }

    /// Check each file as [`Store::check`] does, and open each part of each item.
    ///
    /// # Errors
    ///
    /// A failed call of the system, or `Error::Fault`. A refused file is in its report.
    pub fn check_all(&self, unlocked: &Unlocked) -> Result<Vec<Report>, Error> {
        let mut reports = Vec::from(unlocked.chosen.reports());
        reports.extend(self.check_collections(|name, bytes| {
            let store_id = unlocked.chosen.file.store_id();
            let collection =
                CollectionFile::parse(bytes)?.open(name, store_id, &unlocked.master)?;
            collection.check_all()?;

            Ok(FileState::Whole {
                generation: collection.generation(),
                count: collection.items().len(),
            })
        })?);

        Ok(reports)
    }

    /// Open the key file with a password.
    ///
    /// This computes one password hash for each slot until one opens.
    ///
    /// # Errors
    ///
    /// `Error::Refused` with `Reason::Password` when no slot opens, or with the reason of a
    /// broken key file. `Error::Fault` says nothing about the password.
    pub fn unlock(&self, password: &Guarded) -> Result<Unlocked, Error> {
        let chosen = self.read_pair()?.choose()?;
        let (master, slot) = chosen
            .file
            .unlock(password)
            .map_err(|failure| Error::of_file(chosen.name.as_str(), failure))?;

        Ok(Unlocked {
            master,
            slot,
            chosen,
        })
    }

    /// Write the key file that opened over the other one, unless both are equal already.
    /// Returns the name of the file that it wrote.
    ///
    /// # Errors
    ///
    /// `Error::InUse` when the key file is not the one that was unlocked. An old state would
    /// otherwise come back. `Reason::Version` while one of the files is of a later version, and
    /// `Error::KeysUnreadable`. `Error::NotDurable` when the last sync fails.
    pub fn repair(&self, unlocked: &Unlocked) -> Result<Option<KeyFileName>, Error> {
        let _lock = self.lock()?;
        if self.read_unchanged(unlocked)? == FileState::Same {
            // The write that made them equal can have failed at its last sync.
            self.sync()?;

            return Ok(None);
        }

        let other = unlocked.chosen.name.other();
        self.replace(other.as_str(), unlocked.chosen.file.bytes())?;

        Ok(Some(other))
    }

    /// Replace the slot that `old` opens with one for `new`, and keep each other slot.
    ///
    /// # Errors
    ///
    /// Those of [`Store::unlock`] and [`Store::replace_password`].
    pub fn change_password(
        &self,
        old: &Guarded,
        new: &Guarded,
        cost: Cost,
    ) -> Result<FileState, Error> {
        self.replace_password(&self.unlock(old)?, new, cost)
    }

    /// Replace the slot that opened with one for `new`. Returns the state of the new key file.
    ///
    /// # Errors
    ///
    /// `Error::InUse` when the key file is not the one that was unlocked. `Reason::Version`
    /// while one of the key files is of a later version, and `Error::KeysUnreadable`.
    /// `Error::CopyStale` when only `keys` is safe, and each other error of a write.
    pub fn replace_password(
        &self,
        unlocked: &Unlocked,
        new: &Guarded,
        cost: Cost,
    ) -> Result<FileState, Error> {
        let keys = unlocked
            .chosen
            .file
            .with_slot_replaced(&unlocked.master, unlocked.slot, new, cost)
            .map_err(|failure| Error::of_file(unlocked.chosen.name.as_str(), failure))?;
        let _lock = self.lock()?;
        self.read_unchanged(unlocked)?;
        self.write_keys(&keys)?;

        Ok(whole(&keys))
    }

    /// Open a collection. This opens no secret.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a name that no collection can have, `Error::Refused`, and
    /// `Error::Io` for a missing file.
    pub fn collection(&self, name: &str, unlocked: &Unlocked) -> Result<Collection, Error> {
        // Another name could lead out of the directory.
        if !collection_file::is_name(name) {
            return Err(Error::Invalid("no collection can have this name"));
        }

        let file = format!("{name}{SUFFIX}");
        let bytes = self
            .read(&file, collection_file::MAGIC, limits::COLLECTION_FILE)?
            .ok_or_else(|| Error::at("open the collection")(Errno::NOENT))?;

        bytes
            .map_err(Into::into)
            .and_then(|bytes| {
                let store_id = unlocked.chosen.file.store_id();

                CollectionFile::parse(&bytes)?.open(name, store_id, &unlocked.master)
            })
            .map_err(|failure| Error::of_file(&file, failure))
    }

    /// Write a collection. Its generation grows by 1.
    ///
    /// # Errors
    ///
    /// `Error::InUse` when the file is not the one that the collection came from. Each
    /// error of a write.
    pub fn write_collection(&self, collection: &mut Collection) -> Result<(), Error> {
        let _lock = self.lock()?;

        self.write_collection_locked(collection)
    }

    fn write_collection_locked(&self, collection: &mut Collection) -> Result<(), Error> {
        let file = format!("{}{SUFFIX}", collection.name());
        let bytes = collection
            .encode()
            .map_err(|failure| Error::of_file(&file, failure))?;
        let current = self.read(&file, collection_file::MAGIC, limits::COLLECTION_FILE)?;
        let current = current
            .map(|bytes| Ok(CollectionFile::parse(&bytes?)?.checksum()))
            .transpose()
            .map_err(|reason: Reason| Error::of_file(&file, reason))?;
        // The generation is not enough: two writers that start from one file reach the same one.
        if current != collection.source() {
            return Err(Error::InUse);
        }

        // Two files with one ID would share their keys.
        if current.is_none() && self.file_ids()?.contains(&collection.file_id()) {
            return Err(Error::Invalid("another collection has the same file ID"));
        }

        let written = self.replace(&file, &bytes);
        // The file is in place also when its directory is not durable.
        if matches!(written, Ok(()) | Err(Error::NotDurable(_))) {
            collection.set_written(&bytes);
        }

        written
    }

    /// The file ID of each collection that a reader accepts.
    fn file_ids(&self) -> Result<Vec<u64>, Error> {
        let mut ids = Vec::new();
        self.check_collections(|_, bytes| {
            ids.push(CollectionFile::parse(bytes)?.file_id());

            Ok(FileState::Same)
        })?;

        Ok(ids)
    }

    /// Give the name and the bytes of each collection file to `check`.
    fn check_collections(
        &self,
        mut check: impl FnMut(&str, &[u8]) -> Result<FileState, crate::Failure>,
    ) -> Result<Vec<Report>, Error> {
        let mut names = self.names()?;
        names.retain(|name| name.ends_with(SUFFIX.as_bytes()));
        names.sort_unstable();
        let mut reports = Vec::new();
        for name in names {
            // The name in the file has only letters, digits and underscores. So each other name
            // is that of no collection, and a terminal must not get it as it is.
            let Some((file, stem)) = str::from_utf8(&name).ok().and_then(|file| {
                let stem = file.strip_suffix(SUFFIX)?;

                collection_file::is_name(stem).then_some((file, stem))
            }) else {
                reports.push(Report {
                    file: name.escape_ascii().to_string(),
                    state: FileState::Refused(Reason::Foreign),
                });

                continue;
            };
            // A file that went since the list was made is no fault.
            let Some(bytes) = self.read(file, collection_file::MAGIC, limits::COLLECTION_FILE)?
            else {
                continue;
            };
            let state = match bytes
                .map_err(Into::into)
                .and_then(|bytes| check(stem, &bytes))
            {
                Ok(state) => state,
                Err(crate::Failure::Refused(reason)) => FileState::Refused(reason),
                Err(failure) => return Err(Error::of_file(file, failure)),
            };
            reports.push(Report {
                file: file.to_owned(),
                state,
            });
        }

        Ok(reports)
    }

    fn names(&self) -> Result<Vec<Vec<u8>>, Error> {
        self.files
            .list()
            .map_err(Error::at("list the data directory"))
    }

    fn require_empty(&self) -> Result<(), Error> {
        if self.names()?.iter().all(|name| name == LOCK.as_bytes()) {
            Ok(())
        } else {
            Err(Error::NotEmpty)
        }
    }

    fn read_pair(&self) -> Result<Pair, Error> {
        let read = |name: KeyFileName| {
            let bytes = self.read(name.as_str(), key_file::MAGIC, limits::KEY_FILE)?;

            Ok(
                match bytes.map(|bytes| bytes.and_then(|bytes| KeyFile::parse(&bytes))) {
                    Some(Ok(file)) => Candidate::Whole(file),
                    Some(Err(reason)) => Candidate::Refused(reason),
                    None => Candidate::Missing,
                },
            )
        };

        Ok(Pair {
            keys: read(KeyFileName::Keys)?,
            copy: read(KeyFileName::Copy)?,
        })
    }

    /// Read the pair again under the lock. Returns the state of the file that was not used.
    ///
    /// Another program can change the password between the unlock and the lock. A write from
    /// the old state would bring its removed slot back.
    fn read_unchanged(&self, unlocked: &Unlocked) -> Result<FileState, Error> {
        let pair = self.read_pair()?;
        pair.allow_write()?;
        let chosen = pair.choose()?;
        if chosen.name != unlocked.chosen.name
            || chosen.file.bytes() != unlocked.chosen.file.bytes()
        {
            return Err(Error::InUse);
        }

        Ok(chosen.other)
    }

    /// Read a file up to its cap. `None` when it does not exist, and a reason when its form
    /// alone refuses it or a damaged disk or its mode keeps it closed.
    fn read(
        &self,
        name: &str,
        magic: [u8; 8],
        cap: usize,
    ) -> Result<Option<Result<Vec<u8>, Reason>>, Error> {
        // The parser refuses a file with one byte more than the cap.
        let (bytes, error) = match self.files.read(name, cap.saturating_add(1)) {
            Ok(None) => return Ok(None),
            Ok(Some(Found::Other)) => return Ok(Some(Err(Reason::Length))),
            Ok(Some(Found::File { bytes, error, .. })) => (bytes, error),
            Err(error) if is_unreadable(error) => return Ok(Some(Err(Reason::Unreadable))),
            Err(error) => return Err(Error::at("open a file of the store")(error)),
        };
        // A later version comes before an error behind its head.
        if (error.is_none() || bytes.len() >= envelope::HEAD)
            && let Err(reason) = envelope::check_head(&bytes, magic)
        {
            return Ok(Some(Err(reason)));
        }

        match error {
            None => Ok(Some(Ok(bytes))),
            Some(error) if is_unreadable(error) => Ok(Some(Err(Reason::Unreadable))),
            Some(error) => Err(Error::at("read a file of the store")(error)),
        }
    }

    /// Take the lock of the writers. It ends with the value.
    fn lock(&self) -> Result<Box<dyn Send>, Error> {
        self.files.lock().map_err(|error| {
            if error == Errno::WOULDBLOCK {
                Error::InUse
            } else {
                Error::at("lock the store")(error)
            }
        })
    }

    /// Write both key files, `keys` first. The caller holds the lock.
    fn write_keys(&self, keys: &KeyFile) -> Result<(), Error> {
        let stale = |error| Error::CopyStale(Box::new(error));
        self.replace("keys", keys.bytes())
            .map_err(|error| match error {
                // The new `keys` is in use already.
                Error::NotDurable(_) => stale(error),
                error => error,
            })?;

        // `replace` synced the directory, so no power loss keeps this file beside an old `keys`.
        self.replace("keys.copy", keys.bytes()).map_err(stale)
    }

    /// Replace a file in one step. The caller holds the lock.
    ///
    /// A reader sees the old bytes or the new ones. Each sync comes before the step that needs
    /// it: the bytes before the rename, and the rename before the caller goes on.
    fn replace(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let new = format!(".{name}.new");
        // The rest of a crash. The lock makes it ours.
        match self.files.unlink(&new) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(Error::at("remove the rest of an old write")(error)),
        }

        let renamed = self.write_new(&new, bytes).and_then(|()| {
            self.files
                .rename(&new, name)
                .map_err(Error::at("rename the new file"))
        });
        if let Err(error) = renamed {
            // The first error is the one to report. The next write removes a rest.
            let _ = self.files.unlink(&new);

            return Err(error);
        }

        self.sync()
    }

    /// Sync the directory, so that a power loss keeps each rename.
    fn sync(&self) -> Result<(), Error> {
        self.files
            .sync_directory()
            .map_err(|error| Error::NotDurable(error.into()))
    }

    fn write_new(&self, name: &str, mut bytes: &[u8]) -> Result<(), Error> {
        let mut file = self
            .files
            .create(name)
            .map_err(Error::at("make the new file"))?;
        while !bytes.is_empty() {
            // A full disk can take a part of the bytes and report no error.
            let count = file.write(bytes).map_err(Error::at("write the new file"))?;
            bytes = match bytes.get(count..) {
                Some(rest) if count > 0 => rest,
                _ => {
                    return Err(Error::at("write the new file")(io::Error::from(
                        io::ErrorKind::WriteZero,
                    )));
                }
            };
        }

        file.sync().map_err(Error::at("sync the new file"))
    }
}

/// Make a directory for the user alone, and each missing one above it.
///
/// A power loss can take away a new directory whose parent was not synced.
fn make_directory(path: &Path) -> Result<(), Error> {
    let new: Vec<&Path> = path.ancestors().take_while(|path| !path.exists()).collect();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(Error::at("make the data directory"))?;
    for parent in new.into_iter().filter_map(Path::parent) {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        match File::open(parent).and_then(|parent| parent.sync_all()) {
            Ok(()) => {}
            // A directory can accept a new entry and still not open for a sync.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => {
                return Err(Error::at("sync the directory above the data directory")(
                    error,
                ));
            }
        }
    }

    Ok(())
}

/// Whether the error is one of the file. Another one, such as a lack of descriptors, passes. A
/// good `keys` must not lose its place to an old copy for that.
fn is_unreadable(error: Errno) -> bool {
    matches!(
        error,
        Errno::ACCESS | Errno::IO | Errno::UCLEAN | Errno::BADMSG
    )
}

impl Chosen {
    /// The reports of both key files, `keys` first.
    fn reports(&self) -> [Report; 2] {
        [KeyFileName::Keys, KeyFileName::Copy].map(|name| Report {
            file: name.as_str().to_owned(),
            state: if name == self.name {
                whole(&self.file)
            } else {
                self.other
            },
        })
    }
}

fn whole(file: &KeyFile) -> FileState {
    FileState::Whole {
        generation: file.generation(),
        count: file.slots(),
    }
}
