//! The directory of a store: which file to read, and how to replace one in one step.

use std::fs::{DirBuilder, File};
use std::io;
use std::ops::Deref;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;

use cifra_crypto::{Cost, Guarded, MasterKey};
use rustix::io::Errno;

use crate::error::Error;
use crate::history::Older;
use crate::vfs::{Found, NewFile, RealFs, Stamp, Vfs};
use crate::{
    Change, Collection, CollectionFile, KeyFile, LockedView, Meta, Reason, Secret, collection_file,
    envelope, history, key_file, limits,
};

/// The end of the name of each collection file.
pub const SUFFIX: &str = ".collection";

/// One of the two key files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFileName {
    /// `keys`, which a reader prefers.
    Keys,
    /// `keys.copy`, for a `keys` that is missing or broken.
    Copy,
}

pub(crate) const KEY_FILES: [KeyFileName; 2] = [KeyFileName::Keys, KeyFileName::Copy];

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
    /// The file of the history is whole, and newer than the current file.
    Above {
        /// The count of the writes.
        generation: u64,
        /// The items of the collection.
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
    /// A recovery moved this broken file away. No check reads it, and nothing removes it.
    Kept,
}

impl FileState {
    /// Whether the file needs no attention.
    #[must_use]
    pub fn is_good(self) -> bool {
        matches!(self, Self::Whole { .. } | Self::Same | Self::Kept)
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

impl Report {
    /// The state in words. `good` is the word for a whole file.
    #[must_use]
    pub fn describe(&self, good: &str) -> String {
        match self.state {
            FileState::Whole { generation, count } => {
                let unit = if self.file.contains(SUFFIX) {
                    "item"
                } else {
                    "slot"
                };

                format!("{good} {}", numbers(generation, count, unit))
            }
            FileState::Above { generation, count } => format!(
                "above the current file {}",
                numbers(generation, count, "item")
            ),
            FileState::Same => "same".to_owned(),
            FileState::Differs => "differs".to_owned(),
            FileState::Missing => "missing".to_owned(),
            FileState::Refused(reason) => format!("refused ({reason})"),
            FileState::Kept => "kept by a recovery".to_owned(),
        }
    }
}

/// The numbers of a whole file in brackets, such as `(generation 2, 13 items)`.
#[must_use]
pub fn numbers(generation: u64, count: usize, unit: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };

    format!("(generation {generation}, {count} {unit}{plural})")
}

/// One key file as it is on the disk.
pub(crate) enum Candidate {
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
#[derive(Clone)]
pub(crate) struct Chosen {
    pub file: KeyFile,
    pub name: KeyFileName,
    pub other: FileState,
    /// The stamp of each name that holds the bytes of `file`, `keys` first.
    pub stamps: [Option<Stamp>; 2],
}

/// Both key files as they are on the disk.
pub(crate) struct Pair {
    pub keys: Candidate,
    pub copy: Candidate,
    pub stamps: [Option<Stamp>; 2],
}

impl Pair {
    /// Choose the file to use.
    ///
    /// The copy is for a `keys` that is missing or broken. It never stands in for a `keys` of a
    /// later version, and no caller tries it after a wrong password: an old copy would open
    /// with a removed password.
    pub fn choose(self) -> Result<Chosen, Error> {
        let stamps = self.stamps;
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
        // A name with other bytes gets no stamp. A broken `keys` can be newer than the copy in use.
        let mut own = [None; 2];
        for ((own, stamp), each) in own.iter_mut().zip(stamps).zip(KEY_FILES) {
            if each == name || other == FileState::Same {
                *own = stamp;
            }
        }

        Ok(Chosen {
            file,
            name,
            other,
            stamps: own,
        })
    }

    /// Refuse when a reader would not choose the file with these bytes.
    fn require(self, bytes: &[u8]) -> Result<(), Error> {
        let unreadable = [&self.keys, &self.copy]
            .iter()
            .any(|file| matches!(file, Candidate::Refused(Reason::Unreadable)));
        match self.choose() {
            Ok(chosen) if chosen.file.bytes() == bytes => Ok(()),
            // The error can pass, and then the file can be the right one.
            _ if unreadable => Err(Error::at("read the key file")(io::Error::other(
                "unreadable",
            ))),
            _ => Err(Error::Changed),
        }
    }

    /// Whether the disk lost each file, `keys` first. `own` holds the stamps of the files that
    /// had the bytes in memory.
    fn lost(&self, own: [Option<Stamp>; 2]) -> [bool; 2] {
        let is_lost = |file: &Candidate, found: Option<Stamp>, own| match file {
            Candidate::Whole(_) => false,
            Candidate::Refused(_) => found.is_some() && found == own,
            Candidate::Missing => true,
        };
        let ([keys, copy], [own_keys, own_copy]) = (self.stamps, own);

        [
            is_lost(&self.keys, keys, own_keys),
            is_lost(&self.copy, copy, own_copy),
        ]
    }

    /// Refuse a change while one of the files is of a later version, or while `keys` is
    /// unreadable. The change would write over it.
    pub fn allow_write(&self) -> Result<(), Error> {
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
#[derive(Clone)]
pub struct Unlocked {
    pub(crate) master: Arc<MasterKey>,
    pub(crate) slot: usize,
    pub(crate) chosen: Chosen,
}

impl Unlocked {
    /// Open a file of the collection `name`.
    pub(crate) fn open(
        &self,
        file: CollectionFile<'_>,
        name: &str,
    ) -> Result<Collection, crate::Failure> {
        file.open(name, self.chosen.file.store_id(), &self.master)
    }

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

/// The first files of a store, which nothing wrote yet.
pub struct NewStore {
    pub(crate) keys: KeyFile,
    pub(crate) master: Arc<MasterKey>,
    login: Collection,
}

impl NewStore {
    /// Compute the first files of a store with one password.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a password of another length, and `Error::Fault`.
    pub fn make(password: &Guarded, cost: Cost, time: u64) -> Result<Self, Error> {
        let (keys, master) =
            KeyFile::create(password, cost).map_err(|failure| Error::of_file("keys", failure))?;
        let login = Collection::create("login", "Login", keys.store_id(), &master, time)
            .map_err(|failure| Error::of_file("login.collection", failure))?;

        Ok(Self {
            keys,
            master: Arc::new(master),
            login,
        })
    }

    /// Add an item with the times that it had in another store. Returns its ID.
    ///
    /// # Errors
    ///
    /// `Error::Limit` when the collection has no place left.
    pub fn add(
        &mut self,
        meta: &Meta,
        secret: &Secret,
        created: u64,
        modified: u64,
    ) -> Result<u64, Error> {
        self.login
            .insert_old(meta, secret, created, modified)
            .map_err(|failure| Error::of_file("login.collection", failure))
    }
}

/// The directory of a store, to read from it.
pub struct Store {
    pub(crate) files: Box<dyn Vfs>,
}

impl Store {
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

    /// Take the lock of the writers. It ends with the value.
    ///
    /// # Errors
    ///
    /// `Error::InUse` while another program holds it.
    pub fn hold(self) -> Result<Held, Error> {
        self.files.lock().map_err(|error| {
            if error == Errno::WOULDBLOCK {
                Error::InUse
            } else {
                Error::at("lock the store")(error)
            }
        })?;

        Ok(Held(self))
    }

    /// Run the checks without a key on each file: first both key files, then the collections and
    /// then their history, each in the order of the names. The broken files of a recovery follow
    /// without a check.
    ///
    /// # Errors
    ///
    /// Only a failed call of the system. A refused file is in its report.
    pub fn check(&self) -> Result<Vec<Report>, Error> {
        let (mut reports, store_id) = self.check_keys()?;
        let check = |name: &str, bytes: &[u8]| {
            let file = CollectionFile::parse(bytes)?;
            // Without a key file, nothing tells the ID of the store.
            let store_id = store_id.as_ref().unwrap_or(file.store_id());
            file.check_place(name, store_id)?;

            Ok(FileState::Whole {
                generation: file.generation(),
                count: file.items(),
            })
        };
        let current = self.check_collections(check)?;
        let history = self.check_history(&current, check)?;
        reports.extend(current);
        reports.extend(history);
        reports.extend(self.kept()?);

        Ok(reports)
    }

    /// The broken files that a recovery moved away.
    fn kept(&self) -> Result<Vec<Report>, Error> {
        let mut names = self.file_names()?;
        names.retain(|name| history::refused_stem(name).is_some());

        Ok(names
            .into_iter()
            .map(|file| Report {
                file,
                state: FileState::Kept,
            })
            .collect())
    }

    /// Run the checks without a key on both key files.
    ///
    /// # Errors
    ///
    /// Only a failed call of the system.
    pub fn check_key_files(&self) -> Result<Vec<Report>, Error> {
        Ok(self.check_keys()?.0)
    }

    /// The state of both key files, and the ID of the store when a reader can use one of them.
    fn check_keys(&self) -> Result<(Vec<Report>, Option<[u8; 16]>), Error> {
        let pair = self.read_pair()?;
        let alone = |name: KeyFileName, file: &Candidate| Report {
            file: name.as_str().to_owned(),
            state: match file {
                Candidate::Whole(file) => whole(file),
                Candidate::Refused(reason) => FileState::Refused(*reason),
                Candidate::Missing => FileState::Missing,
            },
        };
        let unused = vec![
            alone(KeyFileName::Keys, &pair.keys),
            alone(KeyFileName::Copy, &pair.copy),
        ];

        Ok(match pair.choose() {
            Ok(chosen) => (chosen.reports().into(), Some(*chosen.file.store_id())),
            Err(_) => (unused, None),
        })
    }

    /// The names of the files that belong to a store: the key files, each collection file and its
    /// history, and the broken files that a `recover` moved away. Each unusual character is escaped.
    ///
    /// # Errors
    ///
    /// A failed call of the system.
    pub fn file_names(&self) -> Result<Vec<String>, Error> {
        let mut names: Vec<_> = self
            .names()?
            .into_iter()
            .map(|name| name.escape_ascii().to_string())
            .filter(|name| {
                name == "keys"
                    || name == "keys.copy"
                    || name.ends_with(SUFFIX)
                    || history::is_history(name)
                    || history::refused_stem(name).is_some()
            })
            .collect();
        names.sort_unstable();

        Ok(names)
    }

    /// Read what a collection shows without a key.
    ///
    /// # Errors
    ///
    /// `Error::Refused` and `Error::NoKeyFile` when no key file or not this collection is
    /// usable, and `Error::Missing`.
    pub fn view(&self, name: &str) -> Result<LockedView, Error> {
        let keys = self.read_pair()?.choose()?.file;
        let (file, bytes, _) = self.read_collection(name)?;
        let refuse = |reason: Reason| Error::of_file(&file, reason);
        let whole = CollectionFile::parse(&bytes).map_err(refuse)?;
        whole.check_place(name, keys.store_id()).map_err(refuse)?;

        Ok(whole.view())
    }

    /// Check each file as [`Store::check`] does, and open each part of each item.
    ///
    /// # Errors
    ///
    /// A failed call of the system, or `Error::Fault`. A refused file is in its report.
    pub fn check_all(&self, unlocked: &Unlocked) -> Result<Vec<Report>, Error> {
        let mut reports = Vec::from(unlocked.chosen.reports());
        let check = |name: &str, bytes: &[u8]| {
            let collection = unlocked.open(CollectionFile::parse(bytes)?, name)?;
            collection.check_all()?;

            Ok(FileState::Whole {
                generation: collection.generation(),
                count: collection.items().len(),
            })
        };
        let current = self.check_collections(check)?;
        let history = self.check_history(&current, check)?;
        reports.extend(current);
        reports.extend(history);
        reports.extend(self.kept()?);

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
            master: Arc::new(master),
            slot,
            chosen,
        })
    }

    /// Open a collection. This opens no secret.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a name that no collection can have, `Error::Refused` and
    /// `Error::Missing`.
    pub fn collection(&self, name: &str, unlocked: &Unlocked) -> Result<Collection, Error> {
        let (file, bytes, stamp) = self.read_collection(name)?;
        let keys = &unlocked.chosen.file;
        let mut collection = CollectionFile::parse(&bytes)
            .map_err(Into::into)
            .and_then(|whole| unlocked.open(whole, name))
            .map_err(|failure| Error::of_file(&file, failure))?;
        collection.set_source(stamp, keys.bytes(), unlocked.chosen.stamps);

        Ok(collection)
    }

    /// The file name, the bytes and the stamp of a collection.
    pub(crate) fn read_collection(
        &self,
        name: &str,
    ) -> Result<(String, Vec<u8>, Option<Stamp>), Error> {
        // Another name could lead out of the directory.
        if !collection_file::is_name(name) {
            return Err(Error::Invalid("no collection can have this name"));
        }

        let file = format!("{name}{SUFFIX}");
        let mut stamp = None;
        let bytes = self.read_stamped(
            &file,
            collection_file::MAGIC,
            limits::COLLECTION_FILE,
            &mut stamp,
        )?;
        match bytes {
            Some(Ok(bytes)) => Ok((file, bytes, stamp)),
            Some(Err(reason)) => Err(Error::of_file(&file, reason)),
            None => Err(Error::Missing { file }),
        }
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
            reports.extend(self.check_file(file, stem, &mut check)?);
        }

        Ok(reports)
    }

    /// Give the bytes of one file of the collection `stem` to `check`. `None` for a file that went
    /// since the list was made, which is no fault.
    pub(crate) fn check_file(
        &self,
        file: &str,
        stem: &str,
        check: &mut impl FnMut(&str, &[u8]) -> Result<FileState, crate::Failure>,
    ) -> Result<Option<Report>, Error> {
        let Some(bytes) = self.read(file, collection_file::MAGIC, limits::COLLECTION_FILE)? else {
            return Ok(None);
        };
        let state = match bytes
            .map_err(Into::into)
            .and_then(|bytes| check(stem, &bytes))
        {
            Ok(state) => state,
            Err(crate::Failure::Refused(reason)) => FileState::Refused(reason),
            Err(failure) => return Err(Error::of_file(file, failure)),
        };

        Ok(Some(Report {
            file: file.to_owned(),
            state,
        }))
    }

    pub(crate) fn names(&self) -> Result<Vec<Vec<u8>>, Error> {
        self.files
            .list()
            .map_err(Error::at("list the data directory"))
    }

    pub(crate) fn read_pair(&self) -> Result<Pair, Error> {
        let mut stamps = [None; 2];
        let read = |name: KeyFileName, stamp: &mut Option<Stamp>| {
            let bytes =
                self.read_stamped(name.as_str(), key_file::MAGIC, limits::KEY_FILE, stamp)?;

            Ok::<_, Error>(
                match bytes.map(|bytes| bytes.and_then(|bytes| KeyFile::parse(&bytes))) {
                    Some(Ok(file)) => Candidate::Whole(file),
                    Some(Err(reason)) => Candidate::Refused(reason),
                    None => Candidate::Missing,
                },
            )
        };

        let [keys, copy] = &mut stamps;

        Ok(Pair {
            keys: read(KeyFileName::Keys, keys)?,
            copy: read(KeyFileName::Copy, copy)?,
            stamps,
        })
    }

    /// Read a file up to its cap. `None` when it does not exist, and a reason when its form
    /// alone refuses it or a damaged disk or its mode keeps it closed.
    pub(crate) fn read(
        &self,
        name: &str,
        magic: [u8; 8],
        cap: usize,
    ) -> Result<Option<Result<Vec<u8>, Reason>>, Error> {
        self.read_stamped(name, magic, cap, &mut None)
    }

    /// Read a file as [`Store::read`] does, and record its stamp.
    fn read_stamped(
        &self,
        name: &str,
        magic: [u8; 8],
        cap: usize,
        found_stamp: &mut Option<Stamp>,
    ) -> Result<Option<Result<Vec<u8>, Reason>>, Error> {
        // The parser refuses a file with one byte more than the cap.
        let (bytes, error) = match self.files.read(name, cap.saturating_add(1)) {
            Ok(None) => return Ok(None),
            Ok(Some(Found::Other)) => return Ok(Some(Err(Reason::Length))),
            Ok(Some(Found::File {
                stamp,
                bytes,
                error,
            })) => {
                *found_stamp = Some(stamp);

                (bytes, error)
            }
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
}

/// What a change did.
#[derive(Debug)]
pub struct Applied {
    /// The ID of the item, or 0 for the label of the collection.
    pub id: u64,
    /// Whether the store brought back a file that the disk lost, since the last change that
    /// told so.
    pub healed: bool,
    /// The error of the last sync. The change is then in memory and in the file, and a power
    /// loss can still take it away. So do not acknowledge it.
    pub durable: Result<(), io::Error>,
    /// The result of the history, which never fails a change. `None` when the change had no older
    /// file to keep.
    pub history: Option<Result<(), Error>>,
}

/// A collection that is in its file.
struct Written {
    healed: bool,
    durable: Result<(), io::Error>,
    history: Option<Result<(), Error>>,
}

/// The current file of a collection, beside the one that the memory came from.
enum Current {
    /// No file is there, and none was before.
    New,
    /// The disk lost the file.
    Lost,
    /// The file is the same.
    Same(Older),
}

/// A file that is in place.
pub struct Replaced {
    pub durable: Result<(), io::Error>,
    pub stamp: Option<Stamp>,
}

/// The directory of a store, with the lock of the writers.
///
/// Each write is a method of this type. `docs/durability.md` gives the reason of each step.
pub struct Held(Store);

impl Deref for Held {
    type Target = Store;

    fn deref(&self) -> &Store {
        &self.0
    }
}

impl Held {
    /// Make a store with one password and the empty collection `login`.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty` and `Error::Directory` for a directory that cannot take a store. This
    /// leaves it as it was. Each error of a write.
    pub fn create(path: &Path, password: &Guarded, cost: Cost, time: u64) -> Result<Held, Error> {
        // The hash comes first. A system without the memory for it then keeps no directory.
        let new = NewStore::make(password, cost, time)?;
        make_directory(path)?;
        let store = Store::open(path)?.hold()?;
        store.fill_with(new)?;

        Ok(store)
    }

    /// Make a store in this directory, as [`Held::create`] does.
    ///
    /// # Errors
    ///
    /// `Error::NotEmpty`, and each error of a write.
    pub fn fill(&self, password: &Guarded, cost: Cost, time: u64) -> Result<(), Error> {
        self.fill_with(NewStore::make(password, cost, time)?)
    }

    pub(crate) fn fill_with(&self, new: NewStore) -> Result<(), Error> {
        let NewStore {
            keys, mut login, ..
        } = new;
        self.require_place()?;
        self.clear_rest()?;

        self.write_collection(&mut login)?;

        self.write_keys(&keys)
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
        if self.read_unchanged(unlocked)? == FileState::Same {
            // The write that made them equal can have failed at its last sync.
            self.sync().map_err(Error::NotDurable)?;

            return Ok(None);
        }

        let other = unlocked.chosen.name.other();
        self.replace(other.as_str(), unlocked.chosen.file.bytes())?
            .durable
            .map_err(Error::NotDurable)?;

        Ok(Some(other))
    }

    /// Replace the slot that `old` opens with one for `new`, and keep each other slot.
    ///
    /// # Errors
    ///
    /// Those of [`Store::unlock`] and [`Held::replace_password`].
    pub fn change_password(
        &self,
        old: &Guarded,
        new: &Guarded,
        cost: Cost,
    ) -> Result<Report, Error> {
        self.replace_password(&self.unlock(old)?, new, cost)
    }

    /// Replace the slot that opened with one for `new`. Returns the state of the new key file.
    ///
    /// # Errors
    ///
    /// `Error::InUse` when the key file is not the one that was unlocked. `Reason::Version`
    /// while one of the key files is of a later version, and `Error::KeysUnreadable`.
    /// `Error::KeysRefused` when `keys.copy` opened beside a refused `keys`.
    /// `Error::CopyStale` when only `keys` is safe, and each other error of a write.
    pub fn replace_password(
        &self,
        unlocked: &Unlocked,
        new: &Guarded,
        cost: Cost,
    ) -> Result<Report, Error> {
        let keys = unlocked
            .chosen
            .file
            .with_slot_replaced(&unlocked.master, unlocked.slot, new, cost)
            .map_err(|failure| Error::of_file(unlocked.chosen.name.as_str(), failure))?;
        let other = self.read_unchanged(unlocked)?;
        // The old password can open an old copy beside a newer broken `keys`.
        if unlocked.chosen.name == KeyFileName::Copy
            && let FileState::Refused(reason) = other
        {
            return Err(Error::KeysRefused(reason));
        }

        self.write_keys(&keys)?;

        Ok(Report {
            file: "keys".to_owned(),
            state: whole(&keys),
        })
    }

    /// Make one change of a collection, and write it.
    ///
    /// After an error, the collection and its file are as before. A change whose
    /// [`Applied::durable`] is an error is in both.
    ///
    /// # Errors
    ///
    /// `Error::Limit` and `Error::Invalid` for a change that the format does not accept.
    /// `Error::Changed` when another program changed the files, and for each change after that.
    /// Each error of a write.
    pub fn apply(
        &self,
        collection: &mut Collection,
        change: Change<'_>,
        time: u64,
    ) -> Result<Applied, Error> {
        let raised = self.raise_numbers(collection);
        let before = collection.state();
        let file = format!("{}{SUFFIX}", collection.name());
        let applied = collection
            .change(change, time)
            .map_err(|failure| Error::of_file(&file, failure))
            .and_then(|id| {
                let written = self.write(collection, raised)?;

                Ok(Applied {
                    id,
                    healed: written.healed,
                    durable: written.durable,
                    history: written.history,
                })
            });
        if applied.is_err() {
            collection.go_back(before);
        }

        applied
    }

    /// Bring back each file that the disk lost, before the memory goes. This writes nothing while
    /// the key files and the collection are those of the last read or write.
    ///
    /// Returns the result of the last sync, or `None` without a write.
    ///
    /// # Errors
    ///
    /// The disk does not have the state of the memory then. `Error::Changed` for files that
    /// another program can have put there, which stay. `Error::NoKeyFile`, or `Error::Refused`
    /// for `keys`, when no key file is usable: no password then opens the collection again. Each
    /// error of a read or a write.
    pub fn save(
        &self,
        collection: &mut Collection,
    ) -> Result<Option<Result<(), io::Error>>, Error> {
        let file = format!("{}{SUFFIX}", collection.name());
        self.require_place()?;
        if let Err(error) = self.write_back_keys(collection) {
            if matches!(error, Error::Changed) {
                self.read_pair()?.choose()?;
            }

            return Err(error);
        }

        if !matches!(self.compare(&file, collection)?, Current::Lost) {
            return Ok(collection.take_restored().then_some(Ok(())));
        }

        // This compares the files again, as before each write.
        let raised = self.raise_numbers(collection);

        self.write(collection, raised)
            .map(|written| Some(written.durable))
    }

    /// Write a collection with the changes that it has in memory. This raises its generation.
    ///
    /// # Errors
    ///
    /// Those of [`Held::apply`], and `Error::NotDurable`. The collection keeps its changes. A fault
    /// of the history is no error here.
    pub fn write_collection(&self, collection: &mut Collection) -> Result<(), Error> {
        let raised = self.raise_numbers(collection);

        self.write(collection, raised)?
            .durable
            .map_err(Error::NotDurable)
    }

    /// `raised` is the result of [`Store::raise_numbers`]. Its fault is one of the history.
    fn write(
        &self,
        collection: &mut Collection,
        raised: Result<(), Error>,
    ) -> Result<Written, Error> {
        if collection.is_replaced() {
            return Err(Error::Changed);
        }

        let written = self.try_write(collection, raised);
        if matches!(written, Err(Error::Changed)) {
            collection.set_replaced();
        }

        written
    }

    fn try_write(
        &self,
        collection: &mut Collection,
        raised: Result<(), Error>,
    ) -> Result<Written, Error> {
        let file = format!("{}{SUFFIX}", collection.name());
        self.require_place()?;
        self.write_back_keys(collection)?;
        let current = self.compare(&file, collection)?;
        let is_first = collection.is_history_pending();
        let bytes = collection
            .encode()
            .map_err(|failure| Error::of_file(&file, failure))?;
        // A lost file has no checked bytes, and must not take the place of a good older one.
        let mut kept = match &current {
            Current::Same(old) => Some(self.keep(&file, old, collection, is_first)),
            Current::New | Current::Lost => None,
        };
        let mut replaced = self.replace(&file, &bytes);
        while let (Err(error), Some(kept)) = (&replaced, &mut kept)
            && self.drop_copy(&file, kept, error)
        {
            // When this fails too, the first error is the one that tells the reason.
            replaced = self.replace(&file, &bytes).or(replaced);
        }

        let Replaced { durable, stamp } = replaced?;
        // The file is in place also when its directory is not durable.
        collection.set_written(&bytes, stamp);
        let is_durable = durable.is_ok();
        let history = kept.map(|kept| raised.and(self.finish(kept, collection, is_durable)));
        if let Some(history) = &history {
            collection.set_history_pending(history.is_err());
        }

        Ok(Written {
            healed: collection.take_restored() || matches!(current, Current::Lost),
            durable,
            history,
        })
    }

    /// Write the key file in memory to each name that lost it, and refuse unless a reader then
    /// chooses it.
    ///
    /// # Errors
    ///
    /// Those of [`Held::require_key_file`], or the first error of a write when no key file is
    /// safe on the disk.
    pub(crate) fn write_back_keys(&self, collection: &mut Collection) -> Result<(), Error> {
        let Some(keys) = collection.source_keys() else {
            return Ok(());
        };
        let pair = self.read_pair()?;
        let lost = pair.lost(keys.stamps);
        if !lost.contains(&true) {
            return pair.require(&keys.bytes);
        }

        let bytes = keys.bytes.clone();
        // One good key file opens the store, so a failed write of the other one stops nothing.
        let mut is_safe = [&pair.keys, &pair.copy]
            .iter()
            .any(|file| matches!(file, Candidate::Whole(file) if file.bytes() == bytes));
        let mut first_error = None;
        for (name, is_lost) in KEY_FILES.into_iter().zip(lost) {
            if !is_lost {
                continue;
            }

            let written = self.replace(name.as_str(), &bytes).and_then(|replaced| {
                collection.set_key_restored(name, replaced.stamp);

                replaced
                    .durable
                    .map_err(Error::at("sync the directory of the key file"))
            });
            match written {
                Ok(()) => is_safe = true,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }

        match first_error {
            Some(error) if !is_safe => Err(error),
            first_error => self
                .require_key_file(&bytes)
                .map_err(|error| first_error.unwrap_or(error)),
        }
    }

    /// Refuse a key file that opened elsewhere, or that another program replaced since then.
    ///
    /// # Errors
    ///
    /// `Error::Changed`, and a failed call of the system.
    pub fn require_unlocked(&self, unlocked: &Unlocked) -> Result<(), Error> {
        self.require_place()?;

        self.require_key_file(unlocked.chosen.file.bytes())
    }

    /// Refuse a directory that is not at its path any more. Nobody would find a file in it.
    ///
    /// # Errors
    ///
    /// `Error::Changed`.
    pub fn require_place(&self) -> Result<(), Error> {
        let same = self
            .files
            .same_place()
            .map_err(Error::at("compare the data directory with its path"))?;

        if same { Ok(()) } else { Err(Error::Changed) }
    }

    /// Refuse when a reader would not choose the key file that this one opened. Nobody could
    /// open a new collection file after a restart.
    fn require_key_file(&self, bytes: &[u8]) -> Result<(), Error> {
        self.read_pair()?.require(bytes)
    }

    /// Compare the file on the disk with the one that the collection came from.
    ///
    /// # Errors
    ///
    /// `Error::Changed` for a file that a program can have put there.
    fn compare(&self, file: &str, collection: &Collection) -> Result<Current, Error> {
        let found = self
            .files
            .read(file, limits::COLLECTION_FILE.saturating_add(1))
            .map_err(Error::at("open a file of the store"))?;
        let Some(source) = collection.source() else {
            if found.is_some() {
                return Err(Error::Changed);
            }

            // Two files with one ID would share their keys.
            if self.file_ids()?.contains(&collection.file_id()) {
                return Err(Error::Invalid("another collection has the same file ID"));
            }

            return Ok(Current::New);
        };

        let (stamp, bytes, error) = match found {
            None => return Ok(Current::Lost),
            Some(Found::Other) => return Err(Error::Changed),
            Some(Found::File {
                stamp,
                bytes,
                error,
            }) => (stamp, bytes, error),
        };
        // A decayed block changes no field of the stamp, and each program that writes does.
        let untouched = source.stamp == Some(stamp);
        match error {
            Some(Errno::IO) if untouched => return Ok(Current::Lost),
            // Nothing tells whose file it is, and a later read can.
            Some(error) => return Err(Error::at("read a file of the store")(error)),
            None => {}
        }

        match CollectionFile::parse(&bytes) {
            Ok(there) if there.checksum() == source.checksum => {
                let numbers = there.numbers();

                Ok(Current::Same(Older { bytes, numbers }))
            }
            // This store wrote the file, so also a later version in it is a decay.
            Err(_) if untouched => Ok(Current::Lost),
            _ => Err(Error::Changed),
        }
    }

    /// Read the pair again under the lock. Returns the state of the file that was not used.
    ///
    /// Another program can change the password between the unlock and the lock. A write from
    /// the old state would bring its removed slot back.
    fn read_unchanged(&self, unlocked: &Unlocked) -> Result<FileState, Error> {
        self.require_place()?;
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

    /// Write both key files, `keys` first.
    fn write_keys(&self, keys: &KeyFile) -> Result<(), Error> {
        let stale = |error| Error::CopyStale(Box::new(error));
        // The new `keys` is in use already when only its sync failed.
        self.replace("keys", keys.bytes())?
            .durable
            .map_err(|error| stale(Error::NotDurable(error)))?;

        // `replace` synced the directory, so no power loss keeps this file beside an old `keys`.
        self.replace("keys.copy", keys.bytes())
            .map_err(stale)?
            .durable
            .map_err(|error| stale(Error::NotDurable(error)))
    }

    /// Replace a file in one step.
    ///
    /// A reader sees the old bytes or the new ones. Each sync comes before the step that needs
    /// it: the bytes before the rename, and the rename before the caller goes on.
    pub(crate) fn replace(&self, name: &str, bytes: &[u8]) -> Result<Replaced, Error> {
        let file = self.put(&format!(".{name}.new"), name, bytes)?;

        // The stamp comes before the slow sync, so that no write of a program gets into it.
        Ok(Replaced {
            stamp: file.stamp().ok(),
            durable: self.sync(),
        })
    }

    /// Write a file under the name `new`, sync it, and give it its name. A power loss can take
    /// the name away until the next sync of the directory.
    pub(crate) fn put(
        &self,
        new: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<Box<dyn NewFile>, Error> {
        // The rest of a crash. The lock makes it ours.
        match self.files.unlink(new) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(Error::at("remove the rest of an old write")(error)),
        }

        let renamed = self.write_new(new, bytes).and_then(|file| {
            self.files
                .rename(new, name)
                .map_err(Error::at("rename the new file"))?;

            Ok(file)
        });
        if renamed.is_err() {
            // The first error is the one to report. The next write removes a rest.
            let _ = self.files.unlink(new);
        }

        renamed
    }

    /// Sync the directory, so that a power loss keeps each rename.
    pub(crate) fn sync(&self) -> Result<(), io::Error> {
        self.files.sync_directory().map_err(Into::into)
    }

    fn write_new(&self, name: &str, mut bytes: &[u8]) -> Result<Box<dyn NewFile>, Error> {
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

        // A failed sync is final. A second one can succeed after the system dropped the bytes.
        file.sync().map_err(Error::at("sync the new file"))?;

        Ok(file)
    }
}

/// Make a directory for the user alone, and each missing one above it.
///
/// A power loss can take away a new directory whose parent was not synced.
///
/// # Errors
///
/// `Error::Io`. A directory that exists is no error, and stays as it is.
pub fn make_directory(path: &Path) -> Result<(), Error> {
    let new: Vec<&Path> = path.ancestors().take_while(|path| !path.exists()).collect();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(Error::at("make the directory"))?;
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
                return Err(Error::at("sync the directory above the new one")(error));
            }
        }
    }

    Ok(())
}

/// Whether the error is one of the file. Another one, such as a lack of descriptors, passes. A
/// good `keys` must not lose its place to an old copy for that.
pub fn is_unreadable(error: Errno) -> bool {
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
