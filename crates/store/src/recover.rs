//! Bring back an older generation of a collection. `docs/durability.md` gives the reason of each
//! step.

use std::collections::BTreeSet;

use rustix::io::Errno;

use crate::collection_file::Numbers;
use crate::error::Error;
use crate::history::{self, Kind};
use crate::store::{FileState, Held, Report, SUFFIX, is_unreadable};
use crate::vfs::Found;
use crate::{Collection, CollectionFile, Reason, Unlocked, collection_file, limits};

/// A file that a collection has or had, and what is in it.
pub struct Version {
    /// The name, and the state after each check. No file of the history is `Above` here.
    pub report: Report,
    /// The seconds since 1970 at the last change of a whole file.
    pub modified: Option<u64>,
}

/// What [`Held::recover`] did.
pub struct Recovered {
    /// The new state of the collection.
    pub current: Report,
    /// The name that the file before it has now. `None` when there was none.
    pub before: Option<String>,
    /// The files whose numbers did not count. The current file is missing, or the header of a
    /// broken file does not parse or leaves too little room.
    pub uncounted: BTreeSet<String>,
    /// The first fault after the new file got its place: `Error::NotDurable`, or one of the
    /// removal of old snapshots.
    pub result: Result<(), Error>,
}

/// The highest number that counts from a file without a right MAC. It leaves room for more changes
/// than a collection ever gets, so a broken header never stops one.
const HIGHEST_BROKEN: u64 = limits::COUNTER - (1 << 32);

/// The highest numbers in the headers of the files of a collection.
#[derive(Default)]
struct Counters {
    generation: u64,
    next_id: u64,
    uncounted: BTreeSet<String>,
}

impl Counters {
    fn add(&mut self, numbers: Numbers) {
        self.generation = self.generation.max(numbers.generation);
        self.next_id = self.next_id.max(numbers.next_id);
    }

    /// Count a file that nothing authenticates.
    fn add_broken(&mut self, file: &str, bytes: &[u8]) {
        match CollectionFile::numbers_of(bytes) {
            Ok(numbers) if numbers.generation.max(numbers.next_id) <= HIGHEST_BROKEN => {
                self.add(numbers);
            }
            _ => drop(self.uncounted.insert(file.to_owned())),
        }
    }
}

/// The current file of a collection before a `recover`.
enum Current {
    Missing,
    Broken,
    /// The bytes, and the name for the snapshot of them.
    Whole(Vec<u8>, String),
}

/// A file that no check of the format passed.
struct Raw {
    inode: u64,
    /// `None` when the system does not give each byte.
    bytes: Option<Vec<u8>>,
}

impl Raw {
    /// Whether both names have one file, or two files with the same bytes.
    fn is_same(&self, other: &Self) -> bool {
        self.inode == other.inode || (self.bytes.is_some() && self.bytes == other.bytes)
    }
}

impl Held {
    /// Open each file that a collection has or had, and each part in it. The current file of a
    /// collection comes before its history.
    ///
    /// # Errors
    ///
    /// Only a failed call of the system. A refused file is in its report.
    pub fn versions(&self, unlocked: &Unlocked) -> Result<Vec<Version>, Error> {
        let mut files = Vec::new();
        let mut stems = BTreeSet::new();
        for file in self.file_names()? {
            if let Some((stem, _)) = Kind::of(&file) {
                stems.insert(stem.to_owned());
                files.push((stem.to_owned(), true, file));
            } else if let Some(stem) =
                history::refused_stem(&file).or_else(|| file.strip_suffix(SUFFIX))
                && collection_file::is_name(stem)
            {
                stems.insert(stem.to_owned());
            }
        }

        // A collection without its current file has a line for it too.
        files.extend(stems.into_iter().map(|stem| {
            let file = format!("{stem}{SUFFIX}");

            (stem, false, file)
        }));
        files.sort_unstable();

        files
            .into_iter()
            .map(|(stem, _, file)| self.version(file, &stem, unlocked))
            .collect()
    }

    fn version(&self, file: String, stem: &str, unlocked: &Unlocked) -> Result<Version, Error> {
        let mut modified = None;
        let report = match self.open_each_part(&file, stem, unlocked) {
            Ok((collection, _)) => {
                modified = Some(collection.modified());

                collection.report(file)
            }
            Err(Error::Refused { reason, .. }) => Report {
                file,
                state: FileState::Refused(reason),
            },
            Err(Error::Missing { .. }) => Report {
                file,
                state: FileState::Missing,
            },
            Err(error) => return Err(error),
        };

        Ok(Version { report, modified })
    }

    /// Open a file of the collection `stem`, and each part in it.
    fn open_each_part(
        &self,
        file: &str,
        stem: &str,
        unlocked: &Unlocked,
    ) -> Result<(Collection, Vec<u8>), Error> {
        let bytes = match self.read(file, collection_file::MAGIC, limits::COLLECTION_FILE)? {
            Some(Ok(bytes)) => bytes,
            Some(Err(reason)) => return Err(Error::of_file(file, reason)),
            None => {
                return Err(Error::Missing {
                    file: file.to_owned(),
                });
            }
        };
        let refuse = |failure| Error::of_file(file, failure);
        let collection = CollectionFile::parse(&bytes)
            .map_err(Into::into)
            .and_then(|whole| unlocked.open(whole, stem))
            .map_err(refuse)?;
        collection
            .check_all()
            .map_err(|reason| Error::of_file(file, reason))?;

        Ok((collection, bytes))
    }

    /// Make the content of an older file the next generation of its collection.
    ///
    /// The current file stays under another name: a whole one as a snapshot, and a broken one as
    /// `<file>.refused.<n>`. After a crash, the same call works again.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a name that no file of a history has. `Error::Missing` and
    /// `Error::Refused` for such a file that cannot come back, and for a current file of a later
    /// version. `Error::Occupied` when the snapshot of the current file would go over another file,
    /// or something else than a file has the name of the current one. Each error of a read or a write before the new file is in its place. The older
    /// file is then as before.
    pub fn recover(&self, file: &str, unlocked: &Unlocked, time: u64) -> Result<Recovered, Error> {
        let Some((stem, _)) = Kind::of(file) else {
            return Err(Error::Invalid(
                "only `<name>.collection.prev` and `<name>.collection.snapshot.<n>` can come back",
            ));
        };
        self.require_unlocked(unlocked)?;
        let (mut collection, _) = self.open_each_part(file, stem, unlocked)?;
        let name = format!("{stem}{SUFFIX}");
        let mut counters = self.counters(stem, &collection)?;
        let current = match self.open_each_part(&name, stem, unlocked) {
            Ok((current, bytes)) => {
                counters.add(current.numbers());
                let snapshot = Kind::Snapshot(current.generation()).name(&name);

                Current::Whole(bytes, snapshot)
            }
            Err(Error::Missing { .. }) => {
                counters.uncounted.insert(name.clone());

                Current::Missing
            }
            Err(Error::Refused { reason, .. }) if reason != Reason::Version => {
                self.count_broken(&name, &mut counters)?;

                Current::Broken
            }
            Err(error) => return Err(error),
        };
        collection.restore(counters.generation, counters.next_id, time);
        let bytes = collection
            .encode()
            .map_err(|failure| Error::of_file(file, failure))?;

        let before = match current {
            Current::Missing => None,
            Current::Broken => self.link_broken(&name)?,
            Current::Whole(bytes, snapshot) => {
                self.write_snapshot(&name, &snapshot, &bytes)?;

                Some(snapshot)
            }
        };
        // The next step takes the old name, and a power loss must not keep that step alone.
        self.files
            .sync_directory()
            .map_err(Error::at("sync the directory of the old file"))?;
        let durable = self.replace(&name, &bytes)?.durable;
        collection.set_written(&bytes, None);

        Ok(Recovered {
            // Until the new file is durable, each older one stays.
            result: durable
                .map_err(Error::NotDurable)
                .and_then(|()| self.prune(&collection, before.as_slice())),
            current: collection.report(name),
            before,
            uncounted: counters.uncounted,
        })
    }

    /// Give the broken current file a second name. Returns that name, or `None` when the file is
    /// not there. A file that has a second name already gets no other one.
    ///
    /// A rename would leave no current file until the new one is there, and a power loss could
    /// keep neither name. Nobody writes to the file, so a second name is enough.
    fn link_broken(&self, name: &str) -> Result<Option<String>, Error> {
        let names = self.names()?;
        let current = self.read_raw(name)?;
        for number in 1_u64.. {
            let refused = history::refused(name, number);
            if !names.iter().any(|there| there == refused.as_bytes()) {
                return match self.files.link(name, &refused) {
                    Ok(()) => Ok(Some(refused)),
                    // The read failed for a file that is not there.
                    Err(Errno::NOENT) => Ok(None),
                    // This is the answer for a directory.
                    Err(Errno::PERM) => Err(Error::Occupied {
                        file: name.to_owned(),
                    }),
                    Err(error) => Err(Error::at("give the old file another name")(error)),
                };
            }

            if let (Some(current), Some(there)) = (&current, self.read_raw(&refused)?)
                && current.is_same(&there)
            {
                return Ok(Some(refused));
            }
        }

        Err(Error::Limit("no name is free for the old file"))
    }

    /// Read a file that breaks a rule of the format. `None` for something else than a file, and
    /// when the system does not open it.
    fn read_raw(&self, name: &str) -> Result<Option<Raw>, Error> {
        match self
            .files
            .read(name, limits::COLLECTION_FILE.saturating_add(1))
        {
            Ok(Some(Found::File {
                stamp,
                bytes,
                error,
            })) => Ok(Some(Raw {
                inode: stamp.inode,
                bytes: (error.is_none() && bytes.len() <= limits::COLLECTION_FILE).then_some(bytes),
            })),
            Ok(None | Some(Found::Other)) => Ok(None),
            Err(error) if is_unreadable(error) => Ok(None),
            Err(error) => Err(Error::at("open a file of the store")(error)),
        }
    }

    /// The highest numbers of the collection. A new item must not get the ID of an item that only
    /// a lost file had.
    fn counters(&self, stem: &str, collection: &Collection) -> Result<Counters, Error> {
        let mut counters = Counters::default();
        for (file, _) in self.history(collection)? {
            if let Some(older) = self.older(&file, collection)? {
                counters.add(older.numbers);
            }
        }

        for file in self.file_names()? {
            if history::refused_stem(&file) == Some(stem) {
                self.count_broken(&file, &mut counters)?;
            }
        }

        Ok(counters)
    }

    /// Count a file whose end can be broken. Nothing else can have its numbers.
    fn count_broken(&self, file: &str, counters: &mut Counters) -> Result<(), Error> {
        let bytes = self.read(file, collection_file::MAGIC, limits::COLLECTION_FILE)?;
        match bytes {
            Some(Ok(bytes)) => counters.add_broken(file, &bytes),
            Some(Err(_)) => drop(counters.uncounted.insert(file.to_owned())),
            None => {}
        }

        Ok(())
    }
}
