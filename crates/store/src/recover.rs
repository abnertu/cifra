//! Bring back an older generation of a collection. `docs/durability.md` gives the reason of each
//! step.

use std::collections::BTreeSet;
use std::iter;

use rustix::io::Errno;

use crate::collection_file::Numbers;
use crate::error::Error;
use crate::history::{self, Kind};
use crate::store::{FileState, Held, Report, SUFFIX};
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
    /// The files whose numbers did not count. A header does not parse, or its numbers leave no
    /// room for a next one.
    pub uncounted: BTreeSet<String>,
    /// The result of the sync that keeps the new file through a power loss.
    pub durable: Result<(), Error>,
    /// The result of the removal of the oldest snapshots.
    pub pruned: Result<(), Error>,
}

/// The highest numbers in the headers of the files of a collection.
#[derive(Default)]
struct Counters {
    generation: u64,
    next_id: u64,
    uncounted: BTreeSet<String>,
}

impl Counters {
    fn add(&mut self, file: &str, numbers: Numbers) {
        // Nothing authenticates most of these numbers. The last one would stop each change.
        for (highest, number) in [
            (&mut self.generation, numbers.generation),
            (&mut self.next_id, numbers.next_id),
        ] {
            if number < limits::COUNTER {
                *highest = number.max(*highest);
            } else {
                self.uncounted.insert(file.to_owned());
            }
        }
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
        for file in self.file_names()? {
            if let Some((stem, _)) = Kind::of(&file) {
                files.push((stem.to_owned(), true, file));
            } else if let Some(stem) = file.strip_suffix(SUFFIX)
                && collection_file::is_name(stem)
            {
                files.push((stem.to_owned(), false, file));
            }
        }

        for stem in files
            .iter()
            .map(|(stem, ..)| stem.clone())
            .collect::<Vec<_>>()
        {
            let current = (stem.clone(), false, format!("{stem}{SUFFIX}"));
            if !files.contains(&current) {
                files.push(current);
            }
        }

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
    /// version. Each error of a read or a write before the new file is in its place. The older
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
        let current = match self.open_each_part(&name, stem, unlocked) {
            Ok((current, bytes)) => Some(Some((current, bytes))),
            Err(Error::Missing { .. }) => None,
            Err(Error::Refused { reason, .. }) if reason != Reason::Version => Some(None),
            Err(error) => return Err(error),
        };
        let mut counters = self.counters(&name, &collection)?;
        match &current {
            Some(Some((current, _))) => counters.add(&name, current.numbers()),
            Some(None) => self.count_broken(&name, &mut counters)?,
            None => {}
        }

        collection.restore(counters.generation, counters.next_id, time);
        let bytes = collection
            .encode()
            .map_err(|failure| Error::of_file(file, failure))?;

        let before = match current {
            Some(whole) => self.put_away(&name, whole)?,
            None => None,
        };
        let durable = self.replace(&name, &bytes)?.durable;
        collection.set_written(&bytes, None);

        Ok(Recovered {
            pruned: if durable.is_ok() {
                self.prune(&collection, before.as_deref())
            } else {
                Ok(())
            },
            durable: durable.map_err(Error::NotDurable),
            current: collection.report(name),
            before,
            uncounted: counters.uncounted,
        })
    }

    /// Give the current file or its bytes a second name. Returns that name, or `None` when the file
    /// is not there. `whole` is the file with its bytes, and is `None` for a broken file.
    fn put_away(
        &self,
        name: &str,
        whole: Option<(Collection, Vec<u8>)>,
    ) -> Result<Option<String>, Error> {
        let kept = if let Some((current, bytes)) = whole
            && let snapshot = Kind::Snapshot(current.generation()).name(name)
            && self.make_snapshot(name, &snapshot, &bytes)?
        {
            snapshot
        } else {
            let refused = self.free_name(name)?;
            // A rename would leave no current file until the new one is there, and a power loss
            // could keep neither name. Nobody writes to the file, so a second name is enough.
            match self.files.link(name, &refused) {
                Ok(()) => {}
                // The read failed for a file that is not there.
                Err(Errno::NOENT) => return Ok(None),
                Err(error) => return Err(Error::at("give the old file another name")(error)),
            }

            refused
        };
        // The next step takes the old name, and a power loss must not keep that step alone.
        self.files
            .sync_directory()
            .map_err(Error::at("sync the directory of the old file"))?;

        Ok(Some(kept))
    }

    /// Write a snapshot of the current file. Returns whether the name has these bytes now. Another
    /// whole file with this name stays, because it can be the one that comes back.
    fn make_snapshot(&self, name: &str, snapshot: &str, bytes: &[u8]) -> Result<bool, Error> {
        match self.read(snapshot, collection_file::MAGIC, limits::COLLECTION_FILE)? {
            Some(Ok(there)) if there == bytes => return Ok(true),
            Some(Ok(there)) if CollectionFile::parse(&there).is_ok() => return Ok(false),
            _ => {}
        }

        self.write_history(name, snapshot, bytes)?;

        Ok(true)
    }

    /// The first name for a broken file that no file has.
    fn free_name(&self, name: &str) -> Result<String, Error> {
        let names = self.names()?;

        iter::successors(Some(1_u64), |number| number.checked_add(1))
            .map(|number| history::refused(name, number))
            .find(|free| !names.contains(&free.clone().into_bytes()))
            .ok_or(Error::Limit("no name is free for the old file"))
    }

    /// The highest numbers of the collection. A new item must not get the ID of an item that only
    /// a lost file had.
    fn counters(&self, name: &str, collection: &Collection) -> Result<Counters, Error> {
        let mut counters = Counters::default();
        for (file, _) in self.history(collection)? {
            if let Some(older) = self.older(&file, collection)? {
                counters.add(&file, older.numbers);
            }
        }

        let names = self.names()?.into_iter();
        for file in names.filter_map(|file| String::from_utf8(file).ok()) {
            if history::is_refused(&file, name) {
                self.count_broken(&file, &mut counters)?;
            }
        }

        Ok(counters)
    }

    /// Count a file whose end can be broken. Nothing else can have its numbers.
    fn count_broken(&self, file: &str, counters: &mut Counters) -> Result<(), Error> {
        let bytes = self.read(file, collection_file::MAGIC, limits::COLLECTION_FILE)?;
        match bytes.map(|bytes| bytes.and_then(|bytes| CollectionFile::numbers_of(&bytes))) {
            Some(Ok(numbers)) => counters.add(file, numbers),
            Some(Err(_)) => drop(counters.uncounted.insert(file.to_owned())),
            None => {}
        }

        Ok(())
    }
}
