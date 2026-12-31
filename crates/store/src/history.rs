//! The older generations of a collection. `docs/durability.md` gives the reason of each step.
//!
//! A file of the history is a copy with its own sync, and never a second name of the current
//! file. One bad block then takes one of them.

use std::collections::BTreeSet;
use std::io;

use rustix::io::Errno;

use crate::collection_file::Numbers;
use crate::error::Error;
use crate::store::{FileState, Held, Report, SUFFIX, Store};
use crate::{Collection, CollectionFile, Failure, collection_file, limits};

/// The most whole snapshots that a change leaves.
const SNAPSHOTS: usize = 7;

/// What an older file of a collection is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The generation before the last change.
    Prev,
    /// The last generation of a day.
    Snapshot(u64),
}

impl Kind {
    /// The name of such a file, beside the file of the collection.
    pub(crate) fn name(self, file: &str) -> String {
        match self {
            Self::Prev => format!("{file}.prev"),
            Self::Snapshot(generation) => format!("{file}.snapshot.{generation}"),
        }
    }

    /// The collection and the kind that a name stands for. `None` for a file of another kind.
    pub(crate) fn of(name: &str) -> Option<(&str, Self)> {
        let (stem, rest) = name.split_once(SUFFIX)?;
        let kind = match rest.strip_prefix('.')? {
            "prev" => Self::Prev,
            rest => Self::Snapshot(rest.strip_prefix("snapshot.")?.parse().ok()?),
        };
        // One file has one name, so `snapshot.01` is none.
        let is_own = kind.name(&format!("{stem}{SUFFIX}")) == name;

        (is_own && collection_file::is_name(stem)).then_some((stem, kind))
    }
}

/// Whether the file is an older one of a collection.
pub fn is_history(name: &str) -> bool {
    Kind::of(name).is_some()
}

/// The name of a broken file that a `recover` moved away.
pub fn refused(file: &str, number: u64) -> String {
    format!("{file}.refused.{number}")
}

/// Whether [`refused`] gives this name.
pub fn is_refused(name: &str, file: &str) -> bool {
    name.strip_prefix(file)
        .and_then(|rest| rest.strip_prefix(".refused."))
        .and_then(|number| number.parse().ok())
        .is_some_and(|number| refused(file, number) == name)
}

/// A file whose checksum holds.
pub struct Older {
    pub bytes: Vec<u8>,
    pub numbers: Numbers,
}

/// The number of the UTC day.
fn day(time: u64) -> u64 {
    time / 86_400
}

impl Store {
    /// Check each file of the history. `current` holds the reports of the collections.
    pub(crate) fn check_history(
        &self,
        current: &[Report],
        mut check: impl FnMut(&str, &[u8]) -> Result<FileState, Failure>,
    ) -> Result<Vec<Report>, Error> {
        let mut reports = Vec::new();
        for name in self.file_names()? {
            let Some((stem, _)) = Kind::of(&name) else {
                continue;
            };
            let Some(mut report) = self.check_file(&name, stem, &mut check)? else {
                continue;
            };
            let file = format!("{stem}{SUFFIX}");
            let newest = current.iter().find(|report| report.file == file);
            if let (
                FileState::Whole { generation, count },
                Some(FileState::Whole {
                    generation: newest, ..
                }),
            ) = (report.state, newest.map(|report| report.state))
                && generation > newest
            {
                report.state = FileState::Above { generation, count };
            }

            reports.push(report);
        }

        Ok(reports)
    }

    /// The names of the history of a collection.
    pub(crate) fn history(&self, collection: &Collection) -> Result<Vec<(String, Kind)>, Error> {
        let names = self.file_names()?;

        Ok(names
            .into_iter()
            .filter_map(|name| {
                let (stem, kind) = Kind::of(&name)?;
                let is_own = stem == collection.name();

                is_own.then_some((name, kind))
            })
            .collect())
    }

    /// Read an older file. `None` when it is missing or its checksum does not hold.
    pub(crate) fn older(
        &self,
        name: &str,
        collection: &Collection,
    ) -> Result<Option<Older>, Error> {
        let bytes = self.read(name, collection_file::MAGIC, limits::COLLECTION_FILE)?;

        let Some(Ok(bytes)) = bytes else {
            return Ok(None);
        };
        let numbers = CollectionFile::parse(&bytes).ok().and_then(|file| {
            file.check_place(collection.name(), collection.store_id())
                .is_ok()
                .then(|| file.numbers())
        });

        Ok(numbers.map(|numbers| Older { bytes, numbers }))
    }

    /// The highest generation of the whole older files, for the next one to go above it. It is 0
    /// without such a file.
    pub(crate) fn highest_generation(&self, collection: &Collection) -> Result<u64, Error> {
        let mut highest = 0;
        for (name, _) in self.history(collection)? {
            if let Some(older) = self.older(&name, collection)?
                // Nothing authenticates the number here. The last one would stop each change.
                && older.numbers.generation < limits::COUNTER
            {
                highest = highest.max(older.numbers.generation);
            }
        }

        Ok(highest)
    }
}

/// What a change did for the history, before its own write.
pub struct Kept {
    /// The snapshots that this change wrote. `.prev` has the same bytes as the last one.
    snapshots: Vec<String>,
    /// The first fault.
    result: Result<(), Error>,
}

impl Kept {
    /// Note a fault, and go on.
    fn note(&mut self, result: Result<(), Error>) {
        if self.result.is_ok() {
            self.result = result;
        }
    }
}

impl Held {
    /// Keep the bytes of the current file, which is about to get a new generation. `is_first`
    /// asks for a second try of a snapshot that failed. A crash can leave one too.
    pub(crate) fn keep(
        &self,
        file: &str,
        old: &Older,
        collection: &Collection,
        is_first: bool,
    ) -> Kept {
        let mut kept = Kept {
            snapshots: Vec::new(),
            result: Ok(()),
        };
        // Without the names, a snapshot can be written again. That costs time and no file.
        let names: BTreeSet<_> = match self.history(collection) {
            Ok(names) => names.into_iter().map(|(name, _)| name).collect(),
            Err(error) => {
                kept.note(Err(error));

                BTreeSet::new()
            }
        };
        let mut is_prev_free = true;
        if is_first {
            match self.try_again(file, old, collection, &names) {
                Ok(name) => kept.snapshots.extend(name),
                Err(error) => {
                    kept.note(Err(error));
                    is_prev_free = false;
                }
            }
        }

        let name = Kind::Snapshot(old.numbers.generation).name(file);
        if day(collection.modified()) != day(old.numbers.modified) && !names.contains(&name) {
            let written = self.write_history(file, &name, &old.bytes);
            if written.is_ok() {
                kept.snapshots.push(name);
            }

            kept.note(written);
        }

        // `.prev` can be the only file with its generation.
        if is_prev_free {
            kept.note(self.write_history(file, &Kind::Prev.name(file), &old.bytes));
        }

        kept
    }

    /// Make a snapshot of `.prev` when it is the last generation of its day and has none.
    fn try_again(
        &self,
        file: &str,
        old: &Older,
        collection: &Collection,
        names: &BTreeSet<String>,
    ) -> Result<Option<String>, Error> {
        let Some(prev) = self.older(&Kind::Prev.name(file), collection)? else {
            return Ok(None);
        };
        let name = Kind::Snapshot(prev.numbers.generation).name(file);
        if day(prev.numbers.modified) >= day(old.numbers.modified) || names.contains(&name) {
            return Ok(None);
        }

        self.write_history(file, &name, &prev.bytes)?;
        // The next step replaces `.prev`, and a power loss must keep one of the two.
        self.files
            .sync_directory()
            .map_err(Error::at("sync the directory of a snapshot"))?;

        Ok(Some(name))
    }

    /// Remove a snapshot of this change from a full disk, so that the change has its room. Returns
    /// whether one went.
    pub(crate) fn drop_snapshot(&self, kept: &mut Kept, error: &Error) -> bool {
        let Error::Io { step, error } = error else {
            return false;
        };
        let code = error.raw_os_error().unwrap_or_default();
        if ![Errno::NOSPC, Errno::DQUOT].contains(&Errno::from_raw_os_error(code)) {
            return false;
        }

        let Some(name) = kept.snapshots.pop() else {
            return false;
        };
        // The next try tells whether this made room.
        let _ = self.files.unlink(&name);
        kept.note(Err(Error::Io {
            step,
            error: io::Error::from_raw_os_error(code),
        }));

        true
    }

    /// Remove the whole snapshots beyond the newest ones, after a change that wrote one and that
    /// no power loss takes away.
    pub(crate) fn finish(
        &self,
        mut kept: Kept,
        collection: &Collection,
        is_durable: bool,
    ) -> Result<(), Error> {
        if is_durable && !kept.snapshots.is_empty() {
            kept.note(self.prune(collection, None));
        }

        kept.result
    }

    /// Remove the whole snapshots beyond the newest ones, but not `spared`. This one is the way
    /// back from a `recover`, also when its number is low.
    pub(crate) fn prune(&self, collection: &Collection, spared: Option<&str>) -> Result<(), Error> {
        let mut snapshots = Vec::new();
        for (name, kind) in self.history(collection)? {
            if kind != Kind::Prev
                && Some(name.as_str()) != spared
                && let Some(older) = self.older(&name, collection)?
            {
                snapshots.push((older.numbers.generation, name));
            }
        }

        snapshots.sort_unstable();
        let extra = snapshots.len().saturating_sub(SNAPSHOTS);
        for (_, name) in snapshots.into_iter().take(extra) {
            self.files
                .unlink(&name)
                .map_err(Error::at("remove an old snapshot"))?;
        }

        Ok(())
    }

    /// Write one file of the history. The sync of the directory comes with the change.
    pub(crate) fn write_history(&self, file: &str, name: &str, bytes: &[u8]) -> Result<(), Error> {
        self.put(&format!(".{file}.history.new"), name, bytes)
            .map(drop)
    }
}
