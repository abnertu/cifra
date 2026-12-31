//! The older generations of a collection. `docs/durability.md` gives the reason of each step.
//!
//! A file of the history is a copy with its own sync, and never a second name of the current
//! file. One bad block then takes one of them.

use std::{io, mem};

use rustix::io::Errno;

use crate::collection_file::Numbers;
use crate::error::Error;
use crate::store::{FileState, Held, Report, SUFFIX, Store};
use crate::{Collection, Failure, collection_file, limits};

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

/// The collection of a broken file that has a name of [`refused`].
pub fn refused_stem(name: &str) -> Option<&str> {
    let (stem, rest) = name.split_once(SUFFIX)?;
    let number = rest.strip_prefix(".refused.")?.parse().ok()?;
    let is_own = refused(&format!("{stem}{SUFFIX}"), number) == name;

    (is_own && collection_file::is_name(stem)).then_some(stem)
}

/// A file whose checksum and MAC hold.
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

    /// Read an older file. `None` when it is missing, or its checksum or its MAC does not hold.
    pub(crate) fn older(
        &self,
        name: &str,
        collection: &Collection,
    ) -> Result<Option<Older>, Error> {
        let bytes = self.read(name, collection_file::MAGIC, limits::COLLECTION_FILE)?;

        Ok(bytes.and_then(Result::ok).and_then(|bytes| {
            let numbers = collection.numbers_of_version(&bytes)?;

            Some(Older { bytes, numbers })
        }))
    }

    /// Make the next generation and the next item ID go above those of each whole older file. A
    /// person can have put an old current file back. This reads the files only for the first
    /// change, or after a fault of the history.
    ///
    /// An insert takes its ID from the collection, so this comes before the change.
    pub(crate) fn raise_numbers(&self, collection: &mut Collection) -> Result<(), Error> {
        if collection.source().is_none() || !collection.is_history_pending() {
            return Ok(());
        }

        for (name, _) in self.history(collection)? {
            if let Some(older) = self.older(&name, collection)? {
                collection.raise_numbers(older.numbers);
            }
        }

        Ok(())
    }
}

/// What a change did for the history, before its own write.
pub struct Kept {
    /// The snapshots that this change wrote.
    snapshots: Vec<String>,
    /// The files to give up on a full disk, the last one first.
    copies: Vec<String>,
    /// Whether the last of these is a snapshot that alone has the bytes of the current file,
    /// because the write of `.prev` failed.
    is_only_copy: bool,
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
            copies: Vec::new(),
            is_only_copy: false,
            result: Ok(()),
        };
        let prev = Kind::Prev.name(file);
        let mut is_prev_free = true;
        if is_first {
            match self.keep_prev(file, old, collection) {
                Ok(Some(name)) => {
                    kept.snapshots.push(name);
                    kept.copies.push(prev.clone());
                }
                Ok(None) => {}
                Err(error) => {
                    kept.note(Err(error));
                    is_prev_free = false;
                }
            }
        }

        let mut has_snapshot = false;
        if day(collection.modified()) != day(old.numbers.modified) {
            let name = Kind::Snapshot(old.numbers.generation).name(file);
            match self.write_snapshot(file, &name, &old.bytes) {
                Ok(true) => {
                    kept.snapshots.push(name.clone());
                    kept.copies.push(name);
                    has_snapshot = true;
                }
                Ok(false) => {}
                Err(error) => kept.note(Err(error)),
            }
        }

        // `.prev` can be the only file with its generation.
        if is_prev_free {
            let written = self.write_history(file, &prev, &old.bytes);
            kept.is_only_copy = has_snapshot && written.is_err();
            kept.note(written);
        }

        kept
    }

    /// Make a snapshot of `.prev`, when it is the last generation of its day, or a person put an
    /// older file back below it. Returns the name of a new snapshot.
    fn keep_prev(
        &self,
        file: &str,
        old: &Older,
        collection: &Collection,
    ) -> Result<Option<String>, Error> {
        let Some(prev) = self.older(&Kind::Prev.name(file), collection)? else {
            return Ok(None);
        };
        let is_above = prev.numbers.generation > old.numbers.generation;
        if !is_above && day(prev.numbers.modified) >= day(old.numbers.modified) {
            return Ok(None);
        }

        let name = Kind::Snapshot(prev.numbers.generation).name(file);
        let is_new = match self.write_snapshot(file, &name, &prev.bytes) {
            // `status` reports the refused file, and a newer `.prev` is worth more than this one.
            Err(Error::Occupied { .. }) if !is_above => return Ok(None),
            written => written?,
        };
        // The next step replaces `.prev`, and a power loss must keep one of the two.
        self.files
            .sync_directory()
            .map_err(Error::at("sync the directory of a snapshot"))?;

        Ok(is_new.then_some(name))
    }

    /// Write a snapshot, unless the name has these bytes already. Returns whether it wrote one.
    ///
    /// # Errors
    ///
    /// `Error::Occupied` for a file with other bytes. A whole one can be the only file with its
    /// content, and a refused one is evidence.
    pub(crate) fn write_snapshot(
        &self,
        file: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<bool, Error> {
        match self.read(name, collection_file::MAGIC, limits::COLLECTION_FILE)? {
            None => self.write_history(file, name, bytes).map(|()| true),
            Some(Ok(there)) if there == bytes => Ok(false),
            Some(_) => Err(Error::Occupied {
                file: name.to_owned(),
            }),
        }
    }

    /// Remove a copy from a full disk, so that the change has its room. Returns whether one went.
    ///
    /// A snapshot that alone has the bytes of the current file takes the place of the older
    /// `.prev`. That makes the same room.
    pub(crate) fn drop_copy(&self, file: &str, kept: &mut Kept, error: &Error) -> bool {
        let Error::Io { step, error } = error else {
            return false;
        };
        let code = error.raw_os_error().unwrap_or_default();
        if ![Errno::NOSPC, Errno::DQUOT].contains(&Errno::from_raw_os_error(code)) {
            return false;
        }

        let Some(name) = kept.copies.pop() else {
            return false;
        };
        let prev = Kind::Prev.name(file);
        let is_only_copy = mem::take(&mut kept.is_only_copy);
        // The next try tells whether this made room.
        if is_only_copy && self.files.rename(&name, &prev).is_ok() {
            // Without an older `.prev`, no room came from this. The change comes before its copy.
            if !kept.copies.contains(&prev) {
                kept.copies.push(prev);
            }
        } else {
            let _ = self.files.unlink(&name);
        }

        kept.snapshots.retain(|snapshot| *snapshot != name);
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
            let pruned = self.prune(collection, &kept.snapshots);
            kept.note(pruned);
        }

        kept.result
    }

    /// Remove the whole snapshots beyond the newest ones, but not `spared`. The change just
    /// wrote these, and their numbers can be low.
    fn prune(&self, collection: &Collection, spared: &[String]) -> Result<(), Error> {
        let mut snapshots = Vec::new();
        for (name, kind) in self.history(collection)? {
            if kind != Kind::Prev
                && let Some(older) = self.older(&name, collection)?
            {
                snapshots.push((older.numbers.generation, name));
            }
        }

        snapshots.sort_unstable();
        let extra = snapshots.len().saturating_sub(SNAPSHOTS);
        let names = snapshots.into_iter().map(|(_, name)| name);
        for name in names.filter(|name| !spared.contains(name)).take(extra) {
            self.files
                .unlink(&name)
                .map_err(Error::at("remove an old snapshot"))?;
        }

        Ok(())
    }

    /// Write one file of the history. The sync of the directory comes with the change.
    fn write_history(&self, file: &str, name: &str, bytes: &[u8]) -> Result<(), Error> {
        self.put(&format!(".{file}.history.new"), name, bytes)
            .map(drop)
    }
}
