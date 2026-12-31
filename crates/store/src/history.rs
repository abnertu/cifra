//! The older generations of a collection. `docs/durability.md` gives the reason of each step.
//!
//! A file of the history is a copy with its own sync, and never a second name of the current
//! file. One bad block then takes one of them.

use crate::error::Error;
use crate::store::{FileState, Held, Report, SUFFIX, Store};
use crate::{Failure, collection_file};

/// The name of the file with the generation before the last change.
fn prev(file: &str) -> String {
    format!("{file}.prev")
}

/// The name of the collection that a file of the history belongs to. `None` for another file.
fn owner(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".prev")?.strip_suffix(SUFFIX)?;

    collection_file::is_name(stem).then_some(stem)
}

/// Whether the file is an older one of a collection.
pub fn is_history(name: &str) -> bool {
    owner(name).is_some()
}

impl Store {
    /// Check each file of the history. `current` holds the reports of the collections.
    pub(crate) fn check_history(
        &self,
        current: &[Report],
        mut check: impl FnMut(&str, &[u8]) -> Result<FileState, Failure>,
    ) -> Result<Vec<Report>, Error> {
        let mut names = self.file_names()?;
        names.retain(|name| is_history(name));
        let mut reports = Vec::new();
        for name in names {
            let Some(stem) = owner(&name) else {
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
}

impl Held {
    /// Keep the bytes of the current file, which is about to get a new generation.
    ///
    /// # Errors
    ///
    /// Each error of a write. No file of the history is half written then.
    pub(crate) fn keep(&self, file: &str, bytes: &[u8]) -> Result<(), Error> {
        self.write_history(file, &prev(file), bytes)
    }

    /// Write one file of the history. The sync of the directory comes with the change.
    fn write_history(&self, file: &str, name: &str, bytes: &[u8]) -> Result<(), Error> {
        self.put(&format!(".{file}.history.new"), name, bytes)
            .map(drop)
    }
}
