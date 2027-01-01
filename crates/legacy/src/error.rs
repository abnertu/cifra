//! Why a keyring file is refused.

use std::collections::BTreeMap;
use std::fmt;

use cifra_crypto::Fault;

/// Why the reader gives no item. No text of it holds a byte of the file.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The file is of another kind, which this text names.
    Kind(&'static str),
    /// The file has records that the reader does not know.
    Unknown(Unknown),
    /// The file passes this limit.
    Limit(&'static str),
    /// A length, a count or a text does not fit the format.
    Damaged,
    /// The password is wrong, or the encrypted part was changed. Nothing tells the two apart.
    Password,
    /// The library or the system failed.
    Fault(Fault),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kind(kind) => formatter.write_str(kind),
            Self::Unknown(unknown) => unknown.fmt(formatter),
            Self::Limit(rule) => formatter.write_str(rule),
            Self::Damaged => formatter.write_str("the file is damaged"),
            Self::Password => formatter.write_str("the password is wrong, or the file was changed"),
            Self::Fault(fault) => fault.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

/// The number of unknown records of each kind.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unknown(BTreeMap<&'static str, usize>);

impl Unknown {
    /// The number of the records.
    #[must_use]
    pub fn count(&self) -> usize {
        self.0
            .values()
            .fold(0, |sum, count| sum.saturating_add(*count))
    }

    /// Count a record when `is_unknown` holds.
    pub(crate) fn note(&mut self, is_unknown: bool, kind: &'static str) {
        if is_unknown {
            let count = self.0.entry(kind).or_default();
            *count = count.saturating_add(1);
        }
    }

    /// An error when a record was counted.
    pub(crate) fn check(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Unknown(self))
        }
    }
}

impl fmt::Display for Unknown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unknown records: {} (", self.count())?;
        for (place, (kind, count)) in self.0.iter().enumerate() {
            let comma = if place == 0 { "" } else { ", " };
            write!(formatter, "{comma}{kind}: {count}")?;
        }

        formatter.write_str(")")
    }
}
