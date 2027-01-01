//! The errors of a whole store.

use std::{fmt, io};

use cifra_crypto::Fault;

use crate::{Failure, Reason};

/// Why the store does not open or does not change.
#[derive(Debug)]
pub enum Error {
    /// A file breaks a rule of the format.
    Refused {
        /// The name of the file.
        file: String,
        /// The rule.
        reason: Reason,
    },
    /// The collection has no file.
    Missing {
        /// The name of the file.
        file: String,
    },
    /// `keys` is missing, and `keys.copy` cannot replace it.
    NoKeyFile,
    /// The system cannot read `keys` now, so no change may replace it.
    KeysUnreadable,
    /// `keys` breaks this rule and can be newer than the `keys.copy` that opened, so no new
    /// password goes over it.
    KeysRefused(Reason),
    /// The change would pass this limit.
    Limit(&'static str),
    /// The change would break this other rule.
    Invalid(&'static str),
    /// The library or the system failed. This says nothing about the password.
    Fault(Fault),
    /// Another program holds the lock, or changed the key file since this one read it.
    InUse,
    /// The directory, the key file or the collection on the disk is another one than the
    /// collection in memory came from. Nothing was written.
    Changed,
    /// The directory belongs to another user, or others can enter it.
    Directory,
    /// Something else has a name that this change needs.
    Occupied {
        /// The name.
        file: String,
    },
    /// The directory of a new store holds a file that no stopped creation left.
    NotEmpty {
        /// The name of one, with each unusual character escaped.
        file: String,
    },
    /// The new file is in place, and a power loss can bring the old one back.
    NotDurable(io::Error),
    /// `keys` is new and in place, but not the copy, which can still hold a slot that the change
    /// removed.
    CopyStale(Box<Self>),
    /// A call of the system failed. The old file is in place.
    Io {
        /// What the call was for.
        step: &'static str,
        /// The error of the system.
        error: io::Error,
    },
}

impl Error {
    /// Name the file of a failure.
    pub(crate) fn of_file(file: &str, failure: impl Into<Failure>) -> Self {
        match failure.into() {
            Failure::Refused(reason) => Self::Refused {
                file: file.to_owned(),
                reason,
            },
            Failure::Limit(rule) => Self::Limit(rule),
            Failure::Invalid(rule) => Self::Invalid(rule),
            Failure::Fault(fault) => Self::Fault(fault),
        }
    }

    /// Name the step of a call that failed.
    pub(crate) fn at<E: Into<io::Error>>(step: &'static str) -> impl FnOnce(E) -> Self {
        move |error| Self::Io {
            step,
            error: error.into(),
        }
    }
}

impl Error {
    /// Whether no slot opened with the password.
    #[must_use]
    pub fn is_password(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                reason: Reason::Password,
                ..
            }
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused {
                file,
                reason: Reason::Password,
            } => write!(
                formatter,
                "{file}: refused (password): the password is wrong, or the file was changed"
            ),
            Self::Refused { file, reason } => write!(formatter, "{file}: refused ({reason})"),
            Self::Missing { file } => write!(formatter, "{file}: missing"),
            Self::NoKeyFile => {
                formatter.write_str("keys: missing, and keys.copy cannot replace it")
            }
            Self::KeysUnreadable => formatter.write_str(
                "keys: refused (unreadable). Nothing was written, because the error can pass and \
                 keys.copy can be older. To use keys.copy, move keys away and run \
                 `cifra verify --repair`",
            ),
            Self::KeysRefused(reason) => write!(
                formatter,
                "keys: refused ({reason}). Nothing was written, because keys.copy can be older. \
                 To use keys.copy, move keys away and run `cifra verify --repair`"
            ),
            Self::Limit(rule) | Self::Invalid(rule) => formatter.write_str(rule),
            Self::Fault(fault) => fault.fmt(formatter),
            Self::InUse => {
                formatter.write_str("in use: another program holds the store or changed it")
            }
            Self::Changed => formatter.write_str(
                "changed: another program changed the files of the store. Nothing was written",
            ),
            Self::Occupied { file } => write!(
                formatter,
                "{file}: something else has this name. Nothing was written over it. Move it to \
                 another place, and try again"
            ),
            Self::Directory => formatter.write_str(
                "the data directory must belong to you and have mode 0700, without a link",
            ),
            Self::NotEmpty { file } => write!(
                formatter,
                "{file}: the data directory holds this, so it takes no new store. Move it to \
                 another place, and try again"
            ),
            Self::NotDurable(error) => write!(
                formatter,
                "not durable: the new file is in place, but a power loss can bring the old one \
                 back: {error}"
            ),
            Self::CopyStale(error) => write!(
                formatter,
                "copy stale: `keys` is new and in use, but `keys.copy` is old or missing, or a \
                 power loss can make it so. An old one opens with a removed password. Run `cifra verify --repair`: {error}"
            ),
            Self::Io { step, error } => write!(formatter, "cannot {step}: {error}"),
        }
    }
}

impl std::error::Error for Error {}
