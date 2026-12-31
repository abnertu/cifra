//! The reasons to refuse a file or a change.

use std::fmt;

use cifra_crypto::Fault;

/// Why a reader refuses a file. The names are part of the format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// No regular file, or a size that does not fit the content.
    Length,
    /// The system cannot read the file or its data.
    Unreadable,
    /// Another magic.
    Magic,
    /// A version that this program does not know. Never write over such a file.
    Version,
    /// A decayed or torn file.
    Checksum,
    /// A count, a size or a counter outside its range.
    Limit,
    /// The cost of a slot outside its limits.
    Cost,
    /// IDs or hashes that are not ascending.
    Order,
    /// A name or a label with a character that it cannot have.
    Text,
    /// A file of another store or with the name of another collection.
    Foreign,
    /// A wrong password or a changed key file. Nothing tells the two apart.
    Password,
    /// A changed collection file.
    Mac,
    /// A part that does not open or breaks a rule of its content.
    Sealed,
    /// Hashes that are not those of the attributes.
    Index,
}

impl Reason {
    /// Each reason, in the order of the document.
    pub const ALL: [Self; 14] = [
        Self::Length,
        Self::Unreadable,
        Self::Magic,
        Self::Version,
        Self::Checksum,
        Self::Limit,
        Self::Cost,
        Self::Order,
        Self::Text,
        Self::Foreign,
        Self::Password,
        Self::Mac,
        Self::Sealed,
        Self::Index,
    ];

    /// The name of the reason in the document.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::Unreadable => "unreadable",
            Self::Magic => "magic",
            Self::Version => "version",
            Self::Checksum => "checksum",
            Self::Limit => "limit",
            Self::Cost => "cost",
            Self::Order => "order",
            Self::Text => "text",
            Self::Foreign => "foreign",
            Self::Password => "password",
            Self::Mac => "mac",
            Self::Sealed => "sealed",
            Self::Index => "index",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Why one file does not open, or why a change of it is not possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The file breaks a rule of the format.
    Refused(Reason),
    /// The change would pass this limit of the format.
    Limit(&'static str),
    /// The change would break this other rule of the format.
    Invalid(&'static str),
    /// The library or the system failed. This says nothing about the file or the password.
    Fault(Fault),
}

impl From<Reason> for Failure {
    fn from(reason: Reason) -> Self {
        Self::Refused(reason)
    }
}

impl From<Fault> for Failure {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => write!(formatter, "refused ({reason})"),
            Self::Limit(rule) | Self::Invalid(rule) => {
                write!(formatter, "the store does not accept it: {rule}")
            }
            Self::Fault(fault) => fault.fmt(formatter),
        }
    }
}

impl std::error::Error for Failure {}
