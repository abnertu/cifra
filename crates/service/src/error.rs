//! The errors that a client gets.

use operculum_transport::Error as TransferError;
use zbus::{DBusError, fdo};

use crate::keyring::Refusal;

/// An error reply. No text of it holds a label, an attribute or a secret.
#[derive(Debug, DBusError)]
#[zbus(prefix = "org.freedesktop.Secret.Error")]
pub enum Error {
    /// An error of the bus, or one with a name of `org.freedesktop.DBus.Error`.
    #[zbus(error)]
    Bus(zbus::Error),
    /// The object must be unlocked before this action.
    IsLocked(String),
    /// The session does not exist, or it belongs to another client.
    NoSession(String),
    /// No such item, collection or prompt exists.
    NoSuchObject(String),
}

impl Error {
    /// The client sent a value that the call does not accept.
    pub fn invalid(reason: &str) -> Self {
        fdo::Error::InvalidArgs(reason.to_owned()).into()
    }

    /// The draft has this member, and the daemon does not.
    pub fn not_supported(what: &str) -> Self {
        fdo::Error::NotSupported(format!("{what} is not supported")).into()
    }

    /// The client uses more of the daemon than one client can.
    pub fn limit(reason: &str) -> Self {
        fdo::Error::LimitsExceeded(reason.to_owned()).into()
    }

    /// The daemon has a fault.
    pub fn fault(reason: &str) -> Self {
        fdo::Error::Failed(reason.to_owned()).into()
    }
}

impl From<fdo::Error> for Error {
    fn from(error: fdo::Error) -> Self {
        Self::Bus(error.into())
    }
}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::IsLocked => Self::IsLocked("the collection is locked".to_owned()),
            Refusal::NoSuchObject => {
                Self::NoSuchObject("no such item or collection exists".to_owned())
            }
        }
    }
}

impl From<TransferError> for Error {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::Invalid => Self::invalid("the session does not accept this value"),
            TransferError::NoRandom => Self::fault("the system gave no random bytes"),
        }
    }
}
