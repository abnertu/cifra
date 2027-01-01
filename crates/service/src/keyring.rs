//! What the interfaces need from a store of items.

use std::collections::HashMap;
use std::{fmt, io};

use cifra_control::{Code, Report};
use cifra_store::{Error, Failure, KeyChange, Meta, NewStore, Secret, Unlocked};

/// The collection that has the alias [`DEFAULT`].
pub const LOGIN: &str = "login";

/// The alias that a client uses when it names no collection.
pub const DEFAULT: &str = "default";

/// The label of `login` while no file gives one.
pub const LOGIN_LABEL: &str = "Login";

/// The lookup attributes of an item, by name.
pub type Attributes = HashMap<String, String>;

/// The reason why a keyring refuses an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The collection is locked.
    IsLocked,
    /// The keyring has no such item or collection.
    NoSuchObject,
    /// The value or the collection would pass this limit.
    Limit(&'static str),
    /// The value breaks this rule.
    Invalid(&'static str),
    /// The disk or its files keep the operation from its end.
    Storage(StorageFault),
    /// The library or the system failed.
    Fault(&'static str),
}

impl From<Failure> for Refusal {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Limit(rule) => Self::Limit(rule),
            Failure::Invalid(rule) => Self::Invalid(rule),
            Failure::Refused(_) => Self::Fault("a part of an item does not open"),
            Failure::Fault(_) => Self::Fault("the cryptography or the memory failed"),
        }
    }
}

/// What the disk refused. The text is the one that a client gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFault {
    /// The disk is full, or the quota of the user is.
    NoSpace,
    /// The file system takes no write.
    ReadOnly,
    /// The disk reported an error.
    InputOutput,
    /// Another call of the system failed.
    Other {
        /// What the call was for.
        step: &'static str,
        /// The number of the error, when the system gave one.
        code: Option<i32>,
    },
    /// Another program changed the files.
    Changed,
    /// No key file is usable, so no password opens the store again.
    NoKeyFile,
    /// The change is in place, and a power loss can take it back.
    NotDurable,
    /// A file has a fault, so the collection is not served.
    Stopped,
}

impl fmt::Display for StorageFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoSpace => formatter.write_str("no space"),
            Self::ReadOnly => formatter.write_str("read-only"),
            Self::InputOutput => formatter.write_str("input/output"),
            Self::Other { step, code: None } => write!(formatter, "cannot {step}"),
            Self::Other {
                step,
                code: Some(code),
            } => write!(
                formatter,
                "cannot {step}: {}",
                io::Error::from_raw_os_error(code)
            ),
            Self::Changed => formatter.write_str("changed"),
            Self::NoKeyFile => formatter.write_str("no key file"),
            Self::NotDurable => formatter.write_str("not durable"),
            Self::Stopped => formatter.write_str("stopped: run cifra status"),
        }
    }
}

/// The place of an item. Both parts hold only the characters `A-Z`, `a-z`, `0-9` and `_`,
/// because they are elements of its object path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ItemId {
    /// The name of the collection.
    pub collection: String,
    /// The name of the item in its collection. No later item gets it again.
    pub name: String,
}

/// An item that a search found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The place of the item.
    pub id: ItemId,
    /// The time of the last change, in seconds since 1970.
    pub modified: u64,
}

/// The open parts of a collection.
pub struct CollectionInfo {
    /// The label that a program shows.
    pub label: String,
    /// Whether the collection refuses its secrets and each change.
    pub locked: bool,
    /// The time of the creation, in seconds since 1970.
    pub created: u64,
    /// The time of the last change, in seconds since 1970.
    pub modified: u64,
    /// The items, the oldest first.
    pub items: Vec<ItemId>,
}

/// The parts of an item without its secret.
pub struct ItemInfo {
    /// The label and the lookup attributes. Both are empty while the item hides them.
    pub meta: Meta,
    /// Whether the collection of the item is locked.
    pub locked: bool,
    /// The time of the creation, in seconds since 1970.
    pub created: u64,
    /// The time of the last change, in seconds since 1970.
    pub modified: u64,
}

/// An item that a client stores.
pub struct NewItem {
    /// The label and the lookup attributes.
    pub meta: Meta,
    /// The secret with the type of its content.
    pub secret: Secret,
}

/// A change of one item.
pub enum Edit {
    /// Set the label.
    Label(String),
    /// Replace all attributes.
    Attributes(Attributes),
    /// Replace the secret.
    Secret(Secret),
}

impl Edit {
    /// The new label and attributes, or the new secret, of an item that has `old` now.
    ///
    /// # Errors
    ///
    /// `Refusal::Limit` and `Refusal::Invalid`.
    pub fn apply(self, old: &Meta) -> Result<(Option<Meta>, Option<Secret>), Refusal> {
        Ok(match self {
            Self::Label(label) => (Some(Meta::new(&label, old.attributes())?), None),
            Self::Attributes(attributes) => (Some(meta(old.label(), &attributes)?), None),
            Self::Secret(secret) => (None, Some(secret)),
        })
    }
}

/// A label with attributes, inside the limits of the store.
///
/// # Errors
///
/// `Refusal::Limit` and `Refusal::Invalid`.
pub fn meta(label: &str, attributes: &Attributes) -> Result<Meta, Refusal> {
    Ok(Meta::new(label, pairs(attributes))?)
}

/// The names and the values of attributes.
pub fn pairs(attributes: &Attributes) -> impl Iterator<Item = (&str, &str)> {
    attributes
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
}

/// The result of storing an item.
pub enum Stored {
    /// The keyring has a new item.
    Created(ItemId),
    /// The item replaced one with the same attributes and took its place.
    Replaced(ItemId),
}

/// The value of a change, which is in place.
pub struct Applied<T> {
    /// What the change made.
    pub value: T,
    /// Whether it survives a power loss. Otherwise its client must hear an error.
    pub durable: bool,
}

impl<T> Applied<T> {
    /// A change of a keyring that has no disk.
    pub fn in_memory(value: T) -> Self {
        Self {
            value,
            durable: true,
        }
    }

    /// Keep whether the change is durable, with another value.
    pub fn map<U>(self, change: impl FnOnce(T) -> U) -> Applied<U> {
        Applied {
            value: change(self.value),
            durable: self.durable,
        }
    }
}

/// What a client does with the password of the login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Open the keyring, and keep only this password.
    LogIn,
    /// Add it to an open keyring.
    Add,
    /// Open the keyring with an old password, and add it.
    Repair,
}

/// The state of the key file.
pub enum KeyState {
    /// The keyring is open with this key file.
    Open(Unlocked),
    /// The keyring is locked.
    Locked,
    /// The directory holds no store.
    NoStore,
    /// A file has a fault.
    Stopped,
}

/// What the password hashes gave.
pub enum Proof {
    /// The first files of a store.
    NewStore(NewStore),
    /// The key file that opened, and the next one.
    Change(KeyChange),
}

/// Why an unlock opened nothing, for the client of the control socket.
#[derive(Debug, PartialEq, Eq)]
pub struct OpenFault {
    /// The code of the answer.
    pub code: Code,
    /// One line that names the fault.
    pub text: String,
}

impl OpenFault {
    /// The answer of a keyring without a store.
    fn no_store() -> Self {
        Self {
            code: Code::NoStore,
            text: "no store: this keyring lives in memory".to_owned(),
        }
    }
}

/// The state of a store. It holds no label, no attribute and no secret.
pub struct StoreReport {
    /// Whether the directory holds a store.
    pub has_store: bool,
    /// One line for each file and for the writes.
    pub lines: Report,
}

/// A store of collections and items.
///
/// Each change can also give `Refusal::Limit`, `Refusal::Invalid` or `Refusal::Storage`. After
/// a refusal, the keyring is as before.
///
/// One task owns it, so no operation runs beside another (ADR 0006). A panic in an
/// operation ends the daemon.
pub trait Keyring: Send + 'static {
    /// Whether each collection is served. An answer about all collections would otherwise hide
    /// the fault of one.
    ///
    /// # Errors
    ///
    /// `Refusal::Storage`.
    fn ready(&self) -> Result<(), Refusal> {
        Ok(())
    }

    /// The names of the collections that are served.
    fn collections(&self) -> Vec<String>;

    /// The collection with this alias, also when it is stopped.
    ///
    /// # Errors
    ///
    /// `Refusal::Storage`.
    fn alias(&self, alias: &str) -> Result<Option<String>, Refusal>;

    /// The open parts of a collection.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn collection(&self, name: &str) -> Result<CollectionInfo, Refusal>;

    /// The label of a collection, and whether it is locked.
    ///
    /// A stopped collection answers as a locked one. A client then waits at a prompt. Chromium takes
    /// an error here as the end of its key, and removes its cookies.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn front(&self, name: &str) -> Result<(String, bool), Refusal> {
        let info = self.collection(name)?;

        Ok((info.label, info.locked))
    }

    /// The items of a collection that have each of these attributes, also when it is locked. The
    /// newest one comes first, because a client such as `secret-tool lookup` takes the first one.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn search(&self, collection: &str, attributes: &Attributes) -> Result<Vec<Found>, Refusal>;

    /// The parts of an item without its secret.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn item(&self, id: &ItemId) -> Result<ItemInfo, Refusal>;

    /// The secret of an item.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn secret(&self, id: &ItemId) -> Result<Secret, Refusal>;

    /// Lock a collection, unless it is one that stays open. Return whether it is locked now.
    ///
    /// A keyring with a store first brings back a file that the disk lost. A fault of that write
    /// stops no lock.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn lock(&mut self, collection: &str) -> Result<bool, Refusal>;

    /// Set the label of a collection.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn rename(&mut self, collection: &str, label: String) -> Result<Applied<()>, Refusal>;

    /// Store an item. With `replace`, it takes the place of an item that has exactly the same
    /// attributes.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn store(
        &mut self,
        collection: &str,
        item: NewItem,
        replace: bool,
    ) -> Result<Applied<Stored>, Refusal>;

    /// Change one part of an item.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn edit(&mut self, id: &ItemId, edit: Edit) -> Result<Applied<()>, Refusal>;

    /// Remove an item.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn delete(&mut self, id: &ItemId) -> Result<Applied<()>, Refusal>;

    /// Open the collections with the key file that a password opened, or take the reason why
    /// none did.
    ///
    /// # Errors
    ///
    /// The code and the text for the client.
    fn open(&mut self, hashed: Result<Unlocked, Error>) -> Result<(), OpenFault> {
        drop(hashed);

        Err(OpenFault::no_store())
    }

    /// Refuse a password before its hash while another program is in the place of this keyring.
    ///
    /// # Errors
    ///
    /// The code and the text for the client.
    fn require_store(&self) -> Result<(), OpenFault> {
        Ok(())
    }

    /// The state of the key file, for a password hash on another thread.
    fn key_state(&self) -> KeyState {
        KeyState::NoStore
    }

    /// Take the password of the login, after its hash.
    ///
    /// # Errors
    ///
    /// The code and the text for the client.
    fn take_password(&mut self, act: Act, proof: Result<Proof, Error>) -> Result<(), OpenFault> {
        let _ = (act, proof);

        Err(OpenFault::no_store())
    }

    /// The state of the store. `None` for a keyring without one.
    fn report(&self) -> Option<StoreReport> {
        None
    }
}
