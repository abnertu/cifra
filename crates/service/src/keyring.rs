//! What the interfaces need from a store of items.

use std::collections::HashMap;
use std::{fmt, io};

use cifra_store::{Failure, Meta, Secret};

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

/// A store of collections and items.
///
/// Each change can also give `Refusal::Limit`, `Refusal::Invalid` or `Refusal::Storage`.
///
/// One task owns it, so no operation runs beside another (ADR 0006). A panic in an
/// operation ends the daemon.
pub trait Keyring: Send + 'static {
    /// The names of the collections.
    fn collections(&self) -> Vec<String>;

    /// The collection with this alias.
    fn alias(&self, alias: &str) -> Option<String>;

    /// The open parts of a collection.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn collection(&self, name: &str) -> Result<CollectionInfo, Refusal>;

    /// The items of a collection that have each of these attributes, also when it is locked.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn search(&self, collection: &str, attributes: &Attributes) -> Result<Vec<ItemId>, Refusal>;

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
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`.
    fn lock(&mut self, collection: &str) -> Result<bool, Refusal>;

    /// Set the label of a collection.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn rename(&mut self, collection: &str, label: String) -> Result<(), Refusal>;

    /// Store an item. With `replace`, it takes the place of an item that has exactly the same
    /// attributes.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn store(&mut self, collection: &str, item: NewItem, replace: bool) -> Result<Stored, Refusal>;

    /// Change one part of an item.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn edit(&mut self, id: &ItemId, edit: Edit) -> Result<(), Refusal>;

    /// Remove an item.
    ///
    /// # Errors
    ///
    /// `Refusal::NoSuchObject`, or `Refusal::IsLocked`.
    fn delete(&mut self, id: &ItemId) -> Result<(), Refusal>;
}
