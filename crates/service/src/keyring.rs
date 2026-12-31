//! What the interfaces need from a store of items.

use std::collections::HashMap;

use operculum_crypto::SecretBytes;

/// The lookup attributes of an item, by name.
pub type Attributes = HashMap<String, String>;

/// The reason why a keyring refuses an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The collection is locked.
    IsLocked,
    /// The keyring has no such item or collection.
    NoSuchObject,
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
    /// The label that a program shows.
    pub label: String,
    /// The lookup attributes.
    pub attributes: Attributes,
    /// Whether the collection of the item is locked.
    pub locked: bool,
    /// The time of the creation, in seconds since 1970.
    pub created: u64,
    /// The time of the last change, in seconds since 1970.
    pub modified: u64,
}

/// A secret with the type that its client gave.
pub struct Secret {
    /// The secret itself.
    pub value: SecretBytes,
    /// The type of the content, such as `text/plain`.
    pub content_type: String,
}

/// An item that a client stores.
pub struct NewItem {
    /// The label that a program shows.
    pub label: String,
    /// The lookup attributes.
    pub attributes: Attributes,
    /// The secret.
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

/// The result of storing an item.
pub enum Stored {
    /// The keyring has a new item.
    Created(ItemId),
    /// The item replaced one with the same attributes and took its place.
    Replaced(ItemId),
}

/// A store of collections and items.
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
