//! The object paths of the draft, chapter 12.

use zbus::{ObjectPath, OwnedObjectPath};

use crate::keyring::{ItemId, Keyring, Refusal};

/// The object of the interface `Service`.
pub const ROOT: &str = "/org/freedesktop/secrets";
/// The parent of the collections, which are the parents of their items.
pub const COLLECTIONS: &str = "/org/freedesktop/secrets/collection";
/// The parent of the second paths of collections, such as `default`.
pub const ALIASES: &str = "/org/freedesktop/secrets/aliases";
/// The parent of the sessions.
pub const SESSIONS: &str = "/org/freedesktop/secrets/session";
/// The parent of the prompts.
pub const PROMPTS: &str = "/org/freedesktop/secrets/prompt";

/// The path `/`, which stands for no object.
pub fn none() -> OwnedObjectPath {
    ObjectPath::from_static_str_unchecked("/").into()
}

/// The path of the object `name` below `parent`. The name holds only the characters of a path
/// element, as [`ItemId`] demands.
pub fn child(parent: &str, name: &str) -> OwnedObjectPath {
    ObjectPath::from_string_unchecked(format!("{parent}/{name}")).into()
}

/// The path of an item.
pub fn item(id: &ItemId) -> OwnedObjectPath {
    child(COLLECTIONS, &format!("{}/{}", id.collection, id.name))
}

/// The name of the object at `path`, when `parent` is its parent.
pub fn name<'path>(path: &'path str, parent: &str) -> Option<&'path str> {
    path.strip_prefix(parent)?
        .strip_prefix('/')
        .filter(|name| !name.contains('/'))
}

/// The place of the item at `path`.
pub fn parse_item(path: &str) -> Result<ItemId, Refusal> {
    let place = path
        .strip_prefix(COLLECTIONS)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .filter(|(_, name)| !name.contains('/'));
    let (collection, name) = place.ok_or(Refusal::NoSuchObject)?;

    Ok(ItemId {
        collection: collection.to_owned(),
        name: name.to_owned(),
    })
}

/// The name of the collection at `path`, which can be the path of an alias.
pub fn parse_collection(keyring: &dyn Keyring, path: &str) -> Result<String, Refusal> {
    let collection = match name(path, ALIASES) {
        Some(alias) => keyring.alias(alias)?,
        None => name(path, COLLECTIONS).map(str::to_owned),
    };

    collection.ok_or(Refusal::NoSuchObject)
}
