//! The items of the store, for the commands that compare them with another keyring.

use cifra_crypto::Guarded;
use cifra_store::{Meta, Secret, Store};

use crate::Failure;

/// The collection with the items.
pub const LOGIN: &str = "login";

/// An item of one side of a comparison.
pub struct Entry {
    /// The ID in its own file.
    pub id: u64,
    /// The ID that an import gives to an item of the old file, and the own one in the store.
    pub place: u64,
    /// The seconds since 1970 at the creation.
    pub created: u64,
    /// The seconds since 1970 at the last change.
    pub modified: u64,
    /// The label and the attributes.
    pub meta: Meta,
    /// The content type and the value.
    pub secret: Secret,
}

/// Read each item from the disk, in ascending order of the IDs. This takes no lock.
pub fn read_login(store: &Store, password: &Guarded) -> Result<Vec<Entry>, Failure> {
    let unlocked = store.unlock(password)?;
    let login = store.collection(LOGIN, &unlocked)?;
    let damaged =
        |failure: cifra_store::Failure| Failure::Refused(6, format!("login.collection: {failure}"));
    let mut entries = Vec::new();
    for item in login.items() {
        entries.push(Entry {
            id: item.id,
            place: item.id,
            created: item.created,
            modified: item.modified,
            meta: login.meta(item.id).map_err(damaged)?,
            secret: login.secret(item.id).map_err(damaged)?,
        });
    }

    Ok(entries)
}
