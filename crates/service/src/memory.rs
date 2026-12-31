//! A keyring that lives in memory only.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use operculum_crypto::SecretBytes;

use crate::keyring::{
    Attributes, CollectionInfo, Edit, ItemId, ItemInfo, Keyring, NewItem, Refusal, Secret, Stored,
};

/// The collection that has the alias `default`.
const LOGIN: &str = "login";

/// The collection for the items of one login session. It has the alias `session`, which
/// libsecret uses.
const SESSION: &str = "session";

/// A keyring without a file. It starts open, and its end loses each item.
///
/// It has no password, so nothing opens it again after a lock.
pub struct MemoryKeyring {
    login: Collection,
    session: Collection,
    /// The number of items that the keyring ever had.
    stored: u64,
}

struct Collection {
    label: String,
    locked: bool,
    created: u64,
    modified: u64,
    items: BTreeMap<String, Item>,
}

struct Item {
    label: String,
    attributes: Attributes,
    secret: Secret,
    created: u64,
    modified: u64,
}

impl Collection {
    fn new(label: &str) -> Self {
        let now = now();

        Self {
            label: label.to_owned(),
            locked: false,
            created: now,
            modified: now,
            items: BTreeMap::new(),
        }
    }
}

impl MemoryKeyring {
    /// An open keyring with the empty collections `login` and `session`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            login: Collection::new("Login"),
            session: Collection::new("Session"),
            stored: 0,
        }
    }

    fn find(&self, collection: &str) -> Result<&Collection, Refusal> {
        match collection {
            LOGIN => Ok(&self.login),
            SESSION => Ok(&self.session),
            _ => Err(Refusal::NoSuchObject),
        }
    }

    fn find_item(&self, id: &ItemId) -> Result<(&Collection, &Item), Refusal> {
        let collection = self.find(&id.collection)?;
        let item = collection.items.get(&id.name);

        Ok((collection, item.ok_or(Refusal::NoSuchObject)?))
    }

    /// A collection that accepts a change.
    fn find_open(&mut self, collection: &str) -> Result<&mut Collection, Refusal> {
        let collection = match collection {
            LOGIN => &mut self.login,
            SESSION => &mut self.session,
            _ => return Err(Refusal::NoSuchObject),
        };

        if collection.locked {
            return Err(Refusal::IsLocked);
        }

        Ok(collection)
    }
}

impl Default for MemoryKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl Keyring for MemoryKeyring {
    fn collections(&self) -> Vec<String> {
        vec![LOGIN.to_owned(), SESSION.to_owned()]
    }

    fn alias(&self, alias: &str) -> Option<String> {
        match alias {
            "default" => Some(LOGIN.to_owned()),
            "session" => Some(SESSION.to_owned()),
            _ => None,
        }
    }

    fn collection(&self, name: &str) -> Result<CollectionInfo, Refusal> {
        let collection = self.find(name)?;

        Ok(CollectionInfo {
            label: collection.label.clone(),
            locked: collection.locked,
            created: collection.created,
            modified: collection.modified,
            items: collection.items.keys().map(|item| id(name, item)).collect(),
        })
    }

    fn search(&self, collection: &str, attributes: &Attributes) -> Result<Vec<ItemId>, Refusal> {
        let found = self
            .find(collection)?
            .items
            .iter()
            .filter(|(_, item)| {
                attributes
                    .iter()
                    .all(|(name, value)| item.attributes.get(name) == Some(value))
            })
            .map(|(name, _)| id(collection, name))
            .collect();

        Ok(found)
    }

    fn item(&self, id: &ItemId) -> Result<ItemInfo, Refusal> {
        let (collection, item) = self.find_item(id)?;

        Ok(ItemInfo {
            label: item.label.clone(),
            attributes: item.attributes.clone(),
            locked: collection.locked,
            created: item.created,
            modified: item.modified,
        })
    }

    fn secret(&self, id: &ItemId) -> Result<Secret, Refusal> {
        let (collection, item) = self.find_item(id)?;
        if collection.locked {
            return Err(Refusal::IsLocked);
        }

        Ok(Secret {
            value: SecretBytes::new(item.secret.value.expose().to_vec()),
            content_type: item.secret.content_type.clone(),
        })
    }

    fn lock(&mut self, collection: &str) -> Result<bool, Refusal> {
        match collection {
            LOGIN => {
                self.login.locked = true;

                Ok(true)
            }
            // Its items end with the login session, so no password ever protects them.
            SESSION => Ok(false),
            _ => Err(Refusal::NoSuchObject),
        }
    }

    fn rename(&mut self, collection: &str, label: String) -> Result<(), Refusal> {
        let collection = self.find_open(collection)?;
        collection.label = label;
        collection.modified = now();

        Ok(())
    }

    fn store(&mut self, collection: &str, item: NewItem, replace: bool) -> Result<Stored, Refusal> {
        let now = now();
        // The fixed width keeps the names in the order of the creation.
        let next = format!("{:016x}", self.stored);
        let place = self.find_open(collection)?;
        place.modified = now;
        let same = place
            .items
            .iter_mut()
            .find(|(_, old)| replace && old.attributes == item.attributes);
        if let Some((name, old)) = same {
            old.label = item.label;
            old.secret = item.secret;
            old.modified = now;

            return Ok(Stored::Replaced(id(collection, name)));
        }

        let created = id(collection, &next);
        place.items.insert(
            next,
            Item {
                label: item.label,
                attributes: item.attributes,
                secret: item.secret,
                created: now,
                modified: now,
            },
        );
        self.stored += 1;

        Ok(Stored::Created(created))
    }

    fn edit(&mut self, id: &ItemId, edit: Edit) -> Result<(), Refusal> {
        // A missing item comes first, because a lock hides nothing about it.
        self.find_item(id)?;
        let collection = self.find_open(&id.collection)?;
        let item = collection
            .items
            .get_mut(&id.name)
            .ok_or(Refusal::NoSuchObject)?;
        match edit {
            Edit::Label(label) => item.label = label,
            Edit::Attributes(attributes) => item.attributes = attributes,
            Edit::Secret(secret) => item.secret = secret,
        }

        let now = now();
        item.modified = now;
        collection.modified = now;

        Ok(())
    }

    fn delete(&mut self, id: &ItemId) -> Result<(), Refusal> {
        self.find_item(id)?;
        let collection = self.find_open(&id.collection)?;
        collection.items.remove(&id.name);
        collection.modified = now();

        Ok(())
    }
}

fn id(collection: &str, name: &str) -> ItemId {
    ItemId {
        collection: collection.to_owned(),
        name: name.to_owned(),
    }
}

/// The seconds since 1970. A clock before that year gives 0.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}
