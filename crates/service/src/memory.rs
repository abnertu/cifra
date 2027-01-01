//! A keyring that lives in memory only.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use cifra_crypto::SecretBytes;
use cifra_store::{Meta, Secret, limits};

use crate::keyring::{
    Applied, Attributes, CollectionInfo, DEFAULT, Edit, Found, ItemId, ItemInfo, Keyring, LOGIN,
    NewItem, Refusal, Stored, pairs,
};

/// The collection for the items of one login session. It has the alias `session`, which
/// libsecret uses.
const SESSION: &str = "session";

/// A keyring without a file. It starts open, and its end loses each item.
///
/// It has no password, so nothing opens it again after a lock.
pub struct MemoryKeyring {
    /// The keyring of the store has its own `login`.
    login: Option<Collection>,
    session: Collection,
    /// The number of items that the keyring ever had.
    stored: u64,
    clock: Clock,
}

struct Collection {
    label: String,
    locked: bool,
    created: u64,
    modified: u64,
    items: BTreeMap<String, Item>,
}

struct Item {
    meta: Meta,
    secret: Secret,
    created: u64,
    modified: u64,
}

impl Collection {
    fn new(label: &str, now: u64) -> Self {
        Self {
            label: label.to_owned(),
            locked: false,
            created: now,
            modified: now,
            items: BTreeMap::new(),
        }
    }

    /// Refuse an item of `size` bytes beside the others, when `replaced` goes for it.
    fn check_size(&self, size: usize, replaced: Option<&str>) -> Result<(), Refusal> {
        let others = self
            .items
            .iter()
            .filter(|(name, _)| Some(name.as_str()) != replaced);
        let (count, sum) = others.fold((1, size), |(count, sum), (_, item)| {
            (count + 1, sum + item_size(&item.meta, &item.secret))
        });

        if count > limits::ITEMS || sum > limits::COLLECTION_FILE {
            Err(Refusal::Limit("the collection is full"))
        } else {
            Ok(())
        }
    }
}

/// The bytes that a client gave for an item.
fn item_size(meta: &Meta, secret: &Secret) -> usize {
    let attributes: usize = meta
        .attributes()
        .map(|(name, value)| name.len() + value.len())
        .sum();

    meta.label().len() + attributes + secret.content_type().len() + secret.value().expose().len()
}

impl MemoryKeyring {
    /// An open keyring with the empty collections `login` and `session`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(now)
    }

    /// The same with another clock, so that two keyrings of a test can have the same times.
    #[must_use]
    pub fn with_clock(clock: Clock) -> Self {
        Self {
            login: Some(Collection::new("Login", clock())),
            ..Self::session(clock)
        }
    }

    /// A keyring with the empty collection `session` alone.
    pub(crate) fn session(clock: Clock) -> Self {
        Self {
            login: None,
            session: Collection::new("Session", clock()),
            stored: 0,
            clock,
        }
    }

    fn find(&self, collection: &str) -> Result<&Collection, Refusal> {
        match collection {
            LOGIN => self.login.as_ref().ok_or(Refusal::NoSuchObject),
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
            LOGIN => self.login.as_mut().ok_or(Refusal::NoSuchObject)?,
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
        let login = self.login.iter().map(|_| LOGIN);

        login.chain([SESSION]).map(str::to_owned).collect()
    }

    fn alias(&self, alias: &str) -> Result<Option<String>, Refusal> {
        Ok(match alias {
            DEFAULT => self.login.as_ref().map(|_| LOGIN.to_owned()),
            SESSION => Some(SESSION.to_owned()),
            _ => None,
        })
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

    fn search(&self, collection: &str, attributes: &Attributes) -> Result<Vec<Found>, Refusal> {
        let mut found: Vec<_> = self
            .find(collection)?
            .items
            .iter()
            .filter(|(_, item)| {
                pairs(attributes).all(|pair| item.meta.attributes().any(|there| there == pair))
            })
            .map(|(name, item)| Found {
                id: id(collection, name),
                modified: item.modified,
            })
            .collect();
        // The names ascend with the time of the creation.
        found.reverse();
        found.sort_by_key(|item| Reverse(item.modified));

        Ok(found)
    }

    fn item(&self, id: &ItemId) -> Result<ItemInfo, Refusal> {
        let (collection, item) = self.find_item(id)?;

        Ok(ItemInfo {
            meta: Meta::new(item.meta.label(), item.meta.attributes())?,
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

        let value = SecretBytes::new(item.secret.value().expose().to_vec());

        Ok(Secret::new(item.secret.content_type(), value)?)
    }

    fn lock(&mut self, collection: &str) -> Result<bool, Refusal> {
        match collection {
            LOGIN => {
                self.login.as_mut().ok_or(Refusal::NoSuchObject)?.locked = true;

                Ok(true)
            }
            // Its items end with the login session, so no password ever protects them.
            SESSION => Ok(false),
            _ => Err(Refusal::NoSuchObject),
        }
    }

    fn rename(&mut self, collection: &str, label: String) -> Result<Applied<()>, Refusal> {
        let now = (self.clock)();
        let collection = self.find_open(collection)?;
        // The rules for the label of an item are those for the label of a collection.
        Meta::new(&label, [])?;
        collection.label = label;
        collection.modified = now;

        Ok(Applied::in_memory(()))
    }

    fn store(
        &mut self,
        collection: &str,
        item: NewItem,
        replace: bool,
    ) -> Result<Applied<Stored>, Refusal> {
        let now = (self.clock)();
        // The fixed width keeps the names in the order of the creation.
        let next = format!("{:016x}", self.stored);
        let place = self.find_open(collection)?;
        let same = place
            .items
            .iter()
            .filter(|(_, old)| replace && old.meta.attributes().eq(item.meta.attributes()))
            .max_by_key(|(_, old)| old.modified)
            .map(|(name, old)| (name.clone(), old.created));
        let size = item_size(&item.meta, &item.secret);
        place.check_size(size, same.as_ref().map(|(name, _)| name.as_str()))?;
        place.modified = now;
        let (name, created) = same.clone().unwrap_or((next, now));
        let stored = id(collection, &name);
        place.items.insert(
            name,
            Item {
                meta: item.meta,
                secret: item.secret,
                created,
                modified: now,
            },
        );
        if same.is_some() {
            return Ok(Applied::in_memory(Stored::Replaced(stored)));
        }

        self.stored += 1;

        Ok(Applied::in_memory(Stored::Created(stored)))
    }

    fn edit(&mut self, id: &ItemId, edit: Edit) -> Result<Applied<()>, Refusal> {
        // A missing item comes first, because a lock hides nothing about it.
        self.find_item(id)?;
        let now = (self.clock)();
        let collection = self.find_open(&id.collection)?;
        let old = collection
            .items
            .get(&id.name)
            .ok_or(Refusal::NoSuchObject)?;
        let (meta, secret) = edit.apply(&old.meta)?;
        let size = item_size(
            meta.as_ref().unwrap_or(&old.meta),
            secret.as_ref().unwrap_or(&old.secret),
        );
        collection.check_size(size, Some(&id.name))?;
        let item = collection
            .items
            .get_mut(&id.name)
            .ok_or(Refusal::NoSuchObject)?;
        if let Some(meta) = meta {
            item.meta = meta;
        }

        if let Some(secret) = secret {
            item.secret = secret;
        }

        item.modified = now;
        collection.modified = now;

        Ok(Applied::in_memory(()))
    }

    fn delete(&mut self, id: &ItemId) -> Result<Applied<()>, Refusal> {
        self.find_item(id)?;
        let now = (self.clock)();
        let collection = self.find_open(&id.collection)?;
        collection.items.remove(&id.name);
        collection.modified = now;

        Ok(Applied::in_memory(()))
    }
}

fn id(collection: &str, name: &str) -> ItemId {
    ItemId {
        collection: collection.to_owned(),
        name: name.to_owned(),
    }
}

/// Gives the seconds since 1970.
pub type Clock = fn() -> u64;

/// The seconds since 1970. A clock before that year gives 0.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}
