//! The collection file: the open fields of a collection, and its items with two sealed parts.

use std::cmp::Reverse;
use std::mem;
use std::sync::Arc;

use cifra_crypto::{MacKey, MasterKey, SealKey, Sealed, SecretBytes, index_hash, random};

use crate::cursor::Cursor;
use crate::envelope::{self, VERSION};
use crate::parts::{self, Meta, Secret};
use crate::store::{FileState, Report};
use crate::vfs::Stamp;
use crate::{Failure, KeyFileName, Reason, limits};

/// The first bytes of a collection file.
pub const MAGIC: [u8; 8] = *b"\x89CFC\r\n\x1a\n";
const STORE_ID: usize = 16;
const TAG: usize = 16;
const BLOCK: usize = 64;
/// The field with the number of the items.
const ITEM_COUNT: usize = 4;
/// An item without its hashes and sealed bytes: the ID, two times, the count of the hashes, and
/// a nonce and a length for each part.
const ITEM: usize = 82;

/// The two sealed parts of an item. The number is in the associated data.
#[derive(Clone, Copy)]
enum Part {
    Meta = 1,
    Secret = 2,
}

/// The fields before the items.
#[derive(Clone)]
struct Header {
    store_id: [u8; STORE_ID],
    file_id: u64,
    generation: u64,
    created: u64,
    modified: u64,
    index_salt: [u8; 16],
    next_id: u64,
    name: String,
    label: String,
}

/// The open numbers that place a file among the others of its collection.
#[derive(Clone, Copy)]
pub struct Numbers {
    /// The count of the writes.
    pub generation: u64,
    /// The ID that the next item gets.
    pub next_id: u64,
    /// The seconds since 1970 at the last change.
    pub modified: u64,
}

impl Header {
    fn read(fields: &mut Cursor<'_>) -> Result<Self, Reason> {
        let header = Self {
            store_id: fields.array()?,
            file_id: fields.u64()?,
            generation: fields.u64()?,
            created: fields.u64()?,
            modified: fields.u64()?,
            index_salt: fields.array()?,
            next_id: fields.u64()?,
            name: {
                let size = usize::from(fields.u8()?);
                if !(1..=limits::COLLECTION_NAME).contains(&size) {
                    return Err(Reason::Limit);
                }

                read_text(fields, size)?
            },
            label: {
                let size = usize::from(fields.u16()?);
                if size > limits::LABEL {
                    return Err(Reason::Limit);
                }

                read_text(fields, size)?
            },
        };
        let counters = 1..=limits::COUNTER;
        if !counters.contains(&header.generation) || !counters.contains(&header.next_id) {
            return Err(Reason::Limit);
        }

        if !is_name(&header.name) || header.label.contains('\0') {
            return Err(Reason::Text);
        }

        Ok(header)
    }

    fn numbers(&self) -> Numbers {
        Numbers {
            generation: self.generation,
            next_id: self.next_id,
            modified: self.modified,
        }
    }

    /// Write the fields, with the generation after this one.
    fn write(&self, generation: u64) -> Result<Vec<u8>, Failure> {
        let mut body = Vec::from(MAGIC);
        body.extend(VERSION);
        body.extend(self.store_id);
        for number in [self.file_id, generation, self.created, self.modified] {
            body.extend(number.to_le_bytes());
        }

        body.extend(self.index_salt);
        body.extend(self.next_id.to_le_bytes());
        body.push(parts::length(self.name.len())?);
        body.extend(self.name.as_bytes());
        body.extend(parts::length::<u16>(self.label.len())?.to_le_bytes());
        body.extend(self.label.as_bytes());

        Ok(body)
    }

    /// The data that binds a part to its place.
    fn associated_data(&self, item: u64, part: Part) -> Vec<u8> {
        let mut data = Vec::from(MAGIC);
        data.extend(VERSION);
        data.extend(self.store_id);
        data.extend(self.file_id.to_le_bytes());
        data.extend(item.to_le_bytes());
        data.push(part as u8);

        data
    }

    /// The items that have each of these pairs, the newest first.
    ///
    /// The search opens nothing, so it is the same for an open and a locked collection.
    fn search<'item, 'pair>(
        &self,
        items: impl Iterator<Item = (ItemInfo, &'item [[u8; 32]])>,
        pairs: impl IntoIterator<Item = (&'pair str, &'pair str)>,
    ) -> Vec<ItemInfo> {
        let asked = pairs
            .into_iter()
            .map(|(name, value)| {
                let pair = parts::encode_pair(name, value)?;

                Ok(index_hash(&self.index_salt, &pair))
            })
            .collect::<Result<Vec<_>, Failure>>();
        // No item can have a pair that is too long to encode.
        let Ok(asked) = asked else {
            return Vec::new();
        };

        let mut found: Vec<_> = items
            .filter(|(_, hashes)| asked.iter().all(|hash| hashes.binary_search(hash).is_ok()))
            .map(|(info, _)| info)
            .collect();
        found.sort_unstable_by_key(|info| Reverse(info.age()));

        found
    }

    /// The hashes of the attributes as they stand in the file.
    fn index(&self, meta: &Meta) -> Result<Vec<[u8; 32]>, Failure> {
        let mut hashes = meta
            .attributes()
            .map(|(name, value)| {
                let pair = parts::encode_pair(name, value)?;

                Ok(index_hash(&self.index_salt, &pair))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        hashes.sort_unstable();

        Ok(hashes)
    }
}

/// Whether `name` can be the name of a collection.
pub fn is_name(name: &str) -> bool {
    (1..=limits::COLLECTION_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Refuse items that make the file too large. A change that got past this could never be
/// written.
fn check_size<'a>(
    header: &Header,
    items: impl IntoIterator<Item = &'a Arc<StoredItem>>,
) -> Result<(), Failure> {
    let fields = header
        .write(0)?
        .len()
        .saturating_add(ITEM_COUNT)
        .saturating_add(envelope::END);
    let size = items
        .into_iter()
        .map(|item| item.size())
        .fold(fields, usize::saturating_add);
    if size > limits::COLLECTION_FILE {
        return Err(Failure::Limit("the collection is full"));
    }

    Ok(())
}

/// The rules for the label of a collection.
fn check_label(label: &str) -> Result<(), Failure> {
    if label.len() > limits::LABEL {
        Err(Failure::Limit("a label has at most 1024 bytes"))
    } else if label.contains('\0') {
        Err(Failure::Invalid("a text has no byte 0"))
    } else {
        Ok(())
    }
}

fn read_text(fields: &mut Cursor<'_>, size: usize) -> Result<String, Reason> {
    let bytes = fields.take(size)?;

    str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Reason::Text)
}

/// An item with its two parts still sealed.
#[derive(Clone)]
struct StoredItem {
    id: u64,
    created: u64,
    modified: u64,
    hashes: Vec<[u8; 32]>,
    meta: Sealed,
    secret: Sealed,
}

impl StoredItem {
    fn read(fields: &mut Cursor<'_>) -> Result<Self, Reason> {
        let (id, created, modified) = (fields.u64()?, fields.u64()?, fields.u64()?);
        let count = usize::from(fields.u16()?);
        if count > limits::ATTRIBUTES {
            return Err(Reason::Limit);
        }

        let hashes = (0..count)
            .map(|_| fields.array())
            .collect::<Result<Vec<_>, _>>()?;
        if !hashes.is_sorted_by(|one, other| one < other) {
            return Err(Reason::Order);
        }

        Ok(Self {
            id,
            created,
            modified,
            hashes,
            meta: read_part(fields, limits::SEALED_META)?,
            secret: read_part(fields, limits::SEALED_SECRET)?,
        })
    }

    fn info(&self) -> ItemInfo {
        ItemInfo {
            id: self.id,
            created: self.created,
            modified: self.modified,
        }
    }

    /// The number of bytes that `write` adds.
    fn size(&self) -> usize {
        self.hashes
            .as_flattened()
            .len()
            .saturating_add(self.meta.bytes.len())
            .saturating_add(self.secret.bytes.len())
            .saturating_add(ITEM)
    }

    fn write(&self, body: &mut Vec<u8>) -> Result<(), Failure> {
        for number in [self.id, self.created, self.modified] {
            body.extend(number.to_le_bytes());
        }

        body.extend(parts::length::<u16>(self.hashes.len())?.to_le_bytes());
        body.extend(self.hashes.as_flattened());
        for part in [&self.meta, &self.secret] {
            body.extend(part.nonce);
            body.extend(parts::length::<u32>(part.bytes.len())?.to_le_bytes());
            body.extend(&part.bytes);
        }

        Ok(())
    }
}

fn read_part(fields: &mut Cursor<'_>, largest: usize) -> Result<Sealed, Reason> {
    let nonce = fields.array()?;
    let size = usize::try_from(fields.u32()?).map_err(|_| Reason::Limit)?;
    if !(limits::SEALED..=largest).contains(&size) {
        return Err(Reason::Limit);
    }

    if size
        .checked_sub(TAG)
        .is_none_or(|padded| !padded.is_multiple_of(BLOCK))
    {
        return Err(Reason::Length);
    }

    Ok(Sealed {
        nonce,
        bytes: fields.take(size)?.to_vec(),
    })
}

/// What a collection file shows without a key. Nothing authenticates it.
pub struct LockedView {
    header: Header,
    /// Each item with the hashes of its attributes.
    items: Vec<(ItemInfo, Vec<[u8; 32]>)>,
}

impl LockedView {
    fn new(header: Header, items: &[Arc<StoredItem>]) -> Self {
        let items = items
            .iter()
            .map(|item| (item.info(), item.hashes.clone()))
            .collect();

        Self { header, items }
    }

    /// The label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.header.label
    }

    /// The seconds since 1970 at the creation.
    #[must_use]
    pub fn created(&self) -> u64 {
        self.header.created
    }

    /// The seconds since 1970 at the last change.
    #[must_use]
    pub fn modified(&self) -> u64 {
        self.header.modified
    }

    /// The count of the writes.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    /// The items, ascending by ID.
    #[must_use]
    pub fn items(&self) -> impl ExactSizeIterator<Item = ItemInfo> {
        self.items.iter().map(|(info, _)| *info)
    }

    /// The item with this ID.
    #[must_use]
    pub fn item(&self, id: u64) -> Option<ItemInfo> {
        let place = self.items.binary_search_by_key(&id, |(info, _)| info.id);

        self.items.get(place.ok()?).map(|(info, _)| *info)
    }

    /// The items that have each of these pairs, the newest first.
    #[must_use]
    pub fn search<'a>(&self, pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<ItemInfo> {
        let items = self
            .items
            .iter()
            .map(|(info, hashes)| (*info, hashes.as_slice()));

        self.header.search(items, pairs)
    }
}

/// A collection file that passed the checks without a key, but the comparison with its place.
pub struct CollectionFile<'a> {
    header: Header,
    items: Vec<Arc<StoredItem>>,
    body: &'a [u8],
    mac: &'a [u8; 32],
    checksum: &'a [u8; 32],
}

impl<'a> CollectionFile<'a> {
    /// Read a collection file.
    ///
    /// # Errors
    ///
    /// The reason to refuse the bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Reason> {
        let file = envelope::split(bytes, MAGIC, limits::COLLECTION_FILE)?;
        let mut fields = file.fields;
        let header = Header::read(&mut fields)?;
        let count = usize::try_from(fields.u32()?).map_err(|_| Reason::Limit)?;
        if count > limits::ITEMS {
            return Err(Reason::Limit);
        }

        // The list grows with the items that are there. The count alone reserves nothing.
        let mut items: Vec<Arc<StoredItem>> = Vec::new();
        for _ in 0..count {
            let item = StoredItem::read(&mut fields)?;
            let before = items.last().map_or(0, |item| item.id);
            if item.id <= before || item.id >= header.next_id {
                return Err(Reason::Order);
            }

            items.push(item.into());
        }

        fields.end()?;

        Ok(Self {
            header,
            items,
            body: file.body,
            mac: file.mac,
            checksum: file.checksum,
        })
    }

    /// Check that the file belongs to this store and has the name of its collection.
    ///
    /// # Errors
    ///
    /// `Reason::Foreign` when one of them differs.
    pub fn check_place(&self, name: &str, store_id: &[u8; STORE_ID]) -> Result<(), Reason> {
        if self.header.name == name && self.header.store_id == *store_id {
            Ok(())
        } else {
            Err(Reason::Foreign)
        }
    }

    /// Check the MAC, and open the label and the attributes of each item.
    ///
    /// This opens no secret. The MAC covers their bytes already.
    ///
    /// # Errors
    ///
    /// The reason to refuse the file, or `Failure::Fault`.
    pub fn open(
        self,
        name: &str,
        store_id: &[u8; STORE_ID],
        master: &MasterKey,
    ) -> Result<Collection, Failure> {
        self.check_place(name, store_id)?;
        let mac = master.collection_mac(self.header.file_id)?;
        if !mac.verify(self.body, self.mac) {
            return Err(Reason::Mac.into());
        }

        let collection = Collection {
            seal: master.collection_seal(self.header.file_id)?,
            mac,
            state: State {
                header: self.header,
                items: self.items,
            },
            source: Some(Source {
                checksum: *self.checksum,
                stamp: None,
                keys: None,
            }),
            replaced: false,
            restored: false,
            floor: 0,
            history_pending: true,
        };
        for item in &collection.state.items {
            let meta = collection.open_meta(item)?;
            if collection.state.header.index(&meta)? != item.hashes {
                return Err(Reason::Index.into());
            }
        }

        Ok(collection)
    }

    /// What the file shows without a key.
    #[must_use]
    pub fn view(&self) -> LockedView {
        LockedView::new(self.header.clone(), &self.items)
    }

    /// The ID that separates the keys of this file from those of each other one.
    #[must_use]
    pub fn file_id(&self) -> u64 {
        self.header.file_id
    }

    /// The ID of the store that the file belongs to.
    #[must_use]
    pub fn store_id(&self) -> &[u8; STORE_ID] {
        &self.header.store_id
    }

    /// The count of the writes, from 1.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    /// The numbers of the header.
    pub(crate) fn numbers(&self) -> Numbers {
        self.header.numbers()
    }

    /// The numbers of a file that can be broken behind its header.
    pub(crate) fn numbers_of(bytes: &[u8]) -> Result<Numbers, Reason> {
        envelope::check_head(bytes, MAGIC)?;
        let mut fields = Cursor::new(bytes, Reason::Length);
        fields.take(envelope::HEAD)?;

        Ok(Header::read(&mut fields)?.numbers())
    }

    /// The checksum, which tells two states of a file apart.
    pub(crate) fn checksum(&self) -> [u8; 32] {
        *self.checksum
    }

    /// The number of items.
    #[must_use]
    pub fn items(&self) -> usize {
        self.items.len()
    }
}

/// The open fields of an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItemInfo {
    /// The ID, which no other item of the collection ever gets.
    pub id: u64,
    /// The seconds since 1970 at the creation.
    pub created: u64,
    /// The seconds since 1970 at the last change.
    pub modified: u64,
}

impl ItemInfo {
    /// The order of the items, the newest last. The ID decides between two changes in one second.
    fn age(&self) -> (u64, u64) {
        (self.modified, self.id)
    }
}

/// One change of a collection.
#[derive(Clone, Copy)]
pub enum Change<'a> {
    /// Add an item.
    Insert(&'a Meta, &'a Secret),
    /// Change the parts of an item that are given.
    Replace(u64, Option<&'a Meta>, Option<&'a Secret>),
    /// Remove an item.
    Remove(u64),
    /// Set the label of the collection.
    Label(&'a str),
}

/// The files that the state of a collection came from, as the last read or write saw them.
pub struct Source {
    /// The checksum of the collection file.
    pub checksum: [u8; 32],
    /// The stamp of the collection file. Without one, a broken file counts as changed.
    pub stamp: Option<Stamp>,
    /// The key file that opened. A new store has none yet.
    pub keys: Option<KeySource>,
}

/// The key file that a collection was opened with.
pub struct KeySource {
    /// The bytes of the file.
    pub bytes: Vec<u8>,
    /// The stamps of `keys` and `keys.copy`, each only while its name held these bytes.
    pub stamps: [Option<Stamp>; 2],
}

/// An open collection. Its secrets stay sealed until a call asks for one.
pub struct Collection {
    state: State,
    seal: SealKey,
    mac: MacKey,
    source: Option<Source>,
    /// Whether a write found files that another program put there.
    replaced: bool,
    /// Whether a key file came back since the last write that told so.
    restored: bool,
    /// The highest generation of the older files, as the first change found them.
    floor: u64,
    /// Whether no change since the unlock left a complete history.
    history_pending: bool,
}

/// What a change alters. A copy is cheap, because the copies share the sealed parts.
#[derive(Clone)]
pub struct State {
    header: Header,
    items: Vec<Arc<StoredItem>>,
}

impl Collection {
    /// Make an empty collection that no file holds yet.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` or `Failure::Limit` for a name or a label that the format does not
    /// accept, and `Failure::Fault`.
    pub fn create(
        name: &str,
        label: &str,
        store_id: &[u8; STORE_ID],
        master: &MasterKey,
        time: u64,
    ) -> Result<Self, Failure> {
        if !is_name(name) {
            return Err(Failure::Invalid(
                "a collection name has 1 to 64 letters, digits and underscores",
            ));
        }

        check_label(label)?;

        let mut file_id = [0; 8];
        random(&mut file_id);
        let file_id = u64::from_le_bytes(file_id);
        let mut index_salt = [0; 16];
        random(&mut index_salt);

        Ok(Self {
            seal: master.collection_seal(file_id)?,
            mac: master.collection_mac(file_id)?,
            state: State {
                header: Header {
                    store_id: *store_id,
                    file_id,
                    generation: 0,
                    created: time,
                    modified: time,
                    index_salt,
                    next_id: 1,
                    name: name.to_owned(),
                    label: label.to_owned(),
                },
                items: Vec::new(),
            },
            source: None,
            replaced: false,
            restored: false,
            floor: 0,
            history_pending: true,
        })
    }

    /// The name, which is that of the file too.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.state.header.name
    }

    /// The label, which the file shows without a password.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.state.header.label
    }

    /// The seconds since 1970 at the creation.
    #[must_use]
    pub fn created(&self) -> u64 {
        self.state.header.created
    }

    /// The seconds since 1970 at the last change.
    #[must_use]
    pub fn modified(&self) -> u64 {
        self.state.header.modified
    }

    /// The generation of the file that holds this state or the one before the changes. It is 0
    /// before the first write.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.state.header.generation
    }

    pub(crate) fn file_id(&self) -> u64 {
        self.state.header.file_id
    }

    pub(crate) fn store_id(&self) -> &[u8; STORE_ID] {
        &self.state.header.store_id
    }

    /// The files that the collection came from. `None` before the first write.
    pub(crate) fn source(&self) -> Option<&Source> {
        self.source.as_ref()
    }

    /// Record the files that the collection came from.
    pub(crate) fn set_source(
        &mut self,
        stamp: Option<Stamp>,
        keys: &[u8],
        stamps: [Option<Stamp>; 2],
    ) {
        if let Some(source) = &mut self.source {
            source.stamp = stamp;
        }

        self.set_keys(keys, stamps);
    }

    /// The key file that opened. `None` before the first unlock of a new store.
    pub(crate) fn source_keys(&self) -> Option<&KeySource> {
        self.source.as_ref()?.keys.as_ref()
    }

    /// Record the next key file of the store.
    pub(crate) fn set_keys(&mut self, keys: &[u8], stamps: [Option<Stamp>; 2]) {
        if let Some(source) = &mut self.source {
            source.keys = Some(KeySource {
                bytes: keys.to_vec(),
                stamps,
            });
        }
    }

    /// Record that a key file is in its place again.
    pub(crate) fn set_key_restored(&mut self, name: KeyFileName, stamp: Option<Stamp>) {
        self.restored = true;
        if let Some(source) = self.source.as_mut().and_then(|source| source.keys.as_mut()) {
            let [keys, copy] = &mut source.stamps;
            match name {
                KeyFileName::Keys => *keys = stamp,
                KeyFileName::Copy => *copy = stamp,
            }
        }
    }

    /// Whether the next change must look at each older file.
    pub(crate) fn is_history_pending(&self) -> bool {
        self.history_pending
    }

    pub(crate) fn set_history_pending(&mut self, is_pending: bool) {
        self.history_pending = is_pending;
    }

    /// Make the next generation and the next item ID go above those of another file.
    pub(crate) fn raise_numbers(&mut self, numbers: Numbers) {
        self.floor = self.floor.max(numbers.generation);
        let next_id = &mut self.state.header.next_id;
        *next_id = numbers.next_id.max(*next_id);
    }

    /// Whether a key file came back since the last call.
    pub(crate) fn take_restored(&mut self) -> bool {
        mem::take(&mut self.restored)
    }

    pub(crate) fn numbers(&self) -> Numbers {
        self.state.header.numbers()
    }

    /// The numbers of another file of this collection. `None` when the file is not whole, or its
    /// MAC is not that of this collection.
    pub(crate) fn numbers_of_version(&self, bytes: &[u8]) -> Option<Numbers> {
        let file = CollectionFile::parse(bytes).ok()?;
        file.check_place(self.name(), self.store_id()).ok()?;
        let is_ours = self.mac.verify(file.body, file.mac);

        is_ours.then(|| file.header.numbers())
    }

    /// Take this content as the newest one, above each generation and each item ID that was.
    pub(crate) fn restore(&mut self, generation: u64, next_id: u64, time: u64) {
        self.raise_numbers(Numbers {
            generation,
            next_id,
            modified: time,
        });
        self.state.header.modified = time;
    }

    /// The state for a report.
    pub(crate) fn report(&self, file: String) -> Report {
        Report {
            file,
            state: FileState::Whole {
                generation: self.generation(),
                count: self.items().len(),
            },
        }
    }

    /// Record that `bytes` of [`Collection::encode`] are the file now.
    pub(crate) fn set_written(&mut self, bytes: &[u8], stamp: Option<Stamp>) {
        self.state.header.generation = self.after_all().saturating_add(1);
        let keys = self.source.take().and_then(|source| source.keys);
        self.source = bytes.last_chunk().map(|checksum| Source {
            checksum: *checksum,
            stamp,
            keys,
        });
    }

    /// Whether a write found files that another program put there. Each later write then
    /// refuses, and only a new read of the file ends this.
    #[must_use]
    pub fn is_replaced(&self) -> bool {
        self.replaced
    }

    pub(crate) fn set_replaced(&mut self) {
        self.replaced = true;
    }

    /// The state, to go back to after a failed write.
    pub(crate) fn state(&self) -> State {
        self.state.clone()
    }

    pub(crate) fn go_back(&mut self, state: State) {
        self.state = state;
    }

    /// The items, ascending by ID.
    #[must_use]
    pub fn items(&self) -> impl ExactSizeIterator<Item = ItemInfo> {
        self.state.items.iter().map(|item| item.info())
    }

    /// The item with this ID.
    #[must_use]
    pub fn item(&self, id: u64) -> Option<ItemInfo> {
        self.find(id).ok().map(StoredItem::info)
    }

    /// The items that have each of these pairs, the newest first. This opens nothing.
    #[must_use]
    pub fn search<'a>(&self, pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<ItemInfo> {
        let items = self
            .state
            .items
            .iter()
            .map(|item| (item.info(), item.hashes.as_slice()));

        self.state.header.search(items, pairs)
    }

    /// The newest item that has exactly the attributes of `meta`. This opens nothing.
    ///
    /// # Errors
    ///
    /// `Failure::Limit` for a pair that does not encode.
    pub fn find_same(&self, meta: &Meta) -> Result<Option<u64>, Failure> {
        let hashes = self.state.header.index(meta)?;

        Ok(self
            .state
            .items
            .iter()
            .filter(|item| item.hashes == hashes)
            .map(|item| item.info())
            .max_by_key(ItemInfo::age)
            .map(|item| item.id))
    }

    /// Drop the keys and the sealed parts, and keep what the file shows without a key.
    #[must_use]
    pub fn lock(self) -> LockedView {
        LockedView::new(self.state.header, &self.state.items)
    }

    /// Open the label and the attributes of an item.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` when no item has this ID, or `Reason::Sealed`.
    pub fn meta(&self, id: u64) -> Result<Meta, Failure> {
        Ok(self.open_meta(self.find(id)?)?)
    }

    /// Open the secret of an item. Drop it after its request.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` when no item has this ID, or `Reason::Sealed`.
    pub fn secret(&self, id: u64) -> Result<Secret, Failure> {
        Ok(self.open_secret(self.find(id)?)?)
    }

    /// Open each secret one time, to find a part that does not open.
    ///
    /// # Errors
    ///
    /// `Reason::Sealed`.
    pub fn check_all(&self) -> Result<(), Reason> {
        self.state
            .items
            .iter()
            .try_for_each(|item| self.open_secret(item).map(drop))
    }

    /// Make one change in memory. Returns the ID of its item, or 0 for the label.
    ///
    /// # Errors
    ///
    /// Those of the method of the change. The collection then stays as it was.
    pub(crate) fn change(&mut self, change: Change<'_>, time: u64) -> Result<u64, Failure> {
        match change {
            Change::Insert(meta, secret) => self.insert(meta, secret, time),
            Change::Replace(id, meta, secret) => self.replace(id, meta, secret, time).map(|()| id),
            Change::Remove(id) => self.remove(id, time).map(|()| id),
            Change::Label(label) => self.rename(label, time).map(|()| 0),
        }
    }

    /// Set the label of the collection.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` or `Failure::Limit` for a label that the format does not accept, and
    /// `Failure::Limit` when the file has no place left. The collection then stays as it was.
    pub fn rename(&mut self, label: &str, time: u64) -> Result<(), Failure> {
        check_label(label)?;
        let mut header = self.state.header.clone();
        label.clone_into(&mut header.label);
        header.modified = time;
        check_size(&header, &self.state.items)?;
        self.state.header = header;

        Ok(())
    }

    /// Add an item. Returns its new ID.
    ///
    /// # Errors
    ///
    /// `Failure::Limit` when the collection has no place or no ID left. It then stays as it was.
    pub fn insert(&mut self, meta: &Meta, secret: &Secret, time: u64) -> Result<u64, Failure> {
        let id = self.insert_old(meta, secret, time, time)?;
        self.state.header.modified = time;

        Ok(id)
    }

    /// Add an item with the times that it had in another store. The time of the collection stays.
    pub(crate) fn insert_old(
        &mut self,
        meta: &Meta,
        secret: &Secret,
        created: u64,
        modified: u64,
    ) -> Result<u64, Failure> {
        let id = self.state.header.next_id;
        if self.state.items.len() >= limits::ITEMS || id >= limits::COUNTER {
            return Err(Failure::Limit("the collection is full"));
        }

        let item = StoredItem {
            id,
            created,
            modified,
            hashes: self.state.header.index(meta)?,
            meta: self.seal_part(id, Part::Meta, &meta.encode()?)?,
            secret: self.seal_part(id, Part::Secret, &secret.encode()?)?,
        };
        let item = Arc::new(item);
        check_size(&self.state.header, self.state.items.iter().chain([&item]))?;
        self.state.items.push(item);
        self.state.header.next_id = id.saturating_add(1);

        Ok(id)
    }

    /// Change the parts of an item that are given. The other part keeps its bytes.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` when no item has this ID, and `Failure::Limit` when the file has no
    /// place left. The collection then stays as it was.
    pub fn replace(
        &mut self,
        id: u64,
        meta: Option<&Meta>,
        secret: Option<&Secret>,
        time: u64,
    ) -> Result<(), Failure> {
        let mut item = StoredItem::clone(self.find(id)?);
        if let Some(meta) = meta {
            item.hashes = self.state.header.index(meta)?;
            item.meta = self.seal_part(id, Part::Meta, &meta.encode()?)?;
        }

        if let Some(secret) = secret {
            item.secret = self.seal_part(id, Part::Secret, &secret.encode()?)?;
        }

        item.modified = time;
        let item = Arc::new(item);
        check_size(
            &self.state.header,
            self.state
                .items
                .iter()
                .map(|old| if old.id == id { &item } else { old }),
        )?;
        if let Some(place) = self.state.items.iter_mut().find(|item| item.id == id) {
            *place = item;
        }

        self.state.header.modified = time;

        Ok(())
    }

    /// Remove an item. Its ID never comes back.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` when no item has this ID.
    pub fn remove(&mut self, id: u64, time: u64) -> Result<(), Failure> {
        self.find(id)?;
        self.state.items.retain(|item| item.id != id);
        self.state.header.modified = time;

        Ok(())
    }

    /// The bytes of the file with the next generation.
    ///
    /// # Errors
    ///
    /// `Failure::Limit` when the last generation is reached.
    pub fn encode(&self) -> Result<Vec<u8>, Failure> {
        let generation = self.next_generation()?;
        let mut body = self.state.header.write(generation)?;
        body.extend(parts::length::<u32>(self.state.items.len())?.to_le_bytes());
        for item in &self.state.items {
            item.write(&mut body)?;
        }

        let bytes = envelope::finish(body, &self.mac);

        // A file that the reader refuses must never replace a good one.
        let file = CollectionFile::parse(&bytes)?;
        file.check_place(&self.state.header.name, &self.state.header.store_id)?;
        if !self.mac.verify(file.body, file.mac) {
            return Err(Reason::Mac.into());
        }

        Ok(bytes)
    }

    /// The highest generation of the file and of its history.
    fn after_all(&self) -> u64 {
        self.state.header.generation.max(self.floor)
    }

    fn next_generation(&self) -> Result<u64, Failure> {
        let next = self.after_all().saturating_add(1);
        if next > limits::COUNTER {
            return Err(Failure::Limit("the last generation is reached"));
        }

        Ok(next)
    }

    fn find(&self, id: u64) -> Result<&StoredItem, Failure> {
        let items = &self.state.items;

        items
            .binary_search_by_key(&id, |item| item.id)
            .ok()
            .and_then(|place| items.get(place))
            .map(|item| &**item)
            .ok_or(Failure::Invalid("the collection has no item with this ID"))
    }

    fn open_meta(&self, item: &StoredItem) -> Result<Meta, Reason> {
        Meta::decode(self.open_part(item.id, Part::Meta, &item.meta)?.expose())
    }

    fn open_secret(&self, item: &StoredItem) -> Result<Secret, Reason> {
        Secret::decode(
            self.open_part(item.id, Part::Secret, &item.secret)?
                .expose(),
        )
    }

    fn open_part(&self, id: u64, part: Part, sealed: &Sealed) -> Result<SecretBytes, Reason> {
        self.seal
            .open(sealed, &self.state.header.associated_data(id, part))
            .ok_or(Reason::Sealed)
    }

    /// Seal a part with a new nonce, and open it again.
    fn seal_part(&self, id: u64, part: Part, plain: &[u8]) -> Result<Sealed, Failure> {
        let sealed = self
            .seal
            .seal(plain, &self.state.header.associated_data(id, part));
        if self.open_part(id, part, &sealed)?.expose() != plain {
            return Err(Reason::Sealed.into());
        }

        Ok(sealed)
    }
}
