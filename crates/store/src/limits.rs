//! The limits of the store format. The reader and the writer share them.
//!
//! The limits of the cost of a password hash are in [`operculum_crypto::Cost`].

/// The longest password in bytes.
pub const PASSWORD: usize = 1024;
/// The most slots of a key file.
pub const SLOTS: usize = 8;
/// The size above which a file is no key file. It is the size with 255 slots.
pub const KEY_FILE: usize = 24_579;
/// The highest generation and the highest next item ID. The lowest one is 1.
pub const COUNTER: u64 = u64::MAX - 1;
/// The largest collection file.
pub const COLLECTION_FILE: usize = 64 << 20;
/// The longest name of a collection in bytes.
pub const COLLECTION_NAME: usize = 64;
/// The longest label of a collection or an item in bytes.
pub const LABEL: usize = 1024;
/// The most items of a collection.
pub const ITEMS: usize = 65_536;
/// The most attributes of an item.
pub const ATTRIBUTES: usize = 64;
/// The longest name of an attribute in bytes.
pub const ATTRIBUTE_NAME: usize = 256;
/// The longest value of an attribute in bytes.
pub const ATTRIBUTE_VALUE: usize = 4096;
/// The longest content type in bytes.
pub const CONTENT_TYPE: usize = 255;
/// The largest value of a secret in bytes.
pub const SECRET: usize = 1 << 20;
/// The largest sealed label with its attributes.
pub(crate) const SEALED_META: usize = 279_888;
/// The largest sealed secret.
pub(crate) const SEALED_SECRET: usize = 1_048_912;
/// The smallest sealed part: one block and the tag.
pub(crate) const SEALED: usize = 80;
