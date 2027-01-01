//! The open part of the file.

use std::num::NonZeroU32;

use cifra_crypto::{Guarded, open_old_keyring};

use crate::item::{self, Head, Item, Kind};
use crate::reader::Reader;
use crate::{Error, Unknown};

/// The largest file in bytes, as of a collection file of Cifra.
pub const LARGEST: usize = 64 << 20;
/// The most passes of the hash. gnome-keyring writes at most 4095 and reads any number.
pub const MOST_ITERATIONS: u32 = 1 << 20;

const MAGIC: [u8; 16] = *b"GnomeKeyring\n\r\0\n";
/// The start of a keyring without a password.
const PLAIN_MAGIC: &[u8] = b"[keyring]";
/// The size of a block of the cipher.
const BLOCK: usize = 16;
/// The ID, the type and the count of the attributes.
const LEAST_HEAD: usize = 12;

/// A keyring file whose open part passed the checks.
///
/// Nothing authenticates that part. The type and the ID of an item are only there.
pub struct Sealed<'a> {
    /// The ID and the type of each item, in the order of the file.
    heads: Vec<Head>,
    has_lock_timeout: bool,
    iterations: NonZeroU32,
    salt: [u8; 8],
    encrypted: &'a [u8],
}

impl<'a> Sealed<'a> {
    /// Check the open part of a keyring file. This needs no password.
    ///
    /// # Errors
    ///
    /// The reason to refuse the file.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > LARGEST {
            return Err(Error::Limit("the file has more than 64 MiB"));
        }

        if bytes.starts_with(PLAIN_MAGIC) {
            return Err(Error::Kind(
                "the file is a keyring without a password, which is plain text",
            ));
        }

        let mut fields = Reader(bytes.strip_prefix(&MAGIC).ok_or(Error::Kind(
            "the file is no keyring with a password of gnome-keyring",
        ))?);
        if fields.u32()? != 0 {
            return Err(Error::Kind(
                "the file has another version, cipher or hash than gnome-keyring writes",
            ));
        }

        let mut unknown = Unknown::default();
        // The label and the times of the keyring. The writer and the reader of gnome-keyring do
        // not agree about the order of these two.
        fields.text()?;
        fields.take(16)?;
        unknown.note(fields.u32()? != 0, "flags");
        let has_lock_timeout = fields.u32()? != 0;
        let iterations = NonZeroU32::new(fields.u32()?)
            .filter(|count| count.get() <= MOST_ITERATIONS)
            .ok_or(Error::Limit(
                "the file asks for another number of hash passes than 1 to 1048576",
            ))?;
        let salt = fields.array()?;
        fields.reserved(4, &mut unknown)?;

        let heads = read_heads(&mut fields, &mut unknown)?;
        let size = usize::try_from(fields.u32()?).map_err(|_| Error::Damaged)?;
        let encrypted = fields.take(size)?;
        if encrypted.len() < BLOCK || !encrypted.len().is_multiple_of(BLOCK) {
            return Err(Error::Damaged);
        }

        unknown.note(!fields.0.is_empty(), "bytes after the encrypted part");
        unknown.check()?;

        Ok(Self {
            heads,
            has_lock_timeout,
            iterations,
            salt,
            encrypted,
        })
    }

    /// Whether the keyring has a time after which it locks. Cifra has no such setting.
    #[must_use]
    pub fn has_lock_timeout(&self) -> bool {
        self.has_lock_timeout
    }

    /// The items, ascending by ID.
    ///
    /// # Errors
    ///
    /// `Error::Password`, or the reason to refuse the encrypted part.
    pub fn open(&self, password: &Guarded) -> Result<Vec<Item>, Error> {
        let plain = open_old_keyring(password, &self.salt, self.iterations, self.encrypted)?
            .ok_or(Error::Password)?;

        item::items(plain.expose(), &self.heads)
    }
}

fn read_heads(fields: &mut Reader<'_>, unknown: &mut Unknown) -> Result<Vec<Head>, Error> {
    let mut heads = Vec::new();
    for _ in 0..fields.count(LEAST_HEAD)? {
        let id = fields.u32()?;
        let kind = Kind::of(fields.u32()?);
        unknown.note(kind.is_none(), "item types");
        // These attributes have hashed values, for a search in a locked keyring. The encrypted
        // part has the real ones.
        item::read_attributes(fields, |_, _| {})?;
        heads.push(Head {
            id,
            kind: kind.unwrap_or(Kind::Generic),
        });
    }

    let mut ids: Vec<u32> = heads.iter().map(|head| head.id).collect();
    ids.sort_unstable();
    for pair in ids.array_windows() {
        let [one, other] = pair;
        unknown.note(one == other, "items with the ID of another item");
    }

    Ok(heads)
}
