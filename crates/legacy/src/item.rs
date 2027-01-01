//! The decrypted part of the file, and its items.

use cifra_crypto::SecretBytes;
use zeroize::Zeroizing;

use crate::reader::Reader;
use crate::{Error, Unknown};

/// The attribute with the name of the schema.
const SCHEMA: &str = "xdg:schema";
/// The start of the names that gnome-keyring keeps for itself.
const COMPATIBLE: &str = "gkr:compat:";
/// The name, the kind and the value of an attribute.
const LEAST_ATTRIBUTE: usize = 12;
/// The five fields of a line of an access list.
const LEAST_ACCESS: usize = 20;
/// The size of a block of the cipher, which the padding never fills.
const BLOCK: usize = 16;

/// The type of an item. Only the open part of the file has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A secret without a schema of its own.
    Generic,
    /// A password for a server.
    Network,
    /// A note.
    Note,
    /// The password of another keyring.
    Chained,
    /// The password of an encryption key.
    EncryptionKey,
    /// The password of a store of private keys.
    PkStorage,
}

impl Kind {
    /// The kind of a number of the file. gnome-keyring reads only its low 16 bits.
    pub(crate) fn of(number: u32) -> Option<Self> {
        Some(match number {
            0 => Self::Generic,
            1 => Self::Network,
            2 => Self::Note,
            3 => Self::Chained,
            4 => Self::EncryptionKey,
            0x100 => Self::PkStorage,
            _ => return None,
        })
    }

    /// A word for the kind.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Network => "network",
            Self::Note => "note",
            Self::Chained => "chained keyring",
            Self::EncryptionKey => "encryption key",
            Self::PkStorage => "key store",
        }
    }

    /// The schema that gnome-keyring gives an item of this kind without one.
    ///
    /// It also gives `Generic` one. The client stored none there, and its next replace must find
    /// the same attributes.
    fn schema(self) -> Option<&'static str> {
        match self {
            Self::Generic => None,
            Self::Network => Some("org.gnome.keyring.NetworkPassword"),
            Self::Note => Some("org.gnome.keyring.Note"),
            Self::Chained => Some("org.gnome.keyring.ChainedKeyring"),
            Self::EncryptionKey => Some("org.gnome.keyring.EncryptionKey"),
            Self::PkStorage => Some("org.gnome.keyring.PkStorage"),
        }
    }
}

/// What the open part says about an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The ID.
    pub id: u32,
    /// The type.
    pub kind: Kind,
}

/// An item as a client of the Secret Service sees it.
///
/// It has no `Debug`, and the memory loses its texts when the value goes.
pub struct Item {
    /// The ID and the type.
    pub head: Head,
    /// The label. An item without one has an empty label.
    pub label: Zeroizing<String>,
    /// The value. An item without one has an empty value.
    pub secret: SecretBytes,
    /// The seconds since 1970 at the creation.
    pub created: u64,
    /// The seconds since 1970 at the last change.
    pub modified: u64,
    /// The name and the value of each attribute, ascending by name. Each name comes one time.
    pub attributes: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    /// How many of the attributes are a number in the file.
    pub numbers: usize,
    /// The number of lines of the access list, which gnome-keyring does not apply.
    pub access: usize,
}

/// A value of an attribute.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    Text(Option<&'a str>),
    Number(u32),
}

/// Read the decrypted part after its MD5. `heads` are those of the open part, in its order.
/// Returns the items in ascending order of their IDs.
///
/// # Errors
///
/// `Error::Damaged`, or `Error::Unknown` with the count of each kind of unknown record.
pub fn items(plain: &[u8], heads: &[Head]) -> Result<Vec<Item>, Error> {
    let mut fields = Reader(plain);
    let mut unknown = Unknown::default();
    // The list grows with the items that are there.
    let mut items = Vec::new();
    for head in heads {
        items.push(read_item(*head, &mut fields, &mut unknown)?);
    }

    let padding = fields.0;
    unknown.note(
        padding.len() >= BLOCK || padding.iter().any(|byte| *byte != 0),
        "bytes after the last item",
    );
    unknown.check()?;
    items.sort_unstable_by_key(|item| item.head.id);

    Ok(items)
}

fn read_item(head: Head, fields: &mut Reader<'_>, unknown: &mut Unknown) -> Result<Item, Error> {
    let label = fields.text()?.unwrap_or_default().to_owned().into();
    let secret = SecretBytes::new(fields.bytes()?.unwrap_or_default().to_vec());
    let (created, modified) = (fields.u64()?, fields.u64()?);
    fields.reserved_string(unknown)?;
    fields.reserved(4, unknown)?;

    let mut attributes = Vec::new();
    let mut numbers: usize = 0;
    read_attributes(fields, |name, value| {
        let value = match value {
            Value::Text(text) => text.map(str::to_owned),
            Value::Number(number) => {
                numbers = numbers.saturating_add(1);

                Some(number.to_string())
            }
        };
        let (Some(name), Some(value)) = (name, value) else {
            unknown.note(true, "attributes without a name or a value");

            return;
        };
        unknown.note(
            name.starts_with(COMPATIBLE),
            "attributes with a name that gnome-keyring keeps for itself",
        );
        attributes.push((name.to_owned().into(), value.into()));
    })?;
    sort(&mut attributes);
    for [(one, _), (other, _)] in attributes.array_windows() {
        unknown.note(one == other, "attributes with the name of another one");
    }

    if let Some(schema) = head.kind.schema()
        && !attributes.iter().any(|(name, _)| name.as_str() == SCHEMA)
    {
        attributes.push((SCHEMA.to_owned().into(), schema.to_owned().into()));
        sort(&mut attributes);
    }

    let access = fields.count(LEAST_ACCESS)?;
    for _ in 0..access {
        // The permitted acts, the name and the path of a program.
        fields.u32()?;
        fields.text()?;
        fields.text()?;
        fields.reserved_string(unknown)?;
        fields.reserved(1, unknown)?;
    }

    Ok(Item {
        head,
        label,
        secret,
        created,
        modified,
        attributes,
        numbers,
        access,
    })
}

fn sort(attributes: &mut [(Zeroizing<String>, Zeroizing<String>)]) {
    attributes.sort_unstable_by(|(one, _), (other, _)| one.as_str().cmp(other));
}

/// Give the name and the value of each attribute to `each`.
pub fn read_attributes<'a>(
    fields: &mut Reader<'a>,
    mut each: impl FnMut(Option<&'a str>, Value<'a>),
) -> Result<(), Error> {
    for _ in 0..fields.count(LEAST_ATTRIBUTE)? {
        let name = fields.text()?;
        let value = match fields.u32()? {
            0 => Value::Text(fields.text()?),
            1 => Value::Number(fields.u32()?),
            _ => return Err(Error::Damaged),
        };
        each(name, value);
    }

    Ok(())
}
