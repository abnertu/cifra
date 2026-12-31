//! The content of the two sealed parts of an item.

use std::fmt;

use cifra_crypto::SecretBytes;
use zeroize::Zeroizing;

use crate::cursor::Cursor;
use crate::{Failure, Reason, limits};

/// The label and the attributes of an item.
///
/// The memory loses them when the value goes, and `Debug` does not print them.
#[derive(PartialEq, Eq)]
pub struct Meta {
    label: Zeroizing<String>,
    /// Ascending by name, each name one time.
    attributes: Vec<Attribute>,
}

/// The name and the value.
type Attribute = (Zeroizing<String>, Zeroizing<String>);

impl Meta {
    /// Take a label and the attributes in any order.
    ///
    /// # Errors
    ///
    /// `Failure::Limit` for a text or a count over its limit. `Failure::Invalid` for a text with
    /// the byte 0, or a name that comes two times.
    pub fn new<'a>(
        label: &str,
        attributes: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, Failure> {
        let mut attributes: Vec<Attribute> = attributes
            .into_iter()
            .map(|(name, value)| (name.to_owned().into(), value.to_owned().into()))
            .collect();
        attributes.sort_unstable_by(|(one, _), (other, _)| one.as_str().cmp(other));
        let meta = Self {
            label: label.to_owned().into(),
            attributes,
        };
        meta.check()?;

        Ok(meta)
    }

    /// The label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The attributes, ascending by name.
    #[must_use]
    pub fn attributes(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.attributes
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// The rules for the content. The reader and the writer share them.
    fn check(&self) -> Result<(), Failure> {
        let texts = self
            .attributes
            .iter()
            .flat_map(|(name, value)| [name, value]);
        if self.label.len() > limits::LABEL {
            Err(Failure::Limit("a label has at most 1024 bytes"))
        } else if self.attributes.len() > limits::ATTRIBUTES {
            Err(Failure::Limit("an item has at most 64 attributes"))
        } else if self.attributes.iter().any(|(name, value)| {
            name.len() > limits::ATTRIBUTE_NAME || value.len() > limits::ATTRIBUTE_VALUE
        }) {
            Err(Failure::Limit(
                "an attribute has a name of at most 256 bytes and a value of at most 4096 bytes",
            ))
        } else if texts.chain([&self.label]).any(|text| text.contains('\0')) {
            Err(Failure::Invalid("a text has no byte 0"))
        } else if !self
            .attributes
            .is_sorted_by(|(one, _), (other, _)| one.as_str() < other.as_str())
        {
            Err(Failure::Invalid("each attribute name comes one time"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut plain = Plain::new(
            self.attributes
                .iter()
                .map(|(name, value)| name.len().saturating_add(value.len()).saturating_add(4))
                .fold(self.label.len().saturating_add(4), usize::saturating_add),
        );
        plain.short(self.label.as_bytes())?;
        plain
            .0
            .extend(length::<u16>(self.attributes.len())?.to_le_bytes());
        for (name, value) in self.attributes() {
            plain.0.extend_from_slice(&encode_pair(name, value)?);
        }

        Ok(plain.0)
    }

    pub(crate) fn decode(plain: &[u8]) -> Result<Self, Reason> {
        let mut fields = Cursor::new(plain, Reason::Sealed);
        let label = text(&mut fields)?;
        let count = usize::from(fields.u16()?);
        if count > limits::ATTRIBUTES {
            return Err(Reason::Sealed);
        }

        let attributes = (0..count)
            .map(|_| Ok((text(&mut fields)?, text(&mut fields)?)))
            .collect::<Result<_, _>>()?;
        fields.end()?;
        let meta = Self { label, attributes };
        meta.check().map_err(|_| Reason::Sealed)?;

        Ok(meta)
    }
}

impl fmt::Debug for Meta {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// The content type and the value of an item.
///
/// The memory loses them when the value goes, and `Debug` does not print them.
pub struct Secret {
    content_type: Zeroizing<String>,
    value: SecretBytes,
}

impl Secret {
    /// Take a content type and a value.
    ///
    /// # Errors
    ///
    /// `Failure::Limit` for one over its limit, and `Failure::Invalid` for a content type with
    /// the byte 0.
    pub fn new(content_type: &str, value: SecretBytes) -> Result<Self, Failure> {
        let secret = Self {
            content_type: content_type.to_owned().into(),
            value,
        };
        secret.check()?;

        Ok(secret)
    }

    /// The content type.
    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// The value.
    #[must_use]
    pub fn value(&self) -> &SecretBytes {
        &self.value
    }

    /// The rules for the content. The reader and the writer share them.
    fn check(&self) -> Result<(), Failure> {
        if self.content_type.len() > limits::CONTENT_TYPE {
            Err(Failure::Limit("a content type has at most 255 bytes"))
        } else if self.value.expose().len() > limits::SECRET {
            Err(Failure::Limit("a secret has at most 1048576 bytes"))
        } else if self.content_type.contains('\0') {
            Err(Failure::Invalid("a text has no byte 0"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let (content_type, value) = (self.content_type.as_bytes(), self.value.expose());
        let size = content_type.len().saturating_add(value.len());
        let mut plain = Plain::new(size.saturating_add(5)).0;
        plain.push(length(content_type.len())?);
        plain.extend_from_slice(content_type);
        plain.extend(length::<u32>(value.len())?.to_le_bytes());
        plain.extend_from_slice(value);

        Ok(plain)
    }

    pub(crate) fn decode(plain: &[u8]) -> Result<Self, Reason> {
        let mut fields = Cursor::new(plain, Reason::Sealed);
        let size = usize::from(fields.u8()?);
        let content_type = utf8(fields.take(size)?)?;
        let size = usize::try_from(fields.u32()?).map_err(|_| Reason::Sealed)?;
        let value = SecretBytes::new(fields.take(size)?.to_vec());
        fields.end()?;
        let secret = Self {
            content_type,
            value,
        };
        secret.check().map_err(|_| Reason::Sealed)?;

        Ok(secret)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// The bytes of a part before it is sealed.
struct Plain(Zeroizing<Vec<u8>>);

impl Plain {
    /// Reserve the whole size. A buffer that grows leaves a copy that nobody wipes.
    fn new(size: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(size)))
    }

    /// Add bytes after their length of two bytes.
    fn short(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.0.extend(length::<u16>(bytes.len())?.to_le_bytes());
        self.0.extend_from_slice(bytes);

        Ok(())
    }
}

/// The form of an attribute in the file. The index hashes the same bytes.
pub fn encode_pair(name: &str, value: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let size = name.len().saturating_add(value.len()).saturating_add(4);
    let mut plain = Plain::new(size);
    plain.short(name.as_bytes())?;
    plain.short(value.as_bytes())?;

    Ok(plain.0)
}

/// A length as the integer of its field.
pub fn length<T: TryFrom<usize>>(length: usize) -> Result<T, Failure> {
    T::try_from(length).map_err(|_| Failure::Limit("a field is too long"))
}

/// A text after its length of two bytes.
fn text(fields: &mut Cursor<'_>) -> Result<Zeroizing<String>, Reason> {
    let size = usize::from(fields.u16()?);

    utf8(fields.take(size)?)
}

fn utf8(bytes: &[u8]) -> Result<Zeroizing<String>, Reason> {
    str::from_utf8(bytes)
        .map(|text| text.to_owned().into())
        .map_err(|_| Reason::Sealed)
}
