//! Give any bytes to the decoders of an opened part, and any item to the writer.
//!
//! A panic is a finding. So is a good item that the writer refuses, a bad one that it accepts,
//! and an item that comes back with a difference.
#![forbid(unsafe_code)]
#![no_main]

use std::collections::BTreeMap;
use std::process;

use libfuzzer_sys::fuzz_target;
use operculum_crypto::{MasterKey, SecretBytes};
use operculum_store::{Collection, CollectionFile, Failure, Meta, Secret, fuzzing, limits};

const STORE_ID: [u8; 16] = [0; 16];

thread_local! {
    static MASTER: MasterKey = MasterKey::generate().unwrap_or_else(|_| process::abort());
}

/// Takes the lengths of the fields from the start of the input, and their bytes from the rest.
struct Input<'a> {
    left: &'a [u8],
}

impl Input<'_> {
    /// A length from 0 to one above the limit.
    fn length(&mut self, limit: usize) -> usize {
        let Some((bytes, left)) = self.left.split_first_chunk() else {
            return 0;
        };
        self.left = left;

        usize::from(u16::from_le_bytes(*bytes)) % (limit + 2)
    }
}

/// An item before its limits are checked.
struct Item {
    label: String,
    attributes: Vec<(String, String)>,
    content_type: String,
    value: Vec<u8>,
}

impl Item {
    fn read(input: &[u8]) -> Self {
        let mut input = Input { left: input };
        let label = input.length(limits::LABEL);
        let attributes: Vec<_> = (0..input.length(limits::ATTRIBUTES))
            .map(|_| {
                (
                    input.length(limits::ATTRIBUTE_NAME),
                    input.length(limits::ATTRIBUTE_VALUE),
                )
            })
            .collect();
        let content_type = input.length(limits::CONTENT_TYPE);
        let value = input.length(usize::from(u16::MAX) - 1);

        // A short input then still fills long fields.
        let mut bytes = input.left.iter().chain(b"a").copied().cycle();
        // One byte below 80 is a character. Each other one starts three bytes with the number
        // of any character, so that a text also has characters of two to four bytes.
        let mut text = |length: usize| -> String {
            let mut text = String::with_capacity(length);
            while text.len() < length {
                let mut next = || bytes.next().unwrap_or_default();
                let byte = next();
                let character = if byte < 0x80 {
                    char::from(byte)
                } else {
                    let number = [byte & 0x1F, next(), next(), 0];

                    char::from_u32(u32::from_be_bytes(number) >> 8).unwrap_or('?')
                };
                // The last character keeps the exact length, which the limits need.
                let fits = text.len() + character.len_utf8() <= length;
                text.push(if fits { character } else { '?' });
            }

            text
        };

        Self {
            label: text(label),
            attributes: attributes
                .into_iter()
                .map(|(name, value)| (text(name), text(value)))
                .collect(),
            content_type: text(content_type),
            value: bytes.take(value).collect(),
        }
    }

    /// The rules of the format for the label and the attributes.
    fn has_good_meta(&self, sorted: &BTreeMap<&str, &str>) -> bool {
        let good = |text: &str, limit: usize| text.len() <= limit && !text.contains('\0');

        good(&self.label, limits::LABEL)
            && self.attributes.len() <= limits::ATTRIBUTES
            && sorted.len() == self.attributes.len()
            && sorted.iter().all(|(name, value)| {
                good(name, limits::ATTRIBUTE_NAME) && good(value, limits::ATTRIBUTE_VALUE)
            })
    }

    fn has_good_secret(&self) -> bool {
        self.content_type.len() <= limits::CONTENT_TYPE && !self.content_type.contains('\0')
    }
}

/// Write an item, and read it back.
fn store(meta: &Meta, secret: &Secret, master: &MasterKey) -> Result<(Meta, Secret), Failure> {
    let mut collection = Collection::create("login", "", &STORE_ID, master, 0)?;
    let id = collection.insert(meta, secret, 0)?;
    let bytes = collection.encode()?;
    let read = CollectionFile::parse(&bytes)?.open("login", &STORE_ID, master)?;

    Ok((read.meta(id)?, read.secret(id)?))
}

fuzz_target!(|input: &[u8]| {
    let _ = fuzzing::decode_meta(input);
    let _ = fuzzing::decode_secret(input);

    let item = Item::read(input);
    let pairs = || {
        item.attributes
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    };
    let sorted: BTreeMap<_, _> = pairs().collect();
    let meta = Meta::new(&item.label, pairs());
    let secret = Secret::new(&item.content_type, SecretBytes::new(item.value.clone()));
    assert_eq!(meta.is_ok(), item.has_good_meta(&sorted));
    assert_eq!(secret.is_ok(), item.has_good_secret());
    let (Ok(meta), Ok(secret)) = (meta, secret) else {
        return;
    };

    let stored = MASTER.with(|master| store(&meta, &secret, master));
    assert!(stored.is_ok_and(|(meta, secret)| {
        meta.label() == item.label
            && meta.attributes().eq(sorted)
            && secret.content_type() == item.content_type
            && secret.value().expose() == item.value
    }));
});
