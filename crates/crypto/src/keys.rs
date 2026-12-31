//! The four kinds of keys. No function takes one kind in place of another.

use zeroize::Zeroizing;

use crate::guarded::{Guarded, Key};
use crate::sodium::{self, CONTEXT, HASH, KEY, NONCE, SALT, TAG};
use crate::{Cost, Fault, SecretBytes};

/// The length of a sealed master key.
const SEALED_KEY: usize = KEY + TAG;

/// The key that a password gives. It opens one key slot.
#[derive(Debug)]
pub struct Kek(Key);

impl Kek {
    /// Hash `password` with Argon2id. This takes the time and the memory of `cost`.
    ///
    /// # Errors
    ///
    /// `Fault::Resources` when the system does not give the memory.
    pub fn derive(password: &Guarded, salt: &[u8; SALT], cost: Cost) -> Result<Self, Fault> {
        Key::fill(|key| {
            sodium::password_hash(key, password.bytes(), salt, cost.passes(), cost.mib())
        })
        .map(Self)
    }

    /// Seal the master key with a new nonce. Returns the nonce and the sealed bytes.
    ///
    /// # Errors
    ///
    /// `Fault::Library` when libsodium gives another length.
    pub fn seal_master(
        &self,
        master: &MasterKey,
        ad: &[u8],
    ) -> Result<([u8; NONCE], [u8; SEALED_KEY]), Fault> {
        let nonce = new_nonce();
        let sealed = sodium::seal(self.0.bytes(), &nonce, ad, master.0.bytes());

        Ok((nonce, sealed.try_into().map_err(|_| Fault::Library)?))
    }

    /// Open the master key of a slot. `None` when this key or `ad` is not that of the slot.
    ///
    /// # Errors
    ///
    /// `Fault::Resources` when the system does not give the memory.
    pub fn open_master(
        &self,
        nonce: &[u8; NONCE],
        sealed: &[u8; SEALED_KEY],
        ad: &[u8],
    ) -> Result<Option<MasterKey>, Fault> {
        let mut opened = false;
        let key = Key::fill(|key| {
            opened = sodium::open(key, self.0.bytes(), nonce, ad, sealed);

            Ok(())
        })?;

        Ok(opened.then_some(MasterKey(key)))
    }
}

/// The key of a store. Its only use is to give the other keys.
#[derive(Debug)]
pub struct MasterKey(Key);

impl MasterKey {
    /// Make a random key.
    ///
    /// # Errors
    ///
    /// `Fault::Resources` when the system does not give the memory.
    pub fn generate() -> Result<Self, Fault> {
        Key::fill(|key| {
            sodium::random(key);

            Ok(())
        })
        .map(Self)
    }

    /// The key that authenticates the key file.
    ///
    /// # Errors
    ///
    /// `Fault::Resources` when the system does not give the memory.
    pub fn key_file_mac(&self) -> Result<MacKey, Fault> {
        self.subkey(*b"cfkeymac", 0).map(MacKey)
    }

    /// The key that authenticates one collection file.
    ///
    /// # Errors
    ///
    /// `Fault::Resources` when the system does not give the memory.
    pub fn collection_mac(&self, file_id: u64) -> Result<MacKey, Fault> {
        self.subkey(*b"cfcolmac", file_id).map(MacKey)
    }

    /// The key that seals the parts of one collection file.
    ///
    /// # Errors
    ///
    /// `Fault::Resources` when the system does not give the memory.
    pub fn collection_seal(&self, file_id: u64) -> Result<SealKey, Fault> {
        self.subkey(*b"cfcolrec", file_id).map(SealKey)
    }

    /// Whether both are the same key, in constant time.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        sodium::same(self.0.bytes(), other.0.bytes())
    }

    fn subkey(&self, context: [u8; CONTEXT], id: u64) -> Result<Key, Fault> {
        Key::fill(|key| {
            sodium::subkey(key, id, context, self.0.bytes());

            Ok(())
        })
    }
}

/// The key that authenticates a file.
#[derive(Debug)]
pub struct MacKey(Key);

impl MacKey {
    /// The authentication code of `message`.
    #[must_use]
    pub fn tag(&self, message: &[u8]) -> [u8; HASH] {
        sodium::hash(self.0.bytes(), message)
    }

    /// Whether `tag` is the code of `message`, in constant time.
    #[must_use]
    pub fn verify(&self, message: &[u8], tag: &[u8; HASH]) -> bool {
        sodium::same(&self.tag(message), tag)
    }
}

/// A sealed part: its nonce, and the ciphertext with the tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The random nonce.
    pub nonce: [u8; NONCE],
    /// The ciphertext of the padded plain text, and the tag.
    pub bytes: Vec<u8>,
}

/// The key that seals the parts of a file.
#[derive(Debug)]
pub struct SealKey(Key);

impl SealKey {
    /// Pad `plain` to a multiple of 64 bytes, and seal it with a new nonce.
    #[must_use]
    pub fn seal(&self, plain: &[u8], ad: &[u8]) -> Sealed {
        let nonce = new_nonce();
        let bytes = sodium::seal(self.0.bytes(), &nonce, ad, &sodium::pad(plain));

        Sealed { nonce, bytes }
    }

    /// Open a part and remove its padding.
    ///
    /// `None` when the key or `ad` is not that of the part, when a byte changed, or when the
    /// padding has another form than that of [`SealKey::seal`].
    #[must_use]
    pub fn open(&self, sealed: &Sealed, ad: &[u8]) -> Option<SecretBytes> {
        let mut plain = Zeroizing::new(vec![0; sealed.bytes.len().checked_sub(TAG)?]);
        if !sodium::open(&mut plain, self.0.bytes(), &sealed.nonce, ad, &sealed.bytes) {
            return None;
        }

        let length = sodium::unpad(&plain)?;
        plain.truncate(length);

        Some(SecretBytes::new(std::mem::take(&mut *plain)))
    }
}

fn new_nonce() -> [u8; NONCE] {
    let mut nonce = [0; NONCE];
    sodium::random(&mut nonce);

    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    const AD: &[u8] = b"a synthetic place";

    fn new_key() -> SealKey {
        MasterKey::generate().unwrap().collection_seal(1).unwrap()
    }

    fn opened(key: &SealKey, sealed: &Sealed, ad: &[u8]) -> Option<Vec<u8>> {
        key.open(sealed, ad).map(|plain| plain.expose().to_vec())
    }

    #[test]
    fn two_seals_of_one_text_differ() {
        let key = new_key();
        let (one, two) = (key.seal(b"synthetic", AD), key.seal(b"synthetic", AD));

        assert_ne!(one.nonce, two.nonce);
        assert_ne!(one.bytes, two.bytes);
        for sealed in [one, two] {
            assert_eq!(opened(&key, &sealed, AD).unwrap(), b"synthetic");
        }
    }

    #[test]
    fn a_changed_seal_does_not_open() {
        let key = new_key();
        let sealed = key.seal(b"synthetic", AD);

        assert_eq!(opened(&key, &sealed, b"another place"), None);
        assert_eq!(opened(&new_key(), &sealed, AD), None);
        for place in 0..NONCE {
            let mut changed = sealed.clone();
            changed.nonce[place] ^= 1;
            assert_eq!(opened(&key, &changed, AD), None, "nonce byte {place}");
        }

        for place in 0..sealed.bytes.len() {
            let mut changed = sealed.clone();
            changed.bytes[place] ^= 1;
            assert_eq!(opened(&key, &changed, AD), None, "byte {place}");
        }
    }

    #[test]
    fn a_seal_with_another_length_does_not_open() {
        let key = new_key();
        // libsodium accepts both forms of padding below, and a store has only one.
        let mut plain = [0; 100];
        plain[40] = 0x80;
        for length in [0, 100] {
            let nonce = new_nonce();
            let bytes = sodium::seal(key.0.bytes(), &nonce, AD, &plain[..length]);

            assert_eq!(opened(&key, &Sealed { nonce, bytes }, AD), None, "{length}");
        }

        let short = Sealed {
            nonce: new_nonce(),
            bytes: vec![0; TAG - 1],
        };
        assert_eq!(opened(&key, &short, AD), None);
    }
}
