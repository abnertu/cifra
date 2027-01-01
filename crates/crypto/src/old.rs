//! The encryption of the keyring file of gnome-keyring. ADR 0019 permits it for this one use.
//!
//! Nothing of Cifra is encrypted with it, and the crate has no function that encrypts with it.

use std::mem;
use std::num::NonZeroU32;

use aes::Aes128;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use md5::Md5;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::guarded::{Guarded, Key};
use crate::{Fault, SecretBytes};

/// The length of the MD5, of the AES key and of the IV.
const BLOCK: usize = 16;

/// Open the encrypted part of a keyring file of gnome-keyring. Returns the bytes after the MD5.
///
/// `None` for a wrong password or a changed part. Nothing tells the two apart. `None` also for a
/// part that is no whole number of blocks. This computes `iterations` hashes, so the caller sets
/// the limit.
///
/// # Errors
///
/// `Fault::Resources` when the system does not give the memory.
pub fn open_old_keyring(
    password: &Guarded,
    salt: &[u8; 8],
    iterations: NonZeroU32,
    encrypted: &[u8],
) -> Result<Option<SecretBytes>, Fault> {
    let key = Key::fill(|digest| {
        Sha256::new()
            .chain_update(password.bytes())
            .chain_update(salt)
            .finalize_into(digest.into());
        for _ in 1..iterations.get() {
            let hash = Sha256::new().chain_update(*digest);
            hash.finalize_into(digest.into());
        }

        Ok(())
    })?;
    let ([key, iv], []) = key.bytes().as_chunks::<BLOCK>() else {
        return Err(Fault::Library);
    };

    // The cipher works in this buffer, so a fault leaves no decrypted copy.
    let mut plain = Zeroizing::new(encrypted.to_vec());
    let is_whole = cbc::Decryptor::<Aes128>::new(key.into(), iv.into())
        .decrypt_padded::<NoPadding>(&mut plain)
        .is_ok();
    let is_same = plain
        .split_first_chunk::<BLOCK>()
        .is_some_and(|(stored, rest)| Md5::digest(rest).as_slice() == stored);
    if !is_whole || !is_same {
        return Ok(None);
    }

    plain.drain(..BLOCK);

    Ok(Some(SecretBytes::new(mem::take(&mut plain))))
}
