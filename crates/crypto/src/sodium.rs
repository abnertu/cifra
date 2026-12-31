//! One safe function for each libsodium call.
//!
//! The types of the arguments fix each length that libsodium reads or writes.

use core::ptr;
use std::process;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::{Fault, sys};

pub const KEY: usize = 32;
pub const SALT: usize = 16;
pub const NONCE: usize = 24;
pub const TAG: usize = 16;
pub const HASH: usize = 32;
pub const CONTEXT: usize = 8;
/// The block of the padding.
pub const BLOCK: usize = 64;
const MIB: usize = 1 << 20;

/// Prepare libsodium, and compare each size of this crate with the library.
///
/// Each other function calls it, so a call is needed only to report the fault.
///
/// # Errors
///
/// `Fault::Library` when libsodium does not start or has another size.
pub fn init() -> Result<(), Fault> {
    static STATE: OnceLock<bool> = OnceLock::new();

    let ready = *STATE.get_or_init(|| {
        // SAFETY: these functions take no argument, and `sodium_init` may run in any thread.
        unsafe {
            sys::sodium_init() >= 0
                && sys::crypto_pwhash_saltbytes() == SALT
                && sys::crypto_aead_xchacha20poly1305_ietf_keybytes() == KEY
                && sys::crypto_aead_xchacha20poly1305_ietf_npubbytes() == NONCE
                && sys::crypto_aead_xchacha20poly1305_ietf_abytes() == TAG
                && sys::crypto_kdf_keybytes() == KEY
                && sys::crypto_kdf_contextbytes() == CONTEXT
                && sys::crypto_generichash_bytes() == HASH
                && sys::crypto_generichash_keybytes_min() == SALT
                && sys::crypto_generichash_keybytes_max() >= KEY
        }
    });

    if ready { Ok(()) } else { Err(Fault::Library) }
}

/// End the process when a call fails that cannot fail with the sizes of this module.
///
/// The callers have no safe value to go on with: a hash of zeros or a nonce that is not random
/// would look like a good one.
fn require(done: bool) {
    if !done {
        process::abort();
    }
}

/// The length as the C type. Each target of this program has 64 bits or less.
fn long(length: usize) -> u64 {
    u64::try_from(length).unwrap_or_else(|_| process::abort())
}

/// Fill `bytes` with random bytes of the system.
pub fn random(bytes: &mut [u8]) {
    require(init().is_ok());
    // SAFETY: the pointer and the length are those of one slice that this call may write.
    unsafe { sys::randombytes_buf(bytes.as_mut_ptr().cast(), bytes.len()) }
}

/// Argon2id 1.3 with one lane.
pub fn password_hash(
    out: &mut [u8; KEY],
    password: &[u8],
    salt: &[u8; SALT],
    passes: u32,
    mib: u32,
) -> Result<(), Fault> {
    init()?;
    let memory = usize::try_from(mib)
        .ok()
        .and_then(|mib| mib.checked_mul(MIB))
        .ok_or(Fault::Resources)?;
    // SAFETY: each pointer comes with the length of its slice, and the salt has the size that
    // `init` compared.
    let status = unsafe {
        sys::crypto_pwhash(
            out.as_mut_ptr(),
            long(KEY),
            password.as_ptr().cast(),
            long(password.len()),
            salt.as_ptr(),
            u64::from(passes),
            memory,
            sys::crypto_pwhash_alg_argon2id13(),
        )
    };

    if status == 0 {
        Ok(())
    } else {
        Err(Fault::Resources)
    }
}

/// XChaCha20-Poly1305: the ciphertext and then the tag.
pub fn seal(key: &[u8; KEY], nonce: &[u8; NONCE], ad: &[u8], plain: &[u8]) -> Vec<u8> {
    require(init().is_ok());
    let Some(length) = plain.len().checked_add(TAG) else {
        process::abort();
    };
    let mut sealed = vec![0; length];
    // SAFETY: `sealed` has the length of the plain text and the tag. Each other pointer comes
    // with the length of its slice or has the size that `init` compared. The two null pointers
    // are arguments that the function does not need.
    let status = unsafe {
        sys::crypto_aead_xchacha20poly1305_ietf_encrypt(
            sealed.as_mut_ptr(),
            ptr::null_mut(),
            plain.as_ptr(),
            long(plain.len()),
            ad.as_ptr(),
            long(ad.len()),
            ptr::null(),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    require(status == 0);

    sealed
}

/// Open the output of [`seal`] into `out`. False when the tag is wrong or a length does not fit.
pub fn open(
    out: &mut [u8],
    key: &[u8; KEY],
    nonce: &[u8; NONCE],
    ad: &[u8],
    sealed: &[u8],
) -> bool {
    if init().is_err() || sealed.len().checked_sub(TAG) != Some(out.len()) {
        return false;
    }

    // SAFETY: `out` has the length of the sealed bytes without the tag, as the check above says.
    // Each other pointer comes with the length of its slice or has the size that `init`
    // compared. The two null pointers are arguments that the function does not need.
    let status = unsafe {
        sys::crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            sealed.as_ptr(),
            long(sealed.len()),
            ad.as_ptr(),
            long(ad.len()),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };

    status == 0
}

/// One subkey of a master key.
pub fn subkey(out: &mut [u8; KEY], id: u64, context: [u8; CONTEXT], key: &[u8; KEY]) {
    require(init().is_ok());
    // SAFETY: `init` compared the size of the context and of the key, and `out` has the length
    // that the call names.
    let status = unsafe {
        sys::crypto_kdf_derive_from_key(
            out.as_mut_ptr(),
            KEY,
            id,
            context.as_ptr().cast(),
            key.as_ptr(),
        )
    };
    require(status == 0);
}

/// BLAKE2b with 32 bytes of output and a key of `N` bytes. No key when `N` is 0.
pub fn hash<const N: usize>(key: &[u8; N], message: &[u8]) -> [u8; HASH] {
    const { assert!(N == 0 || N == SALT || N == KEY) };
    require(init().is_ok());
    let mut out = [0; HASH];
    // SAFETY: each pointer comes with the length of its array or slice. libsodium reads no key
    // when its length is 0.
    let status = unsafe {
        sys::crypto_generichash(
            out.as_mut_ptr(),
            HASH,
            message.as_ptr(),
            long(message.len()),
            key.as_ptr(),
            N,
        )
    };
    require(status == 0);

    out
}

/// Whether two slices are equal, in a time that depends only on their lengths.
pub fn same(one: &[u8], other: &[u8]) -> bool {
    if one.len() != other.len() {
        return false;
    }

    // SAFETY: both pointers have the length of the first slice, as the check above says.
    unsafe { sys::sodium_memcmp(one.as_ptr().cast(), other.as_ptr().cast(), one.len()) == 0 }
}

/// The plain text and its padding, up to the next multiple of [`BLOCK`] above its length.
pub fn pad(plain: &[u8]) -> Zeroizing<Vec<u8>> {
    let padded = (plain.len() / BLOCK)
        .checked_add(1)
        .and_then(|blocks| blocks.checked_mul(BLOCK));
    let Some(padded) = padded else {
        process::abort();
    };
    // The whole capacity comes first. A buffer that grows leaves a copy that nobody wipes.
    let mut bytes = Zeroizing::new(Vec::with_capacity(padded));
    bytes.extend_from_slice(plain);
    bytes.resize(padded, 0);

    let mut length = 0;
    // SAFETY: the buffer has `padded` bytes, which the last argument names as its limit.
    let status = unsafe {
        sys::sodium_pad(
            &raw mut length,
            bytes.as_mut_ptr(),
            plain.len(),
            BLOCK,
            padded,
        )
    };
    require(status == 0 && length == padded);

    bytes
}

/// The length of the plain text in the output of [`pad`]. Nothing when the padding has another form.
pub fn unpad(padded: &[u8]) -> Option<usize> {
    // libsodium accepts 100 bytes for a block of 64, so the length has a check of its own.
    if padded.is_empty() || !padded.len().is_multiple_of(BLOCK) {
        return None;
    }

    let mut length = 0;
    // SAFETY: the pointer and the length are those of one slice.
    let status =
        unsafe { sys::sodium_unpad(&raw mut length, padded.as_ptr(), padded.len(), BLOCK) };

    (status == 0 && length < padded.len()).then_some(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of a hexadecimal text.
    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();

        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// The bytes that count up from `first`.
    fn count<const N: usize>(first: u8) -> [u8; N] {
        std::array::from_fn(|place| (first..).nth(place).unwrap())
    }

    #[test]
    fn known_answers_of_the_password_hash() {
        let mut key = [0; KEY];
        password_hash(&mut key, b"synthetic", &count(0x10), 3, 64).unwrap();

        let expected = "62fe0a2e88bc2a74e8af79ce98c75355cdd70ebfa520c205a28f404aef11a69e";
        assert_eq!(key[..], hex(expected));
    }

    #[test]
    fn known_answers_of_the_subkeys() {
        let id = 0x0102_0304_0506_0708;
        for (context, id, expected) in [
            (
                *b"opcolrec",
                id,
                "8feb12df7f900bac77a616e1c8715c56c1a54e76ecb2c89747e0620a5a9e8137",
            ),
            (
                *b"opcolmac",
                id,
                "4ef127bb1be69eef8657b19efc2d049e4c8d4fd60e5e16fcb136943b392c0409",
            ),
            (
                *b"opkeymac",
                0,
                "028fd6cde671bcb02014adf1a2b7b7baf1a012a7e7f04039fa470cfc7e18ea5d",
            ),
        ] {
            let mut key = [0; KEY];
            subkey(&mut key, id, context, &count(0x40));

            assert_eq!(key[..], hex(expected), "{context:?}");
        }
    }

    #[test]
    fn known_answers_of_the_hashes() {
        assert_eq!(
            hash(&count::<KEY>(0x40), b"abc")[..],
            hex("52cd07d6d5c07fe7b6c0cdb348fbccde6d6bfc92d6af927d908174278407d7aa")
        );
        assert_eq!(
            hash(&count::<SALT>(0), b"abc")[..],
            hex("3fd8fd31501cdbe942607b204368e3dc4ebce5744de1a955a6025f5c9848bb20")
        );
        assert_eq!(
            hash(&[], b"abc")[..],
            hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
        );
    }

    /// The vector of draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    #[test]
    fn known_answers_of_the_cipher() {
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one \
                      tip for the future, sunscreen would be it.";
        let sealed = hex("
            bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
            731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
            2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
            21f9664c97637da9768812f615c68b13b52e
            c0875924c1c7987947deafd8780acf49");
        let (key, nonce) = (count(0x80), count(0x40));
        let ad = hex("50515253c0c1c2c3c4c5c6c7");

        let mut opened = [0; 114];
        assert!(open(&mut opened, &key, &nonce, &ad, &sealed));
        assert_eq!(&opened, plain);
        assert_eq!(seal(&key, &nonce, &ad, plain), sealed);
    }

    #[test]
    fn known_answers_of_the_padding() {
        for (length, padded) in [(0, 64), (5, 64), (63, 64), (64, 128)] {
            let plain = vec![7; length];
            let bytes = pad(&plain);

            assert_eq!(bytes.len(), padded);
            assert_eq!(bytes[..length], plain);
            assert_eq!(bytes[length], 0x80);
            assert!(bytes[length + 1..].iter().all(|byte| *byte == 0));
            assert_eq!(unpad(&bytes), Some(length));
        }
    }
}
