//! One safe function for each libsodium call.
//!
//! The types of the arguments fix each length that libsodium reads or writes.

use std::process;
use std::sync::OnceLock;

use crate::{Fault, sys};

pub const HASH: usize = 32;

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
        unsafe { sys::sodium_init() >= 0 && sys::crypto_generichash_bytes() == HASH }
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

/// BLAKE2b with 32 bytes of output and a key of `N` bytes. No key when `N` is 0.
pub fn hash<const N: usize>(key: &[u8; N], message: &[u8]) -> [u8; HASH] {
    const { assert!(N == 0) };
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

    #[test]
    fn known_answers_of_the_hashes() {
        assert_eq!(
            hash(&[], b"abc")[..],
            hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
        );
    }
}
