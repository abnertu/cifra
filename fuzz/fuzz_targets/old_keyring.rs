//! Give any bytes to both parsers of the keyring file of gnome-keyring.
//!
//! A panic is a finding. A refusal is not. No input would pass the MD5 of the encrypted part, so
//! the parser of its content gets the bytes without the cipher.
#![forbid(unsafe_code)]
#![no_main]

use std::num::NonZeroU32;
use std::process;

use cifra_crypto::{Fault, Guarded, SecretBytes, open_old_keyring};
use cifra_legacy::{Head, Kind, Sealed, items};
use libfuzzer_sys::fuzz_target;

const EXAMPLE: &[u8] = include_bytes!("../../tests/vectors/gnome-keyring/login.keyring");
const PASSWORD: &[u8] = b"synthetic";
/// The places of the number of hash passes, the salt and the encrypted part of the example.
const ITERATIONS: usize = 53;
const SALT: usize = 57;
const ENCRYPTED: usize = 572;
/// The number of its items.
const ITEMS: usize = 5;

thread_local! {
    static PLAIN: SecretBytes = decrypt().unwrap_or_else(|| process::abort());
}

fn decrypt() -> Option<SecretBytes> {
    let password = Guarded::fill(PASSWORD.len(), |bytes| {
        bytes.copy_from_slice(PASSWORD);

        Ok::<_, Fault>(PASSWORD.len())
    })
    .ok()?;
    let iterations = u32::from_be_bytes(*EXAMPLE.get(ITERATIONS..)?.first_chunk()?);
    let salt = EXAMPLE.get(SALT..)?.first_chunk()?;

    open_old_keyring(
        &password,
        salt,
        NonZeroU32::new(iterations)?,
        EXAMPLE.get(ENCRYPTED..)?,
    )
    .ok()?
}

/// The example with the changes of the input, each of them a place in two bytes and a new byte.
fn change(example: &[u8], input: &[u8]) -> Vec<u8> {
    let mut changed = example.to_vec();
    for [low, high, byte] in input.as_chunks().0 {
        let place = usize::from(u16::from_le_bytes([*low, *high])) % example.len();
        if let Some(old) = changed.get_mut(place) {
            *old = *byte;
        }
    }

    changed
}

fuzz_target!(|input: &[u8]| {
    let heads = [Head {
        id: 1,
        kind: Kind::Network,
    }; ITEMS];
    let _ = Sealed::parse(input);
    let _ = Sealed::parse(&change(EXAMPLE, input));
    let _ = items(input, &heads);
    PLAIN.with(|plain| {
        let _ = items(&change(plain.expose(), input), &heads);
    });
});
