//! Give any bytes to the reader of the key file.
//!
//! A panic is a finding. A refusal is not. No input computes a password hash.
#![forbid(unsafe_code)]
#![no_main]

mod forms;

use libfuzzer_sys::fuzz_target;
use operculum_store::KeyFile;

const EXAMPLE: &[u8] = include_bytes!("../../tests/vectors/v1/keys");

fuzz_target!(|input: &[u8]| {
    let _ = KeyFile::parse(input);
    // The parser does not check the MAC, because that needs a key.
    for bytes in forms::make_files(input, EXAMPLE, |_| None) {
        if let Ok(file) = KeyFile::parse(&bytes) {
            assert!(file.bytes() == bytes);
        }
    }
});
