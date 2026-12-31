//! The committed files of `tests/vectors/v1/`, which the reader in Python wrote.

use std::fs;
use std::path::PathBuf;

use operculum_crypto::{Fault, Guarded, checksum};

fn directory() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/vectors/v1"
    ))
}

pub fn read(name: &str) -> Vec<u8> {
    fs::read(directory().join(name)).unwrap()
}

/// Each refused file whose name ends with `suffix`: its name, its reason and its bytes.
pub fn refused(suffix: &str) -> Vec<(String, String, Vec<u8>)> {
    let files: Vec<_> = fs::read_dir(directory().join("refused"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(suffix))
        .map(|name| {
            let reason = name.split_once("--").unwrap().0.to_owned();
            let bytes = read(&format!("refused/{name}"));

            (name, reason, bytes)
        })
        .collect();
    assert!(!files.is_empty(), "no refused file with {suffix}");

    files
}

pub fn password(text: &str) -> Guarded {
    Guarded::fill(text.len().max(1), |bytes| {
        bytes[..text.len()].copy_from_slice(text.as_bytes());

        Ok::<_, Fault>(text.len())
    })
    .unwrap()
}

/// Compute the checksum of a changed file again, as an attacker does.
pub fn fix_checksum(bytes: &mut [u8]) {
    let (body, sum) = bytes.split_last_chunk_mut::<32>().unwrap();
    *sum = checksum(body);
}
