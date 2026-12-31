//! Give any bytes to the reader of a collection file, and open what it accepts.
//!
//! A panic is a finding. A refusal is not.
#![forbid(unsafe_code)]
#![no_main]

mod forms;

use std::process;

use libfuzzer_sys::fuzz_target;
use operculum_crypto::{Fault, Guarded, MasterKey};
use operculum_store::{CollectionFile, Failure, KeyFile};

const KEYS: &[u8] = include_bytes!("../../tests/vectors/v1/keys");
const EXAMPLE: &[u8] = include_bytes!("../../tests/vectors/v1/login.collection");
const PASSWORD: &[u8] = b"synthetic";
/// The place of the file ID, which the key of the MAC depends on.
const FILE_ID: usize = 26;

thread_local! {
    /// The key of the example, so that only the start computes a password hash.
    static MASTER: MasterKey = unlock().unwrap_or_else(|_| process::abort());
}

fn unlock() -> Result<MasterKey, Failure> {
    let password = Guarded::fill(PASSWORD.len(), |bytes| {
        bytes.copy_from_slice(PASSWORD);

        Ok::<_, Fault>(PASSWORD.len())
    })?;

    Ok(KeyFile::parse(KEYS)?.unlock(&password)?.0)
}

fn read(bytes: &[u8], master: &MasterKey) -> Result<(), Failure> {
    let file = CollectionFile::parse(bytes)?;
    let store_id = *file.store_id();
    let collection = file.open("login", &store_id, master)?;
    collection.check_all()?;
    // What the reader accepts, the writer can write, unless the generation is the last one.
    let _ = collection.encode();

    Ok(())
}

fuzz_target!(|input: &[u8]| {
    MASTER.with(|master| {
        let _ = read(input, master);
        let files = forms::make_files(input, EXAMPLE, |body| {
            let (file_id, _) = body.get(FILE_ID..)?.split_first_chunk()?;
            let key = master.collection_mac(u64::from_le_bytes(*file_id)).ok()?;

            Some(key.tag(body))
        });
        for bytes in files {
            let _ = read(&bytes, master);
        }
    });
});
