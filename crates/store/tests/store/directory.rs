use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{env, fs, process};

use operculum_crypto::{Cost, SecretBytes};
use operculum_store::{
    Collection, Error, FileState, KeyFile, KeyFileName, Meta, Reason, Secret, Store,
};

use crate::vectors::{password, read};

const TIME: u64 = 1_767_225_600;

/// A directory that goes with the value.
struct Temporary(PathBuf);

impl Temporary {
    fn new() -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("operculum-store-{}-{number}", process::id()));
        fs::create_dir(&path).unwrap();

        Self(path)
    }

    fn store(&self) -> (PathBuf, Store) {
        let path = self.0.join("operculum");
        let store = Store::create(&path, &password("one"), Cost::FLOOR, TIME).unwrap();

        (path, store)
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn item(value: &[u8]) -> (Meta, Secret) {
    let secret = Secret::new("", SecretBytes::new(value.to_vec())).unwrap();

    (Meta::new("synthetic", []).unwrap(), secret)
}

fn key_files(path: &Path) -> [Vec<u8>; 2] {
    ["keys", "keys.copy"].map(|name| fs::read(path.join(name)).unwrap())
}

#[test]
fn a_password_change_in_between_stops_a_write() {
    let directory = Temporary::new();
    let (path, store) = directory.store();
    let before = fs::read(path.join("keys")).unwrap();
    let early = store.unlock(&password("one")).unwrap();
    store
        .change_password(&password("one"), &password("two"), Cost::FLOOR)
        .unwrap();
    let changed = key_files(&path);

    let write = store.replace_password(&early, &password("three"), Cost::FLOOR);
    assert!(matches!(write, Err(Error::InUse)), "{write:?}");
    let repair = store.repair(&early);
    assert!(matches!(repair, Err(Error::InUse)), "{repair:?}");
    assert_eq!(key_files(&path), changed);

    // A crash between the two renames leaves this state, and the repair ends it.
    fs::write(path.join("keys.copy"), before).unwrap();
    let unlocked = store.unlock(&password("two")).unwrap();
    assert_eq!(unlocked.other(), FileState::Differs);
    assert_eq!(store.repair(&unlocked).unwrap(), Some(KeyFileName::Copy));
    assert_eq!(key_files(&path), changed);
}

#[test]
fn a_key_file_of_the_same_generation_stops_a_write() {
    let (directory, other) = (Temporary::new(), Temporary::new());
    let (path, store) = directory.store();
    let (other, _) = other.store();
    let early = store.unlock(&password("one")).unwrap();
    for name in ["keys", "keys.copy"] {
        fs::copy(other.join(name), path.join(name)).unwrap();
    }

    let write = store.replace_password(&early, &password("two"), Cost::FLOOR);
    assert!(matches!(write, Err(Error::InUse)), "{write:?}");
    let repair = store.repair(&early);
    assert!(matches!(repair, Err(Error::InUse)), "{repair:?}");
    assert_eq!(key_files(&path), key_files(&other));
}

#[test]
fn a_whole_key_file_wins_over_each_other_copy() {
    let directory = Temporary::new();
    let (path, store) = directory.store();
    fs::write(path.join("keys"), read("keys")).unwrap();
    // The copy even has the higher generation.
    fs::write(path.join("keys.copy"), read("two-slots/keys")).unwrap();

    let unlocked = store.unlock(&password("synthetic")).unwrap();
    assert_eq!(unlocked.used(), KeyFileName::Keys);
    assert_eq!(unlocked.other(), FileState::Differs);
    // This password opens only the copy.
    let old = store.unlock(&password("synthetic-old")).map(|_| ());
    assert!(
        matches!(
            &old,
            Err(Error::Refused {
                reason: Reason::Password,
                ..
            })
        ),
        "{old:?}"
    );
}

#[test]
fn a_write_removes_the_rest_of_a_crash() {
    let directory = Temporary::new();
    let (path, store) = directory.store();
    fs::write(path.join(".keys.new"), "a rest").unwrap();
    store
        .change_password(&password("one"), &password("two"), Cost::FLOOR)
        .unwrap();

    assert!(!path.join(".keys.new").exists());
    assert!(store.unlock(&password("two")).is_ok());
}

#[test]
fn two_writers_do_not_lose_an_item() {
    let directory = Temporary::new();
    let (_, store) = directory.store();
    let unlocked = store.unlock(&password("one")).unwrap();
    let (meta, secret) = item(b"one");
    let mut first = store.collection("login", &unlocked).unwrap();
    let mut second = store.collection("login", &unlocked).unwrap();
    first.insert(&meta, &secret, TIME).unwrap();
    second.insert(&meta, &secret, TIME).unwrap();

    store.write_collection(&mut first).unwrap();
    let late = store.write_collection(&mut second);
    assert!(matches!(late, Err(Error::InUse)), "{late:?}");
    // The first writer goes on from its own write.
    first.insert(&meta, &secret, TIME).unwrap();
    store.write_collection(&mut first).unwrap();
    assert_eq!(
        store.collection("login", &unlocked).unwrap().items().len(),
        2
    );
}

#[test]
fn a_write_keeps_a_file_that_it_did_not_read() {
    let directory = Temporary::new();
    let (path, store) = directory.store();
    let unlocked = store.unlock(&password("one")).unwrap();
    let keys = KeyFile::parse(&fs::read(path.join("keys")).unwrap()).unwrap();
    let create = |name: &str| {
        Collection::create(name, "", keys.store_id(), unlocked.master(), TIME).unwrap()
    };
    let file = path.join("login.collection");
    let start = fs::read(&file).unwrap();
    let mut late = store.collection("login", &unlocked).unwrap();
    let (meta, secret) = item(b"one");

    // Two writers start from one file and reach the same generation.
    let mut login = store.collection("login", &unlocked).unwrap();
    login.insert(&meta, &secret, TIME).unwrap();
    store.write_collection(&mut login).unwrap();
    fs::write(&file, start).unwrap();
    late.insert(&meta, &secret, TIME).unwrap();
    store.write_collection(&mut late).unwrap();
    let written = fs::read(&file).unwrap();
    for collection in [&mut login, &mut create("login")] {
        let write = store.write_collection(collection);
        assert!(matches!(write, Err(Error::InUse)), "{write:?}");
        assert_eq!(fs::read(&file).unwrap(), written);
    }

    let mut newer = written;
    newer[8] = 2;
    fs::write(&file, &newer).unwrap();
    let write = store.write_collection(&mut late);
    assert!(
        matches!(
            &write,
            Err(Error::Refused {
                reason: Reason::Version,
                ..
            })
        ),
        "{write:?}"
    );
    assert_eq!(fs::read(&file).unwrap(), newer);

    // The file ID gives the keys, so no second file can have it.
    let mut second = create("second");
    fs::write(path.join("copy.collection"), second.encode().unwrap()).unwrap();
    let write = store.write_collection(&mut second);
    assert!(matches!(write, Err(Error::Invalid(_))), "{write:?}");
    assert!(!path.join("second.collection").exists());
}

#[test]
fn no_name_leaves_the_directory() {
    let directory = Temporary::new();
    let (path, store) = directory.store();
    let unlocked = store.unlock(&password("one")).unwrap();
    fs::copy(
        path.join("login.collection"),
        directory.0.join("outside.collection"),
    )
    .unwrap();
    let outside = store.collection("../outside", &unlocked).map(drop);
    assert!(matches!(outside, Err(Error::Invalid(_))), "{outside:?}");

    let link = directory.0.join("link");
    symlink(&path, &link).unwrap();
    assert!(matches!(Store::open(&link), Err(Error::Directory)));
}
