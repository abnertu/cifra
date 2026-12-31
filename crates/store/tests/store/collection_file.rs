use std::collections::BTreeSet;

use operculum_crypto::{Cost, MasterKey, SecretBytes};
use operculum_store::fuzzing::{decode_meta, decode_secret};
use operculum_store::{Collection, CollectionFile, Failure, KeyFile, Meta, Reason, Secret};

use crate::vectors::{fix_checksum, password, read, refused};

/// The length of the MAC and the checksum.
const END: usize = 64;
const TIME: u64 = 1_767_225_600;

/// The key file and the master key of the example.
fn example_keys() -> (KeyFile, MasterKey) {
    let keys = KeyFile::parse(&read("keys")).unwrap();
    let (master, _) = keys.unlock(&password("synthetic")).unwrap();

    (keys, master)
}

fn new_collection() -> (KeyFile, MasterKey, Collection) {
    let (keys, master) = KeyFile::create(&password("synthetic"), Cost::FLOOR).unwrap();
    let login = Collection::create("login", "Login", keys.store_id(), &master, TIME).unwrap();

    (keys, master, login)
}

fn open(bytes: &[u8], keys: &KeyFile, master: &MasterKey) -> Result<Collection, Failure> {
    CollectionFile::parse(bytes)?.open("login", keys.store_id(), master)
}

fn secret(content_type: &str, value: &[u8]) -> Result<Secret, Failure> {
    Secret::new(content_type, SecretBytes::new(value.to_vec()))
}

/// The label, the attributes, the content type and the value of an item.
type Content = (String, Vec<(String, String)>, String, Vec<u8>);

fn content(collection: &Collection, id: u64) -> Content {
    let (meta, secret) = (collection.meta(id).unwrap(), collection.secret(id).unwrap());
    let attributes = meta
        .attributes()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();

    (
        meta.label().to_owned(),
        attributes,
        secret.content_type().to_owned(),
        secret.value().expose().to_vec(),
    )
}

/// The plain text of a meta, also one that the writer refuses.
fn plain_meta(label: &str, attributes: &[(String, String)]) -> Vec<u8> {
    let short = |text: &str| {
        let length = u16::try_from(text.len()).unwrap().to_le_bytes();

        [&length, text.as_bytes()].concat()
    };
    let mut plain = short(label);
    plain.extend(u16::try_from(attributes.len()).unwrap().to_le_bytes());
    for (name, value) in attributes {
        plain.extend(short(name));
        plain.extend(short(value));
    }

    plain
}

/// The plain text of a secret, also one that the writer refuses.
fn plain_secret(value: &[u8]) -> Vec<u8> {
    let length = u32::try_from(value.len()).unwrap().to_le_bytes();

    [&[0], &length[..], value].concat()
}

#[test]
fn example_store_gives_each_item_for_each_password() {
    let keys = KeyFile::parse(&read("two-slots/keys")).unwrap();
    let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    for text in ["synthetic-old", "synthetic"] {
        let (master, _) = keys.unlock(&password(text)).unwrap();
        let login = open(&read("login.collection"), &keys, &master).unwrap();

        assert_eq!((login.name(), login.label()), ("login", "Login"));
        assert_eq!(login.generation(), 7);
        assert_eq!((login.created(), login.modified()), (TIME, TIME + 5));
        let items: Vec<_> = login
            .items()
            .map(|item| (item.id, item.created - TIME, item.modified - TIME))
            .collect();
        assert_eq!(items, [(1, 0, 1), (2, 2, 3), (5, 4, 5)]);
        assert_eq!(
            content(&login, 1),
            (
                "synthetic one".to_owned(),
                vec![pair("application", "operculum"), pair("number", "one")],
                "text/plain".to_owned(),
                b"synthetic-secret-1".to_vec(),
            )
        );
        assert_eq!(
            content(&login, 2),
            (
                "synthetisch zwei \u{fc}".to_owned(),
                vec![],
                String::new(),
                vec![]
            )
        );
        assert_eq!(
            content(&login, 5),
            (
                String::new(),
                vec![
                    pair("application", "operculum"),
                    pair("xdg:schema", "org.example.Synthetic"),
                ],
                "application/octet-stream".to_owned(),
                (0..100).collect(),
            )
        );
    }
}

#[test]
fn refused_files_of_the_collections() {
    let (keys, master) = example_keys();
    let files = refused(".collection");
    for (name, reason, bytes) in &files {
        let read = open(bytes, &keys, &master).and_then(|login| Ok(login.check_all()?));

        match read {
            Err(Failure::Refused(found)) => assert_eq!(found.name(), reason, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }

    let covered: BTreeSet<_> = files
        .into_iter()
        .chain(refused(".keys"))
        .map(|file| file.1)
        .collect();
    // The bytes of a file cannot make it unreadable.
    let reasons = Reason::ALL
        .into_iter()
        .filter(|reason| *reason != Reason::Unreadable)
        .map(|reason| reason.name().to_owned());
    assert_eq!(covered, reasons.collect(), "each reason needs a file");
}

#[test]
fn one_changed_byte_never_opens_the_collection() {
    let (keys, master, mut login) = new_collection();
    let meta = Meta::new(
        "synthetic",
        [("number", "one"), ("application", "operculum")],
    )
    .unwrap();
    login
        .insert(&meta, &secret("text/plain", b"one").unwrap(), TIME)
        .unwrap();
    login
        .insert(&meta, &secret("", b"").unwrap(), TIME)
        .unwrap();
    let file = login.encode().unwrap();
    assert!(open(&file, &keys, &master).is_ok());
    for place in 0..file.len() {
        let mut bytes = file.clone();
        bytes[place] ^= 1;
        assert!(CollectionFile::parse(&bytes).is_err(), "byte {place}");

        if place < file.len() - 32 {
            fix_checksum(&mut bytes);
            let opened = open(&bytes, &keys, &master).map(drop);
            assert!(
                matches!(opened, Err(Failure::Refused(_))),
                "byte {place}: {opened:?}"
            );
        }
    }
}

#[test]
fn a_cut_or_grown_collection_does_not_open() {
    let (keys, master) = example_keys();
    let example = read("login.collection");
    let file_id = CollectionFile::parse(&example).unwrap().file_id();
    let mac = master.collection_mac(file_id).unwrap();
    let body = &example[..example.len() - END];
    let changed = (10..body.len())
        .map(|length| body[..length].to_vec())
        .chain([[body, &[0]].concat()]);
    for mut bytes in changed {
        let length = bytes.len();
        bytes.extend(mac.tag(&bytes));
        bytes.extend([0; 32]);
        fix_checksum(&mut bytes);
        let refusal = CollectionFile::parse(&bytes).err();

        assert!(
            matches!(refusal, Some(Reason::Length | Reason::Limit)),
            "{length} bytes: {refusal:?}"
        );
    }

    // The count and the checksum fit the missing item, and the MAC does not.
    let last = 26 + 2 * 32 + 2 * 28 + 2 * (16 + 128);
    let mut bytes = [&body[..body.len() - last], &example[body.len()..]].concat();
    let count = 82 + 1 + 5 + 2 + 5;
    assert_eq!(bytes[count], 3);
    bytes[count] = 2;
    fix_checksum(&mut bytes);
    let opened = open(&bytes, &keys, &master).map(drop);
    assert_eq!(opened, Err(Failure::Refused(Reason::Mac)));
}

/// The numbers stand here and not as constants of the crate, so that a changed limit fails.
#[test]
fn at_each_limit_of_the_meta() {
    let (keys, master, mut login) = new_collection();
    let attributes = |count: usize, name: usize, value: usize| -> Vec<(String, String)> {
        (0..count)
            .map(|number| (format!("{number:0>name$}"), "v".repeat(value)))
            .collect()
    };
    for (label, count, name, value) in [
        (1024, 1, 3, 1),
        (0, 64, 3, 1),
        (0, 1, 256, 1),
        (0, 1, 3, 4096),
        (1024, 64, 256, 4096),
    ] {
        let label = "l".repeat(label);
        let attributes = attributes(count, name, value);
        let pairs = attributes
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()));
        let meta = Meta::new(&label, pairs).unwrap();
        let id = login
            .insert(&meta, &secret("", b"").unwrap(), TIME)
            .unwrap();
        let read = open(&login.encode().unwrap(), &keys, &master).unwrap();

        assert_eq!(
            content(&read, id),
            (label, attributes, String::new(), vec![])
        );
    }

    for (label, count, name, value) in [
        (1025, 1, 3, 1),
        (0, 65, 3, 1),
        (0, 1, 257, 1),
        (0, 1, 3, 4097),
    ] {
        let label = "l".repeat(label);
        let attributes = attributes(count, name, value);
        let pairs = attributes
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()));

        assert!(matches!(Meta::new(&label, pairs), Err(Failure::Invalid(_))));
        let plain = plain_meta(&label, &attributes);
        assert_eq!(decode_meta(&plain).err(), Some(Reason::Sealed));
    }

    let twice = Meta::new("", [("name", "one"), ("name", "two")]);
    assert!(matches!(twice, Err(Failure::Invalid(_))));
    let zero = Meta::new("a\0b", []);
    assert!(matches!(zero, Err(Failure::Invalid(_))));
}

#[test]
fn at_each_limit_of_the_secret() {
    let (keys, master, mut login) = new_collection();
    let meta = Meta::new("", []).unwrap();
    let (content_type, value) = ("t".repeat(255), vec![7; 1_048_576]);
    let id = login
        .insert(&meta, &secret(&content_type, &value).unwrap(), TIME)
        .unwrap();
    let read = open(&login.encode().unwrap(), &keys, &master).unwrap();
    assert_eq!(
        content(&read, id),
        (String::new(), vec![], content_type, value)
    );

    // The field of the length of a content type cannot hold 256.
    let long_type = secret(&"t".repeat(256), b"");
    assert!(matches!(long_type, Err(Failure::Invalid(_))));
    let value = vec![7; 1_048_577];
    assert!(matches!(secret("", &value), Err(Failure::Invalid(_))));
    assert_eq!(
        decode_secret(&plain_secret(&value)).err(),
        Some(Reason::Sealed)
    );
    assert!(decode_secret(&plain_secret(&value[1..])).is_ok());
}

#[test]
fn padded_size_hides_the_length_of_a_secret() {
    let (_, _, mut login) = new_collection();
    let meta = Meta::new("", []).unwrap();
    let id = login
        .insert(&meta, &secret("", b"").unwrap(), TIME)
        .unwrap();
    let sizes: Vec<usize> = [8, 40]
        .map(|length| {
            let secret = secret("text/plain", &vec![7; length]).unwrap();
            login.replace(id, None, Some(&secret), TIME).unwrap();

            login.encode().unwrap().len()
        })
        .into();

    assert_eq!(sizes[0], sizes[1]);
}

#[test]
fn a_change_seals_only_its_own_part() {
    let (keys, master, mut login) = new_collection();
    let meta = Meta::new("synthetic", [("number", "one")]).unwrap();
    login
        .insert(&meta, &secret("", b"one").unwrap(), TIME)
        .unwrap();
    let first_end = login.encode().unwrap().len() - END;
    let id = login
        .insert(&meta, &secret("", b"two").unwrap(), TIME)
        .unwrap();
    let before = login.encode().unwrap();
    login
        .replace(id, None, Some(&secret("", b"new").unwrap()), TIME + 1)
        .unwrap();
    let after = login.encode().unwrap();
    let times: Vec<_> = login
        .items()
        .map(|item| (item.created - TIME, item.modified - TIME))
        .collect();
    assert_eq!(times, [(0, 0), (0, 1)]);
    assert_eq!(login.modified(), TIME + 1);
    login
        .insert(&meta, &secret("", b"").unwrap(), TIME + 2)
        .unwrap();
    assert_eq!((login.created(), login.modified()), (TIME, TIME + 2));

    // The open fields before the first item hold the times and the count.
    assert_eq!(before[99..first_end], after[99..first_end]);
    // The item starts with its ID and two times, and the meta follows one hash.
    let meta_at = first_end + 26 + 32;
    let secret_at = meta_at + 28 + 16 + 64;
    assert_eq!(before[meta_at..secret_at], after[meta_at..secret_at]);
    assert_ne!(
        before[secret_at..secret_at + 24],
        after[secret_at..secret_at + 24]
    );
    let read = open(&after, &keys, &master).unwrap();
    assert_eq!(content(&read, id).3, b"new");
    assert_eq!(content(&read, 1).3, b"one");
}

#[test]
fn a_removed_id_never_comes_back() {
    let (keys, master, mut login) = new_collection();
    let meta = Meta::new("", []).unwrap();
    let id = login
        .insert(&meta, &secret("", b"one").unwrap(), TIME)
        .unwrap();
    login.remove(id, TIME).unwrap();
    let mut read = open(&login.encode().unwrap(), &keys, &master).unwrap();

    assert_eq!(read.items().len(), 0);
    assert_ne!(
        read.insert(&meta, &secret("", b"two").unwrap(), TIME)
            .unwrap(),
        id
    );
}

#[test]
fn open_leaves_each_secret_sealed() {
    let (keys, master) = example_keys();
    let bytes = read("refused/sealed--part-of-another-item.collection");
    let login = open(&bytes, &keys, &master).unwrap();

    assert_eq!(
        login.secret(1).err(),
        Some(Failure::Refused(Reason::Sealed))
    );
    assert_eq!(login.check_all(), Err(Reason::Sealed));
    assert!(login.secret(2).is_ok());
}

#[test]
fn a_full_collection_keeps_a_state_that_it_can_write() {
    let meta = Meta::new("", []).unwrap();
    let large = secret("", &vec![7; 1_048_576]).unwrap();
    let last = secret("", &vec![7; 1_032_896]).unwrap();
    // With the shorter label, the last item ends at 64 MiB. The other one misses by one byte.
    for (label, items) in [(34, 64), (35, 63)] {
        let (keys, master) = KeyFile::create(&password("synthetic"), Cost::FLOOR).unwrap();
        let label = "l".repeat(label);
        let mut login =
            Collection::create("login", &label, keys.store_id(), &master, TIME).unwrap();
        let first = login
            .insert(&meta, &secret("", b"").unwrap(), TIME)
            .unwrap();
        login.replace(first, None, Some(&large), TIME).unwrap();
        for _ in 1..63 {
            login.insert(&meta, &large, TIME).unwrap();
        }

        let inserted = login.insert(&meta, &last, TIME);
        assert_eq!(inserted.is_ok(), items == 64, "{inserted:?}");
        if let Ok(id) = inserted {
            assert_eq!(login.encode().unwrap().len(), 67_108_864);
            let replaced = login.replace(id, None, Some(&large), TIME);
            assert!(matches!(replaced, Err(Failure::Invalid(_))));
            assert_eq!(login.secret(id).unwrap().value().expose().len(), 1_032_896);
        }

        assert_eq!(login.items().len(), items);
        assert!(login.encode().is_ok());
    }
}

#[test]
fn a_message_never_shows_the_content_of_an_item() {
    let meta = Meta::new("synthetic", [("number", "one")]).unwrap();
    let texts = [
        format!("{meta:?}"),
        format!("{:?}", secret("text/plain", b"one").unwrap()),
        format!("{:?}", password("synthetic")),
    ];
    assert_eq!(texts, ["[redacted]"; 3]);
}
