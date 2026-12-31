use cifra_crypto::{Cost, Guarded, MasterKey};
use cifra_store::{Failure, KeyFile, Reason};

use crate::vectors::{fix_checksum, password, read, refused};

const SLOT: usize = 96;
/// The place of the first slot in the file.
const SLOTS: usize = 35;
/// The length of the MAC and the checksum.
const END: usize = 64;

fn create(text: &str) -> (KeyFile, MasterKey) {
    KeyFile::create(&password(text), Cost::FLOOR).unwrap()
}

fn read_with(bytes: &[u8], password: &Guarded) -> Result<(MasterKey, usize), Failure> {
    KeyFile::parse(bytes)?.unlock(password)
}

/// The slots of a file as they are on the disk.
fn slots(file: &KeyFile) -> Vec<&[u8]> {
    let end = file.bytes().len() - END;

    file.bytes()[SLOTS..end].chunks(SLOT).collect()
}

#[test]
fn example_store_opens_with_each_password() {
    let (master, index) = read_with(&read("keys"), &password("synthetic")).unwrap();
    assert_eq!(index, 0);

    let file = KeyFile::parse(&read("two-slots/keys")).unwrap();
    assert_eq!((file.generation(), file.slots()), (4, 2));
    for (index, text) in ["synthetic-old", "synthetic"].into_iter().enumerate() {
        let (found, place) = file.unlock(&password(text)).unwrap();
        assert!(found.same_as(&master), "{text}");
        assert_eq!(place, index, "{text}");
    }

    let wrong = file.unlock(&password("synthetic-other"));
    assert_eq!(wrong.unwrap_err(), Failure::Refused(Reason::Password));
}

#[test]
fn a_slot_does_not_open_with_a_password_outside_the_limits() {
    let file = read("bad-passwords/keys");
    assert_eq!(read_with(&file, &password("synthetic")).unwrap().1, 2);
    for text in [String::new(), "n".repeat(1025)] {
        let opened = read_with(&file, &password(&text)).map(|(_, index)| index);
        assert_eq!(opened, Err(Failure::Refused(Reason::Password)));
    }
}

#[test]
fn refused_files_of_the_keys() {
    let password = password("synthetic");
    for (name, reason, bytes) in refused(".keys") {
        match read_with(&bytes, &password) {
            Err(Failure::Refused(found)) => assert_eq!(found.name(), reason, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn one_changed_byte_never_opens_the_key_file() {
    let password = password("synthetic");
    let (file, _) = create("synthetic");
    let last = file.bytes().len() - 32;
    for place in 0..file.bytes().len() {
        let mut bytes = file.bytes().to_vec();
        bytes[place] ^= 1;
        assert!(KeyFile::parse(&bytes).is_err(), "byte {place}");

        if place < last {
            fix_checksum(&mut bytes);
            let opened = read_with(&bytes, &password);
            assert!(
                matches!(opened, Err(Failure::Refused(_))),
                "byte {place}: {opened:?}"
            );
        }
    }
}

#[test]
fn a_cut_or_grown_key_file_does_not_open() {
    let password = password("synthetic");
    let example = read("keys");
    let (master, _) = read_with(&example, &password).unwrap();
    let mac = master.key_file_mac().unwrap();
    let body = &example[..example.len() - END];
    let changed = (0..body.len())
        .map(|length| body[..length].to_vec())
        .chain([[body, &[0]].concat()]);
    for mut bytes in changed {
        let length = bytes.len();
        bytes.extend(mac.tag(&bytes));
        bytes.extend([0; 32]);
        fix_checksum(&mut bytes);
        let refusal = KeyFile::parse(&bytes).err();

        assert!(
            // A file of up to 9 bytes before its MAC has no whole head.
            matches!(refusal, Some(Reason::Length | Reason::Limit))
                || (length < 10 && matches!(refusal, Some(Reason::Magic | Reason::Version))),
            "{length} bytes: {refusal:?}"
        );
    }

    // The count and the checksum fit the missing slot, and the MAC does not.
    let two = read("two-slots/keys");
    let mut bytes = [&two[..SLOTS], &two[SLOTS + SLOT..]].concat();
    bytes[SLOTS - 1] = 1;
    fix_checksum(&mut bytes);
    let opened = read_with(&bytes, &password);
    assert_eq!(opened.unwrap_err(), Failure::Refused(Reason::Password));
}

#[test]
fn each_change_keeps_the_other_slots() {
    let (mut file, master) = create("password 0");
    for number in 1..8 {
        let text = format!("password {number}");
        let (next, kept) = file.with_password(&master, 0, &password(&text)).unwrap();
        assert_eq!(kept, 0);
        assert_eq!(next.generation(), file.generation() + 1);
        assert_eq!(slots(&next)[..number], slots(&file));
        file = next;
    }

    // In a full file, the oldest slot but the kept one goes, and the new one comes last.
    for (keep, gone) in [(0, 1), (1, 0), (7, 0)] {
        let (next, kept) = file
            .with_password(&master, keep, &password("password 8"))
            .unwrap();
        let mut old = slots(&file);
        let slot = old[keep];
        old.remove(gone);
        assert_eq!(slots(&next)[..7], old);
        assert_eq!(slots(&next)[kept], slot);
        assert_eq!(next.slots(), 8);
    }

    // The last slot opens too, and gives the same master key.
    let (found, index) = read_with(file.bytes(), &password("password 7")).unwrap();
    assert!(found.same_as(&master));
    assert_eq!(index, 7);

    let changed = file
        .with_slot_replaced(&master, 3, &password("another"), Cost::FLOOR)
        .unwrap();
    for (place, (old, new)) in slots(&file).iter().zip(slots(&changed)).enumerate() {
        assert_eq!(*old == new, place != 3, "slot {place}");
    }

    let only = changed.with_only_slot(&master, 3).unwrap();
    assert_eq!(slots(&only), [slots(&changed)[3]]);
    assert_eq!(
        (only.slots(), only.generation()),
        (1, file.generation() + 2)
    );
    assert!(read_with(only.bytes(), &password("another")).is_ok());
    let removed = read_with(only.bytes(), &password("password 0"));
    assert_eq!(removed.unwrap_err(), Failure::Refused(Reason::Password));
}

#[test]
fn a_key_file_accepts_only_its_master_key() {
    let (file, _) = create("synthetic");
    let (_, other) = create("synthetic");

    let changed = file.with_only_slot(&other, 0);
    assert_eq!(changed.err(), Some(Failure::Refused(Reason::Password)));
}
