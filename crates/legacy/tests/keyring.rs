//! The reader of the old file, with a file that gnome-keyring 50.0 wrote.

use cifra_crypto::{Fault, Guarded};
use cifra_legacy::{Error, Item, Kind, Sealed};

const FILE: &[u8] = include_bytes!("../../../tests/vectors/gnome-keyring/login.keyring");

fn password() -> Result<Guarded, Fault> {
    Guarded::fill(9, |bytes| {
        bytes.copy_from_slice(b"synthetic");

        Ok(9)
    })
}

fn open(bytes: &[u8]) -> Result<Vec<Item>, Error> {
    Sealed::parse(bytes)?.open(&password()?)
}

/// What the encrypted part says about an item.
type Content = (String, Vec<u8>, [u64; 2], Vec<(String, String)>);

fn content(item: &Item) -> Content {
    let attributes = item
        .attributes
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();

    (
        item.label.to_string(),
        item.secret.expose().to_vec(),
        [item.created, item.modified],
        attributes,
    )
}

fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn a_file_of_gnome_keyring_gives_each_item() {
    let items = open(FILE).unwrap();
    let heads: Vec<_> = items
        .iter()
        .map(|item| (item.head.id, item.head.kind, item.numbers))
        .collect();

    assert_eq!(
        heads,
        [
            (1, Kind::Generic, 0),
            (2, Kind::Generic, 0),
            (3, Kind::Generic, 0),
            (4, Kind::Generic, 0),
            (5, Kind::Network, 1),
        ]
    );

    let time = 1_798_772_223;
    let account = pairs(&[
        ("server", "mail.example.org"),
        ("user", "alice"),
        ("xdg:schema", "org.example.Password"),
    ]);
    let server = pairs(&[
        ("port", "443"),
        ("xdg:schema", "org.gnome.keyring.NetworkPassword"),
    ]);
    let expected: [(&str, &[u8], u64, Vec<_>); 5] = [
        ("Mail", b"changed later", time + 1, account.clone()),
        ("Mail", b"battery staple", time, account),
        ("Schlüssel", b"\x00\xff\x00binary\x00", time, pairs(&[])),
        ("", b"", time, pairs(&[("empty", "")])),
        ("Web", b"synthetic", time, server),
    ];
    for (item, (label, secret, modified, attributes)) in items.iter().zip(expected) {
        assert_eq!(
            content(item),
            (
                label.to_owned(),
                secret.to_vec(),
                [time, modified],
                attributes
            )
        );
    }
}

#[test]
fn a_changed_byte_changes_no_sealed_content() {
    /// Without the schema, which can come from the open part.
    fn sorted(items: &[Item]) -> Vec<Content> {
        let mut contents: Vec<_> = items.iter().map(content).collect();
        for (.., attributes) in &mut contents {
            attributes.retain(|(name, _)| name != "xdg:schema");
        }

        contents.sort();

        contents
    }

    let original = sorted(&open(FILE).unwrap());
    let mut passed = 0;
    for place in 0..FILE.len() {
        let mut changed = FILE.to_vec();
        changed[place] ^= 1;
        if let Ok(items) = open(&changed) {
            passed += 1;

            assert_eq!(sorted(&items), original, "the byte {place}");
        }
    }

    // Nothing authenticates the open part, such as the label of the keyring.
    assert!(passed > 0);
}
