//! What both kinds of files share: the magic, the version, the MAC and the checksum.

use operculum_crypto::{MacKey, checksum};

use crate::Reason;
use crate::cursor::Cursor;

/// The only version that this program reads and writes.
pub const VERSION: [u8; 2] = 1_u16.to_le_bytes();
/// The length of the magic and the version.
pub const HEAD: usize = 10;
const HASH: usize = 32;
/// The length of the MAC and the checksum.
pub const END: usize = 64;
/// The length of the head, the MAC and the checksum.
const SMALLEST: usize = HEAD + END;

/// The parts of a file that passed the checks of this module.
pub struct Envelope<'a> {
    /// The bytes that the MAC covers.
    pub body: &'a [u8],
    /// The stored MAC. Nothing compared it yet.
    pub mac: &'a [u8; HASH],
    /// The stored checksum, which is right.
    pub checksum: &'a [u8; HASH],
    /// The fields between the version and the MAC.
    pub fields: Cursor<'a>,
}

/// Check the magic and the version of a file. This comes before each other check, because a
/// later version can have another size and another end.
pub fn check_head(bytes: &[u8], magic: [u8; 8]) -> Result<(), Reason> {
    let mut head = Cursor::new(bytes, Reason::Length);
    let (found, version) = (head.array()?, head.array()?);
    if found != magic {
        return Err(Reason::Magic);
    }

    if version != VERSION {
        return Err(Reason::Version);
    }

    Ok(())
}

/// Check the head, the size and the checksum, and split the file.
pub fn split(bytes: &[u8], magic: [u8; 8], largest: usize) -> Result<Envelope<'_>, Reason> {
    check_head(bytes, magic)?;
    if !(SMALLEST..=largest).contains(&bytes.len()) {
        return Err(Reason::Length);
    }

    let (covered, sum) = bytes.split_last_chunk::<HASH>().ok_or(Reason::Length)?;
    if checksum(covered) != *sum {
        return Err(Reason::Checksum);
    }

    let (body, mac) = covered.split_last_chunk().ok_or(Reason::Length)?;
    let mut fields = Cursor::new(body, Reason::Length);
    fields.take(HEAD)?;

    Ok(Envelope {
        body,
        mac,
        checksum: sum,
        fields,
    })
}

/// Add the MAC and the checksum to the body of a file.
pub fn finish(mut body: Vec<u8>, key: &MacKey) -> Vec<u8> {
    body.extend(key.tag(&body));
    body.extend(checksum(&body));

    body
}
