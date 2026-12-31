//! The forms of an input that get past the magic and the checksum of a file.

/// The magic and the version.
const HEAD: usize = 10;
/// The MAC, and the checksum after it.
const HASH: usize = 32;

/// Make two files from an input, both with a good checksum.
///
/// The first one holds the input after the head of `example`. The second one is `example` with
/// the changes of the input, each of them a place in two bytes and a new byte. `mac` computes
/// the MAC over the bytes before it.
pub fn make_files(
    input: &[u8],
    example: &[u8],
    mac: impl Fn(&[u8]) -> Option<[u8; HASH]>,
) -> [Vec<u8>; 2] {
    let mut whole: Vec<u8> = example.iter().take(HEAD).copied().collect();
    whole.extend(input);

    let mut changed = example.to_vec();
    for change in input.as_chunks::<3>().0 {
        let [low, high, byte] = *change;
        let place = usize::from(u16::from_le_bytes([low, high])) % example.len();
        if let Some(old) = changed.get_mut(place) {
            *old = byte;
        }
    }

    [whole, changed].map(|mut bytes| {
        let end = bytes.len().saturating_sub(2 * HASH);
        if let Some((body, [stored, _])) = bytes
            .split_at_mut_checked(end)
            .map(|(body, rest)| (body, rest.as_chunks_mut::<HASH>().0))
            .and_then(|(body, hashes)| Some((body, <&mut [_; 2]>::try_from(hashes).ok()?)))
            && let Some(mac) = mac(body)
        {
            *stored = mac;
        }

        let end = bytes.len().saturating_sub(HASH);
        bytes.truncate(end);
        let checksum = operculum_crypto::checksum(&bytes);
        bytes.extend(checksum);

        bytes
    })
}
