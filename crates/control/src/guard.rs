//! What this build refuses until the gates of ADR 0008 pass: the secrets of a real login.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The places of the keyring files below a home, the present one and the one before it.
const KEYRINGS: [&str; 2] = [".local/share/keyrings", ".gnome2/keyrings"];

/// Whether a directory is one with the keyring files of this home, or below it.
///
/// `directory` must be absolute and without a link, as [`fs::canonicalize`] gives it.
#[must_use]
pub fn holds_keyrings(directory: &Path, home: &Path) -> bool {
    KEYRINGS.iter().any(|keyrings| {
        let keyrings = home.join(keyrings);

        directory
            .ancestors()
            .any(|above| is_same_file(above, &keyrings))
    })
}

/// Compare the files and not the names, because a link has another name.
fn is_same_file(first: &Path, second: &Path) -> bool {
    let (Ok(first_file), Ok(second_file)) = (fs::metadata(first), fs::metadata(second)) else {
        return first == second;
    };

    (first_file.dev(), first_file.ino()) == (second_file.dev(), second_file.ino())
}
