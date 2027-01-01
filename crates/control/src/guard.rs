//! What this build refuses until the gates of ADR 0008 pass: the secrets of a real login.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::{env, fs};

use rustix::process::getuid;
use zbus::Address;
use zbus::address::Transport;
use zbus::address::transport::{Unix, UnixSocket};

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

/// Why a program gets no session bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BusRefusal {
    /// The bus can belong to a login session, which holds real secrets.
    Login,
    /// The address names no single socket file.
    Address,
}

/// The bus of `DBUS_SESSION_BUS_ADDRESS`, unless a login session uses it.
///
/// The guard also refuses an address that it cannot compare with the bus of the login session.
/// Without `is_guarded`, each bus passes. Only the feature `fixture` of a program may do that.
///
/// # Errors
///
/// The reason to use no bus.
pub fn session_bus(is_guarded: bool) -> Result<Address, BusRefusal> {
    let socket = match socket() {
        Some(socket) => socket,
        None if is_guarded => return Err(BusRefusal::Login),
        None => return Err(BusRefusal::Address),
    };
    if is_guarded && login_sockets().any(|login| is_same_file(&socket, &login)) {
        return Err(BusRefusal::Login);
    }

    Ok(Address::new(Transport::Unix(Unix::new(UnixSocket::File(
        socket,
    )))))
}

/// The socket file of the session bus, when the address names exactly one.
fn socket() -> Option<PathBuf> {
    let address = env::var("DBUS_SESSION_BUS_ADDRESS").ok()?;
    if address.contains(';') {
        return None;
    }

    match address.parse::<Address>().ok()?.transport() {
        Transport::Unix(unix) => match unix.path() {
            UnixSocket::File(path) => Some(path.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// The places where the bus of a login session listens.
fn login_sockets() -> impl Iterator<Item = PathBuf> {
    let runtime = env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let default = PathBuf::from(format!("/run/user/{}", getuid().as_raw()));

    runtime
        .into_iter()
        .chain([default])
        .map(|directory| directory.join("bus"))
}

/// Compare the files and not the names, because a link has another name.
fn is_same_file(first: &Path, second: &Path) -> bool {
    let (Ok(first_file), Ok(second_file)) = (fs::metadata(first), fs::metadata(second)) else {
        return first == second;
    };

    (first_file.dev(), first_file.ino()) == (second_file.dev(), second_file.ino())
}
