//! The choice of the bus: which one the daemon serves, and which one it refuses.

use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::process::getuid;
use zbus::address::Transport;
use zbus::address::transport::UnixSocket;
use zbus::fdo::{DBusProxy, RequestNameFlags, RequestNameReply};
use zbus::names::WellKnownName;
use zbus::{Address, Connection, connection};

use crate::Failure;

/// The name that a provider of the Secret Service API owns.
const NAME: &str = "org.freedesktop.secrets";

/// Connect to the bus of `DBUS_SESSION_BUS_ADDRESS`, unless a login session uses it.
///
/// Until the gates of ADR 0008 pass, no real secret may reach this daemon. So it
/// also refuses an address that it cannot compare with the bus of the login session.
pub async fn connect() -> Result<Connection, Failure> {
    let socket = socket().ok_or(Failure::LoginBus)?;
    if login_sockets().any(|login| is_same_file(&socket, &login)) {
        return Err(Failure::LoginBus);
    }

    let address = Address::new(Transport::Unix(zbus::address::transport::Unix::new(
        UnixSocket::File(socket),
    )));

    Ok(connection::Builder::address(address).build().await?)
}

/// Take the name, or report the program that owns it.
pub async fn request_name(connection: &Connection) -> Result<(), Failure> {
    let bus = DBusProxy::new(connection).await?;
    let name = WellKnownName::from_static_str(NAME)?;
    let reply = bus
        .request_name(name.clone(), RequestNameFlags::DO_NOT_QUEUE)
        .await?;
    if matches!(
        reply,
        RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner
    ) {
        return Ok(());
    }

    let owner = bus.get_name_owner(name.into()).await?;
    let process = bus
        .get_connection_unix_process_id(owner.inner().clone().into())
        .await?;

    Err(Failure::NameTaken {
        owner: owner.to_string(),
        process,
    })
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
