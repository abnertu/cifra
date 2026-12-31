//! The choice of the bus: which one the daemon serves, and which one it refuses.

use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use rustix::process::getuid;
use zbus::address::Transport;
use zbus::address::transport::UnixSocket;
use zbus::fdo::{self, DBusProxy, NameOwnerChangedStream, RequestNameFlags, RequestNameReply};
use zbus::names::{OwnedUniqueName, WellKnownName};
use zbus::{Address, Connection, connection};

use crate::Failure;

/// The name that a provider of the Secret Service API owns.
const NAME: &str = "org.freedesktop.secrets";

/// Connect to the bus of `DBUS_SESSION_BUS_ADDRESS`, unless a login session uses it.
///
/// Until the gates of ADR 0008 pass, no real secret may reach this daemon. So it
/// also refuses an address that it cannot compare with the bus of the login session. The feature
/// `fixture` takes the guard away, for the package that only a test machine installs.
pub async fn connect() -> Result<Connection, Failure> {
    let is_guarded = !cfg!(feature = "fixture");
    let socket = socket().ok_or_else(|| {
        if is_guarded {
            Failure::LoginBus
        } else {
            Failure::Fault("DBUS_SESSION_BUS_ADDRESS names no single socket file".to_owned())
        }
    })?;
    if is_guarded && login_sockets().any(|login| is_same_file(&socket, &login)) {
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

    Err(Failure::NameTaken(describe(&bus, &owner).await))
}

/// The unique name of a program and its process, for the log and the report.
async fn describe(bus: &DBusProxy<'_>, owner: &OwnedUniqueName) -> String {
    let process = bus
        .get_connection_unix_process_id(owner.inner().clone().into())
        .await;

    match process {
        Ok(process) => format!("{owner}, process {process}"),
        // It left the bus a moment ago.
        Err(_) => owner.to_string(),
    }
}

/// A place in the queue of programs that want the name.
pub struct Queue {
    bus: DBusProxy<'static>,
    changes: NameOwnerChangedStream,
    own: Option<OwnedUniqueName>,
}

impl Queue {
    /// Request the name, and wait in the queue while another program owns it.
    pub async fn join(connection: &Connection) -> Result<Self, Failure> {
        let bus = DBusProxy::new(connection).await?;
        // The changes come first, so that none gets lost.
        let changes = bus
            .receive_name_owner_changed_with_args(&[(0, NAME)])
            .await?;
        let name = WellKnownName::from_static_str(NAME)?;
        bus.request_name(name, RequestNameFlags::empty()).await?;

        Ok(Self {
            bus,
            changes,
            own: connection.unique_name().cloned(),
        })
    }

    /// The program before this one that owns the name. `None` when this daemon owns it.
    pub async fn owner(&mut self) -> Result<Option<String>, Failure> {
        loop {
            let name = WellKnownName::from_static_str(NAME)?;
            match self.bus.get_name_owner(name.into()).await {
                Ok(owner) if Some(&owner) == self.own.as_ref() => return Ok(None),
                Ok(owner) => return Ok(Some(describe(&self.bus, &owner).await)),
                Err(fdo::Error::NameHasNoOwner(_)) => self.changed().await?,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Wait until the name has another owner.
    pub async fn changed(&mut self) -> Result<(), Failure> {
        let change = self.changes.next().await;

        change
            .map(drop)
            .ok_or_else(|| Failure::Fault("the bus ended".to_owned()))
    }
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
