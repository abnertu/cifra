//! The commands that ask the daemon. `docs/control-socket.md` holds the frames.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cifra_control::{Answer, Code, HEAD, Kind, Request, SOCKET, needs_person};
use cifra_crypto::Guarded;
use cifra_store::{Error, Store};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use rustix::process::getuid;

use crate::password::Passwords;
use crate::{Failure, NO_ANSWER, announce, print, report};

/// The longest wait for one step of the daemon. It serves an idle connection for 5 seconds.
const PATIENCE: Duration = Duration::from_secs(10);
/// The longest wait for an unlock. Eight slots of the highest cost take below 30 seconds on a
/// desktop, so this also covers a machine of a tenth of its speed.
const HASH_PATIENCE: Duration = Duration::from_mins(5);

/// Open the keyring of the daemon.
pub fn unlock() -> Result<(), Failure> {
    // Nobody should type a password for a daemon that is not there.
    drop(dial(&directory()?)?.ok_or_else(not_running)?);
    let password = Passwords::open()?.read("Password")?;
    ask(Kind::Unlock, &[&password])?.ok_or_else(not_running)?;
    announce("unlocked the keyring");

    Ok(())
}

/// Open the keyring with an old password, and add that of the login.
pub fn repair_password() -> Result<(), Failure> {
    drop(dial(&directory()?)?.ok_or_else(not_running)?);
    let passwords = Passwords::open()?;
    let old = passwords.read("Last password that opened the keyring")?;
    let login = passwords.read_new("Password of the login")?;
    drop(passwords);
    ask(Kind::RepairPassword, &[&old, &login])?.ok_or_else(not_running)?;
    announce(
        "unlocked the keyring, and added the password of the login. The old password works until \
         the next unlock of the screen",
    );

    Ok(())
}

/// Lock the keyring of the daemon.
pub fn lock() -> Result<(), Failure> {
    ask(Kind::Lock, &[])?.ok_or_else(not_running)?;
    announce("locked the keyring");

    Ok(())
}

/// Print the report of the daemon, or the state of the files without one.
pub fn status() -> Result<(), Failure> {
    let Some(text) = ask(Kind::Status, &[])? else {
        return without_daemon();
    };
    print(&text)?;

    if needs_person(&text) {
        Err(Failure::Reported)
    } else {
        Ok(())
    }
}

fn without_daemon() -> Result<(), Failure> {
    print("daemon: not running\n")?;
    match Store::open(&crate::data_directory()?) {
        // The exit status is the same with and without a refused file.
        Ok(store) => match report(&store.check()?, "whole") {
            Ok(()) | Err(Failure::Reported) => {}
            Err(failure) => return Err(failure),
        },
        Err(Error::Io { error, .. }) if error.kind() == io::ErrorKind::NotFound => {
            print("store: none\n")?;
        }
        Err(error) => return Err(error.into()),
    }

    Err(Failure::Silent(1))
}

/// The generation and the number of items that a daemon serves from the store in `directory`.
/// `None` without a daemon. A daemon that serves no items of this store is an error.
pub fn served(directory: &Path) -> Result<Option<String>, Failure> {
    // Without the variable, no daemon of this session has a socket.
    if cifra_control::socket_directory().is_none() {
        return Ok(None);
    }

    let Some(report) = ask(Kind::Status, &[])? else {
        return Ok(None);
    };
    let find = |name: &str| {
        report
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    };
    let refuse = |reason: String| Err(Failure::Other(format!("the daemon {reason}")));
    if let Some(reason) = find("waiting") {
        return refuse(format!(
            "waits: {reason}. End the program that it waits for, and try again"
        ));
    }

    match find("store") {
        Some(store) if Path::new(store) == directory => {}
        Some("none") => {
            return refuse("has no store. Restart it, unlock it, and try again".to_owned());
        }
        store => {
            return refuse(format!(
                "serves another store: {}. This command reads {}",
                store.unwrap_or("unknown"),
                directory.display()
            ));
        }
    }

    let state = find("login.collection").unwrap_or("not served");
    match state.strip_prefix("open ") {
        Some(numbers) => Ok(Some(numbers.to_owned())),
        None if state.starts_with("locked") => {
            refuse("is locked. Run `cifra unlock`, and try again".to_owned())
        }
        None => refuse(format!(
            "does not serve the items: {state}. Run `cifra status` for the next step"
        )),
    }
}

pub fn not_running() -> Failure {
    Failure::Other("the daemon is not running".to_owned())
}

fn directory() -> Result<PathBuf, Failure> {
    cifra_control::socket_directory()
        .ok_or_else(|| Failure::Other("XDG_RUNTIME_DIR is not set to an absolute path".to_owned()))
}

fn busy() -> Failure {
    Failure::Other("busy: another unlock runs".to_owned())
}

/// Connect to the daemon of this user. `None` when nobody listens.
fn dial(directory: &Path) -> Result<Option<UnixStream>, Failure> {
    let path = directory.join(SOCKET);
    let socket = match connect_in_time(&path) {
        Ok(socket) => socket,
        Err(Errno::NOENT | Errno::CONNREFUSED) => return Ok(None),
        Err(Errno::AGAIN) => return Err(lost(&Errno::AGAIN.into())),
        Err(error) => {
            return Err(Failure::Other(format!(
                "cannot connect to {}: {error}",
                path.display()
            )));
        }
    };
    // A password goes only to a process of the same user.
    let peer = socket_peercred(&socket).map_err(|error| lost(&error.into()))?;
    if peer.uid != getuid() {
        return Err(Failure::Other(format!(
            "{} belongs to a process of another user",
            path.display()
        )));
    }

    Ok(Some(socket))
}

/// Connect, and limit each later step too. A full queue of the daemon also ends the wait.
fn connect_in_time(path: &Path) -> Result<UnixStream, Errno> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_timeout(&socket, Timeout::Send, Some(PATIENCE))?;
    set_socket_timeout(&socket, Timeout::Recv, Some(PATIENCE))?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;

    Ok(socket.into())
}

fn lost(error: &io::Error) -> Failure {
    if error.kind() == io::ErrorKind::WouldBlock {
        return Failure::Refused(NO_ANSWER, "the daemon gave no answer in time".to_owned());
    }

    Failure::Other(format!("the daemon gave no answer: {error}"))
}

/// The answer of the daemon.
pub enum Reply {
    /// The request is done, with this text.
    Done(String),
    /// Another password hash runs.
    Busy,
}

/// Send one request, and return the text of its answer. `None` without a daemon.
fn ask(kind: Kind, passwords: &[&Guarded]) -> Result<Option<String>, Failure> {
    match request(&directory()?, kind, passwords)? {
        None => Ok(None),
        Some(Reply::Done(text)) => Ok(Some(text)),
        Some(Reply::Busy) => Err(busy()),
    }
}

/// Whether a daemon answers. systemd holds the socket while the daemon is down, so a connection
/// alone proves nothing. Without a socket, this fails.
pub fn is_answering(directory: &Path) -> Result<bool, Failure> {
    let mut socket = dial(directory)?.ok_or_else(not_running)?;
    let hello =
        Request::new(Kind::Hello, 0).map_err(|malformed| Failure::Other(malformed.to_string()))?;

    Ok(socket
        .write_all(&hello.encode())
        .and_then(|()| socket.read_exact(&mut [0; HEAD]))
        .is_ok())
}

/// Send one request to the socket in `directory`. `None` without a daemon.
pub fn request(
    directory: &Path,
    kind: Kind,
    passwords: &[&Guarded],
) -> Result<Option<Reply>, Failure> {
    let Some(mut socket) = dial(directory)? else {
        return Ok(None);
    };
    if !passwords.is_empty() {
        socket
            .set_read_timeout(Some(HASH_PATIENCE))
            .map_err(|error| lost(&error))?;
    }

    // Two passwords need the length of the first one between them.
    let first = match passwords {
        [first, _] => u32::try_from(first.len()).ok().map(u32::to_le_bytes),
        _ => None,
    };
    let first = first.as_ref().map_or(&[][..], |length| &length[..]);
    let length = passwords.iter().fold(first.len(), |sum, password| {
        sum.saturating_add(password.len())
    });
    let head =
        Request::new(kind, length).map_err(|malformed| Failure::Other(malformed.to_string()))?;
    let sent = socket
        .write_all(&[&head.encode(), first].concat())
        .and_then(|()| {
            passwords
                .iter()
                .try_for_each(|password| password.send(&socket))
        });
    // The daemon can answer before it read all, and its answer names the reason.
    let mut head = [0; HEAD];
    if let Err(error) = socket.read_exact(&mut head) {
        return Err(lost(&sent.err().unwrap_or(error)));
    }

    let answer =
        Answer::decode(&head).map_err(|malformed| Failure::Other(malformed.to_string()))?;
    let mut text = vec![0; answer.length()];
    socket.read_exact(&mut text).map_err(|error| lost(&error))?;
    let text = String::from_utf8_lossy(&text).into_owned();

    match answer.code() {
        Code::Done => Ok(Some(Reply::Done(text))),
        Code::Busy => Ok(Some(Reply::Busy)),
        Code::WrongPassword | Code::StalePassword => Err(Failure::Refused(5, text)),
        Code::Refused => Err(Failure::Refused(6, text)),
        Code::NoStore => Err(Failure::Refused(
            6,
            "no store: stop the daemon and run `cifra init`".to_owned(),
        )),
        Code::Malformed => Err(Failure::Other(
            "the daemon does not know this request, so it is of another version".to_owned(),
        )),
        Code::Superseded | Code::Resources | Code::Fault | Code::KeyringLocked => {
            Err(Failure::Other(text))
        }
    }
}
