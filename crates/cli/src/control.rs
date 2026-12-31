//! The commands that ask the daemon. `docs/control-socket.md` holds the frames.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use cifra_control::{Answer, Code, HEAD, Kind, Request, SOCKET, needs_person};
use cifra_crypto::Guarded;
use cifra_store::{Error, Store};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use rustix::process::getuid;

use crate::password::Passwords;
use crate::{Failure, announce, print, report};

/// The longest wait for one step of the daemon. It serves an idle connection for 5 seconds.
const PATIENCE: Duration = Duration::from_secs(10);
/// The longest wait for an unlock. Eight slots of the highest cost take below 30 seconds on a
/// desktop, so this also covers a machine of a tenth of its speed.
const HASH_PATIENCE: Duration = Duration::from_mins(5);

/// Open the keyring of the daemon.
pub fn unlock() -> Result<(), Failure> {
    // Nobody should type a password for a daemon that is not there.
    drop(dial()?.ok_or_else(not_running)?);
    let password = Passwords::open()?.read("Password")?;
    ask(Kind::Unlock, Some(&password))?.ok_or_else(not_running)?;
    announce("unlocked the keyring");

    Ok(())
}

/// Lock the keyring of the daemon.
pub fn lock() -> Result<(), Failure> {
    ask(Kind::Lock, None)?.ok_or_else(not_running)?;
    announce("locked the keyring");

    Ok(())
}

/// Print the report of the daemon, or the state of the files without one.
pub fn status() -> Result<(), Failure> {
    let Some(text) = ask(Kind::Status, None)? else {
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

    Err(Failure::Silent)
}

fn not_running() -> Failure {
    Failure::Other("the daemon is not running".to_owned())
}

/// Connect to the daemon of this user. `None` when nobody listens.
fn dial() -> Result<Option<UnixStream>, Failure> {
    let path = cifra_control::socket_directory()
        .ok_or_else(|| Failure::Other("XDG_RUNTIME_DIR is not set to an absolute path".to_owned()))?
        .join(SOCKET);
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
        return Failure::Other("the daemon gave no answer in time".to_owned());
    }

    Failure::Other(format!("the daemon gave no answer: {error}"))
}

/// Send one request, and return the text of its answer. `None` without a daemon.
fn ask(kind: Kind, password: Option<&Guarded>) -> Result<Option<String>, Failure> {
    let Some(mut socket) = dial()? else {
        return Ok(None);
    };
    if kind == Kind::Unlock {
        socket
            .set_read_timeout(Some(HASH_PATIENCE))
            .map_err(|error| lost(&error))?;
    }

    let length = password.map_or(0, Guarded::len);
    let request =
        Request::new(kind, length).map_err(|malformed| Failure::Other(malformed.to_string()))?;
    let sent = socket
        .write_all(&request.encode())
        .and_then(|()| password.map_or(Ok(()), |password| password.send(&socket)));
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
        Code::Done => Ok(Some(text)),
        Code::WrongPassword => Err(Failure::Refused(5, text)),
        Code::Refused => Err(Failure::Refused(6, text)),
        Code::NoStore => Err(Failure::Refused(
            6,
            "no store: stop the daemon and run `cifra init`".to_owned(),
        )),
        Code::Malformed => Err(Failure::Other(
            "the daemon does not know this request, so it is of another version".to_owned(),
        )),
        Code::Busy | Code::Superseded | Code::Resources | Code::Fault => Err(Failure::Other(text)),
    }
}
