//! The control socket. `docs/control-socket.md` holds its rules.

use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use std::{fs, process};

use cifra_control::{
    Answer, Code, HEAD, Kind, LARGEST_ANSWER, LENGTH, LONGEST_PASSWORD, Report, Request, SOCKET,
};
use cifra_crypto::{Fault, Guarded, memory_locked};
use cifra_service::keyring::{Act, KeyState};
use cifra_service::{Control, Ended};
use cifra_store::vfs::{RealFs, Vfs};
use cifra_store::{Error, Store, Unlocked};
use rustix::io::Errno;
use rustix::process::getuid;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tokio::time::{sleep, timeout, timeout_at};

use crate::Failure;
use crate::password::Passwords;

/// The connections at one time. A further one waits in the queue of the system.
const CONNECTIONS: usize = 16;
/// The time for a whole request, and then for its answer.
const PATIENCE: Duration = Duration::from_secs(5);

/// The socket in its directory, which this daemon alone holds.
pub struct Socket {
    listener: UnixListener,
    /// The directory with its lock. Without it, a second daemon would take the path of the
    /// socket away.
    _directory: RealFs,
}

impl Socket {
    /// Take the directory, and listen there.
    pub fn bind(directory: &Path) -> Result<Self, Failure> {
        let path = directory.join(SOCKET);
        cifra_store::make_directory(directory)?;
        let held = RealFs::open(directory)?;
        held.lock().map_err(|error| match error {
            Errno::WOULDBLOCK => Failure::Held(path.clone()),
            error => Failure::Fault(format!("cannot lock {}: {error}", directory.display())),
        })?;
        let named = |error: io::Error| Failure::Fault(format!("{}: {error}", path.display()));
        match held.unlink(SOCKET) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(named(error.into())),
        }

        // Nobody else gets through the directory before the socket has its mode.
        let listener = UnixListener::bind(&path).map_err(named)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(named)?;

        Ok(Self {
            listener,
            _directory: held,
        })
    }

    /// Serve each connection. This ends only with the daemon.
    pub async fn serve(self, control: Control, store: PathBuf) {
        let daemon = Arc::new(Daemon {
            control,
            store,
            is_unlocking: AtomicBool::new(false),
            results: Mutex::new(Results {
                unlock: "none",
                change: Changed::None,
            }),
        });
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        loop {
            // Nobody closes the semaphore.
            let Ok(place) = places.clone().acquire_owned().await else {
                return;
            };
            match self.listener.accept().await {
                Ok((connection, _)) => {
                    let daemon = daemon.clone();
                    tokio::spawn(async move {
                        // A client that left or sent too little hears nothing.
                        let _ = daemon.answer(connection).await;
                        drop(place);
                    });
                }
                // The process can be out of descriptors for a moment.
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    }
}

/// How a request ended, with the text for the client.
type Outcome = (Code, String);

struct Daemon {
    control: Control,
    /// The directory of the store.
    store: PathBuf,
    is_unlocking: AtomicBool,
    results: Mutex<Results>,
}

/// Marks the one unlock that runs, until it goes.
struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Daemon {
    /// Read one request, and answer it.
    async fn answer(&self, mut connection: UnixStream) -> io::Result<()> {
        if connection.peer_cred()?.uid() != getuid().as_raw() {
            return Ok(());
        }

        let end = Instant::now() + PATIENCE;
        let mut head = [0; HEAD];
        timeout_at(end.into(), connection.read_exact(&mut head)).await??;
        let (code, mut text) = match Request::decode(&head) {
            Err(_) => (Code::Malformed, String::new()),
            Ok(request) => match request.kind() {
                Kind::Status => self.report().await,
                Kind::Lock => match self.control.lock_all().await {
                    Ok(()) => (Code::Done, String::new()),
                    Err(Ended) => ended(),
                },
                kind => {
                    let passwords;
                    (connection, passwords) =
                        read_passwords(connection, kind, request.length(), end).await?;
                    match passwords {
                        Ok(Some(passwords)) => self.take(kind, passwords).await,
                        Ok(None) => (Code::Malformed, String::new()),
                        Err(fault) => (Code::Resources, fault.to_string()),
                    }
                }
            },
        };
        // A cut report has no count at its end, so its reader takes it as one with attention.
        text.truncate(text.floor_char_boundary(LARGEST_ANSWER as usize));

        let head = Answer::new(code, text.len()).map_err(io::Error::other)?;
        let frame = [&head.encode(), text.as_bytes()].concat();
        timeout(PATIENCE, connection.write_all(&frame)).await?
    }

    /// Act on the passwords, one request at a time. Each hash runs on another thread, so the
    /// daemon answers meanwhile.
    async fn take(&self, kind: Kind, passwords: Passwords) -> Outcome {
        let act = passwords.act;
        let (code, text) = if self.is_unlocking.swap(true, Ordering::AcqRel) {
            (Code::Busy, "busy: another unlock runs".to_owned())
        } else {
            let _running = Running(&self.is_unlocking);
            if kind == Kind::Unlock {
                self.hash_and_open(passwords.login).await
            } else {
                self.hash_and_take(passwords).await
            }
        };
        self.record(kind, act, code, &text);

        (code, text)
    }

    /// Keep the result for the report.
    fn record(&self, kind: Kind, act: Act, code: Code, text: &str) {
        let is_done = code == Code::Done;
        let mut results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        match act {
            Act::Add if is_done => results.change = Changed::Done,
            Act::Add => results.change = Changed::Failed(text.to_owned()),
            // The keyring has the password of the login now.
            Act::LogIn | Act::Repair if is_done => {
                results.unlock = "ok";
                if kind != Kind::Unlock && matches!(results.change, Changed::Failed(_)) {
                    results.change = Changed::None;
                }
            }
            Act::Repair => {}
            Act::LogIn => {
                results.unlock = match code {
                    Code::WrongPassword => "wrong password",
                    Code::StalePassword => STALE,
                    Code::Refused | Code::NoStore => "refused",
                    Code::Resources => "resources",
                    // The client tries again, and the running unlock gives the result.
                    Code::Busy => return,
                    _ => "failed",
                };
            }
        }
    }

    async fn hash_and_take(&self, passwords: Passwords) -> Outcome {
        let Ok((state, seen)) = self.control.key_state().await else {
            return ended();
        };
        let act = passwords.act;
        if act == Act::Add {
            match state {
                KeyState::Open(_) => {}
                // Nothing has to follow the login.
                KeyState::NoStore => return (Code::Done, String::new()),
                KeyState::Locked => {
                    return (Code::KeyringLocked, "the keyring is locked".to_owned());
                }
                KeyState::Stopped => {
                    return (Code::Refused, "stopped: run cifra status".to_owned());
                }
            }
        }

        let store = self.store.clone();
        let proof = spawn_blocking(move || passwords.prove(state, &store)).await;
        let Ok(proof) = proof else {
            return faulted();
        };

        match self.control.take_password(act, proof, seen).await {
            Ok(()) => (Code::Done, String::new()),
            Err(fault) => (fault.code, fault.text),
        }
    }

    async fn hash_and_open(&self, password: Guarded) -> Outcome {
        let Ok(seen) = self.control.locks().await else {
            return ended();
        };
        let store = self.store.clone();
        let hashed = spawn_blocking(move || open_key_file(&store, &password)).await;
        // Only a panic gives this error, and the hook has printed its place.
        let Ok(hashed) = hashed else {
            return faulted();
        };

        match self.control.open(hashed, seen).await {
            Ok(()) => (Code::Done, String::new()),
            Err(fault) => (fault.code, fault.text),
        }
    }

    async fn report(&self) -> Outcome {
        let Ok(Some(store)) = self.control.report().await else {
            return ended();
        };
        let mut report = Report::default();
        report.add(
            "daemon",
            format!(
                "running (version {}, process {})",
                env!("CARGO_PKG_VERSION"),
                process::id()
            ),
            false,
        );
        if store.has_store {
            report.add("store", self.store.display(), false);
        } else {
            report.add("store", "none", false);
        }

        let is_unlocking = self.is_unlocking.load(Ordering::Acquire);
        report.add(
            "unlock",
            if is_unlocking { "running" } else { "idle" },
            false,
        );
        let is_locked = memory_locked();
        report.add(
            "memory lock",
            if is_locked { "ok" } else { "failed" },
            !is_locked,
        );
        report.extend(&store.lines);
        let results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        report.add("last unlock", results.unlock, results.unlock == STALE);
        match &results.change {
            Changed::None => report.add("last password change", "none", false),
            Changed::Done => report.add("last password change", "ok", false),
            Changed::Failed(reason) => {
                report.add("last password change", format!("failed ({reason})"), true);
            }
        }

        (Code::Done, report.to_string())
    }
}

/// The report of a login password that opens no slot.
const STALE: &str = "stale password. Run `cifra repair-password` with the last password that \
                     opened the keyring";

/// The results of the last requests with a password, for the report.
struct Results {
    unlock: &'static str,
    change: Changed,
}

/// The result of the last password that `passwd` sent.
enum Changed {
    /// None came, or a login brought the keyring in step after a failure.
    None,
    Done,
    /// With the reason that the client got.
    Failed(String),
}

fn faulted() -> Outcome {
    (
        Code::Fault,
        "the unlock met a fault of the daemon".to_owned(),
    )
}

fn ended() -> Outcome {
    (Code::Fault, "the keyring ended".to_owned())
}

/// Compute the password hash. The files come from the path and not from the held directory, so
/// the keyring compares them before it uses the key.
fn open_key_file(store: &Path, password: &Guarded) -> Result<Unlocked, Error> {
    Store::open(store)?.unlock(password)
}

/// Why no password arrived.
enum Unread {
    /// The client left, or it was too slow.
    Client(io::Error),
    /// The system gave no guarded memory.
    Memory(Fault),
}

impl From<Fault> for Unread {
    fn from(fault: Fault) -> Self {
        Self::Memory(fault)
    }
}

/// Read the payload straight into guarded memory. A read of tokio would need a buffer that
/// nobody wipes, so another thread waits for the bytes. `None` for a length that breaks a rule.
async fn read_passwords(
    connection: UnixStream,
    kind: Kind,
    length: usize,
    end: Instant,
) -> io::Result<(UnixStream, Result<Option<Passwords>, Fault>)> {
    let connection = connection.into_std()?;
    connection.set_nonblocking(false)?;
    let read = move || {
        let passwords = split_passwords(&connection, kind, length, end);

        (connection, passwords)
    };
    let (connection, passwords) = spawn_blocking(read).await.map_err(io::Error::other)?;
    let passwords = match passwords {
        Ok(passwords) => Ok(passwords),
        Err(Unread::Memory(fault)) => Err(fault),
        Err(Unread::Client(error)) => return Err(error),
    };
    connection.set_nonblocking(true)?;

    Ok((UnixStream::from_std(connection)?, passwords))
}

/// Read each password of a payload with `length` bytes.
fn split_passwords(
    connection: &net::UnixStream,
    kind: Kind,
    length: usize,
    end: Instant,
) -> Result<Option<Passwords>, Unread> {
    let read = |length| {
        Guarded::fill(length, |bytes| {
            read_until(connection, bytes, end).map_err(Unread::Client)?;

            Ok::<_, Unread>(length)
        })
    };
    let act = match kind {
        Kind::AddPassword => Act::Add,
        Kind::RepairPassword => Act::Repair,
        _ => Act::LogIn,
    };
    if act != Act::Repair {
        return Ok(Some(Passwords {
            act,
            old: None,
            login: read(length)?,
        }));
    }

    let mut first = [0; LENGTH];
    read_until(connection, &mut first, end).map_err(Unread::Client)?;
    let first = usize::try_from(u32::from_le_bytes(first)).unwrap_or(usize::MAX);
    let second = length.saturating_sub(LENGTH).saturating_sub(first);
    let is_password = |length| (1..=LONGEST_PASSWORD as usize).contains(&length);
    if !is_password(first) || !is_password(second) {
        return Ok(None);
    }

    Ok(Some(Passwords {
        act,
        old: Some(read(first)?),
        login: read(second)?,
    }))
}

/// Fill `bytes` before the time ends.
fn read_until(mut connection: &net::UnixStream, bytes: &mut [u8], end: Instant) -> io::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }

        connection.set_read_timeout(Some(left))?;
        match connection.read(rest) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => rest = rest.get_mut(count..).unwrap_or_default(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }

    Ok(())
}
