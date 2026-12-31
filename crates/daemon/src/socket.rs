//! The control socket. `docs/control-socket.md` holds its rules.

use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use std::{fs, process};

use cifra_control::{Answer, Code, HEAD, Kind, LARGEST_ANSWER, Report, Request, SOCKET};
use cifra_crypto::{Fault, Guarded, memory_locked};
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
            last_unlock: Mutex::new("none"),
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
    /// The result of the last unlock, for the report.
    last_unlock: Mutex<&'static str>,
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
                Kind::Unlock => {
                    let password;
                    (connection, password) =
                        read_password(connection, request.length(), end).await?;
                    match password {
                        Ok(password) => self.unlock(password).await,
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

    /// Open the keyring. The hash runs on another thread, so the daemon answers meanwhile.
    async fn unlock(&self, password: Guarded) -> Outcome {
        if self.is_unlocking.swap(true, Ordering::AcqRel) {
            return (Code::Busy, "busy: another unlock runs".to_owned());
        }

        let _running = Running(&self.is_unlocking);
        let (code, text) = self.hash_and_open(password).await;
        *self
            .last_unlock
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = match code {
            Code::Done => "ok",
            Code::WrongPassword => "wrong password",
            Code::Refused | Code::NoStore => "refused",
            Code::Resources => "resources",
            _ => "failed",
        };

        (code, text)
    }

    async fn hash_and_open(&self, password: Guarded) -> Outcome {
        let Ok(seen) = self.control.locks().await else {
            return ended();
        };
        let store = self.store.clone();
        let hashed = spawn_blocking(move || open_key_file(&store, &password)).await;
        // Only a panic gives this error, and the hook has printed its place.
        let Ok(hashed) = hashed else {
            return (
                Code::Fault,
                "the unlock met a fault of the daemon".to_owned(),
            );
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
        let last = *self
            .last_unlock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        report.add("last unlock", last, false);

        (Code::Done, report.to_string())
    }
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
/// nobody wipes, so another thread waits for the bytes.
async fn read_password(
    connection: UnixStream,
    length: usize,
    end: Instant,
) -> io::Result<(UnixStream, Result<Guarded, Fault>)> {
    let connection = connection.into_std()?;
    connection.set_nonblocking(false)?;
    let read = move || {
        let password = Guarded::fill(length, |bytes| {
            read_until(&connection, bytes, end).map_err(Unread::Client)?;

            Ok(length)
        });

        (connection, password)
    };
    let (connection, password) = spawn_blocking(read).await.map_err(io::Error::other)?;
    let password = match password {
        Ok(password) => Ok(password),
        Err(Unread::Memory(fault)) => Err(fault),
        Err(Unread::Client(error)) => return Err(error),
    };
    connection.set_nonblocking(true)?;

    Ok((UnixStream::from_std(connection)?, password))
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
