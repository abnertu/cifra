//! The control socket. `docs/control-socket.md` holds its rules.

use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use std::{fs, process};

use cifra_control::accounts::{ACCOUNTS, has_account};
use cifra_control::{
    Answer, Code, HEAD, Kind, LARGEST_ANSWER, LENGTH, LONGEST_PASSWORD, Report, Request, SOCKET,
};
use cifra_crypto::{Fault, Guarded, memory_locked};
use cifra_service::keyring::{Act, KeyState, Proof};
use cifra_service::{Control, Ended, Locks};
use cifra_store::vfs::{RealFs, Vfs};
use cifra_store::{Error, Store, Unlocked};
use rustix::io::Errno;
use rustix::net::sockopt::{socket_acceptconn, socket_domain};
use rustix::net::{AddressFamily, RecvFlags, recv};
use rustix::process::getuid;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::spawn_blocking;
use tokio::time::{sleep, timeout, timeout_at};

use crate::Failure;
use crate::password::Passwords;

/// The connections at one time. A further one waits in the queue of the system.
const CONNECTIONS: usize = 16;
/// The time for a whole request, and then for its answer.
const PATIENCE: Duration = Duration::from_secs(5);

/// The helper of PAM ends after this time, so nobody waits longer for an unlock of the screen.
const HELPER_LIMIT: Duration = Duration::from_secs(20);

/// The socket in its directory, which this daemon alone holds.
pub struct Socket {
    listener: UnixListener,
    /// The directory with its lock, so that two daemons never make the socket at one time.
    /// systemd made a passed listener, and [`require_free`] finds that one.
    _directory: Option<RealFs>,
}

impl Socket {
    /// Take the listener that systemd passes as standard input.
    pub fn inherit() -> Result<Self, Failure> {
        let input = io::stdin().as_fd().try_clone_to_owned()?;
        let is_listener = socket_domain(&input) == Ok(AddressFamily::UNIX)
            && socket_acceptconn(&input) == Ok(true);
        if !is_listener {
            let reason = "standard input is not a listening socket";

            return Err(Failure::Fault(reason.to_owned()));
        }

        let listener = unix::net::UnixListener::from(input);
        listener.set_nonblocking(true)?;

        Ok(Self {
            listener: UnixListener::from_std(listener)?,
            _directory: None,
        })
    }

    /// Take the directory, and listen there.
    pub async fn bind(directory: &Path) -> Result<Self, Failure> {
        let path = directory.join(SOCKET);
        cifra_store::make_directory(directory)?;
        let held = RealFs::open(directory)?;
        held.lock().map_err(|error| match error {
            Errno::WOULDBLOCK => Failure::Held(path.clone()),
            error => Failure::Fault(format!("cannot lock {}: {error}", directory.display())),
        })?;
        require_free(directory).await?;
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
            _directory: Some(held),
        })
    }

    /// Serve each connection. This ends only with the daemon.
    pub async fn serve(self, control: Control, store: PathBuf) {
        let daemon = Arc::new(Daemon {
            control,
            store,
            turn: Semaphore::new(1),
            results: Mutex::new(Results {
                unlock: ("none".to_owned(), false),
                change: Changed::None,
                added: None,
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

/// Refuse when somebody listens at the control socket. That can also be systemd, for a daemon that
/// does not run yet.
pub async fn require_free(directory: &Path) -> Result<(), Failure> {
    let path = directory.join(SOCKET);
    match UnixStream::connect(&path).await {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(())
        }
        // A listener with a full queue.
        Err(error) if error.kind() != io::ErrorKind::WouldBlock => {
            Err(Failure::Fault(format!("{}: {error}", path.display())))
        }
        _ => Err(Failure::Held(path)),
    }
}

/// How a request ended, with the text for the client.
type Outcome = (Code, String);

struct Daemon {
    control: Control,
    /// The directory of the store.
    store: PathBuf,
    /// The one request with a password that runs.
    turn: Semaphore,
    results: Mutex<Results>,
}

impl Daemon {
    /// Read one request, and answer it.
    async fn answer(&self, mut connection: UnixStream) -> io::Result<()> {
        if connection.peer_cred()?.uid() != getuid().as_raw() {
            return Ok(());
        }

        let arrival = Instant::now();
        let end = arrival + PATIENCE;
        let mut head = [0; HEAD];
        timeout_at(end.into(), connection.read_exact(&mut head)).await??;
        let (code, mut text) = match Request::decode(&head) {
            Err(_) => (Code::Malformed, String::new()),
            Ok(request) => match request.kind() {
                Kind::Hello => (Code::Done, String::new()),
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
                        Ok(Some(passwords)) => {
                            self.take(&mut connection, kind, passwords, arrival).await
                        }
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
    ///
    /// An unlock of the screen waits for its turn here. Its arrival would be lost if the client
    /// asked again, and each lock and each new password after the arrival counts.
    async fn take(
        &self,
        connection: &mut UnixStream,
        kind: Kind,
        passwords: Passwords,
        arrival: Instant,
    ) -> Outcome {
        let act = passwords.act;
        let Ok(seen) = self.control.locks().await else {
            return ended();
        };
        let turn = if kind == Kind::UnlockLogin {
            self.wait_for_turn(connection, arrival).await
        } else {
            self.turn.try_acquire().ok()
        };
        let (code, text) = if turn.is_none() {
            // Nobody waits for a hash of these passwords any more.
            drop(passwords);

            (Code::Busy, "busy: another unlock runs".to_owned())
        } else if let Err(fault) = self.control.require_use(seen).await {
            (fault.code, fault.text)
        } else if kind == Kind::Unlock {
            self.hash_and_open(passwords.login, seen).await
        } else {
            self.hash_and_take(passwords, seen, arrival).await
        };
        self.record(kind, act, code, &text);

        (code, text)
    }

    /// Wait until no other request with a password runs. `None` when the client left, or when
    /// its helper has ended.
    async fn wait_for_turn(
        &self,
        connection: &mut UnixStream,
        arrival: Instant,
    ) -> Option<SemaphorePermit<'_>> {
        let end = arrival + HELPER_LIMIT;
        let turn = tokio::select! {
            () = left(connection) => return None,
            turn = timeout_at(end.into(), self.turn.acquire()) => turn.ok()?.ok()?,
        };

        // The runtime can hear of a closed connection after the turn.
        let is_there = matches!(
            recv(
                &*connection,
                &mut [0; 1],
                RecvFlags::PEEK | RecvFlags::DONTWAIT
            ),
            Err(Errno::AGAIN)
        );

        is_there.then_some(turn)
    }

    /// Keep the result for the report.
    fn record(&self, kind: Kind, act: Act, code: Code, text: &str) {
        let is_done = code == Code::Done;
        let mut results = self.results();
        match act {
            Act::Add if is_done => results.change = Changed::Done,
            Act::Add => results.change = Changed::Failed(text.to_owned()),
            // The keyring has the password of the login now.
            Act::LogIn | Act::Repair if is_done => {
                results.unlock = ("ok".to_owned(), false);
                if kind != Kind::Unlock && matches!(results.change, Changed::Failed(_)) {
                    results.change = Changed::None;
                }
            }
            Act::Repair => {}
            Act::LogIn => {
                let (unlock, needs_person) = match code {
                    Code::WrongPassword => ("wrong password".to_owned(), false),
                    Code::StalePassword => (STALE.to_owned(), true),
                    Code::Refused => (format!("refused ({text})"), true),
                    Code::NoStore => ("no store".to_owned(), false),
                    Code::Resources => ("resources".to_owned(), false),
                    // The client tries again, and the running unlock gives the result.
                    Code::Busy => return,
                    _ => ("failed".to_owned(), false),
                };
                results.unlock = (unlock, needs_person);
            }
        }
    }

    async fn hash_and_take(&self, passwords: Passwords, seen: Locks, arrival: Instant) -> Outcome {
        let Ok(state) = self.control.key_state().await else {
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
        // This unlock removes only passwords that were there at its arrival.
        let keep_all = self.results().added.is_some_and(|added| added >= arrival);
        let proof = spawn_blocking(move || passwords.prove(state, &store, keep_all)).await;
        let Ok(proof) = proof else {
            return faulted();
        };
        let is_addition = matches!(&proof, Ok(Proof::Change(change)) if change.is_addition());

        let taken = self.control.take_password(act, proof, seen).await;
        if is_addition {
            // Also after a fault, because the new slot can be in place then.
            self.results().added = Some(Instant::now());
        }

        match taken {
            Ok(()) => (Code::Done, String::new()),
            Err(fault) => (fault.code, fault.text),
        }
    }

    async fn hash_and_open(&self, password: Guarded, seen: Locks) -> Outcome {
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

    fn results(&self) -> MutexGuard<'_, Results> {
        self.results.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn report(&self) -> Outcome {
        let Ok(Some(store)) = self.control.report().await else {
            return ended();
        };
        let Ok(waiting) = self.control.waiting().await else {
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

        let is_unlocking = self.turn.available_permits() == 0;
        report.add(
            "unlock",
            if is_unlocking { "running" } else { "idle" },
            false,
        );
        // It is no fault: a session can start its programs before the first unlock.
        report.add("prompts", format!("{waiting} waiting"), false);
        let is_locked = memory_locked();
        report.add(
            "memory lock",
            if is_locked { "ok" } else { "failed" },
            !is_locked,
        );
        report.extend(&store.lines);
        if !fs::read(ACCOUNTS).is_ok_and(|accounts| has_account(&accounts, getuid().as_raw())) {
            let state = format!("not followed ({ACCOUNTS} has no line for this user)");
            report.add("login", state, false);
        }

        let results = self.results();
        let (unlock, needs_person) = &results.unlock;
        report.add("last unlock", unlock, *needs_person);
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

/// Wait until the client closes its connection, or sends more than its request.
async fn left(connection: &mut UnixStream) {
    // Nothing follows a request, so the result does not matter.
    let _ = connection.read(&mut [0; 1]).await;
}

/// The report of a login password that opens no slot.
const STALE: &str = "stale password. Run `cifra repair-password` with the last password that \
                     opened the keyring";

/// The results of the last requests with a password, for the report.
struct Results {
    /// The last unlock, and whether it needs a person.
    unlock: (String, bool),
    change: Changed,
    /// When the last change of the key file that brings a password ended.
    added: Option<Instant>,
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
