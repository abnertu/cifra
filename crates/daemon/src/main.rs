//! `cifrad` provides `org.freedesktop.secrets` to a desktop session.

#![forbid(unsafe_code)]

mod bus;
mod password;
mod socket;

use std::io::{self, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use cifra_control::process;
use cifra_service::{Control, DurableKeyring, MemoryKeyring, WaitingKeyring};
use cifra_store::{Error, Held, Store};
use clap::Parser;
use rustix::process::Signal;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::sleep;
use zbus::Connection;

use crate::bus::Queue;
use crate::socket::Socket;

/// Provide the Secret Service API to the programs of a session.
///
/// The collection `login` lives in the store that `cifra init` made, and starts locked. Run
/// `cifra unlock` to open it, and `cifra status` for its state.
///
/// Exit status: 0 after a signal, 1 after a fault, 2 for a wrong option, 3 when another program
/// owns org.freedesktop.secrets, 4 when the bus belongs to a login session, 7 when another
/// program holds the store or the control socket.
#[derive(Parser)]
#[command(version)]
struct Options {
    /// Keep the secrets in memory only, and lose them at the end. This reads no store and opens
    /// no control socket.
    #[arg(long)]
    ephemeral: bool,

    /// Take the control socket from standard input, as a unit with `StandardInput=socket` passes
    /// it. The daemon then waits while another program owns org.freedesktop.secrets or holds the
    /// store.
    #[arg(long, conflicts_with = "ephemeral")]
    listen_on_stdin: bool,

    /// Make the directory of the store and the directories above it, and end.
    #[arg(long, conflicts_with_all = ["ephemeral", "listen_on_stdin"])]
    make_directory: bool,
}

/// The reason why the daemon ends by itself.
enum Failure {
    /// The bus can belong to a login session, which holds real secrets.
    LoginBus,
    /// This other provider owns the name.
    NameTaken(String),
    /// Another program holds the store or the control socket at this path.
    Held(PathBuf),
    /// The bus or the system reported a fault.
    Fault(String),
}

impl From<zbus::Error> for Failure {
    fn from(error: zbus::Error) -> Self {
        Self::Fault(error.to_string())
    }
}

impl From<zbus::fdo::Error> for Failure {
    fn from(error: zbus::fdo::Error) -> Self {
        Self::Fault(error.to_string())
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Fault(error.to_string())
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self::Fault(error.to_string())
    }
}

impl Failure {
    /// Print one line, and choose the exit status.
    #[expect(clippy::print_stderr, reason = "no reason holds a value of a client")]
    fn report(self) -> ExitCode {
        let (status, line) = match self {
            Self::Fault(reason) => (1, reason),
            Self::NameTaken(owner) => (
                3,
                format!("another program owns org.freedesktop.secrets ({owner})"),
            ),
            Self::LoginBus => (
                4,
                "refused: this build serves only a private bus, not that of a login session"
                    .to_owned(),
            ),
            Self::Held(path) => (7, format!("another program holds {}", path.display())),
        };
        eprintln!("cifrad: {line}");

        ExitCode::from(status)
    }
}

fn main() -> ExitCode {
    let options = Options::parse();
    // The message of a panic can hold a value, so the log gets only the place.
    #[expect(clippy::print_stderr, reason = "a place in the code holds no secret")]
    panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        eprintln!(
            "cifrad: fault at {}",
            place.as_deref().unwrap_or("an unknown place")
        );
    }));

    if let Err(error) = process::hide_memory() {
        return Failure::Fault(format!("cannot turn off core dumps: {error}")).report();
    }

    if options.make_directory {
        return match data_directory().and_then(|path| Ok(cifra_store::make_directory(&path)?)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(failure) => failure.report(),
        };
    }

    // One thread, so that no thread runs ahead of another (ADR 0006).
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => {
            let result = runtime.block_on(run(&options));
            // A password hash can still run on its thread, and nobody waits for it.
            runtime.shutdown_background();

            result
        }
        Err(error) => Err(error.into()),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.report(),
    }
}

/// Say why the exit status is 0.
fn log_signal() {
    // `eprintln` would panic without a reader.
    let _ = writeln!(io::stderr(), "cifrad: ended by a signal");
}

/// Serve until a signal arrives or the bus ends.
async fn run(options: &Options) -> Result<(), Failure> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    // A write above the file size limit then gives an error, and does not end the daemon.
    let _too_large = signal(SignalKind::from_raw(Signal::XFSZ.as_raw()))?;
    let passed = options.listen_on_stdin.then(Socket::inherit).transpose()?;
    let connection = bus::connect().await?;
    if !options.ephemeral && passed.is_none() {
        socket::require_free(&runtime_directory()?).await?;
    }

    let (mut tasks, control) = cifra_service::serve(&connection).await?;
    if passed.is_none() {
        bus::request_name(&connection).await?;
    }

    // The calls so far wait until the keyring is there.
    let socket = async {
        if options.ephemeral {
            control.set_keyring(MemoryKeyring::new()).await;
            std::future::pending().await
        } else if let Some(socket) = passed {
            serve_unit(&connection, control.clone(), socket).await
        } else {
            serve_store(control.clone()).await
        }
    };

    // The end of the bus also ends a task, so the order names the right reason.
    let result = tokio::select! {
        biased;
        _ = terminate.recv() => {
            log_signal();

            Ok(())
        }
        _ = interrupt.recv() => {
            log_signal();

            Ok(())
        }
        () = connection.closed() => Err(Failure::Fault("the bus ended".to_owned())),
        () = tasks.ended() => Err(Failure::Fault("a task of the service ended".to_owned())),
        result = socket => result,
    };
    control.close().await;

    result
}

/// Hold the store and the control socket, give the keyring to its task, and serve the socket.
///
/// No file of the store is read before both locks.
async fn serve_store(control: Control) -> Result<(), Failure> {
    let directory = data_directory()?;
    let store = hold(&directory)?;
    let socket = Socket::bind(&runtime_directory()?).await?;
    control.set_keyring(DurableKeyring::new(store)).await;
    socket.serve(control, directory).await;

    Err(Failure::Fault("the control socket ended".to_owned()))
}

/// Serve a passed socket from the start, and take the name and the store when they are free.
///
/// An exit would let systemd start the daemon again for each client that waits.
async fn serve_unit(
    connection: &Connection,
    control: Control,
    socket: Socket,
) -> Result<(), Failure> {
    let directory = data_directory()?;
    let start = async {
        let mut queue = Queue::join(connection).await?;
        while let Some(owner) = queue.owner().await? {
            control
                .set_keyring(WaitingKeyring::name_taken(&owner))
                .await;
            queue.changed().await?;
        }

        let store = loop {
            match hold(&directory) {
                Err(Failure::Held(_)) => {
                    control.set_keyring(WaitingKeyring::in_use()).await;
                    sleep(Duration::from_secs(1)).await;
                }
                result => break result?,
            }
        };
        control.set_keyring(DurableKeyring::new(store)).await;

        Ok(())
    };

    tokio::try_join!(start, async {
        socket.serve(control.clone(), directory.clone()).await;

        Err::<(), _>(Failure::Fault("the control socket ended".to_owned()))
    })
    .map(drop)
}

/// Make the directory of the store, and take its lock.
fn hold(directory: &Path) -> Result<Held, Failure> {
    cifra_store::make_directory(directory)?;

    Store::open(directory)?.hold().map_err(|error| match error {
        Error::InUse => Failure::Held(directory.to_owned()),
        error => error.into(),
    })
}

fn data_directory() -> Result<PathBuf, Failure> {
    cifra_control::data_directory().ok_or_else(|| unset("XDG_DATA_HOME"))
}

fn runtime_directory() -> Result<PathBuf, Failure> {
    cifra_control::socket_directory().ok_or_else(|| unset("XDG_RUNTIME_DIR"))
}

fn unset(name: &str) -> Failure {
    Failure::Fault(format!("{name} is not set to an absolute path"))
}
