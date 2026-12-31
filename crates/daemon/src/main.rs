//! `cifrad` provides `org.freedesktop.secrets` to a desktop session.

#![forbid(unsafe_code)]

mod bus;
mod password;
mod socket;

use std::panic;
use std::path::PathBuf;
use std::process::ExitCode;

use cifra_service::{Control, DurableKeyring, MemoryKeyring};
use cifra_store::{Error, Store};
use clap::Parser;
use rustix::process::Signal;
use tokio::signal::unix::{SignalKind, signal};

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
}

/// The reason why the daemon ends by itself.
enum Failure {
    /// The bus can belong to a login session, which holds real secrets.
    LoginBus,
    /// Another provider owns the name.
    NameTaken { owner: String, process: u32 },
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
            Self::NameTaken { owner, process } => (
                3,
                format!("{owner} (process {process}) owns org.freedesktop.secrets already"),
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

/// Serve until a signal arrives or the bus ends.
async fn run(options: &Options) -> Result<(), Failure> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    // A write above the file size limit then gives an error, and does not end the daemon.
    let _too_large = signal(SignalKind::from_raw(Signal::XFSZ.as_raw()))?;
    let connection = bus::connect().await?;
    let (mut tasks, control) = cifra_service::serve(&connection).await?;
    bus::request_name(&connection).await?;
    // The calls so far wait until the keyring is there.
    let socket = async {
        if options.ephemeral {
            control.start(MemoryKeyring::new());
            std::future::pending().await
        } else {
            serve_store(control.clone()).await
        }
    };

    // The end of the bus also ends a task, so the order names the right reason.
    let result = tokio::select! {
        biased;
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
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
    let unset = |name: &str| Failure::Fault(format!("{name} is not set to an absolute path"));
    let directory = cifra_control::data_directory().ok_or_else(|| unset("XDG_DATA_HOME"))?;
    let runtime = cifra_control::socket_directory().ok_or_else(|| unset("XDG_RUNTIME_DIR"))?;
    cifra_store::make_directory(&directory)?;
    let store = Store::open(&directory)?
        .hold()
        .map_err(|error| match error {
            Error::InUse => Failure::Held(directory.clone()),
            error => error.into(),
        })?;
    let socket = Socket::bind(&runtime)?;
    control.start(DurableKeyring::new(store));
    socket.serve(control, directory).await;

    Err(Failure::Fault("the control socket ended".to_owned()))
}
