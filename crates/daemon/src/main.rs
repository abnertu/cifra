//! `cifrad` provides `org.freedesktop.secrets` to a desktop session.

#![forbid(unsafe_code)]

mod bus;

use std::panic;
use std::process::ExitCode;

use cifra_service::MemoryKeyring;
use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};

/// Provide the Secret Service API to the programs of a session.
///
/// Exit status: 0 after a signal, 1 after a fault, 2 for a wrong option, 3 when another program
/// owns org.freedesktop.secrets, 4 when the bus belongs to a login session.
#[derive(Parser)]
#[command(version)]
struct Options {
    /// Keep the secrets in memory only, and lose them at the end. No other mode exists yet.
    #[arg(long, required = true)]
    ephemeral: bool,
}

/// The reason why the daemon ends by itself.
enum Failure {
    /// The bus can belong to a login session, which holds real secrets.
    LoginBus,
    /// Another provider owns the name.
    NameTaken { owner: String, process: u32 },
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
        };
        eprintln!("cifrad: {line}");

        ExitCode::from(status)
    }
}

fn main() -> ExitCode {
    let Options { ephemeral: _ } = Options::parse();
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
        Ok(runtime) => runtime.block_on(run()),
        Err(error) => Err(error.into()),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.report(),
    }
}

/// Serve until a signal arrives or the bus ends.
async fn run() -> Result<(), Failure> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let connection = bus::connect().await?;
    let (mut tasks, control) = cifra_service::serve(&connection).await?;
    bus::request_name(&connection).await?;
    control.start(MemoryKeyring::new());

    // The end of the bus also ends a task, so the order names the right reason.
    tokio::select! {
        biased;
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
        () = connection.closed() => Err(Failure::Fault("the bus ended".to_owned())),
        () = tasks.ended() => Err(Failure::Fault("a task of the service ended".to_owned())),
    }
}
