//! `cifra` makes a store, checks it and changes its password.

#![forbid(unsafe_code)]

mod password;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, panic};

use cifra_crypto::{Cost, Guarded, memory_locked};
use cifra_store::{Error, FileState, Held, Reason, Report, Store, Unlocked};
use clap::{Args, Parser, Subcommand};
use rustix::io::Errno;
use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

use crate::password::Passwords;

/// Make a store for secrets, check it, and change its password.
///
/// Use synthetic secrets only. No part of the code has an independent audit.
///
/// The store is the directory `cifra` in `$XDG_DATA_HOME`, or in `~/.local/share` without
/// that variable. Each password is one line of standard input. A terminal does not show it.
///
/// Exit status: 0 after success, 1 after a fault, 2 for a wrong option, 5 for a wrong password,
/// 6 when a file of the store is refused or `keys.copy` is not the same as `keys`.
#[derive(Parser)]
#[command(version)]
struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a store with one password and the empty collection `login`.
    ///
    /// The data directory must be absent or empty.
    Init(Kdf),
    /// Open each file of the store, and print its state.
    ///
    /// The output holds no label, no attribute and no secret.
    Verify {
        /// Read no password, and run only the checks that need none.
        #[arg(long)]
        no_password: bool,
        /// Write the key file that opened over the other one, unless both are the same.
        ///
        /// This writes nothing while the system cannot read `keys`, because the error can pass
        /// and `keys.copy` can be older. To use `keys.copy`, move `keys` away first.
        #[arg(long, conflicts_with = "no_password")]
        repair: bool,
    },
    /// Replace a password. The first line of the input is the old one, the second line the new one.
    ///
    /// The collections stay as they are. An old copy of the key file still opens with the old
    /// password.
    ChangePassword(Kdf),
}

/// The cost of the password hash. A higher cost makes each guess and each unlock slower.
#[derive(Args)]
struct Kdf {
    /// The memory of the password hash.
    #[arg(
        long,
        value_name = "MiB",
        default_value_t = Cost::DEFAULT.mib(),
        value_parser = range(Cost::FLOOR.mib(), Cost::CEILING.mib()),
    )]
    kdf_memory: u32,
    /// The passes of the password hash over its memory.
    #[arg(
        long,
        value_name = "N",
        default_value_t = Cost::DEFAULT.passes(),
        value_parser = range(Cost::FLOOR.passes(), Cost::CEILING.passes()),
    )]
    kdf_passes: u32,
}

fn range(least: u32, most: u32) -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(i64::from(least)..=i64::from(most))
}

impl Kdf {
    fn cost(&self) -> Result<Cost, Failure> {
        Ok(Cost::new(self.kdf_passes, self.kdf_memory)?)
    }
}

/// Why the command ends without success.
enum Failure {
    /// The store refused.
    Store(Error),
    /// The output names each file that needs attention.
    Reported,
    /// A fault with its reason.
    Other(String),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

impl Failure {
    fn reading(error: Errno) -> Self {
        Self::Other(format!("cannot read the password: {error}"))
    }

    /// Print the reason in one line, and choose the exit status.
    fn report(self) -> ExitCode {
        let (status, line) = match self {
            Self::Reported => return ExitCode::from(6),
            Self::Other(line) => (1, line),
            Self::Store(error) => {
                let status = match &error {
                    Error::Refused {
                        reason: Reason::Password,
                        ..
                    } => 5,
                    Error::Refused { .. } | Error::NoKeyFile | Error::KeysUnreadable => 6,
                    _ => 1,
                };

                (status, error.to_string())
            }
        };
        complain(&line);

        ExitCode::from(status)
    }
}

fn main() -> ExitCode {
    // This comes before each other act, because a password can be in memory after it.
    if let Err(error) = keep_out_of_core_dumps() {
        return Failure::Other(format!("cannot turn off core dumps: {error}")).report();
    }

    // The message of a panic can hold a value, so the output gets only the place.
    panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        complain(&format!(
            "fault at {}",
            place.as_deref().unwrap_or("an unknown place")
        ));
    }));

    let result = cifra_crypto::init()
        .map_err(Failure::from)
        .and_then(|()| run(Options::parse().command));
    if !memory_locked() {
        complain(
            "warning: the memory lock limit is too low, so a key can reach swap (see `ulimit -l`)",
        );
    }

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.report(),
    }
}

fn keep_out_of_core_dumps() -> Result<(), Errno> {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)?;

    set_dumpable_behavior(DumpableBehavior::NotDumpable)
}

/// Print a line that holds no value of the store.
fn complain(line: &str) {
    // `eprintln` would panic when nobody reads the errors.
    let _ = writeln!(io::stderr(), "cifra: {line}");
}

/// Print what the command changed. The exit status stays 0 when nobody can read it, because a
/// caller would otherwise go on as if the store were the old one.
fn announce(change: &str) {
    if let Err(error) = io::stdout().write_all(format!("{change}\n").as_bytes()) {
        complain(&format!("{change}. Cannot write the output: {error}"));
    }
}

fn run(command: Command) -> Result<(), Failure> {
    let directory = data_directory()?;
    match command {
        Command::Init(kdf) => {
            let cost = kdf.cost()?;
            let password = Passwords::open()?.read_new("Password of the new store")?;
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Failure::Other("the clock is before 1970".to_owned()))?;
            Held::create(&directory, &password, cost, time.as_secs())?;

            announce(&format!(
                "created {}: keys (1 slot, Argon2id {} MiB, {} passes), login.collection",
                directory.display(),
                cost.mib(),
                cost.passes()
            ));

            Ok(())
        }
        Command::Verify {
            no_password,
            repair,
        } => verify(Store::open(&directory)?, no_password, repair),
        Command::ChangePassword(kdf) => {
            let cost = kdf.cost()?;
            // The lock comes first, so that nobody types passwords for a store in use.
            let store = Store::open(&directory)?.hold()?;
            let passwords = Passwords::open()?;
            let old = passwords.read("Old password")?;
            let new = passwords.read_new("New password")?;
            drop(passwords);
            let keys = store.change_password(&old, &new, cost)?;

            announce(&format!(
                "changed the password: keys{}",
                numbers(keys, "slots")
            ));

            Ok(())
        }
    }
}

fn verify(store: Store, no_password: bool, repair: bool) -> Result<(), Failure> {
    if no_password {
        return report(&store.check()?, "whole");
    }

    if !repair {
        let unlocked = unlock(&store, &read_password()?)?;

        return verify_all(&store, &unlocked);
    }

    let store = store.hold()?;
    let password = read_password()?;
    let mut unlocked = unlock(&store, &password)?;
    if let Some(file) = store.repair(&unlocked)? {
        announce(&format!("repaired {}", file.as_str()));
        // The state on the disk counts, and not the one that this process has in memory.
        unlocked = store.unlock(&password)?;
    }

    verify_all(&store, &unlocked)
}

fn read_password() -> Result<Guarded, Failure> {
    Passwords::open()?.read("Password")
}

/// Open the store, and print the state of each file when no key file is usable.
fn unlock(store: &Store, password: &Guarded) -> Result<Unlocked, Failure> {
    match store.unlock(password) {
        Ok(unlocked) => Ok(unlocked),
        Err(error) => Err(explain(store, error)?),
    }
}

fn verify_all(store: &Store, unlocked: &Unlocked) -> Result<(), Failure> {
    report(&store.check_all(unlocked)?, "ok")
}

/// Print the state of each file when no key file is usable. Another error stays as it is.
fn explain(store: &Store, error: Error) -> Result<Failure, Failure> {
    match error {
        Error::NoKeyFile => {}
        Error::Refused { reason, .. } if reason != Reason::Password => {}
        error => return Ok(error.into()),
    }

    report(&store.check()?, "whole")?;

    // A program wrote a good key file between the two reads.
    Ok(error.into())
}

/// Print one line for each file. Fails when one of them needs attention.
fn report(reports: &[Report], good: &str) -> Result<(), Failure> {
    let mut lines = String::new();
    for Report { file, state } in reports {
        let state = match state {
            FileState::Whole { .. } if file.ends_with(".collection") => {
                format!("{good}{}", numbers(*state, "items"))
            }
            FileState::Whole { .. } => format!("{good}{}", numbers(*state, "slots")),
            FileState::Same => "same".to_owned(),
            FileState::Differs => "differs".to_owned(),
            FileState::Missing => "missing".to_owned(),
            FileState::Refused(reason) => format!("refused ({reason})"),
        };
        lines.extend([file, ": ", &state, "\n"]);
    }

    print(&lines)?;

    if reports.iter().all(|report| report.state.is_good()) {
        Ok(())
    } else {
        Err(Failure::Reported)
    }
}

/// The generation and the count of a whole file, in brackets.
fn numbers(state: FileState, unit: &str) -> String {
    let FileState::Whole { generation, count } = state else {
        return String::new();
    };
    let unit = if count == 1 {
        unit.trim_end_matches('s')
    } else {
        unit
    };

    format!(" (generation {generation}, {count} {unit})")
}

fn print(text: &str) -> Result<(), Failure> {
    io::stdout()
        .write_all(text.as_bytes())
        .map_err(|error| Failure::Other(format!("cannot write the output: {error}")))
}

/// The directory of the store, as the XDG Base Directory Specification says.
fn data_directory() -> Result<PathBuf, Failure> {
    // The specification says to ignore a relative path.
    let absolute = |name: &str| {
        env::var_os(name)
            .map(|path: OsString| PathBuf::from(path))
            .filter(|path| path.is_absolute())
    };

    absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/share")))
        .map(|data| data.join("cifra"))
        .ok_or_else(|| Failure::Other("neither XDG_DATA_HOME nor HOME is set".to_owned()))
}
