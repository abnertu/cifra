//! `cifra` makes a store, fills it from an old keyring, checks it, changes its password, brings back an older generation, and
//! opens the keyring of the daemon.

#![forbid(unsafe_code)]

mod control;
mod export;
mod import;
mod items;
mod pam;
mod password;
mod recover;
mod swap;
mod target;

use std::io::{self, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use cifra_crypto::{Cost, Guarded, memory_locked};
use cifra_store::{Error, Held, Reason, Report, Store, Unlocked};
use clap::{Args, Parser, Subcommand};
use rustix::io::Errno;
use rustix::process::{getegid, geteuid, getgid, getuid};
use rustix::thread::{set_thread_res_gid, set_thread_res_uid};

use crate::password::Passwords;

/// Make a store for secrets, check it, change its password, and open the keyring of the daemon.
///
/// Use synthetic secrets only. No part of the code has an independent audit.
///
/// The store is the directory `cifra` in `$XDG_DATA_HOME`, or in `~/.local/share` without
/// that variable. Each password is one line of standard input. A terminal does not show it.
///
/// Exit status: 0 after success, 1 after a fault, 2 for a wrong option, 4 when this build
/// refuses the keyring file or the bus of a user, 5 for a wrong password,
/// 6 when a file of the store is refused, `keys.copy` is not the same as `keys`, or `status`
/// has a line that needs a person, or `import` finds an item that it cannot carry or that
/// differs, 8 when the daemon gave no answer in time.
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
    /// The data directory must be absent or empty. It can also hold what a creation left that
    /// stopped before its key file.
    Init(Kdf),
    /// Make a store with the items of a keyring file of gnome-keyring.
    ///
    /// The password of the file becomes that of the store. Nothing writes to the file. The data
    /// directory must be absent or empty, and a daemon must not run on it.
    ///
    /// The store gets each item with its label, attributes, secret and both times, or no store is
    /// made. A record that this program does not know stops the import. Access lists and a lock
    /// timeout stay behind, and the output counts them.
    ///
    /// The output holds no label, no attribute and no secret. At the end, the command compares the
    /// file with the store, as `--verify` does.
    Import {
        /// The keyring file, such as a copy of `login.keyring`.
        file: PathBuf,
        /// Check the file and print the counts, without a store.
        #[arg(long, conflicts_with_all = ["kdf_memory", "kdf_passes"])]
        dry_run: bool,
        /// Compare the file with the store that an import made, and change nothing.
        ///
        /// Exits with 6 when an item is different or missing, and prints its IDs. A daemon that
        /// runs must serve the same store, open and with the same items.
        #[arg(long, conflicts_with_all = ["dry_run", "kdf_memory", "kdf_passes"])]
        verify: bool,
        #[command(flatten)]
        kdf: Kdf,
    },
    /// Write the items of the store into another keyring, and delete nothing there.
    ///
    /// The target must be gnome-keyring, with its keyring `login` open and as the default one. This
    /// command only reads the store. It needs no daemon of Cifra, and it takes no lock.
    ///
    /// An item of the target with equal attributes gets the secret and the label of the store when
    /// those are newer. The target keeps its own secret when that one is newer, and each item that
    /// the store does not have. A stopped command can run again.
    ///
    /// The output holds no label, no attribute and no secret. It shows the item IDs of each secret
    /// that is newer in the target.
    Export {
        /// Write to the program that owns org.freedesktop.secrets.
        #[arg(long, required = true)]
        to_service: bool,
    },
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
    ///
    /// The daemon must not run, because it holds the store. For a keyring that follows the login,
    /// use `passwd`.
    ChangePassword(Kdf),
    /// Let the password of the login open the keyring too. `passwd` runs this through PAM.
    AddPassword {
        /// Read the password that `pam_exec` gives, and print one line when the keyring does not
        /// take it.
        #[arg(long, required = true)]
        pam: bool,
    },
    /// Open the keyring when the password of the login changed without it.
    ///
    /// The first line of the input is the last password that opened the keyring, the second line
    /// the password of the login. Both open the store until the next unlock of the screen. So a
    /// mistyped password costs nothing, and the command can run again.
    ///
    /// If nobody knows the old password, move the directory of the store to another place, restart
    /// the daemon, and unlock the screen. This makes an empty store. The old one opens again when
    /// its password comes back.
    RepairPassword,
    /// Bring back an older generation of a collection. Without a file, list what is there.
    ///
    /// The list has the current file of each collection and its history. Each line shows the
    /// generation, the number of items and the time of the last change, or why the file is
    /// refused. The output holds no label, no attribute and no secret.
    ///
    /// The current file keeps its bytes. A whole one becomes a snapshot, so a `recover` of that
    /// snapshot goes back. A broken one becomes `<name>.collection.refused.<n>`, and nothing
    /// removes it.
    ///
    /// The daemon must not run, because it holds the store.
    Recover {
        /// The file to bring back, such as `login.collection.prev`.
        file: Option<String>,
    },
    /// Open the keyring of the daemon with a password.
    ///
    /// An unlock of an open keyring checks the password. Without `--pam`, it changes no file.
    Unlock {
        /// Read the password of the login that `pam_exec` gives, and print nothing.
        ///
        /// This makes the store when there is none. A password that opens the store stays as the
        /// only one. An open keyring takes one that it does not know, and the next unlock removes
        /// the others.
        #[arg(long)]
        pam: bool,
    },
    /// Lock the keyring of the daemon. It then holds no key and no secret of the store.
    Lock,
    /// Print the state of the daemon and of its store.
    ///
    /// The last line counts the lines that need a person. The output holds no label, no attribute
    /// and no secret. Without a daemon, it prints the state of each file and exits with 1.
    Status,
}

impl Command {
    /// Whether this process opens secrets or computes the hash of a password. Neither fits in
    /// locked memory. For each other command, the daemon does both.
    fn holds_secrets(&self) -> bool {
        match self {
            Self::Init(_)
            | Self::Import { .. }
            | Self::Export { .. }
            | Self::ChangePassword(_)
            | Self::Recover { .. } => true,
            Self::Verify { no_password, .. } => !no_password,
            Self::AddPassword { .. }
            | Self::RepairPassword
            | Self::Unlock { .. }
            | Self::Lock
            | Self::Status => false,
        }
    }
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

/// The exit status when the guard of this build refuses, as that of `cifrad`.
const GUARDED: u8 = 4;
/// The exit status when the daemon gave no answer in time. It can still finish the request.
const NO_ANSWER: u8 = 8;

/// Why the command ends without success.
enum Failure {
    /// The store refused.
    Store(Error),
    /// The output names each file that needs attention.
    Reported,
    /// Nobody needs a further line. This is the exit status.
    Silent(u8),
    /// The daemon refused, with this exit status and reason.
    Refused(u8, String),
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

    /// The reason without the name of the program.
    fn reason(&self) -> &str {
        match self {
            Self::Refused(_, line) | Self::Other(line) => line,
            _ => "a fault",
        }
    }

    /// The same exit status without a line.
    fn silent(self) -> Self {
        Self::Silent(match self {
            Self::Refused(status, _) => status,
            _ => 1,
        })
    }

    /// Print the reason in one line, and choose the exit status.
    fn report(self) -> ExitCode {
        let (status, line) = match self {
            Self::Reported => return ExitCode::from(6),
            Self::Silent(status) => return ExitCode::from(status),
            Self::Refused(status, line) => (status, line),
            Self::Other(line) => (1, line),
            Self::Store(error) => {
                let status = match &error {
                    Error::Refused {
                        reason: Reason::Password,
                        ..
                    } => 5,
                    Error::Refused { .. }
                    | Error::Missing { .. }
                    | Error::NoKeyFile
                    | Error::KeysUnreadable
                    | Error::KeysRefused(_) => 6,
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
    // `passwd` starts the helper with the rights of root, and no thread runs yet.
    if let Err(error) = drop_rights() {
        return Failure::Other(format!("cannot drop the rights of root: {error}")).report();
    }

    // This comes before each other act, because a password can be in memory after it.
    if let Err(error) = cifra_control::process::hide_memory() {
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

    let command = Options::parse().command;
    let is_helper = matches!(
        command,
        Command::Unlock { pam: true } | Command::AddPassword { .. }
    );
    if command.holds_secrets() && swap::is_usable(Path::new("/")) {
        complain(
            "warning: secrets and keys in the memory of this command can reach swap. To prevent \
             that, start it with `systemd-run --user --scope -p MemorySwapMax=0`",
        );
    }

    let result = cifra_crypto::init()
        .map_err(Failure::from)
        .and_then(|()| run(command));
    if !memory_locked() && !is_helper {
        complain(
            "warning: the memory lock limit is too low, so a key can reach swap (see `ulimit -l`)",
        );
    }

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.report(),
    }
}

/// Take the real user and the real group for each ID of the process.
fn drop_rights() -> Result<(), Errno> {
    let (user, group) = (getuid(), getgid());
    set_thread_res_gid(group, group, group)?;
    set_thread_res_uid(user, user, user)?;
    if geteuid() == user && getegid() == group {
        Ok(())
    } else {
        Err(Errno::PERM)
    }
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
    // PAM gives the helper no home directory.
    let directory = data_directory();
    match command {
        Command::Unlock { pam: true } => pam::unlock(),
        Command::Unlock { pam: false } => control::unlock(),
        Command::AddPassword { .. } => pam::add_password(),
        Command::RepairPassword => control::repair_password(),
        Command::Lock => control::lock(),
        Command::Status => control::status(),
        Command::Init(kdf) => {
            let cost = kdf.cost()?;
            let password = Passwords::open()?.read_new("Password of the new store")?;
            let directory = directory?;
            Held::create(&directory, &password, cost, now()?)?;

            announce(&format!(
                "created {}: keys (1 slot, Argon2id {} MiB, {} passes), login.collection",
                directory.display(),
                cost.mib(),
                cost.passes()
            ));

            Ok(())
        }
        Command::Import {
            file, verify: true, ..
        } => import::verify(&file),
        Command::Import {
            file,
            dry_run: true,
            ..
        } => import::dry_run(&file),
        Command::Import { file, kdf, .. } => import::import(&file, kdf.cost()?),
        Command::Export { .. } => export::export(),
        Command::Verify {
            no_password,
            repair,
        } => verify(Store::open(&directory?)?, no_password, repair),
        Command::Recover { file } => {
            let store = Store::open(&directory?)?.hold()?;
            let unlocked = unlock(&store, &read_password()?)?;
            match file {
                Some(file) => recover::restore(&store, &unlocked, &file, now()?),
                None => recover::list(&store, &unlocked),
            }
        }
        Command::ChangePassword(kdf) => {
            let cost = kdf.cost()?;
            // The lock comes first, so that nobody types passwords for a store in use.
            let store = Store::open(&directory?)?.hold()?;
            let passwords = Passwords::open()?;
            let old = passwords.read("Old password")?;
            let new = passwords.read_new("New password")?;
            drop(passwords);
            let keys = store.change_password(&old, &new, cost)?;

            announce(&format!("changed the password: {}", keys.describe("keys")));

            Ok(())
        }
    }
}

fn now() -> Result<u64, Failure> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| Failure::Other("the clock is before 1970".to_owned()))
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
    for report in reports {
        lines.extend([&report.file, ": ", &report.describe(good), "\n"]);
    }

    print(&lines)?;

    if reports.iter().all(|report| report.state.is_good()) {
        Ok(())
    } else {
        Err(Failure::Reported)
    }
}

fn print(text: &str) -> Result<(), Failure> {
    io::stdout()
        .write_all(text.as_bytes())
        .map_err(|error| Failure::Other(format!("cannot write the output: {error}")))
}

fn data_directory() -> Result<PathBuf, Failure> {
    cifra_control::data_directory()
        .ok_or_else(|| Failure::Other("neither XDG_DATA_HOME nor HOME is set".to_owned()))
}
