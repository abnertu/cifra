//! The helper that `pam_exec` starts with the password of the login. `docs/control-socket.md`
//! holds its rules.
//!
//! No fault here may stop a login: the program ends after a fixed time, and PAM ignores its exit
//! status.

use std::mem::forget;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::exit;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use std::{env, fs};

use cifra_control::Kind;
use cifra_control::accounts::{self, ACCOUNTS, Account};
use cifra_crypto::Guarded;
use rustix::io::{Errno, read};
use rustix::process::getuid;
use rustix::stdio::stdin;

use crate::control::{Reply, is_answering, not_running, request};
use crate::{Failure, NO_ANSWER, announce};

/// The time for the whole program, from its start to its end.
const LIMIT: Duration = Duration::from_secs(20);
/// The time between two requests while the daemon computes another hash.
const PAUSE: Duration = Duration::from_millis(100);
/// The limit of the daemon. `pam_exec` itself gives at most 511 bytes.
const LONGEST: usize = cifra_control::LONGEST_PASSWORD as usize;

/// Only one of the two threads prints the result.
static RESULT: Mutex<()> = Mutex::new(());

/// Open the keyring with the password of the login. This prints nothing.
pub fn unlock() -> Result<(), Failure> {
    require("auth")?;
    limit(|| {}).map_err(Failure::silent)?;
    match account().map_err(Failure::silent)? {
        Account::Own if !getuid().is_root() => {}
        Account::Another => return Ok(()),
        // `cifra status` names an unknown account.
        Account::Own | Account::Unknown => return Err(Failure::Silent(1)),
    }

    send(Kind::UnlockLogin).map_err(Failure::silent)
}

/// Let the new password of the login open the keyring too. This prints one line when it does not.
pub fn add_password() -> Result<(), Failure> {
    require("password")?;
    if getuid().is_root() {
        // The keyring of root has no daemon, and that of the user takes nothing from root.
        if env::var_os("PAM_USER").is_none_or(|user| user == "root") {
            return Ok(());
        }

        announce(
            "cifra: the keyring of this user keeps its old password. The user needs \
             `cifra repair-password` after the next login",
        );

        return Err(Failure::Silent(1));
    }

    let result = limit(|| complain("the daemon gave no answer in time"))
        .and_then(|()| account())
        .and_then(|account| match account {
            Account::Own => send(Kind::AddPassword).map(|()| account),
            Account::Another | Account::Unknown => Ok(account),
        });
    // The program ends now, so the limit must not print a line of its own.
    forget(RESULT.lock());

    if let Ok(Account::Unknown) = result {
        // An unlock of the screen cannot bring this keyring in step.
        announce(&format!(
            "cifra: the keyring keeps its old password, because {ACCOUNTS} has no line for this \
             user. It does not follow the login. Open it with `cifra unlock`"
        ));

        return Err(Failure::Silent(1));
    }

    result.map(drop).map_err(|failure| {
        complain(failure.reason());

        failure.silent()
    })
}

fn complain(reason: &str) {
    announce(&format!(
        "cifra: the keyring did not take the new password ({reason}). Lock and unlock the screen \
         now. If `cifra status` then shows `stale password`, run `cifra repair-password`"
    ));
}

/// Refuse another stage of PAM. A password that nobody checked would else count as that of the
/// login.
fn require(stage: &str) -> Result<(), Failure> {
    if env::var_os("PAM_TYPE").is_some_and(|found| found == stage) {
        Ok(())
    } else {
        Err(Failure::Refused(
            2,
            format!("`--pam` is for `pam_exec` in an `{stage}` line of PAM"),
        ))
    }
}

/// End the program after its time, also while it waits for its input.
fn limit(at_end: impl FnOnce() + Send + 'static) -> Result<(), Failure> {
    let wait = || {
        thread::sleep(LIMIT);
        // A result on its way out ends the program by itself.
        let _result = RESULT.lock();
        at_end();
        exit(NO_ANSWER.into());
    };

    // The user can be at the limit of its processes. Without this thread, a login could wait
    // without an end.
    thread::Builder::new()
        .spawn(wait)
        .map(drop)
        .map_err(|error| Failure::Other(format!("cannot start a thread: {error}")))
}

/// Whose password PAM checked. That of another account must not open the keyring of the caller.
fn account() -> Result<Account, Failure> {
    let Some(name) = env::var_os("PAM_USER") else {
        return Ok(Account::Own);
    };
    let accounts = fs::read(ACCOUNTS)
        .map_err(|error| Failure::Other(format!("cannot read {ACCOUNTS}: {error}")))?;

    Ok(accounts::account(
        &accounts,
        name.as_bytes(),
        getuid().as_raw(),
    ))
}

/// Send the password from standard input, and wait while the daemon is busy.
fn send(kind: Kind) -> Result<(), Failure> {
    let password = read_all()?;
    let directory = cifra_control::socket_directory()
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}/cifra", getuid().as_raw())));
    // While the daemon is down, the password would else wait in the queue of the socket. systemd
    // starts it again within 10 seconds, so the limit of the program also covers a crash.
    while !is_answering(&directory)? {
        thread::sleep(PAUSE);
    }

    loop {
        match request(&directory, kind, &[&password]) {
            // The limit of the program ends this.
            Ok(Some(Reply::Busy)) => thread::sleep(PAUSE),
            Ok(Some(Reply::Done(_))) => return Ok(()),
            Ok(None) => return Err(not_running()),
            Err(failure) => return Err(failure),
        }
    }
}

/// Read standard input to its end into guarded memory. `pam_exec` writes no end of the line.
fn read_all() -> Result<Guarded, Failure> {
    let password = Guarded::fill(LONGEST.saturating_add(1), |bytes| {
        let mut count = 0;
        while let Some(rest) = bytes.get_mut(count..).filter(|rest| !rest.is_empty()) {
            match read(stdin(), rest) {
                Ok(0) => return Ok(count),
                Ok(more) => count = more.saturating_add(count),
                Err(Errno::INTR) => {}
                Err(error) => return Err(Failure::reading(error)),
            }
        }

        Err(Failure::Other(
            "a password has at most 1024 bytes".to_owned(),
        ))
    })?;

    if password.is_empty() {
        Err(Failure::Other("no password arrived".to_owned()))
    } else {
        Ok(password)
    }
}
