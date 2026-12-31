//! The helper that `pam_exec` starts with the password of the login. `docs/control-socket.md`
//! holds its rules.
//!
//! No fault here may stop a login: the program ends after a fixed time, and PAM ignores its exit
//! status.

use std::env;
use std::mem::forget;
use std::path::PathBuf;
use std::process::exit;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use cifra_control::Kind;
use cifra_crypto::Guarded;
use rustix::io::{Errno, read};
use rustix::process::getuid;
use rustix::stdio::stdin;

use crate::control::{Reply, busy, not_running, request};
use crate::{Failure, announce};

/// The time for the whole program, from its start to its end.
const LIMIT: Duration = Duration::from_secs(20);
/// The time between two requests while the daemon computes another hash.
const PAUSE: Duration = Duration::from_millis(100);
/// `pam_exec` gives at most 511 bytes.
const LONGEST: usize = cifra_control::LONGEST_PASSWORD as usize;

/// Only one of the two threads prints the result.
static RESULT: Mutex<()> = Mutex::new(());

/// Open the keyring with the password of the login. This prints nothing.
pub fn unlock() -> Result<(), Failure> {
    require("auth")?;
    limit(|| {});
    if getuid().is_root() {
        return Err(Failure::Silent(1));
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

    limit(|| complain("the daemon gave no answer in time"));

    let result = send(Kind::AddPassword);
    // The program ends now, so the limit must not print a line of its own.
    forget(RESULT.lock());

    result.map_err(|failure| {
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
fn limit(at_end: impl FnOnce() + Send + 'static) {
    thread::spawn(|| {
        thread::sleep(LIMIT);
        // A result on its way out ends the program by itself.
        let _result = RESULT.lock();
        at_end();
        exit(1);
    });
}

/// Send the password from standard input, and wait while the daemon is busy.
fn send(kind: Kind) -> Result<(), Failure> {
    let end = Instant::now() + LIMIT;
    let password = read_all()?;
    let directory = cifra_control::socket_directory()
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}/cifra", getuid().as_raw())));
    loop {
        match request(&directory, kind, &[&password]) {
            Ok(Some(Reply::Busy)) if Instant::now() < end => thread::sleep(PAUSE),
            Ok(Some(Reply::Busy)) => return Err(busy()),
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
