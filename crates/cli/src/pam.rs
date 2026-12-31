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
use cifra_crypto::Guarded;
use rustix::io::{Errno, read};
use rustix::process::getuid;
use rustix::stdio::stdin;

use crate::control::{Reply, not_running, request};
use crate::{Failure, announce};

/// The time for the whole program, from its start to its end.
const LIMIT: Duration = Duration::from_secs(20);
/// The time between two requests while the daemon computes another hash.
const PAUSE: Duration = Duration::from_millis(100);
/// The limit of the daemon. `pam_exec` itself gives at most 511 bytes.
const LONGEST: usize = cifra_control::LONGEST_PASSWORD as usize;

/// The accounts of this machine.
const ACCOUNTS: &str = "/etc/passwd";

/// Only one of the two threads prints the result.
static RESULT: Mutex<()> = Mutex::new(());

/// Open the keyring with the password of the login. This prints nothing.
pub fn unlock() -> Result<(), Failure> {
    require("auth")?;
    limit(|| {}).map_err(Failure::silent)?;
    if is_for_another().map_err(Failure::silent)? {
        return Ok(());
    }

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

    let result = limit(|| complain("the daemon gave no answer in time"))
        .and_then(|()| is_for_another())
        .and_then(|is_for_another| {
            if is_for_another {
                Ok(())
            } else {
                send(Kind::AddPassword)
            }
        });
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
fn limit(at_end: impl FnOnce() + Send + 'static) -> Result<(), Failure> {
    let wait = || {
        thread::sleep(LIMIT);
        // A result on its way out ends the program by itself.
        let _result = RESULT.lock();
        at_end();
        exit(1);
    };

    // The user can be at the limit of its processes. Without this thread, a login could wait
    // without an end.
    thread::Builder::new()
        .spawn(wait)
        .map(drop)
        .map_err(|error| Failure::Other(format!("cannot start a thread: {error}")))
}

/// Whether PAM checked the password of another account than that of the real user, such as in
/// `su`. That password must not open the keyring of the caller.
///
/// This refuses when `/etc/passwd` has neither the name nor the user ID, because then nothing
/// tells whether they belong together.
fn is_for_another() -> Result<bool, Failure> {
    let Some(name) = env::var_os("PAM_USER") else {
        return Ok(false);
    };
    let accounts = fs::read(ACCOUNTS)
        .map_err(|error| Failure::Other(format!("cannot read {ACCOUNTS}: {error}")))?;
    let user = getuid().as_raw().to_string();
    let mut is_known = false;
    for account in accounts.split(|byte| *byte == b'\n') {
        let mut fields = account.split(|byte| *byte == b':');
        let has_name = fields.next() == Some(name.as_bytes());
        let has_id = fields.nth(1) == Some(user.as_bytes());
        if has_name && has_id {
            return Ok(false);
        }

        is_known |= has_name || has_id;
    }

    if is_known {
        Ok(true)
    } else {
        Err(Failure::Other(format!(
            "{ACCOUNTS} does not have this user"
        )))
    }
}

/// Send the password from standard input, and wait while the daemon is busy.
fn send(kind: Kind) -> Result<(), Failure> {
    let password = read_all()?;
    let directory = cifra_control::socket_directory()
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}/cifra", getuid().as_raw())));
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
