//! Read a password from standard input.

use std::io::{self, Write};

use operculum_crypto::{Fault, Guarded};
use operculum_store::limits;
use rustix::io::{Errno, read};
use rustix::stdio::stdin;
use rustix::termios::{LocalModes, OptionalActions, Termios, isatty, tcgetattr, tcsetattr};

use crate::Failure;

impl From<Fault> for Failure {
    fn from(fault: Fault) -> Self {
        Self::Other(fault.to_string())
    }
}

/// Standard input as a source of passwords, one on each line.
///
/// A terminal shows no typed character while the value lives.
pub struct Passwords {
    /// The settings to put back, when standard input is a terminal.
    terminal: Option<Termios>,
}

impl Passwords {
    pub fn open() -> Result<Self, Failure> {
        if !isatty(stdin()) {
            return Ok(Self { terminal: None });
        }

        let settings = tcgetattr(stdin()).map_err(Failure::reading)?;
        let mut silent = settings.clone();
        silent.local_modes.remove(LocalModes::ECHO);
        // This drops what the user typed while the terminal still showed it.
        tcsetattr(stdin(), OptionalActions::Flush, &silent).map_err(Failure::reading)?;

        Ok(Self {
            terminal: Some(settings),
        })
    }

    /// Read a password that exists already.
    pub fn read(&self, prompt: &str) -> Result<Guarded, Failure> {
        if self.terminal.is_none() {
            return read_line();
        }

        show(&format!("{prompt}: "))?;
        let password = read_line();
        // The terminal did not show the end of the line either.
        show("\n")?;

        password
    }

    /// Read a new password. A terminal asks for it two times, because nobody sees a typing
    /// error.
    pub fn read_new(&self, prompt: &str) -> Result<Guarded, Failure> {
        let password = self.read(prompt)?;
        if self.terminal.is_some() && !self.read("Repeat it")?.same_as(&password) {
            return Err(Failure::Other("the two passwords differ".to_owned()));
        }

        Ok(password)
    }
}

impl Drop for Passwords {
    fn drop(&mut self) {
        if let Some(settings) = &self.terminal {
            // Nothing is left to do when the terminal is gone.
            let _ = tcsetattr(stdin(), OptionalActions::Now, settings);
        }
    }
}

fn show(text: &str) -> Result<(), Failure> {
    let mut output = io::stderr();
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|error| Failure::Other(format!("cannot ask for the password: {error}")))
}

/// Read one line straight into guarded memory.
///
/// `std::io::stdin` is no choice here. It keeps what it read in a buffer that nobody wipes, and
/// that buffer can hold the next password too.
fn read_line() -> Result<Guarded, Failure> {
    // One byte more than the limit has place for the end of the longest line.
    let password = Guarded::fill(limits::PASSWORD.saturating_add(1), |line| {
        for place in 0..line.len() {
            let Some(rest) = line.get_mut(place..=place) else {
                break;
            };
            let count = loop {
                match read(stdin(), &mut *rest) {
                    Err(Errno::INTR) => {}
                    result => break result.map_err(Failure::reading)?,
                }
            };
            if count == 0 || *rest == *b"\n" {
                return Ok(place);
            }
        }

        Err(Failure::Other(
            "a password has at most 1024 bytes".to_owned(),
        ))
    })?;
    if password.is_empty() {
        return Err(Failure::Other("the password is empty".to_owned()));
    }

    Ok(password)
}
