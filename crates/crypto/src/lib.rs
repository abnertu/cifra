//! The cryptography of the store, over libsodium, and the type that holds a secret in memory.
//!
//! libsodium does each computation. It is the only crate with `unsafe` code.

#![warn(clippy::arithmetic_side_effects)]

mod secret;
#[allow(unsafe_code)] // The calls of libsodium.
mod sodium;
#[allow(unsafe_code)] // The declarations of libsodium.
mod sys;

use std::fmt;

pub use secret::SecretBytes;
pub use sodium::{init, random};

/// A failure of the library. It says nothing about a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// libsodium does not start, or its sizes are not those of this program.
    Library,
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Library => "libsodium does not start or has other sizes",
        })
    }
}

impl std::error::Error for Fault {}

/// The checksum of a file. It finds a decayed file, and it stops no attacker.
#[must_use]
pub fn checksum(bytes: &[u8]) -> [u8; 32] {
    sodium::hash(&[], bytes)
}
