//! The cryptography of the store, over libsodium, and the types that hold a secret in memory.
//!
//! libsodium does each computation for the files of the store. This crate gives it the lengths,
//! keeps the keys in guarded memory and keeps the kinds of keys apart. One more function opens the
//! keyring file of gnome-keyring. It is the only crate with `unsafe` code.

#![warn(clippy::arithmetic_side_effects)]

mod cost;
#[allow(unsafe_code)] // The guarded memory of libsodium has raw pointers.
mod guarded;
mod keys;
mod old;
mod secret;
#[allow(unsafe_code)] // The calls of libsodium.
mod sodium;
#[allow(unsafe_code)] // The declarations of libsodium.
mod sys;

use std::fmt;

pub use cost::Cost;
pub use guarded::{Guarded, memory_locked};
pub use keys::{Kek, MacKey, MasterKey, SealKey, Sealed};
pub use old::open_old_keyring;
pub use secret::SecretBytes;
pub use sodium::{init, random};

/// A failure of the library or of the system. It says nothing about a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// libsodium does not start, or its sizes are not those of this program.
    Library,
    /// The system does not give the memory.
    Resources,
    /// The cost of a password hash is outside its limits.
    Cost,
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Library => "libsodium does not start or has other sizes",
            Self::Resources => "resources: the system does not give the memory",
            Self::Cost => "the cost of the password hash is outside its limits",
        })
    }
}

impl std::error::Error for Fault {}

/// The checksum of a file. It finds a decayed file, and it stops no attacker.
#[must_use]
pub fn checksum(bytes: &[u8]) -> [u8; 32] {
    sodium::hash(&[], bytes)
}

/// The salted hash of an encoded attribute pair.
#[must_use]
pub fn index_hash(salt: &[u8; 16], pair: &[u8]) -> [u8; 32] {
    sodium::hash(salt, pair)
}
