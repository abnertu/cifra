//! The limits of the store format. The reader and the writer share them.
//!
//! The limits of the cost of a password hash are in [`operculum_crypto::Cost`].

/// The longest password in bytes.
pub const PASSWORD: usize = 1024;
/// The most slots of a key file.
pub const SLOTS: usize = 8;
/// The size above which a file is no key file. It is the size with 255 slots.
pub const KEY_FILE: usize = 24_579;
/// The highest generation and the highest next item ID. The lowest one is 1.
pub const COUNTER: u64 = u64::MAX - 1;
