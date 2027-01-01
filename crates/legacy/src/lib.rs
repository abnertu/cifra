//! The keyring file of gnome-keyring. `docs/gnome-keyring-file.md` defines each byte of it.
//!
//! The crate reads bytes that the caller gives. It opens no file, prints nothing and writes no
//! such file. It is stricter than gnome-keyring: a record that it does not know is an error, so an
//! import never leaves out something in silence.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod error;
mod file;
mod item;
mod reader;

pub use error::{Error, Unknown};
pub use file::{LARGEST, MOST_ITERATIONS, Sealed};
pub use item::{Head, Item, Kind, items};
