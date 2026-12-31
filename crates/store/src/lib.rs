//! The files of the store. `docs/format.md` defines each byte of them.
//!
//! A reader refuses a file with one [`Reason`]. A writer reads its own bytes with that reader
//! before it gives them out, so it never writes a file that the reader refuses.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod cursor;
mod envelope;
mod key_file;
pub mod limits;
mod refusal;

pub use key_file::KeyFile;
pub use refusal::{Failure, Reason};
