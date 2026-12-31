//! The files of the store. `docs/format.md` defines each byte of them.
//!
//! A reader refuses a file with one [`Reason`]. A writer reads its own bytes with that reader
//! before it gives them out, so it never writes a file that the reader refuses.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod collection_file;
mod cursor;
mod envelope;
#[doc(hidden)]
pub mod fuzzing;
mod key_file;
pub mod limits;
mod parts;
mod refusal;

pub use collection_file::{Collection, CollectionFile, ItemInfo};
pub use key_file::KeyFile;
pub use parts::{Meta, Secret};
pub use refusal::{Failure, Reason};
