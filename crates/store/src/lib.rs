//! The files of the store. `docs/format.md` defines each byte of them.
//!
//! A reader refuses a file with one [`Reason`]. A writer reads its own bytes with that reader
//! before it gives them out, so it never writes a file that the reader refuses.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod collection_file;
mod cursor;
mod envelope;
mod error;
#[doc(hidden)]
pub mod fuzzing;
mod history;
mod key_file;
pub mod limits;
mod parts;
mod place;
mod recover;
mod refusal;
mod slots;
mod store;
pub mod vfs;

pub use collection_file::{Change, Collection, CollectionFile, ItemInfo, LockedView};
pub use error::Error;
pub use key_file::KeyFile;
pub use parts::{Meta, Secret};
pub use place::Place;
pub use recover::{Recovered, Version};
pub use refusal::{Failure, Reason};
pub use slots::KeyChange;
pub use store::{
    Applied, FileState, Held, KeyFileName, NewStore, Report, Store, Unlocked, make_directory,
    numbers,
};
