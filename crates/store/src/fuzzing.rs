//! The decoders of an opened part, for the fuzz targets and the tests of the limits.
//!
//! No caller of the store needs them, because `Collection` opens and decodes in one call.

use crate::{Meta, Reason, Secret};

/// Decode the label and the attributes of an item.
///
/// # Errors
///
/// `Reason::Sealed`.
pub fn decode_meta(plain: &[u8]) -> Result<Meta, Reason> {
    Meta::decode(plain)
}

/// Decode the content type and the value of an item.
///
/// # Errors
///
/// `Reason::Sealed`.
pub fn decode_secret(plain: &[u8]) -> Result<Secret, Reason> {
    Secret::decode(plain)
}
