//! A reader of fields that never passes the end of its bytes.

use crate::{Error, Unknown};

/// The length that stands for no string.
const NO_STRING: u32 = u32::MAX;

/// The bytes that are left. Each integer is big-endian.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (field, rest) = self.0.split_at_checked(length).ok_or(Error::Damaged)?;
        self.0 = rest;

        Ok(field)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (field, rest) = self.0.split_first_chunk().ok_or(Error::Damaged)?;
        self.0 = rest;

        Ok(*field)
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_be_bytes)
    }

    /// The number of the records that follow, each of them with `least` bytes or more.
    ///
    /// A caller may trust it as far as the bytes go. A number alone must reserve no memory.
    pub fn count(&mut self, least: usize) -> Result<usize, Error> {
        let count = usize::try_from(self.u32()?).map_err(|_| Error::Damaged)?;
        let is_possible = count
            .checked_mul(least)
            .is_some_and(|bytes| bytes <= self.0.len());

        is_possible.then_some(count).ok_or(Error::Damaged)
    }

    /// Some bytes, or `None` for no string.
    pub fn bytes(&mut self) -> Result<Option<&'a [u8]>, Error> {
        let length = self.u32()?;
        if length == NO_STRING {
            return Ok(None);
        }

        self.take(usize::try_from(length).map_err(|_| Error::Damaged)?)
            .map(Some)
    }

    /// A text without the byte 0, or `None` for no string.
    pub fn text(&mut self) -> Result<Option<&'a str>, Error> {
        self.bytes()?
            .map(|bytes| match str::from_utf8(bytes) {
                Ok(text) if !text.contains('\0') => Ok(text),
                _ => Err(Error::Damaged),
            })
            .transpose()
    }

    /// Fields that each writer fills with 0.
    pub fn reserved(&mut self, count: usize, unknown: &mut Unknown) -> Result<(), Error> {
        for _ in 0..count {
            unknown.note(self.u32()? != 0, "reserved fields");
        }

        Ok(())
    }

    /// A field that each writer fills with no string.
    pub fn reserved_string(&mut self, unknown: &mut Unknown) -> Result<(), Error> {
        unknown.note(self.text()?.is_some(), "reserved fields");

        Ok(())
    }
}
