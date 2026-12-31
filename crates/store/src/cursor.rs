//! A reader of fields that never passes the end of its bytes.

use crate::Reason;

/// The bytes that are left, and the reason when a field does not fit them.
pub struct Cursor<'a> {
    rest: &'a [u8],
    reason: Reason,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8], reason: Reason) -> Self {
        Self {
            rest: bytes,
            reason,
        }
    }

    /// The next `length` bytes.
    pub fn take(&mut self, length: usize) -> Result<&'a [u8], Reason> {
        let (field, rest) = self.rest.split_at_checked(length).ok_or(self.reason)?;
        self.rest = rest;

        Ok(field)
    }

    /// The next `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Reason> {
        let (field, rest) = self.rest.split_first_chunk().ok_or(self.reason)?;
        self.rest = rest;

        Ok(*field)
    }

    pub fn u8(&mut self) -> Result<u8, Reason> {
        self.array().map(u8::from_le_bytes)
    }

    pub fn u16(&mut self) -> Result<u16, Reason> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Result<u32, Reason> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, Reason> {
        self.array().map(u64::from_le_bytes)
    }

    /// Accept only the end of the bytes.
    pub fn end(&self) -> Result<(), Reason> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(self.reason)
        }
    }
}
