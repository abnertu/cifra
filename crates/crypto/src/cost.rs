//! The cost of a password hash.

use crate::Fault;

/// The passes and the memory of Argon2id for one key slot.
///
/// The type holds only a cost inside the limits of the store format. A changed file can then
/// neither make a guess cheap nor exhaust the memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    passes: u32,
    mib: u32,
}

impl Cost {
    /// The cost of a new key slot: 3 passes over 256 MiB.
    pub const DEFAULT: Self = Self {
        passes: 3,
        mib: 256,
    };
    /// The lowest cost: 3 passes over 64 MiB, as the second option of RFC 9106.
    pub const FLOOR: Self = Self { passes: 3, mib: 64 };
    /// The highest cost: 10 passes over 1024 MiB.
    pub const CEILING: Self = Self {
        passes: 10,
        mib: 1024,
    };

    /// Accept a cost inside the limits.
    ///
    /// # Errors
    ///
    /// `Fault::Cost` when a number is below [`Cost::FLOOR`] or above [`Cost::CEILING`].
    pub fn new(passes: u32, mib: u32) -> Result<Self, Fault> {
        let inside = (Self::FLOOR.passes..=Self::CEILING.passes).contains(&passes)
            && (Self::FLOOR.mib..=Self::CEILING.mib).contains(&mib);

        inside.then_some(Self { passes, mib }).ok_or(Fault::Cost)
    }

    /// The passes over the memory.
    #[must_use]
    pub fn passes(self) -> u32 {
        self.passes
    }

    /// The memory in MiB.
    #[must_use]
    pub fn mib(self) -> u32 {
        self.mib
    }
}
