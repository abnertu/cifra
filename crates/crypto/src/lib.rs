//! The type that holds a secret in memory.

use std::fmt;

use zeroize::Zeroizing;

/// The bytes of a secret, which the memory loses when the value goes.
///
/// It has no `Display`, no `Clone` and a redacted `Debug`, so no format string
/// can print it and each copy is a visible call.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Take the ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes themselves. Give them only to a cipher or to the client that asked.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_secret() {
        let secret = SecretBytes::new(b"synthetic".to_vec());

        assert_eq!(format!("{secret:?} {secret:#?}"), "[redacted] [redacted]");
    }
}
