//! The two session algorithms of the Secret Service API, chapter 7.
//!
//! `plain` sends a secret as it is. The Diffie-Hellman algorithm hides a secret
//! from a passive capture of the bus. It has no authentication, so it does not
//! stop a program that controls the bus.

#![forbid(unsafe_code)]

mod group;

use aes::Aes128;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cifra_crypto::SecretBytes;
use zeroize::Zeroizing;

use crate::group::Private;

/// The name of the algorithm without encryption.
pub const PLAIN: &str = "plain";

/// The name of the Diffie-Hellman algorithm.
pub const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

const BLOCK: usize = 16;

/// A fault of a transfer.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The other side sent a public key or a secret that the algorithm does not accept.
    ///
    /// One error covers each fault, with no detail. It still shows a wrong padding, so
    /// whoever may call `open` can decrypt a captured secret by trial. Let only the client
    /// of the session do that, because it has the key.
    Invalid,
    /// The system gave no random bytes.
    NoRandom,
}

/// A secret in the form that crosses the bus. It has no `Debug`, because `plain` hides nothing.
pub struct Sealed {
    /// The parameters of the algorithm for this secret, such as the IV.
    pub parameters: Vec<u8>,
    /// The secret, encrypted unless the algorithm is `plain`.
    pub value: Zeroizing<Vec<u8>>,
}

/// The algorithm and the key of one session.
pub enum Transport {
    /// The algorithm `plain`.
    Plain,
    /// The Diffie-Hellman algorithm.
    Dh(SessionKey),
}

/// The AES key of a session.
pub struct SessionKey(Zeroizing<[u8; BLOCK]>);

/// The key pair of a client that waits for the public key of the service.
pub struct Offer(Private);

impl Offer {
    /// Make the key pair. Returns the public key for `OpenSession` too.
    ///
    /// # Errors
    ///
    /// `Error::NoRandom`.
    pub fn make() -> Result<(Self, Vec<u8>), Error> {
        let (private, public) = Private::make()?;

        Ok((Self(private), public))
    }

    /// Agree on a key with the service.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a public key that gives a predictable shared secret.
    pub fn accept(self, service_public: &[u8]) -> Result<Transport, Error> {
        Ok(Transport::Dh(SessionKey(self.0.agree(service_public)?)))
    }
}

impl Transport {
    /// Agree on a key with a client. Returns the public key of the service too.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a public key that gives a predictable shared secret,
    /// and `Error::NoRandom`.
    pub fn agree(client_public: &[u8]) -> Result<(Self, Vec<u8>), Error> {
        let (private, public) = Private::make()?;

        Ok((Self::Dh(SessionKey(private.agree(client_public)?)), public))
    }

    /// Encode a secret for the other side.
    ///
    /// # Errors
    ///
    /// `Error::NoRandom`.
    pub fn seal(&self, secret: &SecretBytes) -> Result<Sealed, Error> {
        let Self::Dh(SessionKey(key)) = self else {
            return Ok(Sealed {
                parameters: Vec::new(),
                value: Zeroizing::new(secret.expose().to_vec()),
            });
        };

        let mut iv = [0; BLOCK];
        getrandom::fill(&mut iv).map_err(|_| Error::NoRandom)?;
        let value = cbc::Encryptor::<Aes128>::new((&**key).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(secret.expose());

        Ok(Sealed {
            parameters: iv.to_vec(),
            value: Zeroizing::new(value),
        })
    }

    /// Decode a secret of the other side.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for parameters or a value that the algorithm does not make.
    pub fn open(&self, parameters: &[u8], value: Vec<u8>) -> Result<SecretBytes, Error> {
        // A fault then leaves no secret in freed memory. The cipher works in this buffer too.
        let mut buffer = Zeroizing::new(value);
        let Self::Dh(SessionKey(key)) = self else {
            return if parameters.is_empty() {
                Ok(SecretBytes::new(std::mem::take(&mut buffer)))
            } else {
                Err(Error::Invalid)
            };
        };

        let iv: &[u8; BLOCK] = parameters.try_into().map_err(|_| Error::Invalid)?;
        let length = cbc::Decryptor::<Aes128>::new((&**key).into(), iv.into())
            .decrypt_padded::<Pkcs7>(&mut buffer)
            .map_err(|_| Error::Invalid)?
            .len();
        buffer.truncate(length);

        Ok(SecretBytes::new(std::mem::take(&mut buffer)))
    }
}
