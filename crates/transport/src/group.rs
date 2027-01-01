//! The key agreement in the Second Oakley Group (RFC 2409, section 6.2).

use crypto_bigint::modular::ConstMontyForm;
use crypto_bigint::{U1024, const_monty_params};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{BLOCK, Error};

/// The length of the prime in bytes.
const LENGTH: usize = 128;

const_monty_params!(
    Prime,
    U1024,
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
     020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
     4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    "The prime of the group."
);

type Element = ConstMontyForm<Prime, { U1024::LIMBS }>;

const GENERATOR: Element = Element::new(&U1024::from_u8(2));

/// The private key of one side.
pub struct Private(Zeroizing<U1024>);

impl Private {
    /// Make a key pair. Returns the public key too.
    pub fn make() -> Result<(Self, Vec<u8>), Error> {
        let mut random = Zeroizing::new([0; LENGTH]);
        getrandom::fill(&mut *random).map_err(|_| Error::NoRandom)?;
        let private = Zeroizing::new(U1024::from_be_slice(&*random));
        let public = GENERATOR.pow(&private).retrieve().to_be_bytes();

        Ok((Self(private), public.as_ref().to_vec()))
    }

    /// Derive the AES key from this key and the public key of the other side.
    pub fn agree(&self, public: &[u8]) -> Result<Zeroizing<[u8; BLOCK]>, Error> {
        let peer = parse_public(public)?;

        derive(&Zeroizing::new(peer.pow(&self.0).retrieve()))
    }
}

/// Read a big-endian public key of any length.
///
/// 0, 1 and `p - 1` give a shared secret that each reader of the bus can guess.
fn parse_public(bytes: &[u8]) -> Result<Element, Error> {
    let start = bytes.iter().position(|byte| *byte != 0);
    let digits = start.and_then(|start| bytes.get(start..)).unwrap_or(&[]);
    let mut padded = [0; LENGTH];
    let offset = LENGTH.checked_sub(digits.len()).ok_or(Error::Invalid)?;
    padded
        .get_mut(offset..)
        .ok_or(Error::Invalid)?
        .copy_from_slice(digits);
    let public = U1024::from_be_slice(&padded);
    let last = Element::MODULUS.as_ref().wrapping_sub(&U1024::ONE);
    if public <= U1024::ONE || public >= last {
        return Err(Error::Invalid);
    }

    Ok(Element::new(&public))
}

/// HKDF with no salt and an empty info, over the shared secret with its leading zero bytes.
fn derive(shared: &U1024) -> Result<Zeroizing<[u8; BLOCK]>, Error> {
    let input = Zeroizing::new(shared.to_be_bytes());
    let mut key = Zeroizing::new([0; BLOCK]);
    Hkdf::<Sha256>::new(None, input.as_ref())
        .expand(&[], &mut *key)
        .map_err(|_| Error::Invalid)?;

    Ok(key)
}
