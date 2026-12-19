//! FAEST-EM v3 signatures: key generation, signing and verification for the six parameter sets
//! FAEST-EM-128s, 128f, 192s, 192f, 256s and 256f, byte for byte as the specification (FAEST v3,
//! version 3.0) and its known answers.
//!
//! The one-way function is the Even-Mansour construction over Rijndael
//! ([`crate::gadgets::em`]): the secret key is $`k`$, the public key the input $`x`$ and
//! $`y = \mathrm{Rijndael}_x(k) \oplus k`$, all of $`\lambda`$ bits. Signing and verification are
//! FAEST's ([`super`]) with this one-way function, the parameters of FAEST-EM and leaf
//! commitments made by the PRG alone.
//!
//! ```
//! use voleith::faest::em::{self, ParameterSet};
//! use voleith::rand_core::UnwrapErr;
//! use voleith::L128;
//! # use voleith::rand_core::{TryCryptoRng, TryRng};
//! # struct Counter(u8);
//! # impl TryRng for Counter {
//! #     type Error = core::convert::Infallible;
//! #     fn try_next_u32(&mut self) -> Result<u32, Self::Error> { Ok(u32::from(self.next())) }
//! #     fn try_next_u64(&mut self) -> Result<u64, Self::Error> { Ok(u64::from(self.next())) }
//! #     fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
//! #         d.iter_mut().for_each(|b| *b = self.next());
//! #         Ok(())
//! #     }
//! # }
//! # impl Counter { fn next(&mut self) -> u8 { self.0 = self.0.wrapping_mul(31).wrapping_add(7); self.0 } }
//! # impl TryCryptoRng for Counter {}
//! # let mut rng = UnwrapErr(Counter(1));
//! // with rand: let mut rng = rand::rng();
//! let set = ParameterSet::<L128>::FAST; // FAEST-EM-128f
//! let (sk, pk) = em::keygen::<L128, _>(&mut rng);
//! let signature = em::sign(&set, &sk, b"message", &mut rng)?;
//! assert_eq!(signature.len(), set.signature_bytes());
//! em::verify(&set, &pk, b"message", &signature)?;
//! # Ok::<(), voleith::Error>(())
//! ```

use alloc::vec::Vec;
use core::marker::PhantomData;

use rand_core::CryptoRng;
use side_channel_toolkit::wipe::Secret;

#[cfg(feature = "masked")]
#[doc(hidden)]
pub use super::masked::{EmMaskedSecretKey as MaskedSecretKey, em_sign_masked as sign_masked};
use super::{Id, sign::sign_id, sign::verify_id};
use crate::{
    gadgets::em::{self, Layout},
    level::{L128, L192, L256, Level},
    proof::Error,
};

/// A parameter set of FAEST-EM v3 at the level `L`: [`ParameterSet::SMALL`] (FAEST-EM-λs,
/// shorter signatures) or [`ParameterSet::FAST`] (FAEST-EM-λf, faster ones). The keys of a level
/// serve both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSet<L: Level> {
    inner: super::ParameterSet<L>,
}

impl ParameterSet<L128> {
    /// FAEST-EM-128s: signatures of 3,466 bytes.
    pub const SMALL: Self = Self::of(Id::EmS128);
    /// FAEST-EM-128f: signatures of 4,170 bytes.
    pub const FAST: Self = Self::of(Id::EmF128);
}

impl ParameterSet<L192> {
    /// FAEST-EM-192s: signatures of 7,874 bytes.
    pub const SMALL: Self = Self::of(Id::EmS192);
    /// FAEST-EM-192f: signatures of 9,818 bytes.
    pub const FAST: Self = Self::of(Id::EmF192);
}

impl ParameterSet<L256> {
    /// FAEST-EM-256s: signatures of 14,554 bytes.
    pub const SMALL: Self = Self::of(Id::EmS256);
    /// FAEST-EM-256f: signatures of 18,084 bytes.
    pub const FAST: Self = Self::of(Id::EmF256);
}

impl<L: Level> ParameterSet<L> {
    const fn of(id: Id) -> Self {
        Self {
            inner: super::ParameterSet::of(id),
        }
    }

    /// The set as FAEST's internals take it.
    #[cfg(any(test, feature = "masked"))]
    pub(crate) const fn inner(&self) -> super::ParameterSet<L> {
        self.inner
    }

    /// The name of the set, such as `"FAEST-EM-128s"`.
    pub const fn name(&self) -> &'static str {
        self.inner.name()
    }

    /// The bytes of a signature.
    pub const fn signature_bytes(&self) -> usize {
        self.inner.signature_bytes()
    }
}

/// The Rijndael layout of the level.
const fn layout_of<L: Level>() -> Layout {
    match L::LAMBDA {
        128 => Layout::EM128,
        192 => Layout::EM192,
        _ => Layout::EM256,
    }
}

/// The bytes of the largest secret or public key, FAEST-EM-256's.
const MAX_KEY_BYTES: usize = 64;

/// $`\lambda / 8`$ of the largest level.
const MAX_LB: usize = 32;

/// A secret key: the input $`x`$ of the one-way function and the key $`k`$, $`\lambda / 8`$ bytes
/// each, encoded `x ‖ k` as FAEST-EM encodes it. Wiped when dropped, with the feature `zeroize`.
pub struct SecretKey<L: Level> {
    bytes: [u8; MAX_KEY_BYTES],
    level: PhantomData<L>,
}

impl<L: Level> SecretKey<L> {
    /// The bytes of an encoded secret key: $`2 \lambda / 8`$.
    pub const BYTES: usize = 2 * (L::LAMBDA / 8);

    /// The secret key of the bytes `bytes`, `x ‖ k`.
    ///
    /// # Errors
    /// [`Error::KeyLength`] if `bytes` does not have [`Self::BYTES`] bytes, [`Error::InvalidKey`]
    /// if bits 0 and 1 of $`k`$ are both set, which key generation never gives (FAEST-EM's keys
    /// leave one key bit's worth of key space out).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::BYTES {
            return Err(Error::KeyLength {
                expected: Self::BYTES,
                actual: bytes.len(),
            });
        }
        let mut sk = Self::zero();
        sk.bytes[..Self::BYTES].copy_from_slice(bytes);
        // whether the key is in FAEST-EM's key space, which the caller learns
        let mut invalid = [u8::from(sk.key()[0] & 0b11 == 0b11)];
        side_channel_toolkit::ctgrind::public(&mut invalid);
        if invalid[0] == 1 {
            return Err(Error::InvalidKey);
        }
        Ok(sk)
    }

    /// The encoding `x ‖ k`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..Self::BYTES]
    }

    /// The public key: $`x`$ and the one-way function of $`k`$ at $`x`$.
    pub fn public_key(&self) -> PublicKey<L> {
        let lb = L::LAMBDA / 8;
        let mut pk = PublicKey::<L> {
            bytes: [0; MAX_KEY_BYTES],
            level: PhantomData,
        };
        pk.bytes[..lb].copy_from_slice(self.input());
        em::owf(
            &layout_of::<L>(),
            self.key(),
            self.input(),
            &mut pk.bytes[lb..2 * lb],
        );
        pk
    }

    fn zero() -> Self {
        Self {
            bytes: [0; MAX_KEY_BYTES],
            level: PhantomData,
        }
    }

    /// $`x`$.
    fn input(&self) -> &[u8] {
        &self.bytes[..L::LAMBDA / 8]
    }

    /// $`k`$.
    fn key(&self) -> &[u8] {
        &self.bytes[L::LAMBDA / 8..Self::BYTES]
    }
}

impl<L: Level> Drop for SecretKey<L> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(&mut self.bytes);
        }
    }
}

impl<L: Level> core::fmt::Debug for SecretKey<L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// A public key: $`x`$ and $`y`$, $`\lambda / 8`$ bytes each, encoded `x ‖ y` as FAEST-EM encodes
/// it.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey<L: Level> {
    bytes: [u8; MAX_KEY_BYTES],
    level: PhantomData<L>,
}

impl<L: Level> PublicKey<L> {
    /// The bytes of an encoded public key: $`2 \lambda / 8`$.
    pub const BYTES: usize = 2 * (L::LAMBDA / 8);

    /// The public key of the bytes `bytes`, `x ‖ y`.
    ///
    /// # Errors
    /// [`Error::KeyLength`] if `bytes` does not have [`Self::BYTES`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::BYTES {
            return Err(Error::KeyLength {
                expected: Self::BYTES,
                actual: bytes.len(),
            });
        }
        let mut pk = Self {
            bytes: [0; MAX_KEY_BYTES],
            level: PhantomData,
        };
        pk.bytes[..Self::BYTES].copy_from_slice(bytes);
        Ok(pk)
    }

    /// The encoding `x ‖ y`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..Self::BYTES]
    }
}

impl<L: Level> core::fmt::Debug for PublicKey<L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PublicKey").field(&self.as_bytes()).finish()
    }
}

/// A key pair of the level `L` (FAEST-EM.KeyGen): `rng` gives the key $`k`$ ($`\lambda / 8`$
/// bytes in one request, drawn again while its bits 0 and 1 are both set), then $`x`$
/// ($`\lambda / 8`$ bytes), the requests of FAEST-EM's reference implementation, so that a
/// generator that answers them as NIST's does gives its known answers.
pub fn keygen<L: Level, R: CryptoRng + ?Sized>(rng: &mut R) -> (SecretKey<L>, PublicKey<L>) {
    let lb = L::LAMBDA / 8;
    let mut sk = SecretKey::<L>::zero();
    loop {
        rng.fill_bytes(&mut sk.bytes[lb..2 * lb]);
        // whether a draw is discarded: the bits of the keys that key generation discards, not of
        // the key it keeps, public as in FAEST-EM's reference implementation
        let mut discard = [u8::from(sk.bytes[lb] & 0b11 == 0b11)];
        side_channel_toolkit::ctgrind::public(&mut discard);
        if discard[0] == 0 {
            break;
        }
    }
    rng.fill_bytes(&mut sk.bytes[..lb]);
    // x is public, and so is the public key
    side_channel_toolkit::ctgrind::public(&mut sk.bytes[..lb]);
    let mut pk = sk.public_key();
    side_channel_toolkit::ctgrind::public(&mut pk.bytes[..]);
    (sk, pk)
}

/// A signature of `msg` under `sk` with the parameter set `set` (FAEST-EM.Sign): `rng` gives the
/// randomness $`\rho`$, $`\lambda / 8`$ bytes in one request, as FAEST-EM's reference
/// implementation asks for it. In time independent of the secret key.
///
/// # Errors
/// [`Error::GrindingFailed`] if no counter of 32 bits gives an admissible challenge (never
/// observed).
pub fn sign<L: Level, R: CryptoRng + ?Sized>(
    set: &ParameterSet<L>,
    sk: &SecretKey<L>,
    msg: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let mut rho = Secret::new([0u8; MAX_LB]);
    rng.fill_bytes(&mut rho.as_mut()[..L::LAMBDA / 8]);
    sign_with_randomness(set, sk, msg, &rho.as_ref()[..L::LAMBDA / 8])
}

/// [`sign`] with the randomness `rho`, of any length: the same `rho` gives the same signature, and
/// an empty one FAEST-EM's deterministic signatures. A message signed again with the same `rho`
/// repeats the whole computation, which an attacker who times many signatures can average through
/// the power and the clock of the processor (`docs/side-channels.md`, Power and frequency), where
/// [`sign`] draws a fresh `rho` each time.
///
/// # Errors
/// As [`sign`].
pub fn sign_with_randomness<L: Level>(
    set: &ParameterSet<L>,
    sk: &SecretKey<L>,
    msg: &[u8],
    rho: &[u8],
) -> Result<Vec<u8>, Error> {
    sign_id(set.inner.id(), sk.key(), sk.input(), msg, rho)
}

/// Verifies `sig` on `msg` under `pk` with the parameter set `set` (FAEST-EM.Verify).
///
/// # Errors
/// [`Error::ProofLength`], [`Error::ChallengeNotGround`], [`Error::MalformedOpening`],
/// [`Error::Rejected`].
pub fn verify<L: Level>(
    set: &ParameterSet<L>,
    pk: &PublicKey<L>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    verify_id(set.inner.id(), pk.as_bytes(), msg, sig)
}
