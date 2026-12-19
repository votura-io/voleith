//! FAEST v3 signatures, the NIST round 3 submission: key generation, signing and verification
//! for its six parameter sets FAEST-128s, 128f, 192s, 192f, 256s and 256f, byte for byte as the
//! specification (FAEST v3, version 3.0) and its known answers. FAEST-EM, its variant over the
//! Even-Mansour construction, is in [`em`].
//!
//! The one-way function is AES ([`crate::gadgets::aes`]): the secret key is an AES key $`k`$, the
//! public key a block $`x`$ and $`y = \mathrm{AES}_k(x)`$, with a second block
//! $`\mathrm{AES}_k(x \oplus 1)`$ at 192 and 256 bits. A signature is a proof of knowledge of
//! $`k`$, the protocol of voleith's proofs with the changes of FAEST v3: CRT-based masks, a VOLE
//! check of four outputs and the constraints of degree 7 of the AES gadget.
//!
//! ```
//! use voleith::faest::{self, ParameterSet};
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
//! let set = ParameterSet::<L128>::FAST; // FAEST-128f
//! let (sk, pk) = faest::keygen::<L128, _>(&mut rng);
//! let signature = faest::sign(&set, &sk, b"message", &mut rng)?;
//! assert_eq!(signature.len(), set.signature_bytes());
//! faest::verify(&set, &pk, b"message", &signature)?;
//! # Ok::<(), voleith::Error>(())
//! ```

#[doc(hidden)]
pub mod crt;
pub mod em;
mod hashes;
#[cfg(feature = "masked")]
pub(crate) mod masked;
mod owf;
mod sign;
mod tables;
mod vole;

#[cfg(feature = "masked")]
#[doc(hidden)]
pub use masked::{MaskedSecretKey, sign_masked};
pub use sign::{sign, sign_with_randomness, verify};

use core::marker::PhantomData;

use rand_core::CryptoRng;

use crate::{
    gadgets::{
        aes::{self, BLOCK_BYTES, Layout},
        em::Layout as EmLayout,
    },
    level::{L128, L192, L256, Level},
    profile::{Params, Profile},
    proof::Error,
};

use tables::Tables;

/// The degree of the constraints, $`d_{zk}`$.
const D_ZK: usize = 7;

/// The masks of the CRT-based VOLE commitment, $`n_{mask} = d_{zk} + 3`$: $`d_{zk} - 1`$ for the
/// QuickSilver check and four for the VOLE check.
const N_MASK: usize = D_ZK + 3;

/// The bytes of the largest secret or public key of FAEST.
const MAX_KEY_BYTES: usize = 48;

/// The parameter sets of FAEST and FAEST-EM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Id {
    S128,
    F128,
    S192,
    F192,
    S256,
    F256,
    EmS128,
    EmF128,
    EmS192,
    EmF192,
    EmS256,
    EmF256,
}

/// The one-way function of a parameter set: AES (FAEST) or the Even-Mansour construction over
/// Rijndael (FAEST-EM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owf {
    Aes(Layout),
    Em(EmLayout),
}

impl Owf {
    /// The bits of the witness, $`\ell`$.
    pub(crate) const fn witness_bits(&self) -> usize {
        match self {
            Owf::Aes(l) => l.witness_bits(),
            Owf::Em(l) => l.witness_bits(),
        }
    }

    /// The bytes of the input $`x`$: a block of AES, or $`\lambda / 8`$ for Rijndael's key.
    pub(crate) const fn input_bytes(&self) -> usize {
        match self {
            Owf::Aes(_) => BLOCK_BYTES,
            Owf::Em(l) => l.key_bytes(),
        }
    }

    /// The bytes of the output $`y`$.
    pub(crate) const fn output_bytes(&self) -> usize {
        match self {
            Owf::Aes(l) => l.output_bytes(),
            Owf::Em(l) => l.output_bytes(),
        }
    }

    /// The $`\lambda`$-bit blocks of a leaf commitment, $`n_{leafcom}`$: 3 for FAEST, 2 for
    /// FAEST-EM (Table 5.1).
    pub(crate) const fn leaf_com_blocks(&self) -> usize {
        match self {
            Owf::Aes(_) => 3,
            Owf::Em(_) => 2,
        }
    }

    /// The one-way function of `key` at `input` into `output`. In time independent of `key`.
    pub(crate) fn eval(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        match self {
            Owf::Aes(l) => aes::owf(l, key, input.try_into().expect("a block"), output),
            Owf::Em(l) => crate::gadgets::em::owf(l, key, input, output),
        }
    }

    /// The witness of `key` at `input` into `witness`. In time independent of `key`.
    pub(crate) fn write_witness(&self, key: &[u8], input: &[u8], witness: &mut [u8]) {
        match self {
            Owf::Aes(l) => {
                aes::write_witness(l, key, input.try_into().expect("a block"), witness, 0)
            }
            Owf::Em(l) => crate::gadgets::em::write_witness(l, key, input, witness, 0),
        }
    }
}

/// A parameter set: its VOLE parameters, its one-way function and its CRT tables.
#[derive(Debug)]
pub(crate) struct Set {
    pub(crate) name: &'static str,
    pub(crate) vole: Params,
    pub(crate) owf: Owf,
    pub(crate) tables: &'static Tables,
}

static S128: Set = Set {
    name: "FAEST-128s",
    vole: Params::FAEST_V3_128S,
    owf: Owf::Aes(Layout::AES128),
    tables: &tables::T128S,
};
static F128: Set = Set {
    name: "FAEST-128f",
    vole: Params::FAEST_V3_128F,
    owf: Owf::Aes(Layout::AES128),
    tables: &tables::T128F,
};
static S192: Set = Set {
    name: "FAEST-192s",
    vole: Params::FAEST_V3_192S,
    owf: Owf::Aes(Layout::AES192),
    tables: &tables::T192S,
};
static F192: Set = Set {
    name: "FAEST-192f",
    vole: Params::FAEST_V3_192F,
    owf: Owf::Aes(Layout::AES192),
    tables: &tables::T192F,
};
static S256: Set = Set {
    name: "FAEST-256s",
    vole: Params::FAEST_V3_256S,
    owf: Owf::Aes(Layout::AES256),
    tables: &tables::T256S,
};
static F256: Set = Set {
    name: "FAEST-256f",
    vole: Params::FAEST_V3_256F,
    owf: Owf::Aes(Layout::AES256),
    tables: &tables::T256F,
};
static EM_S128: Set = Set {
    name: "FAEST-EM-128s",
    vole: Params::FAEST_EM_V3_128S,
    owf: Owf::Em(EmLayout::EM128),
    tables: &tables::T128S,
};
static EM_F128: Set = Set {
    name: "FAEST-EM-128f",
    vole: Params::FAEST_EM_V3_128F,
    owf: Owf::Em(EmLayout::EM128),
    tables: &tables::T128F,
};
static EM_S192: Set = Set {
    name: "FAEST-EM-192s",
    vole: Params::FAEST_EM_V3_192S,
    owf: Owf::Em(EmLayout::EM192),
    tables: &tables::TEM192S,
};
static EM_F192: Set = Set {
    name: "FAEST-EM-192f",
    vole: Params::FAEST_EM_V3_192F,
    owf: Owf::Em(EmLayout::EM192),
    tables: &tables::TEM192F,
};
static EM_S256: Set = Set {
    name: "FAEST-EM-256s",
    vole: Params::FAEST_EM_V3_256S,
    owf: Owf::Em(EmLayout::EM256),
    tables: &tables::T256S,
};
static EM_F256: Set = Set {
    name: "FAEST-EM-256f",
    vole: Params::FAEST_EM_V3_256F,
    owf: Owf::Em(EmLayout::EM256),
    tables: &tables::T256F,
};

/// A parameter set of FAEST v3 at the level `L`: [`ParameterSet::SMALL`] (FAEST-λs, shorter
/// signatures) or [`ParameterSet::FAST`] (FAEST-λf, faster ones). The keys of a level serve
/// both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSet<L: Level> {
    id: Id,
    level: PhantomData<L>,
}

impl ParameterSet<L128> {
    /// FAEST-128s: signatures of 4,066 bytes.
    pub const SMALL: Self = Self::of(Id::S128);
    /// FAEST-128f: signatures of 5,170 bytes.
    pub const FAST: Self = Self::of(Id::F128);
}

impl ParameterSet<L192> {
    /// FAEST-192s: signatures of 9,410 bytes.
    pub const SMALL: Self = Self::of(Id::S192);
    /// FAEST-192f: signatures of 11,738 bytes.
    pub const FAST: Self = Self::of(Id::F192);
}

impl ParameterSet<L256> {
    /// FAEST-256s: signatures of 16,626 bytes.
    pub const SMALL: Self = Self::of(Id::S256);
    /// FAEST-256f: signatures of 20,856 bytes.
    pub const FAST: Self = Self::of(Id::F256);
}

impl<L: Level> ParameterSet<L> {
    pub(crate) const fn of(id: Id) -> Self {
        Self {
            id,
            level: PhantomData,
        }
    }

    /// The set's identifier.
    pub(crate) const fn id(&self) -> Id {
        self.id
    }

    /// The set's tables and parameters.
    pub(crate) const fn set(&self) -> &'static Set {
        match self.id {
            Id::S128 => &S128,
            Id::F128 => &F128,
            Id::S192 => &S192,
            Id::F192 => &F192,
            Id::S256 => &S256,
            Id::F256 => &F256,
            Id::EmS128 => &EM_S128,
            Id::EmF128 => &EM_F128,
            Id::EmS192 => &EM_S192,
            Id::EmF192 => &EM_F192,
            Id::EmS256 => &EM_S256,
            Id::EmF256 => &EM_F256,
        }
    }

    /// The name of the set, such as `"FAEST-128s"`.
    pub const fn name(&self) -> &'static str {
        self.set().name
    }

    /// The VOLE parameters as a profile of the level.
    pub(crate) const fn profile(&self) -> Profile<L> {
        Profile::from_params(self.set().vole)
    }

    /// The bits of the witness, $`\ell`$.
    pub(crate) const fn ell(&self) -> usize {
        self.set().owf.witness_bits()
    }

    /// The largest bit length of the small VOLE instances, $`d_0`$.
    pub(crate) const fn d0(&self) -> usize {
        let p = self.profile();
        if p.tau1() > 0 { p.k() } else { p.k() - 1 }
    }

    /// The bits of each small VOLE, $`\hat\ell = \ell + n_{mask} d_0`$.
    pub(crate) const fn lhat(&self) -> usize {
        self.ell() + N_MASK * self.d0()
    }

    /// The bytes of a row of the gate corrections, $`\lceil n_{mult} / 8 \rceil`$.
    pub(crate) const fn c_mult_row_bytes(&self) -> usize {
        self.set().tables.n_mult.div_ceil(8)
    }

    /// The bytes of a signature.
    pub const fn signature_bytes(&self) -> usize {
        let p = self.profile();
        let lb = L::LAMBDA / 8;
        (p.tau() - 1) * self.ell() / 8
            + N_MASK * self.c_mult_row_bytes()
            + 4 * lb
            + self.ell() / 8
            + (D_ZK - 1) * lb
            + (self.set().owf.leaf_com_blocks() * p.tau() + p.t_open()) * lb
            + lb
            + 16
            + 4
    }
}

/// The AES layout of the level.
const fn layout_of<L: Level>() -> Layout {
    match L::LAMBDA {
        128 => Layout::AES128,
        192 => Layout::AES192,
        _ => Layout::AES256,
    }
}

/// A secret key: the input $`x`$ of the one-way function (16 bytes) and the AES key $`k`$
/// ($`\lambda / 8`$ bytes), encoded `x ‖ k` as FAEST encodes it. Wiped when dropped, with the
/// feature `zeroize`.
pub struct SecretKey<L: Level> {
    bytes: [u8; MAX_KEY_BYTES],
    level: PhantomData<L>,
}

impl<L: Level> SecretKey<L> {
    /// The bytes of an encoded secret key: $`16 + \lambda / 8`$.
    pub const BYTES: usize = BLOCK_BYTES + L::LAMBDA / 8;

    /// The secret key of the bytes `bytes`, `x ‖ k`.
    ///
    /// # Errors
    /// [`Error::KeyLength`] if `bytes` does not have [`Self::BYTES`] bytes, [`Error::InvalidKey`]
    /// if bits 0 and 1 of $`k`$ are both set, which key generation never gives (FAEST's keys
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
        // whether the key is in FAEST's key space, which the caller learns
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
        let layout = layout_of::<L>();
        let mut pk = PublicKey::<L> {
            bytes: [0; MAX_KEY_BYTES],
            level: PhantomData,
        };
        pk.bytes[..BLOCK_BYTES].copy_from_slice(self.input());
        aes::owf(
            &layout,
            self.key(),
            self.input(),
            &mut pk.bytes[BLOCK_BYTES..PublicKey::<L>::BYTES],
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
    pub(crate) fn input(&self) -> &[u8; 16] {
        self.bytes[..BLOCK_BYTES].try_into().expect("16 bytes")
    }

    /// $`k`$.
    pub(crate) fn key(&self) -> &[u8] {
        &self.bytes[BLOCK_BYTES..Self::BYTES]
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

/// A public key: $`x`$ (16 bytes) and $`y`$ (16 bytes at 128, 32 at 192 and 256), encoded
/// `x ‖ y` as FAEST encodes it.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey<L: Level> {
    bytes: [u8; MAX_KEY_BYTES],
    level: PhantomData<L>,
}

impl<L: Level> PublicKey<L> {
    /// The bytes of an encoded public key: 32 at 128, 48 at 192 and 256.
    pub const BYTES: usize = BLOCK_BYTES + layout_of::<L>().output_bytes();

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

/// A key pair of the level `L` (FAEST.KeyGen): `rng` gives the AES key $`k`$ ($`\lambda / 8`$
/// bytes in one request, drawn again while its bits 0 and 1 are both set), then $`x`$ (16 bytes),
/// the requests of FAEST's reference implementation, so that a generator that answers them as
/// NIST's does gives its known answers.
pub fn keygen<L: Level, R: CryptoRng + ?Sized>(rng: &mut R) -> (SecretKey<L>, PublicKey<L>) {
    let mut sk = SecretKey::<L>::zero();
    let key = BLOCK_BYTES..SecretKey::<L>::BYTES;
    loop {
        rng.fill_bytes(&mut sk.bytes[key.clone()]);
        // whether a draw is discarded: the bits of the keys that key generation discards, not of
        // the key it keeps, public as in FAEST's reference implementation
        let mut discard = [u8::from(sk.bytes[BLOCK_BYTES] & 0b11 == 0b11)];
        side_channel_toolkit::ctgrind::public(&mut discard);
        if discard[0] == 0 {
            break;
        }
    }
    rng.fill_bytes(&mut sk.bytes[..BLOCK_BYTES]);
    // x is public, and so is the public key
    side_channel_toolkit::ctgrind::public(&mut sk.bytes[..BLOCK_BYTES]);
    let mut pk = sk.public_key();
    side_channel_toolkit::ctgrind::public(&mut pk.bytes[..]);
    (sk, pk)
}
