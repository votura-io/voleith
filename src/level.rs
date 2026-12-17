//! The security levels of FAEST, a parameter of the types of a proof: $`\lambda`$, the field
//! $`\mathrm{GF}(2^\lambda)`$ in which the constraints are evaluated, and the parameters of FAEST
//! at that level.
//!
//! The levels are those of FAEST: $`\lambda = 128`$ ([`L128`]), $`192`$ ([`L192`]) and $`256`$
//! ([`L256`]), the last two since 0.3.1. A statement's constraints are written over every level
//! ([`Statement`](crate::Statement)), so that it proves at each as it is. [`Level`] is sealed:
//! voleith implements it for its levels only, and a minor version can add to it.

use core::{fmt::Debug, hash::Hash};

use crate::{
    aes,
    field::{Field, Gf128},
    keep::{Buf, Kept},
    oracle::Xof,
    prg::Iv,
    profile::Params,
    sealed::Sealed,
    uhash::VoleHash,
    vole::Rows,
};

mod wide;

#[doc(hidden)]
pub use wide::{Expansion192, Expansion256};
pub use wide::{L192, L256};

/// A byte array of a level: a seed, a commitment, the bits of a leaf. Hidden: not part of the
/// API.
#[doc(hidden)]
pub trait Bytes: Copy + Send + Sync + Debug + PartialEq + Eq + 'static {
    /// Zero bytes.
    const ZERO: Self;
    /// The bytes.
    fn as_bytes(&self) -> &[u8];
    /// The bytes, to be written.
    fn as_bytes_mut(&mut self) -> &mut [u8];
    /// The bytes of `v`, one array after the other.
    fn slice_bytes(v: &[Self]) -> &[u8];
    /// The array of `bytes`.
    ///
    /// # Panics
    /// If `bytes` does not have its length.
    #[inline]
    fn from_slice(bytes: &[u8]) -> Self {
        let mut out = Self::ZERO;
        out.as_bytes_mut().copy_from_slice(bytes);
        out
    }
}

/// Bytes of a level wiped when dropped, with the feature `zeroize`: a secret seed.
pub(crate) struct Wiped<B: Bytes>(pub(crate) B);

impl<B: Bytes> Drop for Wiped<B> {
    fn drop(&mut self) {
        if side_channel_toolkit::wipe::ENABLED {
            side_channel_toolkit::wipe::wipe(self.0.as_bytes_mut());
        }
    }
}

macro_rules! bytes {
    ($($n:literal),*) => {
        $(
            impl Bytes for [u8; $n] {
                const ZERO: Self = [0; $n];
                #[inline(always)]
                fn as_bytes(&self) -> &[u8] {
                    self
                }
                #[inline(always)]
                fn as_bytes_mut(&mut self) -> &mut [u8] {
                    self
                }
                #[inline(always)]
                fn slice_bytes(v: &[Self]) -> &[u8] {
                    v.as_flattened()
                }
            }
        )*
    };
}

bytes!(16, 24, 32, 48, 56, 64, 72, 80, 96, 104, 128);

/// The blocks of a leaf's PRG, as the kernels of AES give them: four at $`\lambda = 128`$, six
/// at $`192`$, eight at $`256`$.
macro_rules! block_bytes {
    ($($n:literal),*) => {
        $(
            impl Bytes for [[u8; 16]; $n] {
                const ZERO: Self = [[0; 16]; $n];
                #[inline(always)]
                fn as_bytes(&self) -> &[u8] {
                    self.as_flattened()
                }
                #[inline(always)]
                fn as_bytes_mut(&mut self) -> &mut [u8] {
                    self.as_flattened_mut()
                }
                #[inline(always)]
                fn slice_bytes(v: &[Self]) -> &[u8] {
                    v.as_flattened().as_flattened()
                }
            }
        )*
    };
}

block_bytes!(4, 6, 8);

/// The schedules of the keys of the leaves that the VOLE expands together (`vole`), [`LEAVES`]
/// of them, kept for their streams and replaced in place, wiped when dropped. Hidden: not part of
/// the API.
#[doc(hidden)]
pub trait Expansion<K>: Sized {
    /// The schedules of `keys` on the backend of this processor.
    fn new(keys: &[K; LEAVES]) -> Self;
    /// Replaces the schedules with those of `keys`.
    fn rekey(&mut self, keys: &[K; LEAVES]);
    /// The blocks `0, 1, …` of the stream of key `n` from the counter block `block` into `out`,
    /// the last one cut to fit.
    fn ctr(&self, n: usize, block: &[u8; 16], out: &mut [u8]);
}

/// The leaves whose key schedules the VOLE makes together.
pub(crate) const LEAVES: usize = 8;

/// [`Expansion`] at $`\lambda = 128`$: AES-128's kernels. Hidden: not part of the API.
#[doc(hidden)]
pub struct Expansion128(aes::Ciphers<LEAVES>);

impl Expansion<[u8; 16]> for Expansion128 {
    #[inline]
    fn new(keys: &[[u8; 16]; LEAVES]) -> Self {
        Self(aes::Ciphers::new(aes::Backend::detect(), keys))
    }
    #[inline]
    fn rekey(&mut self, keys: &[[u8; 16]; LEAVES]) {
        self.0.rekey(keys);
    }
    #[inline]
    fn ctr(&self, n: usize, block: &[u8; 16], out: &mut [u8]) {
        self.0.ctr(n, block, out);
    }
}

/// A security level: $`\lambda`$, the field $`\mathrm{GF}(2^\lambda)`$ of the VOLE correlations
/// and of the constraints, and the parameters of FAEST at that level
/// ([`Profile::SMALL`](crate::Profile::SMALL), [`Profile::FAST`](crate::Profile::FAST)). Sealed:
/// voleith implements it for its levels only.
pub trait Level:
    Sealed + Copy + Debug + Default + PartialEq + Eq + Hash + Send + Sync + 'static
{
    /// $`\lambda`$, the security parameter, in bits.
    const LAMBDA: usize;

    /// $`\mathrm{GF}(2^\lambda)`$, the field of the constraints.
    type Field: Field + crate::sealed::Plain;

    /// The bytes of the challenge `chall2` ([`Challenge`](crate::Challenge)),
    /// $`3\lambda + 64`$ bits. Hidden: not part of the API.
    #[doc(hidden)]
    type ChallengeBytes: Bytes;

    /// The parameters of the small profile, then the fast one, FAEST v3's. Hidden: not part of the
    /// API.
    #[doc(hidden)]
    const PROFILES: [Params; 2];

    /// The parameters of FAEST v2's small and fast profiles ([`Profile::SMALL_V2`],
    /// [`Profile::FAST_V2`]). Hidden: not part of the API.
    ///
    /// [`Profile::SMALL_V2`]: crate::Profile::SMALL_V2
    /// [`Profile::FAST_V2`]: crate::Profile::FAST_V2
    #[doc(hidden)]
    const PROFILES_V2: [Params; 2];

    /// `VOLEHash` at this level. Hidden: not part of the API.
    #[doc(hidden)]
    type VoleHasher: VoleHash;

    /// The columns of the $`\lambda`$ rows `rows` from bit `start`, `count` of them, as field
    /// elements, in tasks whose stacks are wiped if `secret` (the prover's). Hidden: not part of
    /// the API.
    #[doc(hidden)]
    fn transpose(
        secret: bool,
        rows: &Rows<Self::Field>,
        start: usize,
        count: usize,
    ) -> Buf<Self::Field>;

    /// [`Level::transpose`] of the first `count` positions in the rows' own buffer, which it
    /// takes (`vole::transpose_in_place`): rows in whole cells. Hidden: not part of the API.
    #[doc(hidden)]
    #[cfg(feature = "low-memory")]
    fn transpose_in_place(secret: bool, rows: Rows<Self::Field>, count: usize) -> Buf<Self::Field>;

    /// The first $`\lambda`$ bits of the XOF of `prefix ‖ ctr ‖ sep` for the counters from 0 up,
    /// until `accept` takes one (`sponge::grind`). Hidden: not part of the API.
    #[doc(hidden)]
    fn grind<T>(
        prefix: &[&[u8]],
        sep: u8,
        accept: impl FnMut(u32, &[u8]) -> Option<T>,
    ) -> Option<T>;

    /// A seed of the vector commitment, or a node key: $`\lambda`$ bits. Hidden: not part of the
    /// API.
    #[doc(hidden)]
    type Seed: Bytes + Kept;

    /// A leaf commitment: $`3\lambda`$ bits. Hidden: not part of the API.
    #[doc(hidden)]
    type LeafCom: Bytes + Kept;

    /// An output of H1, the commitment of the vector commitment: $`2\lambda`$ bits. Hidden: not
    /// part of the API.
    #[doc(hidden)]
    type Com: Bytes + Kept;

    /// The $`4\lambda`$ bits of a leaf's PRG: its seed, then the bits that LeafHash adds to its
    /// product. Hidden: not part of the API.
    #[doc(hidden)]
    type LeafBits: Bytes;

    /// The XOF of the random oracles. Hidden: not part of the API.
    #[doc(hidden)]
    type Xof: Xof;

    /// The rate of [`Self::Xof`] in bytes, for H1 over several instances in step
    /// (`sponge::Sponge4`). Hidden: not part of the API.
    #[doc(hidden)]
    const XOF_RATE: usize;

    /// The schedules of the leaves that the VOLE expands together. Hidden: not part of the API.
    #[doc(hidden)]
    type Expansion: Expansion<Self::Seed>;

    /// The two children of each of `N` nodes: the PRG of key `keys[n]` with the tweak
    /// `tweaks[n]`. Hidden: not part of the API.
    #[doc(hidden)]
    fn node_children<const N: usize>(
        keys: &[Self::Seed; N],
        iv: &Iv,
        tweaks: &[u32; N],
    ) -> [[Self::Seed; 2]; N];

    /// The PRG of each of `N` leaves, all with the tweak `tweak`. Hidden: not part of the API.
    #[doc(hidden)]
    fn leaf_bits<const N: usize>(
        keys: &[Self::Seed; N],
        iv: &Iv,
        tweak: u32,
    ) -> [Self::LeafBits; N];

    /// `LeafHash(uhash, x)` of the bits of a leaf. Hidden: not part of the API.
    #[doc(hidden)]
    fn leaf_hash(uhash: &Self::LeafCom, x: &Self::LeafBits) -> Self::LeafCom;

    /// `LeafHash` of the leaves of an instance at once: `coms[k]`, the $`3\lambda`$ bits after the
    /// seed `seeds[k]`, becomes the leaf's commitment. Hidden: not part of the API.
    #[doc(hidden)]
    fn leaf_hashes(uhash: &Self::LeafCom, seeds: &[Self::Seed], coms: &mut [Self::LeafCom]);

    /// The XOF of `msgs[k] ‖ sep` for each message, of the same length, into `out[k]`, as many in
    /// step as the processor allows. Hidden: not part of the API.
    #[doc(hidden)]
    fn hash_many(msgs: &[&[u8]], sep: u8, out: &mut [Self::Com]);
}

/// $`\lambda = 128`$: $`\mathrm{GF}(2^{128})`$ ([`Gf128`]), AES-128 and SHAKE128, with the
/// parameters of FAEST-128s and FAEST-128f.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct L128;

impl Sealed for L128 {}

impl Level for L128 {
    const LAMBDA: usize = 128;
    type Field = Gf128;
    type ChallengeBytes = [u8; crate::uhash::ZK_HASH_SEED_BYTES];
    const PROFILES: [Params; 2] = [Params::FAEST_V3_128S, Params::FAEST_V3_128F];
    const PROFILES_V2: [Params; 2] = [Params::FAEST_128S, Params::FAEST_128F];
    type Seed = [u8; 16];
    type LeafCom = [u8; 48];
    type Com = [u8; 32];
    type LeafBits = [[u8; 16]; 4];
    type Xof = shake::Shake128;
    const XOF_RATE: usize = crate::sponge::RATE_128;
    type Expansion = Expansion128;
    type VoleHasher = crate::uhash::VoleHasher;

    #[inline]
    fn transpose(secret: bool, rows: &Rows<Gf128>, start: usize, count: usize) -> Buf<Gf128> {
        let kind = if secret {
            crate::par::Data::Secret
        } else {
            crate::par::Data::Public
        };
        crate::vole::transpose_as(kind, rows, start, count)
    }

    #[inline]
    #[cfg(feature = "low-memory")]
    fn transpose_in_place(secret: bool, rows: Rows<Gf128>, count: usize) -> Buf<Gf128> {
        let kind = if secret {
            crate::par::Data::Secret
        } else {
            crate::par::Data::Public
        };
        crate::vole::transpose_in_place_128(kind, rows, count)
    }

    #[inline]
    fn grind<T>(
        prefix: &[&[u8]],
        sep: u8,
        mut accept: impl FnMut(u32, &[u8]) -> Option<T>,
    ) -> Option<T> {
        crate::sponge::grind::<{ crate::sponge::RATE_128 }, 16, T>(prefix, sep, |ctr, h| {
            accept(ctr, &h)
        })
    }

    #[inline]
    fn node_children<const N: usize>(
        keys: &[[u8; 16]; N],
        iv: &Iv,
        tweaks: &[u32; N],
    ) -> [[[u8; 16]; 2]; N] {
        let bases = tweaks.map(|tweak| crate::prg::first_block(iv, tweak));
        aes::blocks(aes::Backend::detect(), keys, &bases)
    }

    #[inline]
    fn leaf_bits<const N: usize>(keys: &[[u8; 16]; N], iv: &Iv, tweak: u32) -> [[[u8; 16]; 4]; N] {
        aes::blocks(
            aes::Backend::detect(),
            keys,
            &[crate::prg::first_block(iv, tweak); N],
        )
    }

    #[inline]
    fn leaf_hash(uhash: &[u8; 48], x: &[[u8; 16]; 4]) -> [u8; 48] {
        crate::uhash::leaf_hash(uhash, x.as_flattened().try_into().expect("64 bytes"))
    }

    #[inline]
    fn leaf_hashes(uhash: &[u8; 48], seeds: &[[u8; 16]], coms: &mut [[u8; 48]]) {
        crate::uhash::leaf_hashes(uhash, seeds, coms);
    }

    #[inline]
    fn hash_many(msgs: &[&[u8]], sep: u8, out: &mut [[u8; 32]]) {
        crate::sponge::hash_many::<{ crate::sponge::RATE_128 }, 32>(msgs, sep, out);
    }
}
