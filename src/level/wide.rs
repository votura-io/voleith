//! The levels $`\lambda = 192`$ and $`256`$: AES-192 and AES-256 (`aes::wide`), SHAKE256, and the
//! hashes of `uhash::wide`. Work in progress for 0.3.1: their proofs come with the proof over
//! the level.

use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use super::{Expansion, LEAVES, Level};
use crate::{
    aes::{self, wide::WideCiphers},
    cs::{Challenge, Statement},
    field::{Gf192, Gf256},
    prg::{Iv, first_block},
    profile::{Params, Profile},
    proof::Error,
    sealed::Sealed,
};

/// $`\lambda = 192`$: $`\mathrm{GF}(2^{192})`$ ([`Gf192`]), AES-192 and SHAKE256, with the
/// parameters of FAEST-192s and FAEST-192f. In progress: not yet exported.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct L192;

/// $`\lambda = 256`$: $`\mathrm{GF}(2^{256})`$ ([`Gf256`]), AES-256 and SHAKE256, with the
/// parameters of FAEST-256s and FAEST-256f. In progress: not yet exported.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct L256;

impl Sealed for L192 {}
impl Sealed for L256 {}

/// [`Expansion`] at $`\lambda = 192`$: AES-192. Hidden: not part of the API.
#[doc(hidden)]
pub struct Expansion192(WideCiphers<[u8; 24], LEAVES>);

/// [`Expansion`] at $`\lambda = 256`$: AES-256. Hidden: not part of the API.
#[doc(hidden)]
pub struct Expansion256(WideCiphers<[u8; 32], LEAVES>);

macro_rules! expansion {
    ($name:ident, $key:ty) => {
        impl Expansion<$key> for $name {
            fn new(keys: &[$key; LEAVES]) -> Self {
                Self(WideCiphers::new(aes::Backend::detect(), keys))
            }
            fn rekey(&mut self, keys: &[$key; LEAVES]) {
                self.0.rekey(keys);
            }
            fn ctr(&self, n: usize, block: &[u8; 16], out: &mut [u8]) {
                self.0.ctr(n, block, out);
            }
        }
    };
}

expansion!(Expansion192, [u8; 24]);
expansion!(Expansion256, [u8; 32]);

/// SHAKE256 of `msg ‖ sep` into `out`.
fn shake256(msg: &[u8], sep: u8, out: &mut [u8]) {
    let mut h = Shake256::default();
    h.update(msg);
    h.update(&[sep]);
    h.finalize_xof().read(out);
}

/// The level's items over the key `[u8; $n]`, $`B`$ blocks of AES per node and $`2B`$ per leaf.
macro_rules! wide_level {
    ($level:ident, $lambda:literal, $field:ty, $n:literal, $node_blocks:literal, $leaf_blocks:literal,
     $s:ident, $f:ident, $expansion:ident, $leaf_hash:path) => {
        impl Level for $level {
            const LAMBDA: usize = $lambda;
            type Field = $field;
            type ChallengeBytes = [u8; 3 * $n + 8];
            const PROFILES: [Params; 2] = [Params::$s, Params::$f];
            type Seed = [u8; $n];
            type LeafCom = [u8; 3 * $n];
            type Com = [u8; 2 * $n];
            type LeafBits = [u8; 4 * $n];
            type Xof = Shake256;
            type Expansion = $expansion;

            fn challenge_bytes(bytes: &[u8]) -> Option<Self::ChallengeBytes> {
                bytes.try_into().ok()
            }

            fn coefficients(_: &Challenge<Self>, _: &[u8], _: usize) -> Vec<$field> {
                unimplemented!("the proofs of λ = {} are in progress (0.3.1)", $lambda)
            }

            fn prove<S: Statement, R: rand_core::CryptoRng + ?Sized>(
                _: &Profile<Self>,
                _: &S,
                _: &[u8],
                _: &[u8],
                _: &mut R,
            ) -> Result<Vec<u8>, Error> {
                unimplemented!("the proofs of λ = {} are in progress (0.3.1)", $lambda)
            }

            fn verify<S: Statement>(
                _: &Profile<Self>,
                _: &S,
                _: &[u8],
                _: &[u8],
            ) -> Result<(), Error> {
                unimplemented!("the proofs of λ = {} are in progress (0.3.1)", $lambda)
            }

            fn node_children<const N: usize>(
                keys: &[[u8; $n]; N],
                iv: &Iv,
                tweaks: &[u32; N],
            ) -> [[[u8; $n]; 2]; N] {
                let bases = tweaks.map(|tweak| first_block(iv, tweak));
                let blocks = aes::wide::blocks::<[u8; $n], N, $node_blocks>(
                    aes::Backend::detect(),
                    keys,
                    &bases,
                );
                blocks.map(|b| {
                    let (left, right) = b.as_flattened().split_at($n);
                    [
                        left.try_into().expect("a child"),
                        right.try_into().expect("a child"),
                    ]
                })
            }

            fn leaf_bits<const N: usize>(
                keys: &[[u8; $n]; N],
                iv: &Iv,
                tweak: u32,
            ) -> [[u8; 4 * $n]; N] {
                let blocks = aes::wide::blocks::<[u8; $n], N, $leaf_blocks>(
                    aes::Backend::detect(),
                    keys,
                    &[first_block(iv, tweak); N],
                );
                blocks.map(|b| b.as_flattened().try_into().expect("the bits of a leaf"))
            }

            fn leaf_hash(uhash: &[u8; 3 * $n], x: &[u8; 4 * $n]) -> [u8; 3 * $n] {
                $leaf_hash(uhash, x)
            }

            fn leaf_hashes(uhash: &[u8; 3 * $n], seeds: &[[u8; $n]], coms: &mut [[u8; 3 * $n]]) {
                debug_assert_eq!(seeds.len(), coms.len());
                let mut x = [0u8; 4 * $n];
                for (seed, com) in seeds.iter().zip(coms) {
                    x[..$n].copy_from_slice(seed);
                    x[$n..].copy_from_slice(com);
                    *com = $leaf_hash(uhash, &x);
                }
                if side_channel_toolkit::wipe::ENABLED {
                    side_channel_toolkit::wipe::wipe(&mut x);
                }
            }

            fn hash_many(msgs: &[&[u8]], sep: u8, out: &mut [[u8; 2 * $n]]) {
                assert_eq!(msgs.len(), out.len());
                for (msg, o) in msgs.iter().zip(out) {
                    shake256(msg, sep, o);
                }
            }
        }
    };
}

wide_level!(
    L192,
    192,
    Gf192,
    24,
    3,
    6,
    FAEST_192S,
    FAEST_192F,
    Expansion192,
    crate::uhash::wide::leaf_hash192
);
wide_level!(
    L256,
    256,
    Gf256,
    32,
    4,
    8,
    FAEST_256S,
    FAEST_256F,
    Expansion256,
    crate::uhash::wide::leaf_hash256
);
