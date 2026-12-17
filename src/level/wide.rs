//! The levels $`\lambda = 192`$ and $`256`$: AES-192 and AES-256 (`aes::wide`), SHAKE256, and the
//! hashes of `uhash::wide`.

use shake::Shake256;

use super::{Expansion, LEAVES, Level};
use crate::{
    aes::{self, wide::WideCiphers},
    field::{Gf192, Gf256},
    keep::Buf,
    prg::{Iv, first_block},
    profile::Params,
    sealed::Sealed,
    vole::Rows,
};

/// $`\lambda = 192`$: $`\mathrm{GF}(2^{192})`$ ([`Gf192`]), AES-192 and SHAKE256, with the
/// parameters of FAEST-192s and FAEST-192f.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct L192;

/// $`\lambda = 256`$: $`\mathrm{GF}(2^{256})`$ ([`Gf256`]), AES-256 and SHAKE256, with the
/// parameters of FAEST-256s and FAEST-256f.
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

/// The level's items over the key `[u8; $n]`, $`B`$ blocks of AES per node and $`2B`$ per leaf.
macro_rules! wide_level {
    ($level:ident, $lambda:literal, $field:ty, $n:literal, $node_blocks:literal, $leaf_blocks:literal,
     $s:ident, $f:ident, $s2:ident, $f2:ident, $expansion:ident, $leaf_hash:path) => {
        impl Level for $level {
            const LAMBDA: usize = $lambda;
            type Field = $field;
            type ChallengeBytes = [u8; 3 * $n + 8];
            const PROFILES: [Params; 2] = [Params::$s, Params::$f];
            const PROFILES_V2: [Params; 2] = [Params::$s2, Params::$f2];
            type Seed = [u8; $n];
            type LeafCom = [u8; 3 * $n];
            type Com = [u8; 2 * $n];
            type LeafBits = [[u8; 16]; $leaf_blocks];
            type Xof = Shake256;
            const XOF_RATE: usize = crate::sponge::RATE_256;
            type Expansion = $expansion;
            type VoleHasher = crate::uhash::wide::VoleHasher<$field>;

            #[inline]
            fn transpose(
                secret: bool,
                rows: &Rows<$field>,
                start: usize,
                count: usize,
            ) -> Buf<$field> {
                let kind = if secret {
                    crate::par::Data::SecretWide
                } else {
                    crate::par::Data::Public
                };
                crate::vole::transpose_wide::<$field, { $n / 8 }>(kind, rows, start, count)
            }

            #[inline]
            #[cfg(feature = "low-memory")]
            fn transpose_in_place(secret: bool, rows: Rows<$field>, count: usize) -> Buf<$field> {
                let kind = if secret {
                    crate::par::Data::SecretWide
                } else {
                    crate::par::Data::Public
                };
                crate::vole::transpose_in_place_wide::<$field, { $n / 8 }>(kind, rows, count)
            }

            #[inline]
            fn grind<T>(
                prefix: &[&[u8]],
                sep: u8,
                mut accept: impl FnMut(u32, &[u8]) -> Option<T>,
            ) -> Option<T> {
                crate::sponge::grind::<{ crate::sponge::RATE_256 }, $n, T>(prefix, sep, |ctr, h| {
                    accept(ctr, &h)
                })
            }

            #[inline]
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
                // the two children of each node, copied in pieces of a fixed size: a map of the
                // arrays would copy them through calls, which the assembly checker does not follow
                let mut out = [[[0u8; $n]; 2]; N];
                for (o, b) in out.iter_mut().zip(&blocks) {
                    let (left, right) = b.as_flattened().split_at($n);
                    o[0].copy_from_slice(left);
                    o[1].copy_from_slice(right);
                }
                out
            }

            #[inline]
            fn leaf_bits<const N: usize>(
                keys: &[[u8; $n]; N],
                iv: &Iv,
                tweak: u32,
            ) -> [[[u8; 16]; $leaf_blocks]; N] {
                aes::wide::blocks::<[u8; $n], N, $leaf_blocks>(
                    aes::Backend::detect(),
                    keys,
                    &[first_block(iv, tweak); N],
                )
            }

            fn leaf_hash(uhash: &[u8; 3 * $n], x: &[[u8; 16]; $leaf_blocks]) -> [u8; 3 * $n] {
                $leaf_hash(
                    uhash,
                    x.as_flattened().try_into().expect("the bits of a leaf"),
                )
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

            #[inline]
            fn hash_many(msgs: &[&[u8]], sep: u8, out: &mut [[u8; 2 * $n]]) {
                crate::sponge::hash_many::<{ crate::sponge::RATE_256 }, { 2 * $n }>(msgs, sep, out);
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
    FAEST_V3_192S,
    FAEST_V3_192F,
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
    FAEST_V3_256S,
    FAEST_V3_256F,
    FAEST_256S,
    FAEST_256F,
    Expansion256,
    crate::uhash::wide::leaf_hash256
);
