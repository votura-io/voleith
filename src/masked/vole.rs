//! The vector commitment of FAEST and `ConvertToVOLE` on seeds in `N` shares (`crate::bavc`,
//! `crate::vole`): the tree of seeds from a root in shares, the leaves' seeds in shares and their
//! commitments unmasked, which are public, and the rows of the small VOLEs and their `u_i` in
//! shares, each share laid out as the plain code lays out the whole, so that every step after them
//! that is linear in the rows runs the plain code on each share.
//!
//! Every seed keys the PRG through the masked AES in counter mode ([`super::aes::Ctr`]): a node's
//! children, a leaf's seed and what its commitment hashes, a leaf's expansion. LeafHash, linear in
//! the leaf's bits under a public key, runs share by share, and the commitment is unmasked as it
//! is made. The sums of `ConvertToVOLE` run share by share.

use super::{aes::Ctr, per_share};
use crate::{
    bavc::{self, Hashed, Leaves, Plain},
    keep::Buf,
    level::{Bytes, Level},
    oracle::{Oracle, XofHasher},
    prg::{self, Iv},
    profile::Profile,
    vole::{self, LevelRows, Rows},
};
use alloc::{vec, vec::Vec};

/// Seeds in shares: share `s` in `[s]`, a vector of seeds.
pub(crate) type Seeds<L, const N: usize> = [Vec<<L as Level>::Seed>; N];

/// The bytes of seed `i` of each share.
#[inline(always)]
fn seed_refs<L: Level, const N: usize>(seeds: &Seeds<L, N>, i: usize) -> [&[u8]; N] {
    core::array::from_fn(|s| seeds[s][i].as_bytes())
}

/// The leaves of the vector commitment on keys in shares: what a leaf's key gives.
pub(crate) trait MaskedLeaves<L: Level>: Leaves<L> {
    /// The leaf of instance `inst` whose key is `key`, in shares: its seed into `seeds[s][at]`,
    /// share by share, and its commitment, public, unmasked.
    #[allow(clippy::too_many_arguments)]
    fn leaf<const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        ukey: &Self::Key,
        inst: usize,
        key: &[&[u8]; N],
        seeds: &mut Seeds<L, N>,
        at: usize,
        rng: &mut impl FnMut() -> u64,
    ) -> Self::Com;
}

impl<L: Level> MaskedLeaves<L> for Hashed {
    /// `PRG(key, iv, tweak)` of $`4\lambda`$ bits: the seed, then the $`3\lambda`$ bits that
    /// LeafHash adds to its product under the instance's key, share by share.
    #[allow(clippy::too_many_arguments)]
    fn leaf<const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        ukey: &L::LeafCom,
        inst: usize,
        key: &[&[u8]; N],
        seeds: &mut Seeds<L, N>,
        at: usize,
        rng: &mut impl FnMut() -> u64,
    ) -> L::LeafCom {
        let lb = L::LAMBDA / 8;
        let tweak = (inst + profile.leaves() - 1) as u32;
        let mut bits = Ctr::new(key, rng).stream(&prg::first_block(iv, tweak), 4 * lb, rng);
        let mut com = L::LeafCom::ZERO;
        per_share::<N>(|s| {
            let mut seed = L::Seed::ZERO;
            seed.as_bytes_mut().copy_from_slice(&bits[s][..lb]);
            let mut coms = [L::LeafCom::ZERO];
            coms[0].as_bytes_mut().copy_from_slice(&bits[s][lb..4 * lb]);
            L::leaf_hashes(ukey, &[seed], &mut coms);
            seeds[s][at] = seed;
            // the commitment, public, unmasked as its shares come
            for (c, x) in com.as_bytes_mut().iter_mut().zip(coms[0].as_bytes()) {
                *c ^= x;
            }
            zeroize::Zeroize::zeroize(&mut bits[s]);
        });
        com
    }
}

impl<L: Level> MaskedLeaves<L> for Plain {
    /// A leaf's key is its seed, and `PRG(key, iv, tweak)` of $`2\lambda`$ bits its commitment.
    #[allow(clippy::too_many_arguments)]
    fn leaf<const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        _ukey: &(),
        inst: usize,
        key: &[&[u8]; N],
        seeds: &mut Seeds<L, N>,
        at: usize,
        rng: &mut impl FnMut() -> u64,
    ) -> L::Com {
        let lb = L::LAMBDA / 8;
        let tweak = (inst + profile.leaves() - 1) as u32;
        let mut bits = Ctr::new(key, rng).stream(&prg::first_block(iv, tweak), 2 * lb, rng);
        let mut com = L::Com::ZERO;
        per_share::<N>(|s| {
            seeds[s][at].as_bytes_mut().copy_from_slice(key[s]);
            for (c, x) in com.as_bytes_mut().iter_mut().zip(&bits[s]) {
                *c ^= x;
            }
            zeroize::Zeroize::zeroize(&mut bits[s]);
        });
        com
    }
}

/// The vector commitment on a root in shares: `com`, the tree's nodes in shares for the opening,
/// the leaves' seeds in shares in the order of the instances, and every leaf's commitment.
pub(crate) struct Commitment<L: Level, K: Leaves<L>, const N: usize> {
    /// The commitment `h`, public.
    pub(crate) com: L::Com,
    /// The tree's $`2L - 1`$ nodes in shares, by position (the children of `p` at `2p + 1` and
    /// `2p + 2`).
    pub(crate) nodes: Seeds<L, N>,
    /// The leaves' seeds in shares, instance by instance (`Profile::leaf_offset`).
    pub(crate) seeds: Seeds<L, N>,
    /// The leaves' commitments, public, in the order of the seeds.
    pub(crate) coms: Vec<K::Com>,
}

/// `BAVC.Commit(r, iv)` on the root `r` in shares (share `s` in `r[s]`), with the leaves `K`.
pub(crate) fn commit<L: Level, K: MaskedLeaves<L>, const N: usize>(
    profile: &Profile<L>,
    r: &[&[u8]; N],
    iv: &Iv,
    rng: &mut impl FnMut() -> u64,
) -> Commitment<L, K, N> {
    let (l, tau) = (profile.leaves(), profile.tau());
    let lb = L::LAMBDA / 8;
    // the tree, node by node: the children of p are PRG(node p, iv, p)
    let mut nodes: Seeds<L, N> = core::array::from_fn(|_| vec![L::Seed::ZERO; 2 * l - 1]);
    per_share::<N>(|s| nodes[s][0].as_bytes_mut().copy_from_slice(r[s]));
    for p in 0..l - 1 {
        let mut children = Ctr::new(&seed_refs::<L, N>(&nodes, p), rng).stream(
            &prg::first_block(iv, p as u32),
            2 * lb,
            rng,
        );
        per_share::<N>(|s| {
            nodes[s][2 * p + 1]
                .as_bytes_mut()
                .copy_from_slice(&children[s][..lb]);
            nodes[s][2 * p + 2]
                .as_bytes_mut()
                .copy_from_slice(&children[s][lb..2 * lb]);
            zeroize::Zeroize::zeroize(&mut children[s]);
        });
    }
    // the leaves, instance by instance, and H1 of each instance's commitments
    let keys = K::keys(profile, iv);
    let mut seeds: Seeds<L, N> = core::array::from_fn(|_| vec![L::Seed::ZERO; l]);
    let mut coms = Vec::with_capacity(l);
    let mut hashes = vec![L::Com::ZERO; tau];
    for (i, hash) in hashes.iter_mut().enumerate() {
        let mut h1 = XofHasher::<L::Xof>::new(Oracle::H1);
        for j in 0..profile.leaves_of(i) {
            let at = profile.leaf_offset(i) + j;
            let key = seed_refs::<L, N>(&nodes, profile.pos_in_tree(i, j));
            let com = K::leaf(profile, iv, &keys[i], i, &key, &mut seeds, at, rng);
            h1.update(com.as_bytes());
            coms.push(com);
        }
        h1.finish().read(hash.as_bytes_mut());
    }
    Commitment {
        com: bavc::hash_of_hashes::<L>(&hashes),
        nodes,
        seeds,
        coms,
    }
}

/// The sum of `x` into `acc`.
#[inline(always)]
fn xor_into(acc: &mut [u8], x: &[u8]) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= b;
    }
}

/// `ConvertToVOLE` of every instance from the leaves' seeds in shares: share by share, the rows
/// of $`V`$ and the $`u_i`$ (`tau` of $`\hat\ell / 8`$ bytes) as `crate::vole::expand` lays out
/// the whole. Each leaf's expansion is `PRG(seed, iv, i + 2^31)`, added to $`u_i`$ and to row
/// `d` of its instance for each set bit `d` of its index.
pub(crate) fn expand<L: Level, const N: usize>(
    profile: &Profile<L>,
    seeds: &Seeds<L, N>,
    iv: &Iv,
    lhat_bytes: usize,
    rng: &mut impl FnMut() -> u64,
) -> ([LevelRows<L>; N], [Buf<u8>; N]) {
    let (l, tau) = (lhat_bytes, profile.tau());
    let mut rows: [LevelRows<L>; N] = core::array::from_fn(|_| Rows::zero(l, L::LAMBDA, true));
    let mut us: [Buf<u8>; N] = core::array::from_fn(|_| Buf::zeroed(tau * l, true));
    for i in 0..tau {
        let first = prg::first_block(iv, i as u32 + vole::TWEAK_OFFSET);
        let (offset, depth, row0) = (
            profile.leaf_offset(i),
            profile.depth(i),
            profile.bit_offset(i),
        );
        for j in 0..profile.leaves_of(i) {
            let mut r = Ctr::new(&seed_refs::<L, N>(seeds, offset + j), rng).stream(&first, l, rng);
            per_share::<N>(|s| {
                xor_into(&mut us[s][i * l..(i + 1) * l], &r[s]);
                for d in 0..depth {
                    if (j >> d) & 1 == 1 {
                        xor_into(rows[s].row_mut(row0 + d), &r[s]);
                    }
                }
                zeroize::Zeroize::zeroize(&mut r[s]);
            });
        }
    }
    (rows, us)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        level::{L128, L192, L256},
        masked::test_rng,
        profile::Profile,
    };

    /// `x` in `N` shares, the first `N - 1` random.
    fn share<L: Level, const N: usize>(x: &L::Seed, rng: &mut impl FnMut() -> u64) -> Seeds<L, N> {
        let mut s: Seeds<L, N> = core::array::from_fn(|_| vec![L::Seed::ZERO]);
        let mut first = *x;
        for share in s.iter_mut().skip(1) {
            for b in share[0].as_bytes_mut() {
                *b = rng() as u8;
            }
            for (f, b) in first.as_bytes_mut().iter_mut().zip(share[0].as_bytes()) {
                *f ^= b;
            }
        }
        s[0][0] = first;
        s
    }

    fn unmask_seeds<L: Level, const N: usize>(s: &Seeds<L, N>) -> Vec<L::Seed> {
        (0..s[0].len())
            .map(|i| {
                let mut x = L::Seed::ZERO;
                for share in s {
                    for (a, b) in x.as_bytes_mut().iter_mut().zip(share[i].as_bytes()) {
                        *a ^= b;
                    }
                }
                x
            })
            .collect()
    }

    /// The commitment, the seeds, the leaves' commitments and the expansion against the plain
    /// code, for the profiles of a level with the leaves `K`.
    fn alike<L: Level, K: MaskedLeaves<L>, const N: usize>(
        profiles: &[Profile<L>],
        lhat_bytes: usize,
    ) where
        K::Com: PartialEq + core::fmt::Debug,
    {
        let mut rng = test_rng(60 + N as u64);
        for profile in profiles {
            let mut r = L::Seed::ZERO;
            for b in r.as_bytes_mut() {
                *b = rng() as u8;
            }
            let iv: Iv = core::array::from_fn(|_| rng() as u8);
            let plain = bavc::commit_with::<L, K>(profile, &r, &iv);
            let shares = share::<L, N>(&r, &mut rng);
            let refs: [&[u8]; N] = core::array::from_fn(|s| shares[s][0].as_bytes());
            let masked = commit::<L, K, N>(profile, &refs, &iv, &mut rng);
            assert!(masked.com == plain.com, "com");
            assert!(
                unmask_seeds::<L, N>(&masked.seeds)[..] == plain.seeds[..],
                "seeds"
            );
            let (v, us) = vole::expand::<L>(profile, &plain.seeds, &iv, lhat_bytes);
            let (mv, mus) = expand::<L, N>(profile, &masked.seeds, &iv, lhat_bytes, &mut rng);
            for b in 0..L::LAMBDA {
                let row: Vec<u8> = (0..lhat_bytes)
                    .map(|k| mv.iter().fold(0, |acc, rows| acc ^ rows.row(b)[k]))
                    .collect();
                assert_eq!(row, v.row(b), "row {b}");
            }
            let u: Vec<u8> = (0..us.len())
                .map(|k| mus.iter().fold(0, |acc, u| acc ^ u[k]))
                .collect();
            assert_eq!(u, us[..], "u_i");
        }
    }

    #[test]
    fn the_commitment_and_expansion_unmask_to_the_plain_code() {
        let p128 = [Profile::<L128>::FAST, Profile::<L128>::SMALL];
        alike::<L128, Hashed, 2>(&p128[..1], 140);
        alike::<L128, Hashed, 3>(&p128[..1], 140);
        alike::<L128, Plain, 2>(&p128[..1], 140);
        alike::<L192, Hashed, 2>(&[Profile::<L192>::FAST], 220);
        alike::<L256, Plain, 2>(&[Profile::<L256>::FAST], 290);
    }

    /// FAEST-128s: 22,528 leaves, one share count, ignored by default (some seconds).
    #[test]
    #[ignore = "seconds: run with --ignored"]
    fn the_small_profile_alike() {
        alike::<L128, Hashed, 2>(&[Profile::<L128>::SMALL], 140);
    }
}
