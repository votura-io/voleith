//! The vector commitment of FAEST and `ConvertToVOLE` on a root in `N` shares (`crate::bavc`,
//! `crate::vole`), streamed: the tree is walked from the root so that its leaves come in the order
//! of their positions, and each leaf is committed and expanded as it comes, so that what is kept
//! is a path of the tree, a window of leaves, the rows of $`V`$ and the $`u_i`$ in shares, and the
//! hashes of the instances' commitments. The opening recomputes the nodes it needs from the root.
//!
//! Every seed keys the PRG through the masked AES in counter mode ([`super::aes::Ctr`]): a node's
//! children, a leaf's seed and what its commitment hashes, a leaf's expansion. LeafHash, linear in
//! the leaf's bits under a public key, runs share by share, and the commitment is unmasked as it is
//! made, being public. The sums of `ConvertToVOLE` run share by share, each leaf's expansion added
//! to every row of its instance through a mask of the bit of its index, so that the work does not
//! depend on the index.
//!
//! Shuffling: the leaves come in windows of [`WINDOW`] consecutive positions, and the leaves of a
//! window are committed and expanded in a random order, drawn masked by side-channel-toolkit's
//! `shuffle::Permutation`, so that a trace does not show which leaf a stretch of it handles. The
//! commitments go into H1 in their order afterwards.
//!
//! Fault checks: every counter block is checked before it is encrypted (in `Ctr::stream`), and the
//! blocks of each node's expansion are checked pairwise distinct on their shares, the result one
//! bit unmasked at the end ([`Check`]). A skipped counter step makes a node's two children equal,
//! which gives the key with a valid signature (Jendral and Dubrova, TCHES 2026(1)), so that the
//! verification of the signature cannot see it.

use super::{Fault, aes::Ctr, and_words, per_share, per_share_deep};
use crate::{
    bavc::{self, Hashed, LeafCursor, Leaves, Plain},
    keep::Buf,
    level::{Bytes, Level},
    oracle::{Oracle, XofHasher},
    prg::{self, Iv},
    profile::Profile,
    vole::{self, LevelRows, Rows},
};
use alloc::{vec, vec::Vec};
use side_channel_toolkit::shuffle::Permutation;

/// The leaves of a window: those committed and expanded in a random order.
pub(crate) const WINDOW: usize = 16;

/// A seed in shares: share `s` in `[s]`.
pub(crate) type Seed<L, const N: usize> = [<L as Level>::Seed; N];

/// The bytes of each share of `seed`.
#[inline(always)]
fn refs<L: Level, const N: usize>(seed: &Seed<L, N>) -> [&[u8]; N] {
    core::array::from_fn(|s| seed[s].as_bytes())
}

/// `seed` wiped, share by share.
fn wipe_seed<L: Level, const N: usize>(seed: &mut Seed<L, N>) {
    per_share::<N>(|s| zeroize::Zeroize::zeroize(seed[s].as_bytes_mut()));
}

/// The leaves of the vector commitment on keys in shares: what a leaf's key gives.
pub(crate) trait MaskedLeaves<L: Level>: Leaves<L> {
    /// The leaf of instance `inst` whose key is `key`, in shares: its seed into `seed`, share by
    /// share, and its commitment, public, unmasked.
    ///
    /// # Errors
    /// [`Fault`] from the PRG's check of its counters.
    fn leaf<const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        ukey: &Self::Key,
        inst: usize,
        key: &[&[u8]; N],
        seed: &mut Seed<L, N>,
        rng: &mut impl FnMut() -> u64,
    ) -> Result<Self::Com, Fault>;
}

impl Hashed {
    /// The leaf of instance `inst` whose key is `key`, in shares: `PRG(key, iv, tweak)` of
    /// $`4\lambda`$ bits, the seed into `seed` and LeafHash of the seed and the next $`3\lambda`$
    /// bits under the instance's key into `com`, share by share. The commitment stays in shares.
    ///
    /// # Errors
    /// [`Fault`] from the PRG's check of its counters.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn leaf_shares<L: Level, const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        ukey: &L::LeafCom,
        inst: usize,
        key: &[&[u8]; N],
        seed: &mut Seed<L, N>,
        com: &mut [L::LeafCom; N],
        rng: &mut impl FnMut() -> u64,
    ) -> Result<(), Fault> {
        let lb = L::LAMBDA / 8;
        let tweak = (inst + profile.leaves() - 1) as u32;
        let mut bits = Ctr::new(key, rng).stream(&prg::first_block(iv, tweak), 4 * lb, rng)?;
        per_share_deep::<N>(|s| {
            seed[s].as_bytes_mut().copy_from_slice(&bits[s][..lb]);
            com[s].as_bytes_mut().copy_from_slice(&bits[s][lb..4 * lb]);
            L::leaf_hashes(
                ukey,
                core::slice::from_ref(&seed[s]),
                core::slice::from_mut(&mut com[s]),
            );
            zeroize::Zeroize::zeroize(&mut bits[s]);
        });
        Ok(())
    }
}

impl<L: Level> MaskedLeaves<L> for Hashed {
    /// [`Hashed::leaf_shares`], the commitment then unmasked, being public.
    fn leaf<const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        ukey: &L::LeafCom,
        inst: usize,
        key: &[&[u8]; N],
        seed: &mut Seed<L, N>,
        rng: &mut impl FnMut() -> u64,
    ) -> Result<L::LeafCom, Fault> {
        let mut shares = [L::LeafCom::ZERO; N];
        Self::leaf_shares::<L, N>(profile, iv, ukey, inst, key, seed, &mut shares, rng)?;
        let mut com = L::LeafCom::ZERO;
        per_share::<N>(|s| {
            for (c, x) in com.as_bytes_mut().iter_mut().zip(shares[s].as_bytes()) {
                *c ^= x;
            }
            zeroize::Zeroize::zeroize(shares[s].as_bytes_mut());
        });
        Ok(com)
    }
}

impl<L: Level> MaskedLeaves<L> for Plain {
    /// A leaf's key is its seed, and `PRG(key, iv, tweak)` of $`2\lambda`$ bits its commitment.
    fn leaf<const N: usize>(
        profile: &Profile<L>,
        iv: &Iv,
        _ukey: &(),
        inst: usize,
        key: &[&[u8]; N],
        seed: &mut Seed<L, N>,
        rng: &mut impl FnMut() -> u64,
    ) -> Result<L::Com, Fault> {
        let lb = L::LAMBDA / 8;
        let tweak = (inst + profile.leaves() - 1) as u32;
        let mut bits = Ctr::new(key, rng).stream(&prg::first_block(iv, tweak), 2 * lb, rng)?;
        let mut com = L::Com::ZERO;
        per_share::<N>(|s| {
            seed[s].as_bytes_mut().copy_from_slice(key[s]);
            for (c, x) in com.as_bytes_mut().iter_mut().zip(&bits[s]) {
                *c ^= x;
            }
            zeroize::Zeroize::zeroize(&mut bits[s]);
        });
        Ok(com)
    }
}

/// The check that no node of the tree has two equal blocks of 16 bytes in its expansion: on the
/// shares, by ANDs of side-channel-toolkit's gadget, so that nothing about the nodes but the one
/// bit of the result is unmasked, and only at the end, where it is 1 unless a fault struck.
pub(crate) struct Check<const N: usize> {
    /// Bit 0 in shares: 1 while every pair of blocks checked differed.
    ok: [u32; N],
}

impl<const N: usize> Check<N> {
    pub(crate) fn new() -> Self {
        let mut ok = [0u32; N];
        ok[0] = 1;
        Self { ok }
    }

    /// The blocks of 16 bytes of `stream` (each share `16 k` bytes long) checked pairwise
    /// distinct.
    pub(crate) fn distinct(&mut self, stream: &[Vec<u8>; N], rng: &mut impl FnMut() -> u64) {
        let blocks = stream[0].len() / 16;
        for a in 0..blocks {
            for b in a + 1..blocks {
                self.differ(stream, a, b, rng);
            }
        }
    }

    /// Blocks `a` and `b` of `stream` checked different: the AND of the 128 bits of the
    /// complement of their sum is 1 exactly when they are equal, three ANDs of words and five of
    /// a word with itself shifted (bits of other positions, so the shares of one bit never meet),
    /// then its complement into [`Self::ok`] by a ninth.
    fn differ(&mut self, stream: &[Vec<u8>; N], a: usize, b: usize, rng: &mut impl FnMut() -> u64) {
        let word = |s: usize, block: usize, w: usize| {
            let at = 16 * block + 4 * w;
            u32::from_le_bytes([
                stream[s][at],
                stream[s][at + 1],
                stream[s][at + 2],
                stream[s][at + 3],
            ])
        };
        // the complement of the sum of the two blocks, word by word (share 0 complemented)
        let mut x = [[0u32; N]; 4];
        per_share::<N>(|s| {
            for (w, xw) in x.iter_mut().enumerate() {
                let d = word(s, a, w) ^ word(s, b, w);
                xw[s] = if s == 0 { !d } else { d };
            }
        });
        let mut t = [[0u32; N]; 3];
        {
            let [t0, t1, t2] = &mut t;
            and_words(&x[0], &x[1], rng, t0);
            and_words(&x[2], &x[3], rng, t1);
            and_words(t0, t1, rng, t2);
        }
        // the AND of the 32 bits of t[2] into its bit 0, by halves
        let (mut cur, mut next) = ([0u32; N], [0u32; N]);
        per_share::<N>(|s| cur[s] = t[2][s]);
        let mut shifted = [0u32; N];
        for shift in [16, 8, 4, 2, 1] {
            per_share::<N>(|s| shifted[s] = cur[s] >> shift);
            and_words(&cur, &shifted, rng, &mut next);
            per_share::<N>(|s| cur[s] = next[s]);
        }
        // not equal, into the check
        per_share::<N>(|s| {
            if s == 0 {
                cur[0] = !cur[0];
            }
        });
        and_words(&self.ok, &cur, rng, &mut next);
        let ok = &mut self.ok;
        per_share::<N>(|s| {
            ok[s] = next[s];
            x.iter_mut().for_each(|w| w[s] = 0);
            t.iter_mut().for_each(|w| w[s] = 0);
            cur[s] = 0;
            next[s] = 0;
            shifted[s] = 0;
        });
    }

    /// Whether every pair of blocks checked differed: the one bit unmasked.
    pub(crate) fn passed(&self) -> bool {
        let mut bit = 0;
        per_share::<N>(|s| bit ^= self.ok[s] & 1);
        bit == 1
    }
}

/// The children of the node at `p` whose key is `key`, in shares: `PRG(key, iv, p)` of
/// $`2\lambda`$ bits, the left child its first $`\lambda`$ bits, the right one the next, into
/// `left` and `right`, the blocks of the expansion checked distinct.
fn children<L: Level, const N: usize>(
    key: &Seed<L, N>,
    iv: &Iv,
    p: usize,
    check: &mut Check<N>,
    left: &mut Seed<L, N>,
    right: &mut Seed<L, N>,
    rng: &mut impl FnMut() -> u64,
) -> Result<(), Fault> {
    let lb = L::LAMBDA / 8;
    let mut out =
        Ctr::new(&refs::<L, N>(key), rng).stream(&prg::first_block(iv, p as u32), 2 * lb, rng)?;
    #[cfg(test)]
    if super::INJECT.with(core::cell::Cell::get) == 2 {
        per_share::<N>(|s| {
            let (head, tail) = out[s].split_at_mut(16);
            tail[..16].copy_from_slice(head);
        });
    }
    check.distinct(&out, rng);
    per_share::<N>(|s| {
        left[s].as_bytes_mut().copy_from_slice(&out[s][..lb]);
        right[s].as_bytes_mut().copy_from_slice(&out[s][lb..2 * lb]);
        zeroize::Zeroize::zeroize(&mut out[s]);
    });
    Ok(())
}

/// A stack of nodes in shares: their positions, and each share's keys apart.
struct Stack<L: Level, const N: usize> {
    pos: Vec<usize>,
    keys: [Vec<L::Seed>; N],
}

impl<L: Level, const N: usize> Stack<L, N> {
    fn new(capacity: usize) -> Self {
        Self {
            pos: Vec::with_capacity(capacity),
            keys: core::array::from_fn(|_| Vec::with_capacity(capacity)),
        }
    }

    fn push(&mut self, p: usize, key: &Seed<L, N>) {
        self.pos.push(p);
        let keys = &mut self.keys;
        per_share::<N>(|s| keys[s].push(key[s]));
    }

    /// The last node, its key into `key`.
    fn pop(&mut self, key: &mut Seed<L, N>) -> Option<usize> {
        let p = self.pos.pop()?;
        let keys = &mut self.keys;
        per_share::<N>(|s| {
            let mut k = keys[s].pop().expect("a key for each position");
            key[s] = k;
            zeroize::Zeroize::zeroize(k.as_bytes_mut());
        });
        Some(p)
    }
}

impl<L: Level, const N: usize> Drop for Stack<L, N> {
    fn drop(&mut self) {
        let keys = &mut self.keys;
        per_share::<N>(|s| {
            for k in keys[s].iter_mut() {
                zeroize::Zeroize::zeroize(k.as_bytes_mut());
            }
        });
    }
}

/// The depth of the deepest leaves of a tree of `l` leaves: those at positions $`2^D - 1`$ to
/// $`2l - 2`$, the others one level above, at $`l - 1`$ to $`2^D - 2`$.
fn deepest(l: usize) -> usize {
    (2 * l - 1).ilog2() as usize
}

/// Whether the subtree of `p` holds a leaf of depth `depth` in a tree of `l` leaves.
fn holds(p: usize, depth: usize, l: usize) -> bool {
    let d = (p + 1).ilog2() as usize;
    if d > depth {
        return false;
    }
    let lo = ((p + 1) << (depth - d)) - 1;
    let hi = ((p + 2) << (depth - d)) - 2;
    let first = (l - 1).max((1 << depth) - 1);
    let last = (2 * l - 2).min((2 << depth) - 2);
    first <= last && lo <= last && hi >= first
}

/// The leaves of the tree from the root `root`, in shares, to `put` in the order of their
/// positions: two walks from the root, left to right, the first to the leaves one level above the
/// deepest, whose positions come first, the second to the deepest. The nodes above both kinds
/// expand in both walks. A path of the tree is kept, not the tree.
fn walk<L: Level, R: FnMut() -> u64, const N: usize>(
    profile: &Profile<L>,
    root: &Seed<L, N>,
    iv: &Iv,
    check: &mut Check<N>,
    rng: &mut R,
    mut put: impl FnMut(&Seed<L, N>, &mut R) -> Result<(), Fault>,
) -> Result<(), Fault> {
    let l = profile.leaves();
    let d = deepest(l);
    let mut stack = Stack::<L, N>::new(d + 2);
    let mut key: Seed<L, N> = [L::Seed::ZERO; N];
    let mut left: Seed<L, N> = [L::Seed::ZERO; N];
    let mut right: Seed<L, N> = [L::Seed::ZERO; N];
    let mut result = Ok(());
    'walks: for depth in [d - 1, d] {
        if !holds(0, depth, l) {
            continue;
        }
        stack.push(0, root);
        while let Some(p) = stack.pop(&mut key) {
            if p >= l - 1 {
                result = put(&key, rng);
            } else {
                result = children::<L, N>(&key, iv, p, check, &mut left, &mut right, rng);
                if result.is_ok() {
                    if holds(2 * p + 2, depth, l) {
                        stack.push(2 * p + 2, &right);
                    }
                    if holds(2 * p + 1, depth, l) {
                        stack.push(2 * p + 1, &left);
                    }
                }
            }
            if result.is_err() {
                break 'walks;
            }
        }
    }
    wipe_seed::<L, N>(&mut key);
    wipe_seed::<L, N>(&mut left);
    wipe_seed::<L, N>(&mut right);
    result
}

/// The sum of `x` into `acc`.
#[inline(always)]
fn xor_into(acc: &mut [u8], x: &[u8]) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= b;
    }
}

/// The leaf `j` of instance `i`, whose seed is `seed`, expanded and added share by share to
/// $`u_i`$ and to each row of its instance, through a mask of the bit of `j` (the plain code adds
/// it to the rows of the set bits only): `PRG(seed, iv, i + 2^31)` of `lhat` bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_leaf<L: Level, const N: usize>(
    profile: &Profile<L>,
    seed: &Seed<L, N>,
    iv: &Iv,
    i: usize,
    j: usize,
    lhat: usize,
    rows: &mut [LevelRows<L>; N],
    us: &mut [Buf<u8>; N],
    rng: &mut impl FnMut() -> u64,
) -> Result<(), Fault> {
    let first = prg::first_block(iv, i as u32 + vole::TWEAK_OFFSET);
    let (depth, row0) = (profile.depth(i), profile.bit_offset(i));
    let mut r = Ctr::new(&refs::<L, N>(seed), rng).stream(&first, lhat, rng)?;
    per_share::<N>(|s| {
        xor_into(&mut us[s][i * lhat..(i + 1) * lhat], &r[s]);
        for d in 0..depth {
            let m = core::hint::black_box(0u8.wrapping_sub(((j >> d) & 1) as u8));
            for (a, b) in rows[s].row_mut(row0 + d).iter_mut().zip(&r[s]) {
                *a ^= b & m;
            }
        }
        zeroize::Zeroize::zeroize(&mut r[s]);
    });
    Ok(())
}

/// The leaves of a window, in the order of their positions: each one's instance and index, and
/// its key in shares, each share's keys apart.
struct Window<L: Level, const N: usize> {
    at: Vec<(usize, usize)>,
    keys: [Vec<L::Seed>; N],
}

impl<L: Level, const N: usize> Window<L, N> {
    fn new() -> Self {
        Self {
            at: Vec::with_capacity(WINDOW),
            keys: core::array::from_fn(|_| Vec::with_capacity(WINDOW)),
        }
    }

    fn push(&mut self, i: usize, j: usize, key: &Seed<L, N>) {
        self.at.push((i, j));
        let keys = &mut self.keys;
        per_share::<N>(|s| keys[s].push(key[s]));
    }

    /// The window's leaves committed and expanded, in a random order with `shuffle`, then their
    /// commitments into their instances' H1 in their order. The window is then empty.
    #[allow(clippy::too_many_arguments)]
    fn flush<K: MaskedLeaves<L>>(
        &mut self,
        profile: &Profile<L>,
        iv: &Iv,
        ukeys: &[K::Key],
        h1: &mut [XofHasher<L::Xof>],
        rows: &mut [LevelRows<L>; N],
        us: &mut [Buf<u8>; N],
        lhat: usize,
        shuffle: bool,
        rng: &mut impl FnMut() -> u64,
    ) -> Result<(), Fault> {
        let n = self.at.len();
        let mut order = Permutation::<WINDOW>::identity();
        if shuffle {
            Permutation::random_into(rng, &mut order);
        }
        let mut coms = [K::Com::ZERO; WINDOW];
        let mut seed: Seed<L, N> = [L::Seed::ZERO; N];
        let mut result = Ok(());
        for k in order.iter() {
            if k >= n {
                continue;
            }
            let (i, j) = self.at[k];
            let key: [&[u8]; N] = core::array::from_fn(|s| self.keys[s][k].as_bytes());
            result =
                K::leaf::<N>(profile, iv, &ukeys[i], i, &key, &mut seed, rng).and_then(|com| {
                    coms[k] = com;
                    expand_leaf::<L, N>(profile, &seed, iv, i, j, lhat, rows, us, rng)
                });
            if result.is_err() {
                break;
            }
        }
        wipe_seed::<L, N>(&mut seed);
        if result.is_ok() {
            for (k, &(i, _)) in self.at.iter().enumerate() {
                h1[i].update(coms[k].as_bytes());
            }
        }
        let keys = &mut self.keys;
        per_share::<N>(|s| {
            for key in keys[s].iter_mut() {
                zeroize::Zeroize::zeroize(key.as_bytes_mut());
            }
            keys[s].clear();
        });
        self.at.clear();
        result
    }
}

impl<L: Level, const N: usize> Drop for Window<L, N> {
    /// The keys wiped, share by share: a fault check that stops the walk leaves the window full.
    fn drop(&mut self) {
        let keys = &mut self.keys;
        per_share::<N>(|s| {
            for key in keys[s].iter_mut() {
                zeroize::Zeroize::zeroize(key.as_bytes_mut());
            }
        });
    }
}

/// The vector commitment and the small VOLEs of a root in shares: `com`, public, and share by
/// share the rows of $`V`$ and the $`u_i`$ (`tau` of $`\hat\ell / 8`$ bytes), laid out as
/// `crate::vole::expand` lays out the whole.
pub(crate) struct Vole<L: Level, const N: usize> {
    /// The commitment `h`, public.
    pub(crate) com: L::Com,
    /// The rows of $`V`$, a share each.
    pub(crate) rows: [LevelRows<L>; N],
    /// The $`u_i`$, a share each.
    pub(crate) us: [Buf<u8>; N],
}

/// `BAVC.Commit(r, iv)` with the leaves `K` and `ConvertToVOLE` of every instance, on the root `r`
/// in shares (share `s` in `r[s]`), streamed, with the leaves of each window in a random order
/// with `shuffle`.
///
/// # Errors
/// [`Fault`] if a check of the counters or of the tree's nodes failed.
pub(crate) fn commit<L: Level, K: MaskedLeaves<L>, const N: usize>(
    profile: &Profile<L>,
    r: &[&[u8]; N],
    iv: &Iv,
    lhat_bytes: usize,
    shuffle: bool,
    rng: &mut impl FnMut() -> u64,
) -> Result<Vole<L, N>, Fault> {
    let (lhat, tau) = (lhat_bytes, profile.tau());
    let ukeys = K::keys(profile, iv);
    let mut h1: Vec<XofHasher<L::Xof>> = (0..tau).map(|_| XofHasher::new(Oracle::H1)).collect();
    let mut rows: [LevelRows<L>; N] = core::array::from_fn(|_| Rows::zero(lhat, L::LAMBDA, true));
    let mut us: [Buf<u8>; N] = core::array::from_fn(|_| Buf::zeroed(tau * lhat, true));
    let mut root: Seed<L, N> = [L::Seed::ZERO; N];
    per_share::<N>(|s| root[s].as_bytes_mut().copy_from_slice(r[s]));
    let mut check = Check::<N>::new();
    let mut cursor = LeafCursor::new(profile);
    let mut window = Window::<L, N>::new();
    let walked = walk::<L, _, N>(profile, &root, iv, &mut check, rng, |key, rng| {
        let (i, j) = cursor.next();
        window.push(i, j, key);
        if window.at.len() == WINDOW {
            window.flush::<K>(
                profile, iv, &ukeys, &mut h1, &mut rows, &mut us, lhat, shuffle, rng,
            )
        } else {
            Ok(())
        }
    });
    let flushed = walked.and_then(|()| {
        window.flush::<K>(
            profile, iv, &ukeys, &mut h1, &mut rows, &mut us, lhat, shuffle, rng,
        )
    });
    wipe_seed::<L, N>(&mut root);
    flushed?;
    if !check.passed() {
        return Err(Fault);
    }
    let hashes: Vec<L::Com> = h1
        .into_iter()
        .map(|h| {
            let mut c = L::Com::ZERO;
            h.finish().read(c.as_bytes_mut());
            c
        })
        .collect();
    Ok(Vole {
        com: bavc::hash_of_hashes::<L>(&hashes),
        rows,
        us,
    })
}

/// The opening of the vector commitment of a root in shares at a challenge.
pub(crate) struct Opened<L: Level, K: Leaves<L>> {
    /// The hidden leaves' commitments, instance by instance.
    pub(crate) coms: Vec<K::Com>,
    /// The revealed nodes, unmasked, in the order of the encoding: by position, from the last.
    pub(crate) nodes: Vec<L::Seed>,
}

/// `BAVC.Open` of the commitment of the root `r` in shares at `i_delta`: the nodes on the hidden
/// paths expand again from the root, those beside the paths are unmasked, being revealed, and the
/// hidden leaves are committed again. The challenge must fit `T_open` (`bavc::opening_fits`).
///
/// # Errors
/// [`Fault`] if a check of the counters or of the nodes failed.
pub(crate) fn open<L: Level, K: MaskedLeaves<L>, const N: usize>(
    profile: &Profile<L>,
    r: &[&[u8]; N],
    iv: &Iv,
    i_delta: &[usize],
    rng: &mut impl FnMut() -> u64,
) -> Result<Opened<L, K>, Fault> {
    let l = profile.leaves();
    let marked = bavc::hidden_paths(profile, i_delta);
    let ukeys = K::keys(profile, iv);
    let hidden: Vec<usize> = i_delta
        .iter()
        .enumerate()
        .map(|(i, &d)| profile.pos_in_tree(i, d))
        .collect();
    let mut coms = vec![K::Com::ZERO; i_delta.len()];
    let mut revealed: Vec<(usize, L::Seed)> = Vec::with_capacity(profile.t_open() + 1);
    let mut check = Check::<N>::new();
    let mut stack = Stack::<L, N>::new(deepest(l) + 2);
    let mut key: Seed<L, N> = [L::Seed::ZERO; N];
    let mut left: Seed<L, N> = [L::Seed::ZERO; N];
    let mut right: Seed<L, N> = [L::Seed::ZERO; N];
    let mut seed: Seed<L, N> = [L::Seed::ZERO; N];
    per_share::<N>(|s| key[s].as_bytes_mut().copy_from_slice(r[s]));
    stack.push(0, &key);
    let mut result = Ok(());
    while let Some(p) = stack.pop(&mut key) {
        if p >= l - 1 {
            let i = hidden.iter().position(|&h| h == p).expect("a hidden leaf");
            let key_refs = refs::<L, N>(&key);
            result = K::leaf::<N>(profile, iv, &ukeys[i], i, &key_refs, &mut seed, rng).map(|c| {
                coms[i] = c;
            });
        } else {
            result = children::<L, N>(&key, iv, p, &mut check, &mut left, &mut right, rng);
            if result.is_ok() {
                for (c, child) in [(2 * p + 2, &right), (2 * p + 1, &left)] {
                    if marked.binary_search(&c).is_ok() {
                        stack.push(c, child);
                    } else {
                        // revealed: public, unmasked as its shares come
                        let mut x = L::Seed::ZERO;
                        per_share::<N>(|s| xor_into(x.as_bytes_mut(), child[s].as_bytes()));
                        revealed.push((c, x));
                    }
                }
            }
        }
        if result.is_err() {
            break;
        }
    }
    for k in [&mut key, &mut left, &mut right, &mut seed] {
        wipe_seed::<L, N>(k);
    }
    result?;
    if !check.passed() {
        return Err(Fault);
    }
    revealed.sort_unstable_by_key(|&(p, _)| core::cmp::Reverse(p));
    Ok(Opened {
        coms,
        nodes: revealed.into_iter().map(|(_, x)| x).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        level::{L128, L192, L256},
        masked::{INJECT, test_rng},
        profile::Profile,
    };

    /// `x` in `N` shares, the first `N - 1` random.
    fn share<L: Level, const N: usize>(x: &L::Seed, rng: &mut impl FnMut() -> u64) -> Seed<L, N> {
        let mut s: Seed<L, N> = [L::Seed::ZERO; N];
        let mut first = *x;
        for share in s.iter_mut().skip(1) {
            for b in share.as_bytes_mut() {
                *b = rng() as u8;
            }
            for (f, b) in first.as_bytes_mut().iter_mut().zip(share.as_bytes()) {
                *f ^= b;
            }
        }
        s[0] = first;
        s
    }

    /// A challenge whose opening fits, found as the prover finds one: random indices until one
    /// fits.
    fn challenge<L: Level>(profile: &Profile<L>, rng: &mut impl FnMut() -> u64) -> Vec<usize> {
        loop {
            let i_delta: Vec<usize> = (0..profile.tau())
                .map(|i| (rng() as usize) % profile.leaves_of(i))
                .collect();
            if bavc::opening_fits(profile, &i_delta) {
                return i_delta;
            }
        }
    }

    /// The commitment, the expansion and an opening against the plain code, for the profiles of a
    /// level with the leaves `K`, with and without shuffling.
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
            let (v, us) = vole::expand::<L>(profile, &plain.seeds, &iv, lhat_bytes);
            let shares = share::<L, N>(&r, &mut rng);
            let refs: [&[u8]; N] = core::array::from_fn(|s| shares[s].as_bytes());
            for shuffle in [false, true] {
                let masked = commit::<L, K, N>(profile, &refs, &iv, lhat_bytes, shuffle, &mut rng)
                    .expect("no fault");
                assert!(masked.com == plain.com, "com");
                for b in 0..L::LAMBDA {
                    let row: Vec<u8> = (0..lhat_bytes)
                        .map(|k| masked.rows.iter().fold(0, |acc, rows| acc ^ rows.row(b)[k]))
                        .collect();
                    assert_eq!(row, v.row(b), "row {b}");
                }
                let u: Vec<u8> = (0..us.len())
                    .map(|k| masked.us.iter().fold(0, |acc, u| acc ^ u[k]))
                    .collect();
                assert_eq!(u, us[..], "u_i");
            }
            let i_delta = challenge(profile, &mut rng);
            let expect = bavc::open(profile, &plain.decom, &i_delta).expect("an opening");
            let opened =
                open::<L, K, N>(profile, &refs, &iv, &i_delta, &mut rng).expect("no fault");
            assert!(opened.coms[..] == expect.coms[..], "hidden coms");
            assert!(opened.nodes[..] == expect.nodes[..], "revealed nodes");
        }
    }

    #[test]
    fn the_commitment_expansion_and_opening_unmask_to_the_plain_code() {
        let p128 = [Profile::<L128>::FAST];
        alike::<L128, Hashed, 2>(&p128, 140);
        alike::<L128, Hashed, 3>(&p128, 140);
        alike::<L128, Plain, 2>(&p128, 140);
        alike::<L192, Hashed, 2>(&[Profile::<L192>::FAST], 220);
        alike::<L256, Plain, 2>(&[Profile::<L256>::FAST], 290);
    }

    /// FAEST-128s and FAEST-256s: 22,528 leaves and more, ignored by default (some seconds).
    #[test]
    #[ignore = "seconds: run with --ignored"]
    fn the_small_profile_alike() {
        alike::<L128, Hashed, 2>(&[Profile::<L128>::SMALL], 140);
        alike::<L256, Hashed, 2>(&[Profile::<L256>::SMALL], 290);
    }

    /// The walks give every leaf once, in the order of the positions, for trees of all sizes.
    #[test]
    fn the_walks_give_each_leaf_once_in_order() {
        for l in 2..300usize {
            let d = deepest(l);
            let mut seen = Vec::new();
            for depth in [d - 1, d] {
                if !holds(0, depth, l) {
                    continue;
                }
                let mut stack = vec![0usize];
                while let Some(p) = stack.pop() {
                    if p >= l - 1 {
                        seen.push(p);
                    } else {
                        for c in [2 * p + 2, 2 * p + 1] {
                            if holds(c, depth, l) {
                                stack.push(c);
                            }
                        }
                    }
                }
            }
            assert_eq!(seen, (l - 1..2 * l - 1).collect::<Vec<_>>(), "{l} leaves");
        }
    }

    /// Two equal blocks in a node's expansion, as a skipped counter step gives: the check of the
    /// tree's nodes, on the shares, finds them, and the check of the counters finds the skip.
    #[test]
    fn equal_children_are_detected() {
        let mut rng = test_rng(8);
        let profile = Profile::<L128>::FAST;
        let r = [7u8; 16];
        let shares = share::<L128, 2>(&r, &mut rng);
        let refs: [&[u8]; 2] = core::array::from_fn(|s| shares[s].as_bytes());
        let iv = [1u8; 16];
        for fault in [2, 1] {
            INJECT.with(|f| f.set(fault));
            let faulted = commit::<L128, Hashed, 2>(&profile, &refs, &iv, 140, true, &mut rng);
            INJECT.with(|f| f.set(0));
            assert!(matches!(faulted, Err(Fault)), "fault {fault}");
        }
        let mut check = Check::<2>::new();
        let stream: [Vec<u8>; 2] = [vec![5u8; 32], vec![9u8; 32]];
        check.distinct(&stream, &mut rng);
        assert!(!check.passed(), "two equal blocks");
        let mut check = Check::<3>::new();
        let stream: [Vec<u8>; 3] = core::array::from_fn(|_| (0..48).map(|_| rng() as u8).collect());
        check.distinct(&stream, &mut rng);
        assert!(check.passed(), "three random blocks");
    }
}
