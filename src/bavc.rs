//! The batch all-but-one vector commitment of FAEST v2 (specification §5.1, faest-rs
//! `bavc::Bavc`), at every level: one GGM tree whose $`L`$ leaves are interleaved over the
//! $`\tau`$ small VOLE instances, leaf commitments with a universal hash, and an opening of all
//! leaves but one per instance whose size is bounded by `T_open` nodes. The level gives the PRG,
//! LeafHash and the oracles (`level::Level`'s hidden items). FAEST-EM's leaves commit with the PRG
//! alone ([`Plain`], FAEST v3 Fig. 5.3), which the functions `*_with` take.
//!
//! The tree is not kept. Its leaf keys are expanded subtree by subtree into one buffer of $`L`$
//! seeds in the order of the instances, each key becomes its leaf's seed there as the leaves are
//! committed, and H1 hashes the commitments of four instances in step as they come
//! (`sponge::Sponge4`). The opening expands again, from the root, the paths of the hidden leaves.

use alloc::{vec, vec::Vec};
use core::marker::PhantomData;

use crate::{
    keep::{Buf, Kept},
    level::{Bytes, L128, Level, Wiped},
    oracle::{Oracle, XofHasher},
    par,
    prg::{Iv, LEAVES, NODES},
    profile::Profile,
    sponge::Sponge4,
};

/// A seed or a node key at $`\lambda = 128`$.
pub type Seed = <L128 as Level>::Seed;
/// A leaf commitment at $`\lambda = 128`$ ($`3\lambda`$ bits).
pub type LeafCommitment = <L128 as Level>::LeafCom;

/// How the leaves of the tree commit (FAEST v3, Fig. 5.3): with `LeafHash` of a key per
/// instance ([`Hashed`], FAEST and voleith's proofs) or with the PRG alone ([`Plain`], FAEST-EM).
pub trait Leaves<L: Level>: Sized + 'static {
    /// A leaf commitment.
    type Com: Bytes + Kept + Sync;
    /// The key of the commitments of an instance's leaves.
    type Key: Copy + Send + Sync;

    /// The keys of the instances.
    fn keys(profile: &Profile<L>, iv: &Iv) -> Vec<Self::Key>;

    /// Commits four leaves of instance `inst`, whose keys `leaves` holds: their commitments
    /// into `coms`, and each key replaced by its leaf's seed. `hidden` is the verifier's hidden
    /// leaf, its place among them and its commitment from the opening: its key is unknown, its
    /// commitment is that one, and its seed is left zero.
    fn commit_batch(
        profile: &Profile<L>,
        iv: &Iv,
        key: &Self::Key,
        inst: usize,
        leaves: &mut [L::Seed; LEAVES],
        coms: &mut [Self::Com; LEAVES],
        hidden: Option<(usize, &Self::Com)>,
    );
}

/// The leaves of FAEST and of voleith's proofs: `PRG(key, iv, tweak)` gives $`4\lambda`$ bits,
/// whose first $`\lambda`$ are the leaf seed and whose `LeafHash` under the instance's key is the
/// commitment, $`3\lambda`$ bits.
pub struct Hashed;

/// The leaves of FAEST-EM (`FAEST-EM.LeafCommit`): a leaf's key is its seed, and
/// `PRG(key, iv, tweak)` of $`2\lambda`$ bits its commitment.
pub struct Plain;

/// What the prover keeps to open: the root key, secret and wiped on drop, and the IV, from which
/// the opening expands again the paths of the hidden leaves.
pub struct Decommitment<L: Level = L128, K: Leaves<L> = Hashed> {
    r: Wiped<L::Seed>,
    iv: Iv,
    leaves: PhantomData<K>,
}

/// The result of a commitment: `com` ($`2\lambda`$ bits), the decommitment and the leaf seeds
/// in the order of the instances.
pub struct Commitment<L: Level = L128, K: Leaves<L> = Hashed> {
    /// The commitment `h`.
    pub com: L::Com,
    /// What the opening needs.
    pub decom: Decommitment<L, K>,
    /// The seeds of the leaves, instance by instance: secret, wiped when they go back.
    pub seeds: Buf<L::Seed>,
}

/// An opening: the commitments of the hidden leaves and the revealed nodes, in the order of the
/// encoding (`decom_i`), before padding.
pub struct Opening<L: Level = L128, K: Leaves<L> = Hashed> {
    /// The commitments of the $`\tau`$ hidden leaves.
    pub coms: Vec<K::Com>,
    /// The revealed nodes.
    pub nodes: Vec<L::Seed>,
}

/// `LeafCommit(key, iv, tweak, uhash)`: `PRG(key, iv, tweak)` gives $`4\lambda`$ bits, whose
/// first $`\lambda`$ are the leaf seed and whose `LeafHash` is the commitment.
pub fn leaf_commit<L: Level>(
    key: &L::Seed,
    iv: &Iv,
    tweak: u32,
    uhash: &L::LeafCom,
) -> (L::Seed, L::LeafCom) {
    let [bits] = L::leaf_bits(&[*key], iv, tweak);
    commitment_of::<L>(&bits, uhash)
}

/// The seed and the commitment of a leaf from the bits of its PRG.
#[inline]
fn commitment_of<L: Level>(bits: &L::LeafBits, uhash: &L::LeafCom) -> (L::Seed, L::LeafCom) {
    let (seed, rest) = split_leaf::<L>(bits);
    let mut coms = [rest];
    L::leaf_hashes(uhash, &[seed], &mut coms);
    (seed, coms[0])
}

/// The seed (the first $`\lambda`$ bits) and the $`3\lambda`$ bits that LeafHash adds to its
/// product, of the bits of a leaf's PRG.
#[inline(always)]
fn split_leaf<L: Level>(bits: &L::LeafBits) -> (L::Seed, L::LeafCom) {
    let bytes = bits.as_bytes();
    let mut seed = L::Seed::ZERO;
    let mut rest = L::LeafCom::ZERO;
    let n = seed.as_bytes().len();
    seed.as_bytes_mut().copy_from_slice(&bytes[..n]);
    rest.as_bytes_mut().copy_from_slice(&bytes[n..]);
    (seed, rest)
}

/// The height of the subtrees whose nodes expand together, from the depth `D - h` down to the
/// depth `D` of the shallow leaves: 256 positions of depth `D` each, 4 to 8 KiB of keys.
const SUBTREE_HEIGHT: u32 = 8;

/// The depth `D` of the shallow leaves: the tree of $`L`$ leaves has them at depths `D` and
/// `D + 1`, those of depth `D` from position $`L - 1`$ to $`2^{D+1} - 2`$, the others the
/// children of the nodes of depth `D` before position $`L - 1`$.
#[inline]
fn leaf_depth(l: usize) -> u32 {
    l.ilog2()
}

/// The children of up to [`NODES`] nodes at once: `keys[t]` at position `pos[t]`, for `t <
/// count`, with the tweak of its position, to `put(t, left, right)`. The places after `count` of
/// a short batch expand the first node again, whose output is dropped.
#[inline]
fn expand_batch<L: Level>(
    keys: &[L::Seed; NODES],
    pos: &[usize; NODES],
    count: usize,
    iv: &Iv,
    mut put: impl FnMut(usize, L::Seed, L::Seed),
) {
    if count == 0 {
        return;
    }
    let keys: [L::Seed; NODES] = core::array::from_fn(|t| keys[if t < count { t } else { 0 }]);
    let tweaks: [u32; NODES] = core::array::from_fn(|t| pos[if t < count { t } else { 0 }] as u32);
    for (t, [left, right]) in L::node_children(&keys, iv, &tweaks)
        .into_iter()
        .take(count)
        .enumerate()
    {
        put(t, left, right);
    }
}

/// Expands in place the nodes of `level`, where `keys[t]` holds the key of position
/// `first + t`, for `t` in `0..count`, those that `known` marks, into their children: those of
/// `keys[t]` into `keys[2 t]` and `keys[2 t + 1]`, positions `2 first + 1 + 2 t` and on, and
/// `known` likewise. From the last node to the first, so that no child overwrites a node still to
/// expand.
fn expand_level_in_place<L: Level>(
    keys: &mut [L::Seed],
    known: Option<&mut [bool]>,
    first: usize,
    count: usize,
    iv: &Iv,
) {
    let Some(known) = known else {
        // the prover's: every node known, a batch of consecutive nodes at a time
        let mut end = count;
        while end > 0 {
            let start = end.saturating_sub(NODES);
            let mut batch = [L::Seed::ZERO; NODES];
            batch[..end - start].copy_from_slice(&keys[start..end]);
            let pos: [usize; NODES] = core::array::from_fn(|t| first + start + t);
            expand_batch::<L>(&batch, &pos, end - start, iv, |t, left, right| {
                keys[2 * (start + t)] = left;
                keys[2 * (start + t) + 1] = right;
            });
            end = start;
        }
        return;
    };
    let mut end = count;
    while end > 0 {
        let start = end.saturating_sub(NODES);
        let mut batch = [L::Seed::ZERO; NODES];
        let mut pos = [0usize; NODES];
        let mut which = [0usize; NODES];
        let mut n = 0;
        for t in start..end {
            if known[t] {
                batch[n] = keys[t];
                pos[n] = first + t;
                which[n] = t;
                n += 1;
            }
        }
        // the children of the nodes from `start` on lie from 2 start on: clear their flags first,
        // the unknown ones stay so
        {
            let k = &mut *known;
            let was: [bool; NODES] = core::array::from_fn(|t| start + t < end && k[start + t]);
            for t in (start..end).rev() {
                k[2 * t] = was[t - start];
                k[2 * t + 1] = was[t - start];
                if !was[t - start] {
                    keys[2 * t] = L::Seed::ZERO;
                    keys[2 * t + 1] = L::Seed::ZERO;
                }
            }
        }
        expand_batch::<L>(&batch, &pos, n, iv, |b, left, right| {
            let t = which[b];
            keys[2 * t] = left;
            keys[2 * t + 1] = right;
        });
        end = start;
    }
}

/// Where the keys of the tree come from: the root key, the prover's, or the revealed nodes, the
/// verifier's, their positions and keys in the order of the positions.
enum Source<'a, L: Level> {
    Root(&'a L::Seed),
    Revealed(&'a [(usize, L::Seed)]),
}

/// Sets the keys of the revealed nodes among the `count` positions from `first`, `keys[t]` and
/// `known[t]` being those of position `first + t`.
fn reveal<L: Level>(
    revealed: &[(usize, L::Seed)],
    first: usize,
    count: usize,
    keys: &mut [L::Seed],
    known: &mut [bool],
) {
    let from = revealed.partition_point(|&(p, _)| p < first);
    for &(p, key) in revealed[from..]
        .iter()
        .take_while(|&&(p, _)| p < first + count)
    {
        keys[p - first] = key;
        known[p - first] = true;
    }
}

/// The key of every leaf into `out`, in the order of the instances, from `source`: the
/// verifier's hidden leaves, whose keys no revealed node gives, are zero. The runs of
/// [`leaf_runs`] go to the instances a run at a time, each instance's keys written one after the
/// other, so that the writes stay together.
fn leaf_keys<L: Level>(profile: &Profile<L>, iv: &Iv, source: &Source<'_, L>, out: &mut [L::Seed]) {
    let (l, tau, tau1) = (profile.leaves(), profile.tau(), profile.tau1());
    debug_assert_eq!(out.len(), l);
    let half = 1 << (profile.k() - 1);
    leaf_runs(profile, iv, source, |first, mut keys| {
        // the rank of the run's first leaf among the leaves: below tau half, tau instances share
        // each index, from there tau1
        let mut rank = first + 1 - l;
        while !keys.is_empty() {
            let (width, start, j0, end) = if rank < tau * half {
                (tau, 0, 0, tau * half)
            } else {
                (tau1, tau * half, half, usize::MAX)
            };
            let (run, rest) = keys.split_at(keys.len().min(end - rank));
            let rel = rank - start;
            for i in 0..width {
                let offset = profile.leaf_offset(i);
                // the run's first key of instance i, then every width-th
                let k0 = (i + width - rel % width) % width;
                let first_at = offset + j0 + (rel + k0) / width;
                for (at, key) in (first_at..).zip(run.iter().skip(k0).step_by(width)) {
                    out[at] = *key;
                }
            }
            rank += run.len();
            keys = rest;
        }
    });
}

/// The instance and the index of each leaf in turn, the leaves in the order of their positions
/// from $`L - 1`$ on: `Profile::pos_in_tree` backwards, counted rather than divided.
pub(crate) struct LeafCursor {
    i: usize,
    j: usize,
    /// The instances that have the current index: $`\tau`$ while it is below the half, then
    /// $`\tau_1`$.
    width: usize,
    half: usize,
    tau1: usize,
}

impl LeafCursor {
    pub(crate) fn new<L: Level>(profile: &Profile<L>) -> Self {
        Self {
            i: 0,
            j: 0,
            width: profile.tau(),
            half: 1 << (profile.k() - 1),
            tau1: profile.tau1(),
        }
    }

    /// The instance and the index of the next leaf.
    #[inline]
    pub(crate) fn next(&mut self) -> (usize, usize) {
        let at = (self.i, self.j);
        self.i += 1;
        if self.i == self.width {
            self.i = 0;
            self.j += 1;
            if self.j == self.half {
                self.width = self.tau1;
            }
        }
        at
    }
}

/// Hands every leaf to `put`, its instance, its index and its key, in the order of the positions,
/// so that each instance's leaves come in their order too ([`leaf_runs`]): the verifier's hidden
/// leaves, whose keys no revealed node gives, with zero.
fn leaves_in_order<L: Level>(
    profile: &Profile<L>,
    iv: &Iv,
    source: &Source<'_, L>,
    mut put: impl FnMut(usize, usize, L::Seed),
) {
    let mut cursor = LeafCursor::new(profile);
    let mut next = profile.leaves() - 1;
    leaf_runs(profile, iv, source, |first, keys| {
        debug_assert_eq!(first, next);
        next += keys.len();
        for &key in keys {
            let (i, j) = cursor.next();
            put(i, j, key);
        }
    });
}

/// Hands the keys of the leaves to `put` in runs of consecutive positions, `put(first, keys)` for
/// the positions from `first` on, the runs in the order of the positions: the verifier's hidden
/// leaves, whose keys no revealed node gives, zero. The nodes expand level by level in one buffer
/// down to the depth `D - h`, then each subtree from there in another, down to the depth `D` of
/// the shallow leaves ([`leaf_depth`]): first the subtrees that hold shallow leaves, a run each,
/// then those whose nodes before position $`L - 1`$ expand into the deep leaves, a run each. Every
/// node expands once, but those of the one subtree that holds both kinds, twice.
fn leaf_runs<L: Level>(
    profile: &Profile<L>,
    iv: &Iv,
    source: &Source<'_, L>,
    mut put: impl FnMut(usize, &[L::Seed]),
) {
    let l = profile.leaves();
    let d = leaf_depth(l);
    let h = SUBTREE_HEIGHT.min(d);
    let top = d - h;
    let (secret, revealed) = match source {
        Source::Root(_) => (true, &[][..]),
        Source::Revealed(r) => (false, *r),
    };
    // the levels from the root down to the depth `top`, one at a time
    let mut level = Buf::<L::Seed>::zeroed(1 << top, secret);
    let mut level_known = vec![false; if secret { 0 } else { 1 << top }];
    if let Source::Root(r) = source {
        level[0] = **r;
    }
    for depth in 0..=top {
        let (first, count) = ((1usize << depth) - 1, 1usize << depth);
        if !secret {
            reveal::<L>(revealed, first, count, &mut level, &mut level_known);
        }
        if depth < top {
            let known = (!secret).then_some(&mut level_known[..]);
            expand_level_in_place::<L>(&mut level, known, first, count, iv);
        }
    }
    // the subtree under node `c` of the depth `top`, down to the depth `D`, into `sub`: the keys
    // of unknown nodes zero
    let mut sub = Buf::<L::Seed>::zeroed(1 << h, secret);
    let mut sub_known = vec![false; if secret { 0 } else { 1 << h }];
    let expand_subtree = |c: usize, sub: &mut [L::Seed], sub_known: &mut [bool]| {
        let x = (1usize << top) - 1 + c;
        sub[0] = level[c];
        if !secret {
            sub_known[0] = level_known[c];
        }
        for s in 0..h {
            let (first, count) = (((x + 1) << s) - 1, 1usize << s);
            let known = (!secret).then_some(&mut sub_known[..]);
            expand_level_in_place::<L>(sub, known, first, count, iv);
            if !secret {
                reveal::<L>(revealed, 2 * first + 1, 2 * count, sub, sub_known);
            }
        }
    };
    // the subtrees with shallow leaves, from the one whose positions of depth D reach L - 1
    let shallow_from = (l - (1usize << d)) >> h;
    for c in shallow_from..1usize << top {
        expand_subtree(c, &mut sub, &mut sub_known);
        let base = (1usize << d) - 1 + (c << h);
        let m0 = (l - 1).saturating_sub(base);
        put(base + m0, &sub[m0..]);
    }
    if l == 1 << d {
        return;
    }
    // the deep leaves: the children of each subtree's nodes of depth D before position L - 1, in
    // order, into `deep`, a run per subtree
    let mut deep = Buf::<L::Seed>::zeroed(2 << h, secret);
    let mut batch = [L::Seed::ZERO; NODES];
    let mut pos = [0usize; NODES];
    for c in 0..=shallow_from.min((1usize << top) - 1) {
        expand_subtree(c, &mut sub, &mut sub_known);
        let base = (1usize << d) - 1 + (c << h);
        let count = (l - 1 - base).min(1 << h);
        let mut n = 0;
        let flush =
            |batch: &[L::Seed; NODES], pos: &[usize; NODES], n: usize, deep: &mut [L::Seed]| {
                expand_batch::<L>(batch, pos, n, iv, |t, left, right| {
                    let m = pos[t] - base;
                    deep[2 * m] = left;
                    deep[2 * m + 1] = right;
                });
            };
        for m in 0..count {
            if secret || sub_known[m] {
                batch[n] = sub[m];
                pos[n] = base + m;
                n += 1;
                if n == NODES {
                    flush(&batch, &pos, n, &mut deep);
                    n = 0;
                }
            } else {
                // on a hidden path: of its children, the deep leaves, one may be revealed
                for (t, child) in [2 * (base + m) + 1, 2 * (base + m) + 2]
                    .into_iter()
                    .enumerate()
                {
                    let at = revealed.partition_point(|&(q, _)| q < child);
                    deep[2 * m + t] = match revealed.get(at) {
                        Some(&(q, key)) if q == child => key,
                        _ => L::Seed::ZERO,
                    };
                }
            }
        }
        flush(&batch, &pos, n, &mut deep);
        put(2 * base + 1, &deep[..2 * count]);
    }
    if secret {
        wipe_seeds::<L>(&mut batch);
    }
}

/// The universal hash keys of the leaf commitments: $`3\lambda`$ bits per instance from `H0(iv)`.
pub(crate) fn uhash_keys<L: Level>(profile: &Profile<L>, iv: &Iv) -> Vec<L::LeafCom> {
    let mut h0 = XofHasher::<L::Xof>::new(Oracle::H0);
    h0.update(iv);
    let mut reader = h0.finish();
    let mut u = L::LeafCom::ZERO;
    (0..profile.tau())
        .map(|i| {
            // FAEST v3 takes the first key for every instance
            if i == 0 || !profile.one_uhash() {
                reader.read(u.as_bytes_mut());
            }
            u
        })
        .collect()
}

/// The bytes of `v`, one array after the other.
#[inline(always)]
fn as_bytes<B: Bytes>(v: &[B]) -> &[u8] {
    B::slice_bytes(v)
}

/// The most instances of a profile, for the hashes of their leaf commitments on the stack: 33, of
/// FAEST-256f v3.
const MAX_TAU: usize = 33;

/// `BAVC.Commit(r, iv)`.
pub fn commit<L: Level>(profile: &Profile<L>, r: &L::Seed, iv: &Iv) -> Commitment<L> {
    commit_with::<L, Hashed>(profile, r, iv)
}

/// `BAVC.Commit(r, iv)` with the leaves `K`.
pub fn commit_with<L: Level, K: Leaves<L>>(
    profile: &Profile<L>,
    r: &L::Seed,
    iv: &Iv,
) -> Commitment<L, K> {
    let (l, tau, tau1) = (profile.leaves(), profile.tau(), profile.tau1());
    assert!(tau <= MAX_TAU);
    // the leaf keys in the order of the instances, which become their seeds in place
    let mut seeds = Buf::zeroed(l, true);
    leaf_keys(profile, iv, &Source::Root(r), &mut seeds);
    let mut uhash = K::keys(profile, iv);
    // H1 of each instance's commitments, on the stack, so that the commitment frees no other
    // block (`tests/wipe.rs`)
    let mut hashes = [L::Com::ZERO; MAX_TAU];
    {
        // the instances of k bits, then those of k - 1 bits
        let (seeds0, seeds1) = seeds.split_at_mut(profile.leaf_offset(tau1));
        let (hashes0, hashes1) = hashes[..tau].split_at_mut(tau1);
        let run = |first, seeds: &mut [L::Seed], hashes: &mut [L::Com]| {
            commit_run::<L, K>(profile, iv, &uhash, first, seeds, hashes, None);
        };
        par::join(
            par::Data::secret::<L>(),
            || run(0, seeds0, hashes0),
            || run(tau1, seeds1, hashes1),
        );
    }
    crate::wipe_public(&mut uhash);
    Commitment {
        com: hash_of_hashes::<L>(&hashes[..tau]),
        decom: Decommitment {
            r: Wiped(*r),
            iv: *iv,
            leaves: PhantomData,
        },
        seeds,
    }
}

/// What receives each instance's leaf seeds, in their order, from a streamed commitment or
/// reconstruction ([`commit_streamed`], [`reconstruct_streamed`]): `ConvertToVOLE`.
pub(crate) trait SeedSink<L: Level> {
    /// The next [`LEAVES`] seeds of instance `inst`, the verifier's hidden leaf at `hidden`, if it
    /// is among them, zero.
    fn seeds(&mut self, inst: usize, seeds: &[L::Seed; LEAVES], hidden: Option<usize>);
}

/// The most groups of [`H1Groups`]: the instances of each number of leaves by four.
const MAX_GROUPS: usize = MAX_TAU.div_ceil(4) + 1;

/// The groups of up to four instances whose H1 absorb in step: those of $`k`$ bits from the first,
/// then those of $`k - 1`$ bits, so that the instances of a group have as many leaves.
struct H1Groups {
    tau: usize,
    tau1: usize,
    /// The groups of the instances of $`k`$ bits.
    first_class: usize,
}

impl H1Groups {
    fn new<L: Level>(profile: &Profile<L>) -> Self {
        let tau1 = profile.tau1();
        Self {
            tau: profile.tau(),
            tau1,
            first_class: tau1.div_ceil(4),
        }
    }

    /// The number of groups.
    fn len(&self) -> usize {
        self.first_class + (self.tau - self.tau1).div_ceil(4)
    }

    /// The group of instance `i`.
    fn of(&self, i: usize) -> usize {
        if i < self.tau1 {
            i / 4
        } else {
            self.first_class + (i - self.tau1) / 4
        }
    }

    /// The first instance of group `g` and the number of its instances.
    fn group(&self, g: usize) -> (usize, usize) {
        let (first, end) = if g < self.first_class {
            (4 * g, self.tau1)
        } else {
            (self.tau1 + 4 * (g - self.first_class), self.tau)
        };
        (first, (end - first).min(4))
    }
}

/// The leaves from `source` in the order of their positions ([`leaves_in_order`]), committed as
/// they come: each instance's keys [`LEAVES`] at a time, their seeds to `sink`, and their
/// commitments into H1, four instances in step ([`H1Groups`]). In this order the instances of a
/// group fill a batch each before any fills its next, so that their H1 absorb in step. Nothing of
/// the tree is kept: a batch of keys per instance. The verifier's `hidden` gives each instance's
/// hidden leaf and its commitment. The commitment.
fn stream_leaves<L: Level, K: Leaves<L>, S: SeedSink<L>>(
    profile: &Profile<L>,
    iv: &Iv,
    source: &Source<'_, L>,
    uhash: &[K::Key],
    hidden: Option<(&[usize], &[K::Com])>,
    sink: &mut S,
) -> L::Com {
    let tau = profile.tau();
    assert!(tau <= MAX_TAU);
    let groups = H1Groups::new(profile);
    // the sponges in a frame of a few words each, their states and input on the heap
    let mut sponges: [Option<Sponge4>; MAX_GROUPS] = Default::default();
    for sponge in sponges.iter_mut().take(groups.len()) {
        *sponge = Some(Sponge4::new(L::XOF_RATE));
    }
    // each instance's batch at hand: its keys, which become its seeds, secret, and their
    // commitments, both wiped after
    let mut batches = vec![[L::Seed::ZERO; LEAVES]; tau];
    let mut coms = vec![[K::Com::ZERO; LEAVES]; tau];
    let mut filled = [0usize; MAX_TAU];
    let mut done = [0usize; MAX_GROUPS];
    leaves_in_order(profile, iv, source, |i, j, key| {
        batches[i][filled[i]] = key;
        filled[i] += 1;
        if filled[i] < LEAVES {
            return;
        }
        filled[i] = 0;
        let first = j + 1 - LEAVES;
        let hide = hidden.and_then(|(i_delta, hidden_coms)| {
            let d = i_delta[i];
            (first..first + LEAVES)
                .contains(&d)
                .then(|| (d - first, &hidden_coms[i]))
        });
        K::commit_batch(
            profile,
            iv,
            &uhash[i],
            i,
            &mut batches[i],
            &mut coms[i],
            hide,
        );
        sink.seeds(i, &batches[i], hide.map(|(k, _)| k));
        let g = groups.of(i);
        done[g] += 1;
        let (first_inst, count) = groups.group(g);
        if done[g] == count {
            done[g] = 0;
            let pieces: [&[u8]; 4] =
                core::array::from_fn(|k| as_bytes::<K::Com>(&coms[first_inst + k.min(count - 1)]));
            sponges[g]
                .as_mut()
                .expect("a sponge")
                .absorb(&pieces[..count]);
        }
    });
    debug_assert!(filled.iter().all(|&f| f == 0));
    let mut hashes = [L::Com::ZERO; MAX_TAU];
    for (g, sponge) in sponges.iter_mut().enumerate().take(groups.len()) {
        let (first, count) = groups.group(g);
        let sponge = sponge.take().expect("a sponge");
        sponge.finish(Oracle::H1 as u8, &mut hashes[first..first + count]);
    }
    crate::wipe_public(&mut batches);
    crate::wipe_public(&mut coms);
    hash_of_hashes::<L>(&hashes[..tau])
}

/// `BAVC.Commit(r, iv)` with the leaves `K`, streamed: the seeds of each instance's leaves to
/// `sink` in their order rather than into a buffer of $`L`$ seeds ([`stream_leaves`]), for a
/// build with the feature `low-memory` (`vole::commit`). The same commitment as [`commit_with`].
pub(crate) fn commit_streamed<L: Level, K: Leaves<L>, S: SeedSink<L>>(
    profile: &Profile<L>,
    r: &L::Seed,
    iv: &Iv,
    sink: &mut S,
) -> (L::Com, Decommitment<L, K>) {
    let mut uhash = K::keys(profile, iv);
    let com = stream_leaves::<L, K, S>(profile, iv, &Source::Root(r), &uhash, None, sink);
    crate::wipe_public(&mut uhash);
    let decom = Decommitment {
        r: Wiped(*r),
        iv: *iv,
        leaves: PhantomData,
    };
    (com, decom)
}

/// [`reconstruct_with`], streamed: the seeds of each instance's leaves to `sink` in their order,
/// the hidden one zero. The commitment, or `None` for a malformed opening.
pub(crate) fn reconstruct_streamed<L: Level, K: Leaves<L>, S: SeedSink<L>>(
    profile: &Profile<L>,
    coms: &[K::Com],
    nodes: &[L::Seed],
    i_delta: &[usize],
    iv: &Iv,
    sink: &mut S,
) -> Option<L::Com> {
    let revealed = revealed_nodes(profile, coms, nodes, i_delta)?;
    let uhash = K::keys(profile, iv);
    Some(stream_leaves::<L, K, S>(
        profile,
        iv,
        &Source::Revealed(&revealed),
        &uhash,
        Some((i_delta, coms)),
        sink,
    ))
}

/// The revealed nodes of an opening, their positions and keys in the order of the positions:
/// `None` for a malformed opening, with another number of commitments than instances, too few
/// nodes, or padding that is not zero.
fn revealed_nodes<L: Level, C>(
    profile: &Profile<L>,
    coms: &[C],
    nodes: &[L::Seed],
    i_delta: &[usize],
) -> Option<Vec<(usize, L::Seed)>> {
    let tau = profile.tau();
    // one hidden leaf, and so one commitment, per instance
    if coms.len() != tau || i_delta.len() != tau {
        return None;
    }
    let marked = hidden_paths(profile, i_delta);
    let positions = revealed_positions(&marked, profile.leaves());
    if positions.len() > nodes.len() {
        return None;
    }
    // the unused nodes are the zero padding of the encoding
    if nodes[positions.len()..]
        .iter()
        .any(|node| node.as_bytes().iter().any(|&b| b != 0))
    {
        return None;
    }
    let mut revealed: Vec<(usize, L::Seed)> =
        positions.into_iter().zip(nodes.iter().copied()).collect();
    revealed.sort_unstable_by_key(|&(p, _)| p);
    Some(revealed)
}

/// H1 of the instances' hashes: the commitment.
pub(crate) fn hash_of_hashes<L: Level>(hashes: &[L::Com]) -> L::Com {
    let mut com_hasher = XofHasher::<L::Xof>::new(Oracle::H1);
    for h in hashes {
        com_hasher.update(h.as_bytes());
    }
    let mut com = L::Com::ZERO;
    com_hasher.finish().read(com.as_bytes_mut());
    com
}

/// The leaves of the instances from `first` on, which have the same number of leaves: each key in
/// `seeds`, instance after instance, becomes its leaf's seed, and H1 of each instance's
/// commitments goes into `hashes`. By groups of up to four instances, as many as the processor
/// hashes in step, whose H1 absorb [`LEAVES`] commitments of each at a time as they are made,
/// the groups as tasks. The verifier's `hidden` gives each instance's hidden leaf and its
/// commitment.
fn commit_run<L: Level, K: Leaves<L>>(
    profile: &Profile<L>,
    iv: &Iv,
    uhash: &[K::Key],
    first: usize,
    seeds: &mut [L::Seed],
    hashes: &mut [L::Com],
    hidden: Option<(&[usize], &[K::Com])>,
) {
    if hashes.is_empty() {
        return;
    }
    let n = profile.leaves_of(first);
    debug_assert!(n.is_multiple_of(LEAVES));
    let kind = if hidden.is_none() {
        par::Data::secret::<L>()
    } else {
        par::Data::Public
    };
    par::for_each_chunk2(kind, seeds, 4 * n, hashes, 4, |g, seeds, hashes| {
        let first = first + 4 * g;
        let count = hashes.len();
        let mut h1 = Sponge4::new(L::XOF_RATE);
        let mut coms = [[K::Com::ZERO; LEAVES]; 4];
        for j in (0..n).step_by(LEAVES) {
            for (k, coms) in coms.iter_mut().enumerate().take(count) {
                let inst = first + k;
                let leaves: &mut [L::Seed; LEAVES] = (&mut seeds[k * n + j..k * n + j + LEAVES])
                    .try_into()
                    .expect("LEAVES leaves");
                let hide = hidden.and_then(|(i_delta, hidden_coms)| {
                    let d = i_delta[inst];
                    (j..j + LEAVES)
                        .contains(&d)
                        .then(|| (d - j, &hidden_coms[inst]))
                });
                K::commit_batch(profile, iv, &uhash[inst], inst, leaves, coms, hide);
            }
            let pieces: [&[u8]; 4] =
                core::array::from_fn(|k| as_bytes::<K::Com>(&coms[k.min(count - 1)]));
            h1.absorb(&pieces[..count]);
        }
        h1.finish(Oracle::H1 as u8, hashes);
    });
}

impl<L: Level> Leaves<L> for Hashed {
    type Com = L::LeafCom;
    type Key = L::LeafCom;

    fn keys(profile: &Profile<L>, iv: &Iv) -> Vec<L::LeafCom> {
        uhash_keys(profile, iv)
    }

    #[inline]
    fn commit_batch(
        profile: &Profile<L>,
        iv: &Iv,
        uhash: &L::LeafCom,
        inst: usize,
        leaves: &mut [L::Seed; LEAVES],
        coms: &mut [L::LeafCom; LEAVES],
        hidden: Option<(usize, &L::LeafCom)>,
    ) {
        let tweak = (inst + profile.leaves() - 1) as u32;
        // the bits of the leaves' PRG, on the stack, which `prove` and the signatures wipe after
        // them, as the rest of their frames
        let bits = L::leaf_bits(leaves, iv, tweak);
        for ((leaf, com), b) in leaves.iter_mut().zip(coms.iter_mut()).zip(&bits) {
            // the 3λ bits that LeafHash adds to its product, which becomes the commitment
            (*leaf, *com) = split_leaf::<L>(b);
        }
        if let Some((k, com)) = hidden {
            // its key is unknown: a zero seed keeps the commitment of the opening as it is
            leaves[k] = L::Seed::ZERO;
            coms[k] = *com;
        }
        L::leaf_hashes(uhash, leaves, coms);
    }
}

/// The commitments of `N` leaves of FAEST-EM: `PRG(keys[n], iv, tweak)`, $`2\lambda`$ bits, the
/// two children that the PRG gives a node, one after the other.
#[inline(always)]
fn plain_commitments<L: Level, const N: usize>(
    keys: &[L::Seed; N],
    iv: &Iv,
    tweak: u32,
    mut put: impl FnMut(usize, &[u8], &[u8]),
) {
    for (k, [left, right]) in L::node_children(keys, iv, &[tweak; N]).iter().enumerate() {
        put(k, left.as_bytes(), right.as_bytes());
    }
}

/// The bytes of a commitment of FAEST-EM from the two halves of its PRG.
#[inline(always)]
fn plain_com<L: Level>(left: &[u8], right: &[u8]) -> L::Com {
    let mut com = L::Com::ZERO;
    let (a, b) = com.as_bytes_mut().split_at_mut(left.len());
    a.copy_from_slice(left);
    b.copy_from_slice(right);
    com
}

impl<L: Level> Leaves<L> for Plain {
    type Com = L::Com;
    type Key = ();

    fn keys(profile: &Profile<L>, _iv: &Iv) -> Vec<()> {
        vec![(); profile.tau()]
    }

    #[inline]
    fn commit_batch(
        profile: &Profile<L>,
        iv: &Iv,
        _key: &(),
        inst: usize,
        leaves: &mut [L::Seed; LEAVES],
        coms: &mut [L::Com; LEAVES],
        hidden: Option<(usize, &L::Com)>,
    ) {
        let tweak = (inst + profile.leaves() - 1) as u32;
        // a leaf's key is its seed
        plain_commitments::<L, LEAVES>(leaves, iv, tweak, |k, left, right| {
            coms[k] = plain_com::<L>(left, right);
        });
        if let Some((k, com)) = hidden {
            // its key is unknown, its commitment comes with the opening
            leaves[k] = L::Seed::ZERO;
            coms[k] = *com;
        }
    }
}

/// The nodes on the paths of the hidden leaves `i_delta` to the root, by position, each once
/// (`mark_nodes`): their number decides whether the opening fits.
pub(crate) fn hidden_paths<L: Level>(profile: &Profile<L>, i_delta: &[usize]) -> Vec<usize> {
    let depth = leaf_depth(profile.leaves()) as usize + 2;
    let mut marked = Vec::with_capacity(i_delta.len() * depth);
    for (i, &d) in i_delta.iter().enumerate() {
        let mut alpha = profile.pos_in_tree(i, d);
        marked.push(alpha);
        while alpha > 0 {
            alpha = (alpha - 1) / 2;
            marked.push(alpha);
        }
    }
    marked.sort_unstable();
    marked.dedup();
    marked
}

/// Whether the opening of `i_delta` keeps within `T_open` nodes, as [`open`] finds: for the
/// prover's grinding, which asks it of every challenge whose last bits are zero, 43 times per
/// proof on average under the small profile. It counts the nodes on the hidden paths without
/// listing them: with the hidden leaves in the order of a walk of the tree from left to right, the
/// paths to the root of consecutive leaves share the path of their deepest common ancestor, so the
/// count is the sum of the paths' lengths less those shared paths.
pub(crate) fn opening_fits<L: Level>(profile: &Profile<L>, i_delta: &[usize]) -> bool {
    hidden_path_count(profile, i_delta) < 2 * profile.tau() + profile.t_open()
}

/// The number of nodes on the hidden paths of `i_delta`, as [`hidden_paths`] lists them.
fn hidden_path_count<L: Level>(profile: &Profile<L>, i_delta: &[usize]) -> usize {
    let tau = i_delta.len();
    assert!(tau <= MAX_TAU);
    let deepest = leaf_depth(profile.leaves()) + 1;
    // the depth of a position and its place in the walk: the position of its leftmost descendant
    // at the deepest level
    let depth = |p: usize| (p + 1).ilog2();
    let walk = |p: usize| ((p + 1) << (deepest - depth(p))) - 1;
    let mut leaves = [0usize; MAX_TAU];
    for (i, (leaf, &d)) in leaves.iter_mut().zip(i_delta).enumerate() {
        *leaf = profile.pos_in_tree(i, d);
    }
    let leaves = &mut leaves[..tau];
    leaves.sort_unstable_by_key(|&p| walk(p));
    let mut nodes = 0;
    for (k, &p) in leaves.iter().enumerate() {
        nodes += depth(p) as usize + 1;
        if k > 0 {
            // the deepest common ancestor with the previous leaf
            let (mut a, mut b) = (leaves[k - 1], p);
            while a != b {
                if depth(a) >= depth(b) {
                    a = (a - 1) / 2;
                } else {
                    b = (b - 1) / 2;
                }
            }
            nodes -= depth(a) as usize + 1;
        }
    }
    nodes
}

/// The revealed nodes of an opening whose hidden paths are `marked`: beside each marked node
/// whose sibling is not marked, in the order of the encoding, from the last parent to the first.
fn revealed_positions(marked: &[usize], l: usize) -> Vec<usize> {
    let is_marked = |alpha: usize| marked.binary_search(&alpha).is_ok();
    marked
        .iter()
        .rev()
        .filter(|&&parent| parent < l - 1)
        .filter_map(|&parent| {
            let (left, right) = (is_marked(2 * parent + 1), is_marked(2 * parent + 2));
            (left ^ right).then_some(2 * parent + 1 + usize::from(left))
        })
        .collect()
}

/// `BAVC.Open(decom, I_Δ)`: `None` when the opening would exceed `T_open` nodes (the prover then
/// grinds another challenge). The nodes on the hidden paths expand again from the root, depth by
/// depth: those beside the paths are the revealed nodes, and the paths end at the hidden leaves,
/// whose commitments the opening carries.
pub fn open<L: Level, K: Leaves<L>>(
    profile: &Profile<L>,
    decom: &Decommitment<L, K>,
    i_delta: &[usize],
) -> Option<Opening<L, K>> {
    let l = profile.leaves();
    let mut marked = hidden_paths(profile, i_delta);
    if marked.len() + 1 > 2 * profile.tau() + profile.t_open() {
        crate::wipe_public(&mut marked);
        return None;
    }
    let iv = &decom.iv;
    // the keys of the marked nodes of one depth, secret, then of the next
    let mut current: Vec<(usize, L::Seed)> = vec![(0, decom.r.0)];
    let mut hidden_leaves: Vec<(usize, L::Seed)> = Vec::with_capacity(i_delta.len());
    let mut nodes: Vec<(usize, L::Seed)> = Vec::with_capacity(profile.t_open());
    while !current.is_empty() {
        let mut next = Vec::with_capacity(2 * current.len());
        let mut batch = [L::Seed::ZERO; NODES];
        let mut pos = [0usize; NODES];
        let mut n = 0;
        let mut expand = |batch: &[L::Seed; NODES], pos: &[usize; NODES], n: usize| {
            expand_batch::<L>(batch, pos, n, iv, |t, left, right| {
                for (child, key) in [(2 * pos[t] + 1, left), (2 * pos[t] + 2, right)] {
                    if marked.binary_search(&child).is_ok() {
                        next.push((child, key));
                    } else {
                        nodes.push((child, key));
                    }
                }
            });
        };
        for &(p, key) in &current {
            if p >= l - 1 {
                hidden_leaves.push((p, key));
            } else {
                batch[n] = key;
                pos[n] = p;
                n += 1;
                if n == NODES {
                    expand(&batch, &pos, n);
                    n = 0;
                }
            }
        }
        expand(&batch, &pos, n);
        crate::wipe_public(&mut current);
        wipe_seeds::<L>(&mut batch);
        current = next;
    }
    // the last one, empty: a block from the allocator holds what was there before
    crate::wipe_public(&mut current);
    // the revealed nodes in the order of the encoding: from the last parent, which is from the
    // last position, as siblings are never both revealed
    nodes.sort_unstable_by_key(|&(p, _)| core::cmp::Reverse(p));
    let mut uhash = K::keys(profile, iv);
    let coms = i_delta
        .iter()
        .enumerate()
        .map(|(i, &d)| {
            let p = profile.pos_in_tree(i, d);
            let at = hidden_leaves
                .iter()
                .position(|&(q, _)| q == p)
                .expect("a hidden leaf");
            let mut leaves = [hidden_leaves[at].1; LEAVES];
            let mut coms = [K::Com::ZERO; LEAVES];
            K::commit_batch(profile, iv, &uhash[i], i, &mut leaves, &mut coms, None);
            wipe_seeds::<L>(&mut leaves);
            coms[0]
        })
        .collect();
    crate::wipe_public(&mut hidden_leaves);
    crate::wipe_public(&mut uhash);
    crate::wipe_public(&mut marked);
    let revealed = nodes.iter().map(|&(_, key)| key).collect();
    crate::wipe_public(&mut nodes);
    Some(Opening {
        coms,
        nodes: revealed,
    })
}

/// Wipes `seeds` (secret keys or seeds), with the feature `zeroize`.
fn wipe_seeds<L: Level>(seeds: &mut [L::Seed]) {
    if side_channel_toolkit::wipe::ENABLED {
        for seed in seeds {
            side_channel_toolkit::wipe::wipe(seed.as_bytes_mut());
        }
    }
}

/// `BAVC.Reconstruct(decom_I, I_Δ, iv)`: the commitment and the seeds of every leaf, the hidden
/// ones zero, in the order of the instances. `None` for a malformed opening: too few nodes, or
/// padding that is not zero.
pub fn reconstruct<L: Level>(
    profile: &Profile<L>,
    coms: &[L::LeafCom],
    nodes: &[L::Seed],
    i_delta: &[usize],
    iv: &Iv,
) -> Option<(L::Com, Buf<L::Seed>)> {
    reconstruct_with::<L, Hashed>(profile, coms, nodes, i_delta, iv)
}

/// [`reconstruct`] with the leaves `K`.
pub fn reconstruct_with<L: Level, K: Leaves<L>>(
    profile: &Profile<L>,
    coms: &[K::Com],
    nodes: &[L::Seed],
    i_delta: &[usize],
    iv: &Iv,
) -> Option<(L::Com, Buf<L::Seed>)> {
    let (l, tau, tau1) = (profile.leaves(), profile.tau(), profile.tau1());
    assert!(tau <= MAX_TAU);
    let revealed = revealed_nodes(profile, coms, nodes, i_delta)?;
    // the verifier's buffers, public, are not wiped
    let mut seeds = Buf::zeroed(l, false);
    leaf_keys(profile, iv, &Source::Revealed(&revealed), &mut seeds);
    let uhash = K::keys(profile, iv);
    let mut hashes = [L::Com::ZERO; MAX_TAU];
    {
        // the instances of k bits, then those of k - 1 bits
        let (seeds0, seeds1) = seeds.split_at_mut(profile.leaf_offset(tau1));
        let (hashes0, hashes1) = hashes[..tau].split_at_mut(tau1);
        let hidden = Some((i_delta, coms));
        let run = |first, seeds: &mut [L::Seed], hashes: &mut [L::Com]| {
            commit_run::<L, K>(profile, iv, &uhash, first, seeds, hashes, hidden);
        };
        par::join(
            par::Data::Public,
            || run(0, seeds0, hashes0),
            || run(tau1, seeds1, hashes1),
        );
    }
    Some((hash_of_hashes::<L>(&hashes[..tau]), seeds))
}

/// Every node key of the tree, in the order of the positions, expanded one node after the other:
/// for the known-answer tests, which compare them with faest-rs's. Hidden: not part of the API.
#[doc(hidden)]
pub fn node_keys<L: Level>(profile: &Profile<L>, r: &L::Seed, iv: &Iv) -> Vec<L::Seed> {
    let l = profile.leaves();
    let mut keys = vec![L::Seed::ZERO; 2 * l - 1];
    keys[0] = *r;
    for alpha in 0..l - 1 {
        let [[left, right]] = L::node_children(&[keys[alpha]], iv, &[alpha as u32]);
        keys[2 * alpha + 1] = left;
        keys[2 * alpha + 2] = right;
    }
    keys
}

/// The commitment of every leaf, in the order of the instances, from [`node_keys`] and
/// [`leaf_commit`] one leaf at a time: for the known-answer tests. Hidden: not part of the API.
#[doc(hidden)]
pub fn leaf_commitments<L: Level>(profile: &Profile<L>, r: &L::Seed, iv: &Iv) -> Vec<L::LeafCom> {
    let keys = node_keys(profile, r, iv);
    let uhash = uhash_keys(profile, iv);
    let l = profile.leaves();
    let mut coms = vec![L::LeafCom::ZERO; l];
    for (i, u) in uhash.iter().enumerate() {
        for j in 0..profile.leaves_of(i) {
            let key = &keys[profile.pos_in_tree(i, j)];
            let (_, com) = leaf_commit::<L>(key, iv, (i + l - 1) as u32, u);
            coms[profile.leaf_offset(i) + j] = com;
        }
    }
    coms
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::level::{L192, L256};

    /// The count of [`hidden_path_count`] and [`opening_fits`] against the listed paths of
    /// [`hidden_paths`], for random hidden leaves under every profile at `L`, FAEST v3's and v2's.
    fn opening_fits_counts_the_paths_at<L: Level>() {
        let mut rng = StdRng::seed_from_u64(0x6f70_656e);
        for profile in [
            Profile::<L>::SMALL,
            Profile::FAST,
            Profile::SMALL_V2,
            Profile::FAST_V2,
        ] {
            for _ in 0..2000 {
                let i_delta: Vec<usize> = (0..profile.tau())
                    .map(|i| rng.random_range(0..profile.leaves_of(i)))
                    .collect();
                let listed = hidden_paths(&profile, &i_delta).len();
                assert_eq!(
                    hidden_path_count(&profile, &i_delta),
                    listed,
                    "{}",
                    profile.name()
                );
                let fits = listed < 2 * profile.tau() + profile.t_open();
                assert_eq!(opening_fits(&profile, &i_delta), fits, "{}", profile.name());
            }
        }
    }

    #[test]
    fn opening_fits_counts_the_paths() {
        opening_fits_counts_the_paths_at::<L128>();
        opening_fits_counts_the_paths_at::<L192>();
        opening_fits_counts_the_paths_at::<L256>();
    }
}
