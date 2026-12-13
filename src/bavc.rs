//! The batch all-but-one vector commitment of FAEST v2 (specification §5.1, faest-rs
//! `bavc::Bavc`), at every level: one GGM tree whose $`L`$ leaves are interleaved over the
//! $`\tau`$ small VOLE instances, leaf commitments with a universal hash, and an opening of all
//! leaves but one per instance whose size is bounded by `T_open` nodes. The level gives the PRG,
//! LeafHash and the oracles (`level::Level`'s hidden items). FAEST-EM's leaves commit with the PRG
//! alone ([`Plain`], FAEST v3 Fig. 5.3), which the functions `*_with` take.

use alloc::{vec, vec::Vec};
use core::ops::Range;

use crate::{
    keep::{Buf, Kept},
    level::{Bytes, L128, Level},
    oracle::{Oracle, XofHasher},
    par,
    prg::{Iv, LEAVES, NODES},
    profile::Profile,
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

    /// The seeds and the commitments of the leaves of instance `inst`, written into `seeds` and
    /// `coms`, from the node keys `keys`.
    fn commit_leaves(
        profile: &Profile<L>,
        keys: &[L::Seed],
        iv: &Iv,
        key: &Self::Key,
        inst: usize,
        seeds: &mut [L::Seed],
        coms: &mut [Self::Com],
    );

    /// The verifier's leaves of instance `inst`: the commitment of each in `coms`, that of the
    /// hidden leaf, which `marked` marks, from `hidden`, and the seeds of the others in `seeds`,
    /// with `x0s` as scratch.
    #[allow(clippy::too_many_arguments)]
    fn known_leaves(
        profile: &Profile<L>,
        keys: &[L::Seed],
        marked: &[bool],
        hidden: &Self::Com,
        iv: &Iv,
        key: &Self::Key,
        inst: usize,
        x0s: &mut [L::Seed],
        coms: &mut [Self::Com],
        seeds: &mut [L::Seed],
    );
}

/// The leaves of FAEST and of voleith's proofs: `PRG(key, iv, tweak)` gives $`4\lambda`$ bits,
/// whose first $`\lambda`$ are the leaf seed and whose `LeafHash` under the instance's key is the
/// commitment, $`3\lambda`$ bits.
pub struct Hashed;

/// The leaves of FAEST-EM (`FAEST-EM.LeafCommit`): a leaf's key is its seed, and
/// `PRG(key, iv, tweak)` of $`2\lambda`$ bits its commitment.
pub struct Plain;

/// What the prover keeps to open: every node key and every leaf commitment, in buffers that the
/// process keeps (`keep`). The keys are secret, wiped when they go back. The leaf commitments,
/// public, a megabyte under the small profile, are not wiped: the verifier recomputes all of them
/// but the hidden ones, which the proof carries.
pub struct Decommitment<L: Level = L128, K: Leaves<L> = Hashed> {
    keys: Buf<L::Seed>,
    coms: Buf<K::Com>,
}

impl<L: Level, K: Leaves<L>> Decommitment<L, K> {
    /// The node keys and the leaf commitments, for the known-answer tests. The keys are secret.
    #[doc(hidden)]
    pub fn parts(&self) -> (&[L::Seed], &[K::Com]) {
        (&self.keys, &self.coms)
    }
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
pub struct Opening<'a, L: Level = L128, K: Leaves<L> = Hashed> {
    /// The commitments of the $`\tau`$ hidden leaves.
    pub coms: Vec<&'a K::Com>,
    /// The revealed nodes.
    pub nodes: Vec<&'a L::Seed>,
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
    (split_leaf::<L>(bits).0, L::leaf_hash(uhash, bits))
}

/// The bits of a leaf's PRG as its seed, the first $`\lambda`$, and the other $`3\lambda`$, which
/// `Level::leaf_hashes` turns into its commitment.
#[inline(always)]
fn split_leaf<L: Level>(bits: &L::LeafBits) -> (L::Seed, L::LeafCom) {
    let (mut seed, mut rest) = (L::Seed::ZERO, L::LeafCom::ZERO);
    let b = bits.as_bytes();
    let n = seed.as_bytes().len();
    seed.as_bytes_mut().copy_from_slice(&b[..n]);
    rest.as_bytes_mut().copy_from_slice(&b[n..]);
    (seed, rest)
}

/// The internal nodes of a tree of `l` leaves, level by level: no node of a level is the
/// ancestor of another, so that a level's nodes expand together.
fn levels(l: usize) -> impl Iterator<Item = Range<usize>> {
    (0..usize::BITS - 1)
        .map(move |d| (1usize << d) - 1..((1usize << (d + 1)) - 1).min(l - 1))
        .take_while(|level| !level.is_empty())
}

/// The nodes of a level that a task expands with the feature `parallel` (`par`), some 11 µs of
/// AES on an AMD EPYC (Zen 3): a level of at most as many nodes expands in one go.
const LEVEL_CHUNK: usize = 1024;

/// Expands the nodes of `level` for which `expand` holds, whose keys are set, into their
/// children: node $`\alpha`$ with the tweak $`\alpha`$ into $`2\alpha + 1`$ and $`2\alpha + 2`$,
/// the chunks of [`LEVEL_CHUNK`] nodes of a larger level as tasks. No node of a level is the
/// ancestor of another ([`levels`]), and the children of the nodes $`a..b`$ are $`2a + 1..2b + 1`$,
/// after the level.
fn expand_level<L: Level>(
    kind: par::Data,
    keys: &mut [L::Seed],
    iv: &Iv,
    level: Range<usize>,
    expand: &(impl Fn(usize) -> bool + Sync),
) {
    let (parents, children) = keys.split_at_mut(2 * level.start + 1);
    let parents = &parents[level.clone()];
    let children = &mut children[..2 * level.len()];
    if level.len() <= LEVEL_CHUNK {
        expand_nodes::<L>(parents, level.start, children, iv, expand);
    } else {
        par::for_each_chunk(kind, children, 2 * LEVEL_CHUNK, |c, kids| {
            let first = c * LEVEL_CHUNK;
            let parents = &parents[first..first + kids.len() / 2];
            expand_nodes::<L>(parents, level.start + first, kids, iv, expand);
        });
    }
}

/// Expands the nodes from `first` on, whose keys are `parents`, those for which `expand` holds,
/// into `children`, two each, [`NODES`] at a time.
fn expand_nodes<L: Level>(
    parents: &[L::Seed],
    first: usize,
    children: &mut [L::Seed],
    iv: &Iv,
    expand: &impl Fn(usize) -> bool,
) {
    let mut nodes = (0..parents.len()).filter(|&j| expand(first + j)).peekable();
    while nodes.peek().is_some() {
        let mut batch = [0usize; NODES];
        let mut count = 0;
        for (slot, j) in batch.iter_mut().zip(&mut nodes) {
            *slot = j;
            count += 1;
        }
        // the unused places of a last, short batch expand the first node again, whose output is
        // dropped
        let node_keys = batch.map(|j| parents[j]);
        let kids = L::node_children(&node_keys, iv, &batch.map(|j| (first + j) as u32));
        for (&j, [left, right]) in batch.iter().zip(kids).take(count) {
            children[2 * j] = left;
            children[2 * j + 1] = right;
        }
    }
}

/// The keys of the $`2L - 1`$ nodes: `keys[0] = r`, and node $`\alpha`$ expands with the tweak
/// $`\alpha`$ into its children $`2\alpha + 1`$ and $`2\alpha + 2`$.
fn construct_keys<L: Level>(profile: &Profile<L>, r: &L::Seed, iv: &Iv) -> Buf<L::Seed> {
    let l = profile.leaves();
    let mut keys = Buf::zeroed(2 * l - 1, true);
    keys[0] = *r;
    for level in levels(l) {
        expand_level::<L>(par::Data::secret::<L>(), &mut keys, iv, level, &|_| true);
    }
    keys
}

/// The universal hash keys of the leaf commitments: $`3\lambda`$ bits per instance from `H0(iv)`.
fn uhash_keys<L: Level>(profile: &Profile<L>, iv: &Iv) -> Vec<L::LeafCom> {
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
    let keys = construct_keys(profile, r, iv);
    let mut uhash = K::keys(profile, iv);
    // the seeds and the commitments of the leaves, instance by instance, written in place (the
    // vectors have their length, so that the secrets move nowhere else), and H1 of each
    // instance's commitments, on the stack, so that the commitment frees no other block
    // (`tests/wipe.rs`)
    let mut seeds = Buf::zeroed(l, true);
    let mut coms = Buf::zeroed(l, false);
    let mut hashes = [L::Com::ZERO; MAX_TAU];
    {
        // the instances of k bits, then those of k - 1 bits
        let split = profile.leaf_offset(tau1);
        let (seeds0, seeds1) = seeds.split_at_mut(split);
        let (coms0, coms1) = coms.split_at_mut(split);
        let (hashes0, hashes1) = hashes[..tau].split_at_mut(tau1);
        let run = |first, seeds: &mut [L::Seed], coms: &mut [K::Com], hashes: &mut [_]| {
            commit_run::<L, K>(profile, &keys, iv, &uhash, first, seeds, coms, hashes);
        };
        par::join(
            par::Data::secret::<L>(),
            || run(0, seeds0, coms0, hashes0),
            || run(tau1, seeds1, coms1, hashes1),
        );
    }
    crate::wipe_public(&mut uhash);
    Commitment {
        com: hash_of_hashes::<L>(&hashes[..tau]),
        decom: Decommitment { keys, coms },
        seeds,
    }
}

/// H1 of the instances' hashes: the commitment.
fn hash_of_hashes<L: Level>(hashes: &[L::Com]) -> L::Com {
    let mut com_hasher = XofHasher::<L::Xof>::new(Oracle::H1);
    for h in hashes {
        com_hasher.update(h.as_bytes());
    }
    let mut com = L::Com::ZERO;
    com_hasher.finish().read(com.as_bytes_mut());
    com
}

/// The leaves of the instances from `first` on, which have the same number of leaves, with H1 of
/// each instance's commitments in `hashes`: group by group of up to four instances, as many as the
/// processor hashes in step (`sponge`), each group's H1 once its leaves are committed, while they
/// are in the cache. The groups and their instances as tasks.
#[allow(clippy::too_many_arguments)]
fn commit_run<L: Level, K: Leaves<L>>(
    profile: &Profile<L>,
    keys: &[L::Seed],
    iv: &Iv,
    uhash: &[K::Key],
    first: usize,
    seeds: &mut [L::Seed],
    coms: &mut [K::Com],
    hashes: &mut [L::Com],
) {
    if hashes.is_empty() {
        return;
    }
    let n = profile.leaves_of(first);
    par::for_each_chunk3(
        par::Data::secret::<L>(),
        seeds,
        4 * n,
        coms,
        4 * n,
        hashes,
        4,
        |g, seeds, coms, hashes| {
            let first = first + 4 * g;
            par::for_each_chunk2(
                par::Data::secret::<L>(),
                seeds,
                n,
                coms,
                n,
                |k, seeds, coms| {
                    let inst = first + k;
                    K::commit_leaves(profile, keys, iv, &uhash[inst], inst, seeds, coms);
                },
            );
            let msgs: [&[u8]; 4] = core::array::from_fn(|k| {
                as_bytes::<K::Com>(&coms[n * k.min(hashes.len() - 1)..][..n])
            });
            L::hash_many(&msgs[..hashes.len()], Oracle::H1 as u8, hashes);
        },
    );
}

impl<L: Level> Leaves<L> for Hashed {
    type Com = L::LeafCom;
    type Key = L::LeafCom;

    fn keys(profile: &Profile<L>, iv: &Iv) -> Vec<L::LeafCom> {
        uhash_keys(profile, iv)
    }

    #[inline]
    fn commit_leaves(
        profile: &Profile<L>,
        keys: &[L::Seed],
        iv: &Iv,
        uhash: &L::LeafCom,
        inst: usize,
        seeds: &mut [L::Seed],
        coms: &mut [L::LeafCom],
    ) {
        let tweak = (inst + profile.leaves() - 1) as u32;
        debug_assert!(seeds.len().is_multiple_of(LEAVES));
        for (j, (sds, cms)) in seeds
            .as_chunks_mut::<LEAVES>()
            .0
            .iter_mut()
            .zip(coms.as_chunks_mut::<LEAVES>().0)
            .enumerate()
        {
            let leaf_keys: [L::Seed; LEAVES] =
                core::array::from_fn(|k| keys[profile.pos_in_tree(inst, LEAVES * j + k)]);
            for ((bits, sd), cm) in L::leaf_bits(&leaf_keys, iv, tweak).iter().zip(sds).zip(cms) {
                // the 3λ bits that LeafHash adds to its product, which becomes the commitment
                (*sd, *cm) = split_leaf::<L>(bits);
            }
        }
        L::leaf_hashes(uhash, seeds, coms);
    }

    #[inline]
    fn known_leaves(
        profile: &Profile<L>,
        keys: &[L::Seed],
        marked: &[bool],
        hidden: &L::LeafCom,
        iv: &Iv,
        uhash: &L::LeafCom,
        inst: usize,
        x0s: &mut [L::Seed],
        coms: &mut [L::LeafCom],
        seeds: &mut [L::Seed],
    ) {
        let tweak = (inst + profile.leaves() - 1) as u32;
        let n = x0s.len();
        debug_assert!(n.is_multiple_of(LEAVES));
        let mut known = seeds.iter_mut();
        for j in (0..n).step_by(LEAVES) {
            // a hidden leaf's key is unknown (zero): its blocks are dropped
            let alphas: [usize; LEAVES] =
                core::array::from_fn(|k| profile.pos_in_tree(inst, j + k));
            let leaf_keys = alphas.map(|alpha| keys[alpha]);
            let leaves = L::leaf_bits(&leaf_keys, iv, tweak);
            for (k, (alpha, bits)) in alphas.iter().zip(&leaves).enumerate() {
                if marked[*alpha] {
                    // its commitment comes with the opening, and a zero x0 keeps it as it is
                    x0s[j + k] = L::Seed::ZERO;
                    coms[j + k] = *hidden;
                } else {
                    let (sd, rest) = split_leaf::<L>(bits);
                    *known.next().expect("one hidden leaf per instance") = sd;
                    x0s[j + k] = sd;
                    coms[j + k] = rest;
                }
            }
        }
        L::leaf_hashes(uhash, x0s, coms);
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
    fn commit_leaves(
        profile: &Profile<L>,
        keys: &[L::Seed],
        iv: &Iv,
        _key: &(),
        inst: usize,
        seeds: &mut [L::Seed],
        coms: &mut [L::Com],
    ) {
        let tweak = (inst + profile.leaves() - 1) as u32;
        debug_assert!(seeds.len().is_multiple_of(LEAVES));
        for (j, (sds, cms)) in seeds
            .as_chunks_mut::<LEAVES>()
            .0
            .iter_mut()
            .zip(coms.as_chunks_mut::<LEAVES>().0)
            .enumerate()
        {
            let leaf_keys: [L::Seed; LEAVES] =
                core::array::from_fn(|k| keys[profile.pos_in_tree(inst, LEAVES * j + k)]);
            *sds = leaf_keys;
            plain_commitments::<L, LEAVES>(&leaf_keys, iv, tweak, |k, left, right| {
                cms[k] = plain_com::<L>(left, right);
            });
        }
    }

    #[inline]
    fn known_leaves(
        profile: &Profile<L>,
        keys: &[L::Seed],
        marked: &[bool],
        hidden: &L::Com,
        iv: &Iv,
        _key: &(),
        inst: usize,
        x0s: &mut [L::Seed],
        coms: &mut [L::Com],
        seeds: &mut [L::Seed],
    ) {
        let tweak = (inst + profile.leaves() - 1) as u32;
        let n = x0s.len();
        debug_assert!(n.is_multiple_of(LEAVES));
        let mut known = seeds.iter_mut();
        for j in (0..n).step_by(LEAVES) {
            let alphas: [usize; LEAVES] =
                core::array::from_fn(|k| profile.pos_in_tree(inst, j + k));
            let leaf_keys = alphas.map(|alpha| keys[alpha]);
            plain_commitments::<L, LEAVES>(&leaf_keys, iv, tweak, |k, left, right| {
                coms[j + k] = if marked[alphas[k]] {
                    // its commitment comes with the opening
                    *hidden
                } else {
                    plain_com::<L>(left, right)
                };
            });
            for (alpha, key) in alphas.iter().zip(&leaf_keys) {
                if !marked[*alpha] {
                    *known.next().expect("one hidden leaf per instance") = *key;
                }
            }
        }
    }
}

/// Marks the hidden leaves and their ancestors in `marked` and returns the number of marked
/// nodes (`mark_nodes`).
fn mark<L: Level>(profile: &Profile<L>, marked: &mut [bool], i_delta: &[usize]) -> usize {
    let mut n_h = 0;
    for (i, &d) in i_delta.iter().enumerate() {
        let mut alpha = profile.pos_in_tree(i, d);
        marked[alpha] = true;
        n_h += 1;
        while alpha > 0 {
            let parent = (alpha - 1) / 2;
            if marked[parent] {
                break;
            }
            marked[parent] = true;
            n_h += 1;
            alpha = parent;
        }
    }
    n_h
}

/// Whether the opening of `i_delta` keeps within `T_open` nodes, as [`open`] finds, with
/// `marked` ($`2L - 1`$ entries, all clear) as scratch, which it leaves clear: for the prover's
/// grinding, which asks it of every challenge whose last bits are zero, 43 times per proof on
/// average under the small profile, without the allocation of [`open`] each time.
pub(crate) fn opening_fits<L: Level>(
    profile: &Profile<L>,
    marked: &mut [bool],
    i_delta: &[usize],
) -> bool {
    let n_h = mark(profile, marked, i_delta);
    // each path cleared up to a node that a path before it cleared, above which all are clear
    for (i, &d) in i_delta.iter().enumerate() {
        let mut alpha = profile.pos_in_tree(i, d);
        while marked[alpha] {
            marked[alpha] = false;
            if alpha == 0 {
                break;
            }
            alpha = (alpha - 1) / 2;
        }
    }
    n_h < 2 * profile.tau() + profile.t_open()
}

/// `BAVC.Open(decom, I_Δ)`: `None` when the opening would exceed `T_open` nodes (the prover then
/// grinds another challenge).
pub fn open<'a, L: Level, K: Leaves<L>>(
    profile: &Profile<L>,
    decom: &'a Decommitment<L, K>,
    i_delta: &[usize],
) -> Option<Opening<'a, L, K>> {
    let l = profile.leaves();
    // public, and wiped as cheaply when it goes back
    let mut marked = Buf::zeroed(2 * l - 1, true);
    let n_h = mark(profile, &mut marked, i_delta);
    if n_h + 1 > 2 * profile.tau() + profile.t_open() {
        return None;
    }
    // an opening that fits reveals at most T_open nodes: room for them all at once, so that the
    // vector does not move as it grows
    let mut nodes = Vec::with_capacity(profile.t_open());
    nodes.extend((0..l - 1).rev().filter_map(|i| {
        let (left, right) = (marked[2 * i + 1], marked[2 * i + 2]);
        (left ^ right).then(|| &decom.keys[2 * i + 1 + usize::from(left)])
    }));
    let coms = i_delta
        .iter()
        .enumerate()
        .map(|(i, &d)| &decom.coms[profile.leaf_offset(i) + d])
        .collect();
    Some(Opening { coms, nodes })
}

/// `BAVC.Reconstruct(decom_I, I_Δ, iv)`: the commitment and the seeds of every leaf but the
/// hidden ones, in the order of the instances. `None` for a malformed opening: too few nodes, or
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
    // one hidden leaf, and so one commitment, per instance
    if coms.len() != tau || i_delta.len() != tau {
        return None;
    }
    // the verifier's buffers, public, are not wiped
    let mut marked = Buf::zeroed(2 * l - 1, false);
    for (i, &d) in i_delta.iter().enumerate() {
        marked[profile.pos_in_tree(i, d)] = true;
    }
    let mut keys = Buf::zeroed(2 * l - 1, false);
    let mut next_node = nodes.iter();
    for i in (0..l - 1).rev() {
        let (left, right) = (marked[2 * i + 1], marked[2 * i + 2]);
        if left | right {
            marked[i] = true;
        }
        if left ^ right {
            keys[2 * i + 1 + usize::from(left)] = *next_node.next()?;
        }
    }
    // the unused nodes are the zero padding of the encoding
    if next_node.any(|node| node.as_bytes().iter().any(|&b| b != 0)) {
        return None;
    }
    for level in levels(l) {
        expand_level::<L>(par::Data::Public, &mut keys, iv, level, &|i| !marked[i]);
    }
    let uhash = K::keys(profile, iv);
    // the seeds of the leaves of each instance but its hidden one, and H1 of each instance's
    // commitments
    let mut seeds = Buf::zeroed(l - tau, false);
    let mut hashes = [L::Com::ZERO; MAX_TAU];
    {
        let leaves = Known::<L, K> {
            profile,
            keys: &keys,
            marked: &marked,
            coms,
            iv,
            uhash: &uhash,
        };
        // the instances of k bits, then those of k - 1 bits
        let split = profile.leaf_offset(tau1) - tau1;
        let (seeds0, seeds1) = seeds.split_at_mut(split);
        let (hashes0, hashes1) = hashes[..tau].split_at_mut(tau1);
        par::join(
            par::Data::Public,
            || leaves.run(0, seeds0, hashes0),
            || leaves.run(tau1, seeds1, hashes1),
        );
    }
    Some((hash_of_hashes::<L>(&hashes[..tau]), seeds))
}

/// What the verifier knows of the leaves: the node keys outside the paths of the hidden leaves,
/// which `marked` marks, and the commitments of the hidden leaves, one per instance.
struct Known<'a, L: Level, K: Leaves<L>> {
    profile: &'a Profile<L>,
    keys: &'a [L::Seed],
    marked: &'a [bool],
    coms: &'a [K::Com],
    iv: &'a Iv,
    uhash: &'a [K::Key],
}

impl<L: Level, K: Leaves<L>> Known<'_, L, K> {
    /// [`commit_run`] for the verifier: the seeds of the leaves of the instances from `first` on but
    /// the hidden ones, with H1 of each instance's commitments in `hashes`. The commitments of a
    /// group are kept for its H1 only: with those of all leaves at once (1 MiB under the small
    /// profile) the reconstruction took 1.10 times as long on an AMD EPYC (Zen 3), 13.4 against
    /// 12.2 ms with rows of 2857 bytes (`vole::reconstruct`, 12 alternated runs, 0.2.1).
    fn run(&self, first: usize, seeds: &mut [L::Seed], hashes: &mut [L::Com]) {
        if hashes.is_empty() {
            return;
        }
        let n = self.profile.leaves_of(first);
        // each instance's leaves in order, the first 16 bytes and the commitment of each, in
        // buffers of a group's four instances: made once for all the groups without the feature
        // `parallel`, as 0.2.1 did, and once per group, a task, with it
        let buffers = || {
            (
                Buf::<L::Seed>::zeroed(4 * n, false),
                Buf::<K::Com>::zeroed(4 * n, false),
            )
        };
        par::for_each_chunk2_init(
            par::Data::Public,
            seeds,
            4 * (n - 1),
            hashes,
            4,
            buffers,
            |(x0s, group), g, seeds, hashes| {
                let first = first + 4 * g;
                let (x0s, group) = (&mut x0s[..hashes.len() * n], &mut group[..hashes.len() * n]);
                par::for_each_chunk3(
                    par::Data::Public,
                    x0s,
                    n,
                    group,
                    n,
                    seeds,
                    n - 1,
                    |k, x0s, coms, seeds| {
                        let inst = first + k;
                        K::known_leaves(
                            self.profile,
                            self.keys,
                            self.marked,
                            &self.coms[inst],
                            self.iv,
                            &self.uhash[inst],
                            inst,
                            x0s,
                            coms,
                            seeds,
                        );
                    },
                );
                let msgs: [&[u8]; 4] = core::array::from_fn(|k| {
                    as_bytes::<K::Com>(&group[n * k.min(hashes.len() - 1)..][..n])
                });
                L::hash_many(&msgs[..hashes.len()], Oracle::H1 as u8, hashes);
            },
        );
    }
}
