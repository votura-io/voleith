//! The batch all-but-one vector commitment of FAEST v2 at $`\lambda = 128`$ (specification §5.1,
//! faest-rs `bavc::Bavc`): one GGM tree whose $`L`$ leaves are interleaved over the $`\tau`$ small
//! VOLE instances, leaf commitments with a universal hash, and an opening of all leaves but one
//! per instance whose size is bounded by `T_open` nodes.

use core::ops::Range;

use crate::{
    aes::{self, Backend},
    level::L128,
    oracle::{Hasher, Oracle},
    par,
    prg::{Iv, LEAVES, NODES, SEED_BYTES, first_block, leaf_blocks, node_blocks},
    profile::{LAMBDA_BYTES, Profile},
    uhash::{leaf_hash, leaf_hashes},
};

/// A seed or a node key.
pub type Seed = [u8; SEED_BYTES];
/// A leaf commitment ($`3\lambda`$ bits).
pub type LeafCommitment = [u8; 3 * LAMBDA_BYTES];

/// What the prover keeps to open: every node key and every leaf commitment.
pub struct Decommitment {
    keys: Vec<Seed>,
    coms: Vec<LeafCommitment>,
}

impl Decommitment {
    /// The node keys and the leaf commitments, for the known-answer tests. The keys are secret.
    #[doc(hidden)]
    pub fn parts(&self) -> (&[Seed], &[LeafCommitment]) {
        (&self.keys, &self.coms)
    }
}

impl Drop for Decommitment {
    /// Wipes the node keys, which are secret. The leaf commitments, public, a megabyte under the
    /// small profile, are not: they are the one buffer of a proof's own that it frees with data in
    /// it (`tests/wipe.rs`), as the verifier recomputes all of them but the hidden ones, which the
    /// proof carries.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if !cfg!(feature = "zeroize") {
            return;
        }
        for key in &mut self.keys {
            key.zeroize();
        }
    }
}

/// The result of a commitment: `com` ($`2\lambda`$ bits), the decommitment and the leaf seeds
/// in the order of the instances.
pub struct Commitment {
    /// The commitment `h`.
    pub com: [u8; 2 * LAMBDA_BYTES],
    /// What the opening needs.
    pub decom: Decommitment,
    /// The seeds of the leaves, instance by instance.
    pub seeds: Vec<Seed>,
}

/// An opening: the commitments of the hidden leaves and the revealed nodes, in the order of the
/// encoding (`decom_i`), before padding.
pub struct Opening<'a> {
    /// The commitments of the $`\tau`$ hidden leaves.
    pub coms: Vec<&'a LeafCommitment>,
    /// The revealed nodes.
    pub nodes: Vec<&'a Seed>,
}

/// `LeafCommit(key, iv, tweak, uhash)`: `PRG(key, iv, tweak)` gives $`4\lambda`$ bits, whose
/// first $`\lambda`$ are the leaf seed and whose `LeafHash` is the commitment.
pub fn leaf_commit(key: &Seed, iv: &Iv, tweak: u32, uhash: &[u8; 48]) -> (Seed, LeafCommitment) {
    let [blocks] = aes::blocks::<1, 4>(Backend::detect(), &[*key], &[first_block(iv, tweak)]);
    commitment_of(&blocks, uhash)
}

/// The seed and the commitment of a leaf from the four blocks of its PRG.
#[inline]
fn commitment_of(blocks: &[[u8; 16]; 4], uhash: &[u8; 48]) -> (Seed, LeafCommitment) {
    let hash: &[u8; 4 * LAMBDA_BYTES] = blocks.as_flattened().try_into().expect("64 bytes");
    (blocks[0], leaf_hash(uhash, hash))
}

/// The four blocks of a leaf's PRG as its seed, the first, and the other three, which
/// [`leaf_hashes`] turns into its commitment.
#[inline(always)]
fn split_leaf(blocks: &[[u8; 16]; 4]) -> (Seed, LeafCommitment) {
    let rest: LeafCommitment = blocks[1..].as_flattened().try_into().expect("48 bytes");
    (blocks[0], rest)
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
fn expand_level(
    kind: par::Data,
    keys: &mut [Seed],
    iv: &Iv,
    level: Range<usize>,
    expand: &(impl Fn(usize) -> bool + Sync),
) {
    let (parents, children) = keys.split_at_mut(2 * level.start + 1);
    let parents = &parents[level.clone()];
    let children = &mut children[..2 * level.len()];
    if level.len() <= LEVEL_CHUNK {
        expand_nodes(parents, level.start, children, iv, expand);
    } else {
        par::for_each_chunk(kind, children, 2 * LEVEL_CHUNK, |c, kids| {
            let first = c * LEVEL_CHUNK;
            let parents = &parents[first..first + kids.len() / 2];
            expand_nodes(parents, level.start + first, kids, iv, expand);
        });
    }
}

/// Expands the nodes from `first` on, whose keys are `parents`, those for which `expand` holds,
/// into `children`, two each, [`NODES`] at a time.
fn expand_nodes(
    parents: &[Seed],
    first: usize,
    children: &mut [Seed],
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
        let blocks = node_blocks(&node_keys, iv, &batch.map(|j| (first + j) as u32));
        for (&j, [left, right]) in batch.iter().zip(blocks).take(count) {
            children[2 * j] = left;
            children[2 * j + 1] = right;
        }
    }
}

/// The keys of the $`2L - 1`$ nodes: `keys[0] = r`, and node $`\alpha`$ expands with the tweak
/// $`\alpha`$ into its children $`2\alpha + 1`$ and $`2\alpha + 2`$.
fn construct_keys(profile: &Profile<L128>, r: &Seed, iv: &Iv) -> Vec<Seed> {
    let l = profile.leaves();
    let mut keys = vec![[0u8; SEED_BYTES]; 2 * l - 1];
    keys[0] = *r;
    for level in levels(l) {
        expand_level(par::Data::Secret, &mut keys, iv, level, &|_| true);
    }
    keys
}

/// The universal hash keys of the leaf commitments: $`3\lambda`$ bits per instance from `H0(iv)`.
fn uhash_keys(profile: &Profile<L128>, iv: &Iv) -> Vec<[u8; 48]> {
    let mut h0 = Hasher::new(Oracle::H0);
    h0.update(iv);
    let mut reader = h0.finish();
    (0..profile.tau())
        .map(|_| {
            let mut u = [0u8; 48];
            reader.read(&mut u);
            u
        })
        .collect()
}

/// The most instances of a profile, for the hashes of their leaf commitments on the stack.
const MAX_TAU: usize = 32;

/// `BAVC.Commit(r, iv)`.
pub fn commit(profile: &Profile<L128>, r: &Seed, iv: &Iv) -> Commitment {
    let (l, tau, tau1) = (profile.leaves(), profile.tau(), profile.tau1());
    assert!(tau <= MAX_TAU);
    let keys = construct_keys(profile, r, iv);
    let mut uhash = uhash_keys(profile, iv);
    // the seeds and the commitments of the leaves, instance by instance, written in place (the
    // vectors have their length, so that the secrets move nowhere else), and H1 of each
    // instance's commitments, on the stack, so that the commitment frees no other block
    // (`tests/wipe.rs`)
    let mut seeds = vec![[0u8; SEED_BYTES]; l];
    let mut coms = vec![[0u8; 3 * LAMBDA_BYTES]; l];
    let mut hashes = [[0u8; 2 * LAMBDA_BYTES]; MAX_TAU];
    {
        // the instances of k bits, then those of k - 1 bits
        let split = profile.leaf_offset(tau1);
        let (seeds0, seeds1) = seeds.split_at_mut(split);
        let (coms0, coms1) = coms.split_at_mut(split);
        let (hashes0, hashes1) = hashes[..tau].split_at_mut(tau1);
        let run = |first, seeds: &mut [Seed], coms: &mut [LeafCommitment], hashes: &mut [_]| {
            commit_run(profile, &keys, iv, &uhash, first, seeds, coms, hashes);
        };
        par::join(
            par::Data::Secret,
            || run(0, seeds0, coms0, hashes0),
            || run(tau1, seeds1, coms1, hashes1),
        );
    }
    crate::wipe_public(&mut uhash);
    let mut com_hasher = Hasher::new(Oracle::H1);
    for h in &hashes[..tau] {
        com_hasher.update(h);
    }
    Commitment {
        com: com_hasher.finish_array(),
        decom: Decommitment { keys, coms },
        seeds,
    }
}

/// The leaves of the instances from `first` on, which have the same number of leaves, with H1 of
/// each instance's commitments in `hashes`: group by group of up to four instances, as many as the
/// processor hashes in step (`sponge`), each group's H1 once its leaves are committed, while they
/// are in the cache. The groups and their instances as tasks.
#[allow(clippy::too_many_arguments)]
fn commit_run(
    profile: &Profile<L128>,
    keys: &[Seed],
    iv: &Iv,
    uhash: &[[u8; 48]],
    first: usize,
    seeds: &mut [Seed],
    coms: &mut [LeafCommitment],
    hashes: &mut [[u8; 2 * LAMBDA_BYTES]],
) {
    if hashes.is_empty() {
        return;
    }
    let n = profile.leaves_of(first);
    par::for_each_chunk3(
        par::Data::Secret,
        seeds,
        4 * n,
        coms,
        4 * n,
        hashes,
        4,
        |g, seeds, coms, hashes| {
            let first = first + 4 * g;
            par::for_each_chunk2(par::Data::Secret, seeds, n, coms, n, |k, seeds, coms| {
                let inst = first + k;
                commit_leaves(profile, keys, iv, &uhash[inst], inst, seeds, coms);
            });
            let msgs: [&[u8]; 4] =
                core::array::from_fn(|k| coms[n * k.min(hashes.len() - 1)..][..n].as_flattened());
            crate::sponge::hash_many(&msgs[..hashes.len()], Oracle::H1 as u8, hashes);
        },
    );
}

/// The seeds and the commitments of the leaves of instance `inst`, written into `seeds` and
/// `coms`.
fn commit_leaves(
    profile: &Profile<L128>,
    keys: &[Seed],
    iv: &Iv,
    uhash: &[u8; 48],
    inst: usize,
    seeds: &mut [Seed],
    coms: &mut [LeafCommitment],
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
        let leaf_keys: [Seed; LEAVES] =
            core::array::from_fn(|k| keys[profile.pos_in_tree(inst, LEAVES * j + k)]);
        for ((blocks, sd), cm) in leaf_blocks(&leaf_keys, iv, tweak).iter().zip(sds).zip(cms) {
            // the 48 bytes that LeafHash adds to its product, which becomes the commitment
            (*sd, *cm) = split_leaf(blocks);
        }
    }
    leaf_hashes(uhash, seeds, coms);
}

/// Marks the hidden leaves and their ancestors in `marked` and returns the number of marked
/// nodes (`mark_nodes`).
fn mark(profile: &Profile<L128>, marked: &mut [bool], i_delta: &[usize]) -> usize {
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
pub(crate) fn opening_fits(
    profile: &Profile<L128>,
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
pub fn open<'a>(
    profile: &Profile<L128>,
    decom: &'a Decommitment,
    i_delta: &[usize],
) -> Option<Opening<'a>> {
    let l = profile.leaves();
    let mut marked = vec![false; 2 * l - 1];
    let n_h = mark(profile, &mut marked, i_delta);
    if n_h + 1 > 2 * profile.tau() + profile.t_open() {
        crate::wipe_public(&mut marked);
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
    crate::wipe_public(&mut marked);
    Some(Opening { coms, nodes })
}

/// `BAVC.Reconstruct(decom_I, I_Δ, iv)`: the commitment and the seeds of every leaf but the
/// hidden ones, in the order of the instances. `None` for a malformed opening: too few nodes, or
/// padding that is not zero.
pub fn reconstruct(
    profile: &Profile<L128>,
    coms: &[LeafCommitment],
    nodes: &[Seed],
    i_delta: &[usize],
    iv: &Iv,
) -> Option<([u8; 2 * LAMBDA_BYTES], Vec<Seed>)> {
    let (l, tau, tau1) = (profile.leaves(), profile.tau(), profile.tau1());
    assert!(tau <= MAX_TAU);
    // one hidden leaf, and so one commitment, per instance
    if coms.len() != tau || i_delta.len() != tau {
        return None;
    }
    let mut marked = vec![false; 2 * l - 1];
    for (i, &d) in i_delta.iter().enumerate() {
        marked[profile.pos_in_tree(i, d)] = true;
    }
    let mut keys = vec![[0u8; SEED_BYTES]; 2 * l - 1];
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
    if next_node.any(|node| node.iter().any(|&b| b != 0)) {
        return None;
    }
    for level in levels(l) {
        expand_level(par::Data::Public, &mut keys, iv, level, &|i| !marked[i]);
    }
    let uhash = uhash_keys(profile, iv);
    // the seeds of the leaves of each instance but its hidden one, and H1 of each instance's
    // commitments
    let mut seeds = vec![[0u8; SEED_BYTES]; l - tau];
    let mut hashes = [[0u8; 2 * LAMBDA_BYTES]; MAX_TAU];
    {
        let leaves = Known {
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
    let mut com_hasher = Hasher::new(Oracle::H1);
    for h in &hashes[..tau] {
        com_hasher.update(h);
    }
    Some((com_hasher.finish_array(), seeds))
}

/// What the verifier knows of the leaves: the node keys outside the paths of the hidden leaves,
/// which `marked` marks, and the commitments of the hidden leaves, one per instance.
struct Known<'a> {
    profile: &'a Profile<L128>,
    keys: &'a [Seed],
    marked: &'a [bool],
    coms: &'a [LeafCommitment],
    iv: &'a Iv,
    uhash: &'a [[u8; 48]],
}

impl Known<'_> {
    /// [`commit_run`] for the verifier: the seeds of the leaves of the instances from `first` on but
    /// the hidden ones, with H1 of each instance's commitments in `hashes`. The commitments of a
    /// group are kept for its H1 only: with those of all leaves at once (1 MiB under the small
    /// profile) the reconstruction took 1.10 times as long on an AMD EPYC (Zen 3), 13.4 against
    /// 12.2 ms with rows of 2857 bytes (`vole::reconstruct`, 12 alternated runs, 0.2.1).
    fn run(&self, first: usize, seeds: &mut [Seed], hashes: &mut [[u8; 2 * LAMBDA_BYTES]]) {
        if hashes.is_empty() {
            return;
        }
        let n = self.profile.leaves_of(first);
        // each instance's leaves in order, the first 16 bytes and the commitment of each, in
        // buffers of a group's four instances: made once for all the groups without the feature
        // `parallel`, as 0.2.1 did, and once per group, a task, with it
        let buffers = || (vec![[0u8; 16]; 4 * n], vec![[0u8; 3 * LAMBDA_BYTES]; 4 * n]);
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
                        self.leaves(first + k, x0s, coms, seeds);
                    },
                );
                let msgs: [&[u8]; 4] = core::array::from_fn(|k| {
                    group[n * k.min(hashes.len() - 1)..][..n].as_flattened()
                });
                crate::sponge::hash_many(&msgs[..hashes.len()], Oracle::H1 as u8, hashes);
            },
        );
    }

    /// The leaves of instance `inst`: the first 16 bytes and the commitment of each in `x0s` and
    /// `coms`, and the seeds of all but the hidden one in `seeds`.
    fn leaves(
        &self,
        inst: usize,
        x0s: &mut [[u8; 16]],
        coms: &mut [LeafCommitment],
        seeds: &mut [Seed],
    ) {
        let profile = self.profile;
        let tweak = (inst + profile.leaves() - 1) as u32;
        let n = x0s.len();
        debug_assert!(n.is_multiple_of(LEAVES));
        let mut known = seeds.iter_mut();
        for j in (0..n).step_by(LEAVES) {
            // a hidden leaf's key is unknown (zero): its blocks are dropped
            let alphas: [usize; LEAVES] =
                core::array::from_fn(|k| profile.pos_in_tree(inst, j + k));
            let leaf_keys = alphas.map(|alpha| self.keys[alpha]);
            let leaves = leaf_blocks(&leaf_keys, self.iv, tweak);
            for (k, (alpha, blocks)) in alphas.iter().zip(&leaves).enumerate() {
                if self.marked[*alpha] {
                    // its commitment comes with the opening, and a zero x0 keeps it as it is
                    x0s[j + k] = [0; 16];
                    coms[j + k] = self.coms[inst];
                } else {
                    let (sd, rest) = split_leaf(blocks);
                    *known.next().expect("one hidden leaf per instance") = sd;
                    x0s[j + k] = sd;
                    coms[j + k] = rest;
                }
            }
        }
        leaf_hashes(&self.uhash[inst], x0s, coms);
    }
}
