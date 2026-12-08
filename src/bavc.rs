//! The batch all-but-one vector commitment of FAEST v2 at $`\lambda = 128`$ (specification §5.1,
//! faest-rs `bavc::Bavc`): one GGM tree whose $`L`$ leaves are interleaved over the $`\tau`$ small
//! VOLE instances, leaf commitments with a universal hash, and an opening of all leaves but one
//! per instance whose size is bounded by `T_open` nodes.

use core::ops::Range;

use crate::{
    aes::{self, Backend},
    oracle::{Hasher, Oracle},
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

/// Expands the nodes `alphas` of one level, whose keys are set, into their children: node
/// $`\alpha`$ with the tweak $`\alpha`$ into $`2\alpha + 1`$ and $`2\alpha + 2`$, [`NODES`] at a
/// time.
fn expand_nodes(keys: &mut [Seed], iv: &Iv, alphas: impl Iterator<Item = usize>) {
    let mut alphas = alphas.peekable();
    while alphas.peek().is_some() {
        let mut batch = [0usize; NODES];
        let mut count = 0;
        for (slot, alpha) in batch.iter_mut().zip(&mut alphas) {
            *slot = alpha;
            count += 1;
        }
        // the unused places of a last, short batch expand node 0 again, whose output is dropped
        let node_keys = batch.map(|alpha| keys[alpha]);
        let children = node_blocks(&node_keys, iv, &batch.map(|alpha| alpha as u32));
        for (&alpha, [left, right]) in batch.iter().zip(children).take(count) {
            keys[2 * alpha + 1] = left;
            keys[2 * alpha + 2] = right;
        }
    }
}

/// The keys of the $`2L - 1`$ nodes: `keys[0] = r`, and node $`\alpha`$ expands with the tweak
/// $`\alpha`$ into its children $`2\alpha + 1`$ and $`2\alpha + 2`$.
fn construct_keys(profile: &Profile, r: &Seed, iv: &Iv) -> Vec<Seed> {
    let l = profile.leaves();
    let mut keys = vec![[0u8; SEED_BYTES]; 2 * l - 1];
    keys[0] = *r;
    for level in levels(l) {
        expand_nodes(&mut keys, iv, level);
    }
    keys
}

/// The universal hash keys of the leaf commitments: $`3\lambda`$ bits per instance from `H0(iv)`.
fn uhash_keys(profile: &Profile, iv: &Iv) -> Vec<[u8; 48]> {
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

/// `BAVC.Commit(r, iv)`.
pub fn commit(profile: &Profile, r: &Seed, iv: &Iv) -> Commitment {
    let l = profile.leaves();
    let keys = construct_keys(profile, r, iv);
    let uhash = uhash_keys(profile, iv);
    let mut com_hasher = Hasher::new(Oracle::H1);
    let mut seeds = Vec::with_capacity(l);
    let mut coms = Vec::with_capacity(l);
    // the instances group by group, each group's H1 once its leaves are committed, while they are
    // in the cache
    let mut i = 0;
    while i < profile.tau() {
        let count = group_len(profile, i);
        for inst in i..i + count {
            let tweak = (inst + l - 1) as u32;
            let first = seeds.len();
            debug_assert!(profile.leaves_of(inst).is_multiple_of(LEAVES));
            for j in (0..profile.leaves_of(inst)).step_by(LEAVES) {
                let leaf_keys: [Seed; LEAVES] =
                    core::array::from_fn(|k| keys[profile.pos_in_tree(inst, j + k)]);
                for blocks in &leaf_blocks(&leaf_keys, iv, tweak) {
                    let (sd, rest) = split_leaf(blocks);
                    seeds.push(sd);
                    // the 48 bytes that LeafHash adds to its product, which becomes the
                    // commitment below (the vector has its capacity, so the secret moves nowhere
                    // else)
                    coms.push(rest);
                }
            }
            leaf_hashes(&uhash[inst], &seeds[first..], &mut coms[first..]);
        }
        let msgs: [&[u8]; 4] = core::array::from_fn(|k| {
            let inst = i + k.min(count - 1);
            let start = profile.leaf_offset(inst);
            coms[start..start + profile.leaves_of(inst)].as_flattened()
        });
        group_hashes(&msgs[..count], |h| com_hasher.update(h));
        i += count;
    }
    Commitment {
        com: com_hasher.finish_array(),
        decom: Decommitment { keys, coms },
        seeds,
    }
}

/// The number of instances from instance `i` whose leaf commitments H1 hashes at once: up to four
/// with the same number of leaves as instance `i`, as many as the processor hashes in step
/// (`sponge`).
fn group_len(profile: &Profile, i: usize) -> usize {
    let n = profile.leaves_of(i);
    (i..profile.tau().min(i + 4))
        .take_while(|&j| profile.leaves_of(j) == n)
        .count()
}

/// H1 of each of `msgs`, the leaf commitments of the instances of a group, given to `each` in
/// order. The hashes stay on the stack, so that the commitment frees no other block
/// (`tests/wipe.rs`).
fn group_hashes(msgs: &[&[u8]], mut each: impl FnMut(&[u8; 2 * LAMBDA_BYTES])) {
    let mut out = [[0u8; 2 * LAMBDA_BYTES]; 4];
    crate::sponge::hash_many(msgs, Oracle::H1 as u8, &mut out[..msgs.len()]);
    for h in &out[..msgs.len()] {
        each(h);
    }
}

/// Marks the hidden leaves and their ancestors in `marked` and returns the number of marked
/// nodes (`mark_nodes`).
fn mark(profile: &Profile, marked: &mut [bool], i_delta: &[usize]) -> usize {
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
pub(crate) fn opening_fits(profile: &Profile, marked: &mut [bool], i_delta: &[usize]) -> bool {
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
    profile: &Profile,
    decom: &'a Decommitment,
    i_delta: &[usize],
) -> Option<Opening<'a>> {
    let l = profile.leaves();
    let mut marked = vec![false; 2 * l - 1];
    let n_h = mark(profile, &mut marked, i_delta);
    if n_h + 1 > 2 * profile.tau() + profile.t_open() {
        return None;
    }
    let nodes = (0..l - 1)
        .rev()
        .filter_map(|i| {
            let (left, right) = (marked[2 * i + 1], marked[2 * i + 2]);
            (left ^ right).then(|| &decom.keys[2 * i + 1 + usize::from(left)])
        })
        .collect();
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
pub fn reconstruct(
    profile: &Profile,
    coms: &[LeafCommitment],
    nodes: &[Seed],
    i_delta: &[usize],
    iv: &Iv,
) -> Option<([u8; 2 * LAMBDA_BYTES], Vec<Seed>)> {
    let l = profile.leaves();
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
        expand_nodes(&mut keys, iv, level.filter(|&i| !marked[i]));
    }
    let uhash = uhash_keys(profile, iv);
    let mut com_hasher = Hasher::new(Oracle::H1);
    let mut seeds = Vec::with_capacity(l - profile.tau());
    let mut hidden = coms.iter();
    // an instance's leaves in order, the first 16 bytes of each and its commitment
    let most = (0..profile.tau())
        .map(|i| profile.leaves_of(i))
        .max()
        .unwrap_or(0);
    let mut x0s = vec![[0u8; 16]; most];
    // the commitments of a group of up to four instances, for its H1 at once, reused from group to
    // group: with those of all leaves at once (1 MiB under the small profile) the reconstruction
    // took 1.10 times as long on an AMD EPYC (Zen 3), 13.4 against 12.2 ms with rows of 2857 bytes
    // (`vole::reconstruct`, 12 alternated runs)
    let mut group = vec![[0u8; 3 * LAMBDA_BYTES]; 4 * most];
    let mut i = 0;
    while i < profile.tau() {
        let count = group_len(profile, i);
        for (inst, tree_coms) in (i..i + count).zip(group.chunks_mut(most)) {
            let tweak = (inst + l - 1) as u32;
            let n = profile.leaves_of(inst);
            debug_assert!(n.is_multiple_of(LEAVES));
            for j in (0..n).step_by(LEAVES) {
                // a hidden leaf's key is unknown (zero): its blocks are dropped
                let alphas: [usize; LEAVES] =
                    core::array::from_fn(|k| profile.pos_in_tree(inst, j + k));
                let leaf_keys = alphas.map(|alpha| keys[alpha]);
                let leaves = leaf_blocks(&leaf_keys, iv, tweak);
                for (k, (alpha, blocks)) in alphas.iter().zip(&leaves).enumerate() {
                    if marked[*alpha] {
                        // its commitment comes with the opening, and a zero x0 keeps it as it is
                        x0s[j + k] = [0; 16];
                        tree_coms[j + k] = *hidden.next()?;
                    } else {
                        let (sd, rest) = split_leaf(blocks);
                        seeds.push(sd);
                        x0s[j + k] = sd;
                        tree_coms[j + k] = rest;
                    }
                }
            }
            leaf_hashes(&uhash[inst], &x0s[..n], &mut tree_coms[..n]);
        }
        let msgs: [&[u8]; 4] = core::array::from_fn(|k| {
            let k = k.min(count - 1);
            group[k * most..k * most + profile.leaves_of(i + k)].as_flattened()
        });
        group_hashes(&msgs[..count], |h| com_hasher.update(h));
        i += count;
    }
    Some((com_hasher.finish_array(), seeds))
}
