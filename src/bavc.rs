//! The batch all-but-one vector commitment of FAEST v2 at $`\lambda = 128`$ (specification §5.1,
//! faest-rs `bavc::Bavc`): one GGM tree whose $`L`$ leaves are interleaved over the $`\tau`$ small
//! VOLE instances, leaf commitments with a universal hash, and an opening of all leaves but one
//! per instance whose size is bounded by `T_open` nodes.

use crate::{
    oracle::{Hasher, Oracle},
    prg::{Iv, Prg, SEED_BYTES},
    profile::{LAMBDA_BYTES, Profile},
    uhash::leaf_hash,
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
    let mut hash = [0u8; 4 * LAMBDA_BYTES];
    Prg::new(key, iv, tweak).read(&mut hash);
    let com = leaf_hash(uhash, &hash);
    let sd = hash[..SEED_BYTES].try_into().expect("16 bytes");
    (sd, com)
}

/// The keys of the $`2L - 1`$ nodes: `keys[0] = r`, and node $`\alpha`$ expands with the tweak
/// $`\alpha`$ into its children $`2\alpha + 1`$ and $`2\alpha + 2`$.
fn construct_keys(profile: &Profile, r: &Seed, iv: &Iv) -> Vec<Seed> {
    let l = profile.leaves();
    let mut keys = vec![[0u8; SEED_BYTES]; 2 * l - 1];
    keys[0] = *r;
    for alpha in 0..l - 1 {
        let mut prg = Prg::new(&keys[alpha], iv, alpha as u32);
        keys[2 * alpha + 1] = prg.read_block();
        keys[2 * alpha + 2] = prg.read_block();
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
    for (i, uhash_i) in uhash.iter().enumerate() {
        let mut hi = Hasher::new(Oracle::H1);
        let tweak = (i + l - 1) as u32;
        for j in 0..profile.leaves_of(i) {
            let (sd, com) = leaf_commit(&keys[profile.pos_in_tree(i, j)], iv, tweak, uhash_i);
            hi.update(&com);
            seeds.push(sd);
            coms.push(com);
        }
        com_hasher.update(&hi.finish_array::<{ 2 * LAMBDA_BYTES }>());
    }
    Commitment {
        com: com_hasher.finish_array(),
        decom: Decommitment { keys, coms },
        seeds,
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
    for i in 0..l - 1 {
        if !marked[i] {
            let mut prg = Prg::new(&keys[i], iv, i as u32);
            keys[2 * i + 1] = prg.read_block();
            keys[2 * i + 2] = prg.read_block();
        }
    }
    let uhash = uhash_keys(profile, iv);
    let mut com_hasher = Hasher::new(Oracle::H1);
    let mut seeds = Vec::with_capacity(l - profile.tau());
    let mut hidden = coms.iter();
    for (i, uhash_i) in uhash.iter().enumerate() {
        let mut hi = Hasher::new(Oracle::H1);
        let tweak = (i + l - 1) as u32;
        for j in 0..profile.leaves_of(i) {
            let alpha = profile.pos_in_tree(i, j);
            if marked[alpha] {
                hi.update(hidden.next()?);
            } else {
                let (sd, h) = leaf_commit(&keys[alpha], iv, tweak, uhash_i);
                seeds.push(sd);
                hi.update(&h);
            }
        }
        com_hasher.update(&hi.finish_array::<{ 2 * LAMBDA_BYTES }>());
    }
    Some((com_hasher.finish_array(), seeds))
}
