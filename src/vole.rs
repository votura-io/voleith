//! VOLE correlations from the vector commitment (FAEST v2 §5.2, faest-rs `vole`).
//!
//! The prover expands every leaf seed of instance $`i`$ into $`\hat\ell`$ bits $`r_j`$ and sets
//! $`u_i = \sum_j r_j`$ and, for each bit $`b`$ of the instance, row $`b`$ of $`V_i`$ to
//! $`\sum_{j : \mathrm{bit}_b(j)} r_j`$ (`ConvertToVOLE`). The corrections $`c_i = u_i \oplus u_0`$
//! let every instance share $`u = u_0`$. The verifier, missing the leaf $`\Delta_i`$, computes the
//! same sums over the indices $`j \oplus \Delta_i`$ and adds $`c_i`$ to the rows of the set bits
//! of $`\Delta_i`$, so that row $`b`$ of $`Q`$ is $`V[b] \oplus \Delta_b \cdot u`$ for the bits
//! $`\Delta_b`$ of $`\Delta`$. The rows of all instances are stacked in the order of the bits of
//! $`\Delta`$, and the last `w_grind` rows are zero.
//!
//! [`transpose`] turns the $`\lambda`$ rows into one field element per bit position: the VOLE
//! relation $`q_c = v_c + u_c \Delta`$ in $`\mathrm{GF}(2^{128})`$.

use alloc::vec::Vec;
use side_channel_toolkit::wipe::Scratch;
use side_channel_toolkit::wipe::Secret;

use crate::{
    bavc::{self, Commitment, Decommitment},
    field::Gf128,
    keep::{Buf, Kept},
    level::L128,
    level::{Bytes, Expansion, Level},
    par,
    prg::{Iv, first_block},
    profile::Profile,
    sealed::Plain,
};

/// The tweak offset of the VOLE expansion.
pub(crate) const TWEAK_OFFSET: u32 = 1 << 31;

/// Leaves whose key schedules are made together. It divides the leaves of every instance, and
/// it is even, for the pairs of leaves.
use crate::level::LEAVES;

/// $`\lambda`$ rows of $`\hat\ell / 8`$ bytes, in a buffer that the process keeps (`keep`): the
/// prover's, secret, wiped when it goes back, the verifier's not.
pub struct Rows<F: Plain + Kept = Gf128> {
    lhat_bytes: usize,
    /// The rows: $`\lambda`$.
    rows: usize,
    /// The rows one after the other, then at least [`SLACK`] zero bytes: in a buffer of bytes,
    /// which goes back to the slots of bytes, where later buffers of bytes of the proof take it
    /// again, or with the feature `low-memory`, which keeps nothing, of the elements of the level's
    /// field `F`, which the rows can become in place ([`transpose_in_place`]).
    #[cfg(not(feature = "low-memory"))]
    data: Buf<u8>,
    #[cfg(feature = "low-memory")]
    data: Buf<F>,
    #[cfg(not(feature = "low-memory"))]
    field: core::marker::PhantomData<F>,
}

/// The rows of a level, in a buffer of its field's elements.
pub(crate) type LevelRows<L> = Rows<<L as Level>::Field>;

/// The bytes after the last row of [`Rows`], so that [`transpose`] reads 32 bytes from any byte of
/// a row: those it reads beyond the row (the next row's, or these) only make columns that it does
/// not write.
const SLACK: usize = 32;

impl<F: Plain + Kept> Rows<F> {
    /// `rows` zero rows of `lhat_bytes` bytes, secret ones if `secret`.
    pub(crate) fn zero(lhat_bytes: usize, rows: usize, secret: bool) -> Self {
        let bytes = rows * lhat_bytes + SLACK;
        #[cfg(not(feature = "low-memory"))]
        return Self {
            lhat_bytes,
            rows,
            data: Buf::zeroed(bytes, secret),
            field: core::marker::PhantomData,
        };
        #[cfg(feature = "low-memory")]
        Self {
            lhat_bytes,
            rows,
            data: Buf::zeroed(bytes.div_ceil(core::mem::size_of::<F>()), secret),
        }
    }

    /// The number of rows, $`\lambda`$.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// The bytes of the buffer: the rows, then the slack.
    fn bytes(&self) -> &[u8] {
        #[cfg(not(feature = "low-memory"))]
        return &self.data;
        #[cfg(feature = "low-memory")]
        crate::sealed::bytes_of(&self.data)
    }

    /// [`Rows::bytes`], to be written.
    fn bytes_mut(&mut self) -> &mut [u8] {
        #[cfg(not(feature = "low-memory"))]
        return &mut self.data;
        #[cfg(feature = "low-memory")]
        crate::sealed::bytes_of_mut(&mut self.data)
    }

    /// Row `b`.
    pub fn row(&self, b: usize) -> &[u8] {
        &self.bytes()[b * self.lhat_bytes..(b + 1) * self.lhat_bytes]
    }

    fn rows_mut(&mut self, start: usize, count: usize) -> &mut [u8] {
        let l = self.lhat_bytes;
        &mut self.bytes_mut()[start * l..(start + count) * l]
    }

    /// Row `b`, to be written.
    pub(crate) fn row_mut(&mut self, b: usize) -> &mut [u8] {
        self.rows_mut(b, 1)
    }

    /// The number of bytes of a row, $`\hat\ell / 8`$.
    pub fn lhat_bytes(&self) -> usize {
        self.lhat_bytes
    }
}

#[inline]
fn xor_into(acc: &mut [u8], x: &[u8]) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= b;
    }
}

/// `ConvertToVOLE` for instance `round`: writes its `depth` rows into `rows`
/// ($`\mathit{depth} \cdot \hat\ell / 8`$ bytes, overwritten) and $`u_i`$ into `u`. `seeds` gives
/// the $`N_i`$ leaf seeds in order, `None` for a leaf that contributes zero (the verifier's
/// hidden leaf). Not inlined: its frame (the schedules of eight leaves, 3.5 KiB on x86-64) then
/// lies beside the hashing of the leaf commitments rather than above it, which kept the prover's
/// deepest stack below that of 0.2.0 once H1 hashed four instances at once.
#[inline(never)]
fn convert_to_vole<'a, L: Level>(
    profile: &Profile<L>,
    round: usize,
    seeds: impl Iterator<Item = Option<&'a L::Seed>>,
    iv: &Iv,
    rows: &mut [u8],
    lhat_bytes: usize,
    u: Option<&mut [u8]>,
) {
    // the schedules of the leaves at hand, replaced in place and wiped on return
    let mut ciphers = L::Expansion::new(&[L::Seed::ZERO; LEAVES]);
    let mut converter = Converter::<L>::new(profile, round, iv, rows, lhat_bytes, u.is_some());
    let mut count = 0;
    for seed in seeds {
        converter.push(seed, &mut ciphers);
        count += 1;
    }
    debug_assert_eq!(count, profile.leaves_of(round));
    converter.finish(u);
}

/// `ConvertToVOLE` of one instance, fed its leaf seeds in order ([`Converter::push`]) and done
/// when all have come ([`Converter::finish`]): the stack of the partial sums of its subtrees, in
/// `depth` slots of $`\hat\ell / 8`$ bytes, and its rows of $`V`$. After pair `i` the stack holds
/// one sum per set bit of `i` and the new pair, `popcount(i) + 1 <= depth` of them. The
/// expansions of the leaf seeds and their sums add up to `u_i`, which masks the witness: the slots
/// are reused rather than allocated per leaf, in a buffer wiped when it goes back if they are the
/// prover's. The schedules of the leaves expand [`LEAVES`] seeds at a time, in an `Expansion`
/// that the caller passes, so that the converters of several instances share one.
pub(crate) struct Converter<'a, L: Level> {
    block: [u8; 16],
    depth: usize,
    l: usize,
    rows: &'a mut [u8],
    slots: Buf<u8>,
    right: Scratch,
    top: usize,
    pairs: usize,
    /// The seeds of the next batch, secret, zero for a leaf that contributes zero, which
    /// `present` marks false: wiped once, when the converter is dropped.
    batch: [L::Seed; LEAVES],
    present: [bool; LEAVES],
    filled: usize,
}

impl<'a, L: Level> Converter<'a, L> {
    /// The converter of instance `round`, whose `depth` rows are `rows`, zeroed here; `secret`
    /// for the prover's, whose slots are wiped.
    pub(crate) fn new(
        profile: &Profile<L>,
        round: usize,
        iv: &Iv,
        rows: &'a mut [u8],
        lhat_bytes: usize,
        secret: bool,
    ) -> Self {
        let n = profile.leaves_of(round);
        let depth = profile.depth(round);
        debug_assert!(n.is_multiple_of(LEAVES));
        rows.fill(0);
        Self {
            block: first_block(iv, round as u32 + TWEAK_OFFSET),
            depth,
            l: lhat_bytes,
            rows,
            slots: Buf::<u8>::zeroed(depth.max(1) * lhat_bytes, secret),
            right: Scratch::zeroed(lhat_bytes),
            top: 0,
            pairs: 0,
            batch: [L::Seed::ZERO; LEAVES],
            present: [false; LEAVES],
            filled: 0,
        }
    }

    /// The next leaf's seed, `None` for a leaf that contributes zero.
    #[inline]
    pub(crate) fn push(&mut self, seed: Option<&L::Seed>, ciphers: &mut L::Expansion) {
        // a missing seed's schedule from a zero key, unused
        self.batch[self.filled] = seed.copied().unwrap_or(L::Seed::ZERO);
        self.present[self.filled] = seed.is_some();
        self.filled += 1;
        if self.filled == LEAVES {
            self.run_batch(ciphers);
            self.filled = 0;
        }
    }

    /// The pairs of the batch at hand ([`run_pairs`]).
    fn run_batch(&mut self, ciphers: &mut L::Expansion) {
        run_pairs::<L>(
            Pairs {
                block: &self.block,
                depth: self.depth,
                l: self.l,
                rows: self.rows,
                slots: &mut self.slots,
                right: &mut self.right,
                top: &mut self.top,
                pairs: &mut self.pairs,
            },
            &self.batch,
            &self.present,
            ciphers,
        );
    }

    /// Done: $`u_i`$, the sum of every leaf's expansion, into `u`.
    pub(crate) fn finish(self, u: Option<&mut [u8]>) {
        debug_assert_eq!((self.filled, self.top), (0, 1));
        if let Some(u) = u {
            u.copy_from_slice(&self.slots[..self.l]);
        }
    }
}

/// The state of one instance's `ConvertToVOLE` that a batch of leaves advances: its rows, the
/// stack of partial sums, a scratch row, the stack's height and the pairs done.
struct Pairs<'s> {
    block: &'s [u8; 16],
    depth: usize,
    l: usize,
    rows: &'s mut [u8],
    slots: &'s mut [u8],
    right: &'s mut [u8],
    top: &'s mut usize,
    pairs: &'s mut usize,
}

/// The pairs of a batch of [`LEAVES`] leaves, `batch` their seeds, `present` false for a leaf that
/// contributes zero: each pair's left leaf onto the stack, its right one added to it and to row 0,
/// then the subtrees that close merged.
fn run_pairs<L: Level>(
    st: Pairs<'_>,
    batch: &[L::Seed; LEAVES],
    present: &[bool; LEAVES],
    ciphers: &mut L::Expansion,
) {
    ciphers.rekey(batch);
    let l = st.l;
    for k in (0..LEAVES).step_by(2) {
        let i = *st.pairs;
        let left = &mut st.slots[*st.top * l..(*st.top + 1) * l];
        for (n, out) in [(k, &mut *left), (k + 1, &mut *st.right)] {
            if present[n] {
                ciphers.ctr(n, st.block, out);
            } else {
                out.fill(0);
            }
        }
        // level 0: the right leaf counts for bit 0, the parent is the sum of both
        xor_into(&mut st.rows[..l], st.right);
        xor_into(left, st.right);
        *st.top += 1;
        // merge complete subtrees: level d + 1 closes after 2^(d + 1) pairs
        for d in 0..st.depth - 1 {
            if !(i + 1).is_multiple_of(1 << (d + 1)) {
                break;
            }
            let (below, above) = st.slots.split_at_mut((*st.top - 1) * l);
            let r = &above[..l];
            xor_into(&mut st.rows[(d + 1) * l..(d + 2) * l], r);
            xor_into(&mut below[(*st.top - 2) * l..], r);
            *st.top -= 1;
        }
        *st.pairs += 1;
    }
}

impl<L: Level> Drop for Converter<'_, L> {
    fn drop(&mut self) {
        if side_channel_toolkit::wipe::ENABLED {
            for seed in &mut self.batch {
                side_channel_toolkit::wipe::wipe(seed.as_bytes_mut());
            }
        }
    }
}

/// The prover's VOLE commitment (`VOLECommit`).
pub struct VoleCommitment<L: Level = L128> {
    /// The commitment of the vector commitment.
    pub com: L::Com,
    /// What the opening needs.
    pub decom: Decommitment<L>,
    /// $`u = u_0`$, $`\hat\ell`$ bits, which mask the witness: wiped on drop.
    pub u: Secret<Vec<u8>>,
    /// The rows of $`V`$.
    pub v: Rows<L::Field>,
    /// The corrections $`c_1, \dots, c_{\tau-1}`$, $`\hat\ell`$ bits each, public, wiped when
    /// they go back too.
    pub c: Buf<u8>,
}

/// [`commit`] as one task of the pool (`par::whole`), as `prove` makes it: for the tests, which call
/// it from a thread outside the pool, so that its parts enter the pool from a thread of it rather
/// than each from outside. Each entry from outside takes a slot of rayon's queue of injected jobs,
/// whose blocks of 63 slots, freed once used, hold pointers to jobs, which the test of wiping would
/// see. Hidden: not part of the API.
#[doc(hidden)]
pub fn commit_in_pool<L: Level>(
    profile: &Profile<L>,
    r: &L::Seed,
    iv: &Iv,
    lhat_bytes: usize,
) -> VoleCommitment<L> {
    par::whole(par::Data::secret::<L>(), || {
        commit(profile, r, iv, lhat_bytes)
    })
}

/// $`\mathrm{VOLECommit}(r, \mathit{iv}, \hat\ell)`$.
pub fn commit<L: Level>(
    profile: &Profile<L>,
    r: &L::Seed,
    iv: &Iv,
    lhat_bytes: usize,
) -> VoleCommitment<L> {
    let (com, decom, v, us) = commit_with::<L, bavc::Hashed>(profile, r, iv, lhat_bytes);
    let (l, tau) = (lhat_bytes, profile.tau());
    let mut c = Buf::zeroed((tau - 1) * l, true);
    let (u0, rest) = us.split_at(l);
    for (ci, ui) in c.chunks_mut(l).zip(rest.chunks(l)) {
        for ((dst, a), b) in ci.iter_mut().zip(ui).zip(u0) {
            *dst = a ^ b;
        }
    }
    let u = Secret::new(u0.to_vec());
    // wiped as it goes back
    drop(us);
    VoleCommitment {
        com,
        decom,
        u,
        v,
        c,
    }
}

/// `ConvertToVOLE` of every instance, the prover's: the $`\lambda`$ rows of $`V`$ (the last
/// `w_grind` zero) and the $`u_i`$, one after the other, $`\hat\ell / 8`$ bytes each, as secret
/// as $`u`$ and wiped when they go back.
pub(crate) fn expand<L: Level>(
    profile: &Profile<L>,
    seeds: &[L::Seed],
    iv: &Iv,
    lhat_bytes: usize,
) -> (LevelRows<L>, Buf<u8>) {
    let (l, tau, tau1) = (lhat_bytes, profile.tau(), profile.tau1());
    let mut v = Rows::zero(l, L::LAMBDA, true);
    // every `u_i` in place: as secret as `u`, since `u_i ⊕ c_i = u`, and wiped when it goes back
    let mut us = Buf::<u8>::zeroed(tau * l, true);
    {
        // the rows of the instances of k bits, then those of k - 1 bits
        let rows = v.rows_mut(0, profile.bit_offset(tau));
        let (rows0, rows1) = rows.split_at_mut(profile.bit_offset(tau1) * l);
        let (us0, us1) = us.split_at_mut(tau1 * l);
        let run = |first: usize, rows: &mut [u8], us: &mut [u8]| {
            if us.is_empty() {
                return;
            }
            let (depth, n) = (profile.depth(first), profile.leaves_of(first));
            par::for_each_chunk2(
                par::Data::secret::<L>(),
                rows,
                depth * l,
                us,
                l,
                |k, rows, u| {
                    let start = profile.leaf_offset(first + k);
                    let seeds_i = seeds[start..start + n].iter().map(Some);
                    convert_to_vole::<L>(profile, first + k, seeds_i, iv, rows, l, Some(u));
                },
            );
        };
        par::join(
            par::Data::secret::<L>(),
            || run(0, rows0, us0),
            || run(tau1, rows1, us1),
        );
    }
    (v, us)
}

/// $`\mathrm{VOLEReconstruct}(\mathit{chall}_3, \mathit{decom}_I, c, \mathit{iv}, \hat\ell)`$:
/// the commitment and the rows of $`Q`$. `None` for a malformed opening.
pub fn reconstruct<L: Level>(
    profile: &Profile<L>,
    i_delta: &[usize],
    coms: &[L::LeafCom],
    nodes: &[L::Seed],
    c: &[u8],
    iv: &Iv,
    lhat_bytes: usize,
) -> Option<(L::Com, LevelRows<L>)> {
    reconstruct_with::<L, bavc::Hashed>(
        profile, coms, nodes, i_delta, iv, lhat_bytes, c, lhat_bytes,
    )
}

/// Whether the vector commitment streams the seeds of its leaves into `ConvertToVOLE` rather
/// than gather all $`L`$ of them first: with the feature `low-memory`, on one thread, where the
/// instances' stacks of partial sums, which then live at once, take less than the seeds.
fn streams<L: Level>(profile: &Profile<L>, lhat_bytes: usize) -> bool {
    if !cfg!(feature = "low-memory") || par::PARALLEL {
        return false;
    }
    let stacks: usize = (0..profile.tau())
        .map(|i| (profile.depth(i) + 1) * lhat_bytes)
        .sum();
    stacks < profile.leaves() * core::mem::size_of::<L::Seed>()
}

/// The most instances of a profile: 33, of FAEST-256f v3.
const MAX_TAU: usize = 33;

/// `ConvertToVOLE` of every instance at once, fed by a streamed commitment or reconstruction
/// (`bavc::SeedSink`): each instance's state ([`Pairs`]) in buffers of plain values, its stack of
/// partial sums and its batch of seeds on the heap, wiped when they go back if they are the
/// prover's, so that nothing freed holds a copy of a seed, and one scratch row and one set of
/// schedules for all of them.
struct Converters<'a, L: Level> {
    profile: &'a Profile<L>,
    l: usize,
    /// The rows of every instance, one after the other.
    rows: &'a mut [u8],
    /// The stack of partial sums of every instance, `depth.max(1)` rows each, one after the other.
    slots: Buf<u8>,
    right: Buf<u8>,
    /// The batch of seeds at hand of every instance, [`LEAVES`] each.
    batches: Buf<L::Seed>,
    present: [[bool; LEAVES]; MAX_TAU],
    filled: [usize; MAX_TAU],
    top: [usize; MAX_TAU],
    pairs: [usize; MAX_TAU],
    blocks: [[u8; 16]; MAX_TAU],
    ciphers: L::Expansion,
}

impl<'a, L: Level> Converters<'a, L> {
    /// The converters of the instances, whose rows `rows` holds one after the other, zeroed here;
    /// `secret` for the prover's.
    fn new(profile: &'a Profile<L>, iv: &Iv, rows: &'a mut [u8], l: usize, secret: bool) -> Self {
        let tau = profile.tau();
        assert!(tau <= MAX_TAU);
        rows.fill(0);
        let slots = (0..tau).map(|i| profile.depth(i).max(1)).sum::<usize>() * l;
        Self {
            profile,
            l,
            rows,
            slots: Buf::zeroed(slots, secret),
            right: Buf::zeroed(l, secret),
            batches: Buf::zeroed(tau * LEAVES, secret),
            present: [[false; LEAVES]; MAX_TAU],
            filled: [0; MAX_TAU],
            top: [0; MAX_TAU],
            pairs: [0; MAX_TAU],
            blocks: core::array::from_fn(|i| first_block(iv, i as u32 + TWEAK_OFFSET)),
            ciphers: L::Expansion::new(&[L::Seed::ZERO; LEAVES]),
        }
    }

    /// The offsets of instance `i`'s rows and stack.
    fn offsets(&self, i: usize) -> (usize, usize) {
        let rows = self.profile.bit_offset(i) * self.l;
        let slots: usize = (0..i).map(|k| self.profile.depth(k).max(1)).sum::<usize>() * self.l;
        (rows, slots)
    }

    /// The next leaf's seed of instance `i`, `None` for a leaf that contributes zero.
    fn push(&mut self, i: usize, seed: Option<&L::Seed>) {
        let k = self.filled[i];
        // a missing seed's schedule from a zero key, unused
        self.batches[i * LEAVES + k] = seed.copied().unwrap_or(L::Seed::ZERO);
        self.present[i][k] = seed.is_some();
        self.filled[i] += 1;
        if self.filled[i] < LEAVES {
            return;
        }
        self.filled[i] = 0;
        let (depth, l) = (self.profile.depth(i), self.l);
        let (rows_at, slots_at) = self.offsets(i);
        let batch: &[L::Seed; LEAVES] = (&self.batches[i * LEAVES..(i + 1) * LEAVES])
            .try_into()
            .expect("a batch");
        run_pairs::<L>(
            Pairs {
                block: &self.blocks[i],
                depth,
                l,
                rows: &mut self.rows[rows_at..rows_at + depth * l],
                slots: &mut self.slots[slots_at..slots_at + depth.max(1) * l],
                right: &mut self.right,
                top: &mut self.top[i],
                pairs: &mut self.pairs[i],
            },
            batch,
            &self.present[i],
            &mut self.ciphers,
        );
    }

    /// Done: each instance's sum of all its leaves' expansions into `totals`, one after the other.
    fn finish(self, totals: &mut [u8], l: usize) {
        for (i, total) in totals.chunks_mut(l).enumerate().take(self.profile.tau()) {
            debug_assert_eq!((self.filled[i], self.top[i]), (0, 1));
            let (_, slots_at) = self.offsets(i);
            total.copy_from_slice(&self.slots[slots_at..slots_at + l]);
        }
    }
}

impl<L: Level> bavc::SeedSink<L> for Converters<'_, L> {
    fn seeds(&mut self, inst: usize, seeds: &[L::Seed; crate::prg::LEAVES], hidden: Option<usize>) {
        for (k, seed) in seeds.iter().enumerate() {
            self.push(inst, (hidden != Some(k)).then_some(seed));
        }
    }
}

/// `BAVC.Commit` and `ConvertToVOLE` of every instance, the prover's, with the leaves `K`: the
/// commitment, the decommitment, the rows of $`V`$ and the $`u_i`$, one after the other, secret.
/// The seeds of the leaves stream into the conversion where that takes less memory ([`streams`]),
/// else they are gathered first and expand instance by instance, as tasks with the feature
/// `parallel`.
pub(crate) fn commit_with<L: Level, K: bavc::Leaves<L>>(
    profile: &Profile<L>,
    r: &L::Seed,
    iv: &Iv,
    lhat_bytes: usize,
) -> (L::Com, Decommitment<L, K>, LevelRows<L>, Buf<u8>) {
    let (l, tau) = (lhat_bytes, profile.tau());
    if !streams(profile, l) {
        let Commitment { com, decom, seeds } = bavc::commit_with::<L, K>(profile, r, iv);
        let (v, us) = expand(profile, &seeds, iv, l);
        // wiped as they go back
        drop(seeds);
        return (com, decom, v, us);
    }
    let mut v = Rows::zero(l, L::LAMBDA, true);
    // every `u_i` in place: as secret as `u`, since `u_i ⊕ c_i = u`
    let mut us = Buf::<u8>::zeroed(tau * l, true);
    let (com, decom) = {
        let rows = v.rows_mut(0, profile.bit_offset(tau));
        let mut sink = Converters::<L>::new(profile, iv, rows, l, true);
        let out = bavc::commit_streamed::<L, K, _>(profile, r, iv, &mut sink);
        sink.finish(&mut us, l);
        out
    };
    (com, decom, v, us)
}

/// `BAVC.Reconstruct` and `ConvertToVOLE` of every instance, the verifier's, with the leaves `K`:
/// the commitment and the rows of $`Q`$, the corrections $`c_i`$ (of `c_bytes` bytes each)
/// added, or `None` for a malformed opening. Streamed where that takes less memory ([`streams`]):
/// the leaves of each instance then come in the order of their index $`j`$ rather than of
/// $`j \oplus \Delta_i`$, which the rows of the set bits of $`\Delta_i`$ make up for afterwards.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconstruct_with<L: Level, K: bavc::Leaves<L>>(
    profile: &Profile<L>,
    coms: &[K::Com],
    nodes: &[L::Seed],
    i_delta: &[usize],
    iv: &Iv,
    lhat_bytes: usize,
    c: &[u8],
    c_bytes: usize,
) -> Option<(L::Com, LevelRows<L>)> {
    let (l, tau) = (lhat_bytes, profile.tau());
    if !streams(profile, l) {
        let (com, seeds) = bavc::reconstruct_with::<L, K>(profile, coms, nodes, i_delta, iv)?;
        let q = reconstruct_rows(profile, &seeds, i_delta, iv, l, c, c_bytes);
        return Some((com, q));
    }
    let mut q = Rows::zero(l, L::LAMBDA, false);
    // each instance's sum of all its leaves' expansions, the hidden one zero
    let mut totals = Buf::<u8>::zeroed(tau * l, false);
    let com = {
        let rows = q.rows_mut(0, profile.bit_offset(tau));
        let mut sink = Converters::<L>::new(profile, iv, rows, l, false);
        let com =
            bavc::reconstruct_streamed::<L, K, _>(profile, coms, nodes, i_delta, iv, &mut sink)?;
        sink.finish(&mut totals, l);
        com
    };
    // Row b of instance i sums the leaves whose bit b of j is set: where bit b of Δ_i is set, those
    // whose bit b of j ⊕ Δ_i is set are the others, the sum of all plus row b. Then c_i.
    for (i, &delta_i) in i_delta.iter().enumerate() {
        let rows = q.rows_mut(profile.bit_offset(i), profile.depth(i));
        let total = &totals[i * l..(i + 1) * l];
        for (b, row) in rows.chunks_mut(l).enumerate() {
            if (delta_i >> b) & 1 == 1 {
                xor_into(row, total);
                if i != 0 {
                    xor_into(&mut row[..c_bytes], &c[(i - 1) * c_bytes..i * c_bytes]);
                }
            }
        }
    }
    Some((com, q))
}

/// `ConvertToVOLE` of every instance, the verifier's, from the seeds of every leaf in the order of
/// the instances, the hidden ones zero ([`bavc::reconstruct`]): the $`\lambda`$ rows of $`Q`$, the
/// corrections $`c_i`$ (of `c_bytes` bytes each, the first bytes of a row that they correct) added
/// to the rows of the set bits of $`\Delta_i`$.
pub(crate) fn reconstruct_rows<L: Level>(
    profile: &Profile<L>,
    seeds: &[L::Seed],
    i_delta: &[usize],
    iv: &Iv,
    lhat_bytes: usize,
    c: &[u8],
    c_bytes: usize,
) -> LevelRows<L> {
    let (l, tau, tau1) = (lhat_bytes, profile.tau(), profile.tau1());
    let mut q = Rows::zero(l, L::LAMBDA, false);
    {
        // the rows of the instances of k bits, then those of k - 1 bits
        let rows = q.rows_mut(0, profile.bit_offset(tau));
        let (rows0, rows1) = rows.split_at_mut(profile.bit_offset(tau1) * l);
        let run = |first: usize, rows: &mut [u8]| {
            if rows.is_empty() {
                return;
            }
            let (depth, n) = (profile.depth(first), profile.leaves_of(first));
            par::for_each_chunk(par::Data::Public, rows, depth * l, |k, rows| {
                let i = first + k;
                let delta_i = i_delta[i];
                let seeds_i = &seeds[profile.leaf_offset(i)..profile.leaf_offset(i) + n];
                // index j ⊕ Δ_i: the hidden leaf comes first, as zero
                let ordered = (0..n).map(|jx| (jx != 0).then(|| &seeds_i[jx ^ delta_i]));
                convert_to_vole::<L>(profile, i, ordered, iv, rows, l, None);
                if i != 0 {
                    let ci = &c[(i - 1) * c_bytes..i * c_bytes];
                    for (b, row) in rows.chunks_mut(l).enumerate() {
                        if (delta_i >> b) & 1 == 1 {
                            xor_into(&mut row[..c_bytes], ci);
                        }
                    }
                }
            });
        };
        par::join(par::Data::Public, || run(0, rows0), || run(tau1, rows1));
    }
    q
}

/// The field element of every bit position `c` in `[start, start + count)` of the rows:
/// $`\sum_b \mathrm{bit}_c(\mathit{row}_b) x^b`$, 256 positions at a time ([`transpose_group`]).
///
/// Its work is not inlined (`transpose_as`), so that the 2 KiB that a group takes do not add to
/// the frame of the prover, below which the constraint passes run.
///
/// # Panics
/// If `start` is not a multiple of 8 or the positions go beyond the rows.
#[inline]
pub fn transpose(rows: &Rows<Gf128>, start: usize, count: usize) -> Buf<Gf128> {
    transpose_as(par::Data::Secret, rows, start, count)
}

/// [`transpose`] of rows that are secret, the prover's, or public, the verifier's, whose tasks
/// then do not wipe their stack (`par`).
///
/// # Panics
/// As [`transpose`].
#[inline(never)]
pub(crate) fn transpose_as(
    kind: par::Data,
    rows: &Rows<Gf128>,
    start: usize,
    count: usize,
) -> Buf<Gf128> {
    assert!(start.is_multiple_of(8) && start / 8 + count.div_ceil(8) <= rows.lhat_bytes);
    // the rows of λ = 128 (the other levels' come with their proofs)
    assert_eq!(rows.rows, 128, "128 rows");
    // whole groups, the last one's positions beyond `count` dropped (from the length: the buffer
    // goes back whole, wiped if the rows are the prover's), in a buffer that the process keeps
    let mut out = Buf::zeroed(count.next_multiple_of(GROUP), kind.is_secret());
    // the groups in tasks of TASK_GROUPS, each task's scratch zeroed once rather than in each
    // group (a call of `memset`)
    par::for_each_chunk(kind, &mut out, TASK_GROUPS * GROUP, |t, groups| {
        let mut m = [[0u64; 4]; 64];
        for (g, group) in groups.as_chunks_mut::<GROUP>().0.iter_mut().enumerate() {
            let offset = start / 8 + GROUP / 8 * (TASK_GROUPS * t + g);
            transpose_group(rows.bytes(), rows.lhat_bytes, offset, &mut m, group);
        }
    });
    out.truncate(count);
    out
}

/// [`transpose_as`] for rows of $`64 R`$ bits, $`\lambda = 192`$ and $`256`$: the columns as `R`
/// little-endian 64-bit limbs each, which make the elements of `F` ([`Wide`]). The kernel of
/// [`transpose_group_wide`], group by group, each part of 64 rows as the 128 rows' halves.
///
/// # Panics
/// As [`transpose`], and if the rows are not $`64 R`$.
pub(crate) fn transpose_wide<F: Wide<R> + Plain, const R: usize>(
    kind: par::Data,
    rows: &Rows<F>,
    start: usize,
    count: usize,
) -> Buf<F> {
    assert!(start.is_multiple_of(8) && start / 8 + count.div_ceil(8) <= rows.lhat_bytes);
    assert_eq!(rows.rows, 64 * R, "the rows of the level");
    // every group reads 32 bytes from each row, the last of them in the slack after the rows
    assert!(
        rows.bytes().len()
            >= (64 * R - 1) * rows.lhat_bytes + start / 8 + 32 * count.div_ceil(GROUP)
    );
    let mut out = Buf::zeroed(count.next_multiple_of(GROUP), kind.is_secret());
    par::for_each_chunk(kind, &mut out, TASK_GROUPS * GROUP, |t, groups| {
        let mut m = [[0u64; 4]; 64];
        let mut limbs = [[0u64; R]; GROUP];
        for (g, group) in groups.as_chunks_mut::<GROUP>().0.iter_mut().enumerate() {
            let offset = start / 8 + GROUP / 8 * (TASK_GROUPS * t + g);
            transpose_group_wide::<R>(rows.bytes(), rows.lhat_bytes, offset, &mut m, &mut limbs);
            for (o, l) in group.iter_mut().zip(&limbs) {
                *o = F::from_limbs(*l);
            }
        }
        if side_channel_toolkit::wipe::ENABLED && kind.is_secret() {
            zeroize::Zeroize::zeroize(&mut limbs);
        }
    });
    out.truncate(count);
    out
}

/// The elements of a level of $`64 R`$ bits as `R` little-endian 64-bit limbs.
pub(crate) trait Wide<const R: usize>: crate::keep::Kept {
    /// The element of `limbs`.
    fn from_limbs(limbs: [u64; R]) -> Self;
}

impl Wide<3> for crate::field::Gf192 {
    #[inline(always)]
    fn from_limbs(limbs: [u64; 3]) -> Self {
        Self(limbs)
    }
}

impl Wide<4> for crate::field::Gf256 {
    #[inline(always)]
    fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(limbs)
    }
}

/// The 256 bit positions from byte `offset` of $`64 R`$ rows of `stride` bytes into `out`, limb
/// `h` of each position from the rows $`64 h, \dots, 64 h + 63`$: the kernel of
/// [`transpose_group`] over `R` parts of 64 rows, for $`\lambda = 192`$ and $`256`$, with AVX2
/// where the processor has it on x86-64, as [`transpose_group`]. A row that `data` does not hold
/// reads as zero: the caller checks the length ([`transpose_wide`]), so that the kernel reaches no
/// panic, which the assembly checker would follow. Public for the assembly checker, not part of
/// the API.
#[doc(hidden)]
pub fn transpose_group_wide<const R: usize>(
    data: &[u8],
    stride: usize,
    offset: usize,
    m: &mut [[u64; 4]; 64],
    out: &mut [[u64; R]; GROUP],
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        return x86::transpose_group_wide(t, data, stride, offset, m, out);
    }
    transpose_group_wide_k(data, stride, offset, m, out);
}

/// [`transpose_group_wide`]'s rounds, those of [`transpose_group_k`] on each part of 64 rows.
/// Compiled for x86-64 without AVX2, they run on general registers alone, without a vector
/// instruction, the 32 words of a round's eight rows going through the stack, in about twice the
/// time of the AVX2 build on an AMD EPYC (Zen 3).
// `half` picks both the rows that a half reads and the limb that it writes
#[allow(clippy::needless_range_loop)]
#[inline(always)]
fn transpose_group_wide_k<const R: usize>(
    data: &[u8],
    stride: usize,
    offset: usize,
    m: &mut [[u64; 4]; 64],
    out: &mut [[u64; R]; GROUP],
) {
    for half in 0..R {
        for (q, rows) in m.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut g = [[0u64; 4]; 8];
            for (i, words) in g.iter_mut().enumerate() {
                let at = (64 * half + 8 * q + i) * stride + offset;
                if let Some(row) = data.get(at..at + 32) {
                    for (w, bytes) in words.iter_mut().zip(row.as_chunks::<8>().0) {
                        *w = u64::from_le_bytes(*bytes);
                    }
                }
            }
            exchange::<4, 4>(&mut g, 0x0f0f_0f0f_0f0f_0f0f);
            exchange::<2, 2>(&mut g, 0x3333_3333_3333_3333);
            exchange::<1, 1>(&mut g, 0x5555_5555_5555_5555);
            *rows = g;
        }
        for p in 0..8 {
            // word l of g[i] holds position 64 l + p + 8 i of the half's rows
            let g = high_rounds(m, p);
            for (i, words) in g.iter().enumerate() {
                for (l, &w) in words.iter().enumerate() {
                    out[64 * l + p + 8 * i][half] = w;
                }
            }
        }
    }
}

/// The groups of [`transpose`] that a task transposes with the feature `parallel` (`par`): 2,048
/// positions, some 9 µs on an AMD EPYC (Zen 3).
const TASK_GROUPS: usize = 8;

/// The bit positions of a group of [`transpose_group`]: four blocks of 64.
const GROUP: usize = 256;

/// The bytes of a cell of [`transpose_in_place`]: the 256 positions of a group of a row.
pub(crate) const CELL: usize = GROUP / 8;

/// Whether `rows` rows of `lhat_bytes` bytes become their first `columns` columns of `F` in their
/// own buffer ([`transpose_in_place`]), with the feature `low-memory`: where what that needs
/// besides the rows, the bytes of the last group put aside, a buffer of a group's elements and the
/// marks of the cells moved, is less than a buffer of the columns, so that a proof never needs
/// more. The rows of `prove` and `verify` ($`V`$ and $`Q`$) and FAEST's lifted rows.
#[cfg(feature = "low-memory")]
pub(crate) fn in_place<F>(lhat_bytes: usize, rows: usize, columns: usize) -> bool {
    let size = core::mem::size_of::<F>();
    let aside = if lhat_bytes.is_multiple_of(CELL) {
        0
    } else {
        rows * CELL
    };
    let marks = (rows * (lhat_bytes / CELL)).div_ceil(8);
    aside + GROUP * size + marks < columns.next_multiple_of(GROUP) * size
}

/// The columns of the first `count` positions of `rows`, as [`transpose`] gives them, in the rows'
/// own buffer, which it takes (with the feature `low-memory`, whose rows are in elements). The
/// bytes of each row after its whole cells of [`CELL`] bytes go aside, in a buffer of one cell a
/// row, and the rows' whole cells close up, one row after the other. The $`\lambda \times n`$
/// cells, row by row, become $`n \times \lambda`$, each group's $`\lambda`$ cells one after the
/// other ([`permute_cells`]), and `group` turns each group's bytes, rows of [`CELL`] bytes, into
/// its 256 elements, which take the group's place. The last group, of the bytes put aside, follows
/// them, if the columns reach it. The elements of a group pass through a buffer of their own, and
/// the bytes put aside lie in one, each wiped when it goes back if the rows are secret.
///
/// # Panics
/// If the positions go beyond the rows.
#[cfg(feature = "low-memory")]
pub(crate) fn transpose_in_place<F: Plain + Kept>(
    kind: par::Data,
    rows: Rows<F>,
    count: usize,
    group: impl Fn(&[u8], &mut [[u64; 4]; 64], &mut [F; GROUP]) + Sync,
) -> Buf<F> {
    let Rows {
        lhat_bytes: l,
        rows: m,
        mut data,
    } = rows;
    assert!(count.div_ceil(8) <= l);
    // a group's λ cells hold its 256 elements, of λ bits each
    assert_eq!(m * CELL, GROUP * core::mem::size_of::<F>());
    // the whole cells of a row, the bytes after them, and the groups of the columns
    let (n, tail, groups) = (l / CELL, l % CELL, count.div_ceil(GROUP));
    let last = (tail > 0 && groups > n).then(|| {
        let mut aside = Buf::<u8>::zeroed(m * CELL, kind.is_secret());
        let bytes = crate::sealed::bytes_of(&data);
        for (r, cell) in aside.as_chunks_mut::<CELL>().0.iter_mut().enumerate() {
            cell[..tail].copy_from_slice(&bytes[r * l + n * CELL..r * l + l]);
        }
        aside
    });
    {
        let bytes = crate::sealed::bytes_of_mut(&mut data);
        // each row's whole cells move down, onto the bytes of the rows before them that are aside
        // or moved, never onto those of a row not moved yet
        for r in 1..m {
            bytes.copy_within(r * l..r * l + n * CELL, r * n * CELL);
        }
        // which cells have moved: public, as the permutation depends on m and n only
        let mut moved = Buf::<u8>::zeroed((m * n).div_ceil(8), true);
        permute_cells(
            bytes[..m * n * CELL].as_chunks_mut::<CELL>().0,
            m,
            n,
            &mut moved,
        );
    }
    let whole = groups.min(n);
    par::for_each_chunk(
        kind,
        &mut data[..whole * GROUP],
        TASK_GROUPS * GROUP,
        |_, chunk| {
            let mut scratch = [[0u64; 4]; 64];
            let mut out = Buf::<F>::zeroed(GROUP, kind.is_secret());
            let out: &mut [F; GROUP] = (&mut out[..]).try_into().expect("a group");
            for elements in chunk.as_chunks_mut::<GROUP>().0 {
                group(crate::sealed::bytes_of(&elements[..]), &mut scratch, out);
                *elements = *out;
            }
        },
    );
    if let Some(aside) = last {
        let mut scratch = [[0u64; 4]; 64];
        let mut out = Buf::<F>::zeroed(GROUP, kind.is_secret());
        let out: &mut [F; GROUP] = (&mut out[..]).try_into().expect("a group");
        group(&aside, &mut scratch, out);
        data[n * GROUP..count].copy_from_slice(&out[..count - n * GROUP]);
    }
    data.truncate(count);
    data
}

/// The cells `cells`, $`m`$ rows of $`n`$ one after the other, transposed in place: the cell of
/// row $`r`$ and column $`c`$, at $`r n + c`$, goes to $`c m + r`$. It follows the cycles of that
/// permutation, marking in `moved` (at least $`m n`$ bits, cleared here) the cells moved: the
/// addresses and the branches depend on $`m`$ and $`n`$ only, never on the cells, which it moves
/// through one cell of its own, wiped after. Public for the assembly checker, not part of the API.
///
/// # Panics
/// If `cells` holds fewer than $`m n`$ cells or `moved` fewer bits.
#[doc(hidden)]
pub fn permute_cells(cells: &mut [[u8; CELL]], m: usize, n: usize, moved: &mut [u8]) {
    let len = m * n;
    assert!(cells.len() >= len && moved.len() * 8 >= len);
    moved.fill(0);
    let mut carry = [0u8; CELL];
    // the first and the last cell stay
    for start in 1..len.saturating_sub(1) {
        if (moved[start / 8] >> (start % 8)) & 1 == 1 {
            continue;
        }
        carry = cells[start];
        let mut p = start;
        loop {
            // where the cell at p goes
            let q = (p % n) * m + p / n;
            moved[q / 8] |= 1 << (q % 8);
            core::mem::swap(&mut carry, &mut cells[q]);
            p = q;
            if p == start {
                break;
            }
        }
    }
    if side_channel_toolkit::wipe::ENABLED {
        side_channel_toolkit::wipe::wipe(&mut carry);
    }
}

/// [`transpose_in_place`] of 128 rows ([`transpose_group`]).
#[cfg(feature = "low-memory")]
pub(crate) fn transpose_in_place_128(
    kind: par::Data,
    rows: Rows<Gf128>,
    count: usize,
) -> Buf<Gf128> {
    transpose_in_place(kind, rows, count, |bytes, scratch, out| {
        transpose_group(bytes, CELL, 0, scratch, out);
    })
}

/// [`transpose_in_place`] of $`64 R`$ rows ([`transpose_group_wide`]), the columns as in
/// [`transpose_wide`].
#[cfg(feature = "low-memory")]
pub(crate) fn transpose_in_place_wide<F: Wide<R> + Plain, const R: usize>(
    kind: par::Data,
    rows: Rows<F>,
    count: usize,
) -> Buf<F> {
    transpose_in_place(kind, rows, count, |bytes, scratch, out| {
        let mut limbs = [[0u64; R]; GROUP];
        transpose_group_wide::<R>(bytes, CELL, 0, scratch, &mut limbs);
        for (o, l) in out.iter_mut().zip(&limbs) {
            *o = F::from_limbs(*l);
        }
        if side_channel_toolkit::wipe::ENABLED && kind.is_secret() {
            zeroize::Zeroize::zeroize(&mut limbs);
        }
    })
}

/// The field elements of the 256 bit positions of 128 rows of `stride` bytes, one after the other
/// in `data`, from byte `offset` of each: `out[c]` gets $`\sum_b \mathrm{bit}_c x^b`$ over the
/// bits from bit 0 of byte `offset` of each row $`b`$. The rows are read 32 bytes at a time from
/// `offset`, beyond a row where its stride is shorter. `m` is scratch, which it overwrites, and
/// leaves as secret as the rows. Public for the assembly checker.
///
/// It transposes four blocks of 64 × 64 bits at once, each by six rounds of exchanges between
/// rows (Eklundh's method), vectors of four words where the instructions allow: with AVX2 where
/// the processor has it on x86-64, else as the target compiles them.
///
/// # Panics
/// If `data` is shorter than `127 * stride + offset + 32` bytes.
#[doc(hidden)]
#[inline]
pub fn transpose_group(
    data: &[u8],
    stride: usize,
    offset: usize,
    m: &mut [[u64; 4]; 64],
    out: &mut [Gf128; GROUP],
) {
    assert!(data.len() >= 127 * stride + offset + 32);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        return x86::transpose_group(t, data, stride, offset, m, out);
    }
    transpose_group_k(data, stride, offset, m, out);
}

/// [`transpose_group`], once the length of `data` is checked: rows 0 to 63 into the low 64 bits of
/// the positions' elements, then rows 64 to 127 into the high 64 bits, each half's 64 × 256 bits
/// as 64 rows of four words in `m`, one per block of 64 positions. The six rounds commute, as each
/// exchanges the bits of one bit of the row index with those of the same bit of the position, so
/// that each runs on eight rows in registers: the rounds of the bits 0 to 2 of the row as the rows
/// come in, those of the bits 3 to 5 as the positions go out. The halves run in one loop: as two
/// copies of it, one for each half, a group took 1.35 to 1.42 times as long on an AMD EPYC (Zen 3).
#[inline(always)]
fn transpose_group_k(
    data: &[u8],
    stride: usize,
    offset: usize,
    m: &mut [[u64; 4]; 64],
    out: &mut [Gf128; GROUP],
) {
    for half in 0..2 {
        for (q, rows) in m.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut g = [[0u64; 4]; 8];
            for (i, words) in g.iter_mut().enumerate() {
                let at = (64 * half + 8 * q + i) * stride + offset;
                for (w, bytes) in words.iter_mut().zip(data[at..at + 32].as_chunks::<8>().0) {
                    *w = u64::from_le_bytes(*bytes);
                }
            }
            exchange::<4, 4>(&mut g, 0x0f0f_0f0f_0f0f_0f0f);
            exchange::<2, 2>(&mut g, 0x3333_3333_3333_3333);
            exchange::<1, 1>(&mut g, 0x5555_5555_5555_5555);
            *rows = g;
        }
        for p in 0..8 {
            // word l of g[i] holds position 64 l + p + 8 i of the half's rows
            let g = high_rounds(m, p);
            for (i, words) in g.iter().enumerate() {
                for (l, &w) in words.iter().enumerate() {
                    let o = &mut out[64 * l + p + 8 * i];
                    o.0 = if half == 0 {
                        w as u128
                    } else {
                        o.0 as u64 as u128 | (w as u128) << 64
                    };
                }
            }
        }
    }
}

/// The rows p, p + 8, …, p + 56 of `m`, after the rounds of the bits 3 to 5 of the row, which are
/// the bits 0 to 2 of the index in the group.
#[inline(always)]
fn high_rounds(m: &[[u64; 4]; 64], p: usize) -> [[u64; 4]; 8] {
    let mut g = [[0u64; 4]; 8];
    for (i, gi) in g.iter_mut().enumerate() {
        *gi = m[p + 8 * i];
    }
    exchange::<4, 32>(&mut g, 0x0000_0000_ffff_ffff);
    exchange::<2, 16>(&mut g, 0x0000_ffff_0000_ffff);
    exchange::<1, 8>(&mut g, 0x00ff_00ff_00ff_00ff);
    g
}

/// A round of the transposition on eight rows $`g_i`$, for the bit $`s`$ of the row index that
/// is the distance `D` between $`i`$ and its partner: for each $`i`$ with that bit clear, the
/// bits of $`g_i`$ at the positions with bit $`s`$ set exchanged with those of $`g_{i + D}`$ at the
/// positions with it clear (`mask` holds the latter), in each word.
#[inline(always)]
fn exchange<const D: usize, const S: usize>(g: &mut [[u64; 4]; 8], mask: u64) {
    for i in 0..8 {
        if i & D == 0 {
            let (mut a, mut b) = (g[i], g[i + D]);
            let mut t = [0u64; 4];
            for l in 0..4 {
                t[l] = ((a[l] >> S) ^ b[l]) & mask;
            }
            for l in 0..4 {
                a[l] ^= t[l] << S;
                b[l] ^= t[l];
            }
            (g[i], g[i + D]) = (a, b);
        }
    }
}

/// The transposition compiled with AVX2 on x86-64, where the processor has it: each word
/// operation of [`exchange`] one instruction on the four words.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(unsafe_code)]
mod x86 {
    use crate::field::Gf128;

    /// The proof that the processor has AVX2, which only [`token`] makes.
    #[derive(Clone, Copy)]
    pub(super) struct Token(());

    /// A [`Token`] if the processor has AVX2 and voleith may use it (std caches the detection).
    #[inline(always)]
    pub(super) fn token() -> Option<Token> {
        (!cfg!(voleith_portable) && (cfg!(target_feature = "avx2") || has_x86_feature!("avx2")))
            .then_some(Token(()))
    }

    /// [`super::transpose_group_k`] with AVX2.
    #[inline(always)]
    pub(super) fn transpose_group(
        _: Token,
        data: &[u8],
        stride: usize,
        offset: usize,
        m: &mut [[u64; 4]; 64],
        out: &mut [Gf128; super::GROUP],
    ) {
        // SAFETY: the token shows that the processor has AVX2.
        unsafe { transpose_group_tf(data, stride, offset, m, out) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn transpose_group_tf(
        data: &[u8],
        stride: usize,
        offset: usize,
        m: &mut [[u64; 4]; 64],
        out: &mut [Gf128; super::GROUP],
    ) {
        super::transpose_group_k(data, stride, offset, m, out);
    }

    /// [`super::transpose_group_wide_k`] with AVX2.
    #[inline(always)]
    pub(super) fn transpose_group_wide<const R: usize>(
        _: Token,
        data: &[u8],
        stride: usize,
        offset: usize,
        m: &mut [[u64; 4]; 64],
        out: &mut [[u64; R]; super::GROUP],
    ) {
        // SAFETY: the token shows that the processor has AVX2.
        unsafe { transpose_group_wide_tf(data, stride, offset, m, out) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn transpose_group_wide_tf<const R: usize>(
        data: &[u8],
        stride: usize,
        offset: usize,
        m: &mut [[u64; 4]; 64],
        out: &mut [[u64; R]; super::GROUP],
    ) {
        super::transpose_group_wide_k(data, stride, offset, m, out);
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    /// The columns of 192 and 256 rows, against their definition, bit by bit.
    #[test]
    fn transpose_wide_reads_the_columns() {
        use crate::field::{Gf192, Gf256};
        let mut rng = StdRng::seed_from_u64(0x7769_6465);
        for lhat_bytes in [7, 33, 100, 386] {
            let mut rows = Rows::<Gf192>::zero(lhat_bytes, 192, false);
            for b in 0..192 {
                rng.fill(rows.row_mut(b));
            }
            let all = transpose_wide::<Gf192, 3>(par::Data::Public, &rows, 0, 8 * lhat_bytes);
            for (c, value) in all.iter().enumerate() {
                let mut expected = [0u64; 3];
                for b in 0..192 {
                    expected[b / 64] |= u64::from((rows.row(b)[c / 8] >> (c % 8)) & 1) << (b % 64);
                }
                assert_eq!(value.0, expected, "192 rows of {lhat_bytes}, column {c}");
            }
            let mut rows = Rows::<Gf256>::zero(lhat_bytes, 256, false);
            for b in 0..256 {
                rng.fill(rows.row_mut(b));
            }
            let all = transpose_wide::<Gf256, 4>(par::Data::Secret, &rows, 8, 8 * lhat_bytes - 8);
            for (c, value) in all.iter().enumerate() {
                let c8 = c + 8;
                let mut expected = [0u64; 4];
                for b in 0..256 {
                    expected[b / 64] |=
                        u64::from((rows.row(b)[c8 / 8] >> (c8 % 8)) & 1) << (b % 64);
                }
                assert_eq!(value.0, expected, "256 rows of {lhat_bytes}, column {c8}");
            }
        }
    }

    #[test]
    fn transpose_reads_the_columns() {
        let mut rng = StdRng::seed_from_u64(0x636f_6c73);
        // rows shorter than a group, a group and a part, several groups, and the length of a row
        // of a proof of degree 16
        for lhat_bytes in [7, 33, 100, 1098] {
            let mut rows = Rows::<Gf128>::zero(lhat_bytes, L128::LAMBDA, false);
            for b in 0..L128::LAMBDA {
                rng.fill(rows.row_mut(b));
            }
            let all = transpose(&rows, 0, 8 * lhat_bytes);
            for (c, value) in all.iter().enumerate() {
                let mut expected = 0u128;
                for b in 0..L128::LAMBDA {
                    expected |= (((rows.row(b)[c / 8] >> (c % 8)) & 1) as u128) << b;
                }
                assert_eq!(
                    value.0, expected,
                    "column {c} of rows of {lhat_bytes} bytes"
                );
            }
            // from other starts, with counts that end inside a byte and inside a group
            for (start, count) in [
                (16, 20),
                (8, 8 * lhat_bytes - 13),
                (40, 8 * lhat_bytes - 41),
            ] {
                if start / 8 + count.div_ceil(8) <= lhat_bytes {
                    let part = transpose(&rows, start, count);
                    assert_eq!(part[..], all[start..start + count], "{start} {count}");
                }
            }
        }
    }

    /// The columns transposed in the rows' own buffer against those transposed into a new one, at
    /// each level: rows shorter than a cell, of whole cells, of a cell and a part, of several
    /// groups and of a proof of degree 16, all the positions or fewer, ending inside a byte, inside
    /// a group, and before the last group.
    #[cfg(feature = "low-memory")]
    #[test]
    fn transpose_in_place_agrees() {
        use crate::field::{Gf192, Gf256};
        let mut rng = StdRng::seed_from_u64(0x696e_706c);
        for lhat_bytes in [7, 32, 33, 64, 100, 1098] {
            let before_last = (lhat_bytes / CELL * GROUP).max(1);
            for count in [
                8 * lhat_bytes,
                8 * lhat_bytes - 5,
                (8 * lhat_bytes).min(300),
                before_last,
            ] {
                let mut rows = Rows::<Gf128>::zero(lhat_bytes, 128, true);
                for b in 0..128 {
                    rng.fill(rows.row_mut(b));
                }
                let expected = transpose_as(par::Data::Secret, &rows, 0, count);
                let got = transpose_in_place_128(par::Data::Secret, rows, count);
                assert_eq!(got[..], expected[..], "128 rows of {lhat_bytes}, {count}");

                let mut rows = Rows::<Gf192>::zero(lhat_bytes, 192, false);
                for b in 0..192 {
                    rng.fill(rows.row_mut(b));
                }
                let expected = transpose_wide::<Gf192, 3>(par::Data::Public, &rows, 0, count);
                let got = transpose_in_place_wide::<Gf192, 3>(par::Data::Public, rows, count);
                assert_eq!(got[..], expected[..], "192 rows of {lhat_bytes}, {count}");

                let mut rows = Rows::<Gf256>::zero(lhat_bytes, 256, true);
                for b in 0..256 {
                    rng.fill(rows.row_mut(b));
                }
                let expected = transpose_wide::<Gf256, 4>(par::Data::SecretWide, &rows, 0, count);
                let got = transpose_in_place_wide::<Gf256, 4>(par::Data::SecretWide, rows, count);
                assert_eq!(got[..], expected[..], "256 rows of {lhat_bytes}, {count}");
            }
        }
    }

    /// The rows become their columns in place where that needs less memory, with the feature
    /// `low-memory`: not the rows of 37 bytes of the smallest statement at 128, whose 152 columns
    /// fill a group of 4 KiB as the bytes put aside would, but those of 4,674 bytes of a proof of
    /// degree 2, whose 37,376 columns take 598 kB, and rows of whole cells, which put nothing aside.
    #[cfg(feature = "low-memory")]
    #[test]
    fn in_place_where_it_saves() {
        assert!(!in_place::<Gf128>(37, 128, 152));
        assert!(in_place::<Gf128>(4674, 128, 37_376));
        assert!(in_place::<crate::field::Gf256>(64, 256, 512));
    }

    /// The cells of every shape up to 9 by 9, and of the rows of a proof's levels, against the
    /// transposition by definition.
    #[test]
    fn permute_cells_transposes() {
        let shapes = (1..=9).flat_map(|m| (1..=9).map(move |n| (m, n)));
        for (m, n) in shapes.chain([(128, 35), (192, 36), (256, 147)]) {
            let cells: Vec<[u8; CELL]> = (0..m * n)
                .map(|i| core::array::from_fn(|k| (i * 7 + k) as u8))
                .collect();
            let mut moved = alloc::vec![0xffu8; (m * n).div_ceil(8)];
            let mut out = cells.clone();
            permute_cells(&mut out, m, n, &mut moved);
            for r in 0..m {
                for c in 0..n {
                    assert_eq!(out[c * m + r], cells[r * n + c], "{m} x {n}: {r}, {c}");
                }
            }
        }
    }

    /// The transposition compiled with AVX2 against the one compiled without.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_transpositions_agree() {
        let Some(t) = x86::token() else { return };
        let mut rng = StdRng::seed_from_u64(0x7477_6f73);
        let mut data = alloc::vec![0u8; 128 * 45 + 32];
        rng.fill(data.as_mut_slice());
        let mut m = [[0u64; 4]; 64];
        for offset in [0, 7, 13] {
            let mut a = [Gf128::ZERO; GROUP];
            let mut b = [Gf128::ZERO; GROUP];
            x86::transpose_group(t, &data, 45, offset, &mut m, &mut a);
            transpose_group_k(&data, 45, offset, &mut m, &mut b);
            assert_eq!(a, b, "{offset}");
        }
    }
}
