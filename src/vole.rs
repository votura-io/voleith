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
    keep::Buf,
    level::L128,
    level::{Bytes, Expansion, Level},
    par,
    prg::{Iv, first_block},
    profile::Profile,
};

/// The tweak offset of the VOLE expansion.
const TWEAK_OFFSET: u32 = 1 << 31;

/// Leaves whose key schedules are made together. It divides the leaves of every instance, and
/// it is even, for the pairs of leaves.
use crate::level::LEAVES;

/// $`\lambda`$ rows of $`\hat\ell / 8`$ bytes, in a buffer that the process keeps (`keep`): the
/// prover's, secret, wiped when it goes back, the verifier's not.
pub struct Rows {
    lhat_bytes: usize,
    /// The rows: $`\lambda`$.
    rows: usize,
    /// The rows one after the other, then [`SLACK`] zero bytes.
    data: Buf<u8>,
}

/// The bytes after the last row of [`Rows`], so that [`transpose`] reads 32 bytes from any byte of
/// a row: those it reads beyond the row (the next row's, or these) only make columns that it does
/// not write.
const SLACK: usize = 32;

impl Rows {
    /// `rows` zero rows, secret ones if `secret`.
    pub(crate) fn zero(lhat_bytes: usize, rows: usize, secret: bool) -> Self {
        Self {
            lhat_bytes,
            rows,
            data: Buf::zeroed(rows * lhat_bytes + SLACK, secret),
        }
    }

    /// The number of rows, $`\lambda`$.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Row `b`.
    pub fn row(&self, b: usize) -> &[u8] {
        &self.data[b * self.lhat_bytes..(b + 1) * self.lhat_bytes]
    }

    fn rows_mut(&mut self, start: usize, count: usize) -> &mut [u8] {
        &mut self.data[start * self.lhat_bytes..(start + count) * self.lhat_bytes]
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
    mut seeds: impl Iterator<Item = Option<&'a L::Seed>>,
    iv: &Iv,
    rows: &mut [u8],
    lhat_bytes: usize,
    u: Option<&mut [u8]>,
) {
    let block = first_block(iv, round as u32 + TWEAK_OFFSET);
    let n = profile.leaves_of(round);
    let depth = profile.depth(round);
    let l = lhat_bytes;
    debug_assert!(n.is_multiple_of(LEAVES));
    rows.fill(0);
    // The stack of partial sums of subtrees, in `depth` slots of `l` bytes: after pair `i` it
    // holds one sum per set bit of `i` and the new pair, `popcount(i) + 1 ≤ depth` of them. The
    // expansions of the leaf seeds and their sums add up to `u_i`, which masks the witness: the
    // slots are reused rather than allocated per leaf, in a buffer that the process keeps, wiped
    // when it goes back if they are the prover's.
    let mut slots = Buf::<u8>::zeroed(depth.max(1) * l, u.is_some());
    let mut right = Scratch::zeroed(l);
    let mut top = 0;
    let mut batch: [Option<&L::Seed>; LEAVES] = [None; LEAVES];
    // the schedules of the leaves at hand, replaced in place and wiped on return
    let mut ciphers = L::Expansion::new(&[L::Seed::ZERO; LEAVES]);
    for i in 0..n / 2 {
        if (2 * i).is_multiple_of(LEAVES) {
            // the next leaves' schedules, a missing seed's from a zero key, unused
            batch = core::array::from_fn(|_| seeds.next().expect("N_i seeds"));
            ciphers.rekey(&batch.map(|sd| sd.copied().unwrap_or(L::Seed::ZERO)));
        }
        let expand = |k: usize, out: &mut [u8]| match batch[k] {
            Some(_) => ciphers.ctr(k, &block, out),
            None => out.fill(0),
        };
        let k = (2 * i) % LEAVES;
        let left = &mut slots[top * l..(top + 1) * l];
        expand(k, left);
        expand(k + 1, &mut right);
        // level 0: the right leaf counts for bit 0, the parent is the sum of both
        xor_into(&mut rows[..l], &right);
        xor_into(left, &right);
        top += 1;
        // merge complete subtrees: level d + 1 closes after 2^(d + 1) pairs
        for d in 0..depth - 1 {
            if (i + 1) % (1 << (d + 1)) != 0 {
                break;
            }
            let (below, above) = slots.split_at_mut((top - 1) * l);
            let r = &above[..l];
            xor_into(&mut rows[(d + 1) * l..(d + 2) * l], r);
            xor_into(&mut below[(top - 2) * l..], r);
            top -= 1;
        }
    }
    debug_assert_eq!(top, 1);
    if let Some(u) = u {
        u.copy_from_slice(&slots[..l]);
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
    pub v: Rows,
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
    let Commitment { com, decom, seeds } = bavc::commit(profile, r, iv);
    let (v, us) = expand(profile, &seeds, iv, lhat_bytes);
    let (l, tau) = (lhat_bytes, profile.tau());
    let mut c = Buf::zeroed((tau - 1) * l, true);
    let (u0, rest) = us.split_at(l);
    for (ci, ui) in c.chunks_mut(l).zip(rest.chunks(l)) {
        for ((dst, a), b) in ci.iter_mut().zip(ui).zip(u0) {
            *dst = a ^ b;
        }
    }
    let u = Secret::new(u0.to_vec());
    // wiped as they go back
    drop(us);
    drop(seeds);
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
) -> (Rows, Buf<u8>) {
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
) -> Option<(L::Com, Rows)> {
    let (com, seeds) = bavc::reconstruct(profile, coms, nodes, i_delta, iv)?;
    Some((
        com,
        reconstruct_rows(profile, &seeds, i_delta, iv, lhat_bytes, c, lhat_bytes),
    ))
}

/// `ConvertToVOLE` of every instance, the verifier's, from the seeds of every leaf but the hidden
/// ones: the $`\lambda`$ rows of $`Q`$, the corrections $`c_i`$ (of `c_bytes` bytes each, the
/// first bytes of a row that they correct) added to the rows of the set bits of $`\Delta_i`$.
pub(crate) fn reconstruct_rows<L: Level>(
    profile: &Profile<L>,
    seeds: &[L::Seed],
    i_delta: &[usize],
    iv: &Iv,
    lhat_bytes: usize,
    c: &[u8],
    c_bytes: usize,
) -> Rows {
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
                // the seeds of the instances before i, all but one leaf of each
                let offset = profile.leaf_offset(i) - i;
                let seeds_i = &seeds[offset..offset + n - 1];
                // index j ⊕ Δ_i: the hidden leaf comes first, as zero
                let ordered = (0..n).map(|jx| {
                    if jx == 0 {
                        None
                    } else {
                        let j = jx ^ delta_i;
                        Some(&seeds_i[if j < delta_i { j } else { j - 1 }])
                    }
                });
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
pub fn transpose(rows: &Rows, start: usize, count: usize) -> Buf<Gf128> {
    transpose_as(par::Data::Secret, rows, start, count)
}

/// [`transpose`] of rows that are secret, the prover's, or public, the verifier's, whose tasks
/// then do not wipe their stack (`par`).
///
/// # Panics
/// As [`transpose`].
#[inline(never)]
pub(crate) fn transpose_as(kind: par::Data, rows: &Rows, start: usize, count: usize) -> Buf<Gf128> {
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
            transpose_group(&rows.data, rows.lhat_bytes, offset, &mut m, group);
        }
    });
    out.truncate(count);
    out
}

/// [`transpose_as`] for rows of $`64 R`$ bits, $`\lambda = 192`$ and $`256`$: the columns as `R`
/// little-endian 64-bit limbs each, which make the elements of `F` ([`Wide`]). The portable
/// kernel, group by group, each half of 64 rows as the 128 rows' halves.
///
/// # Panics
/// As [`transpose`], and if the rows are not $`64 R`$.
pub(crate) fn transpose_wide<F: Wide<R>, const R: usize>(
    kind: par::Data,
    rows: &Rows,
    start: usize,
    count: usize,
) -> Buf<F> {
    assert!(start.is_multiple_of(8) && start / 8 + count.div_ceil(8) <= rows.lhat_bytes);
    assert_eq!(rows.rows, 64 * R, "the rows of the level");
    // every group reads 32 bytes from each row, the last of them in the slack after the rows
    assert!(
        rows.data.len() >= (64 * R - 1) * rows.lhat_bytes + start / 8 + 32 * count.div_ceil(GROUP)
    );
    let mut out = Buf::zeroed(count.next_multiple_of(GROUP), kind.is_secret());
    par::for_each_chunk(kind, &mut out, TASK_GROUPS * GROUP, |t, groups| {
        let mut m = [[0u64; 4]; 64];
        let mut limbs = [[0u64; R]; GROUP];
        for (g, group) in groups.as_chunks_mut::<GROUP>().0.iter_mut().enumerate() {
            let offset = start / 8 + GROUP / 8 * (TASK_GROUPS * t + g);
            transpose_group_wide::<R>(&rows.data, rows.lhat_bytes, offset, &mut m, &mut limbs);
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
/// `h` of each position from the rows $`64 h, \dots, 64 h + 63`$: the portable kernel of
/// [`transpose_group`], over `R` parts of 64 rows, for $`\lambda = 192`$ and $`256`$. A row that
/// `data` does not hold reads as zero: the caller checks the length ([`transpose_wide`]), so that
/// the kernel reaches no panic, which the assembly checker would follow. Public for the assembly
/// checker, not part of the API.
// `half` picks both the rows that a half reads and the limb that it writes
#[allow(clippy::needless_range_loop)]
#[doc(hidden)]
pub fn transpose_group_wide<const R: usize>(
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
            let mut rows = Rows::zero(lhat_bytes, 192, false);
            rng.fill(&mut rows.data[..192 * lhat_bytes]);
            let all = transpose_wide::<Gf192, 3>(par::Data::Public, &rows, 0, 8 * lhat_bytes);
            for (c, value) in all.iter().enumerate() {
                let mut expected = [0u64; 3];
                for b in 0..192 {
                    expected[b / 64] |= u64::from((rows.row(b)[c / 8] >> (c % 8)) & 1) << (b % 64);
                }
                assert_eq!(value.0, expected, "192 rows of {lhat_bytes}, column {c}");
            }
            let mut rows = Rows::zero(lhat_bytes, 256, false);
            rng.fill(&mut rows.data[..256 * lhat_bytes]);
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
            let mut rows = Rows::zero(lhat_bytes, L128::LAMBDA, false);
            rng.fill(&mut rows.data[..L128::LAMBDA * lhat_bytes]);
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
