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

use side_channel_toolkit::wipe::Scratch;
use side_channel_toolkit::wipe::Secret;

use crate::{
    aes::{Backend, Ciphers},
    bavc::{self, Commitment, Decommitment, LeafCommitment, Seed},
    field::Gf128,
    prg::{Iv, first_block},
    profile::{LAMBDA, LAMBDA_BYTES, Profile},
};

/// The tweak offset of the VOLE expansion.
const TWEAK_OFFSET: u32 = 1 << 31;

/// Leaves whose key schedules are made together. It divides the leaves of every instance, and
/// it is even, for the pairs of leaves.
const LEAVES: usize = 8;

/// $`\lambda`$ rows of $`\hat\ell / 8`$ bytes.
pub struct Rows {
    lhat_bytes: usize,
    data: Vec<u8>,
}

impl Rows {
    fn zero(lhat_bytes: usize) -> Self {
        Self {
            lhat_bytes,
            data: vec![0; LAMBDA * lhat_bytes],
        }
    }

    /// Row `b`.
    pub fn row(&self, b: usize) -> &[u8] {
        &self.data[b * self.lhat_bytes..(b + 1) * self.lhat_bytes]
    }

    fn rows_mut(&mut self, start: usize, count: usize) -> &mut [u8] {
        &mut self.data[start * self.lhat_bytes..(start + count) * self.lhat_bytes]
    }

    /// The number of bytes of a row, $`\hat\ell / 8`$.
    pub fn lhat_bytes(&self) -> usize {
        self.lhat_bytes
    }
}

impl Drop for Rows {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if cfg!(feature = "zeroize") {
            self.data.zeroize();
        }
    }
}

#[inline]
fn xor_into(acc: &mut [u8], x: &[u8]) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= b;
    }
}

/// `ConvertToVOLE` for instance `round`: writes its `depth` rows into `rows`
/// ($`\mathit{depth} \cdot \hat\ell / 8`$ bytes, overwritten) and returns $`u_i`$. `seeds` gives
/// the $`N_i`$ leaf seeds in order, `None` for a leaf that contributes zero (the verifier's
/// hidden leaf).
fn convert_to_vole<'a>(
    profile: &Profile,
    round: usize,
    mut seeds: impl Iterator<Item = Option<&'a Seed>>,
    iv: &Iv,
    rows: &mut [u8],
    lhat_bytes: usize,
) -> Vec<u8> {
    let block = first_block(iv, round as u32 + TWEAK_OFFSET);
    let backend = Backend::detect();
    let n = profile.leaves_of(round);
    let depth = profile.depth(round);
    let l = lhat_bytes;
    debug_assert!(n.is_multiple_of(LEAVES));
    rows.fill(0);
    // The stack of partial sums of subtrees, in `depth` slots of `l` bytes: after pair `i` it
    // holds one sum per set bit of `i` and the new pair, `popcount(i) + 1 ≤ depth` of them. The
    // expansions of the leaf seeds and their sums add up to `u_i`, which masks the witness: the
    // slots are reused rather than allocated per leaf, and wiped on return.
    let mut slots = Scratch::zeroed(depth.max(1) * l);
    let mut right = Scratch::zeroed(l);
    let mut top = 0;
    let mut batch: [Option<&Seed>; LEAVES] = [None; LEAVES];
    // the schedules of the leaves at hand, replaced in place and wiped on return
    let mut ciphers = Ciphers::<LEAVES>::new(backend, &[[0; 16]; LEAVES]);
    for i in 0..n / 2 {
        if (2 * i).is_multiple_of(LEAVES) {
            // the next leaves' schedules, a missing seed's from a zero key, unused
            batch = core::array::from_fn(|_| seeds.next().expect("N_i seeds"));
            ciphers.rekey(&batch.map(|sd| sd.copied().unwrap_or_default()));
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
    slots[..l].to_vec()
}

/// The prover's VOLE commitment (`VOLECommit`).
pub struct VoleCommitment {
    /// The commitment of the vector commitment.
    pub com: [u8; 2 * LAMBDA_BYTES],
    /// What the opening needs.
    pub decom: Decommitment,
    /// $`u = u_0`$, $`\hat\ell`$ bits, which mask the witness: wiped on drop.
    pub u: Secret<Vec<u8>>,
    /// The rows of $`V`$.
    pub v: Rows,
    /// The corrections $`c_1, \dots, c_{\tau-1}`$, $`\hat\ell`$ bits each.
    pub c: Vec<u8>,
}

/// $`\mathrm{VOLECommit}(r, \mathit{iv}, \hat\ell)`$.
pub fn commit(profile: &Profile, r: &Seed, iv: &Iv, lhat_bytes: usize) -> VoleCommitment {
    let Commitment { com, decom, seeds } = bavc::commit(profile, r, iv);
    let mut v = Rows::zero(lhat_bytes);
    let mut c = vec![0u8; (profile.tau() - 1) * lhat_bytes];
    let mut u = Secret::new(Vec::new());
    for i in 0..profile.tau() {
        let start = profile.leaf_offset(i);
        let seeds_i = seeds[start..start + profile.leaves_of(i)].iter().map(Some);
        let rows = v.rows_mut(profile.bit_offset(i), profile.depth(i));
        // `u_i ⊕ c_i = u`: every `u_i` is as secret as `u`
        let u_i = Secret::new(convert_to_vole(profile, i, seeds_i, iv, rows, lhat_bytes));
        if i == 0 {
            u = u_i;
        } else {
            let ci = &mut c[(i - 1) * lhat_bytes..i * lhat_bytes];
            for ((dst, a), b) in ci.iter_mut().zip(u_i.iter()).zip(u.iter()) {
                *dst = a ^ b;
            }
        }
    }
    let mut seeds = seeds;
    for s in &mut seeds {
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(s);
        }
    }
    VoleCommitment {
        com,
        decom,
        u,
        v,
        c,
    }
}

/// $`\mathrm{VOLEReconstruct}(\mathit{chall}_3, \mathit{decom}_I, c, \mathit{iv}, \hat\ell)`$:
/// the commitment and the rows of $`Q`$. `None` for a malformed opening.
pub fn reconstruct(
    profile: &Profile,
    i_delta: &[usize],
    coms: &[LeafCommitment],
    nodes: &[Seed],
    c: &[u8],
    iv: &Iv,
    lhat_bytes: usize,
) -> Option<([u8; 2 * LAMBDA_BYTES], Rows)> {
    let (com, seeds) = bavc::reconstruct(profile, coms, nodes, i_delta, iv)?;
    let mut q = Rows::zero(lhat_bytes);
    let mut offset = 0;
    for (i, &delta_i) in i_delta.iter().enumerate() {
        let n = profile.leaves_of(i);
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
        let depth = profile.depth(i);
        let rows = q.rows_mut(profile.bit_offset(i), depth);
        let _ = convert_to_vole(profile, i, ordered, iv, rows, lhat_bytes);
        if i != 0 {
            let ci = &c[(i - 1) * lhat_bytes..i * lhat_bytes];
            for b in 0..depth {
                if (delta_i >> b) & 1 == 1 {
                    xor_into(&mut rows[b * lhat_bytes..(b + 1) * lhat_bytes], ci);
                }
            }
        }
        offset += n - 1;
    }
    Some((com, q))
}

/// The field element of every bit position `c` in `[start, start + count)` of the rows:
/// $`\sum_b \mathrm{bit}_c(\mathit{row}_b) x^b`$. Transposes 8 × 8 bit blocks.
pub fn transpose(rows: &Rows, start: usize, count: usize) -> Vec<Gf128> {
    debug_assert!(start.is_multiple_of(8));
    let mut out = vec![Gf128::ZERO; count];
    let first_byte = start / 8;
    let bytes = count.div_ceil(8);
    for byte in 0..bytes {
        let col = first_byte + byte;
        // 16 groups of 8 rows: an 8 × 8 bit matrix each, rows as bytes of a u64
        let mut words = [0u128; 8];
        for group in 0..LAMBDA / 8 {
            let mut m = 0u64;
            for r in 0..8 {
                m |= (rows.row(8 * group + r)[col] as u64) << (8 * r);
            }
            // transpose: afterwards byte k of m holds bit k of every row of the group
            m = transpose8(m);
            for (k, word) in words.iter_mut().enumerate() {
                *word |= (((m >> (8 * k)) & 0xff) as u128) << (8 * group);
            }
        }
        for (k, word) in words.iter().enumerate() {
            let c = 8 * byte + k;
            if c < count {
                out[c] = Gf128(*word);
            }
        }
    }
    out
}

/// Transposes the 8 × 8 bit matrix whose row `r` is byte `r` (bit `k` of byte `r` is entry
/// `(r, k)`).
#[inline(always)]
fn transpose8(mut x: u64) -> u64 {
    let t = (x ^ (x >> 7)) & 0x00aa_00aa_00aa_00aa;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_cccc_0000_cccc;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_f0f0_f0f0;
    x ^= t ^ (t << 28);
    x
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn transpose8_is_a_transposition() {
        let mut rng = StdRng::seed_from_u64(0x7472_616e);
        for _ in 0..100 {
            let x: u64 = rng.random();
            let t = transpose8(x);
            for r in 0..8 {
                for k in 0..8 {
                    assert_eq!((x >> (8 * r + k)) & 1, (t >> (8 * k + r)) & 1);
                }
            }
        }
    }

    #[test]
    fn transpose_reads_the_columns() {
        let mut rng = StdRng::seed_from_u64(0x636f_6c73);
        let lhat_bytes = 7;
        let mut rows = Rows::zero(lhat_bytes);
        rng.fill(rows.data.as_mut_slice());
        let all = transpose(&rows, 0, 8 * lhat_bytes);
        for (c, value) in all.iter().enumerate() {
            let mut expected = 0u128;
            for b in 0..LAMBDA {
                expected |= (((rows.row(b)[c / 8] >> (c % 8)) & 1) as u128) << b;
            }
            assert_eq!(value.0, expected, "column {c}");
        }
        assert_eq!(transpose(&rows, 16, 20), all[16..36].to_vec());
    }
}
