//! The universal hashes at the levels $`\lambda = 192`$ and $`256`$, over their fields: `VOLEHash`
//! and `ZKHash` written once over any [`Field`], one product per block or input, and `LeafHash` in
//! $`\mathrm{GF}(2^{576})`$ and $`\mathrm{GF}(2^{768})`$. The level $`\lambda = 128`$ keeps the
//! batched kernels of the parent module, whose definitions these follow.

use crate::field::{Field, Gf64, WIDE_VOLE_BATCH, WideVolePowers};

use super::B_BITS;

/// The bytes of a `VOLEHash` output over `F`: $`\lambda + B`$ bits.
pub const fn vole_hash_bytes<F: Field>() -> usize {
    F::BYTES + B_BITS / 8
}

/// The bytes of the seed of `VOLEHash` over `F`, `chall1`: $`5\lambda + 64`$ bits.
pub const fn vole_hash_seed_bytes<F: Field>() -> usize {
    5 * F::BYTES + 8
}

/// The bytes of the seed of `ZKHash` over `F`, `chall2`: $`3\lambda + 64`$ bits.
pub const fn zk_hash_seed_bytes<F: Field>() -> usize {
    3 * F::BYTES + 8
}

/// `VOLEHash(sd, ·)` over `F`, as the parent module's at $`\lambda = 128`$: $`h_0`$ over the
/// $`\lambda`$-bit blocks of $`x_0`$ (the last one zero padded) by Horner's rule in $`s`$,
/// $`h_1`$ over the 64-bit words of the same padded blocks in $`t`$ in $`\mathrm{GF}(2^{64})`$, then
/// $`(h_2, h_3) = (r_0 h_0 + r_1 h_1, r_2 h_0 + r_3 h_1)`$ with $`h_1`$ read in `F`, and the output
/// $`(h_2 \parallel h_3)[0..\lambda+B) \oplus x_1`$.
#[derive(Clone, Copy, Debug)]
pub struct VoleHasher<F: Field> {
    r: [F; 4],
    s: F,
    t: Gf64,
    /// The powers of $`s`$ and $`t`$ that the batches of the kernels in vector registers multiply
    /// by (`field::large::vole_hash_v`).
    powers: WideVolePowers,
}

impl<F: Field> VoleHasher<F> {
    /// The hash function of the seed `sd` (`chall1`).
    ///
    /// # Panics
    /// If `sd` does not have [`vole_hash_seed_bytes`] bytes.
    pub fn new(sd: &[u8]) -> Self {
        assert_eq!(
            sd.len(),
            vole_hash_seed_bytes::<F>(),
            "the seed of VOLEHash"
        );
        let n = F::BYTES;
        let s = F::from_le_slice(&sd[4 * n..]);
        let t = Gf64::from_slice(&sd[5 * n..]);
        Self {
            r: core::array::from_fn(|i| F::from_le_slice(&sd[n * i..])),
            s,
            t,
            powers: powers(s, t),
        }
    }

    /// `VOLEHash`'s two hashes of `x0`, in one call of the kernels in vector registers where the
    /// processor has the instructions of the products, else one block at a time.
    #[inline(always)]
    fn hashes(&self, x0: &[u8]) -> (F, Gf64) {
        let batched = match F::BYTES {
            24 => crate::field::large_vole_hash192(&self.powers, x0)
                .map(|(h0, h1)| (from_limbs::<F>(&h0), h1)),
            32 => crate::field::large_vole_hash256(&self.powers, x0)
                .map(|(h0, h1)| (from_limbs::<F>(&h0), h1)),
            _ => None,
        };
        match batched {
            Some((h0, h1)) => (h0, Gf64(h1)),
            None => self.horner(x0),
        }
    }

    /// `VOLEHash`'s two hashes of `x0` one block at a time, by Horner's rule: the portable
    /// products' path, and the reference of the kernels in the tests. Inlined into
    /// [`Self::hash_into`]: as a call, its loop reloaded its pointers from the stack, which the
    /// assembly checker takes for secrets (20 findings in the portable build of
    /// `voleith_probe_vole_hash_256`).
    #[inline(always)]
    fn horner(&self, x0: &[u8]) -> (F, Gf64) {
        let n = F::BYTES;
        let (mut h0, mut h1) = (F::ZERO, Gf64(0));
        let mut blocks = x0.chunks_exact(n);
        for block in &mut blocks {
            h0 = h0 * self.s + F::from_le_slice(block);
            for word in block.as_chunks::<8>().0 {
                h1 = h1 * self.t + Gf64(u64::from_le_bytes(*word));
            }
        }
        // the last block zero padded
        let rest = blocks.remainder();
        if !rest.is_empty() {
            let mut last = [0u8; 32];
            copy_into(&mut last, rest);
            h0 = h0 * self.s + F::from_le_slice(&last);
            for word in last[..n].as_chunks::<8>().0 {
                h1 = h1 * self.t + Gf64(u64::from_le_bytes(*word));
            }
        }
        (h0, h1)
    }

    /// The hash of `x` into `out` ([`vole_hash_bytes`] bytes): `x` is $`x_0 \parallel x_1`$ with
    /// $`x_1`$ its last [`vole_hash_bytes`] bytes, `x` longer than them. No length is checked
    /// beyond a debug build, so that the hash reaches no panic, which the assembly checker would
    /// follow: of a shorter `out`, its first bytes; of a shorter `x`, the hash of an empty
    /// $`x_0`$.
    #[inline]
    pub fn hash_into(&self, x: &[u8], out: &mut [u8]) {
        let n = F::BYTES;
        let hb = vole_hash_bytes::<F>();
        debug_assert!(
            out.len() == hb && x.len() > hb,
            "a VOLEHash input and output"
        );
        let (x0, x1) = x.split_at(x.len().saturating_sub(hb));
        let (h0, h1) = self.hashes(x0);
        let h1 = F::from_u64(h1.0);
        let h2 = self.r[0] * h0 + self.r[1] * h1;
        let h3 = self.r[2] * h0 + self.r[3] * h1;
        let mut h = [0u8; 64];
        h2.write_le(&mut h);
        h3.write_le(&mut h[n..]);
        for ((o, h), x) in out.iter_mut().zip(&h).zip(x1) {
            *o = h ^ x;
        }
    }
}

/// Copies `src`, shorter than 32 bytes, to the start of `dst`, in pieces of 16, 8, 4, 2 and 1
/// bytes: a copy whose length is known only at run time would be a call of `memcpy`, which the
/// assembly checker does not follow (as `aes::copy_short`). The branches are on the length, which
/// is public.
#[inline]
fn copy_into(dst: &mut [u8; 32], src: &[u8]) {
    let len = src.len();
    let mut at = 0;
    macro_rules! piece {
        ($n:literal) => {
            if len & $n != 0 {
                if let (Some(d), Some(s)) = (dst.get_mut(at..at + $n), src.get(at..at + $n)) {
                    let d: &mut [u8; $n] = d.try_into().expect("a piece");
                    *d = s.try_into().expect("a piece");
                }
                at += $n;
            }
        };
    }
    piece!(16);
    piece!(8);
    piece!(4);
    piece!(2);
    piece!(1);
    let _ = at;
}

/// `ZKHash` over the field of any level: the parent module's, generic over the field.
pub use super::{ZkHashKey, ZkHasher};

/// `LeafHash(uhash, x)` at $`\lambda = 192`$: `uhash` of $`3\lambda`$ bits, `x` of $`4\lambda`$, the
/// hash of $`3\lambda`$ (`field::large`).
pub fn leaf_hash192(uhash: &[u8; 72], x: &[u8; 96]) -> [u8; 72] {
    crate::field::large_leaf_hash192(uhash, x)
}

/// `LeafHash(uhash, x)` at $`\lambda = 256`$.
pub fn leaf_hash256(uhash: &[u8; 96], x: &[u8; 128]) -> [u8; 96] {
    crate::field::large_leaf_hash256(uhash, x)
}

/// The powers of `VOLEHash`'s keys that the kernels' batches multiply by
/// ([`WideVolePowers`]): $`s^{B-1-j}`$ and $`s^B`$ as limbs, and for the $`N`$ 64-bit words of a
/// block of $`F`$, $`t^{N(B-j)-1-i}`$ and $`t^{NB}`$.
fn powers<F: Field>(s: F, t: Gf64) -> WideVolePowers {
    const B: usize = WIDE_VOLE_BATCH;
    let words = F::BYTES / 8;
    let mut sp = [F::ONE; B + 1];
    for k in 1..sp.len() {
        sp[k] = sp[k - 1] * s;
    }
    // t^0 to t^(4B), enough for 4 words a block
    let mut tp = [Gf64(1); 4 * B + 1];
    for k in 1..tp.len() {
        tp[k] = tp[k - 1] * t;
    }
    WideVolePowers {
        s: core::array::from_fn(|j| limbs(sp[B - 1 - j])),
        s_batch: limbs(sp[B]),
        t: core::array::from_fn(|j| {
            core::array::from_fn(|i| {
                if i < words {
                    tp[words * (B - j) - 1 - i].0
                } else {
                    0
                }
            })
        }),
        t_batch: tp[words * B].0,
    }
}

/// The little-endian 64-bit limbs of `x`, at most four, zero above.
fn limbs<F: Field>(x: F) -> [u64; 4] {
    let mut bytes = [0u8; 32];
    x.write_le(&mut bytes);
    let (words, _) = bytes.as_chunks::<8>();
    core::array::from_fn(|i| u64::from_le_bytes(words[i]))
}

/// The element of the limbs `l`.
fn from_limbs<F: Field>(l: &[u64]) -> F {
    let mut bytes = [0u8; 32];
    for (chunk, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(l) {
        *chunk = limb.to_le_bytes();
    }
    F::from_le_slice(&bytes)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::field::{Gf192, Gf256};

    /// The hashes of the kernels against Horner's rule one block at a time, for inputs around the
    /// boundaries of a block and of a batch of blocks, random and all ones.
    fn agree<F: Field>(seed: u64) {
        let mut rng = StdRng::seed_from_u64(seed);
        let n = F::BYTES;
        for round in 0..4 {
            let ones = round == 0;
            let sd: Vec<u8> = (0..vole_hash_seed_bytes::<F>())
                .map(|_| if ones { 0xff } else { rng.random() })
                .collect();
            let h = VoleHasher::<F>::new(&sd);
            for len in [
                0,
                1,
                n - 1,
                n,
                n + 1,
                7 * n,
                8 * n - 3,
                8 * n,
                8 * n + 5,
                9 * n,
                16 * n + 1,
                100 * n + 7,
                1100,
            ] {
                let x: Vec<u8> = (0..len)
                    .map(|_| if ones { 0xff } else { rng.random() })
                    .collect();
                assert_eq!(h.hashes(&x), h.horner(&x), "{len} bytes, blocks of {n}");
            }
        }
    }

    #[test]
    fn batched_hashes_agree_with_horner() {
        agree::<Gf192>(0x766f_6c65);
        agree::<Gf256>(0x6861_7368);
    }
}
