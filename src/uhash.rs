//! The universal hashes of FAEST v2 at $`\lambda = 128`$ (specification §4.3, faest-rs
//! `universal_hashing`): `VOLEHash` for the consistency check of the VOLE correlations, `ZKHash`
//! for the random linear combination of the constraints, and `LeafHash` for the leaf
//! commitments of the vector commitment.

use crate::field::{Gf64, Gf128};

/// The extra bits of the VOLE check ($`B`$).
pub const B_BITS: usize = 16;
/// The bytes of a `VOLEHash` output ($`\lambda + B`$ bits).
pub const VOLE_HASH_BYTES: usize = 16 + B_BITS / 8;
/// The bytes of the seed of `VOLEHash`, `chall1` ($`5\lambda + 64`$ bits).
pub const VOLE_HASH_SEED_BYTES: usize = 5 * 16 + 8;
/// The bytes of the seed of `ZKHash`, `chall2` ($`3\lambda + 64`$ bits).
pub const ZK_HASH_SEED_BYTES: usize = 3 * 16 + 8;

/// `VOLEHash(sd, ·)`: the hash of a bit string $`x = x_0 \parallel x_1`$ with
/// $`|x_1| = \lambda + B`$: $`h_0 = \sum \hat y_i s^{n-1-i}`$ over the $`\lambda`$-bit blocks of
/// $`x_0`$ (the last one zero padded), $`h_1 = \sum y_i t^{n'-1-i}`$ over its 64-bit words in
/// $`\mathrm{GF}(2^{64})`$, then $`(h_2, h_3) = (r_0 h_0 + r_1 h_1, r_2 h_0 + r_3 h_1)`$ and the
/// output $`(h_2 \parallel h_3)[0..\lambda+B) \oplus x_1`$.
#[derive(Clone, Debug)]
pub struct VoleHasher {
    r: [Gf128; 4],
    s: Gf128,
    t: Gf64,
}

impl VoleHasher {
    /// The hash function of the seed `sd` (`chall1`).
    pub fn new(sd: &[u8; VOLE_HASH_SEED_BYTES]) -> Self {
        Self {
            r: core::array::from_fn(|i| Gf128::from_slice(&sd[16 * i..])),
            s: Gf128::from_slice(&sd[64..]),
            t: Gf64::from_slice(&sd[80..]),
        }
    }

    #[inline(always)]
    fn block(&self, h0: &mut Gf128, h1: &mut Gf64, data: &[u8]) {
        *h0 = *h0 * self.s + Gf128::from_slice(data);
        *h1 = *h1 * self.t + Gf64::from_slice(data);
        *h1 = *h1 * self.t + Gf64::from_slice(&data[8..]);
    }

    /// The hash of `x`, which must be longer than [`VOLE_HASH_BYTES`].
    #[inline]
    pub fn hash(&self, x: &[u8]) -> [u8; VOLE_HASH_BYTES] {
        let (x0, x1) = x.split_at(x.len() - VOLE_HASH_BYTES);
        let mut h0 = Gf128::ZERO;
        let mut h1 = Gf64::default();
        let (blocks, rem) = x0.as_chunks::<16>();
        for data in blocks {
            self.block(&mut h0, &mut h1, data);
        }
        if !rem.is_empty() {
            let mut padded = [0u8; 16];
            padded[..rem.len()].copy_from_slice(rem);
            self.block(&mut h0, &mut h1, &padded);
        }
        let h1 = Gf128(h1.0 as u128);
        let h2 = self.r[0] * h0 + self.r[1] * h1;
        let h3 = self.r[2] * h0 + self.r[3] * h1;
        let mut out = [0u8; VOLE_HASH_BYTES];
        out[..16].copy_from_slice(&h2.to_le_bytes());
        out[16..].copy_from_slice(&h3.to_le_bytes()[..VOLE_HASH_BYTES - 16]);
        for (o, x) in out.iter_mut().zip(x1) {
            *o ^= x;
        }
        out
    }
}

/// The key of `ZKHash(sd, ·)`: $`h_0 = \sum s^{n-1-i} x_i`$, $`h_1 = \sum t^{n-1-i} x_i`$ with
/// $`t`$ of degree below 64, and the output $`r_0 h_0 + r_1 h_1 + x_1`$.
#[derive(Clone, Copy, Debug)]
pub struct ZkHashKey {
    r0: Gf128,
    r1: Gf128,
    s: Gf128,
    t: Gf128,
}

impl ZkHashKey {
    /// The key of the seed `sd` (`chall2`).
    pub fn new(sd: &[u8; ZK_HASH_SEED_BYTES]) -> Self {
        Self {
            r0: Gf128::from_slice(sd),
            r1: Gf128::from_slice(&sd[16..]),
            s: Gf128::from_slice(&sd[32..]),
            t: Gf128(u64::from_le_bytes(sd[48..56].try_into().expect("8 bytes")) as u128),
        }
    }

    /// A hash being fed.
    pub fn start(&self) -> ZkHasher {
        let mut s_pows = [Gf128::ONE; BATCH + 1];
        let mut t_pows = [Gf128::ONE; BATCH + 1];
        for k in 1..=BATCH {
            s_pows[k] = s_pows[k - 1] * self.s;
            t_pows[k] = t_pows[k - 1] * self.t;
        }
        ZkHasher {
            key: *self,
            h0: Gf128::ZERO,
            h1: Gf128::ZERO,
            s_pows,
            t_pows,
            buffer: [Gf128::ZERO; BATCH],
            filled: 0,
        }
    }
}

/// The inputs absorbed at once: `h ← h·s^B + Σ_j x_j s^(B−1−j)` is Horner's rule with one
/// dependent multiplication per `B` inputs instead of one per input.
const BATCH: usize = 8;

/// A `ZKHash` being fed with the inputs $`x_0, x_1, \dots`$ in order.
#[derive(Clone, Copy, Debug)]
pub struct ZkHasher {
    key: ZkHashKey,
    h0: Gf128,
    h1: Gf128,
    s_pows: [Gf128; BATCH + 1],
    t_pows: [Gf128; BATCH + 1],
    buffer: [Gf128; BATCH],
    filled: usize,
}

impl ZkHasher {
    /// Absorbs the next input.
    #[inline(always)]
    pub fn update(&mut self, x: Gf128) {
        self.buffer[self.filled] = x;
        self.filled += 1;
        if self.filled == BATCH {
            (self.h0, self.h1) = self.absorbed();
            self.filled = 0;
        }
    }

    /// $`(h_0, h_1)`$ with the buffered inputs absorbed:
    /// $`h \cdot s^r + \sum_j x_j s^{r-1-j}`$ for the $`r`$ inputs in the buffer.
    #[inline]
    fn absorbed(&self) -> (Gf128, Gf128) {
        let r = self.filled;
        let mut a0 = self.h0 * self.s_pows[r];
        let mut a1 = self.h1 * self.t_pows[r];
        for (j, &x) in self.buffer[..r].iter().enumerate() {
            a0 += x * self.s_pows[r - 1 - j];
            a1 += x * self.t_pows[r - 1 - j];
        }
        (a0, a1)
    }

    /// The linear part $`r_0 h_0 + r_1 h_1`$, without the final mask $`x_1`$. It reads the
    /// state in place, with no copy of it.
    #[inline]
    pub fn linear(&self) -> Gf128 {
        let (h0, h1) = self.absorbed();
        self.key.r0 * h0 + self.key.r1 * h1
    }

    /// The output $`r_0 h_0 + r_1 h_1 + x_1`$.
    #[inline]
    pub fn finalize(&self, x1: Gf128) -> Gf128 {
        self.linear() + x1
    }

    /// Wipes what depends on the inputs (`h0`, `h1` and the buffer). The key and its powers,
    /// which come from a public challenge, stay.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.h0.zeroize();
        self.h1.zeroize();
        self.buffer.zeroize();
        self.filled = 0;
    }
}

/// `LeafHash(uhash, x)` ($`\lambda = 128`$): $`u \cdot x_0 + x_1`$ in
/// $`\mathrm{GF}(2^{384}) = \mathrm{GF}(2)[x]/(x^{384} + x^{12} + x^3 + x^2 + 1)`$ (faest-rs
/// `LeafHasher128`, `GF384`), for $`u = \mathrm{ToField}(\mathit{uhash})`$,
/// $`x_0 = \mathrm{ToField}(x[0..16])`$ embedded with zero high bits, and
/// $`x_1 = \mathrm{ToField}(x[16..64])`$.
#[inline]
pub fn leaf_hash(uhash: &[u8; 48], x: &[u8; 64]) -> [u8; 48] {
    let u: [u128; 3] = core::array::from_fn(|i| {
        u128::from_le_bytes(uhash[16 * i..16 * i + 16].try_into().expect("16"))
    });
    let x0 = u128::from_le_bytes(x[..16].try_into().expect("16"));
    // the 512-bit product u · x0 in four 128-bit limbs
    let mut p = [0u128; 4];
    for (i, &ui) in u.iter().enumerate() {
        let (lo, hi) = crate::field::clmul128(ui, x0);
        p[i] ^= lo;
        p[i + 1] ^= hi;
    }
    // x³⁸⁴ ≡ x¹² + x³ + x² + 1: the top limb reduced into the two lowest, without overflow
    // (top · (x¹² + x³ + x² + 1) has degree below 140)
    let top = p[3];
    let r_lo = top ^ (top << 2) ^ (top << 3) ^ (top << 12);
    let r_hi = (top >> 126) ^ (top >> 125) ^ (top >> 116);
    p[0] ^= r_lo;
    p[1] ^= r_hi;
    let mut out = [0u8; 48];
    for i in 0..3 {
        let x1 = u128::from_le_bytes(x[16 + 16 * i..32 + 16 * i].try_into().expect("16"));
        out[16 * i..16 * i + 16].copy_from_slice(&(p[i] ^ x1).to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ZKHash` against its definition with explicit powers.
    #[test]
    fn zk_hash_is_its_definition() {
        let sd: [u8; ZK_HASH_SEED_BYTES] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let key = ZkHashKey::new(&sd);
        let xs: Vec<Gf128> = (0..9u128)
            .map(|i| Gf128(i * 0x1234_5678_9abc_def1 + 5))
            .collect();
        let mut h = key.start();
        for &x in &xs {
            h.update(x);
        }
        let n = xs.len();
        let mut h0 = Gf128::ZERO;
        let mut h1 = Gf128::ZERO;
        for (i, &x) in xs.iter().enumerate() {
            h0 += key.s.pow((n - 1 - i) as u128) * x;
            h1 += key.t.pow((n - 1 - i) as u128) * x;
        }
        let x1 = Gf128(99);
        assert_eq!(h.finalize(x1), key.r0 * h0 + key.r1 * h1 + x1);
    }
}
