//! The universal hashes at the levels $`\lambda = 192`$ and $`256`$, over their fields: `VOLEHash`
//! and `ZKHash` written once over any [`Field`], one product per block or input, and `LeafHash` in
//! $`\mathrm{GF}(2^{576})`$ and $`\mathrm{GF}(2^{768})`$. The level $`\lambda = 128`$ keeps the
//! batched kernels of the parent module, whose definitions these follow.

use crate::field::{Field, Gf64};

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
        Self {
            r: core::array::from_fn(|i| F::from_le_slice(&sd[n * i..])),
            s: F::from_le_slice(&sd[4 * n..]),
            t: Gf64::from_slice(&sd[5 * n..]),
        }
    }

    /// The hash of `x` into `out` ([`vole_hash_bytes`] bytes): `x` is $`x_0 \parallel x_1`$ with
    /// $`x_1`$ its last [`vole_hash_bytes`] bytes.
    ///
    /// # Panics
    /// If `x` is not longer than `out`, or `out` has not [`vole_hash_bytes`] bytes.
    pub fn hash_into(&self, x: &[u8], out: &mut [u8]) {
        let n = F::BYTES;
        assert_eq!(out.len(), vole_hash_bytes::<F>(), "a VOLEHash output");
        assert!(x.len() > out.len(), "a VOLEHash input");
        let (x0, x1) = x.split_at(x.len() - out.len());
        let (mut h0, mut h1) = (F::ZERO, Gf64(0));
        let mut block = [0u8; 32];
        for chunk in x0.chunks(n) {
            block[..n].fill(0);
            block[..chunk.len()].copy_from_slice(chunk);
            h0 = h0 * self.s + F::from_le_slice(&block);
            for word in block[..n].as_chunks::<8>().0 {
                h1 = h1 * self.t + Gf64(u64::from_le_bytes(*word));
            }
        }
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

/// The key of `ZKHash(sd, ·)` over `F`, as the parent module's at $`\lambda = 128`$:
/// $`h_0 = \sum s^{n-1-i} x_i`$, $`h_1 = \sum t^{n-1-i} x_i`$ with $`t`$ of degree below 64, and the
/// output $`r_0 h_0 + r_1 h_1 + x_1`$.
#[derive(Clone, Copy, Debug)]
pub struct ZkHashKey<F: Field> {
    r0: F,
    r1: F,
    s: F,
    t: F,
}

impl<F: Field> ZkHashKey<F> {
    /// The key of the seed `sd` (`chall2`).
    ///
    /// # Panics
    /// If `sd` does not have [`zk_hash_seed_bytes`] bytes.
    pub fn new(sd: &[u8]) -> Self {
        assert_eq!(sd.len(), zk_hash_seed_bytes::<F>(), "the seed of ZKHash");
        let n = F::BYTES;
        Self {
            r0: F::from_le_slice(sd),
            r1: F::from_le_slice(&sd[n..]),
            s: F::from_le_slice(&sd[2 * n..]),
            t: F::from_u64(u64::from_le_bytes(
                sd[3 * n..3 * n + 8].try_into().expect("8 bytes"),
            )),
        }
    }

    /// A hash being fed.
    pub fn start(&self) -> ZkHasher<F> {
        ZkHasher {
            key: *self,
            h0: F::ZERO,
            h1: F::ZERO,
        }
    }
}

/// A `ZKHash` being fed with the inputs $`x_0, x_1, \dots`$ in order.
#[derive(Clone, Copy, Debug)]
pub struct ZkHasher<F: Field> {
    key: ZkHashKey<F>,
    h0: F,
    h1: F,
}

impl<F: Field> ZkHasher<F> {
    /// Absorbs the next input.
    #[inline]
    pub fn update(&mut self, x: F) {
        self.h0 = self.h0 * self.key.s + x;
        self.h1 = self.h1 * self.key.t + x;
    }

    /// The hash, with $`x_1`$ added.
    pub fn finalize(&self, x1: F) -> F {
        self.key.r0 * self.h0 + self.key.r1 * self.h1 + x1
    }
}

/// `LeafHash(uhash, x)` at $`\lambda = 192`$: `uhash` of $`3\lambda`$ bits, `x` of $`4\lambda`$, the
/// hash of $`3\lambda`$ (`field::large`).
pub fn leaf_hash192(uhash: &[u8; 72], x: &[u8; 96]) -> [u8; 72] {
    crate::field::large_leaf_hash192(uhash, x)
}

/// `LeafHash(uhash, x)` at $`\lambda = 256`$.
pub fn leaf_hash256(uhash: &[u8; 96], x: &[u8; 128]) -> [u8; 96] {
    crate::field::large_leaf_hash256(uhash, x)
}
