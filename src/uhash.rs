//! The universal hashes of FAEST v2 at $`\lambda = 128`$ (specification §4.3, faest-rs
//! `universal_hashing`): `VOLEHash` for the consistency check of the VOLE correlations, `ZKHash`
//! for the random linear combination of the constraints, and `LeafHash` for the leaf
//! commitments of the vector commitment.

use crate::field::{Field, Gf64, Gf128, Products, VolePowers};

pub mod wide;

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
    /// The powers of $`s`$ and $`t`$ by which the chains absorb a batch of blocks.
    powers: VolePowers,
}

impl VoleHasher {
    /// The hash function of the seed `sd` (`chall1`).
    pub fn new(sd: &[u8; VOLE_HASH_SEED_BYTES]) -> Self {
        Self {
            r: core::array::from_fn(|i| Gf128::from_slice(&sd[16 * i..])),
            powers: VolePowers::new(Gf128::from_slice(&sd[64..]), Gf64::from_slice(&sd[80..])),
        }
    }

    /// The hash of `x`, which must be longer than [`VOLE_HASH_BYTES`].
    #[inline]
    pub fn hash(&self, x: &[u8]) -> [u8; VOLE_HASH_BYTES] {
        let (x0, x1) = x.split_at(x.len() - VOLE_HASH_BYTES);
        // both chains over the whole of x0 in one call (`field::vole_hash`)
        let (h0, h1) = crate::field::vole_hash(&self.powers, x0);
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

/// `VOLEHash` of a level: its seed `chall1` of $`5\lambda + 64`$ bits, its output of
/// $`\lambda + B`$ bits. The batched kernels at $`\lambda = 128`$ ([`VoleHasher`]),
/// [`wide::VoleHasher`] at the others. Hidden: not part of the API.
#[doc(hidden)]
pub trait VoleHash: Sync + Sized {
    /// The hash function of the seed `sd`.
    ///
    /// # Panics
    /// If `sd` does not have the length of the level's seed.
    fn new(sd: &[u8]) -> Self;
    /// The hash of `x` into `out`, of the length of the level's output.
    fn hash_into(&self, x: &[u8], out: &mut [u8]);
}

impl VoleHash for VoleHasher {
    #[inline]
    fn new(sd: &[u8]) -> Self {
        VoleHasher::new(sd.try_into().expect("the seed of VOLEHash"))
    }
    #[inline]
    fn hash_into(&self, x: &[u8], out: &mut [u8]) {
        out.copy_from_slice(&self.hash(x));
    }
}

impl<F: Field> VoleHash for wide::VoleHasher<F> {
    #[inline]
    fn new(sd: &[u8]) -> Self {
        wide::VoleHasher::new(sd)
    }
    #[inline]
    fn hash_into(&self, x: &[u8], out: &mut [u8]) {
        wide::VoleHasher::hash_into(self, x, out);
    }
}

/// The key of `ZKHash(sd, ·)` over the field `F` of a level, $`\mathrm{GF}(2^{128})`$ by default:
/// $`h_0 = \sum s^{n-1-i} x_i`$, $`h_1 = \sum t^{n-1-i} x_i`$ with $`t`$ of degree below 64, and the
/// output $`r_0 h_0 + r_1 h_1 + x_1`$.
#[derive(Clone, Copy, Debug)]
pub struct ZkHashKey<F: Field = Gf128> {
    r0: F,
    r1: F,
    s: F,
    t: F,
}

impl<F: Field> ZkHashKey<F> {
    /// The key of the seed `sd` (`chall2`): $`3\lambda + 64`$ bits.
    ///
    /// # Panics
    /// If `sd` does not have $`3\lambda/8 + 8`$ bytes ([`wide::zk_hash_seed_bytes`]).
    pub fn new(sd: &[u8]) -> Self {
        let n = F::BYTES;
        assert_eq!(
            sd.len(),
            wide::zk_hash_seed_bytes::<F>(),
            "the seed of ZKHash"
        );
        Self {
            r0: F::from_le_slice(&sd[..n]),
            r1: F::from_le_slice(&sd[n..2 * n]),
            s: F::from_le_slice(&sd[2 * n..3 * n]),
            t: F::from_u64(u64::from_le_bytes(
                sd[3 * n..3 * n + 8].try_into().expect("8 bytes"),
            )),
        }
    }

    /// A hash being fed.
    pub fn start(&self) -> ZkHasher<F> {
        let mut s_pows = [F::ONE; BATCH + 1];
        let mut t_pows = [F::ONE; BATCH + 1];
        for k in 1..=BATCH {
            s_pows[k] = s_pows[k - 1] * self.s;
            t_pows[k] = t_pows[k - 1] * self.t;
        }
        ZkHasher {
            key: *self,
            h0: F::ZERO,
            h1: F::ZERO,
            s_pows,
            t_pows,
            buffer: [F::ZERO; BATCH],
            filled: 0,
        }
    }
}

/// The inputs absorbed at once: `h ← h·s^B + Σ_j x_j s^(B−1−j)` is Horner's rule with one
/// dependent multiplication per `B` inputs instead of one per input.
const BATCH: usize = 8;

/// A `ZKHash` over `F` being fed with the inputs $`x_0, x_1, \dots`$ in order.
#[derive(Clone, Copy, Debug)]
pub struct ZkHasher<F: Field = Gf128> {
    key: ZkHashKey<F>,
    h0: F,
    h1: F,
    s_pows: [F; BATCH + 1],
    t_pows: [F; BATCH + 1],
    buffer: [F; BATCH],
    filled: usize,
}

impl<F: Field> ZkHasher<F> {
    /// Absorbs the next input.
    #[inline(always)]
    pub fn update(&mut self, x: F) {
        self.buffer[self.filled] = x;
        self.filled += 1;
        if self.filled == BATCH {
            (self.h0, self.h1) = self.absorbed();
            self.filled = 0;
        }
    }

    /// $`(h_0, h_1)`$ with the buffered inputs absorbed:
    /// $`h \cdot s^r + \sum_j x_j s^{r-1-j}`$ for the $`r`$ inputs in the buffer, in one call
    /// that reduces each sum once (`field::zk_absorb` in $`\mathrm{GF}(2^{128})`$).
    #[inline]
    fn absorbed(&self) -> (F, F) {
        let [a0, a1] = F::zk_absorb(
            [self.h0, self.h1],
            &self.buffer[..self.filled],
            [&self.s_pows, &self.t_pows],
        );
        (a0, a1)
    }

    /// The linear part $`r_0 h_0 + r_1 h_1`$, without the final mask $`x_1`$. It reads the
    /// state in place, with no copy of it.
    #[inline]
    pub fn linear(&self) -> F {
        let (h0, h1) = self.absorbed();
        self.key.r0 * h0 + self.key.r1 * h1
    }

    /// [`Self::update`] with the products `p`, chosen once per proof.
    #[inline(always)]
    pub(crate) fn update_with<P: Products<F>>(&mut self, x: F, p: P) {
        self.buffer[self.filled] = x;
        self.filled += 1;
        if self.filled == BATCH {
            [self.h0, self.h1] = p.zk_absorb(
                [self.h0, self.h1],
                &self.buffer,
                [&self.s_pows, &self.t_pows],
            );
            self.filled = 0;
        }
    }

    /// Multiplies the hash so far by `c`: what the inputs absorbed and buffered add to the linear
    /// part is multiplied by `c`, since the hash is linear in its inputs. With the products `p`.
    pub(crate) fn scale_with<P: Products<F>>(&mut self, c: F, p: P) {
        self.h0 = p.mul(self.h0, c);
        self.h1 = p.mul(self.h1, c);
        for x in &mut self.buffer[..self.filled] {
            *x = p.mul(*x, c);
        }
    }

    /// [`Self::linear`] with the products `p`.
    pub(crate) fn linear_with<P: Products<F>>(&self, p: P) -> F {
        let [h0, h1] = p.zk_absorb(
            [self.h0, self.h1],
            &self.buffer[..self.filled],
            [&self.s_pows, &self.t_pows],
        );
        p.mul(self.key.r0, h0) + p.mul(self.key.r1, h1)
    }

    /// The output $`r_0 h_0 + r_1 h_1 + x_1`$.
    #[inline]
    pub fn finalize(&self, x1: F) -> F {
        self.linear() + x1
    }
}

/// `LeafHash(uhash, x)` ($`\lambda = 128`$): $`u \cdot x_0 + x_1`$ in
/// $`\mathrm{GF}(2^{384}) = \mathrm{GF}(2)[x]/(x^{384} + x^{12} + x^3 + x^2 + 1)`$ (faest-rs
/// `LeafHasher128`, `GF384`), for $`u = \mathrm{ToField}(\mathit{uhash})`$,
/// $`x_0 = \mathrm{ToField}(x[0..16])`$ embedded with zero high bits, and
/// $`x_1 = \mathrm{ToField}(x[16..64])`$.
#[inline]
pub fn leaf_hash(uhash: &[u8; 48], x: &[u8; 64]) -> [u8; 48] {
    crate::field::leaf_hash(&leaf_key(uhash), x)
}

/// [`leaf_hash`] of the leaves of an instance, which share `uhash`, in one call where the
/// instructions are detected at run time: `x0s[j]` holds the first 16 bytes of leaf `j`'s `x`,
/// `coms[j]` its other 48 on entry and its hash on return. A leaf whose 16 bytes are zero keeps
/// its 48. Pairs beyond the shorter of the two slices are left out. Public for the assembly
/// checker.
#[doc(hidden)]
#[inline]
pub fn leaf_hashes(uhash: &[u8; 48], x0s: &[[u8; 16]], coms: &mut [[u8; 48]]) {
    debug_assert_eq!(x0s.len(), coms.len());
    crate::field::leaf_hashes(&leaf_key(uhash), x0s, coms);
}

/// $`u = \mathrm{ToField}(\mathit{uhash})`$ in three 128-bit limbs.
#[inline(always)]
fn leaf_key(uhash: &[u8; 48]) -> [u128; 3] {
    core::array::from_fn(|i| {
        u128::from_le_bytes(uhash[16 * i..16 * i + 16].try_into().expect("16"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// `ZKHash` against its definition with explicit powers.
    #[test]
    fn zk_hash_is_its_definition() {
        let sd: [u8; ZK_HASH_SEED_BYTES] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let key = ZkHashKey::<Gf128>::new(&sd);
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
