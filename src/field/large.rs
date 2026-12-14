//! $`\mathrm{GF}(2^{192})`$ and $`\mathrm{GF}(2^{256})`$, the fields of the levels
//! $`\lambda = 192`$ and $`256`$, as FAEST v2 defines them: modulo $`x^{192} + x^7 + x^2 + x + 1`$ and
//! $`x^{256} + x^{10} + x^5 + x^2 + 1`$. An element is its little-endian 64-bit limbs, bit `i` of
//! the integer they make the coefficient of $`x^i`$, so that its little-endian bytes are FAEST's
//! encoding.
//!
//! A product is Karatsuba's over the limbs, six 64-bit carry-less products at 192 bits and nine at
//! 256 (three over the halves of 128 bits, three each), on the carry-less multiplication of each
//! backend ([`Clmul`]), then the reduction: the high half times the modulus's low terms, whose bits
//! that overflow are folded in again. Every step is the same for every operand: constant time.

use core::{
    fmt,
    hash::Hash,
    ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign},
};

#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
use super::WideClmul;
use super::{Clmul, Field, Portable};
use crate::sealed::Sealed;

/// An element of $`\mathrm{GF}(2^{192})`$, the field of the level $`\lambda = 192`$: three
/// little-endian 64-bit limbs, bit `i` of the 192-bit integer the coefficient of $`x^i`$.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, zeroize::Zeroize)]
#[repr(transparent)]
pub struct Gf192(pub [u64; 3]);

/// An element of $`\mathrm{GF}(2^{256})`$, the field of the level $`\lambda = 256`$: four
/// little-endian 64-bit limbs, bit `i` of the 256-bit integer the coefficient of $`x^i`$.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, zeroize::Zeroize)]
#[repr(transparent)]
pub struct Gf256(pub [u64; 4]);

impl fmt::Debug for Gf192 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Gf192({:#018x}_{:016x}_{:016x})",
            self.0[2], self.0[1], self.0[0]
        )
    }
}

impl fmt::Debug for Gf256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Gf256({:#018x}_{:016x}_{:016x}_{:016x})",
            self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }
}

/// The low and high 64 bits of a 128-bit value.
#[inline(always)]
const fn halves(x: u128) -> (u64, u64) {
    (x as u64, (x >> 64) as u64)
}

/// The 384-bit carry-less product of two 192-bit polynomials, six limbs, by Karatsuba over the
/// three limbs: six 64-bit products.
#[inline(always)]
pub(super) fn clmul192<C: Clmul>(a: &[u64; 3], b: &[u64; 3]) -> [u64; 6] {
    let d0 = C::clmul64(a[0], b[0]);
    let d1 = C::clmul64(a[1], b[1]);
    let d2 = C::clmul64(a[2], b[2]);
    // the cross products a_i b_j + a_j b_i
    let e01 = C::clmul64(a[0] ^ a[1], b[0] ^ b[1]) ^ d0 ^ d1;
    let e02 = C::clmul64(a[0] ^ a[2], b[0] ^ b[2]) ^ d0 ^ d2;
    let e12 = C::clmul64(a[1] ^ a[2], b[1] ^ b[2]) ^ d1 ^ d2;
    // d0 + e01 X + (e02 + d1) X^2 + e12 X^3 + d2 X^4 with X = x^64, each term 128 bits
    let c = [d0, e01, e02 ^ d1, e12, d2];
    let mut r = [0u64; 6];
    for (k, ck) in c.iter().enumerate() {
        let (lo, hi) = halves(*ck);
        r[k] ^= lo;
        r[k + 1] ^= hi;
    }
    r
}

/// Reduces the 384-bit product `r`: $`x^{192} \equiv x^7 + x^2 + x + 1`$. The high 192 bits `h`
/// times those four terms overflow by at most 7 bits, which are folded into `h` first: their
/// product with the four terms is at most 14 bits and cannot overflow again.
#[inline(always)]
pub(super) const fn reduce192(r: &[u64; 6]) -> [u64; 3] {
    let o = (r[5] >> 63) ^ (r[5] >> 62) ^ (r[5] >> 57);
    let h = [r[3] ^ o, r[4], r[5]];
    let mut out = [r[0] ^ h[0], r[1] ^ h[1], r[2] ^ h[2]];
    let shifts = [1u32, 2, 7];
    let mut i = 0;
    while i < 3 {
        let s = shifts[i];
        out[0] ^= h[0] << s;
        out[1] ^= (h[1] << s) | (h[0] >> (64 - s));
        out[2] ^= (h[2] << s) | (h[1] >> (64 - s));
        i += 1;
    }
    out
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{192})`$.
#[inline(always)]
pub(super) fn mul192_k<C: Clmul>(a: &[u64; 3], b: &[u64; 3]) -> [u64; 3] {
    reduce192(&clmul192::<C>(a, b))
}

/// The 512-bit carry-less product of two 256-bit polynomials, four 128-bit words, by Karatsuba
/// over the halves of 128 bits, each product of halves Karatsuba's over 64 bits: nine 64-bit
/// products.
#[inline(always)]
pub(super) fn clmul256<C: Clmul>(a: &[u64; 4], b: &[u64; 4]) -> [u128; 4] {
    let join = |lo: u64, hi: u64| lo as u128 | (hi as u128) << 64;
    let (a0, a1) = (join(a[0], a[1]), join(a[2], a[3]));
    let (b0, b1) = (join(b[0], b[1]), join(b[2], b[3]));
    let p0 = super::karatsuba(C::clmul64, a0, b0);
    let p2 = super::karatsuba(C::clmul64, a1, b1);
    let m = super::karatsuba(C::clmul64, a0 ^ a1, b0 ^ b1);
    // the cross product a0 b1 + a1 b0
    let p1 = (m.0 ^ p0.0 ^ p2.0, m.1 ^ p0.1 ^ p2.1);
    [p0.0, p0.1 ^ p1.0, p1.1 ^ p2.0, p2.1]
}

/// Reduces the 512-bit product `r`: $`x^{256} \equiv x^{10} + x^5 + x^2 + 1`$. The high 256 bits
/// `h` times those four terms overflow by at most 10 bits, which are folded into `h` first: their
/// product with the four terms is at most 20 bits and cannot overflow again.
#[inline(always)]
pub(super) const fn reduce256(r: &[u128; 4]) -> [u64; 4] {
    let o = (r[3] >> 126) ^ (r[3] >> 123) ^ (r[3] >> 118);
    let h = [r[2] ^ o, r[3]];
    let mut out = [r[0] ^ h[0], r[1] ^ h[1]];
    let shifts = [2u32, 5, 10];
    let mut i = 0;
    while i < 3 {
        let s = shifts[i];
        out[0] ^= h[0] << s;
        out[1] ^= (h[1] << s) | (h[0] >> (128 - s));
        i += 1;
    }
    let (l0, l1) = halves(out[0]);
    let (l2, l3) = halves(out[1]);
    [l0, l1, l2, l3]
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{256})`$.
#[inline(always)]
pub(super) fn mul256_k<C: Clmul>(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    reduce256(&clmul256::<C>(a, b))
}

/// The 128-bit value of the limbs `lo` and `hi`.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
const fn join(lo: u64, hi: u64) -> u128 {
    lo as u128 | (hi as u128) << 64
}

/// The 384-bit carry-less product of $`a`$ and $`b`$ in $`\mathrm{GF}(2^{192})`$ in vector
/// registers ([`WideClmul`]), where [`clmul192`] took each 64-bit product into the general
/// registers: $`(a_0, a_1)`$ in one register and $`a_2`$ in another, the products of the limbs
/// added in registers by the power of $`x^{64}`$ they land at (an even one on a register's
/// boundary, an odd one across two), Karatsuba's or the schoolbook's ([`WideClmul::KARATSUBA`]).
/// Every step is the same for every operand.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
fn clmul192_v<C: WideClmul>(a: &[u64; 3], b: &[u64; 3]) -> [C::V; 3] {
    let x = C::xor;
    let (a0, a2) = (C::load(join(a[0], a[1])), C::splat(a[2]));
    let (b0, b2) = (C::load(join(b[0], b[1])), C::splat(b[2]));
    // the products at x^0 (w0), x^64 (o1), x^128 (w1), x^192 (o3) and x^256 (w2)
    let (w0, o1, w1, o3, w2) = if C::KARATSUBA {
        // d_i = a_i b_i, and (a_i + a_j)(b_i + b_j) + d_i + d_j = a_i b_j + a_j b_i
        let d0 = C::ll(a0, b0);
        let d1 = C::hh(a0, b0);
        let d2 = C::ll(a2, b2);
        // (a_0 + a_1, ·) and (a_0 + a_2, a_1 + a_2)
        let (sa, sb) = (x(a0, C::down(a0)), x(b0, C::down(b0)));
        let (ta, tb) = (x(a0, a2), x(b0, b2));
        let e01 = x(x(C::ll(sa, sb), d0), d1);
        let e02 = x(x(C::ll(ta, tb), d0), d2);
        let e12 = x(x(C::hh(ta, tb), d1), d2);
        (d0, e01, x(e02, d1), e12, d2)
    } else {
        (
            C::ll(a0, b0),
            x(C::lh(a0, b0), C::hl(a0, b0)),
            x(x(C::ll(a0, b2), C::hh(a0, b0)), C::ll(a2, b0)),
            x(C::hl(a0, b2), C::lh(a2, b0)),
            C::ll(a2, b2),
        )
    };
    [
        x(w0, C::up(o1)),
        x(x(w1, C::down(o1)), C::up(o3)),
        x(w2, C::down(o3)),
    ]
}

/// Reduces the 384-bit product `w` ([`clmul192_v`]): $`x^{192} \equiv x^7 + x^2 + x + 1`$, so
/// that the high limbs $`r_3`$, $`r_4`$ and $`r_5`$ times its low terms land at $`x^0`$, $`x^{64}`$
/// and $`x^{128}`$, by the same products, and the high half of $`r_5`$'s product (at most 7 bits),
/// past $`x^{192}`$, folds once more.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
fn reduce192_v<C: WideClmul>(w: [C::V; 3]) -> [u64; 3] {
    let x = C::xor;
    let [w0, w1, w2] = w;
    let k = C::splat(0x87);
    let t4 = C::ll(w2, k);
    let s = x(C::down(t4), C::hl(w2, k));
    let w0 = x(x(x(w0, C::hl(w1, k)), C::up(t4)), C::hl(s, k));
    let (r0, r1) = halves(C::store(w0));
    let (r2, _) = halves(C::store(x(w1, s)));
    [r0, r1, r2]
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{192})`$ in vector registers.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn mul192_v<C: WideClmul>(a: &[u64; 3], b: &[u64; 3]) -> [u64; 3] {
    reduce192_v::<C>(clmul192_v::<C>(a, b))
}

/// The 512-bit carry-less product of $`a`$ and $`b`$ in $`\mathrm{GF}(2^{256})`$ in four vector
/// registers, as [`clmul192_v`]: Karatsuba's over the halves of 128 bits and over the 64-bit
/// halves of those (nine products), or the schoolbook's (sixteen).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
fn clmul256_v<C: WideClmul>(a: &[u64; 4], b: &[u64; 4]) -> [C::V; 4] {
    let x = C::xor;
    let (a0, a1) = (C::load(join(a[0], a[1])), C::load(join(a[2], a[3])));
    let (b0, b1) = (C::load(join(b[0], b[1])), C::load(join(b[2], b[3])));
    if C::KARATSUBA {
        // a product of 128-bit halves in three: lo, hi and (a_0 + a_1)(b_0 + b_1) + lo + hi
        let half = |a: C::V, b: C::V| {
            let lo = C::ll(a, b);
            let hi = C::hh(a, b);
            let mid = x(x(C::ll(x(a, C::down(a)), x(b, C::down(b))), lo), hi);
            (x(lo, C::up(mid)), x(hi, C::down(mid)))
        };
        let (p0, q0) = half(a0, b0);
        let (p2, q2) = half(a1, b1);
        let (m0, m1) = half(x(a0, a1), x(b0, b1));
        let (m0, m1) = (x(x(m0, p0), p2), x(x(m1, q0), q2));
        [p0, x(q0, m0), x(p2, m1), q2]
    } else {
        // by the power of x^64, 0 to 6: the odd ones across two registers
        let o1 = x(C::lh(a0, b0), C::hl(a0, b0));
        let o3 = x(
            x(C::lh(a0, b1), C::hl(a0, b1)),
            x(C::lh(a1, b0), C::hl(a1, b0)),
        );
        let o5 = x(C::lh(a1, b1), C::hl(a1, b1));
        let e2 = x(x(C::ll(a0, b1), C::hh(a0, b0)), C::ll(a1, b0));
        let e4 = x(x(C::hh(a0, b1), C::ll(a1, b1)), C::hh(a1, b0));
        [
            x(C::ll(a0, b0), C::up(o1)),
            x(e2, x(C::down(o1), C::up(o3))),
            x(e4, x(C::down(o3), C::up(o5))),
            x(C::hh(a1, b1), C::down(o5)),
        ]
    }
}

/// Reduces the 512-bit product `w` ([`clmul256_v`]): $`x^{256} \equiv x^{10} + x^5 + x^2 + 1`$,
/// so that $`r_4`$ to $`r_7`$ land at $`x^0`$ to $`x^{192}`$, and the high half of $`r_7`$'s product
/// (at most 10 bits), past $`x^{256}`$, folds once more.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
fn reduce256_v<C: WideClmul>(w: [C::V; 4]) -> [u64; 4] {
    let x = C::xor;
    let [w0, w1, w2, w3] = w;
    let k = C::splat(0x425);
    let t5 = C::hl(w2, k);
    let t7 = C::hl(w3, k);
    let w0 = x(x(x(w0, C::ll(w2, k)), C::up(t5)), C::ll(C::down(t7), k));
    let w1 = x(x(x(w1, C::down(t5)), C::ll(w3, k)), C::up(t7));
    let (r0, r1) = halves(C::store(w0));
    let (r2, r3) = halves(C::store(w1));
    [r0, r1, r2, r3]
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{256})`$ in vector registers.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn mul256_v<C: WideClmul>(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    reduce256_v::<C>(clmul256_v::<C>(a, b))
}

/// `ZKHash`'s absorption in $`\mathrm{GF}(2^{192})`$ and $`\mathrm{GF}(2^{256})`$ in vector
/// registers (`field::zk_absorb`, whose form it keeps): for each key, $`h`$ times its power
/// $`s^r`$ plus the inputs times $`s^{r-1}`$ down to $`s^0`$, the products added unreduced and the
/// sum reduced once, as `field::zk_absorb_k` does in $`\mathrm{GF}(2^{128})`$, where each product
/// was reduced before. `pows[k]` holds at least $`r + 1`$ powers, and without a panic path a
/// shorter one counts as zeros past its end. `clmul` and `reduce` take the limbs.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
fn zk_absorb_v<F: Field, V: Copy, const W: usize>(
    h: [F; 2],
    xs: &[F],
    pows: [&[F]; 2],
    clmul: impl Fn(&F, &F) -> [V; W],
    xor: impl Fn(V, V) -> V,
    reduce: impl Fn([V; W]) -> F,
) -> [F; 2] {
    let absorb = |h: F, pw: &[F]| {
        let r = xs.len();
        let (low, high) = pw.split_at(r.min(pw.len()));
        let top = high.first().copied().unwrap_or(F::ZERO);
        let mut acc = clmul(&h, &top);
        for (x, w) in xs.iter().zip(low.iter().rev()) {
            let t = clmul(x, w);
            acc = core::array::from_fn(|i| xor(acc[i], t[i]));
        }
        reduce(acc)
    };
    let [s, t] = pows;
    [absorb(h[0], s), absorb(h[1], t)]
}

/// [`zk_absorb_v`] in $`\mathrm{GF}(2^{192})`$.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn zk_absorb192_v<C: WideClmul>(
    h: [Gf192; 2],
    xs: &[Gf192],
    pows: [&[Gf192]; 2],
) -> [Gf192; 2] {
    zk_absorb_v(
        h,
        xs,
        pows,
        |a: &Gf192, b: &Gf192| clmul192_v::<C>(&a.0, &b.0),
        C::xor,
        |w| Gf192(reduce192_v::<C>(w)),
    )
}

/// [`zk_absorb_v`] in $`\mathrm{GF}(2^{256})`$.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn zk_absorb256_v<C: WideClmul>(
    h: [Gf256; 2],
    xs: &[Gf256],
    pows: [&[Gf256]; 2],
) -> [Gf256; 2] {
    zk_absorb_v(
        h,
        xs,
        pows,
        |a: &Gf256, b: &Gf256| clmul256_v::<C>(&a.0, &b.0),
        C::xor,
        |w| Gf256(reduce256_v::<C>(w)),
    )
}

/// The blocks of `VOLEHash` over $`\mathrm{GF}(2^{192})`$ and $`\mathrm{GF}(2^{256})`$ that a
/// batch absorbs ([`vole_hash_v`]).
pub(crate) const WIDE_VOLE_BATCH: usize = 8;

/// The powers of the keys $`s`$ (of the field, its limbs in the first of four) and $`t`$ (of
/// $`\mathrm{GF}(2^{64})`$) of `VOLEHash` over a larger field that its batches multiply by, made
/// once per hash function (`uhash::wide::VoleHasher`), as `field::VolePowers` at
/// $`\lambda = 128`$.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
pub(crate) struct WideVolePowers {
    /// $`s^{B-1-j}`$ for block $`j`$ of a batch of $`B`$ blocks.
    pub(crate) s: [[u64; 4]; WIDE_VOLE_BATCH],
    /// $`s^B`$, by which a batch multiplies the hash so far.
    pub(crate) s_batch: [u64; 4],
    /// $`t^{N(B-j)-1-i}`$ for word $`i`$ of block $`j`$, $`N`$ words a block.
    pub(crate) t: [[u64; 4]; WIDE_VOLE_BATCH],
    /// $`t^{NB}`$.
    pub(crate) t_batch: u64,
}

/// `VOLEHash`'s two polynomial hashes of `x0` over a field of `N` limbs, blocks of `BB` = 8 `N`
/// bytes, in vector registers: $`h_0`$ over the blocks with the key $`s`$ and $`h_1`$ over their
/// 64-bit words with $`t`$ in $`\mathrm{GF}(2^{64})`$, the last block zero padded, by Horner's
/// rule over batches of $`B`$ blocks, $`h \leftarrow h \cdot s^B + \sum_j x_j s^{B-1-j}`$ and the
/// same with $`t`$ over the words, each sum of products added unreduced and reduced once per batch,
/// as `field::vole_hash_k` does in $`\mathrm{GF}(2^{128})`$. The first batch takes the
/// $`n \bmod B`$ blocks left over (or $`B`$) in its last places, as if the input began with zero
/// blocks, which change neither hash.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn vole_hash_v<C: WideClmul, const N: usize, const BB: usize, const W: usize>(
    p: &WideVolePowers,
    x0: &[u8],
    clmul: impl Fn(&[u64; N], &[u64; N]) -> [C::V; W],
    reduce: impl Fn([C::V; W]) -> [u64; N],
) -> ([u64; N], u64) {
    const B: usize = WIDE_VOLE_BATCH;
    let (blocks, rem) = x0.as_chunks::<BB>();
    let n = blocks.len() + usize::from(!rem.is_empty());
    if n == 0 {
        return ([0; N], 0);
    }
    let first = n - B * ((n - 1) / B);
    // the last batch from a copy that holds the zero-padded block, so that each batch reads whole
    // blocks
    let last = if n > first { B } else { first };
    let last_start = n - last;
    let mut tail = [[0u8; BB]; B];
    for (k, t) in tail[..last].iter_mut().enumerate() {
        match blocks.get(last_start + k) {
            Some(b) => *t = *b,
            None => t[..rem.len()].copy_from_slice(rem),
        }
    }
    let mut h = ([0u64; N], 0u64);
    let mut i = 0;
    let mut at = B - first;
    while i < last_start {
        let len = B - at;
        vole_hash_batch::<C, N, BB, W>(&mut h, p, &blocks[i..i + len], at, &clmul, &reduce);
        i += len;
        at = 0;
    }
    vole_hash_batch::<C, N, BB, W>(&mut h, p, &tail[..last], B - last, &clmul, &reduce);
    h
}

/// One batch of [`vole_hash_v`]: `blocks` in the places from `at` of a batch.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
fn vole_hash_batch<C: WideClmul, const N: usize, const BB: usize, const W: usize>(
    h: &mut ([u64; N], u64),
    p: &WideVolePowers,
    blocks: &[[u8; BB]],
    at: usize,
    clmul: &impl Fn(&[u64; N], &[u64; N]) -> [C::V; W],
    reduce: &impl Fn([C::V; W]) -> [u64; N],
) {
    let low = |x: u64| C::load(u128::from(x));
    let s_batch: [u64; N] = core::array::from_fn(|i| p.s_batch[i]);
    let mut acc = clmul(&h.0, &s_batch);
    let mut w = C::ll(low(h.1), low(p.t_batch));
    for ((block, s), t) in blocks.iter().zip(&p.s[at..]).zip(&p.t[at..]) {
        let (words, _) = block.as_chunks::<8>();
        let x: [u64; N] = core::array::from_fn(|i| u64::from_le_bytes(words[i]));
        let s: [u64; N] = core::array::from_fn(|i| s[i]);
        let prod = clmul(&x, &s);
        acc = core::array::from_fn(|k| C::xor(acc[k], prod[k]));
        // the block's words times their powers of t, two to a register, and an odd one alone
        for i in (0..N).step_by(2) {
            let prod = if i + 1 < N {
                C::clmul_halves(
                    C::load(u128::from(x[i]) | u128::from(x[i + 1]) << 64),
                    C::load(u128::from(t[i]) | u128::from(t[i + 1]) << 64),
                )
            } else {
                C::ll(low(x[i]), low(t[i]))
            };
            w = C::xor(w, prod);
        }
    }
    h.0 = reduce(acc);
    h.1 = super::reduce64(C::store(w));
}

/// [`vole_hash_v`] in $`\mathrm{GF}(2^{192})`$.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn vole_hash192_v<C: WideClmul>(p: &WideVolePowers, x0: &[u8]) -> ([u64; 3], u64) {
    vole_hash_v::<C, 3, 24, 3>(p, x0, clmul192_v::<C>, reduce192_v::<C>)
}

/// [`vole_hash_v`] in $`\mathrm{GF}(2^{256})`$.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn vole_hash256_v<C: WideClmul>(p: &WideVolePowers, x0: &[u8]) -> ([u64; 4], u64) {
    vole_hash_v::<C, 4, 32, 4>(p, x0, clmul256_v::<C>, reduce256_v::<C>)
}

/// `VOLEHash`'s two hashes of `x0` over $`\mathrm{GF}(2^{192})`$ in one call compiled with the
/// instructions where the processor has them ([`vole_hash_v`]), or `None` with the portable
/// products, for which `uhash::wide` hashes one block at a time.
#[inline]
pub(crate) fn vole_hash192(p: &WideVolePowers, x0: &[u8]) -> Option<([u64; 3], u64)> {
    #[cfg(target_arch = "aarch64")]
    if let Some(t) = super::arm::token() {
        return Some(super::arm::vole_hash192(t, p, x0));
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = super::x86::token() {
        return Some(super::x86::vole_hash192(t, p, x0));
    }
    let _ = (p, x0);
    None
}

/// [`vole_hash192`] over $`\mathrm{GF}(2^{256})`$.
#[inline]
pub(crate) fn vole_hash256(p: &WideVolePowers, x0: &[u8]) -> Option<([u64; 4], u64)> {
    #[cfg(target_arch = "aarch64")]
    if let Some(t) = super::arm::token() {
        return Some(super::arm::vole_hash256(t, p, x0));
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = super::x86::token() {
        return Some(super::x86::vole_hash256(t, p, x0));
    }
    let _ = (p, x0);
    None
}

/// Four independent products of `mul` in one call, which the processor overlaps: the operations of
/// the prover at four points (`cs::L4`) in the larger fields.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline(always)]
pub(super) fn mul4_v<const N: usize>(
    a: &[[u64; N]; 4],
    b: &[[u64; N]; 4],
    mul: impl Fn(&[u64; N], &[u64; N]) -> [u64; N],
) -> [[u64; N]; 4] {
    core::array::from_fn(|i| mul(&a[i], &b[i]))
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{192})`$, one call where the instructions are detected at run
/// time.
#[inline(always)]
fn mul192(a: &[u64; 3], b: &[u64; 3]) -> [u64; 3] {
    #[cfg(target_arch = "aarch64")]
    if let Some(t) = super::arm::token() {
        return super::arm::mul192(t, a, b);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = super::x86::token() {
        return super::x86::mul192(t, a, b);
    }
    super::portable_fallback(|| mul192_k::<Portable>(a, b))
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{256})`$, one call where the instructions are detected at run
/// time.
#[inline(always)]
fn mul256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    #[cfg(target_arch = "aarch64")]
    if let Some(t) = super::arm::token() {
        return super::arm::mul256(t, a, b);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = super::x86::token() {
        return super::x86::mul256(t, a, b);
    }
    super::portable_fallback(|| mul256_k::<Portable>(a, b))
}

/// The methods that the two fields share, written once: their bytes, $`x \cdot`$, powers, the
/// inverse, `sum_poly` and the embedding.
macro_rules! large_field {
    ($name:ident, $limbs:literal, $bytes:literal, $bits:literal, $modulus:expr, $kernel:ident,
     $mul:ident, $alpha:ident, $embed:ident, $level:literal) => {
        impl $name {
            /// `0`.
            pub const ZERO: Self = Self([0; $limbs]);
            /// `1`.
            pub const ONE: Self = {
                let mut l = [0; $limbs];
                l[0] = 1;
                Self(l)
            };
            /// The generator $`x`$.
            pub const X: Self = {
                let mut l = [0; $limbs];
                l[0] = 2;
                Self(l)
            };

            #[doc = concat!("The element of ", $bytes, " little-endian bytes (`ToField`).")]
            #[inline]
            pub fn from_le_bytes(bytes: [u8; $bytes]) -> Self {
                Self(core::array::from_fn(|i| {
                    u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().expect("8 bytes"))
                }))
            }

            #[doc = concat!("The element of the first ", $bytes, " bytes of `bytes`.")]
            ///
            /// # Panics
            #[doc = concat!("If `bytes` has fewer than ", $bytes, " bytes.")]
            #[inline]
            pub fn from_slice(bytes: &[u8]) -> Self {
                Self::from_le_bytes(bytes[..$bytes].try_into().expect("the bytes of an element"))
            }

            #[doc = concat!("The ", $bytes, " little-endian bytes (`ToBits`).")]
            #[inline]
            pub fn to_le_bytes(self) -> [u8; $bytes] {
                let mut out = [0u8; $bytes];
                for (chunk, limb) in out.chunks_exact_mut(8).zip(self.0) {
                    chunk.copy_from_slice(&limb.to_le_bytes());
                }
                out
            }

            /// The bit `b` as `0` or `1`.
            #[inline(always)]
            pub const fn from_bit(b: u8) -> Self {
                let mut l = [0; $limbs];
                l[0] = (b & 1) as u64;
                Self(l)
            }

            /// $`\mathit{self} \cdot x`$.
            #[doc(hidden)]
            #[inline(always)]
            pub const fn double(self) -> Self {
                let carry = 0u64.wrapping_sub(self.0[$limbs - 1] >> 63);
                let mut l = [0u64; $limbs];
                let mut i = $limbs - 1;
                while i > 0 {
                    l[i] = (self.0[i] << 1) | (self.0[i - 1] >> 63);
                    i -= 1;
                }
                l[0] = (self.0[0] << 1) ^ (carry & $modulus);
                Self(l)
            }

            /// $`\mathit{self} \cdot \mathit{rhs}`$ with the portable carry-less multiplication.
            #[doc(hidden)]
            #[inline]
            pub fn mul_portable(self, rhs: Self) -> Self {
                Self($kernel::<Portable>(&self.0, &rhs.0))
            }

            /// $`\mathit{self}^2`$.
            #[inline(always)]
            pub fn square(self) -> Self {
                self * self
            }

            #[doc = concat!(
                "$`\\mathit{self}^{-1} = \\mathit{self}^{2^{", $bits, "} - 2}`$, with ",
                "$`0^{-1} = 0`$, by a fixed chain of squarings and products (Itoh and Tsujii's): ",
                "its time does not depend on the element. Used for public values."
            )]
            pub fn inv(self) -> Self {
                // t = self^(2^m - 1), from m = 1 along the bits of n = BITS - 1: m to 2m, then
                // m + 1 where the bit is set, until m = n; then self^(2^(n + 1) - 2) = t^2
                let n: u32 = $bits - 1;
                let mut t = self;
                let mut m = 1u32;
                for bit in (0..u32::BITS - 1 - n.leading_zeros()).rev() {
                    let mut s = t;
                    for _ in 0..m {
                        s = s.square();
                    }
                    t = s * t;
                    m *= 2;
                    if (n >> bit) & 1 == 1 {
                        t = t.square() * self;
                        m += 1;
                    }
                }
                debug_assert_eq!(m, n);
                t.square()
            }

            /// $`\sum_i v_i x^i`$ (FAEST's `sum_poly`): field elements combined into one.
            #[doc(hidden)]
            pub fn sum_poly(v: &[Self]) -> Self {
                v.iter()
                    .rev()
                    .fold(Self::ZERO, |acc, &vi| acc.double() + vi)
            }

            /// The embedding of the $`\mathrm{GF}(2^8)`$ element `b` (FAEST's `ByteCombine` of its
            /// bits): $`\sum_i \mathrm{bit}_i(b) \beta^i`$, where $`\beta`$ is the root of
            /// $`x^8 + x^4 + x^3 + x + 1`$ that FAEST uses. For public bytes: a lookup.
            #[inline(always)]
            pub fn embed(b: u8) -> Self {
                $embed[b as usize]
            }
        }

        impl Sealed for $name {}

        // SAFETY: `repr(transparent)` over an array of `u64`.
        #[allow(unsafe_code)]
        unsafe impl crate::sealed::Plain for $name {}

        #[doc = concat!("An element of the field of ", $level, ".")]
        impl Field for $name {
            const ZERO: Self = Self::ZERO;
            const ONE: Self = Self::ONE;
            const ALPHA: [Self; 7] = $alpha;

            #[inline(always)]
            fn from_bit(b: u8) -> Self {
                Self::from_bit(b)
            }

            #[inline(always)]
            fn embed(b: u8) -> Self {
                Self::embed(b)
            }

            #[inline(always)]
            fn square(self) -> Self {
                Self::square(self)
            }

            #[inline]
            fn inv(self) -> Self {
                Self::inv(self)
            }

            fn kept() -> &'static crate::keep::Slots<Self> {
                static KEPT: crate::keep::Slots<$name> = crate::keep::Slots::new();
                &KEPT
            }

            const BYTES: usize = $bytes;

            #[inline(always)]
            fn from_le_slice(bytes: &[u8]) -> Self {
                Self::from_slice(bytes)
            }

            #[inline(always)]
            fn write_le(self, out: &mut [u8]) {
                out[..$bytes].copy_from_slice(&self.to_le_bytes());
            }

            #[inline(always)]
            fn from_u64(x: u64) -> Self {
                let mut l = [0; $limbs];
                l[0] = x;
                Self(l)
            }

            #[inline]
            fn with_products<W: super::WithProducts<Self>>(w: W) -> W::Output {
                Self::with_backend(w)
            }

            #[inline]
            fn sum_poly(v: &[Self]) -> Self {
                <$name>::sum_poly(v)
            }

            #[inline(always)]
            fn masked(self, mask: u128) -> Self {
                Self(self.0.map(|l| l & mask as u64))
            }

            #[inline(always)]
            fn or_limbs(self) -> u128 {
                u128::from(self.0.iter().fold(0, |acc, &l| acc | l))
            }

            fn val_kept() -> &'static crate::keep::Slots<crate::cs::Val<Self>> {
                static KEPT: crate::keep::Slots<crate::cs::Val<$name>> = crate::keep::Slots::new();
                &KEPT
            }

            fn l4_kept() -> &'static crate::keep::Slots<crate::cs::Val<crate::cs::L4<Self>>> {
                static KEPT: crate::keep::Slots<crate::cs::Val<crate::cs::L4<$name>>> =
                    crate::keep::Slots::new();
                &KEPT
            }
        }

        impl Add for $name {
            type Output = Self;
            #[inline(always)]
            #[allow(clippy::suspicious_arithmetic_impl)] // addition in characteristic 2
            fn add(self, rhs: Self) -> Self {
                Self(core::array::from_fn(|i| self.0[i] ^ rhs.0[i]))
            }
        }

        impl AddAssign for $name {
            #[inline(always)]
            fn add_assign(&mut self, rhs: Self) {
                *self = *self + rhs;
            }
        }

        impl Sub for $name {
            type Output = Self;
            #[inline(always)]
            #[allow(clippy::suspicious_arithmetic_impl)] // subtraction is addition
            fn sub(self, rhs: Self) -> Self {
                self + rhs
            }
        }

        impl SubAssign for $name {
            #[inline(always)]
            #[allow(clippy::suspicious_op_assign_impl)] // subtraction is addition
            fn sub_assign(&mut self, rhs: Self) {
                *self += rhs;
            }
        }

        impl Mul for $name {
            type Output = Self;
            #[inline(always)]
            fn mul(self, rhs: Self) -> Self {
                Self($mul(&self.0, &rhs.0))
            }
        }

        impl MulAssign for $name {
            #[inline(always)]
            fn mul_assign(&mut self, rhs: Self) {
                *self = *self * rhs;
            }
        }

        impl core::iter::Sum for $name {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ZERO, |a, b| a + b)
            }
        }

        /// The embedding of every element of $`\mathrm{GF}(2^8)`$.
        static $embed: [$name; 256] = {
            let mut t = [$name::ZERO; 256];
            let mut b = 0;
            while b < 256 {
                let mut v = [0u64; $limbs];
                v[0] = b as u64 & 1;
                let mut i = 1;
                while i < 8 {
                    if (b >> i) & 1 == 1 {
                        let mut j = 0;
                        while j < $limbs {
                            v[j] ^= $alpha[i - 1].0[j];
                            j += 1;
                        }
                    }
                    i += 1;
                }
                t[b] = $name(v);
                b += 1;
            }
            t
        };
    };
}

large_field!(
    Gf192,
    3,
    24,
    192,
    0x87,
    mul192_k,
    mul192,
    ALPHA_192,
    EMBED_192,
    "the level λ = 192"
);
large_field!(
    Gf256,
    4,
    32,
    256,
    0x425,
    mul256_k,
    mul256,
    ALPHA_256,
    EMBED_256,
    "the level λ = 256"
);

/// $`\beta, \beta^2, \dots, \beta^7`$ for the root $`\beta`$ of $`x^8 + x^4 + x^3 + x + 1`$ in
/// $`\mathrm{GF}(2^{192})`$ that FAEST uses: the one root of the eight that faest-rs's vectors of
/// the embedding select (`LargeFieldByteCombineBits.json`), computed with SageMath and equal to
/// faest-rs's `ALPHA` of `GF192`.
pub(super) const ALPHA_192: [Gf192; 7] = [
    Gf192([
        0xccc8_a3d5_6f38_9763,
        0xe665_d76c_966e_bdea,
        0x310b_c814_0e6b_3662,
    ]),
    Gf192([
        0xb233_619e_7cf4_50bb,
        0x7bf6_1f19_d563_3f26,
        0xda93_3726_d491_db34,
    ]),
    Gf192([
        0x9c6d_2c13_f539_8a0d,
        0x8232_e377_0632_8d19,
        0x0c3b_0d70_3c75_4ef6,
    ]),
    Gf192([
        0xdd20_747c_bd2b_f75d,
        0x7a55_42ab_0058_d22e,
        0x45ec_519c_94bc_1251,
    ]),
    Gf192([
        0xd8d5_0ce2_8ace_2bf8,
        0x0816_8cb7_67de_be84,
        0xd67d_146a_4ba6_7045,
    ]),
    Gf192([
        0x970f_9c76_eed5_e1ba,
        0xf3ea_f7ae_5fd7_2048,
        0x29a6_bd5f_696c_ea43,
    ]),
    Gf192([
        0xf594_5dc2_6506_8571,
        0x6019_fd62_3906_e9d3,
        0xc77c_5654_0f87_c4b0,
    ]),
];

/// $`\beta, \beta^2, \dots, \beta^7`$ in $`\mathrm{GF}(2^{256})`$, as [`ALPHA_192`].
pub(super) const ALPHA_256: [Gf256; 7] = [
    Gf256([
        0x9697_8842_0bde_fee7,
        0xbed6_8d38_a047_4e67,
        0xdf22_9845_f8f1_e16a,
        0x04c9_a8cf_20c9_5833,
    ]),
    Gf256([
        0xa95a_f52a_d522_89c1,
        0x2ba5_c48d_2c42_072f,
        0xd14a_0d37_6c00_b0ea,
        0x064e_4d69_9c5b_4af1,
    ]),
    Gf256([
        0x55da_b383_3f80_9d1d,
        0x1771_831e_533b_0f57,
        0xfb96_573f_ad3f_ac10,
        0x6195_e3db_7011_f68d,
    ]),
    Gf256([
        0xde01_0519_b01b_cdd5,
        0x7527_5891_1a30_e3f6,
        0x2a07_78b6_489e_a03f,
        0x56c2_4fd6_4f76_8838,
    ]),
    Gf256([
        0x98c2_f529_e98a_30b6,
        0x1bc4_dbd4_40f1_8482,
        0x2fbe_0994_7d49_a981,
        0x2227_0b6d_7157_4ffc,
    ]),
    Gf256([
        0x9e75_afb9_de44_670b,
        0xaced_66c6_66f1_afbc,
        0xf001_253f_f299_1f7e,
        0xc03d_372f_d1fa_29f3,
    ]),
    Gf256([
        0xba43_b698_b332_e88b,
        0x5237_c4d6_25b8_6f0d,
        0x2f65_2b2a_f4e8_1545,
        0x133e_ea09_d26b_7bb8,
    ]),
];

/// The carry-less product of the polynomials `a` and `b` (64-bit limbs, little endian) added into
/// `out`, which has `a.len() + b.len()` limbs: the schoolbook product, every limb product the same
/// for every operand.
#[inline(always)]
fn clmul_into<C: Clmul>(a: &[u64], b: &[u64], out: &mut [u64]) {
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            let (lo, hi) = halves(C::clmul64(ai, bj));
            out[i + j] ^= lo;
            out[i + j + 1] ^= hi;
        }
    }
}

/// `x << s` over little-endian limbs, `0 < s < 64`, added into `out` from limb 0, the bits beyond
/// `out` dropped.
#[inline(always)]
fn xor_shifted(out: &mut [u64], x: &[u64], s: u32) {
    for (i, &xi) in x.iter().enumerate() {
        if let Some(o) = out.get_mut(i) {
            *o ^= xi << s;
        }
        if let Some(o) = out.get_mut(i + 1) {
            *o ^= xi >> (64 - s);
        }
    }
}

/// `LeafHash` at $`\lambda = 192`$ and $`256`$: $`u \cdot x_0 + x_1`$ in
/// $`\mathrm{GF}(2^{3\lambda})`$ (`L` limbs, `L = 3λ/64`) for $`x_0`$ of $`\lambda`$ bits (`L/3`
/// limbs) read as a polynomial, modulo $`x^{3\lambda} + r(x)`$ with the low terms `r` given by
/// their exponents (`shifts`, the term 1 included as 0). The product has $`4\lambda`$ bits, and
/// its high $`\lambda`$ bits times `r` have fewer than $`\lambda + 20`$, so that one fold
/// reduces it.
#[inline(always)]
fn leaf_hash_k<C: Clmul, const L: usize, const L4: usize>(
    u: &[u64; L],
    x0: &[u64],
    x1: &[u64; L],
    shifts: &[u32],
) -> [u64; L] {
    let mut p = [0u64; L4];
    clmul_into::<C>(u, x0, &mut p);
    let (low, high) = p.split_at(L);
    let mut out = *x1;
    for (o, l) in out.iter_mut().zip(low) {
        *o ^= l;
    }
    for &s in shifts {
        if s == 0 {
            for (o, h) in out.iter_mut().zip(high) {
                *o ^= h;
            }
        } else {
            xor_shifted(&mut out, high, s);
        }
    }
    out
}

/// `LeafHash` at $`\lambda = 192`$: in $`\mathrm{GF}(2^{576})`$ modulo
/// $`x^{576} + x^{13} + x^4 + x^3 + 1`$.
#[inline(always)]
pub(super) fn leaf_hash192_k<C: Clmul>(u: &[u64; 9], x0: &[u64; 3], x1: &[u64; 9]) -> [u64; 9] {
    leaf_hash_k::<C, 9, 12>(u, x0, x1, &[0, 3, 4, 13])
}

/// `LeafHash` at $`\lambda = 256`$: in $`\mathrm{GF}(2^{768})`$ modulo
/// $`x^{768} + x^{19} + x^{17} + x^4 + 1`$.
#[inline(always)]
pub(super) fn leaf_hash256_k<C: Clmul>(u: &[u64; 12], x0: &[u64; 4], x1: &[u64; 12]) -> [u64; 12] {
    leaf_hash_k::<C, 12, 16>(u, x0, x1, &[0, 4, 17, 19])
}

/// The little-endian 64-bit limbs of `bytes`, whose length is a multiple of 8.
fn limbs<const N: usize>(bytes: &[u8]) -> [u64; N] {
    core::array::from_fn(|i| {
        u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().expect("8 bytes"))
    })
}

/// The little-endian bytes of `limbs` into `out`.
fn write_limbs(limbs: &[u64], out: &mut [u8]) {
    for (o, l) in out.as_chunks_mut::<8>().0.iter_mut().zip(limbs) {
        *o = l.to_le_bytes();
    }
}

/// `LeafHash(uhash, x)` at $`\lambda = 192`$: `uhash` of $`3\lambda`$ bits (72 bytes), `x` of
/// $`4\lambda`$ (96 bytes), the hash of $`3\lambda`$ (72 bytes). One call where the instructions
/// are detected at run time.
pub(crate) fn leaf_hash192(uhash: &[u8; 72], x: &[u8; 96]) -> [u8; 72] {
    let u = limbs::<9>(uhash);
    let x0 = limbs::<3>(&x[..24]);
    let x1 = limbs::<9>(&x[24..]);
    let h = {
        #[cfg(target_arch = "aarch64")]
        if let Some(t) = super::arm::token() {
            super::arm::leaf_hash192(t, &u, &x0, &x1)
        } else {
            leaf_hash192_k::<Portable>(&u, &x0, &x1)
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(t) = super::x86::token() {
            super::x86::leaf_hash192(t, &u, &x0, &x1)
        } else {
            leaf_hash192_k::<Portable>(&u, &x0, &x1)
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        leaf_hash192_k::<Portable>(&u, &x0, &x1)
    };
    let mut out = [0u8; 72];
    write_limbs(&h, &mut out);
    out
}

/// `LeafHash(uhash, x)` at $`\lambda = 256`$: `uhash` of 96 bytes, `x` of 128, the hash of 96.
pub(crate) fn leaf_hash256(uhash: &[u8; 96], x: &[u8; 128]) -> [u8; 96] {
    let u = limbs::<12>(uhash);
    let x0 = limbs::<4>(&x[..32]);
    let x1 = limbs::<12>(&x[32..]);
    let h = {
        #[cfg(target_arch = "aarch64")]
        if let Some(t) = super::arm::token() {
            super::arm::leaf_hash256(t, &u, &x0, &x1)
        } else {
            leaf_hash256_k::<Portable>(&u, &x0, &x1)
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(t) = super::x86::token() {
            super::x86::leaf_hash256(t, &u, &x0, &x1)
        } else {
            leaf_hash256_k::<Portable>(&u, &x0, &x1)
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        leaf_hash256_k::<Portable>(&u, &x0, &x1)
    };
    let mut out = [0u8; 96];
    write_limbs(&h, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    fn r192(rng: &mut StdRng) -> Gf192 {
        Gf192(core::array::from_fn(|_| rng.random()))
    }

    fn r256(rng: &mut StdRng) -> Gf256 {
        Gf256(core::array::from_fn(|_| rng.random()))
    }

    /// The product by shifts and additions, the reference of the kernels.
    fn mul_by_doubling<F: Copy + Add<Output = F>>(
        a: F,
        b_bits: impl Iterator<Item = bool>,
        zero: F,
        double: impl Fn(F) -> F,
    ) -> F {
        let mut acc = zero;
        let mut p = a;
        for bit in b_bits {
            if bit {
                acc = acc + p;
            }
            p = double(p);
        }
        acc
    }

    fn bits<const N: usize>(l: [u64; N]) -> impl Iterator<Item = bool> {
        (0..64 * N).map(move |i| (l[i / 64] >> (i % 64)) & 1 == 1)
    }

    #[test]
    fn products_agree_with_shifts_and_additions_and_across_backends() {
        let mut rng = StdRng::seed_from_u64(0x6c61_7267);
        for _ in 0..200 {
            let (a, b) = (r192(&mut rng), r192(&mut rng));
            let expected = mul_by_doubling(a, bits(b.0), Gf192::ZERO, Gf192::double);
            assert_eq!(a * b, expected);
            assert_eq!(a.mul_portable(b), expected);
            let (a, b) = (r256(&mut rng), r256(&mut rng));
            let expected = mul_by_doubling(a, bits(b.0), Gf256::ZERO, Gf256::double);
            assert_eq!(a * b, expected);
            assert_eq!(a.mul_portable(b), expected);
        }
    }

    /// Four products in one call of this processor's backend, as the prover's passes make them
    /// (`Products::mul4`), against the reference: random elements, and first the edges of the
    /// reductions (the top bit, all ones).
    #[test]
    fn four_products_in_one_call() {
        use crate::field::{Products, WithProducts};

        struct Four<F>([F; 4], [F; 4]);
        impl<F: Field> WithProducts<F> for Four<F> {
            type Output = [F; 4];
            fn run<P: Products<F>>(self, p: P) -> [F; 4] {
                p.mul4(&self.0, &self.1)
            }
        }

        let mut rng = StdRng::seed_from_u64(0x666f_7572);
        let (ones192, top192) = (Gf192([u64::MAX; 3]), Gf192([0, 0, 1 << 63]));
        let (ones256, top256) = (Gf256([u64::MAX; 4]), Gf256([0, 0, 0, 1 << 63]));
        for round in 0..200 {
            let (a, b) = if round == 0 {
                (
                    [ones192, top192, top192, Gf192::ONE],
                    [ones192, Gf192::X, top192, ones192],
                )
            } else {
                (
                    core::array::from_fn(|_| r192(&mut rng)),
                    core::array::from_fn(|_| r192(&mut rng)),
                )
            };
            let got = Gf192::with_backend(Four(a, b));
            for i in 0..4 {
                let expected = mul_by_doubling(a[i], bits(b[i].0), Gf192::ZERO, Gf192::double);
                assert_eq!(got[i], expected, "GF(2^192), round {round}, product {i}");
            }
            let (a, b) = if round == 0 {
                (
                    [ones256, top256, top256, Gf256::ONE],
                    [ones256, Gf256::X, top256, ones256],
                )
            } else {
                (
                    core::array::from_fn(|_| r256(&mut rng)),
                    core::array::from_fn(|_| r256(&mut rng)),
                )
            };
            let got = Gf256::with_backend(Four(a, b));
            for i in 0..4 {
                let expected = mul_by_doubling(a[i], bits(b[i].0), Gf256::ZERO, Gf256::double);
                assert_eq!(got[i], expected, "GF(2^256), round {round}, product {i}");
            }
        }
    }

    /// `ZKHash`'s absorption of this processor's backend, each sum reduced once, against the sums
    /// of products made one by one with the portable products: every count of inputs of a batch,
    /// random elements and all ones.
    #[test]
    fn zk_absorption_reduced_once() {
        use alloc::vec::Vec;

        use crate::field::{Products, WithProducts};

        struct Absorb<'a, F>([F; 2], &'a [F], [&'a [F]; 2]);
        impl<F: Field> WithProducts<F> for Absorb<'_, F> {
            type Output = [F; 2];
            fn run<P: Products<F>>(self, p: P) -> [F; 2] {
                p.zk_absorb(self.0, self.1, self.2)
            }
        }

        fn check<F: Field>(
            h: [F; 2],
            xs: &[F],
            pows: [&[F]; 2],
            got: [F; 2],
            mul: impl Fn(F, F) -> F,
        ) {
            let r = xs.len();
            for k in 0..2 {
                let p = pows[k];
                let expected = xs
                    .iter()
                    .enumerate()
                    .fold(mul(h[k], p[r]), |acc, (j, &x)| acc + mul(x, p[r - 1 - j]));
                assert_eq!(got[k], expected, "{r} inputs, key {k}");
            }
        }

        let mut rng = StdRng::seed_from_u64(0x7a6b_6873);
        for round in 0..20 {
            for r in 0..=8 {
                let ones = round == 0;
                let e192 = |rng: &mut StdRng| {
                    if ones {
                        Gf192([u64::MAX; 3])
                    } else {
                        r192(rng)
                    }
                };
                let e256 = |rng: &mut StdRng| {
                    if ones {
                        Gf256([u64::MAX; 4])
                    } else {
                        r256(rng)
                    }
                };
                let h = [e192(&mut rng), e192(&mut rng)];
                let xs: Vec<Gf192> = (0..r).map(|_| e192(&mut rng)).collect();
                let (s, t): (Vec<Gf192>, Vec<Gf192>) =
                    (0..=8).map(|_| (e192(&mut rng), e192(&mut rng))).unzip();
                let got = Gf192::with_backend(Absorb(h, &xs, [&s, &t]));
                check(h, &xs, [&s, &t], got, Gf192::mul_portable);
                let h = [e256(&mut rng), e256(&mut rng)];
                let xs: Vec<Gf256> = (0..r).map(|_| e256(&mut rng)).collect();
                let (s, t): (Vec<Gf256>, Vec<Gf256>) =
                    (0..=8).map(|_| (e256(&mut rng), e256(&mut rng))).unzip();
                let got = Gf256::with_backend(Absorb(h, &xs, [&s, &t]));
                check(h, &xs, [&s, &t], got, Gf256::mul_portable);
            }
        }
    }

    #[test]
    fn field_axioms() {
        let mut rng = StdRng::seed_from_u64(0x6669_656c);
        for _ in 0..50 {
            let (a, b, c) = (r192(&mut rng), r192(&mut rng), r192(&mut rng));
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!(a * b, b * a);
            assert_eq!(a * Gf192::ONE, a);
            assert_eq!(a * a.inv(), Gf192::ONE);
            let (a, b, c) = (r256(&mut rng), r256(&mut rng), r256(&mut rng));
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!(a * b, b * a);
            assert_eq!(a * Gf256::ONE, a);
            assert_eq!(a * a.inv(), Gf256::ONE);
        }
        assert_eq!(Gf192::ZERO.inv(), Gf192::ZERO);
        assert_eq!(Gf256::ZERO.inv(), Gf256::ZERO);
        // the reduction's edge: x^(n - 1) times x, and the all-ones element squared
        let top192 = Gf192([0, 0, 1 << 63]);
        assert_eq!(top192 * Gf192::X, Gf192([0x87, 0, 0]));
        let top256 = Gf256([0, 0, 0, 1 << 63]);
        assert_eq!(top256 * Gf256::X, Gf256([0x425, 0, 0, 0]));
        let ones = Gf256([u64::MAX; 4]);
        assert_eq!(
            ones * ones,
            mul_by_doubling(ones, bits(ones.0), Gf256::ZERO, Gf256::double)
        );
    }

    /// The embedding is a homomorphism of fields: of sums and of the products of AES's field.
    #[test]
    fn the_embedding_is_a_homomorphism() {
        fn aes_mul(mut a: u8, mut b: u8) -> u8 {
            let mut r = 0u8;
            while b != 0 {
                if b & 1 == 1 {
                    r ^= a;
                }
                let carry = a >> 7;
                a = (a << 1) ^ (carry * 0x1b);
                b >>= 1;
            }
            r
        }
        for x in 0..=255u8 {
            for y in [0u8, 1, 2, 3, 0x53, 0xca, 0xff, x.wrapping_mul(7)] {
                assert_eq!(Gf192::embed(x) + Gf192::embed(y), Gf192::embed(x ^ y));
                assert_eq!(
                    Gf192::embed(x) * Gf192::embed(y),
                    Gf192::embed(aes_mul(x, y))
                );
                assert_eq!(Gf256::embed(x) + Gf256::embed(y), Gf256::embed(x ^ y));
                assert_eq!(
                    Gf256::embed(x) * Gf256::embed(y),
                    Gf256::embed(aes_mul(x, y))
                );
            }
        }
    }

    #[test]
    fn bytes_round_trip() {
        let mut rng = StdRng::seed_from_u64(0x6279_7465);
        let a = r192(&mut rng);
        assert_eq!(Gf192::from_le_bytes(a.to_le_bytes()), a);
        assert_eq!(Gf192::from_slice(&a.to_le_bytes()), a);
        let b = r256(&mut rng);
        assert_eq!(Gf256::from_le_bytes(b.to_le_bytes()), b);
        assert_eq!(Gf192::X.to_le_bytes()[0], 2);
    }
}
