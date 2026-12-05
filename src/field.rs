//! The fields of the proof system:
//! $`\mathrm{GF}(2^{128}) = \mathrm{GF}(2)[x]/(x^{128} + x^7 + x^2 + x + 1)`$, the field of the
//! VOLE correlations, $`\mathrm{GF}(2^{64}) = \mathrm{GF}(2)[x]/(x^{64} + x^4 + x^3 + x + 1)`$ of
//! VOLEHash, and the embedding of
//! $`\mathrm{GF}(2^8) = \mathrm{GF}(2)[x]/(x^8 + x^4 + x^3 + x + 1)`$ (the AES field, also the
//! field of UOV) into $`\mathrm{GF}(2^{128})`$, all as in FAEST v2 (faest-rs `fields`).
//!
//! Bit `i` of the integer is the coefficient of $`x^i`$, and bytes are little endian:
//! $`\mathrm{ToField}(b) = \sum \mathrm{bit}_i(b) x^i`$ with bit `i` of byte `i / 8` at position
//! `i % 8`.
//!
//! Multiplication uses PMULL on AArch64 and PCLMULQDQ on x86-64 where the processor has them
//! (detected at run time, unless the target has them, as every Apple target has PMULL), and a
//! constant-time portable carry-less multiplication elsewhere, or everywhere with `--cfg
//! voleith_portable`. They are tested equal, and [`backend`] names the one that runs.

use core::{
    fmt,
    ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign},
};

/// The carry-less multiplication that this build runs on this processor: `"pmull"`,
/// `"pclmulqdq"` or `"portable"`.
pub fn backend() -> &'static str {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if fast::clmul64(1, 1).is_some() {
        return fast::NAME;
    }
    "portable"
}

#[cfg(target_arch = "x86_64")]
use pclmul as fast;
#[cfg(target_arch = "aarch64")]
use pmull as fast;

/// An element of $`\mathrm{GF}(2^{128})`$.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, zeroize::Zeroize)]
#[repr(transparent)]
pub struct Gf128(pub u128);

impl fmt::Debug for Gf128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Gf128({:#034x})", self.0)
    }
}

/// The reduction of $`x^{128}`$: $`x^7 + x^2 + x + 1`$.
const MODULUS_128: u128 = 0x87;

impl Gf128 {
    /// `0`.
    pub const ZERO: Self = Self(0);
    /// `1`.
    pub const ONE: Self = Self(1);
    /// The generator $`x`$.
    pub const X: Self = Self(2);

    /// The element of 16 little-endian bytes (`ToField`).
    #[inline(always)]
    pub const fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_le_bytes(bytes))
    }

    /// The element of the first 16 bytes of `bytes`.
    ///
    /// # Panics
    /// If `bytes` has fewer than 16 bytes.
    #[inline]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::from_le_bytes(bytes[..16].try_into().expect("16 bytes"))
    }

    /// The 16 little-endian bytes (`ToBits`).
    #[inline(always)]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    /// The bit `b` as `0` or `1`.
    #[inline(always)]
    pub const fn from_bit(b: u8) -> Self {
        Self((b & 1) as u128)
    }

    /// $`\mathit{self} \cdot x`$.
    #[inline(always)]
    pub const fn double(self) -> Self {
        let carry = 0u128.wrapping_sub(self.0 >> 127);
        Self((self.0 << 1) ^ (carry & MODULUS_128))
    }

    /// $`\mathit{self} \cdot \mathit{rhs}`$ with the portable carry-less multiplication.
    #[inline]
    pub fn mul_portable(self, rhs: Self) -> Self {
        let (lo, hi) = portable::clmul128(self.0, rhs.0);
        Self(reduce(lo, hi))
    }

    /// $`\mathit{self} \cdot \mathit{rhs}`$, multiplication without the dispatch (usable in
    /// `const` items).
    pub const fn mul_const(self, rhs: Self) -> Self {
        let mut a = self;
        let mut r = Self::ZERO;
        let mut i = 0;
        while i < 128 {
            if (rhs.0 >> i) & 1 == 1 {
                r = Self(r.0 ^ a.0);
            }
            a = a.double();
            i += 1;
        }
        r
    }

    /// $`\mathit{self}^2`$.
    #[inline(always)]
    pub fn square(self) -> Self {
        self * self
    }

    /// $`\mathit{self}^e`$.
    pub fn pow(self, mut e: u128) -> Self {
        let mut base = self;
        let mut r = Self::ONE;
        while e != 0 {
            if e & 1 == 1 {
                r *= base;
            }
            base = base.square();
            e >>= 1;
        }
        r
    }

    /// $`\mathit{self}^{-1} = \mathit{self}^{2^{128} - 2}`$, with $`0^{-1} = 0`$. Used for public
    /// setup values only.
    pub fn inv(self) -> Self {
        self.pow(u128::MAX - 1)
    }

    /// $`\sum_i v_i x^i`$ (FAEST's `sum_poly`): $`\lambda`$ field elements combined into one.
    pub fn sum_poly(v: &[Self]) -> Self {
        v.iter()
            .rev()
            .fold(Self::ZERO, |acc, &vi| acc.double() + vi)
    }

    /// The embedding of the $`\mathrm{GF}(2^8)`$ element `b` (FAEST's `ByteCombine` of its bits):
    /// $`\sum_i \mathrm{bit}_i(b) \beta^i`$, where $`\beta`$ = `ALPHA[0]` is a root of
    /// $`x^8 + x^4 + x^3 + x + 1`$.
    #[inline(always)]
    pub fn embed(b: u8) -> Self {
        EMBED[b as usize]
    }
}

impl Add for Gf128 {
    type Output = Self;
    #[inline(always)]
    #[allow(clippy::suspicious_arithmetic_impl)] // addition in characteristic 2
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl AddAssign for Gf128 {
    #[inline(always)]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Sub for Gf128 {
    type Output = Self;
    #[inline(always)]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl SubAssign for Gf128 {
    #[inline(always)]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Mul for Gf128 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let Some(product) = fast::mul(self.0, rhs.0) {
            return Self(product);
        }
        let (lo, hi) = portable::clmul128(self.0, rhs.0);
        Self(reduce(lo, hi))
    }
}

impl MulAssign for Gf128 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl core::iter::Sum for Gf128 {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |a, b| a + b)
    }
}

/// Reduces the 256-bit product $`\mathit{lo} + x^{128} \mathit{hi}`$:
/// $`x^{128} \equiv x^7 + x^2 + x + 1`$. The bits of `hi` shifted out of the 128 bits (`o`, at
/// most 7) are folded in again, which cannot overflow.
#[inline(always)]
const fn reduce(lo: u128, hi: u128) -> u128 {
    let o = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    let h = hi ^ o;
    lo ^ h ^ (h << 1) ^ (h << 2) ^ (h << 7)
}

/// The 256-bit carry-less product of two 128-bit polynomials, as `(lo, hi)`.
#[inline(always)]
pub(crate) fn clmul128(a: u128, b: u128) -> (u128, u128) {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if let Some(product) = fast::clmul128(a, b) {
        return product;
    }
    portable::clmul128(a, b)
}

/// Karatsuba over 64-bit halves:
/// $`a \cdot b = \mathit{lo} + x^{64} \mathit{mid} + x^{128} \mathit{hi}`$.
#[inline(always)]
fn karatsuba(clmul64: impl Fn(u64, u64) -> u128, a: u128, b: u128) -> (u128, u128) {
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let lo = clmul64(a0, b0);
    let hi = clmul64(a1, b1);
    let mid = clmul64(a0 ^ a1, b0 ^ b1) ^ lo ^ hi;
    (lo ^ (mid << 64), hi ^ (mid >> 64))
}

/// The products with PMULL on AArch64, the instruction of the target feature `aes`: used directly
/// where the target has it (every Apple target), and elsewhere where the processor has it
/// (detected at run time, as on Linux, whose AArch64 target does not assume it). Each product is
/// `None` without PMULL, or with `--cfg voleith_portable`.
#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod pmull {
    use core::arch::aarch64::{
        uint64x2_t, vdupq_n_u64, veorq_u64, vextq_u64, vgetq_lane_u64, vmull_p64,
        vreinterpretq_u64_p128,
    };

    /// The name of the backend ([`super::backend`]).
    pub(super) const NAME: &str = "pmull";

    /// Whether PMULL is available (std caches the detection).
    #[inline(always)]
    fn available() -> bool {
        !cfg!(voleith_portable)
            && (cfg!(target_feature = "aes") || std::arch::is_aarch64_feature_detected!("aes"))
    }

    /// The 128-bit carry-less product of two 64-bit polynomials.
    #[inline(always)]
    pub(super) fn clmul64(a: u64, b: u64) -> Option<u128> {
        // SAFETY: PMULL is available.
        available().then(|| unsafe { clmul64_tf(a, b) })
    }

    /// The 256-bit carry-less product of two 128-bit polynomials, as `(lo, hi)`.
    #[inline(always)]
    pub(super) fn clmul128(a: u128, b: u128) -> Option<(u128, u128)> {
        // SAFETY: PMULL is available.
        available().then(|| unsafe { clmul128_tf(a, b) })
    }

    /// $`a \cdot b`$ in $`\mathrm{GF}(2^{128})`$.
    #[inline(always)]
    pub(super) fn mul(a: u128, b: u128) -> Option<u128> {
        // SAFETY: PMULL is available.
        available().then(|| unsafe { mul_tf(a, b) })
    }

    /// `vmull_p64`: the 128-bit carry-less product of two 64-bit polynomials.
    #[inline]
    #[target_feature(enable = "aes")]
    fn clmul64_tf(a: u64, b: u64) -> u128 {
        vmull_p64(a, b)
    }

    /// Karatsuba over two halves.
    #[inline]
    #[target_feature(enable = "aes")]
    fn clmul128_tf(a: u128, b: u128) -> (u128, u128) {
        super::karatsuba(|x, y| clmul64_tf(x, y), a, b)
    }

    /// $`a \cdot b`$ in $`\mathrm{GF}(2^{128})`$ in vector registers: four PMULL for the schoolbook
    /// product (faster here than Karatsuba, whose cross term needs scalar XORs), two for the
    /// reduction by $`x^{128} \equiv \mathtt{0x87}`$ (fold the top 64 bits, then the next 64).
    #[inline]
    #[target_feature(enable = "aes")]
    fn mul_tf(a: u128, b: u128) -> u128 {
        let (a0, a1) = (a as u64, (a >> 64) as u64);
        let (b0, b1) = (b as u64, (b >> 64) as u64);
        let lo: uint64x2_t = vreinterpretq_u64_p128(vmull_p64(a0, b0));
        let hi: uint64x2_t = vreinterpretq_u64_p128(vmull_p64(a1, b1));
        let mid = veorq_u64(
            vreinterpretq_u64_p128(vmull_p64(a0, b1)),
            vreinterpretq_u64_p128(vmull_p64(a1, b0)),
        );
        let zero = vdupq_n_u64(0);
        // lo += mid · x⁶⁴, hi += mid / x⁶⁴
        let lo = veorq_u64(lo, vextq_u64::<1>(zero, mid));
        let hi = veorq_u64(hi, vextq_u64::<1>(mid, zero));
        // the 256-bit value is lo + x¹²⁸ (h0 + x⁶⁴ h1): fold h1 · x¹⁹² ≡ (h1 · 0x87) x⁶⁴
        let t = vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<1>(hi), 0x87));
        let lo = veorq_u64(lo, vextq_u64::<1>(zero, t));
        let h0 = vgetq_lane_u64::<0>(hi) ^ vgetq_lane_u64::<1>(t);
        // then h0 · x¹²⁸ ≡ h0 · 0x87
        let t = vreinterpretq_u64_p128(vmull_p64(h0, 0x87));
        let r = veorq_u64(lo, t);
        (vgetq_lane_u64::<0>(r) as u128) | ((vgetq_lane_u64::<1>(r) as u128) << 64)
    }
}

/// The products with PCLMULQDQ on x86-64, as those of `pmull`: the instruction multiplies two
/// 64-bit polynomials in registers, and the code around it has no branch on the data. Each
/// product is `None` where the processor lacks PCLMULQDQ, or with `--cfg voleith_portable`.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod pclmul {
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x};

    /// The name of the backend ([`super::backend`]).
    pub(super) const NAME: &str = "pclmulqdq";

    /// Whether PCLMULQDQ is available (std caches the detection).
    #[inline(always)]
    fn available() -> bool {
        !cfg!(voleith_portable)
            && (cfg!(target_feature = "pclmulqdq")
                || std::arch::is_x86_feature_detected!("pclmulqdq"))
    }

    /// The 128-bit carry-less product of two 64-bit polynomials.
    #[inline(always)]
    pub(super) fn clmul64(a: u64, b: u64) -> Option<u128> {
        // SAFETY: PCLMULQDQ is available.
        available().then(|| unsafe { clmul64_tf(a, b) })
    }

    /// The 256-bit carry-less product of two 128-bit polynomials, as `(lo, hi)`.
    #[inline(always)]
    pub(super) fn clmul128(a: u128, b: u128) -> Option<(u128, u128)> {
        // SAFETY: PCLMULQDQ is available.
        available().then(|| unsafe { clmul128_tf(a, b) })
    }

    /// $`a \cdot b`$ in $`\mathrm{GF}(2^{128})`$.
    #[inline(always)]
    pub(super) fn mul(a: u128, b: u128) -> Option<u128> {
        // SAFETY: PCLMULQDQ is available.
        available().then(|| unsafe { mul_tf(a, b) })
    }

    /// The 128-bit carry-less product of two 64-bit polynomials.
    #[inline]
    #[target_feature(enable = "pclmulqdq")]
    fn clmul64_tf(a: u64, b: u64) -> u128 {
        let r =
            _mm_clmulepi64_si128::<0x00>(_mm_set_epi64x(0, a as i64), _mm_set_epi64x(0, b as i64));
        // SAFETY: `__m128i` and `u128` have the same size, and every bit pattern is a valid `u128`
        // (the low lane is the low half, as x86-64 is little endian).
        unsafe { core::mem::transmute::<__m128i, u128>(r) }
    }

    /// Karatsuba over two halves.
    #[inline]
    #[target_feature(enable = "pclmulqdq")]
    fn clmul128_tf(a: u128, b: u128) -> (u128, u128) {
        super::karatsuba(|x, y| clmul64_tf(x, y), a, b)
    }

    /// $`a \cdot b`$ in $`\mathrm{GF}(2^{128})`$: four products for the schoolbook product, two
    /// for the reduction by $`x^{128} \equiv \mathtt{0x87}`$ (fold the top 64 bits, then the next
    /// 64), as `pmull::mul`.
    #[inline]
    #[target_feature(enable = "pclmulqdq")]
    fn mul_tf(a: u128, b: u128) -> u128 {
        let (a0, a1) = (a as u64, (a >> 64) as u64);
        let (b0, b1) = (b as u64, (b >> 64) as u64);
        let lo = clmul64_tf(a0, b0);
        let hi = clmul64_tf(a1, b1);
        let mid = clmul64_tf(a0, b1) ^ clmul64_tf(a1, b0);
        // lo += mid · x⁶⁴, hi += mid / x⁶⁴
        let lo = lo ^ (mid << 64);
        let hi = hi ^ (mid >> 64);
        // the 256-bit value is lo + x¹²⁸ (h0 + x⁶⁴ h1): fold h1 · x¹⁹² ≡ (h1 · 0x87) x⁶⁴
        let t = clmul64_tf((hi >> 64) as u64, 0x87);
        let lo = lo ^ (t << 64);
        let h0 = (hi as u64) ^ ((t >> 64) as u64);
        // then h0 · x¹²⁸ ≡ h0 · 0x87
        lo ^ clmul64_tf(h0, 0x87)
    }
}

/// The portable, constant-time carry-less multiplication: 32-bit products with "holes"
/// (BearSSL's `bmul32` method) in 64-bit integer multiplications, and Karatsuba above.
pub mod portable {
    /// The 64-bit carry-less product of two 32-bit polynomials. The bits of each operand are
    /// split into four classes modulo 4, at most 8 bits each, so a coefficient of a partial
    /// product is a sum of at most 8 terms, which fits in the 4 bits up to the next bit of its
    /// class.
    #[inline(always)]
    pub fn clmul32(x: u32, y: u32) -> u64 {
        const M: [u64; 4] = [
            0x1111_1111_1111_1111,
            0x2222_2222_2222_2222,
            0x4444_4444_4444_4444,
            0x8888_8888_8888_8888,
        ];
        let (x, y) = (x as u64, y as u64);
        let xs = [x & M[0], x & M[1], x & M[2], x & M[3]];
        let ys = [y & M[0], y & M[1], y & M[2], y & M[3]];
        let mut z = 0u64;
        for (k, mask) in M.iter().enumerate() {
            // the products whose classes add up to k modulo 4
            let mut acc = 0u64;
            for i in 0..4 {
                acc ^= xs[i].wrapping_mul(ys[(k + 4 - i) % 4]);
            }
            z |= acc & mask;
        }
        z
    }

    /// The 128-bit carry-less product of two 64-bit polynomials (Karatsuba over 32-bit halves).
    #[inline(always)]
    pub fn clmul64(a: u64, b: u64) -> u128 {
        let (a0, a1) = (a as u32, (a >> 32) as u32);
        let (b0, b1) = (b as u32, (b >> 32) as u32);
        let lo = clmul32(a0, b0) as u128;
        let hi = clmul32(a1, b1) as u128;
        let mid = clmul32(a0 ^ a1, b0 ^ b1) as u128 ^ lo ^ hi;
        lo ^ (mid << 32) ^ (hi << 64)
    }

    /// The 256-bit carry-less product of two 128-bit polynomials.
    #[inline(always)]
    pub fn clmul128(a: u128, b: u128) -> (u128, u128) {
        super::karatsuba(clmul64, a, b)
    }
}

/// An element of $`\mathrm{GF}(2^{64}) = \mathrm{GF}(2)[x]/(x^{64} + x^4 + x^3 + x + 1)`$, the
/// field of the second polynomial hash of VOLEHash.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct Gf64(pub u64);

impl Gf64 {
    /// The element of 8 little-endian bytes.
    #[inline(always)]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")))
    }
}

impl Add for Gf64 {
    type Output = Self;
    #[inline(always)]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl Mul for Gf64 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        let p = fast::clmul64(self.0, rhs.0).unwrap_or_else(|| portable::clmul64(self.0, rhs.0));
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        let p = portable::clmul64(self.0, rhs.0);
        // x⁶⁴ ≡ x⁴ + x³ + x + 1 (0x1b), and the shifted-out bits (at most 4) are folded in again
        let (lo, hi) = (p as u64, (p >> 64) as u64);
        let o = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
        let h = hi ^ o;
        Self(lo ^ h ^ (h << 1) ^ (h << 3) ^ (h << 4))
    }
}

/// $`\beta, \beta^2, \dots, \beta^7`$ for the root $`\beta`$ of $`x^8 + x^4 + x^3 + x + 1`$ in
/// $`\mathrm{GF}(2^{128})`$ that FAEST uses (faest-rs `ALPHA` of `GF128`).
pub const ALPHA: [Gf128; 7] = [
    Gf128(0x053d8555a9979a1ca13fe8ac5560ce0d),
    Gf128(0x4cf4b7439cbfbb84ec7759ca3488aee1),
    Gf128(0x35ad604f7d51d2c6bfcf02ae363946a8),
    Gf128(0x0dcb364640a222fe6b8330483c2e9849),
    Gf128(0x549810e11a88dea5252b49277b1b82b4),
    Gf128(0xd681a5686c0c1f75c72bf2ef2521ff22),
    Gf128(0x0950311a4fb78fe07a7a8e94e136f9bc),
];

/// The embedding of every element of $`\mathrm{GF}(2^8)`$.
static EMBED: [Gf128; 256] = {
    let mut t = [Gf128::ZERO; 256];
    let mut b = 0;
    while b < 256 {
        let mut v = b as u128 & 1;
        let mut i = 1;
        while i < 8 {
            if (b >> i) & 1 == 1 {
                v ^= ALPHA[i - 1].0;
            }
            i += 1;
        }
        t[b] = Gf128(v);
        b += 1;
    }
    t
};

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng, rngs::StdRng};

    use super::*;

    fn random(rng: &mut StdRng) -> Gf128 {
        Gf128(rng.r#gen())
    }

    /// Multiplication against shift-and-add, and the dispatched path against the portable one.
    #[test]
    fn multiplication_paths_agree() {
        let mut rng = StdRng::seed_from_u64(0x6766_3132);
        for _ in 0..2000 {
            let (a, b) = (random(&mut rng), random(&mut rng));
            let expected = a.mul_const(b);
            assert_eq!(a * b, expected);
            assert_eq!(a.mul_portable(b), expected);
            assert_eq!(b * a, expected);
        }
        // the edges of the reduction
        let top = Gf128(1 << 127);
        assert_eq!(top * Gf128::X, Gf128(0x87));
        assert_eq!(
            Gf128(u128::MAX) * Gf128(u128::MAX),
            Gf128(u128::MAX).mul_const(Gf128(u128::MAX))
        );
    }

    #[test]
    fn field_laws_on_samples() {
        let mut rng = StdRng::seed_from_u64(0x6c61_7773);
        for _ in 0..200 {
            let (a, b, c) = (random(&mut rng), random(&mut rng), random(&mut rng));
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!(a.double(), a * Gf128::X);
            if a != Gf128::ZERO {
                assert_eq!(a * a.inv(), Gf128::ONE);
            }
        }
        assert_eq!(Gf128::ZERO.inv(), Gf128::ZERO);
    }

    /// `β` is a root of the AES polynomial, `ALPHA` lists its powers, and the embedding is a
    /// ring homomorphism from GF(2⁸): it agrees with the multiplication of `uov`.
    #[test]
    fn the_embedding_is_a_field_homomorphism() {
        let beta = ALPHA[0];
        let b2 = beta * beta;
        let b4 = b2 * b2;
        let b8 = b4 * b4;
        assert_eq!(b8 + b4 + b4 * beta.inv() + beta + Gf128::ONE, Gf128::ZERO);
        let mut power = beta;
        for alpha in &ALPHA[1..] {
            power *= beta;
            assert_eq!(*alpha, power);
        }
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(
                    Gf128::embed(a) * Gf128::embed(b),
                    Gf128::embed(uov::field::mul(a, b))
                );
            }
            assert_eq!(Gf128::embed(a) + Gf128::embed(0x5a), Gf128::embed(a ^ 0x5a));
        }
    }

    #[test]
    fn gf64_multiplication() {
        let mut rng = StdRng::seed_from_u64(0x6766_3634);
        // shift-and-add reference
        let mul_ref = |a: u64, b: u64| {
            let mut r = 0u64;
            let mut a = a;
            for i in 0..64 {
                if (b >> i) & 1 == 1 {
                    r ^= a;
                }
                let carry = a >> 63;
                a = (a << 1) ^ (0u64.wrapping_sub(carry) & 0x1b);
            }
            r
        };
        for _ in 0..2000 {
            let (a, b): (u64, u64) = (rng.r#gen(), rng.r#gen());
            assert_eq!((Gf64(a) * Gf64(b)).0, mul_ref(a, b));
        }
    }

    #[test]
    fn sum_poly_is_horner() {
        let mut rng = StdRng::seed_from_u64(0x7375_6d70);
        let v: Vec<Gf128> = (0..128).map(|_| random(&mut rng)).collect();
        let mut expected = Gf128::ZERO;
        let mut power = Gf128::ONE;
        for vi in &v {
            expected += *vi * power;
            power = power.double();
        }
        assert_eq!(Gf128::sum_poly(&v), expected);
        // on bits it is the little-endian reading
        let bits: Vec<Gf128> = (0..128)
            .map(|i| Gf128::from_bit((0xa5u8 >> (i % 8)) & 1))
            .collect();
        assert_eq!(Gf128::sum_poly(&bits), Gf128::from_le_bytes([0xa5; 16]));
    }
}
