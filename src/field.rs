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
//! (detected at run time, unless the target has them, as every Apple target has PMULL), VPCLMULQDQ
//! for four products at once where the processor also has it, and a constant-time portable
//! carry-less multiplication elsewhere, or everywhere with `--cfg voleith_portable`. They are
//! tested equal, and [`backend`] names the one that runs.
//!
//! Where the instructions are detected at run time, code compiled without them reaches them
//! through a call, and the products of a statement's code, which is compiled without them, go one
//! call each. The products of voleith's own loops run inside one call instead, compiled with the
//! instructions: the four points of the prover per operation (`mul4`), a batch of `ZKHash`
//! (`zk_absorb`), a row of `VOLEHash` (`vole_hash`), and `LeafHash` of a leaf (`leaf_hash`) or of
//! all the leaves of an instance (`leaf_hashes`), each written once over the carry-less
//! multiplication of an instruction set (`Clmul`) and compiled for each.

use core::{
    fmt,
    hash::Hash,
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign},
};

use crate::{
    cs::{Eval, Kernel},
    sealed::Sealed,
};

/// The carry-less multiplication that this build runs on this processor: `"pmull"`,
/// `"pclmulqdq"`, `"vpclmulqdq"` (PCLMULQDQ, and VPCLMULQDQ for four products at once) or
/// `"portable"` ([`crate::backends`]). Hidden: not part of the API.
#[doc(hidden)]
pub fn backend() -> &'static str {
    Backend::detect().name()
}

/// The instructions that multiply, each with the token of its module that only the detection of
/// the instructions makes, so that the functions that run them are safe to call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    /// PMULL of AArch64.
    #[cfg(target_arch = "aarch64")]
    Pmull(arm::Token),
    /// PCLMULQDQ of x86-64.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Pclmul(x86::Token),
    /// PCLMULQDQ, and VPCLMULQDQ with AVX2 for four products at once.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vpclmul(x86::Token, x86::WideToken),
    /// The portable carry-less multiplication.
    Portable,
}

impl Backend {
    /// The backend of this processor. Run-time detection, which std caches, is skipped when the
    /// target has the instructions.
    #[inline(always)]
    pub(crate) fn detect() -> Self {
        #[cfg(target_arch = "aarch64")]
        if let Some(t) = arm::token() {
            return Self::Pmull(t);
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(t) = x86::token() {
            return match x86::wide_token() {
                Some(w) => Self::Vpclmul(t, w),
                None => Self::Pclmul(t),
            };
        }
        Self::Portable
    }

    fn name(self) -> &'static str {
        match self {
            #[cfg(target_arch = "aarch64")]
            Self::Pmull(_) => "pmull",
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Pclmul(_) => "pclmulqdq",
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Vpclmul(..) => "vpclmulqdq",
            Self::Portable => "portable",
        }
    }
}

/// The field $`\mathrm{GF}(2^\lambda)`$ of a [`Level`](crate::Level), in which a statement's
/// constraints are evaluated: what its code needs of the constants it adds and multiplies
/// ([`Eval::constant`], [`Eval::scale`]). Addition is XOR, and subtraction is addition. Sealed:
/// [`Gf128`] in this version.
pub trait Field:
    Sealed
    + Copy
    + fmt::Debug
    + Default
    + PartialEq
    + Eq
    + Hash
    + Send
    + Sync
    + 'static
    + Add<Output = Self>
    + AddAssign
    + Sub<Output = Self>
    + SubAssign
    + Mul<Output = Self>
    + MulAssign
    + Sum
{
    /// `0`.
    const ZERO: Self;
    /// `1`.
    const ONE: Self;

    /// The least significant bit of `b` as `0` or `1`.
    fn from_bit(b: u8) -> Self;

    /// The embedding of the $`\mathrm{GF}(2^8)`$ element `b`, the field of AES and of UOV
    /// ($`x^8 + x^4 + x^3 + x + 1`$), as FAEST embeds it: a field homomorphism, so that sums and
    /// products of bytes hold embedded.
    fn embed(b: u8) -> Self;

    /// $`\mathit{self}^2`$.
    fn square(self) -> Self;

    /// $`\mathit{self}^{-1}`$, with $`0^{-1} = 0`$. For public values: its time does not depend
    /// on the element, but it takes some hundred products.
    fn inv(self) -> Self;

    /// The images $`\beta, \beta^2, \dots, \beta^7`$ of the basis of $`\mathrm{GF}(2^8)`$.
    /// Hidden: not part of the API.
    #[doc(hidden)]
    const ALPHA: [Self; 7];

    /// The basis $`1, \beta, \dots, \beta^7`$ of the embedding of $`\mathrm{GF}(2^8)`$:
    /// [`Self::ONE`] and [`Self::ALPHA`]. Hidden: not part of the API.
    #[doc(hidden)]
    const BETA: [Self; 8] = [
        Self::ONE,
        Self::ALPHA[0],
        Self::ALPHA[1],
        Self::ALPHA[2],
        Self::ALPHA[3],
        Self::ALPHA[4],
        Self::ALPHA[5],
        Self::ALPHA[6],
    ];

    /// The vectors of elements that the process keeps for the next proof (`keep`). Hidden: not
    /// part of the API.
    #[doc(hidden)]
    fn kept() -> &'static crate::keep::Slots<Self>;

    /// The bytes of an element, $`\lambda / 8`$. Hidden: not part of the API.
    #[doc(hidden)]
    const BYTES: usize;

    /// The element of the first [`Self::BYTES`] bytes of `bytes`, little endian. Hidden: not part
    /// of the API.
    ///
    /// # Panics
    /// If `bytes` is shorter.
    #[doc(hidden)]
    fn from_le_slice(bytes: &[u8]) -> Self;

    /// Writes the [`Self::BYTES`] little-endian bytes into the first of `out`. Hidden: not part of
    /// the API.
    ///
    /// # Panics
    /// If `out` is shorter.
    #[doc(hidden)]
    fn write_le(self, out: &mut [u8]);

    /// The element whose low 64 bits are `x`, the rest zero: a polynomial of degree below 64.
    /// Hidden: not part of the API.
    #[doc(hidden)]
    fn from_u64(x: u64) -> Self;

    /// $`\sum_i v_i x^i`$ (FAEST's `sum_poly`): $`\lambda`$ elements combined into one. Hidden:
    /// not part of the API.
    #[doc(hidden)]
    fn sum_poly(v: &[Self]) -> Self;

    /// Runs `w` with the products of this field, their backend chosen once: that of
    /// `with_products` for $`\mathrm{GF}(2^{128})`$, whose passes are compiled with the
    /// instructions, and for the larger fields the same backends with their products of
    /// `field::large`, one at a time. Hidden: not part of the API.
    #[doc(hidden)]
    fn with_products<W: WithProducts<Self>>(w: W) -> W::Output;

    /// The element ANDed with `mask`, all ones or zero: kept or dropped without a branch. Hidden:
    /// not part of the API.
    #[doc(hidden)]
    fn masked(self, mask: u128) -> Self;

    /// A word that is zero exactly when the element is: its limbs ORed together, without a
    /// branch. Hidden: not part of the API.
    #[doc(hidden)]
    fn or_limbs(self) -> u128;

    /// `ZKHash`'s absorption ([`zk_absorb`] in $`\mathrm{GF}(2^{128})`$, its backend detected at
    /// each call), for the hashers that are not given products. Hidden: not part of the API.
    #[doc(hidden)]
    #[inline]
    fn zk_absorb(h: [Self; 2], xs: &[Self], pows: [&[Self]; 2]) -> [Self; 2] {
        Products::<Self>::zk_absorb(PlainProducts, h, xs, pows)
    }

    /// The four products $`a_i b_i`$: in one call of the batched kernels for
    /// $`\mathrm{GF}(2^{128})`$, one by one for the others. Hidden: not part of the API.
    #[doc(hidden)]
    #[inline(always)]
    fn mul4(a: &[Self; 4], b: &[Self; 4]) -> [Self; 4] {
        core::array::from_fn(|i| a[i] * b[i])
    }

    /// The vectors of values of one point over this field that the process keeps (`keep`).
    /// Hidden: not part of the API.
    #[doc(hidden)]
    fn val_kept() -> &'static crate::keep::Slots<crate::cs::Val<Self>>;

    /// The vectors of values of four points over this field that the process keeps (`keep`).
    /// Hidden: not part of the API.
    #[doc(hidden)]
    fn l4_kept() -> &'static crate::keep::Slots<crate::cs::Val<crate::cs::L4<Self>>>;
}

mod large;

pub use large::{Gf192, Gf256};
pub(crate) use large::{
    WIDE_VOLE_BATCH, WideVolePowers, leaf_hash192 as large_leaf_hash192,
    leaf_hash256 as large_leaf_hash256, vole_hash192 as large_vole_hash192,
    vole_hash256 as large_vole_hash256,
};

/// An element of $`\mathrm{GF}(2^{128})`$, the field of [`L128`](crate::L128). Bit `i` of the
/// integer is the coefficient of $`x^i`$.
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
    #[doc(hidden)]
    #[inline(always)]
    pub const fn double(self) -> Self {
        let carry = 0u128.wrapping_sub(self.0 >> 127);
        Self((self.0 << 1) ^ (carry & MODULUS_128))
    }

    /// $`\mathit{self} \cdot \mathit{rhs}`$ with the portable carry-less multiplication.
    #[doc(hidden)]
    #[inline]
    pub fn mul_portable(self, rhs: Self) -> Self {
        let (lo, hi) = portable::clmul128(self.0, rhs.0);
        Self(reduce(lo, hi))
    }

    /// $`\mathit{self} \cdot \mathit{rhs}`$, multiplication without the dispatch (usable in
    #[doc(hidden)]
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
    #[doc(hidden)]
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

impl Sealed for Gf128 {}

// SAFETY: `repr(transparent)` over `u128`.
#[allow(unsafe_code)]
unsafe impl crate::sealed::Plain for Gf128 {}

impl Field for Gf128 {
    const ZERO: Self = Self::ZERO;
    const ONE: Self = Self::ONE;
    const ALPHA: [Self; 7] = ALPHA;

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
        static KEPT: crate::keep::Slots<Gf128> = crate::keep::Slots::new();
        &KEPT
    }

    const BYTES: usize = 16;

    #[inline(always)]
    fn from_le_slice(bytes: &[u8]) -> Self {
        Self::from_slice(bytes)
    }

    #[inline(always)]
    fn write_le(self, out: &mut [u8]) {
        out[..16].copy_from_slice(&self.to_le_bytes());
    }

    #[inline(always)]
    fn from_u64(x: u64) -> Self {
        Self(u128::from(x))
    }

    #[inline]
    fn with_products<W: WithProducts<Self>>(w: W) -> W::Output {
        with_products(w)
    }

    #[inline]
    fn sum_poly(v: &[Self]) -> Self {
        Gf128::sum_poly(v)
    }

    #[inline(always)]
    fn masked(self, mask: u128) -> Self {
        Self(self.0 & mask)
    }

    #[inline(always)]
    fn or_limbs(self) -> u128 {
        self.0
    }

    #[inline]
    fn zk_absorb(h: [Self; 2], xs: &[Self], pows: [&[Self]; 2]) -> [Self; 2] {
        zk_absorb(h, xs, pows)
    }

    #[inline(always)]
    fn mul4(a: &[Self; 4], b: &[Self; 4]) -> [Self; 4] {
        mul4(a, b)
    }

    fn val_kept() -> &'static crate::keep::Slots<crate::cs::Val<Self>> {
        static KEPT: crate::keep::Slots<crate::cs::Val<Gf128>> = crate::keep::Slots::new();
        &KEPT
    }

    fn l4_kept() -> &'static crate::keep::Slots<crate::cs::Val<crate::cs::L4<Self>>> {
        static KEPT: crate::keep::Slots<crate::cs::Val<crate::cs::L4<Gf128>>> =
            crate::keep::Slots::new();
        &KEPT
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
        Self(mul(self.0, rhs.0))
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

/// Reduces the 128-bit product `p` in $`\mathrm{GF}(2^{64})`$: $`x^{64} \equiv x^4 + x^3 + x + 1`$
/// (`0x1b`), the shifted-out bits (at most 4) folded in again.
#[inline(always)]
const fn reduce64(p: u128) -> u64 {
    let (lo, hi) = (p as u64, (p >> 64) as u64);
    let o = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
    let h = hi ^ o;
    lo ^ h ^ (h << 1) ^ (h << 3) ^ (h << 4)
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

/// The carry-less multiplication of an instruction set, on elements of $`\mathrm{GF}(2^{128})`$
/// in its registers (`V`). The kernels below are written once over it and compiled for each
/// instruction set inside a function that enables it, into which everything here is inlined. The
/// methods of an instruction set's implementation run its instructions without checking for them:
/// they are called from those functions only.
trait Clmul {
    /// An element in registers.
    type V: Copy;
    /// The element `x` in registers.
    fn load(x: u128) -> Self::V;
    /// The element of `v`.
    fn store(v: Self::V) -> u128;
    /// $`a + b`$.
    fn xor(a: Self::V, b: Self::V) -> Self::V;
    /// The 256-bit carry-less product, as $`(\mathit{lo}, \mathit{hi})`$.
    fn clmul(a: Self::V, b: Self::V) -> (Self::V, Self::V);
    /// $`\mathit{lo} + x^{128} \mathit{hi}`$ reduced.
    fn reduce(lo: Self::V, hi: Self::V) -> Self::V;
    /// The 128-bit carry-less product of two 64-bit polynomials: for the products of
    /// $`\mathrm{GF}(2^{64})`$ and the single product of x86-64, so unused on the targets whose
    /// only implementation is the portable one.
    #[cfg_attr(
        not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )),
        allow(dead_code)
    )]
    fn clmul64(a: u64, b: u64) -> u128;
    /// The carry-less products of the low halves and of the high halves of `a` and `b`, added: two
    /// 64-bit products in the registers of the elements.
    fn clmul_halves(a: Self::V, b: Self::V) -> Self::V;
}

/// The carry-less products of one 64-bit half of each operand and the moves of a half within a
/// register, from which the products of $`\mathrm{GF}(2^{192})`$ and $`\mathrm{GF}(2^{256})`$ are
/// made in vector registers (`field::large::mul192_v`): PMULL and PCLMULQDQ. The portable product
/// keeps its kernels over the limbs, which take fewer 64-bit products.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
))]
trait WideClmul: Clmul {
    /// Karatsuba's products rather than the schoolbook's: 6 rather than 9 at 192 bits and 9 rather
    /// than 16 at 256, for more additions and moves. PCLMULQDQ takes them, which an AMD EPYC (Zen 3)
    /// runs one per two cycles, and PMULL the schoolbook's, which an Apple M4 runs faster: in a
    /// loop of four independent products at a time, 6.8 against 8.5 ns a product at 192 bits and
    /// 10.0 against 13.2 at 256 on the EPYC, 2.1 against 1.8 and 2.9 against 2.4 on the M4
    /// (2026-12-14).
    const KARATSUBA: bool;
    /// `x` in both halves.
    fn splat(x: u64) -> Self::V;
    /// The carry-less product of the low halves of `a` and `b`.
    fn ll(a: Self::V, b: Self::V) -> Self::V;
    /// Of the high halves.
    fn hh(a: Self::V, b: Self::V) -> Self::V;
    /// Of the high half of `a` and the low half of `b`.
    fn hl(a: Self::V, b: Self::V) -> Self::V;
    /// Of the low half of `a` and the high half of `b`.
    fn lh(a: Self::V, b: Self::V) -> Self::V;
    /// The low half of `v` moved up, zero below: $`v \cdot x^{64}`$ modulo $`x^{128}`$.
    fn up(v: Self::V) -> Self::V;
    /// The high half of `v` moved down, zero above: $`v`$ divided by $`x^{64}`$.
    fn down(v: Self::V) -> Self::V;
}

/// The portable carry-less multiplication ([`portable`]).
struct Portable;

impl Clmul for Portable {
    type V = u128;
    #[inline(always)]
    fn load(x: u128) -> u128 {
        x
    }
    #[inline(always)]
    fn store(v: u128) -> u128 {
        v
    }
    #[inline(always)]
    fn xor(a: u128, b: u128) -> u128 {
        a ^ b
    }
    #[inline(always)]
    fn clmul(a: u128, b: u128) -> (u128, u128) {
        portable::clmul128(a, b)
    }
    #[inline(always)]
    fn reduce(lo: u128, hi: u128) -> u128 {
        reduce(lo, hi)
    }
    #[inline(always)]
    fn clmul64(a: u64, b: u64) -> u128 {
        portable::clmul64(a, b)
    }
    #[inline(always)]
    fn clmul_halves(a: u128, b: u128) -> u128 {
        portable::clmul64(a as u64, b as u64)
            ^ portable::clmul64((a >> 64) as u64, (b >> 64) as u64)
    }
}

/// $`a \cdot b`$.
#[inline(always)]
fn mul_k<C: Clmul>(a: u128, b: u128) -> u128 {
    let (lo, hi) = C::clmul(C::load(a), C::load(b));
    C::store(C::reduce(lo, hi))
}

/// $`a \cdot b`$ with the halves of the operands in the general registers, each 64-bit product
/// moving its operands into vector registers and back: four for the schoolbook product, two for
/// the reduction by $`x^{128} \equiv \mathtt{0x87}`$ (the top 64 bits folded, then the next 64).
/// The single product on x86-64, which code compiled without the instructions calls, ran faster
/// this way than with its operands kept in vector registers as in the kernels ([`mul_k`]): the
/// plain check of a statement of degree 16 on an AMD EPYC (Zen 3), 1.17 against 1.24 ms, nine
/// alternated runs, and only a chain of dependent products gained.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(always)]
fn mul_halves_k<C: Clmul>(a: u128, b: u128) -> u128 {
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let lo = C::clmul64(a0, b0);
    let hi = C::clmul64(a1, b1);
    let mid = C::clmul64(a0, b1) ^ C::clmul64(a1, b0);
    // lo += mid · x⁶⁴, hi += mid / x⁶⁴
    let lo = lo ^ (mid << 64);
    let hi = hi ^ (mid >> 64);
    // the 256-bit value is lo + x¹²⁸ (h0 + x⁶⁴ h1): fold h1 · x¹⁹² ≡ (h1 · 0x87) x⁶⁴
    let t = C::clmul64((hi >> 64) as u64, 0x87);
    let lo = lo ^ (t << 64);
    let h0 = (hi as u64) ^ ((t >> 64) as u64);
    // then h0 · x¹²⁸ ≡ h0 · 0x87
    lo ^ C::clmul64(h0, 0x87)
}

/// Four independent products, which the processor overlaps.
#[inline(always)]
fn mul4_k<C: Clmul>(a: &[u128; 4], b: &[u128; 4]) -> [u128; 4] {
    let mut out = [0u128; 4];
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        *o = mul_k::<C>(x, y);
    }
    out
}

/// [`zk_absorb`]: each sum of products accumulated unreduced and reduced once.
#[inline(always)]
fn zk_absorb_k<C: Clmul>(h: [Gf128; 2], xs: &[Gf128], pows: [&[Gf128]; 2]) -> [Gf128; 2] {
    let r = xs.len();
    let mut out = [Gf128::ZERO; 2];
    for ((o, hk), p) in out.iter_mut().zip(h).zip(pows) {
        // h·p[r] + Σ_j x_j·p[r - 1 - j]
        let (mut lo, mut hi) = C::clmul(C::load(hk.0), C::load(p[r].0));
        for (x, pw) in xs.iter().zip(p[..r].iter().rev()) {
            let (l, h) = C::clmul(C::load(x.0), C::load(pw.0));
            lo = C::xor(lo, l);
            hi = C::xor(hi, h);
        }
        *o = Gf128(C::store(C::reduce(lo, hi)));
    }
    out
}

/// The blocks of 16 bytes that `VOLEHash` absorbs at once ([`vole_hash`]).
const VOLE_BATCH: usize = 8;

/// The blocks that `VOLEHash` absorbs at once with VPCLMULQDQ (`x86::vole_hash_wide`).
const VOLE_BATCH_WIDE: usize = 16;

/// Whether `VOLEHash` with VPCLMULQDQ makes a block's product by its power of $`s`$ by
/// Karatsuba's three carry-less products of 64 bits rather than the schoolbook's four.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const VOLE_KARATSUBA: bool = true;

/// The powers of the keys $`s`$ and $`t`$ of `VOLEHash` that its batches multiply by, made once
/// per hash function (`uhash::VoleHasher`).
#[derive(Clone, Debug)]
pub(crate) struct VolePowers {
    /// $`s^{B-1-j}`$ for block $`j`$ of a batch of $`B`$ blocks.
    s: [u128; VOLE_BATCH],
    /// $`s^B`$, by which a batch multiplies the hash so far.
    s_batch: u128,
    /// $`t^{2B-1-2j}`$ in the low and $`t^{2B-2-2j}`$ in the high 64 bits, for the two words of
    /// block $`j`$.
    t: [u128; VOLE_BATCH],
    /// $`t^{2B}`$.
    t_batch: u64,
    /// The same for the batches of [`VOLE_BATCH_WIDE`] blocks of VPCLMULQDQ.
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    wide: WidePowers,
}

/// [`VolePowers`] for batches of [`VOLE_BATCH_WIDE`] blocks, with the sums of the halves of the
/// powers of $`s`$ for Karatsuba's middle product.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(all(target_arch = "x86_64", target_feature = "sse2")),
    allow(dead_code)
)]
struct WidePowers {
    s: [u128; VOLE_BATCH_WIDE],
    /// The low and the high half of each power of `s` added, in the low half.
    s_sums: [u128; VOLE_BATCH_WIDE],
    s_batch: u128,
    t: [u128; VOLE_BATCH_WIDE],
    t_batch: u64,
}

impl VolePowers {
    /// The powers of `s` and `t`.
    pub(crate) fn new(s: Gf128, t: Gf64) -> Self {
        let mut sp = [Gf128::ONE; VOLE_BATCH_WIDE + 1];
        let mut tp = [Gf64(1); 2 * VOLE_BATCH_WIDE + 1];
        for k in 1..sp.len() {
            sp[k] = sp[k - 1] * s;
        }
        for k in 1..tp.len() {
            tp[k] = tp[k - 1] * t;
        }
        let pair = |hi_exp: usize| tp[hi_exp].0 as u128 | (tp[hi_exp - 1].0 as u128) << 64;
        let b = VOLE_BATCH;
        let wb = VOLE_BATCH_WIDE;
        let s_wide: [u128; VOLE_BATCH_WIDE] = core::array::from_fn(|j| sp[wb - 1 - j].0);
        Self {
            s: core::array::from_fn(|j| sp[b - 1 - j].0),
            s_batch: sp[b].0,
            t: core::array::from_fn(|j| pair(2 * b - 1 - 2 * j)),
            t_batch: tp[2 * b].0,
            wide: WidePowers {
                s: s_wide,
                s_sums: s_wide.map(|x| (x ^ (x >> 64)) & u128::from(u64::MAX)),
                s_batch: sp[wb].0,
                t: core::array::from_fn(|j| pair(2 * wb - 1 - 2 * j)),
                t_batch: tp[2 * wb].0,
            },
        }
    }
}

/// [`vole_hash`]: both chains by Horner's rule over batches of $`B`$ blocks,
/// $`h \leftarrow h \cdot s^B + \sum_j x_j s^{B-1-j}`$ and the same with $`t`$ over the words,
/// each sum of products accumulated unreduced and reduced once per batch. A block's products do
/// not wait for the previous block's, as they did with one block per step, which the latency of
/// the products bound. The first batch takes the $`n \bmod B`$ blocks left over (or $`B`$) in its
/// last places, as if the input began with zero blocks, which change neither hash.
#[inline(always)]
fn vole_hash_k<C: Clmul>(p: &VolePowers, x0: &[u8]) -> (u128, u64) {
    let (blocks, rem) = x0.as_chunks::<16>();
    let n = blocks.len() + usize::from(!rem.is_empty());
    if n == 0 {
        return (0, 0);
    }
    let first = n - VOLE_BATCH * ((n - 1) / VOLE_BATCH);
    // the last batch from a copy that holds the zero-padded block, so that each batch reads whole
    // blocks
    let last = if n > first { VOLE_BATCH } else { first };
    let last_start = n - last;
    let mut tail = [[0u8; 16]; VOLE_BATCH];
    for (k, t) in tail[..last].iter_mut().enumerate() {
        match blocks.get(last_start + k) {
            Some(b) => *t = *b,
            None => t[..rem.len()].copy_from_slice(rem),
        }
    }
    let mut h = (C::load(0), 0u64);
    let mut i = 0;
    let mut at = VOLE_BATCH - first;
    while i < last_start {
        let len = VOLE_BATCH - at;
        vole_hash_batch::<C>(&mut h, p, &blocks[i..i + len], at);
        i += len;
        at = 0;
    }
    vole_hash_batch::<C>(&mut h, p, &tail[..last], VOLE_BATCH - last);
    (C::store(h.0), h.1)
}

/// One batch of [`vole_hash_k`]: `blocks` in the places from `at` of a batch. A function rather
/// than a closure: a closure is compiled without the instructions of the function around it, and
/// if it stayed a call, each of its products would be one too.
#[inline(always)]
fn vole_hash_batch<C: Clmul>(h: &mut (C::V, u64), p: &VolePowers, blocks: &[[u8; 16]], at: usize) {
    let (mut lo, mut hi) = C::clmul(h.0, C::load(p.s_batch));
    let mut w = C::clmul_halves(C::load(h.1 as u128), C::load(p.t_batch as u128));
    for ((block, &s), &t) in blocks.iter().zip(&p.s[at..]).zip(&p.t[at..]) {
        let x = C::load(u128::from_le_bytes(*block));
        let (l, hh) = C::clmul(x, C::load(s));
        lo = C::xor(lo, l);
        hi = C::xor(hi, hh);
        // the block's words times their powers of t, as the halves of x and of t's pair
        w = C::xor(w, C::clmul_halves(x, C::load(t)));
    }
    h.0 = C::reduce(lo, hi);
    h.1 = reduce64(C::store(w));
}

/// `LeafHash` of one leaf, for the key $`u`$ in registers: $`u \cdot x_0`$ added to `com`. The body
/// of both [`leaf_hash`] and [`leaf_hashes`].
#[inline(always)]
fn leaf_k<C: Clmul>(u: &[C::V; 3], x0: &[u8; 16], com: &mut [u8; 48]) {
    let x = C::load(u128::from_le_bytes(*x0));
    // the 512-bit product u · x0, in the limbs l0, h0 + l1, h1 + l2 and h2
    let (l0, h0) = C::clmul(u[0], x);
    let (l1, h1) = C::clmul(u[1], x);
    let (l2, h2) = C::clmul(u[2], x);
    // x³⁸⁴ ≡ x¹² + x³ + x² + 1: the top limb reduced into the two lowest, without overflow
    // (top · (x¹² + x³ + x² + 1) has degree below 140)
    let top = C::store(h2);
    let r_lo = top ^ (top << 2) ^ (top << 3) ^ (top << 12);
    let r_hi = (top >> 126) ^ (top >> 125) ^ (top >> 116);
    let p = [
        C::store(l0) ^ r_lo,
        C::store(C::xor(h0, l1)) ^ r_hi,
        C::store(C::xor(h1, l2)),
    ];
    for (limb, pi) in com.as_chunks_mut::<16>().0.iter_mut().zip(p) {
        *limb = (u128::from_le_bytes(*limb) ^ pi).to_le_bytes();
    }
}

/// [`leaf_hash`].
#[inline(always)]
fn leaf_hash_k<C: Clmul>(u: &[u128; 3], x: &[u8; 64]) -> [u8; 48] {
    let (x0, x1) = x.split_first_chunk::<16>().expect("64 bytes");
    let mut com: [u8; 48] = x1.try_into().expect("48 bytes");
    leaf_k::<C>(&u.map(C::load), x0, &mut com);
    com
}

/// [`leaf_hashes`].
#[inline(always)]
fn leaf_hashes_k<C: Clmul>(u: &[u128; 3], x0s: &[[u8; 16]], coms: &mut [[u8; 48]]) {
    let u = u.map(C::load);
    for (x0, com) in x0s.iter().zip(coms) {
        leaf_k::<C>(&u, x0, com);
    }
}

/// $`a \cdot b`$ in $`\mathrm{GF}(2^{128})`$, one call where the instructions are detected at run
/// time.
#[inline(always)]
fn mul(a: u128, b: u128) -> u128 {
    #[cfg(target_arch = "aarch64")]
    if let Some(t) = arm::token() {
        return arm::mul(t, a, b);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        return x86::mul(t, a, b);
    }
    portable_fallback(|| mul_k::<Portable>(a, b))
}

/// `f`, the portable product that a product falls back to without the instructions, out of line.
/// Inlined, it made every product in the code a copy of it, beside the call of the instructions
/// where they are detected at run time: on four cores of an AMD EPYC, CI's build of the tests took
/// 1,044 s against 349 s out of line, and without default features, where it is the only product,
/// 979 s against 249 s. Out of line, proofs with the portable products took 0.99 to 1.01
/// times as long (x86-64, `--cfg voleith_portable`, three rounds alternated). The passes over the
/// constraints inline the portable products of their backend as before. Inlined still with
/// `--cfg voleith_portable`, the build in which CI's assembly checker reads the portable products:
/// after a call the loop of `VOLEHash` over GF(2^256) reloads its pointers from the stack, which
/// the checker takes for secrets (29 findings, as `voleith_probe_zk_absorb` has with the portable
/// products). Memcheck checks the call on 32-bit x86, where it is the only product.
#[cfg_attr(voleith_portable, inline(always))]
#[cfg_attr(not(voleith_portable), inline(never))]
pub(crate) fn portable_fallback<T>(f: impl FnOnce() -> T) -> T {
    f()
}

/// Whether the target has the instructions of the products, so that a product inlines where it
/// is used (every Apple target has PMULL).
const COMPILED_IN: bool = !cfg!(voleith_portable)
    && cfg!(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(target_arch = "x86_64", target_feature = "pclmulqdq")
    ));

/// Four products $`a_i b_i`$: the operations of the prover at four points (`cs::L4`). Where the
/// instructions are detected at run time, in one call, two at a time with VPCLMULQDQ where the
/// processor has it. Where the target has them, as four products that inline, which ran faster
/// than the call of one function that does the four (the prover's pass on the Apple M4, 590
/// against 630 µs).
#[inline(always)]
pub(crate) fn mul4(a: &[Gf128; 4], b: &[Gf128; 4]) -> [Gf128; 4] {
    if COMPILED_IN {
        return core::array::from_fn(|i| a[i] * b[i]);
    }
    mul4_batched(a, b)
}

/// [`mul4`] in one call even where the target has the instructions. Public for the assembly
/// checker (`examples/asmcheck_probes.rs`), which reads it built with them, VPCLMULQDQ among them
/// on x86-64.
#[doc(hidden)]
#[inline(always)]
pub fn mul4_batched(a: &[Gf128; 4], b: &[Gf128; 4]) -> [Gf128; 4] {
    let (a, b) = (a.map(|x| x.0), b.map(|x| x.0));
    let p = match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Pmull(t) => arm::mul4(t, &a, &b),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Pclmul(t) => x86::mul4(t, &a, &b),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Vpclmul(t, w) => x86::mul4_wide(t, w, &a, &b),
        Backend::Portable => portable_fallback(|| mul4_k::<Portable>(&a, &b)),
    };
    p.map(Gf128)
}

/// The products of one backend, chosen once per proof by [`with_products`], so that the products
/// of a statement's constraints and the absorptions of `ZKHash` go to it without a detection each.
/// Each implementation holds the token that shows the processor has its instructions.
///
/// Over the field `F`, $`\mathrm{GF}(2^{128})`$ by default. The other fields have one
/// implementation, [`PlainProducts`]. Hidden: not part of the API.
#[doc(hidden)]
pub trait Products<F: Field = Gf128>: Copy + Send + Sync {
    /// $`a \cdot b`$.
    fn mul(self, a: F, b: F) -> F;
    /// The four products $`a_i b_i`$ ([`mul4`]).
    fn mul4(self, a: &[F; 4], b: &[F; 4]) -> [F; 4];
    /// The four products $`a_i c`$. Where the products inline, four of them on the scalar, so
    /// that no array of four copies of `c` is made in memory (which LLVM made with a call of
    /// `memset_pattern16` on macOS).
    #[inline(always)]
    fn scale4(self, a: &[F; 4], c: F) -> [F; 4] {
        if COMPILED_IN {
            return [
                self.mul(a[0], c),
                self.mul(a[1], c),
                self.mul(a[2], c),
                self.mul(a[3], c),
            ];
        }
        self.mul4(a, &[c; 4])
    }
    /// `ZKHash`'s absorption ([`zk_absorb`]).
    fn zk_absorb(self, h: [F; 2], xs: &[F], pows: [&[F]; 2]) -> [F; 2];
    /// Runs `k` with `e` compiled with this backend's instructions where they are detected at run
    /// time, so that the products of `k` inline (`cs::Eval::run_kernel`). A plain call where the
    /// target has them, and for the portable products.
    fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output;
}

/// The products of any field through its own multiplication, which detects the instructions at
/// each call: a reference for the tests and the probes. The proofs of $`\mathrm{GF}(2^{192})`$
/// and $`\mathrm{GF}(2^{256})`$ run with the backends of `Gf128` ([`Field::with_products`]).
/// Hidden: not part of the API.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct PlainProducts;

/// `ZKHash`'s absorption with the products `p`, one product at a time: for the larger fields,
/// which have no batched kernel. For each key $`s`$, $`h \cdot s^r + \sum_j x_j s^{r-1-j}`$ for
/// the $`r`$ inputs `xs`, from the powers of $`s`$ in `pows`. The keys apart and without an index,
/// so that the slices stay in registers where it inlines, for the assembly checker
/// (`examples/asmcheck_probes.rs`).
#[inline(always)]
fn zk_absorb_plain<F: Field, P: Products<F>>(p: P, h: [F; 2], xs: &[F], pows: [&[F]; 2]) -> [F; 2] {
    let [h0, h1] = h;
    let [s, t] = pows;
    [absorb_plain(p, h0, xs, s), absorb_plain(p, h1, xs, t)]
}

/// One key's part of [`zk_absorb_plain`]: `h` times `pw[r]` plus the inputs times
/// `pw[r - 1]` down to `pw[0]`. `pw` holds at least $`r + 1`$ powers, and without a panic path a
/// shorter one counts as zeros past its end.
#[inline(always)]
fn absorb_plain<F: Field, P: Products<F>>(p: P, h: F, xs: &[F], pw: &[F]) -> F {
    let r = xs.len();
    debug_assert!(pw.len() > r);
    let (low, high) = pw.split_at(r.min(pw.len()));
    let top = high.first().copied().unwrap_or(F::ZERO);
    xs.iter()
        .zip(low.iter().rev())
        .fold(p.mul(h, top), |acc, (&x, &w)| acc + p.mul(x, w))
}

/// The products of the larger fields with the backends of `Gf128`: the same tokens, the products
/// of the kernels of `field::large` on the backend's instructions, and the passes of `prove` and
/// `verify` compiled with them (`run_kernel`), so that the products inline there as those of
/// $`\mathrm{GF}(2^{128})`$ do. Four products in one call of a kernel that makes them in step
/// (`field::large::mul4_v`), where the portable products make them one after another.
macro_rules! large_products {
    ($field:ident, $portable:expr $(, $backend:ident => $mul:expr, $mul4:expr, $absorb:expr)* $(,)?) => {
        impl Products<$field> for PortableProducts {
            #[inline(always)]
            fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
                k.run(e)
            }
            #[inline(always)]
            fn mul(self, a: $field, b: $field) -> $field {
                $portable(a, b)
            }
            #[inline(always)]
            fn mul4(self, a: &[$field; 4], b: &[$field; 4]) -> [$field; 4] {
                core::array::from_fn(|i| self.mul(a[i], b[i]))
            }
            #[inline(always)]
            fn zk_absorb(self, h: [$field; 2], xs: &[$field], pows: [&[$field]; 2]) -> [$field; 2] {
                zk_absorb_plain(self, h, xs, pows)
            }
        }
        $(
            impl Products<$field> for $backend {
                #[inline(always)]
                fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
                    <Self as Products<Gf128>>::run_kernel(self, k, e)
                }
                #[inline(always)]
                fn mul(self, a: $field, b: $field) -> $field {
                    $mul(self, a, b)
                }
                #[inline(always)]
                fn mul4(self, a: &[$field; 4], b: &[$field; 4]) -> [$field; 4] {
                    $mul4(self, &a.map(|x| x.0), &b.map(|x| x.0)).map($field)
                }
                #[inline(always)]
                fn zk_absorb(
                    self,
                    h: [$field; 2],
                    xs: &[$field],
                    pows: [&[$field]; 2],
                ) -> [$field; 2] {
                    $absorb(self, h, xs, pows)
                }
            }
        )*
    };
}

#[cfg(target_arch = "aarch64")]
large_products!(
    Gf192,
    |a: Gf192, b: Gf192| a.mul_portable(b),
    PmullProducts => |p: PmullProducts, a: Gf192, b: Gf192| Gf192(arm::mul192(p.0, &a.0, &b.0)),
        |p: PmullProducts, a, b| arm::mul4_192(p.0, a, b),
        |p: PmullProducts, h, xs, pows| arm::zk_absorb192(p.0, h, xs, pows),
);
#[cfg(target_arch = "aarch64")]
large_products!(
    Gf256,
    |a: Gf256, b: Gf256| a.mul_portable(b),
    PmullProducts => |p: PmullProducts, a: Gf256, b: Gf256| Gf256(arm::mul256(p.0, &a.0, &b.0)),
        |p: PmullProducts, a, b| arm::mul4_256(p.0, a, b),
        |p: PmullProducts, h, xs, pows| arm::zk_absorb256(p.0, h, xs, pows),
);
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
large_products!(
    Gf192,
    |a: Gf192, b: Gf192| a.mul_portable(b),
    PclmulProducts => |p: PclmulProducts, a: Gf192, b: Gf192| Gf192(x86::mul192(p.0, &a.0, &b.0)),
        |p: PclmulProducts, a, b| x86::mul4_192(p.0, a, b),
        |p: PclmulProducts, h, xs, pows| x86::zk_absorb192(p.0, h, xs, pows),
    VpclmulProducts => |p: VpclmulProducts, a: Gf192, b: Gf192| Gf192(x86::mul192(p.0, &a.0, &b.0)),
        |p: VpclmulProducts, a, b| x86::mul4_192(p.0, a, b),
        |p: VpclmulProducts, h, xs, pows| x86::zk_absorb192(p.0, h, xs, pows),
);
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
large_products!(
    Gf256,
    |a: Gf256, b: Gf256| a.mul_portable(b),
    PclmulProducts => |p: PclmulProducts, a: Gf256, b: Gf256| Gf256(x86::mul256(p.0, &a.0, &b.0)),
        |p: PclmulProducts, a, b| x86::mul4_256(p.0, a, b),
        |p: PclmulProducts, h, xs, pows| x86::zk_absorb256(p.0, h, xs, pows),
    VpclmulProducts => |p: VpclmulProducts, a: Gf256, b: Gf256| Gf256(x86::mul256(p.0, &a.0, &b.0)),
        |p: VpclmulProducts, a, b| x86::mul4_256(p.0, a, b),
        |p: VpclmulProducts, h, xs, pows| x86::zk_absorb256(p.0, h, xs, pows),
);
#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
)))]
large_products!(Gf192, |a: Gf192, b: Gf192| a.mul_portable(b));
#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "sse2")
)))]
large_products!(Gf256, |a: Gf256, b: Gf256| a.mul_portable(b));

/// [`WithProducts::run`] for a larger field with the backend of this processor, chosen once.
macro_rules! large_with_products {
    ($field:ident) => {
        impl $field {
            /// `w` with the products of this processor (`Field::with_products`).
            #[inline]
            pub(crate) fn with_backend<W: WithProducts<$field>>(w: W) -> W::Output {
                match Backend::detect() {
                    #[cfg(target_arch = "aarch64")]
                    Backend::Pmull(t) => w.run(PmullProducts(t)),
                    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                    Backend::Pclmul(t) => w.run(PclmulProducts(t)),
                    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                    Backend::Vpclmul(t, wide) => w.run(VpclmulProducts(t, wide)),
                    Backend::Portable => w.run(PortableProducts),
                }
            }
        }
    };
}

large_with_products!(Gf192);
large_with_products!(Gf256);

impl<F: Field> Products<F> for PlainProducts {
    #[inline(always)]
    fn mul(self, a: F, b: F) -> F {
        a * b
    }
    #[inline(always)]
    fn mul4(self, a: &[F; 4], b: &[F; 4]) -> [F; 4] {
        core::array::from_fn(|i| a[i] * b[i])
    }
    #[inline(always)]
    fn scale4(self, a: &[F; 4], c: F) -> [F; 4] {
        a.map(|x| x * c)
    }
    fn zk_absorb(self, h: [F; 2], xs: &[F], pows: [&[F]; 2]) -> [F; 2] {
        let r = xs.len();
        core::array::from_fn(|k| {
            let p = pows[k];
            xs.iter()
                .zip(p[..r].iter().rev())
                .fold(h[k] * p[r], |acc, (&x, &pw)| acc + x * pw)
        })
    }
    #[inline(always)]
    fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
        k.run(e)
    }
}

/// The portable carry-less multiplication.
#[derive(Clone, Copy)]
pub(crate) struct PortableProducts;

impl Products for PortableProducts {
    #[inline(always)]
    fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
        k.run(e)
    }
    #[inline(always)]
    fn mul(self, a: Gf128, b: Gf128) -> Gf128 {
        Gf128(mul_k::<Portable>(a.0, b.0))
    }
    #[inline(always)]
    fn mul4(self, a: &[Gf128; 4], b: &[Gf128; 4]) -> [Gf128; 4] {
        mul4_k::<Portable>(&a.map(|x| x.0), &b.map(|x| x.0)).map(Gf128)
    }
    #[inline(always)]
    fn zk_absorb(self, h: [Gf128; 2], xs: &[Gf128], pows: [&[Gf128]; 2]) -> [Gf128; 2] {
        zk_absorb_k::<Portable>(h, xs, pows)
    }
}

/// PMULL of AArch64.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub(crate) struct PmullProducts(arm::Token);

#[cfg(target_arch = "aarch64")]
impl Products for PmullProducts {
    #[inline(always)]
    fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
        if COMPILED_IN {
            return k.run(e);
        }
        arm::run_kernel(self.0, k, e)
    }
    #[inline(always)]
    fn mul(self, a: Gf128, b: Gf128) -> Gf128 {
        Gf128(arm::mul(self.0, a.0, b.0))
    }
    #[inline(always)]
    fn mul4(self, a: &[Gf128; 4], b: &[Gf128; 4]) -> [Gf128; 4] {
        // as `mul4`: four products that inline where the target has PMULL
        if COMPILED_IN {
            return core::array::from_fn(|i| self.mul(a[i], b[i]));
        }
        arm::mul4(self.0, &a.map(|x| x.0), &b.map(|x| x.0)).map(Gf128)
    }
    #[inline(always)]
    fn zk_absorb(self, h: [Gf128; 2], xs: &[Gf128], pows: [&[Gf128]; 2]) -> [Gf128; 2] {
        arm::zk_absorb(self.0, h, xs, pows)
    }
}

/// PCLMULQDQ of x86-64.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[derive(Clone, Copy)]
pub(crate) struct PclmulProducts(x86::Token);

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
impl Products for PclmulProducts {
    #[inline(always)]
    fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
        if COMPILED_IN {
            return k.run(e);
        }
        x86::run_kernel(self.0, k, e)
    }
    #[inline(always)]
    fn mul(self, a: Gf128, b: Gf128) -> Gf128 {
        Gf128(x86::mul(self.0, a.0, b.0))
    }
    #[inline(always)]
    fn mul4(self, a: &[Gf128; 4], b: &[Gf128; 4]) -> [Gf128; 4] {
        if COMPILED_IN {
            return core::array::from_fn(|i| self.mul(a[i], b[i]));
        }
        x86::mul4(self.0, &a.map(|x| x.0), &b.map(|x| x.0)).map(Gf128)
    }
    #[inline(always)]
    fn zk_absorb(self, h: [Gf128; 2], xs: &[Gf128], pows: [&[Gf128]; 2]) -> [Gf128; 2] {
        x86::zk_absorb(self.0, h, xs, pows)
    }
}

/// PCLMULQDQ, and VPCLMULQDQ with AVX2 for four products at once.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[derive(Clone, Copy)]
pub(crate) struct VpclmulProducts(x86::Token, x86::WideToken);

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
impl Products for VpclmulProducts {
    #[inline(always)]
    fn run_kernel<E: Eval, K: Kernel<E::L>>(self, k: K, e: &mut E) -> K::Output {
        if COMPILED_IN && cfg!(all(target_feature = "vpclmulqdq", target_feature = "avx2")) {
            return k.run(e);
        }
        x86::run_kernel_wide(self.0, self.1, k, e)
    }
    #[inline(always)]
    fn mul(self, a: Gf128, b: Gf128) -> Gf128 {
        Gf128(x86::mul(self.0, a.0, b.0))
    }
    /// Always the kernel of VPCLMULQDQ, two products per instruction, which inlines where the
    /// target has the instructions: four single products, as `mul4` makes them there, made the
    /// prover's passes of a build with `-C target-cpu=native` 1.23 times as slow on an AMD EPYC.
    #[inline(always)]
    fn mul4(self, a: &[Gf128; 4], b: &[Gf128; 4]) -> [Gf128; 4] {
        x86::mul4_wide(self.0, self.1, &a.map(|x| x.0), &b.map(|x| x.0)).map(Gf128)
    }
    /// The kernel of VPCLMULQDQ, as [`Self::mul4`].
    #[inline(always)]
    fn scale4(self, a: &[Gf128; 4], c: Gf128) -> [Gf128; 4] {
        self.mul4(a, &[c; 4])
    }
    #[inline(always)]
    fn zk_absorb(self, h: [Gf128; 2], xs: &[Gf128], pows: [&[Gf128]; 2]) -> [Gf128; 2] {
        x86::zk_absorb(self.0, h, xs, pows)
    }
}

/// A computation over the products of a backend, which [`with_products`] runs with those of this
/// processor: a closure cannot be generic over the backend, a trait method can.
#[doc(hidden)]
pub trait WithProducts<F: Field = Gf128> {
    /// What the computation gives.
    type Output;
    /// Runs it with the products `p`.
    fn run<P: Products<F>>(self, p: P) -> Self::Output;
}

/// Runs `w` with the products of this processor, detected once ([`Backend::detect`]).
#[inline]
pub(crate) fn with_products<W: WithProducts>(w: W) -> W::Output {
    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Pmull(t) => w.run(PmullProducts(t)),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Pclmul(t) => w.run(PclmulProducts(t)),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Vpclmul(t, wide) => w.run(VpclmulProducts(t, wide)),
        Backend::Portable => w.run(PortableProducts),
    }
}

/// `ZKHash`'s absorption of the inputs `xs` (`uhash::ZkHasher`): for both keys, the state `h[k]`
/// times `pows[k][r]` plus $`\sum_j x_j \cdot \mathit{pows}_k[r - 1 - j]`$, with
/// $`r = |\mathit{xs}|`$ and `pows[k]` the powers of the key from 0 to at least $`r`$. Public for
/// the assembly checker, which takes the state of a `ZkHasher` in memory for secret.
///
/// # Panics
/// If a `pows[k]` has fewer than $`r + 1`$ powers.
#[doc(hidden)]
#[inline(always)]
pub fn zk_absorb(h: [Gf128; 2], xs: &[Gf128], pows: [&[Gf128]; 2]) -> [Gf128; 2] {
    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Pmull(t) => arm::zk_absorb(t, h, xs, pows),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Pclmul(t) | Backend::Vpclmul(t, _) => x86::zk_absorb(t, h, xs, pows),
        Backend::Portable => zk_absorb_k::<Portable>(h, xs, pows),
    }
}

/// `VOLEHash`'s two polynomial hashes of `x0` (`uhash::VoleHasher`): $`h_0`$ over its 16-byte
/// blocks with the key $`s`$ in $`\mathrm{GF}(2^{128})`$ and $`h_1`$ over its 8-byte words with
/// $`t`$ in $`\mathrm{GF}(2^{64})`$, the last block zero padded, in one call, from the powers `p`
/// of the keys.
#[inline(always)]
pub(crate) fn vole_hash(p: &VolePowers, x0: &[u8]) -> (Gf128, Gf64) {
    let (h0, h1) = match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Pmull(k) => arm::vole_hash(k, p, x0),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Pclmul(k) => x86::vole_hash(k, p, x0),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Vpclmul(k, w) => x86::vole_hash_wide(k, w, p, x0),
        Backend::Portable => vole_hash_k::<Portable>(p, x0),
    };
    (Gf128(h0), Gf64(h1))
}

/// `LeafHash` of a leaf (`uhash::leaf_hash`), in one call: the last 48 bytes of `x` plus
/// $`u \cdot x_0`$, for $`x_0`$ the element of its first 16, in $`\mathrm{GF}(2^{384})`$ as in
/// [`leaf_hashes`]. An entry of its own rather than [`leaf_hashes`] of one leaf: about 15 % less
/// time on an Apple M4 built as for Linux AArch64, within 2 % on an AMD EPYC (Zen 3).
#[inline(always)]
pub(crate) fn leaf_hash(u: &[u128; 3], x: &[u8; 64]) -> [u8; 48] {
    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Pmull(t) => arm::leaf_hash(t, u, x),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Pclmul(t) | Backend::Vpclmul(t, _) => x86::leaf_hash(t, u, x),
        Backend::Portable => leaf_hash_k::<Portable>(u, x),
    }
}

/// `LeafHash` of the leaves of an instance (`uhash::leaf_hashes`), in one call: for each pair of
/// `x0s` and `coms`, $`u \cdot x_0`$ added to `com`, in
/// $`\mathrm{GF}(2^{384}) = \mathrm{GF}(2)[x]/(x^{384} + x^{12} + x^3 + x^2 + 1)`$, for
/// $`u = u_0 + x^{128} u_1 + x^{256} u_2`$ and $`x_0`$ the element of the 16 bytes of `x0`.
#[inline(always)]
pub(crate) fn leaf_hashes(u: &[u128; 3], x0s: &[[u8; 16]], coms: &mut [[u8; 48]]) {
    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Pmull(t) => arm::leaf_hashes(t, u, x0s, coms),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Pclmul(t) | Backend::Vpclmul(t, _) => x86::leaf_hashes(t, u, x0s, coms),
        Backend::Portable => leaf_hashes_k::<Portable>(u, x0s, coms),
    }
}

/// The products with PMULL on AArch64, the instruction of the target feature `aes`: compiled in
/// where the target has it (every Apple target), and elsewhere called where the processor has it
/// (detected at run time, as on Linux, whose AArch64 target does not assume it), or with
/// `--cfg voleith_portable` never.
#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod arm {
    use core::arch::aarch64::{
        uint64x2_t, vdupq_n_u64, veorq_u64, vextq_u64, vgetq_lane_u64, vmull_high_p64, vmull_p64,
        vreinterpretq_p64_u64, vreinterpretq_u64_p128,
    };

    use super::{Clmul, WideClmul};

    /// The proof that the processor has PMULL, which only [`token`] makes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Token(());

    /// A [`Token`] if the processor has PMULL and voleith may use it (std caches the detection).
    #[inline(always)]
    pub(super) fn token() -> Option<Token> {
        (!cfg!(voleith_portable) && (cfg!(target_feature = "aes") || has_aarch64_feature!("aes")))
            .then_some(Token(()))
    }

    /// PMULL, in vector registers.
    pub(super) struct Pmull;

    impl Clmul for Pmull {
        type V = uint64x2_t;
        #[inline(always)]
        fn load(x: u128) -> uint64x2_t {
            // SAFETY: both are 16 bytes, and every bit pattern is valid (lane 0 is the low half
            // on little-endian AArch64; big-endian AArch64 stores the halves the other way, and
            // every use here goes through `load` and `store` both).
            unsafe { core::mem::transmute::<u128, uint64x2_t>(x) }
        }
        #[inline(always)]
        fn store(v: uint64x2_t) -> u128 {
            // SAFETY: as `load`.
            unsafe { core::mem::transmute::<uint64x2_t, u128>(v) }
        }
        #[inline(always)]
        fn xor(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
            // SAFETY: NEON is part of every AArch64 target.
            unsafe { veorq_u64(a, b) }
        }
        /// Four PMULL for the schoolbook product (faster here than Karatsuba, whose cross term
        /// needs more XORs).
        #[inline(always)]
        fn clmul(a: uint64x2_t, b: uint64x2_t) -> (uint64x2_t, uint64x2_t) {
            // SAFETY: NEON is part of every AArch64 target, and the methods of `Pmull` are called
            // only from functions compiled with `aes`, which a `Token` shows the processor has.
            unsafe {
                let (a0, a1) = (vgetq_lane_u64::<0>(a), vgetq_lane_u64::<1>(a));
                let (b0, b1) = (vgetq_lane_u64::<0>(b), vgetq_lane_u64::<1>(b));
                let lo = vreinterpretq_u64_p128(vmull_p64(a0, b0));
                let hi = vreinterpretq_u64_p128(vmull_p64(a1, b1));
                let mid = veorq_u64(
                    vreinterpretq_u64_p128(vmull_p64(a0, b1)),
                    vreinterpretq_u64_p128(vmull_p64(a1, b0)),
                );
                let zero = vdupq_n_u64(0);
                (
                    veorq_u64(lo, vextq_u64::<1>(zero, mid)),
                    veorq_u64(hi, vextq_u64::<1>(mid, zero)),
                )
            }
        }
        /// By $`x^{128} \equiv \mathtt{0x87}`$: the top 64 bits folded, then the next 64.
        #[inline(always)]
        fn reduce(lo: uint64x2_t, hi: uint64x2_t) -> uint64x2_t {
            // SAFETY: as `clmul`.
            unsafe {
                let zero = vdupq_n_u64(0);
                let t = vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<1>(hi), 0x87));
                let lo = veorq_u64(lo, vextq_u64::<1>(zero, t));
                let h0 = vgetq_lane_u64::<0>(hi) ^ vgetq_lane_u64::<1>(t);
                veorq_u64(lo, vreinterpretq_u64_p128(vmull_p64(h0, 0x87)))
            }
        }
        #[inline(always)]
        fn clmul64(a: u64, b: u64) -> u128 {
            // SAFETY: as `clmul`.
            unsafe { vmull_p64(a, b) }
        }
        #[inline(always)]
        fn clmul_halves(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
            // SAFETY: as `clmul`.
            unsafe {
                let (a0, a1) = (vgetq_lane_u64::<0>(a), vgetq_lane_u64::<1>(a));
                let (b0, b1) = (vgetq_lane_u64::<0>(b), vgetq_lane_u64::<1>(b));
                veorq_u64(
                    vreinterpretq_u64_p128(vmull_p64(a0, b0)),
                    vreinterpretq_u64_p128(vmull_p64(a1, b1)),
                )
            }
        }
    }

    impl WideClmul for Pmull {
        const KARATSUBA: bool = false;
        #[inline(always)]
        fn splat(x: u64) -> uint64x2_t {
            // SAFETY: NEON is part of every AArch64 target.
            unsafe { vdupq_n_u64(x) }
        }
        #[inline(always)]
        fn ll(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
            // SAFETY: as `Pmull::clmul`.
            unsafe {
                vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<0>(a), vgetq_lane_u64::<0>(b)))
            }
        }
        #[inline(always)]
        fn hh(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
            // SAFETY: as `Pmull::clmul`.
            unsafe {
                vreinterpretq_u64_p128(vmull_high_p64(
                    vreinterpretq_p64_u64(a),
                    vreinterpretq_p64_u64(b),
                ))
            }
        }
        #[inline(always)]
        fn hl(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
            // SAFETY: as `Pmull::clmul`.
            unsafe {
                vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<1>(a), vgetq_lane_u64::<0>(b)))
            }
        }
        #[inline(always)]
        fn lh(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
            // SAFETY: as `Pmull::clmul`.
            unsafe {
                vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<0>(a), vgetq_lane_u64::<1>(b)))
            }
        }
        #[inline(always)]
        fn up(v: uint64x2_t) -> uint64x2_t {
            // SAFETY: NEON is part of every AArch64 target.
            unsafe { vextq_u64::<1>(vdupq_n_u64(0), v) }
        }
        #[inline(always)]
        fn down(v: uint64x2_t) -> uint64x2_t {
            // SAFETY: NEON is part of every AArch64 target.
            unsafe { vextq_u64::<1>(v, vdupq_n_u64(0)) }
        }
    }

    // The entry points: each a safe function that takes the token, and the function compiled
    // with `aes` that it calls.
    macro_rules! entry {
        ($name:ident, $tf:ident, ($($arg:ident: $ty:ty),*) -> $ret:ty, $body:expr) => {
            #[inline(always)]
            pub(super) fn $name(_: Token, $($arg: $ty),*) -> $ret {
                // SAFETY: the token shows that the processor has PMULL.
                unsafe { $tf($($arg),*) }
            }
            #[target_feature(enable = "aes")]
            #[inline]
            fn $tf($($arg: $ty),*) -> $ret {
                $body
            }
        };
    }

    entry!(mul, mul_tf, (a: u128, b: u128) -> u128, mul_single(a, b));
    entry!(
        mul192,
        mul192_tf,
        (a: &[u64; 3], b: &[u64; 3]) -> [u64; 3],
        super::large::mul192_v::<Pmull>(a, b)
    );
    entry!(
        mul256,
        mul256_tf,
        (a: &[u64; 4], b: &[u64; 4]) -> [u64; 4],
        super::large::mul256_v::<Pmull>(a, b)
    );
    entry!(
        mul4_192,
        mul4_192_tf,
        (a: &[[u64; 3]; 4], b: &[[u64; 3]; 4]) -> [[u64; 3]; 4],
        super::large::mul4_v(a, b, super::large::mul192_v::<Pmull>)
    );
    entry!(
        mul4_256,
        mul4_256_tf,
        (a: &[[u64; 4]; 4], b: &[[u64; 4]; 4]) -> [[u64; 4]; 4],
        super::large::mul4_v(a, b, super::large::mul256_v::<Pmull>)
    );
    entry!(
        zk_absorb192,
        zk_absorb192_tf,
        (h: [super::Gf192; 2], xs: &[super::Gf192], pows: [&[super::Gf192]; 2]) -> [super::Gf192; 2],
        super::large::zk_absorb192_v::<Pmull>(h, xs, pows)
    );
    entry!(
        zk_absorb256,
        zk_absorb256_tf,
        (h: [super::Gf256; 2], xs: &[super::Gf256], pows: [&[super::Gf256]; 2]) -> [super::Gf256; 2],
        super::large::zk_absorb256_v::<Pmull>(h, xs, pows)
    );
    entry!(
        vole_hash192,
        vole_hash192_tf,
        (p: &super::large::WideVolePowers, x0: &[u8]) -> ([u64; 3], u64),
        super::large::vole_hash192_v::<Pmull>(p, x0)
    );
    entry!(
        vole_hash256,
        vole_hash256_tf,
        (p: &super::large::WideVolePowers, x0: &[u8]) -> ([u64; 4], u64),
        super::large::vole_hash256_v::<Pmull>(p, x0)
    );
    entry!(
        leaf_hash192,
        leaf_hash192_tf,
        (u: &[u64; 9], x0: &[u64; 3], x1: &[u64; 9]) -> [u64; 9],
        super::large::leaf_hash192_k::<Pmull>(u, x0, x1)
    );
    entry!(
        leaf_hash256,
        leaf_hash256_tf,
        (u: &[u64; 12], x0: &[u64; 4], x1: &[u64; 12]) -> [u64; 12],
        super::large::leaf_hash256_k::<Pmull>(u, x0, x1)
    );

    /// A single product ([`super::mul`]), inlined where the target has PMULL and a call elsewhere:
    /// the halves of the operands taken from the general registers, the partial products in vector
    /// registers, four PMULL for the schoolbook product and two for the reduction by
    /// $`x^{128} \equiv \mathtt{0x87}`$. With the operands moved into vector registers first, as in
    /// the kernels, the plain check of a statement of degree 16 ran 2 % to 3 % slower in the Apple
    /// M4's own build (five alternated runs), and only a chain of dependent products gained.
    #[inline(always)]
    fn mul_single(a: u128, b: u128) -> u128 {
        // SAFETY: NEON is part of every AArch64 target, and this is inlined only into functions
        // compiled with `aes`, which a `Token` shows the processor has.
        unsafe {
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
            let r = veorq_u64(lo, vreinterpretq_u64_p128(vmull_p64(h0, 0x87)));
            (vgetq_lane_u64::<0>(r) as u128) | ((vgetq_lane_u64::<1>(r) as u128) << 64)
        }
    }
    entry!(mul4, mul4_tf, (a: &[u128; 4], b: &[u128; 4]) -> [u128; 4], super::mul4_k::<Pmull>(a, b));
    entry!(
        zk_absorb,
        zk_absorb_tf,
        (h: [super::Gf128; 2], xs: &[super::Gf128], pows: [&[super::Gf128]; 2]) -> [super::Gf128; 2],
        super::zk_absorb_k::<Pmull>(h, xs, pows)
    );
    entry!(
        vole_hash,
        vole_hash_tf,
        (p: &super::VolePowers, x0: &[u8]) -> (u128, u64),
        super::vole_hash_k::<Pmull>(p, x0)
    );
    entry!(
        leaf_hash,
        leaf_hash_tf,
        (u: &[u128; 3], x: &[u8; 64]) -> [u8; 48],
        super::leaf_hash_k::<Pmull>(u, x)
    );
    entry!(
        leaf_hashes,
        leaf_hashes_tf,
        (u: &[u128; 3], x0s: &[[u8; 16]], coms: &mut [[u8; 48]]) -> (),
        super::leaf_hashes_k::<Pmull>(u, x0s, coms)
    );
    entry!(gf64_mul, gf64_mul_tf, (a: u64, b: u64) -> u64, super::reduce64(Pmull::clmul64(a, b)));

    /// [`super::Products::run_kernel`]: `k` with `e`, compiled with `aes` (PMULL).
    #[inline(always)]
    pub(super) fn run_kernel<E: super::Eval, K: super::Kernel<E::L>>(
        _: Token,
        k: K,
        e: &mut E,
    ) -> K::Output {
        // SAFETY: the token shows that the processor has PMULL.
        unsafe { run_kernel_tf(k, e) }
    }

    #[target_feature(enable = "aes")]
    fn run_kernel_tf<E: super::Eval, K: super::Kernel<E::L>>(k: K, e: &mut E) -> K::Output {
        k.run(e)
    }
}

/// The products with PCLMULQDQ on x86-64, as those of `arm`: in the kernels the elements stay in
/// vector registers, a single product moves their halves through the general registers
/// ([`super::mul_halves_k`]), and four at once run on VPCLMULQDQ and AVX2 where the processor has
/// them.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(unsafe_code)]
mod x86 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_clmulepi64_si128, _mm_cvtsi64_si128, _mm_set_epi64x, _mm_set1_epi64x,
        _mm_setzero_si128, _mm_slli_si128, _mm_srli_si128, _mm_xor_si128, _mm256_castsi256_si128,
        _mm256_clmulepi64_epi128, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set1_epi64x,
        _mm256_setzero_si256, _mm256_shuffle_epi32, _mm256_slli_si256, _mm256_srli_si256,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    use super::{Clmul, WideClmul};

    /// The proof that the processor has PCLMULQDQ, which only [`token`] makes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Token(());

    /// The proof that the processor also has VPCLMULQDQ and AVX2, which only [`wide_token`]
    /// makes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct WideToken(());

    /// A [`Token`] if the processor has PCLMULQDQ and voleith may use it (std caches the
    /// detection).
    #[inline(always)]
    pub(super) fn token() -> Option<Token> {
        (!cfg!(voleith_portable)
            && (cfg!(target_feature = "pclmulqdq") || has_x86_feature!("pclmulqdq")))
        .then_some(Token(()))
    }

    /// A [`WideToken`] if the processor also has VPCLMULQDQ and AVX2.
    #[inline(always)]
    pub(super) fn wide_token() -> Option<WideToken> {
        (cfg!(all(target_feature = "vpclmulqdq", target_feature = "avx2"))
            || (has_x86_feature!("vpclmulqdq") && has_x86_feature!("avx2")))
        .then_some(WideToken(()))
    }

    /// PCLMULQDQ, in vector registers.
    pub(super) struct Pclmul;

    impl Clmul for Pclmul {
        type V = __m128i;
        #[inline(always)]
        fn load(x: u128) -> __m128i {
            // SAFETY: both are 16 bytes, and every bit pattern is valid (the low lane is the low
            // half, as x86-64 is little endian).
            unsafe { core::mem::transmute::<u128, __m128i>(x) }
        }
        #[inline(always)]
        fn store(v: __m128i) -> u128 {
            // SAFETY: as `load`.
            unsafe { core::mem::transmute::<__m128i, u128>(v) }
        }
        #[inline(always)]
        fn xor(a: __m128i, b: __m128i) -> __m128i {
            // SAFETY: SSE2 is part of every x86-64 target.
            unsafe { _mm_xor_si128(a, b) }
        }
        /// Four products for the schoolbook product, the halves chosen by the immediate.
        #[inline(always)]
        fn clmul(a: __m128i, b: __m128i) -> (__m128i, __m128i) {
            // SAFETY: SSE2 is part of every x86-64 target, and the methods of `Pclmul` are called
            // only from functions compiled with `pclmulqdq`, which a `Token` shows the processor
            // has.
            unsafe {
                let lo = _mm_clmulepi64_si128::<0x00>(a, b);
                let hi = _mm_clmulepi64_si128::<0x11>(a, b);
                let mid = _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x01>(a, b),
                    _mm_clmulepi64_si128::<0x10>(a, b),
                );
                // lo += mid · x⁶⁴, hi += mid / x⁶⁴
                (
                    _mm_xor_si128(lo, _mm_slli_si128::<8>(mid)),
                    _mm_xor_si128(hi, _mm_srli_si128::<8>(mid)),
                )
            }
        }
        /// By $`x^{128} \equiv \mathtt{0x87}`$: the top 64 bits folded, then the next 64.
        #[inline(always)]
        fn reduce(lo: __m128i, hi: __m128i) -> __m128i {
            // SAFETY: as `clmul`.
            unsafe {
                let k = _mm_set_epi64x(0, 0x87);
                // fold h1 · x¹⁹² ≡ (h1 · 0x87) x⁶⁴
                let t = _mm_clmulepi64_si128::<0x01>(hi, k);
                let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(t));
                // then h0 · x¹²⁸ ≡ h0 · 0x87, h0 with the high half of t added
                let h0 = _mm_xor_si128(hi, _mm_srli_si128::<8>(t));
                _mm_xor_si128(lo, _mm_clmulepi64_si128::<0x00>(h0, k))
            }
        }
        #[inline(always)]
        fn clmul64(a: u64, b: u64) -> u128 {
            // SAFETY: as `clmul`.
            let r = unsafe {
                _mm_clmulepi64_si128::<0x00>(
                    _mm_set_epi64x(0, a as i64),
                    _mm_set_epi64x(0, b as i64),
                )
            };
            Self::store(r)
        }
        #[inline(always)]
        fn clmul_halves(a: __m128i, b: __m128i) -> __m128i {
            // SAFETY: as `clmul`.
            unsafe {
                _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x00>(a, b),
                    _mm_clmulepi64_si128::<0x11>(a, b),
                )
            }
        }
    }

    impl WideClmul for Pclmul {
        const KARATSUBA: bool = true;
        #[inline(always)]
        fn splat(x: u64) -> __m128i {
            // SAFETY: SSE2 is part of every x86-64 target.
            unsafe { _mm_set1_epi64x(x as i64) }
        }
        #[inline(always)]
        fn ll(a: __m128i, b: __m128i) -> __m128i {
            // SAFETY: as `Pclmul::clmul`.
            unsafe { _mm_clmulepi64_si128::<0x00>(a, b) }
        }
        #[inline(always)]
        fn hh(a: __m128i, b: __m128i) -> __m128i {
            // SAFETY: as `Pclmul::clmul`.
            unsafe { _mm_clmulepi64_si128::<0x11>(a, b) }
        }
        #[inline(always)]
        fn hl(a: __m128i, b: __m128i) -> __m128i {
            // SAFETY: as `Pclmul::clmul`.
            unsafe { _mm_clmulepi64_si128::<0x01>(a, b) }
        }
        #[inline(always)]
        fn lh(a: __m128i, b: __m128i) -> __m128i {
            // SAFETY: as `Pclmul::clmul`.
            unsafe { _mm_clmulepi64_si128::<0x10>(a, b) }
        }
        #[inline(always)]
        fn up(v: __m128i) -> __m128i {
            // SAFETY: SSE2 is part of every x86-64 target.
            unsafe { _mm_slli_si128::<8>(v) }
        }
        #[inline(always)]
        fn down(v: __m128i) -> __m128i {
            // SAFETY: SSE2 is part of every x86-64 target.
            unsafe { _mm_srli_si128::<8>(v) }
        }
    }

    // The entry points: each a safe function that takes the token, and the function compiled
    // with `pclmulqdq` that it calls.
    macro_rules! entry {
        ($name:ident, $tf:ident, ($($arg:ident: $ty:ty),*) -> $ret:ty, $body:expr) => {
            #[inline(always)]
            pub(super) fn $name(_: Token, $($arg: $ty),*) -> $ret {
                // SAFETY: the token shows that the processor has PCLMULQDQ.
                unsafe { $tf($($arg),*) }
            }
            #[target_feature(enable = "pclmulqdq")]
            #[inline]
            fn $tf($($arg: $ty),*) -> $ret {
                $body
            }
        };
    }

    entry!(mul, mul_tf, (a: u128, b: u128) -> u128, super::mul_halves_k::<Pclmul>(a, b));
    entry!(
        mul192,
        mul192_tf,
        (a: &[u64; 3], b: &[u64; 3]) -> [u64; 3],
        super::large::mul192_v::<Pclmul>(a, b)
    );
    entry!(
        mul256,
        mul256_tf,
        (a: &[u64; 4], b: &[u64; 4]) -> [u64; 4],
        super::large::mul256_v::<Pclmul>(a, b)
    );
    entry!(
        mul4_192,
        mul4_192_tf,
        (a: &[[u64; 3]; 4], b: &[[u64; 3]; 4]) -> [[u64; 3]; 4],
        super::large::mul4_v(a, b, super::large::mul192_v::<Pclmul>)
    );
    entry!(
        mul4_256,
        mul4_256_tf,
        (a: &[[u64; 4]; 4], b: &[[u64; 4]; 4]) -> [[u64; 4]; 4],
        super::large::mul4_v(a, b, super::large::mul256_v::<Pclmul>)
    );
    entry!(
        zk_absorb192,
        zk_absorb192_tf,
        (h: [super::Gf192; 2], xs: &[super::Gf192], pows: [&[super::Gf192]; 2]) -> [super::Gf192; 2],
        super::large::zk_absorb192_v::<Pclmul>(h, xs, pows)
    );
    entry!(
        zk_absorb256,
        zk_absorb256_tf,
        (h: [super::Gf256; 2], xs: &[super::Gf256], pows: [&[super::Gf256]; 2]) -> [super::Gf256; 2],
        super::large::zk_absorb256_v::<Pclmul>(h, xs, pows)
    );
    entry!(
        vole_hash192,
        vole_hash192_tf,
        (p: &super::large::WideVolePowers, x0: &[u8]) -> ([u64; 3], u64),
        super::large::vole_hash192_v::<Pclmul>(p, x0)
    );
    entry!(
        vole_hash256,
        vole_hash256_tf,
        (p: &super::large::WideVolePowers, x0: &[u8]) -> ([u64; 4], u64),
        super::large::vole_hash256_v::<Pclmul>(p, x0)
    );
    entry!(
        leaf_hash192,
        leaf_hash192_tf,
        (u: &[u64; 9], x0: &[u64; 3], x1: &[u64; 9]) -> [u64; 9],
        super::large::leaf_hash192_k::<Pclmul>(u, x0, x1)
    );
    entry!(
        leaf_hash256,
        leaf_hash256_tf,
        (u: &[u64; 12], x0: &[u64; 4], x1: &[u64; 12]) -> [u64; 12],
        super::large::leaf_hash256_k::<Pclmul>(u, x0, x1)
    );
    entry!(mul4, mul4_tf, (a: &[u128; 4], b: &[u128; 4]) -> [u128; 4], super::mul4_k::<Pclmul>(a, b));
    entry!(
        zk_absorb,
        zk_absorb_tf,
        (h: [super::Gf128; 2], xs: &[super::Gf128], pows: [&[super::Gf128]; 2]) -> [super::Gf128; 2],
        super::zk_absorb_k::<Pclmul>(h, xs, pows)
    );
    entry!(
        vole_hash,
        vole_hash_tf,
        (p: &super::VolePowers, x0: &[u8]) -> (u128, u64),
        super::vole_hash_k::<Pclmul>(p, x0)
    );
    entry!(
        leaf_hash,
        leaf_hash_tf,
        (u: &[u128; 3], x: &[u8; 64]) -> [u8; 48],
        super::leaf_hash_k::<Pclmul>(u, x)
    );
    entry!(
        leaf_hashes,
        leaf_hashes_tf,
        (u: &[u128; 3], x0s: &[[u8; 16]], coms: &mut [[u8; 48]]) -> (),
        super::leaf_hashes_k::<Pclmul>(u, x0s, coms)
    );
    entry!(gf64_mul, gf64_mul_tf, (a: u64, b: u64) -> u64, super::reduce64(Pclmul::clmul64(a, b)));

    /// [`super::Products::run_kernel`]: `k` with `e`, compiled with PCLMULQDQ.
    #[inline(always)]
    pub(super) fn run_kernel<E: super::Eval, K: super::Kernel<E::L>>(
        _: Token,
        k: K,
        e: &mut E,
    ) -> K::Output {
        // SAFETY: the token shows that the processor has PCLMULQDQ.
        unsafe { run_kernel_tf(k, e) }
    }

    #[target_feature(enable = "pclmulqdq")]
    fn run_kernel_tf<E: super::Eval, K: super::Kernel<E::L>>(k: K, e: &mut E) -> K::Output {
        k.run(e)
    }

    /// [`super::Products::run_kernel`] with VPCLMULQDQ and AVX2 as well.
    #[inline(always)]
    pub(super) fn run_kernel_wide<E: super::Eval, K: super::Kernel<E::L>>(
        _: Token,
        _: WideToken,
        k: K,
        e: &mut E,
    ) -> K::Output {
        // SAFETY: the tokens show that the processor has PCLMULQDQ, AVX2 and VPCLMULQDQ.
        unsafe { run_kernel_wide_tf(k, e) }
    }

    #[target_feature(enable = "pclmulqdq,avx2,vpclmulqdq")]
    fn run_kernel_wide_tf<E: super::Eval, K: super::Kernel<E::L>>(k: K, e: &mut E) -> K::Output {
        k.run(e)
    }

    /// [`super::mul4`] with VPCLMULQDQ.
    #[inline(always)]
    pub(super) fn mul4_wide(_: Token, _: WideToken, a: &[u128; 4], b: &[u128; 4]) -> [u128; 4] {
        // SAFETY: the tokens show that the processor has PCLMULQDQ, AVX2 and VPCLMULQDQ.
        unsafe { mul4_wide_tf(a, b) }
    }

    /// Four products, two to a register: the products of `Pclmul` with VPCLMULQDQ, the shifts
    /// within each 128-bit lane.
    #[target_feature(enable = "pclmulqdq,avx2,vpclmulqdq")]
    #[inline]
    fn mul4_wide_tf(a: &[u128; 4], b: &[u128; 4]) -> [u128; 4] {
        let k = _mm256_set1_epi64x(0x87);
        let mut out = [0u128; 4];
        for ((o, x), y) in out
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(a.as_chunks::<2>().0)
            .zip(b.as_chunks::<2>().0)
        {
            // SAFETY: two `u128` are 32 bytes, and the loads and stores take any alignment.
            let (x, y) = unsafe {
                (
                    _mm256_loadu_si256(x.as_ptr().cast::<__m256i>()),
                    _mm256_loadu_si256(y.as_ptr().cast::<__m256i>()),
                )
            };
            let lo = _mm256_clmulepi64_epi128::<0x00>(x, y);
            let hi = _mm256_clmulepi64_epi128::<0x11>(x, y);
            let mid = _mm256_xor_si256(
                _mm256_clmulepi64_epi128::<0x01>(x, y),
                _mm256_clmulepi64_epi128::<0x10>(x, y),
            );
            let lo = _mm256_xor_si256(lo, _mm256_slli_si256::<8>(mid));
            let hi = _mm256_xor_si256(hi, _mm256_srli_si256::<8>(mid));
            let t = _mm256_clmulepi64_epi128::<0x01>(hi, k);
            let lo = _mm256_xor_si256(lo, _mm256_slli_si256::<8>(t));
            let h0 = _mm256_xor_si256(hi, _mm256_srli_si256::<8>(t));
            let r = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128::<0x00>(h0, k));
            // SAFETY: as the loads.
            unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast::<__m256i>(), r) };
        }
        out
    }

    /// [`super::vole_hash`] with VPCLMULQDQ.
    #[inline(always)]
    pub(super) fn vole_hash_wide(
        _: Token,
        _: WideToken,
        p: &super::VolePowers,
        x0: &[u8],
    ) -> (u128, u64) {
        // SAFETY: the tokens show that the processor has PCLMULQDQ, AVX2 and VPCLMULQDQ.
        unsafe { vole_hash_wide_tf(p, x0) }
    }

    /// The batches of [`super::vole_hash_k`] two blocks to a register ([`wide_batch`]). Every batch
    /// is whole: the first takes zero blocks in front of the $`n \bmod B`$ blocks left over (or
    /// $`B`$), and the last the zero padded block, each from a copy, the others in place. On an AMD
    /// EPYC (Zen 3) both instructions take two cycles each, so that two blocks to an instruction
    /// halve the cycles of the products, which bound the chains there: about seven per block with
    /// PCLMULQDQ alone. No index is checked at run time, so that no panic follows from the input.
    #[target_feature(enable = "pclmulqdq,avx2,vpclmulqdq")]
    #[inline]
    fn vole_hash_wide_tf(p: &super::VolePowers, x0: &[u8]) -> (u128, u64) {
        const B: usize = super::VOLE_BATCH_WIDE;
        let (blocks, rem) = x0.as_chunks::<16>();
        let n = blocks.len() + usize::from(!rem.is_empty());
        if n == 0 {
            return (0, 0);
        }
        let front = B * n.div_ceil(B) - n;
        let mut h = (_mm_setzero_si128(), 0u64);
        // the first batch, and the padded block if it is the only one
        let (head, rest) = blocks.split_at_checked(B - front).unwrap_or((blocks, &[]));
        let mut copy = [[0u8; 16]; B];
        for (slot, block) in copy.iter_mut().skip(front).zip(head) {
            *slot = *block;
        }
        if rest.is_empty()
            && let Some(slot) = copy.get_mut(front + head.len())
        {
            for (a, b) in slot.iter_mut().zip(rem) {
                *a = *b;
            }
        }
        wide_batch(&mut h, p, &copy);
        // the batches in place, then the last one with the padded block
        let (batches, tail) = rest.as_chunks::<B>();
        for batch in batches {
            wide_batch(&mut h, p, batch);
        }
        if !rest.is_empty() && !rem.is_empty() {
            let mut copy = [[0u8; 16]; B];
            for (slot, block) in copy.iter_mut().zip(tail) {
                *slot = *block;
            }
            if let Some(slot) = copy.get_mut(tail.len()) {
                for (a, b) in slot.iter_mut().zip(rem) {
                    *a = *b;
                }
            }
            wide_batch(&mut h, p, &copy);
        }
        (Pclmul::store(h.0), h.1)
    }

    /// One batch of [`vole_hash_wide_tf`]: its products by the powers of $`s`$ and $`t`$, two blocks
    /// to a register and summed unreduced in each lane, the lanes added, the hash so far times
    /// $`s^B`$ and $`t^{2B}`$ added, and one reduction per chain.
    #[target_feature(enable = "pclmulqdq,avx2,vpclmulqdq")]
    #[inline]
    fn wide_batch(
        h: &mut (__m128i, u64),
        p: &super::VolePowers,
        batch: &[[u8; 16]; super::VOLE_BATCH_WIDE],
    ) {
        let p = &p.wide;
        let (mut lo, mut hi, mut mid, mut w) = (
            _mm256_setzero_si256(),
            _mm256_setzero_si256(),
            _mm256_setzero_si256(),
            _mm256_setzero_si256(),
        );
        for (((x, s), ss), t) in batch
            .as_chunks::<2>()
            .0
            .iter()
            .zip(p.s.as_chunks::<2>().0)
            .zip(p.s_sums.as_chunks::<2>().0)
            .zip(p.t.as_chunks::<2>().0)
        {
            // SAFETY: two blocks and two `u128` are 32 bytes each, and the loads take any
            // alignment.
            let (x, s, ss, t) = unsafe {
                (
                    _mm256_loadu_si256(x.as_ptr().cast::<__m256i>()),
                    _mm256_loadu_si256(s.as_ptr().cast::<__m256i>()),
                    _mm256_loadu_si256(ss.as_ptr().cast::<__m256i>()),
                    _mm256_loadu_si256(t.as_ptr().cast::<__m256i>()),
                )
            };
            lo = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128::<0x00>(x, s));
            hi = _mm256_xor_si256(hi, _mm256_clmulepi64_epi128::<0x11>(x, s));
            mid = if super::VOLE_KARATSUBA {
                // (x_lo + x_hi)(s_lo + s_hi), to which lo and hi are added at the end
                let xs = _mm256_xor_si256(x, _mm256_shuffle_epi32::<0x4e>(x));
                _mm256_xor_si256(mid, _mm256_clmulepi64_epi128::<0x00>(xs, ss))
            } else {
                _mm256_xor_si256(
                    mid,
                    _mm256_xor_si256(
                        _mm256_clmulepi64_epi128::<0x01>(x, s),
                        _mm256_clmulepi64_epi128::<0x10>(x, s),
                    ),
                )
            };
            // each word of a block times its power of t, the halves of the lane's pair
            w = _mm256_xor_si256(
                w,
                _mm256_xor_si256(
                    _mm256_clmulepi64_epi128::<0x00>(x, t),
                    _mm256_clmulepi64_epi128::<0x11>(x, t),
                ),
            );
        }
        let mid = if super::VOLE_KARATSUBA {
            fold(_mm256_xor_si256(mid, _mm256_xor_si256(lo, hi)))
        } else {
            fold(mid)
        };
        let (l, hh) = Pclmul::clmul(h.0, Pclmul::load(p.s_batch));
        let lo = _mm_xor_si128(_mm_xor_si128(fold(lo), l), _mm_slli_si128::<8>(mid));
        let hi = _mm_xor_si128(_mm_xor_si128(fold(hi), hh), _mm_srli_si128::<8>(mid));
        h.0 = Pclmul::reduce(lo, hi);
        let wt = _mm_clmulepi64_si128::<0x00>(
            _mm_cvtsi64_si128(h.1 as i64),
            _mm_cvtsi64_si128(p.t_batch as i64),
        );
        h.1 = super::reduce64(Pclmul::store(_mm_xor_si128(fold(w), wt)));
    }

    /// The sum of the two lanes of `v`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn fold(v: __m256i) -> __m128i {
        _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v))
    }
}

/// The portable, constant-time carry-less multiplication: 32-bit products with "holes"
/// (BearSSL's `bmul32` method) in 64-bit integer multiplications, and Karatsuba above. Hidden: not
/// part of the API.
#[doc(hidden)]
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
/// field of the second polynomial hash of VOLEHash. Hidden: not part of the API.
#[doc(hidden)]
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
        let (a, b) = (self.0, rhs.0);
        #[cfg(target_arch = "aarch64")]
        if let Some(t) = arm::token() {
            return Self(arm::gf64_mul(t, a, b));
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(t) = x86::token() {
            return Self(x86::gf64_mul(t, a, b));
        }
        Self(reduce64(portable::clmul64(a, b)))
    }
}

/// $`\beta, \beta^2, \dots, \beta^7`$ for the root $`\beta`$ of $`x^8 + x^4 + x^3 + x + 1`$ in
/// $`\mathrm{GF}(2^{128})`$ that FAEST uses (faest-rs `ALPHA` of `GF128`), [`Field::ALPHA`].
/// Hidden: not part of the API.
#[doc(hidden)]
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
    use alloc::vec::Vec;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    fn random(rng: &mut StdRng) -> Gf128 {
        Gf128(rng.random())
    }

    /// $`u \cdot x_0`$ in $`\mathrm{GF}(2^{384})`$ by shift and add, in three 128-bit limbs: the
    /// reference of `LeafHash`'s product.
    fn gf384_mul_ref(u: [u128; 3], x0: u128) -> [u128; 3] {
        let mut a = u;
        let mut r = [0u128; 3];
        for i in 0..128 {
            if (x0 >> i) & 1 == 1 {
                for (rk, ak) in r.iter_mut().zip(a) {
                    *rk ^= ak;
                }
            }
            // a · x, with x³⁸⁴ ≡ x¹² + x³ + x² + 1
            let carry = a[2] >> 127;
            a[2] = (a[2] << 1) | (a[1] >> 127);
            a[1] = (a[1] << 1) | (a[0] >> 127);
            a[0] = (a[0] << 1) ^ (0u128.wrapping_sub(carry) & 0x100d);
        }
        r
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

    /// The kernels of every instruction set that the processor has against the portable ones:
    /// four products, `ZKHash`'s absorption of 0 to 8 inputs, `VOLEHash`'s chains over every
    /// length up to 100 bytes and longer, `LeafHash` of 0 to 17 leaves and of each leaf alone (also
    /// against shift and add), and products in GF(2⁶⁴).
    #[test]
    fn kernels_agree_with_the_portable_ones() {
        let mut rng = StdRng::seed_from_u64(0x6b65_726e);
        let backend = Backend::detect();
        for _ in 0..300 {
            let a: [Gf128; 4] = core::array::from_fn(|_| random(&mut rng));
            let b: [Gf128; 4] = core::array::from_fn(|_| random(&mut rng));
            let (ua, ub) = (a.map(|x| x.0), b.map(|x| x.0));
            let expected = mul4_k::<Portable>(&ua, &ub);
            for i in 0..4 {
                assert_eq!(expected[i], a[i].mul_const(b[i]).0);
            }
            assert_eq!(mul4(&a, &b).map(|x| x.0), expected, "{backend:?}");
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if let Some(t) = x86::token() {
                assert_eq!(x86::mul4(t, &ua, &ub), expected);
                if let Some(w) = x86::wide_token() {
                    assert_eq!(x86::mul4_wide(t, w, &ua, &ub), expected);
                }
            }
            let h = [random(&mut rng), random(&mut rng)];
            let pows: [[Gf128; 9]; 2] =
                core::array::from_fn(|_| core::array::from_fn(|_| random(&mut rng)));
            let xs: [Gf128; 8] = core::array::from_fn(|_| random(&mut rng));
            for r in 0..=8 {
                let expected: [Gf128; 2] = core::array::from_fn(|k| {
                    let mut acc = h[k].mul_const(pows[k][r]);
                    for (j, x) in xs[..r].iter().enumerate() {
                        acc += x.mul_const(pows[k][r - 1 - j]);
                    }
                    acc
                });
                assert_eq!(zk_absorb(h, &xs[..r], [&pows[0], &pows[1]]), expected);
                assert_eq!(
                    zk_absorb_k::<Portable>(h, &xs[..r], [&pows[0], &pows[1]]),
                    expected
                );
            }
            let u: [u128; 3] = core::array::from_fn(|_| rng.random());
            for n in [0usize, 1, 2, 5, 17] {
                let mut x0s: Vec<[u8; 16]> =
                    (0..n).map(|_| rng.random::<u128>().to_le_bytes()).collect();
                if n > 1 {
                    // a zero x0 leaves its com as it is (the verifier's hidden leaves)
                    x0s[1] = [0; 16];
                }
                let coms: Vec<[u8; 48]> = (0..n)
                    .map(|_| core::array::from_fn(|_| rng.random()))
                    .collect();
                let expected: Vec<[u8; 48]> = x0s
                    .iter()
                    .zip(&coms)
                    .map(|(x0, com)| {
                        let p = gf384_mul_ref(u, u128::from_le_bytes(*x0));
                        let mut out = *com;
                        for (limb, pi) in out.as_chunks_mut::<16>().0.iter_mut().zip(p) {
                            *limb = (u128::from_le_bytes(*limb) ^ pi).to_le_bytes();
                        }
                        out
                    })
                    .collect();
                let mut got = coms.clone();
                leaf_hashes(&u, &x0s, &mut got);
                assert_eq!(got, expected, "{n} leaves");
                let mut got = coms.clone();
                leaf_hashes_k::<Portable>(&u, &x0s, &mut got);
                assert_eq!(got, expected, "{n} leaves, portable");
                // the entry of one leaf, on each leaf with its 48 bytes
                for ((x0, com), e) in x0s.iter().zip(&coms).zip(&expected) {
                    let mut x = [0u8; 64];
                    x[..16].copy_from_slice(x0);
                    x[16..].copy_from_slice(com);
                    assert_eq!(leaf_hash(&u, &x), *e, "one leaf");
                    assert_eq!(leaf_hash_k::<Portable>(&u, &x), *e, "one leaf, portable");
                }
            }
            let (c, d): (u64, u64) = (rng.random(), rng.random());
            assert_eq!((Gf64(c) * Gf64(d)).0, reduce64(portable::clmul64(c, d)));
        }
        let s = random(&mut rng);
        let t = Gf64(rng.random());
        let data: Vec<u8> = (0..1100).map(|_| rng.random()).collect();
        let powers = VolePowers::new(s, t);
        // up to three batches of eight blocks, each first batch full or not, every padding
        for len in (0..=400).chain([1082, 1100]) {
            let x0 = &data[..len];
            // Horner's rule with the products of the field
            let (mut h0, mut h1) = (Gf128::ZERO, Gf64(0));
            for chunk in x0.chunks(16) {
                let mut block = [0u8; 16];
                block[..chunk.len()].copy_from_slice(chunk);
                h0 = Gf128(h0.mul_const(s).0 ^ u128::from_le_bytes(block));
                h1 = Gf64((h1 * t).0 ^ u64::from_le_bytes(block[..8].try_into().unwrap()));
                h1 = Gf64((h1 * t).0 ^ u64::from_le_bytes(block[8..].try_into().unwrap()));
            }
            assert_eq!(vole_hash(&powers, x0), (h0, h1), "length {len}");
            assert_eq!(vole_hash_k::<Portable>(&powers, x0), (h0.0, h1.0));
            // both kernels of x86-64 where the processor has them, whichever the dispatch takes
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if let Some(k) = x86::token() {
                assert_eq!(x86::vole_hash(k, &powers, x0), (h0.0, h1.0), "length {len}");
                if let Some(w) = x86::wide_token() {
                    let got = x86::vole_hash_wide(k, w, &powers, x0);
                    assert_eq!(got, (h0.0, h1.0), "length {len}, VPCLMULQDQ");
                }
            }
        }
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
            let (a, b): (u64, u64) = (rng.random(), rng.random());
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
