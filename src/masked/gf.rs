//! Elements of $`\mathrm{GF}(2^\lambda)`$ in `N` Boolean shares, and their product.
//!
//! The sum of two maskings, a sum or product with a public element and the square (the Frobenius
//! map, additive in characteristic 2) act on each share alone. The product of two maskings is the
//! multiplication of Ishai, Sahai and Wagner over the field: the products of all pairs of shares,
//! each cross pair with a fresh random element added before the two products meet, as
//! side-channel-toolkit's AND does over bits. It takes `N (N - 1) / 2` random elements. The
//! refresh adds a random element to both shares of each pair, `N (N - 1) / 2` in all, the refresh
//! that Barthe et al. (CCS 2016) show strongly non-interfering. A product of two maskings computed
//! from each other, such as $`x \cdot x^2`$, needs a refresh of one of them first.
//!
//! The gadgets are written once over `Ops`, the operations on one share, and the tests run the
//! same code on a type that records every value it takes: a check of the probing model on all the
//! randomness, in $`\mathrm{GF}(2^4)`$ with two shares (order 1) and $`\mathrm{GF}(2^2)`$ with
//! three (orders 1 and 2), finds no value or pair of values whose distribution depends on the
//! secrets. It finds the planted flaw of a product whose cross terms meet before their random
//! element, in one value with two shares and in a pair with three, and with two shares the leak in
//! one value of a product of a masking with itself. With a refresh of one of the two, that product
//! keeps order 1 with two shares and order 2 with three.

use super::barrier;
use crate::field::{Field, Gf128, Gf192, Gf256};

/// A field whose elements voleith masks: $`\mathrm{GF}(2^{128})`$, $`\mathrm{GF}(2^{192})`$ and
/// $`\mathrm{GF}(2^{256})`$.
pub trait MaskField: Field + zeroize::Zeroize {
    /// A uniformly random element, from words of 64 random bits.
    fn random(rng: &mut impl FnMut() -> u64) -> Self;

    /// The element through an optimization barrier, each of its words in a register.
    fn opaque(self) -> Self;
}

impl MaskField for Gf128 {
    #[inline(always)]
    fn random(rng: &mut impl FnMut() -> u64) -> Self {
        let lo = rng();
        let hi = rng();
        Gf128(u128::from(lo) | (u128::from(hi) << 64))
    }

    #[inline(always)]
    fn opaque(self) -> Self {
        // the halves of the element, cut on purpose
        let lo = barrier::u64(self.0 as u64);
        let hi = barrier::u64((self.0 >> 64) as u64);
        Gf128(u128::from(lo) | (u128::from(hi) << 64))
    }
}

impl MaskField for Gf192 {
    #[inline(always)]
    fn random(rng: &mut impl FnMut() -> u64) -> Self {
        Gf192(core::array::from_fn(|_| rng()))
    }

    #[inline(always)]
    fn opaque(self) -> Self {
        Gf192(self.0.map(barrier::u64))
    }
}

impl MaskField for Gf256 {
    #[inline(always)]
    fn random(rng: &mut impl FnMut() -> u64) -> Self {
        Gf256(core::array::from_fn(|_| rng()))
    }

    #[inline(always)]
    fn opaque(self) -> Self {
        Gf256(self.0.map(barrier::u64))
    }
}

/// The operations of the gadgets on one share. Every result is a new intermediate value.
pub(crate) trait Ops: Copy {
    /// Zero, a constant and not an intermediate value.
    const ZERO: Self;

    /// The sum.
    fn add(self, other: Self) -> Self;

    /// The product.
    fn mul(self, other: Self) -> Self;

    /// A fresh random element, from words of 64 random bits.
    fn random(rng: &mut impl FnMut() -> u64) -> Self;
}

impl<F: MaskField> Ops for F {
    const ZERO: Self = F::ZERO;

    #[inline(always)]
    fn add(self, other: Self) -> Self {
        (self + other).opaque()
    }

    #[inline(always)]
    fn mul(self, other: Self) -> Self {
        (self * other).opaque()
    }

    #[inline(always)]
    fn random(rng: &mut impl FnMut() -> u64) -> Self {
        F::random(rng).opaque()
    }
}

/// `x` in `N` shares: `N - 1` random elements and the sum of `x` with all of them.
#[inline(always)]
pub(crate) fn mask<S: Ops, const N: usize>(x: S, rng: &mut impl FnMut() -> u64) -> [S; N] {
    let mut s = [S::ZERO; N];
    let mut first = x;
    for share in s.iter_mut().skip(1) {
        *share = S::random(rng);
        first = first.add(*share);
    }
    s[0] = first;
    s
}

/// The product of two maskings (Ishai, Sahai and Wagner), with a fresh random element for each
/// pair of shares: `(r + a_i b_j) + a_j b_i` in that order, since `a_i b_j + a_j b_i` alone
/// would depend on the secrets.
#[inline(always)]
pub(crate) fn mul<S: Ops, const N: usize>(
    a: &[S; N],
    b: &[S; N],
    rng: &mut impl FnMut() -> u64,
) -> [S; N] {
    let mut z: [S; N] = core::array::from_fn(|i| a[i].mul(b[i]));
    for i in 0..N {
        for j in i + 1..N {
            let r = S::random(rng);
            z[i] = z[i].add(r);
            let cross = r.add(a[i].mul(b[j])).add(a[j].mul(b[i]));
            z[j] = z[j].add(cross);
        }
    }
    z
}

/// New shares of the same value: a fresh random element added to both shares of each pair.
#[inline(always)]
pub(crate) fn refresh<S: Ops, const N: usize>(a: &[S; N], rng: &mut impl FnMut() -> u64) -> [S; N] {
    let mut z = *a;
    for i in 0..N {
        for j in i + 1..N {
            let r = S::random(rng);
            z[i] = z[i].add(r);
            z[j] = z[j].add(r);
        }
    }
    z
}

/// An element of `F` in `N` Boolean shares, wiped when dropped with the feature `zeroize`.
#[derive(Clone)]
pub struct Shares<F: MaskField, const N: usize>([F; N]);

impl<F: MaskField, const N: usize> Shares<F, N> {
    /// `x` in `N` fresh shares.
    #[inline]
    pub fn mask(x: F, rng: &mut impl FnMut() -> u64) -> Self {
        Self(mask(x, rng))
    }

    /// The masking with these shares.
    #[inline]
    pub fn from_shares(shares: [F; N]) -> Self {
        Self(shares)
    }

    /// The shares.
    #[inline]
    pub fn shares(&self) -> &[F; N] {
        &self.0
    }

    /// The element: the sum of the shares. Only for a value that is about to become public.
    #[inline]
    pub fn unmask(&self) -> F {
        self.0[1..].iter().fold(self.0[0], |acc, &s| acc + s)
    }

    /// The sum, share by share.
    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        Self(core::array::from_fn(|i| Ops::add(self.0[i], other.0[i])))
    }

    /// The sum with a public element, added to the first share.
    #[inline]
    pub fn add_public(&self, c: F) -> Self {
        let mut z = self.0;
        z[0] = Ops::add(z[0], c);
        Self(z)
    }

    /// The product with a public element, share by share.
    #[inline]
    pub fn mul_public(&self, c: F) -> Self {
        Self(self.0.map(|s| Ops::mul(s, c)))
    }

    /// The square, share by share.
    #[inline]
    pub fn square(&self) -> Self {
        Self(self.0.map(|s| s.square().opaque()))
    }

    /// The product of two maskings, `N (N - 1) / 2` random elements. `other` must not be computed
    /// from `self` without a [`Self::refresh`] between.
    #[inline]
    pub fn mul(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        Self(mul(&self.0, &other.0, rng))
    }

    /// New shares of the same element, `N (N - 1) / 2` random elements.
    #[inline]
    pub fn refresh(&self, rng: &mut impl FnMut() -> u64) -> Self {
        Self(refresh(&self.0, rng))
    }
}

impl<F: MaskField, const N: usize> Drop for Shares<F, N> {
    #[inline]
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(&mut self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masked::test_rng;
    use alloc::{vec, vec::Vec};
    use core::cell::RefCell;

    /// Products, sums, squares and refreshes unmask to those of the elements.
    fn operations<F: MaskField, const N: usize>() {
        let mut rng = test_rng(N as u64);
        for _ in 0..100 {
            let (x, y, c) = (
                F::random(&mut rng),
                F::random(&mut rng),
                F::random(&mut rng),
            );
            let a = Shares::<F, N>::mask(x, &mut rng);
            let b = Shares::<F, N>::mask(y, &mut rng);
            assert_eq!(a.unmask(), x);
            assert_eq!(a.mul(&b, &mut rng).unmask(), x * y);
            assert_eq!(a.mul(&a.refresh(&mut rng), &mut rng).unmask(), x * x);
            assert_eq!(a.add(&b).unmask(), x + y);
            assert_eq!(a.add_public(c).unmask(), x + c);
            assert_eq!(a.mul_public(c).unmask(), x * c);
            assert_eq!(a.square().unmask(), x.square());
            let r = a.refresh(&mut rng);
            assert_eq!(r.unmask(), x);
            if N > 1 {
                assert_ne!(r.shares(), a.shares(), "fresh shares");
            }
        }
        // zero and one, the edges
        for x in [F::ZERO, F::ONE] {
            let a = Shares::<F, N>::mask(x, &mut rng);
            let b = Shares::<F, N>::mask(F::ONE, &mut rng);
            assert_eq!(a.mul(&b, &mut rng).unmask(), x);
        }
    }

    #[test]
    fn operations_unmask_to_those_of_the_elements() {
        operations::<Gf128, 1>();
        operations::<Gf128, 2>();
        operations::<Gf128, 3>();
        operations::<Gf128, 4>();
        operations::<Gf192, 2>();
        operations::<Gf192, 3>();
        operations::<Gf256, 2>();
        operations::<Gf256, 3>();
        operations::<Gf256, 4>();
    }

    std::thread_local! {
        /// The values that the recording field took, in order.
        static LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// An element of $`\mathrm{GF}(2^B)`$, `B` = 2 or 4, that records every value it takes.
    #[derive(Clone, Copy)]
    struct Rec<const B: u32>(u8);

    impl<const B: u32> Rec<B> {
        fn new(v: u8) -> Self {
            LOG.with(|l| l.borrow_mut().push(v));
            Self(v)
        }
    }

    /// The product in $`\mathrm{GF}(2^2)`$ modulo $`x^2 + x + 1`$ or in $`\mathrm{GF}(2^4)`$
    /// modulo $`x^4 + x + 1`$.
    fn small_mul<const B: u32>(a: u8, b: u8) -> u8 {
        let modulus: u16 = if B == 2 { 0b111 } else { 0b1_0011 };
        let mut p = 0u16;
        for i in 0..B {
            if (b >> i) & 1 == 1 {
                p ^= u16::from(a) << i;
            }
        }
        for i in (B..2 * B).rev() {
            if (p >> i) & 1 == 1 {
                p ^= modulus << (i - B);
            }
        }
        p as u8
    }

    impl<const B: u32> Ops for Rec<B> {
        const ZERO: Self = Rec(0);

        fn add(self, other: Self) -> Self {
            Self::new(self.0 ^ other.0)
        }

        fn mul(self, other: Self) -> Self {
            Self::new(small_mul::<B>(self.0, other.0))
        }

        fn random(rng: &mut impl FnMut() -> u64) -> Self {
            Self::new((rng() as u8) & ((1 << B) - 1))
        }
    }

    /// The product with the flaw that the probing check must find: the cross terms meet before
    /// their random element.
    fn flawed_mul<S: Ops, const N: usize>(
        a: &[S; N],
        b: &[S; N],
        rng: &mut impl FnMut() -> u64,
    ) -> [S; N] {
        let mut z: [S; N] = core::array::from_fn(|i| a[i].mul(b[i]));
        for i in 0..N {
            for j in i + 1..N {
                let r = S::random(rng);
                z[i] = z[i].add(r);
                let cross = a[i].mul(b[j]).add(a[j].mul(b[i])).add(r);
                z[j] = z[j].add(cross);
            }
        }
        z
    }

    /// A gadget of the check, on its input maskings and the randomness it draws.
    type Gadget<'a, const B: u32, const N: usize> =
        &'a dyn Fn(&[[Rec<B>; N]], &mut dyn FnMut() -> u64) -> [Rec<B>; N];

    /// The gadget run on every value of its `inputs` secrets and of all the randomness: `N - 1`
    /// random elements for each input's shares, then the `draws` of the gadget. For each value of
    /// the secrets, the values that each run recorded: the input shares first, with no value
    /// between them, then every value of the gadget, its random elements included.
    fn runs<const B: u32, const N: usize>(
        inputs: usize,
        draws: usize,
        gadget: Gadget<'_, B, N>,
        expect: impl Fn(&[u8]) -> u8,
    ) -> Vec<Vec<Vec<u8>>> {
        let q = 1usize << B;
        let digits = inputs * (N - 1) + draws;
        let count = q.pow(digits as u32);
        let mut out = Vec::new();
        for secrets in 0..q.pow(inputs as u32) {
            let xs: Vec<u8> = (0..inputs)
                .map(|k| ((secrets / q.pow(k as u32)) % q) as u8)
                .collect();
            let mut per = Vec::with_capacity(count);
            for c in 0..count {
                let mut d: Vec<u64> = (0..digits)
                    .map(|k| ((c / q.pow(k as u32)) % q) as u64)
                    .collect();
                LOG.with(|l| l.borrow_mut().clear());
                let maskings: Vec<[Rec<B>; N]> = xs
                    .iter()
                    .map(|&s| {
                        let mut v = [0u8; N];
                        let mut first = s;
                        for slot in v.iter_mut().skip(1) {
                            *slot = d.pop().unwrap() as u8;
                            first ^= *slot;
                        }
                        v[0] = first;
                        v.map(Rec::new)
                    })
                    .collect();
                let mut rng = || d.pop().unwrap();
                let z = gadget(&maskings, &mut rng);
                assert!(d.is_empty(), "all the randomness drawn");
                let unmasked = z.iter().fold(0, |acc, s| acc ^ s.0);
                assert_eq!(unmasked, expect(&xs), "the result");
                per.push(LOG.with(|l| l.borrow().clone()));
            }
            out.push(per);
        }
        out
    }

    /// The largest number of values, up to `max_order`, 1 or 2, whose joint distribution is the
    /// same for every value of the secrets: `None` if a single value already depends on them.
    /// Exact, over all the randomness.
    fn probing_order<const B: u32>(runs: &[Vec<Vec<u8>>], max_order: usize) -> Option<usize> {
        let q = 1usize << B;
        let values = runs[0][0].len();
        let histogram = |pick: &dyn Fn(&[u8]) -> usize, cells: usize, per: &[Vec<u8>]| {
            let mut h = vec![0u32; cells];
            for run in per {
                h[pick(run)] += 1;
            }
            h
        };
        let same = |pick: &dyn Fn(&[u8]) -> usize, cells: usize| {
            let first = histogram(pick, cells, &runs[0]);
            runs[1..]
                .iter()
                .all(|per| histogram(pick, cells, per) == first)
        };
        if !(0..values).all(|k| same(&|r| usize::from(r[k]), q)) {
            return None;
        }
        if max_order < 2 {
            return Some(1);
        }
        for k in 0..values {
            for l in k + 1..values {
                if !same(&|r| usize::from(r[k]) * q + usize::from(r[l]), q * q) {
                    return Some(1);
                }
            }
        }
        Some(2)
    }

    /// The randomness of a product or a refresh with `n` shares.
    const fn pairs(n: usize) -> usize {
        n * (n - 1) / 2
    }

    #[test]
    fn the_product_is_secure_in_the_probing_model() {
        // two shares in GF(16): every value alone is independent of the secrets
        let r = runs::<4, 2>(
            2,
            pairs(2),
            &|m, mut rng| mul(&m[0], &m[1], &mut rng),
            |x| small_mul::<4>(x[0], x[1]),
        );
        assert_eq!(probing_order::<4>(&r, 1), Some(1));
        // three shares in GF(4): every value and every pair of values
        let r = runs::<2, 3>(
            2,
            pairs(3),
            &|m, mut rng| mul(&m[0], &m[1], &mut rng),
            |x| small_mul::<2>(x[0], x[1]),
        );
        assert_eq!(probing_order::<2>(&r, 2), Some(2));
    }

    #[test]
    fn the_probing_check_finds_a_planted_flaw() {
        let expect4 = |x: &[u8]| small_mul::<4>(x[0], x[1]);
        let r = runs::<4, 2>(
            2,
            pairs(2),
            &|m, mut rng| flawed_mul(&m[0], &m[1], &mut rng),
            expect4,
        );
        assert_eq!(
            probing_order::<4>(&r, 1),
            None,
            "a value depends on the secrets"
        );
        let expect2 = |x: &[u8]| small_mul::<2>(x[0], x[1]);
        // with three shares the flaw costs one order: every value alone is independent of the
        // secrets, a pair of them is not
        let r = runs::<2, 3>(
            2,
            pairs(3),
            &|m, mut rng| flawed_mul(&m[0], &m[1], &mut rng),
            expect2,
        );
        assert_eq!(
            probing_order::<2>(&r, 2),
            Some(1),
            "a pair depends on the secrets"
        );
    }

    #[test]
    fn a_square_by_the_product_needs_a_refresh() {
        let sq4 = |x: &[u8]| small_mul::<4>(x[0], x[0]);
        let sq2 = |x: &[u8]| small_mul::<2>(x[0], x[0]);
        // without one, two shares leak at the first order
        let r = runs::<4, 2>(1, pairs(2), &|m, mut rng| mul(&m[0], &m[0], &mut rng), sq4);
        assert_eq!(probing_order::<4>(&r, 1), None);
        // with one, the orders of two and three shares hold
        let refreshed = |m: &[[Rec<4>; 2]], mut rng: &mut dyn FnMut() -> u64| {
            let fresh = refresh(&m[0], &mut rng);
            mul(&m[0], &fresh, &mut rng)
        };
        let r = runs::<4, 2>(1, 2 * pairs(2), &refreshed, sq4);
        assert_eq!(probing_order::<4>(&r, 1), Some(1));
        let refreshed = |m: &[[Rec<2>; 3]], mut rng: &mut dyn FnMut() -> u64| {
            let fresh = refresh(&m[0], &mut rng);
            mul(&m[0], &fresh, &mut rng)
        };
        let r = runs::<2, 3>(1, 2 * pairs(3), &refreshed, sq2);
        assert_eq!(probing_order::<2>(&r, 2), Some(2));
    }
}
