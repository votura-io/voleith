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
//! [`Shares`] runs every operation share by share (`per_share`), and each product of a
//! share of one masking with a share of the other in a call of its own (`isolated`), so
//! that no call holds two shares of one secret. The tests write the same gadgets over `Ops`, the
//! operations on one share, check that both compute the same shares from the same random elements,
//! and run the gadgets over `Ops` on a type that records every value it takes: a check of the
//! probing model on all the randomness, in $`\mathrm{GF}(2^4)`$ with two shares (order 1) and
//! $`\mathrm{GF}(2^2)`$ with three (orders 1 and 2), finds no value or pair of values whose
//! distribution depends on the secrets. It finds the planted flaw of a product whose cross terms meet before their random
//! element, in one value with two shares and in a pair with three, and with two shares the leak in
//! one value of a product of a masking with itself. With a refresh of one of the two, that product
//! keeps order 1 with two shares and order 2 with three.

use super::{barrier, isolated, per_share};
use crate::field::{Field, Gf128, Gf192, Gf256};
use alloc::{boxed::Box, vec, vec::Vec};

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
#[cfg(test)]
pub(crate) trait Ops: Copy {
    /// The sum.
    fn add(self, other: Self) -> Self;

    /// The product.
    fn mul(self, other: Self) -> Self;

    /// A fresh random element, from words of 64 random bits.
    fn random(rng: &mut impl FnMut() -> u64) -> Self;
}

#[cfg(test)]
impl<F: MaskField> Ops for F {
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

/// The product of two maskings (Ishai, Sahai and Wagner), with a fresh random element for each
/// pair of shares: `(r + a_i b_j) + a_j b_i` in that order, since `a_i b_j + a_j b_i` alone
/// would depend on the secrets.
#[cfg(test)]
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
#[cfg(test)]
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

/// An element of `F` in `N` Boolean shares, on the heap, so that a move copies no share (a copy of
/// the shares side by side puts two shares of the element on the memory bus in a row), wiped when
/// dropped with the feature `zeroize`.
pub struct Shares<F: MaskField, const N: usize>(Box<[F; N]>);

impl<F: MaskField, const N: usize> Shares<F, N> {
    /// Zero in shares that are all zero.
    fn zero() -> Self {
        Self(Box::new([F::ZERO; N]))
    }

    /// `x` in `N` fresh shares: `N - 1` random elements and the sum of `x` with all of them.
    pub fn mask(x: F, rng: &mut impl FnMut() -> u64) -> Self {
        let mut z = Self::zero();
        let mut first = x;
        for share in z.0.iter_mut().skip(1) {
            *share = F::random(rng).opaque();
            first = (first + *share).opaque();
        }
        z.0[0] = first;
        z
    }

    /// The masking whose share `s` is `f(s)`, filled share by share.
    pub fn from_fn(mut f: impl FnMut(usize) -> F) -> Self {
        let mut z = Self::zero();
        let zs = &mut *z.0;
        per_share::<N>(|s| zs[s] = f(s));
        z
    }

    /// The masking with these shares. The array comes by value, a copy of the shares side by
    /// side: [`Self::from_fn`] fills them share by share.
    pub fn from_shares(shares: [F; N]) -> Self {
        Self(Box::new(shares))
    }

    /// The shares.
    pub fn shares(&self) -> &[F; N] {
        &self.0
    }

    /// Calls `f` with each share and its index, share by share.
    pub fn for_each_share(&self, mut f: impl FnMut(usize, &F)) {
        let a = &*self.0;
        per_share::<N>(|s| f(s, &a[s]));
    }

    /// The element: the sum of the shares. Only for a value that is about to become public.
    pub fn unmask(&self) -> F {
        self.0[1..].iter().fold(self.0[0], |acc, &s| acc + s)
    }

    /// `f` of share `s` of `self` (and of `other`) into share `s` of a new masking, share by share.
    fn map(&self, other: Option<&Self>, f: impl Fn(usize, F, F) -> F) -> Self {
        let mut z = Self::zero();
        let (a, zs) = (&*self.0, &mut *z.0);
        let b = other.map(|o| &*o.0);
        per_share::<N>(|s| zs[s] = f(s, a[s], b.map_or(F::ZERO, |b| b[s])).opaque());
        z
    }

    /// The sum, share by share.
    pub fn add(&self, other: &Self) -> Self {
        self.map(Some(other), |_, a, b| a + b)
    }

    /// The sum with a public element, added to the first share.
    pub fn add_public(&self, c: F) -> Self {
        self.map(None, |s, a, _| if s == 0 { a + c } else { a })
    }

    /// The product with a public element, share by share.
    pub fn mul_public(&self, c: F) -> Self {
        self.map(None, |_, a, _| a * c)
    }

    /// The square, share by share.
    pub fn square(&self) -> Self {
        self.map(None, |_, a, _| a.square())
    }

    /// The product of two maskings, `N (N - 1) / 2` random elements: for each pair of shares
    /// `(i, j)` a random element `r`, added to share `i` of the product and to `a_i b_j`, then
    /// `a_j b_i`, the sum added to share `j`, each step in a call of its own. `other` must not be
    /// computed from `self` without a [`Self::refresh`] between.
    pub fn mul(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        let (a, b) = (&*self.0, &*other.0);
        let mut z = Self::zero();
        let zs = &mut *z.0;
        per_share::<N>(|s| zs[s] = (a[s] * b[s]).opaque());
        for i in 0..N {
            for j in i + 1..N {
                let r = F::random(rng).opaque();
                let mut t = F::ZERO;
                isolated(|| zs[i] = (zs[i] + r).opaque());
                isolated(|| t = (r + (a[i] * b[j]).opaque()).opaque());
                isolated(|| t = (t + (a[j] * b[i]).opaque()).opaque());
                isolated(|| zs[j] = (zs[j] + t).opaque());
                zeroize::Zeroize::zeroize(&mut t);
            }
        }
        z
    }

    /// New shares of the same element, `N (N - 1) / 2` random elements: one added to both shares
    /// of each pair, each addition in a call of its own.
    pub fn refresh(&self, rng: &mut impl FnMut() -> u64) -> Self {
        let mut z = self.map(None, |_, a, _| a);
        let zs = &mut *z.0;
        for i in 0..N {
            for j in i + 1..N {
                let r = F::random(rng).opaque();
                isolated(|| zs[i] = (zs[i] + r).opaque());
                isolated(|| zs[j] = (zs[j] + r).opaque());
            }
        }
        z
    }
}

impl<F: MaskField, const N: usize> Drop for Shares<F, N> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            let zs = &mut *self.0;
            per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut zs[s]));
        }
    }
}

/// Many elements of `F` in `N` shares: share `s` of element `k` in `s[s][k]`, each share a vector
/// of its own, so that an elementwise operation runs share by share over the whole vector, and a
/// product of Ishai, Sahai and Wagner over all the elements in a few calls. Wiped when dropped with
/// the feature `zeroize`.
pub(crate) struct Vector<F: MaskField, const N: usize> {
    pub(crate) s: [Vec<F>; N],
}

impl<F: MaskField, const N: usize> Vector<F, N> {
    /// `len` zeros, their shares zero.
    pub(crate) fn zero(len: usize) -> Self {
        Self {
            s: core::array::from_fn(|_| vec![F::ZERO; len]),
        }
    }

    /// The number of elements.
    pub(crate) fn len(&self) -> usize {
        self.s[0].len()
    }

    /// The vector whose share `s` of element `k` is `f(s, k)`, filled share by share.
    pub(crate) fn from_fn(len: usize, mut f: impl FnMut(usize, usize) -> F) -> Self {
        let mut v = Self::zero(len);
        let vs = &mut v.s;
        per_share::<N>(|s| {
            for (k, x) in vs[s].iter_mut().enumerate() {
                *x = f(s, k).opaque();
            }
        });
        v
    }

    /// `f`, linear with no constant, on each share of each element.
    pub(crate) fn map(&self, f: impl Fn(F) -> F) -> Self {
        let a = &self.s;
        Self::from_fn(self.len(), |s, k| f(a[s][k]))
    }

    /// `f`, linear with no constant, on each share of each pair of elements.
    pub(crate) fn zip(&self, other: &Self, f: impl Fn(F, F) -> F) -> Self {
        debug_assert_eq!(self.len(), other.len());
        let (a, b) = (&self.s, &other.s);
        Self::from_fn(self.len(), |s, k| f(a[s][k], b[s][k]))
    }

    /// The elementwise sum.
    pub(crate) fn add(&self, other: &Self) -> Self {
        self.zip(other, |a, b| a + b)
    }

    /// Every element times the public `c`.
    pub(crate) fn scale(&self, c: F) -> Self {
        self.map(|a| a * c)
    }

    /// Element `k` plus the public `c[k]`, in the first share.
    pub(crate) fn add_public(&self, c: &[F]) -> Self {
        debug_assert_eq!(self.len(), c.len());
        let a = &self.s;
        Self::from_fn(
            self.len(),
            |s, k| if s == 0 { a[0][k] + c[k] } else { a[s][k] },
        )
    }

    /// The elements at `idx`, in that order.
    pub(crate) fn gather(&self, idx: &[usize]) -> Self {
        let a = &self.s;
        Self::from_fn(idx.len(), |s, k| a[s][idx[k]])
    }

    /// An empty vector with room for `capacity` elements in each share.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            s: core::array::from_fn(|_| Vec::with_capacity(capacity)),
        }
    }

    /// Element `k` of `other` after those of this vector, share by share.
    pub(crate) fn push_from(&mut self, other: &Self, k: usize) {
        let (a, b) = (&mut self.s, &other.s);
        per_share::<N>(|s| a[s].push(b[s][k]));
    }

    /// The elements of `other` after those of this vector, share by share.
    pub(crate) fn append(&mut self, other: &Self) {
        let (a, b) = (&mut self.s, &other.s);
        per_share::<N>(|s| a[s].extend_from_slice(&b[s]));
    }

    /// The elements of `parts` one after the other.
    pub(crate) fn concat(parts: &[&Self]) -> Self {
        let len = parts.iter().map(|p| p.len()).sum();
        let mut v = Self::zero(len);
        let vs = &mut v.s;
        per_share::<N>(|s| {
            let mut at = 0;
            for p in parts {
                vs[s][at..at + p.len()].copy_from_slice(&p.s[s]);
                at += p.len();
            }
        });
        v
    }

    /// New shares of the same elements: for each pair of shares a vector of random elements added
    /// to both, each addition in a call of its own.
    pub(crate) fn refresh(&self, rng: &mut impl FnMut() -> u64) -> Self {
        let mut z = self.map(|a| a);
        let len = self.len();
        let zs = &mut z.s;
        for i in 0..N {
            for j in i + 1..N {
                let mut r: Vec<F> = (0..len).map(|_| F::random(rng).opaque()).collect();
                isolated(|| {
                    zs[i]
                        .iter_mut()
                        .zip(&r)
                        .for_each(|(z, r)| *z = (*z + *r).opaque())
                });
                isolated(|| {
                    zs[j]
                        .iter_mut()
                        .zip(&r)
                        .for_each(|(z, r)| *z = (*z + *r).opaque())
                });
                zeroize::Zeroize::zeroize(&mut r);
            }
        }
        z
    }

    /// The elementwise product (Ishai, Sahai and Wagner): for each pair of shares `(i, j)` a
    /// vector of random elements `r`, added to share `i` of the product and to `a_i b_j`, then
    /// `a_j b_i`, the sum added to share `j`, each step in a call of its own over all the
    /// elements. `other` must not be computed from `self` without a [`Vector::refresh`] between
    /// ([`Vector::mul_refreshed`]).
    pub(crate) fn mul(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        debug_assert_eq!(self.len(), other.len());
        let len = self.len();
        let (a, b) = (&self.s, &other.s);
        let mut z = Self::from_fn(len, |s, k| a[s][k] * b[s][k]);
        let zs = &mut z.s;
        for i in 0..N {
            for j in i + 1..N {
                let mut r: Vec<F> = (0..len).map(|_| F::random(rng).opaque()).collect();
                let mut t = vec![F::ZERO; len];
                isolated(|| {
                    zs[i]
                        .iter_mut()
                        .zip(&r)
                        .for_each(|(z, r)| *z = (*z + *r).opaque())
                });
                isolated(|| {
                    for (k, t) in t.iter_mut().enumerate() {
                        *t = (r[k] + (a[i][k] * b[j][k]).opaque()).opaque();
                    }
                });
                isolated(|| {
                    for (k, t) in t.iter_mut().enumerate() {
                        *t = (*t + (a[j][k] * b[i][k]).opaque()).opaque();
                    }
                });
                isolated(|| {
                    zs[j]
                        .iter_mut()
                        .zip(&t)
                        .for_each(|(z, t)| *z = (*z + *t).opaque())
                });
                zeroize::Zeroize::zeroize(&mut r);
                zeroize::Zeroize::zeroize(&mut t);
            }
        }
        z
    }

    /// The elementwise product with `other` refreshed first: for factors that may be computed
    /// from one another, as the conjugates of one byte are.
    pub(crate) fn mul_refreshed(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        let fresh = other.refresh(rng);
        self.mul(&fresh, rng)
    }
}

impl<F: MaskField, const N: usize> Drop for Vector<F, N> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            let vs = &mut self.s;
            per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut vs[s]));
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

    /// The product and the refresh of [`Shares`] compute the shares of the gadgets over `Ops` from
    /// the same random elements: the probing check of the gadgets is a check of [`Shares`].
    fn alike<F: MaskField, const N: usize>() {
        let mut rng = test_rng(100 + N as u64);
        for _ in 0..20 {
            let x: [F; N] = core::array::from_fn(|_| F::random(&mut rng));
            let y: [F; N] = core::array::from_fn(|_| F::random(&mut rng));
            let seed = rng();
            let (a, b) = (
                Shares::<F, N>::from_shares(x),
                Shares::<F, N>::from_shares(y),
            );
            assert_eq!(
                a.mul(&b, &mut test_rng(seed)).shares(),
                &mul(&x, &y, &mut test_rng(seed))
            );
            assert_eq!(
                a.refresh(&mut test_rng(seed)).shares(),
                &refresh(&x, &mut test_rng(seed))
            );
        }
    }

    #[test]
    fn shares_compute_what_the_checked_gadgets_compute() {
        alike::<Gf128, 2>();
        alike::<Gf128, 3>();
        alike::<Gf192, 3>();
        alike::<Gf256, 2>();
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

    /// QuickSilver's products of conjugates, such as $`x \cdot x^2`$: the shares of $`x^2`$ are
    /// those of $`x`$ squared, linear in them, and the product leaks as $`x \cdot x`$ does, a cross
    /// product $`a_0 a_1^2`$ being $`a_0^3 + x^2 a_0`$. With one factor refreshed, it holds.
    #[test]
    fn a_product_by_the_square_needs_a_refresh() {
        let cube4 = |x: &[u8]| small_mul::<4>(x[0], small_mul::<4>(x[0], x[0]));
        let cube2 = |x: &[u8]| small_mul::<2>(x[0], small_mul::<2>(x[0], x[0]));
        let bare = |m: &[[Rec<4>; 2]], mut rng: &mut dyn FnMut() -> u64| {
            let sq = m[0].map(|s| s.mul(s));
            mul(&m[0], &sq, &mut rng)
        };
        let r = runs::<4, 2>(1, pairs(2), &bare, cube4);
        assert_eq!(probing_order::<4>(&r, 1), None);
        let refreshed = |m: &[[Rec<4>; 2]], mut rng: &mut dyn FnMut() -> u64| {
            let sq = m[0].map(|s| s.mul(s));
            let fresh = refresh(&sq, &mut rng);
            mul(&m[0], &fresh, &mut rng)
        };
        let r = runs::<4, 2>(1, 2 * pairs(2), &refreshed, cube4);
        assert_eq!(probing_order::<4>(&r, 1), Some(1));
        let refreshed = |m: &[[Rec<2>; 3]], mut rng: &mut dyn FnMut() -> u64| {
            let sq = m[0].map(|s| s.mul(s));
            let fresh = refresh(&sq, &mut rng);
            mul(&m[0], &fresh, &mut rng)
        };
        let r = runs::<2, 3>(1, 2 * pairs(3), &refreshed, cube2);
        assert_eq!(probing_order::<2>(&r, 2), Some(2));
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
