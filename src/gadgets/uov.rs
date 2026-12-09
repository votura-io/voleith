//! The UOV verification equation as one constraint.
//!
//! For a committed preimage $`s \in \mathrm{GF}(2^8)^n`$ and a target $`t \in \mathrm{GF}(2^8)^m`$
//! (values of the caller, for instance output bits of the SHAKE256 gadget), the $`m`$ equations
//! $`s^\top P_e s = t_e`$ hold embedded in $`\mathrm{GF}(2^{128})`$, since the embedding is a field
//! homomorphism. They are combined with coefficients $`\gamma_e`$ derived from `chall2` after the
//! witness is committed, into $`s^\top P^* s + \sum_e \gamma_e t_e = 0`$ with
//! $`P^* = \sum_e \gamma_e P_e`$ (PoMFRIT §8, "Evaluation of MAYO"): if one equation fails, the
//! combination fails except with probability $`2^{-128}`$ over $`\gamma`$. $`P^*`$ is computed
//! once per proof or verification ([`combine`]), and each evaluation of the constraint costs one
//! quadratic form, $`n(n + 1)/2`$ products.

use uov::PublicKey;

use crate::{
    cs::{Eval, Kernel, Lanes, Val},
    field::Field,
};

/// $`P^* = \sum_e \gamma_e P_e`$ over the upper triangle, row by row (entry $`(j, k)`$,
/// $`j \le k`$, at the position of [`PublicKey::row`]).
pub fn combine<F: Field>(pk: &PublicKey, gamma: &[F]) -> Vec<F> {
    let (n, m) = (pk.params().n(), pk.params().m());
    assert_eq!(gamma.len(), m, "one coefficient per equation");
    // γ_e · emb(v) for every byte v: the products of the 8 basis elements, then subset sums
    let mut tables: Vec<[F; 256]> = gamma
        .iter()
        .map(|&g| {
            let mut basis = [g; 8];
            for (b, alpha) in F::ALPHA.iter().enumerate() {
                basis[b + 1] = g * *alpha;
            }
            let mut t = [F::ZERO; 256];
            for v in 1..256usize {
                let low = v.trailing_zeros() as usize;
                t[v] = t[v & (v - 1)] + basis[low];
            }
            t
        })
        .collect();
    let mut out = Vec::with_capacity(n * (n + 1) / 2);
    for j in 0..n {
        for entry in pk.row(j).chunks_exact(m) {
            let mut acc = F::ZERO;
            for (table, &c) in tables.iter().zip(entry) {
                acc += table[c as usize];
            }
            out.push(acc);
        }
    }
    // public, as γ and the key are, and wiped all the same (`tests/wipe.rs`)
    crate::wipe_public(&mut tables);
    out
}

/// The embedded $`\mathrm{GF}(2^8)`$ value of 8 values that are bits (least significant first).
pub fn embed_bits<E: Eval>(e: &E, bits: &[Val<E::L>]) -> Val<E::L> {
    let mut acc = bits[0];
    for (b, &bit) in bits.iter().enumerate().skip(1) {
        acc = e.add(acc, e.scale(bit, <E::F as Field>::ALPHA[b - 1]));
    }
    acc
}

/// Records $`s^\top P^* s + \sum_e \gamma_e t_e = 0`$ for the committed $`s`$ (its `n` bytes from
/// witness bit `s_offset`) and the target values $`t`$ (embedded $`\mathrm{GF}(2^8)`$ elements,
/// of any degree).
pub fn constrain<E: Eval>(
    e: &mut E,
    n: usize,
    combined: &[E::F],
    s_offset: usize,
    gamma: &[E::F],
    target: &[Val<E::L>],
) {
    e.run_kernel(Equation {
        n,
        combined,
        s_offset,
        gamma,
        target,
    });
}

/// [`constrain`] as a kernel of the evaluator ([`Eval::run_kernel`]).
struct Equation<'a, L: Lanes> {
    n: usize,
    combined: &'a [L::F],
    s_offset: usize,
    gamma: &'a [L::F],
    target: &'a [Val<L>],
}

impl<L: Lanes> Kernel<L> for Equation<'_, L> {
    type Output = ();
    #[inline(always)]
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) {
        equation(
            e,
            self.n,
            self.combined,
            self.s_offset,
            self.gamma,
            self.target,
        );
    }
}

/// The body of [`constrain`], with plain loops: it runs inside the kernel (`keccak`'s layers say
/// why).
#[inline(always)]
fn equation<E: Eval>(
    e: &mut E,
    n: usize,
    combined: &[E::F],
    s_offset: usize,
    gamma: &[E::F],
    target: &[Val<E::L>],
) {
    let mut s = e.take_vals(n);
    s.clear();
    s.resize(n, Val::default());
    for (j, slot) in s.iter_mut().enumerate() {
        *slot = e.byte(s_offset + 8 * j);
    }
    let mut quad: Option<Val<E::L>> = None;
    let mut idx = 0;
    for j in 0..n {
        let mut inner = e.scale(s[j], combined[idx]);
        idx += 1;
        for &sk in &s[j + 1..] {
            inner = e.add(inner, e.scale(sk, combined[idx]));
            idx += 1;
        }
        let term = e.mul(s[j], inner);
        quad = Some(match quad {
            Some(q) => e.add(q, term),
            None => term,
        });
    }
    let mut acc = quad.expect("n ≥ 1");
    for (&g, &t) in gamma.iter().zip(target) {
        // a value of the caller, in the form of the kernel's evaluator
        acc = e.add(acc, e.scale(e.kernel_input(t), g));
    }
    e.give_vals(s);
    e.constrain_zero(acc);
}
