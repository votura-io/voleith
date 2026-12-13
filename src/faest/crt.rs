//! Bit vectors, matrices over $`\mathrm{GF}(2)`$ and small polynomials for the CRT-based masks of
//! FAEST v3 (specification, Section 6), and the check of the tables (Appendix B.6).
//!
//! A bit vector is packed little endian in 64-bit words: bit `i` in word `i / 64` at position
//! `i % 64`, as the tables store their rows. A matrix is a slice of rows, each the linear form of
//! one output bit over the input bits. Every function here runs in time independent of the bits of
//! its vectors, which may be secret (a mask, its residues): no branch and no index on them. A bit
//! of a secret selects a word through side-channel-toolkit's `ct::Mask`, whose selection the
//! compiler cannot turn into a branch: with the mask `0 - bit` of plain Rust, LLVM made a branch on
//! the bits of the residue in `reduce_small` on x86-64 (`bt` and `jb`), where the degree is not a
//! constant, as in the commitment of the masks. Hidden: public for the probes of the assembly
//! checker and the timing screen, not part of the API.

use side_channel_toolkit::ct::Mask;

/// The 64-bit words of a vector of $`\lambda`$ bits at the largest level.
pub const LAMBDA_WORDS: usize = 4;

/// The 64-bit words of a vector of `n_mult` bits, `n_mult` at most 704.
pub const GATE_WORDS: usize = 11;

/// A vector of at most $`\lambda = 256`$ bits.
pub type Bits = [u64; LAMBDA_WORDS];

/// The parity of the AND of `row` and `x` over the words of `row`: the linear form `row` at `x`.
#[inline]
pub fn parity(row: &[u64], x: &[u64]) -> u64 {
    let mut acc = 0u64;
    for (a, b) in row.iter().zip(x) {
        acc ^= a & b;
    }
    u64::from(acc.count_ones() & 1)
}

/// The product of the matrix of the first `n` rows of `rows`, `words` words each, and `x`: bit
/// `r` of the output is the linear form of row `r` at `x`.
pub fn mat_vec<const O: usize>(rows: &[u64], words: usize, n: usize, x: &[u64]) -> [u64; O] {
    debug_assert!(n <= 64 * O && x.len() >= words);
    let mut out = [0u64; O];
    for (r, row) in rows.chunks_exact(words).take(n).enumerate() {
        out[r / 64] |= parity(row, x) << (r % 64);
    }
    out
}

/// Bit `i` of `v`.
#[inline(always)]
pub fn bit(v: &[u64], i: usize) -> u64 {
    (v[i / 64] >> (i % 64)) & 1
}

/// Sets bit `i` of `v` to `b` (a bit), which must be zero before.
#[inline(always)]
pub fn set_bit(v: &mut [u64], i: usize, b: u64) {
    v[i / 64] |= b << (i % 64);
}

/// Writes the `n` bits of `value` (below 64) into `v` from bit `start` on, where they are zero.
#[inline]
pub fn put_bits(v: &mut [u64], start: usize, value: u64, n: usize) {
    debug_assert!(n < 64 && value >> n == 0);
    let (w, s) = (start / 64, start % 64);
    v[w] |= value << s;
    if s + n > 64 {
        v[w + 1] |= value >> (64 - s);
    }
}

/// The `n` bits of `v` from bit `start` on, `n` below 64.
#[cfg(test)]
pub(crate) fn get_bits(v: &[u64], start: usize, n: usize) -> u64 {
    debug_assert!(n < 64);
    let (w, s) = (start / 64, start % 64);
    let mut x = v[w] >> s;
    if s + n > 64 {
        x |= v[w + 1] << (64 - s);
    }
    x & ((1 << n) - 1)
}

/// The polynomial product of `a`, of `a_bits` bits (below 64), and `b`, whose product fits in
/// the words of the output.
pub fn poly_mul_small<const O: usize>(a: u64, a_bits: usize, b: &[u64]) -> [u64; O] {
    debug_assert!(a_bits < 64 && b.len() <= O);
    let mut out = [0u64; O];
    for i in 0..a_bits {
        // every word of b shifted by i, masked by bit i of a, with no index that could panic: a
        // path to the panic handler that the assembly checker would read through
        let mask = Mask::lsb(a >> i).select(u64::MAX, 0);
        for (o, &bw) in out.iter_mut().zip(b) {
            *o ^= (bw << i) & mask;
        }
        if i > 0 {
            for (o, &bw) in out.iter_mut().skip(1).zip(b) {
                *o ^= (bw >> (64 - i)) & mask;
            }
        }
    }
    out
}

/// `a mod m` for the modulus `m` of degree `d` (at most 16) and `a` of fewer than `2 d` bits.
#[inline]
pub fn reduce_small(a: u64, m: u64, d: usize) -> u64 {
    let mut a = a;
    for bit in (d..2 * d).rev() {
        a ^= Mask::lsb(a >> bit).select(m << (bit - d), 0);
    }
    a
}

/// The $`\lambda`$ bits of `v` as little-endian bytes into `out`.
#[inline]
pub fn to_bytes(v: &[u64], out: &mut [u8]) {
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (v[i / 8] >> (8 * (i % 8))) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::faest::tables::{
        T128F, T128S, T192F, T192S, T256F, T256S, TEM192F, TEM192S, Tables,
    };
    use alloc::{vec, vec::Vec};

    /// A polynomial over GF(2) of any degree, bit `i` the coefficient of `x^i`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Poly(Vec<u64>);

    impl Poly {
        fn from_words(w: &[u64]) -> Self {
            let mut p = Self(w.to_vec());
            p.trim();
            p
        }

        fn monomial(i: usize) -> Self {
            let mut w = vec![0u64; i / 64 + 1];
            w[i / 64] = 1 << (i % 64);
            Self(w)
        }

        fn trim(&mut self) {
            while self.0.last() == Some(&0) {
                self.0.pop();
            }
        }

        fn degree(&self) -> Option<usize> {
            let top = self.0.len().checked_sub(1)?;
            Some(64 * top + 63 - self.0[top].leading_zeros() as usize)
        }

        fn bit(&self, i: usize) -> u64 {
            self.0.get(i / 64).map_or(0, |w| (w >> (i % 64)) & 1)
        }

        fn xor_shifted(&mut self, other: &Self, shift: usize) {
            let need = other.0.len() + shift / 64 + 1;
            if self.0.len() < need {
                self.0.resize(need, 0);
            }
            let (ws, bs) = (shift / 64, shift % 64);
            for (i, &w) in other.0.iter().enumerate() {
                self.0[i + ws] ^= w << bs;
                if bs > 0 {
                    self.0[i + ws + 1] ^= w >> (64 - bs);
                }
            }
            self.trim();
        }

        fn mul(&self, other: &Self) -> Self {
            let mut out = Self(Vec::new());
            for i in 0..=self.degree().unwrap_or(0) {
                if self.bit(i) == 1 {
                    out.xor_shifted(other, i);
                }
            }
            out
        }

        fn rem(&self, m: &Self) -> Self {
            let dm = m.degree().expect("a modulus");
            let mut r = self.clone();
            while let Some(d) = r.degree() {
                if d < dm {
                    break;
                }
                r.xor_shifted(m, d - dm);
            }
            r
        }
    }

    /// The field polynomial of FAEST at `lambda`.
    fn field_poly(lambda: usize) -> Poly {
        let low: &[usize] = match lambda {
            128 => &[7, 2, 1, 0],
            192 => &[7, 2, 1, 0],
            256 => &[10, 5, 2, 0],
            _ => unreachable!(),
        };
        let mut p = Poly::monomial(lambda);
        for &e in low {
            p.xor_shifted(&Poly::monomial(e), 0);
        }
        p
    }

    /// The degrees of the tree moduli of a parameter set: k for the first tau1, k - 1 after.
    fn degrees(lambda: usize, tau: usize, w_grind: usize) -> Vec<usize> {
        let n_delta = lambda - w_grind;
        let (tau1, k) = (n_delta % tau, n_delta / tau + 1);
        (0..tau).map(|i| if i < tau1 { k } else { k - 1 }).collect()
    }

    /// Column `j` of the matrix `rows` (`n` rows of `words` words): bit `r` is bit `j` of row `r`.
    fn column(rows: &[u64], words: usize, n: usize, j: usize) -> Poly {
        let mut c = vec![0u64; n.div_ceil(64)];
        for (r, row) in rows.chunks_exact(words).take(n).enumerate() {
            set_bit(&mut c, r, bit(row, j));
        }
        Poly::from_words(&c)
    }

    /// Appendix B.6: the moduli multiply to M_tree, W_crt lifts residues to the unique
    /// representative of degree below n_delta, and the bilinear identity (3) holds on every basis
    /// pair (x^i, e_j).
    fn check(t: &Tables, lambda: usize, tau: usize) {
        let w_grind = t.w_grind;
        let n_delta = lambda - w_grind;
        let degs = degrees(lambda, tau, w_grind);
        assert_eq!(degs.iter().sum::<usize>(), n_delta);
        let moduli: Vec<Poly> = t.moduli.iter().map(|&m| Poly::from_words(&[m])).collect();
        assert_eq!(moduli.len(), tau);
        for (m, &d) in moduli.iter().zip(&degs) {
            assert_eq!(m.degree(), Some(d));
        }
        let m_tree = moduli.iter().fold(Poly::monomial(0), |acc, m| acc.mul(m));
        assert_eq!(m_tree, Poly::from_words(t.m_tree));
        // the CRT lift of residue bit b of tree i is x^b modulo M_i and 0 modulo the others
        let lifts: Vec<Poly> = (0..n_delta)
            .map(|j| column(t.w_crt, t.w_crt_words, lambda, j))
            .collect();
        let mut j = 0;
        for (i, &d) in degs.iter().enumerate() {
            for b in 0..d {
                let lift = &lifts[j];
                assert!(lift.degree().is_none_or(|deg| deg < n_delta));
                for (t2, m) in moduli.iter().enumerate() {
                    let want = if t2 == i {
                        Poly::monomial(b)
                    } else {
                        Poly(Vec::new())
                    };
                    assert_eq!(
                        lift.rem(m),
                        want,
                        "lift of bit {b} of tree {i}, modulo tree {t2}"
                    );
                }
                j += 1;
            }
        }
        // (3) on the basis pairs
        let p = field_poly(lambda);
        let f_cols: Vec<Poly> = (0..lambda)
            .map(|i| column(t.f, t.f_words, t.n_mult, i))
            .collect();
        let g_cols: Vec<Poly> = (0..n_delta)
            .map(|j| column(t.g, t.g_words, t.n_mult, j))
            .collect();
        for (i, f_col) in f_cols.iter().enumerate() {
            let u = Poly::monomial(i);
            for (j, delta) in lifts.iter().enumerate() {
                let want = u.mul(delta).rem(&p);
                // the residues of the product modulo each tree modulus
                let mut res = [0u64; LAMBDA_WORDS];
                let mut at = 0;
                for (m, &d) in moduli.iter().zip(&degs) {
                    let r = u.rem(m).mul(&delta.rem(m)).rem(m);
                    put_bits(&mut res, at, r.0.first().copied().unwrap_or(0), d);
                    at += d;
                }
                // the outputs of the gates: (F x^i) AND (G e_j)
                let mut gates = [0u64; GATE_WORDS];
                for (w, g) in gates.iter_mut().enumerate() {
                    let a = f_col.0.get(w).copied().unwrap_or(0);
                    let b = g_cols[j].0.get(w).copied().unwrap_or(0);
                    *g = a & b;
                }
                let tree: Bits = mat_vec(t.w_tree, t.w_tree_words, lambda, &res);
                let gate: Bits = mat_vec(t.w_gate, t.w_gate_words, lambda, &gates);
                let got: Vec<u64> = tree.iter().zip(&gate).map(|(a, b)| a ^ b).collect();
                assert_eq!(Poly::from_words(&got), want, "pair (x^{i}, e_{j})");
            }
        }
    }

    #[test]
    fn the_tables_of_128_satisfy_b6() {
        check(&T128S, 128, 11);
        check(&T128F, 128, 17);
    }

    #[test]
    fn the_tables_of_192_satisfy_b6() {
        check(&T192S, 192, 16);
        check(&T192F, 192, 24);
        check(&TEM192S, 192, 16);
        check(&TEM192F, 192, 25);
    }

    #[test]
    fn the_tables_of_256_satisfy_b6() {
        check(&T256S, 256, 22);
        check(&T256F, 256, 33);
    }

    #[test]
    fn small_polynomials() {
        // (x + 1)(x^2 + x + 1) = x^3 + 1, and x^4 mod (x^3 + x + 1) = x^2 + x
        let p: [u64; 1] = poly_mul_small(0b11, 2, &[0b111]);
        assert_eq!(p, [0b1001]);
        assert_eq!(reduce_small(0b10000, 0b1011, 3), 0b110);
        let mut v = [0u64; 2];
        put_bits(&mut v, 60, 0b1011, 4);
        assert_eq!(get_bits(&v, 60, 4), 0b1011);
        assert_eq!(v, [0xb << 60, 0]);
        // across a word boundary
        let mut w = [0u64; 3];
        put_bits(&mut w, 126, 0b1011, 4);
        assert_eq!(get_bits(&w, 126, 4), 0b1011);
    }
}
