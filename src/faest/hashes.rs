//! The hashes that FAEST v3 adds: `VOLEHash` of four outputs over field elements (specification,
//! Section 4.2.3) and `H5` of the gate labels (Section 3.3).

use crate::{
    field::{Field, Products, WithProducts},
    level::{Bytes, Level},
    oracle::Oracle,
    prg::Iv,
};

/// `VOLEHash(chall1, (x0, x1))`: with `chall1` read as $`r_0, \dots, r_3, s_0, \dots, s_3`$
/// ($`\lambda`$ bits each) and $`t`$ (64 bits), $`y_j`$ the polynomial of the elements of `x0` at
/// $`s_j`$ ($`s_4 = t`$, Horner's rule, the first element the highest coefficient) and
/// $`h_i = r_i y_0 + y_{i+1} + x_1[i]`$.
pub(crate) fn vole_hash<F: Field>(
    chall1: &[u8],
    x0: impl Iterator<Item = F>,
    x1: &[F; 4],
) -> [F; 4] {
    let n = F::BYTES;
    debug_assert_eq!(chall1.len(), 8 * n + 8);
    let r: [F; 4] = core::array::from_fn(|i| F::from_le_slice(&chall1[i * n..(i + 1) * n]));
    let s: [F; 5] = core::array::from_fn(|i| {
        if i < 4 {
            F::from_le_slice(&chall1[(4 + i) * n..(5 + i) * n])
        } else {
            F::from_u64(u64::from_le_bytes(
                chall1[8 * n..8 * n + 8].try_into().expect("8 bytes"),
            ))
        }
    });
    let y = F::with_products(Chains { s, x0 });
    core::array::from_fn(|i| r[i] * y[0] + y[i + 1] + x1[i])
}

/// The five chains of [`vole_hash`] with the products of this processor: four in one call of the
/// kernel that makes four products in step, and the fifth on its own. With one product at a time,
/// each a call of its own in the larger fields, the VOLE check of a signature with FAEST-EM-192f
/// (`VOLEITH_TRACE`) took 213 µs on an AMD EPYC (Zen 3) with the products of 0.3.3 and 247 µs with
/// those in vector registers, and it takes 163 to 169 µs this way.
struct Chains<F, I> {
    s: [F; 5],
    x0: I,
}

impl<F: Field, I: Iterator<Item = F>> WithProducts<F> for Chains<F, I> {
    type Output = [F; 5];
    #[inline]
    fn run<P: Products<F>>(self, p: P) -> [F; 5] {
        let s4 = [self.s[0], self.s[1], self.s[2], self.s[3]];
        let mut y4 = [F::ZERO; 4];
        let mut y = F::ZERO;
        for x in self.x0 {
            let t = p.mul4(&y4, &s4);
            y4 = t.map(|v| v + x);
            y = p.mul(y, self.s[4]) + x;
        }
        [y4[0], y4[1], y4[2], y4[3], y]
    }
}

/// `H5(iv, e, L)`: the first `N_MASK` = 10 bits of the XOF of `iv ‖ e ‖ L ‖ 5`, `e` in 32 bits
/// little endian and `L` of $`\lambda`$ bits, one at a time: the reference of [`h5_many`] in the
/// tests.
#[cfg(test)]
pub(crate) fn h5<L: Level>(iv: &Iv, e: u32, label: &[u8]) -> u16 {
    let mut h = crate::oracle::XofHasher::<L::Xof>::new(Oracle::H5);
    h.update(iv);
    h.update(&e.to_le_bytes());
    h.update(label);
    let out = h.finish_array::<2>();
    u16::from_le_bytes(out) & ((1 << super::N_MASK) - 1)
}

/// The bytes of an input of `H5` at the largest level: `iv`, `e` and a label of 256 bits.
const H5_INPUT: usize = 16 + 4 + 32;

/// [`h5`] of up to four gates at once, as many in step as the processor hashes
/// (`Level::hash_many`): `H5(iv, es[k], labels[k])` into `out[k]`. The labels may be secret: the
/// inputs are wiped after.
pub(crate) fn h5_many<L: Level>(iv: &Iv, es: &[u32], labels: &[&[u8]], out: &mut [u16]) {
    let n = es.len();
    debug_assert!(n <= 4 && labels.len() == n && out.len() == n);
    let lb = L::LAMBDA / 8;
    let mut inputs = [[0u8; H5_INPUT]; 4];
    for ((input, &e), label) in inputs.iter_mut().zip(es).zip(labels) {
        input[..16].copy_from_slice(iv);
        input[16..20].copy_from_slice(&e.to_le_bytes());
        input[20..20 + lb].copy_from_slice(label);
    }
    let msgs: [&[u8]; 4] = core::array::from_fn(|k| &inputs[k][..20 + lb]);
    let mut outs = [L::Com::ZERO; 4];
    L::hash_many(&msgs[..n], Oracle::H5 as u8, &mut outs[..n]);
    for (o, h) in out.iter_mut().zip(&outs) {
        let b = h.as_bytes();
        *o = u16::from_le_bytes([b[0], b[1]]) & ((1 << super::N_MASK) - 1);
    }
    zeroize::Zeroize::zeroize(&mut inputs);
    for h in outs.iter_mut() {
        zeroize::Zeroize::zeroize(h.as_bytes_mut());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::level::{L128, L192, L256};
    use alloc::{vec, vec::Vec};

    fn many_is_one<L: Level>() {
        let iv = [9u8; 16];
        let labels: Vec<Vec<u8>> = (0..4u8).map(|k| vec![k ^ 0x5a; L::LAMBDA / 8]).collect();
        for n in 1..=4 {
            let es: Vec<u32> = (0..n as u32).map(|k| 300 + k).collect();
            let refs: Vec<&[u8]> = labels[..n].iter().map(Vec::as_slice).collect();
            let mut out = vec![0u16; n];
            h5_many::<L>(&iv, &es, &refs, &mut out);
            for k in 0..n {
                assert_eq!(
                    out[k],
                    h5::<L>(&iv, es[k], &labels[k]),
                    "{n} at once, gate {k}"
                );
            }
        }
    }

    #[test]
    fn h5_of_several_gates_is_h5_of_each() {
        many_is_one::<L128>();
        many_is_one::<L192>();
        many_is_one::<L256>();
    }
}
