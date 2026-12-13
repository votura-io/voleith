//! The random oracles of FAEST (faest-rs `random_oracles`): an XOF of the input followed by one
//! separator byte, `0` for `H0`, `1` for `H1`, `3` for `H3`, `4` for `H4` and `8 + i` for `H2^i`.
//! The XOF is SHAKE128 at $`\lambda = 128`$ ([`Hasher`]) and SHAKE256 at $`192`$ and $`256`$.

use shake::{
    Shake128, Shake128Reader, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// The XOF of the oracles of a level: SHAKE128 at $`\lambda = 128`$, SHAKE256 at $`192`$ and
/// $`256`$.
pub trait Xof: Default + Clone + Update + ExtendableOutput + Send + Sync {}

impl Xof for Shake128 {}

impl Xof for Shake256 {}

/// The separators of the oracles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Oracle {
    /// `H0`: the universal hash keys of the leaf commitments, from the IV.
    H0 = 0,
    /// `H1`: the commitments of the vector commitment.
    H1 = 1,
    /// `H2^0`: $`\mu`$, the hash of the statement.
    H2_0 = 8,
    /// `H2^1`: `chall1`.
    H2_1 = 9,
    /// `H2^2`: `chall2`.
    H2_2 = 10,
    /// `H2^3`: `chall3`.
    H2_3 = 11,
    /// `H3`: the root seed and `iv_pre`.
    H3 = 3,
    /// `H4`: the IV.
    H4 = 4,
    /// `H5`: the hashes of the gate labels of FAEST v3's CRT-based masks ([`crate::faest`]).
    H5 = 5,
}

/// An oracle being fed, over the XOF `X`.
#[derive(Clone)]
pub struct XofHasher<X: Xof> {
    oracle: Oracle,
    shake: X,
}

/// An oracle of $`\lambda = 128`$ being fed: over SHAKE128.
pub type Hasher = XofHasher<Shake128>;

impl<X: Xof> XofHasher<X> {
    /// A fresh call of `oracle`.
    pub fn new(oracle: Oracle) -> Self {
        Self {
            oracle,
            shake: X::default(),
        }
    }

    /// Absorbs `data`.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.shake.update(data);
    }

    /// Appends the separator and returns the output stream.
    pub fn finish(mut self) -> Reader<X::Reader> {
        self.shake.update(&[self.oracle as u8]);
        Reader(self.shake.finalize_xof())
    }

    /// The first `N` output bytes.
    pub fn finish_array<const N: usize>(self) -> [u8; N] {
        let mut out = [0u8; N];
        self.finish().read(&mut out);
        out
    }
}

/// The permutation that hashes several inputs at once on this processor, as H1 hashes the leaf
/// commitments of the instances and the prover grinds `chall3`: `"avx2"` (four states in the
/// registers of AVX2, on x86-64), `"sha3"` (two with the SHA3 instructions of AArch64, keccak's
/// own) or `"keccak"` (keccak's, one state at a time, the choice on x86-64 with
/// `--cfg voleith_portable`).
pub fn backend() -> &'static str {
    crate::sponge::backend()
}

/// Several calls of `oracle` on inputs of the same length, the first `N` bytes of each into the
/// same place of `out`, as many in step as the processor allows (four with AVX2 on x86-64, two
/// with the SHA3 instructions of AArch64): as H1 hashes the leaf commitments of the instances.
/// Public for the benchmarks.
///
/// # Panics
/// If the inputs do not all have the same length, `out` is not as long as `inputs`, or `N` is
/// above 168.
#[doc(hidden)]
pub fn hash_many<const N: usize>(oracle: Oracle, inputs: &[&[u8]], out: &mut [[u8; N]]) {
    crate::sponge::hash_many::<{ crate::sponge::RATE_128 }, N>(inputs, oracle as u8, out);
}

/// Keccak-f\[1600\] on four states, word `j` of state `k` in `s[j][k]`: with AVX2 where the
/// processor has it, else one state at a time. Public for the assembly checker.
#[doc(hidden)]
#[inline]
pub fn f1600_x4(s: &mut [[u64; 4]; 25]) {
    crate::sponge::f1600_x4(s);
}

/// The output stream of an oracle call, of SHAKE128's by default.
pub struct Reader<R: XofReader = Shake128Reader>(R);

impl<R: XofReader> Reader<R> {
    /// Fills `out` with the next output bytes.
    #[inline]
    pub fn read(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// The known answers of faest-rs `random_oracles::test::test_h0_128` and `test_h1_128`.
    #[test]
    fn faest_known_answers() {
        let mut h0 = Hasher::new(Oracle::H0);
        h0.update(&hex("e1523a8980c16283cbc85e71703a04d1"));
        let mut out = [0u8; 48];
        h0.finish().read(&mut out);
        assert_eq!(
            out.to_vec(),
            hex(concat!(
                "cbbf57a90b618753c6970423e70c5f230607fe367199e52a875d506974b32bda",
                "4bca01fc296018d6f1146d59474b7943"
            ))
        );
        let mut h1 = Hasher::new(Oracle::H1);
        h1.update(&hex("d2331c8bd91b1e0156590944472d2dd3"));
        let mut out = [0u8; 32];
        h1.finish().read(&mut out);
        assert_eq!(
            out.to_vec(),
            hex("93e35fee7382c6ce22e934494abf2c901c58b51aa3402424d27da58e5c4fddd9")
        );
    }

    /// The known answer of faest-rs `random_oracles::test::test_h1_256`, over SHAKE256.
    #[test]
    fn faest_known_answer_over_shake256() {
        let mut h1 = XofHasher::<Shake256>::new(Oracle::H1);
        h1.update(&hex("d5b25115aa4c5b3c1a962095cddb31ba"));
        let out = h1.finish_array::<64>();
        assert_eq!(
            out.to_vec(),
            hex(concat!(
                "897e86b9697f4c2d6b267671f24319570127162b3bd5f56d3049c45c02420bd0",
                "56be22f4a056d4a51fb1e8255343137ee45f12c734774a4cbce735d0b6746d01"
            ))
        );
    }
}
