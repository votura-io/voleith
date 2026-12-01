//! The random oracles of FAEST at $`\lambda = 128`$ (faest-rs
//! `random_oracles::RandomOracleShake128`): SHAKE128 of the input followed by one separator byte,
//! `0` for `H0`, `1` for `H1`, `3` for `H3`, `4` for `H4` and `8 + i` for `H2^i`.

use shake::{
    Shake128, Shake128Reader,
    digest::{ExtendableOutput, Update, XofReader},
};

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
}

/// An oracle being fed.
#[derive(Clone)]
pub struct Hasher {
    oracle: Oracle,
    shake: Shake128,
}

impl Hasher {
    /// A fresh call of `oracle`.
    pub fn new(oracle: Oracle) -> Self {
        Self {
            oracle,
            shake: Shake128::default(),
        }
    }

    /// Absorbs `data`.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.shake.update(data);
    }

    /// Appends the separator and returns the output stream.
    pub fn finish(mut self) -> Reader {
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

/// The output stream of an oracle call.
pub struct Reader(Shake128Reader);

impl Reader {
    /// Fills `out` with the next output bytes.
    #[inline]
    pub fn read(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
