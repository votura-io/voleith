//! The statement of a FAEST or FAEST-EM signature: knowledge of the key of a public key
//! (specification, Fig. 7.18 and 7.19), as constraints for voleith's evaluators.

use super::Owf as Function;
use crate::{
    cs::{Challenge, Eval, Statement},
    gadgets::{aes, em},
    level::Level,
};
use alloc::vec::Vec;

/// The constraints of FAEST v3's proof, in its order: each witness bit is a bit,
/// $`w_0 w_1 = 0`$ (the key space less one bit), then the constraints of the one-way function's
/// gadget, AES or Rijndael-EM, all of degree 7 once lifted.
pub(crate) struct Owf<'a> {
    pub(crate) function: Function,
    pub(crate) input: &'a [u8],
    pub(crate) output: &'a [u8],
}

/// The degree of the constraints, $`d_{zk}`$.
const DEGREE: usize = super::D_ZK;

impl Statement for Owf<'_> {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        self.function.witness_bits()
    }

    fn degree(&self) -> usize {
        DEGREE
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        // FAEST hashes its public key into µ itself: not called by `faest`
        out.extend_from_slice(b"FAEST v3 OWF");
        out.extend_from_slice(self.input);
        out.extend_from_slice(self.output);
    }

    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    // inline, so that the products of the bit checks inline into the kernel that runs the
    // constraints (`proof::Constraints`)
    #[inline(always)]
    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        // w_i (1 + w_i) = 0: the CRT-based commitment needs the check that the witness is bits
        for i in 0..self.function.witness_bits() {
            let w = e.bit(i);
            let c = e.mul(w, e.not(w));
            e.constrain_zero(c);
        }
        // the key space: bits 0 and 1 of the key not both set
        let c = e.mul(e.bit(0), e.bit(1));
        e.constrain_zero(c);
        match &self.function {
            Function::Aes(layout) => {
                let input: &[u8; 16] = self.input.try_into().expect("a block");
                aes::constrain_owf(e, layout, 0, input, self.output);
            }
            Function::Em(layout) => em::constrain_owf(e, layout, 0, self.input, self.output),
        }
    }
}
