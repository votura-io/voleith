//! The Rijndael gadget at every level, as FAEST-EM's one-way function.
//!
//! Each statement is checked by the plain evaluation, proved and verified under both profiles, and
//! a false instance proved by a prover that skips its checks is rejected. One crate per gadget, so
//! that the gadgets' tests compile in parallel (`tests/gadgets_*.rs`).

use rand::{RngExt, SeedableRng, rngs::StdRng};
use voleith::{
    Challenge, Error, Eval, L128, Level, Profile, Statement,
    level::{L192, L256},
    prove, verify,
};

/// Knowledge of `k` with `Rijndael_x(k) xor k = y`, the one-way function of FAEST-EM, as a
/// statement of voleith's own proofs: the gadget alone, without FAEST-EM's check that the witness
/// is bits or its key space.
struct EmOwf {
    layout: voleith::gadgets::em::Layout,
    x: Vec<u8>,
    y: Vec<u8>,
}

impl Statement for EmOwf {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        self.layout.witness_bits()
    }

    fn degree(&self) -> usize {
        7
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/em-owf");
        out.extend_from_slice(&self.x);
        out.extend_from_slice(&self.y);
    }

    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        voleith::gadgets::em::constrain_owf(e, &self.layout, 0, &self.x, &self.y);
    }
}

/// The Rijndael gadget of FAEST-EM proves and verifies under both profiles of the level `L`, with
/// a key whose bits 0 and 1 are both set, and the prover refuses a false witness.
fn em_owf_at<L: Level>(layout: voleith::gadgets::em::Layout) {
    use voleith::gadgets::em;
    let mut rng = StdRng::seed_from_u64(L::LAMBDA as u64 + 1);
    let n = layout.key_bytes();
    let (mut key, mut x) = (vec![0u8; n], vec![0u8; n]);
    rng.fill(&mut key[..]);
    rng.fill(&mut x[..]);
    key[0] |= 0b11;
    let mut y = vec![0u8; layout.output_bytes()];
    em::owf(&layout, &key, &x, &mut y);
    let mut w = vec![0u8; layout.witness_bits() / 8];
    em::write_witness(&layout, &key, &x, &mut w, 0);
    let st = EmOwf { layout, x, y };
    for profile in Profile::<L>::ALL {
        let proof = prove(&profile, &st, &w, b"em", &mut rng).expect("a proof");
        assert_eq!(verify(&profile, &st, b"em", &proof), Ok(()));
        assert!(verify(&profile, &st, b"en", &proof).is_err());
    }
    // a bit of the key, of the first and of the last committed state, flipped
    for bit in [3, 8 * n + 5, layout.witness_bits() - 2] {
        let mut false_w = w.clone();
        false_w[bit / 8] ^= 1 << (bit % 8);
        assert!(
            matches!(
                prove(&Profile::<L>::FAST, &st, &false_w, b"em", &mut rng),
                Err(Error::WitnessDoesNotSatisfy(_))
            ),
            "bit {bit} flipped"
        );
    }
}

#[test]
fn the_em_gadget_proves_at_every_level() {
    use voleith::gadgets::em::Layout as EmLayout;
    em_owf_at::<L128>(EmLayout::EM128);
    em_owf_at::<L192>(EmLayout::EM192);
    em_owf_at::<L256>(EmLayout::EM256);
    // Rijndael-128 at the higher levels too: the gadget works in any field
    em_owf_at::<L256>(EmLayout::EM128);
}
