//! The AES gadget at every level, as FAEST's one-way function.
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

/// Knowledge of an AES key with `AES_k(x) = y` (and `AES_k(x xor 1)` at 192 and 256), the one-way
/// function of FAEST, as a statement of voleith's own proofs: the AES gadget alone, without
/// FAEST's check that the witness is bits (voleith's VOLE commits to bits) or its key space.
struct AesOwf {
    layout: voleith::gadgets::aes::Layout,
    x: [u8; 16],
    y: Vec<u8>,
}

impl Statement for AesOwf {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        self.layout.witness_bits()
    }

    fn degree(&self) -> usize {
        7
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/aes-owf");
        out.extend_from_slice(&self.x);
        out.extend_from_slice(&self.y);
    }

    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        voleith::gadgets::aes::constrain_owf(e, &self.layout, 0, &self.x, &self.y);
    }
}

/// The AES gadget proves and verifies under both profiles of the level `L`, with a key whose
/// bits 0 and 1 are both set (outside FAEST's key space, inside the gadget's), and the prover
/// refuses a false witness.
fn aes_owf_at<L: Level>(layout: voleith::gadgets::aes::Layout) {
    use voleith::gadgets::aes;
    let mut rng = StdRng::seed_from_u64(L::LAMBDA as u64);
    let mut key = vec![0u8; layout.key_bytes()];
    rng.fill(&mut key[..]);
    key[0] |= 0b11;
    let x: [u8; 16] = rng.random();
    let mut y = vec![0u8; layout.output_bytes()];
    aes::owf(&layout, &key, &x, &mut y);
    let st = AesOwf { layout, x, y };
    let mut w = vec![0u8; layout.witness_bits() / 8];
    aes::write_witness(&layout, &key, &x, &mut w, 0);
    for profile in Profile::<L>::ALL {
        let proof = prove(&profile, &st, &w, b"aes", &mut rng).expect("a proof");
        assert_eq!(verify(&profile, &st, b"aes", &proof), Ok(()));
        assert!(verify(&profile, &st, b"aez", &proof).is_err());
    }
    // a bit of the key, of a committed word of the schedule and of a committed state, flipped
    for bit in [3, 8 * layout.key_bytes() + 5, layout.key_witness_bits() + 9] {
        let mut false_w = w.clone();
        false_w[bit / 8] ^= 1 << (bit % 8);
        assert!(
            matches!(
                prove(&Profile::<L>::FAST, &st, &false_w, b"aes", &mut rng),
                Err(Error::WitnessDoesNotSatisfy(_))
            ),
            "bit {bit} flipped"
        );
    }
}

#[test]
fn the_aes_gadget_proves_at_every_level() {
    use voleith::gadgets::aes::Layout as AesLayout;
    aes_owf_at::<L128>(AesLayout::AES128);
    aes_owf_at::<L192>(AesLayout::AES192);
    aes_owf_at::<L256>(AesLayout::AES256);
    // AES-128 at the higher levels too: the gadget works in any field
    aes_owf_at::<L256>(AesLayout::AES128);
}
