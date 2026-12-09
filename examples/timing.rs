//! A quick timing probe of the proof system on the SHAKE256 preimage statement (not the
//! benchmark: see benches/voleith.rs).
use std::time::Instant;

use rand::{RngExt, SeedableRng, rngs::StdRng};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use voleith::{
    Challenge, Eval, L128, Level, Profile, Shape, Statement,
    gadgets::keccak::{
        Byte, Layout, constrain_permutation, shake256_block, shake256_input, write_state,
    },
    prove, verify,
};

struct Preimage {
    layout: Layout,
    y: [u8; 32],
}
impl Statement for Preimage {
    type Prepared<L: Level> = ();
    fn witness_bits(&self) -> usize {
        320 + self.layout.committed_bits()
    }
    fn degree(&self) -> usize {
        self.layout.degree()
    }
    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.y);
    }
    fn prepare<L: Level>(&self, _c: &Challenge<L>) {}
    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        let input: Vec<Byte> = (0..40).map(|i| Byte::Witness(8 * i)).collect();
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.layout, state, 320, 256);
        for (i, v) in out.iter().enumerate() {
            let bit = e.constant_bit((self.y[i / 8] >> (i % 8)) & 1);
            let c = e.add(*v, bit);
            e.constrain_zero(c);
        }
        // back to the evaluator, which wipes the prover's values (`Eval::take_vals`)
        e.give_vals(out);
    }
}

fn main() {
    let mut rng = StdRng::seed_from_u64(1);
    let x: [u8; 40] = core::array::from_fn(|_| rng.random());
    let mut y = [0u8; 32];
    let mut h = Shake256::default();
    h.update(&x);
    h.finalize_xof().read(&mut y);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let st = Preimage { layout, y };
        let mut w = vec![0u8; st.witness_bits() / 8];
        w[..40].copy_from_slice(&x);
        let (committed, _) = layout.witness(&shake256_block(&x));
        for (k, s) in committed.iter().enumerate() {
            write_state(&mut w, 320 + 1600 * k, s);
        }
        for profile in Profile::<L128>::ALL {
            let shape = Shape::new(profile, st.witness_bits(), st.degree()).unwrap();
            let n = 5;
            let t = Instant::now();
            let mut proof = Vec::new();
            for _ in 0..n {
                proof = prove(&profile, &st, &w, b"", &mut rng).unwrap();
            }
            let tp = t.elapsed() / n;
            let t = Instant::now();
            for _ in 0..n {
                verify(&profile, &st, b"", &proof).unwrap();
            }
            let tv = t.elapsed() / n;
            println!(
                "degree {:2} {}: ell = {} bits, proof {} bytes, prove {:?}, verify {:?}",
                layout.degree(),
                profile.name(),
                st.witness_bits(),
                shape.proof_bytes(),
                tp,
                tv
            );
        }
    }
}
