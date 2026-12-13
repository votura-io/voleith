//! The SHAKE256 gadget at every level: one block (both layouts) against RustCrypto's SHAKE256.
//!
//! Each statement is checked by the plain evaluation, proved and verified under both profiles, and
//! a false instance proved by a prover that skips its checks is rejected. One crate per gadget, so
//! that the gadgets' tests compile in parallel (`tests/gadgets_*.rs`).

use rand::{RngExt, SeedableRng, rngs::StdRng};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use voleith::{
    Challenge, Error, Eval, L128, Level, Profile, Statement,
    cs::CheckEval,
    gadgets::keccak::{
        Byte, Layout, constrain_permutation, shake256_block, shake256_input, write_state,
    },
    level::{L192, L256},
    proof::prove_unchecked,
    prove, verify,
};

fn shake256(input: &[u8], n: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(input);
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

/// Knowledge of a 40-byte `x` with `SHAKE256(x)[..32] = y`.
struct Preimage {
    layout: Layout,
    y: [u8; 32],
}

const X_BYTES: usize = 40;

impl Statement for Preimage {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        8 * X_BYTES + self.layout.committed_bits()
    }

    fn degree(&self) -> usize {
        self.layout.degree()
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/shake256-preimage");
        out.push(self.layout.degree() as u8);
        out.extend_from_slice(&self.y);
    }

    fn prepare<L: Level>(&self, _c: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        let input: Vec<Byte> = (0..X_BYTES).map(|i| Byte::Witness(8 * i)).collect();
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.layout, state, 8 * X_BYTES, 256);
        for (i, v) in out.iter().enumerate() {
            let bit = e.constant_bit((self.y[i / 8] >> (i % 8)) & 1);
            let c = e.add(*v, bit);
            e.constrain_zero(c);
        }
        e.give_vals(out);
    }
}

fn preimage_witness(layout: &Layout, x: &[u8; X_BYTES]) -> Vec<u8> {
    let st = Preimage {
        layout: *layout,
        y: [0; 32],
    };
    let mut w = vec![0u8; st.witness_bits() / 8];
    w[..X_BYTES].copy_from_slice(x);
    let (committed, _) = layout.witness(&shake256_block(x));
    for (k, s) in committed.iter().enumerate() {
        write_state(&mut w, 8 * X_BYTES + 1600 * k, s);
    }
    w
}

fn shake256_preimage_under_both_layouts_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x7368_616b);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let x: [u8; X_BYTES] = core::array::from_fn(|_| rng.random());
        let y: [u8; 32] = shake256(&x, 32).try_into().unwrap();
        let st = Preimage { layout, y };
        let w = preimage_witness(&layout, &x);
        let mut check = CheckEval::<L::Field>::new(&w, st.degree() as u32);
        st.constraints::<L, _>(&(), &mut check);
        assert_eq!(check.first_failure(), None);
        assert_eq!(check.count(), layout.committed_bits() + 256);
        for profile in Profile::<L>::ALL {
            let proof = prove(&profile, &st, &w, b"", &mut rng).expect("prove");
            assert_eq!(
                verify(&profile, &st, b"", &proof),
                Ok(()),
                "{:?} {}",
                layout.degree(),
                profile.name()
            );
        }
        // another output: the honest prover refuses, the cheating prover's proof is rejected
        let mut wrong = y;
        wrong[31] ^= 0x40;
        let false_st = Preimage { layout, y: wrong };
        assert!(matches!(
            prove(&Profile::<L>::FAST, &false_st, &w, b"", &mut rng),
            Err(Error::WitnessDoesNotSatisfy(_))
        ));
        let forged = prove_unchecked(&Profile::<L>::FAST, &false_st, &w, b"", &mut rng).unwrap();
        assert_eq!(
            verify(&Profile::<L>::FAST, &false_st, b"", &forged),
            Err(Error::Rejected)
        );
        // a committed intermediate state off by one bit: refused by the plain check
        let mut bad = w.clone();
        bad[X_BYTES + 100] ^= 1;
        let mut check = CheckEval::<L::Field>::new(&bad, st.degree() as u32);
        st.constraints::<L, _>(&(), &mut check);
        assert!(check.first_failure().is_some());
    }
}

#[test]
fn shake256_preimage_under_both_layouts() {
    shake256_preimage_under_both_layouts_at::<L128>();
    shake256_preimage_under_both_layouts_at::<L192>();
    shake256_preimage_under_both_layouts_at::<L256>();
}
