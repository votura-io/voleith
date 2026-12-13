//! The gadgets on their own and composed, at every level: one block of SHAKE256 (both layouts)
//! against RustCrypto's SHAKE256, the UOV equation on a signature of `uov`, the UOV verification
//! circuit `P(s) = SHAKE256(msg ‖ salt)` over one shared witness, with the parameter set of each
//! level (uov-Ip at λ = 128, uov-III at 192, uov-V at 256), and AES as FAEST's one-way function.
//! Each statement is checked by the plain evaluation, proved and verified under both profiles, and
//! a false instance proved by a prover that skips its checks is rejected.

use rand::{RngExt, SeedableRng, rngs::StdRng};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use uov::{Params, PublicKey, keygen, target};
use voleith::{
    Challenge, Error, Eval, Field, Gf128, L128, Level, Profile, Statement,
    cs::CheckEval,
    gadgets::{
        keccak::{
            Byte, Layout, constrain_permutation, shake256_block, shake256_input, write_state,
        },
        uov::{combine, constrain, embed_bits},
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

/// Knowledge of `s` with `P(s) = t` for a public target `t`.
struct UovPreimage<'a> {
    pk: &'a PublicKey,
    t: Vec<u8>,
}

impl Statement for UovPreimage<'_> {
    type Prepared<L: Level> = (Vec<L::Field>, Vec<L::Field>);

    fn witness_bits(&self) -> usize {
        8 * self.pk.params().n()
    }

    fn degree(&self) -> usize {
        2
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/uov-preimage");
        out.extend_from_slice(&self.pk.to_bytes());
        out.extend_from_slice(&self.t);
    }

    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Self::Prepared<L> {
        let gamma = chall2.coefficients(b"test/uov", self.pk.params().m());
        let combined = combine(self.pk, &gamma);
        (gamma, combined)
    }

    fn constraints<L: Level, E: Eval<F = L::Field>>(
        &self,
        (gamma, combined): &Self::Prepared<L>,
        e: &mut E,
    ) {
        let mut target = e.take_vals(self.t.len());
        target.extend(self.t.iter().map(|&b| e.constant(L::Field::embed(b))));
        constrain(e, self.pk.params().n(), combined, 0, gamma, &target);
        e.give_vals(target);
    }
}

/// A key over GF(16), uov-Is, is refused: the gadget's embedding is that of GF(256).
#[test]
#[should_panic(expected = "not uov-Is over GF(16)")]
fn the_uov_gadget_refuses_a_key_over_gf16() {
    let mut rng = StdRng::seed_from_u64(0x756f_7649);
    let pair = keygen(&Params::IS, &mut rng);
    let gamma = vec![Gf128::ONE; Params::IS.m()];
    combine(&pair.public.expand(), &gamma);
}

fn uov_equation_on_a_signature_at<L: Level>(params: &Params) {
    let mut rng = StdRng::seed_from_u64(0x756f_7631);
    let pair = keygen(params, &mut rng);
    let pk = pair.public.expand();
    let msg = [9u8; 32];
    let sig = pair.secret.sign(&msg, &mut rng).unwrap();
    let t = target(params, &msg, sig.salt());
    let st = UovPreimage {
        pk: &pk,
        t: t.clone(),
    };
    let w = sig.s().to_vec();
    for profile in Profile::<L>::ALL {
        let proof = prove(&profile, &st, &w, b"", &mut rng).unwrap();
        assert_eq!(
            verify(&profile, &st, b"", &proof),
            Ok(()),
            "{} {}",
            params.name(),
            profile.name()
        );
    }
    // another target: refused, and a forged proof is rejected
    let mut t2 = t;
    t2[0] ^= 1;
    let st2 = UovPreimage { pk: &pk, t: t2 };
    assert!(prove(&Profile::<L>::FAST, &st2, &w, b"", &mut rng).is_err());
    let forged = prove_unchecked(&Profile::<L>::FAST, &st2, &w, b"", &mut rng).unwrap();
    assert_eq!(
        verify(&Profile::<L>::FAST, &st2, b"", &forged),
        Err(Error::Rejected)
    );
}

#[test]
fn uov_equation_on_a_signature() {
    uov_equation_on_a_signature_at::<L128>(&Params::IP);
    uov_equation_on_a_signature_at::<L192>(&Params::III);
    uov_equation_on_a_signature_at::<L256>(&Params::V);
}

/// The UOV verification circuit: knowledge of `(msg, salt, s)` with `P(s) = SHAKE256(msg ‖
/// salt)[..m]`, `msg` of 32 bytes. The target is internal to the proof.
struct UovVerification<'a> {
    pk: &'a PublicKey,
    layout: Layout,
}

impl UovVerification<'_> {
    const MSG: usize = 0;
    const SALT: usize = 8 * 32;
    const S: usize = 8 * 48;
    fn states(&self) -> usize {
        Self::S + 8 * self.pk.params().n()
    }
}

impl Statement for UovVerification<'_> {
    type Prepared<L: Level> = (Vec<L::Field>, Vec<L::Field>);

    fn witness_bits(&self) -> usize {
        self.states() + self.layout.committed_bits()
    }

    fn degree(&self) -> usize {
        self.layout.degree()
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/uov-verification");
        out.push(self.layout.degree() as u8);
        out.extend_from_slice(&self.pk.to_bytes());
    }

    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Self::Prepared<L> {
        let gamma = chall2.coefficients(b"test/uov", self.pk.params().m());
        let combined = combine(self.pk, &gamma);
        (gamma, combined)
    }

    fn constraints<L: Level, E: Eval<F = L::Field>>(
        &self,
        (gamma, combined): &Self::Prepared<L>,
        e: &mut E,
    ) {
        let m = self.pk.params().m();
        let mut input: Vec<Byte> = (0..32).map(|i| Byte::Witness(Self::MSG + 8 * i)).collect();
        input.extend((0..16).map(|i| Byte::Witness(Self::SALT + 8 * i)));
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.layout, state, self.states(), 8 * m);
        let mut target = e.take_vals(m);
        target.extend(
            out.as_chunks::<8>()
                .0
                .iter()
                .map(|bits| embed_bits(e, bits)),
        );
        e.give_vals(out);
        constrain(e, self.pk.params().n(), combined, Self::S, gamma, &target);
        e.give_vals(target);
    }
}

fn uov_verification_circuit_over_one_witness_at<L: Level>(params: &Params) {
    let mut rng = StdRng::seed_from_u64(0x756f_7632);
    let pair = keygen(params, &mut rng);
    let pk = pair.public.expand();
    let msg: [u8; 32] = rng.random();
    let sig = pair.secret.sign(&msg, &mut rng).unwrap();
    let n = params.n();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let st = UovVerification { pk: &pk, layout };
        let mut w = vec![0u8; st.witness_bits() / 8];
        w[..32].copy_from_slice(&msg);
        w[32..48].copy_from_slice(sig.salt());
        w[48..48 + n].copy_from_slice(sig.s());
        let mut input = msg.to_vec();
        input.extend_from_slice(sig.salt());
        let (committed, _) = layout.witness(&shake256_block(&input));
        for (k, s) in committed.iter().enumerate() {
            write_state(&mut w, st.states() + 1600 * k, s);
        }
        let mut check = CheckEval::<L::Field>::new(&w, st.degree() as u32);
        let challenge = vec![1; 3 * L::LAMBDA / 8 + 8];
        st.constraints::<L, _>(
            &st.prepare(&Challenge::<L>::from_slice(&challenge).expect("a challenge")),
            &mut check,
        );
        assert_eq!(check.first_failure(), None);
        for profile in Profile::<L>::ALL {
            let proof = prove(&profile, &st, &w, b"", &mut rng).unwrap();
            assert_eq!(
                verify(&profile, &st, b"", &proof),
                Ok(()),
                "{} {} {}",
                params.name(),
                layout.degree(),
                profile.name()
            );
        }
        // a signature on another message: the states are consistent, the equation is not
        let mut bad = w.clone();
        bad[0] ^= 1;
        let mut input = bad[..48].to_vec();
        let (committed, _) = layout.witness(&shake256_block(&input));
        for (k, s) in committed.iter().enumerate() {
            write_state(&mut bad, st.states() + 1600 * k, s);
        }
        input.clear();
        assert!(prove(&Profile::<L>::FAST, &st, &bad, b"", &mut rng).is_err());
        let forged = prove_unchecked(&Profile::<L>::FAST, &st, &bad, b"", &mut rng).unwrap();
        assert_eq!(
            verify(&Profile::<L>::FAST, &st, b"", &forged),
            Err(Error::Rejected)
        );
    }
}

#[test]
fn uov_verification_circuit_over_one_witness() {
    uov_verification_circuit_over_one_witness_at::<L128>(&Params::IP);
    uov_verification_circuit_over_one_witness_at::<L192>(&Params::III);
    uov_verification_circuit_over_one_witness_at::<L256>(&Params::V);
}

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
