//! End-to-end proofs of small statements under both profiles of every level: completeness at the
//! degrees 2, 3, 5, 8 and 16, embedded GF(2⁸) products, and the rejections that carry the weight
//! of the tests of a proof system: a false statement proved by a prover that skips its own
//! checks, a tampered proof (every field), another context, another statement, another profile,
//! another level, a proof of the wrong length, a challenge that is not ground and a malformed
//! opening.

use rand::{RngExt, SeedableRng, rngs::StdRng};
use voleith::{
    Challenge, Error, Eval, Field, L128, Level, Profile, Shape, Statement,
    level::{L192, L256},
    proof::prove_unchecked,
    prove, verify,
};

/// The bytes of `iv_pre` and the counter at the end of every proof.
const TAIL: usize = 16 + 4;

/// `groups` products of `degree` bits: witness group `g` is `x_{g,1}, …, x_{g,d}, y_g`, and the
/// constraint `Π_j x_{g,j} + y_g = 0`, plus one constraint with NOT and a public bit per group:
/// `(x_{g,1} + 1) · x_{g,2} + z_g = 0` with `z_g` the next bit. The witness is padded to bytes.
struct Products {
    degree: usize,
    groups: usize,
}

impl Products {
    fn group_bits(&self) -> usize {
        self.degree + 2
    }

    fn witness<R: RngExt>(&self, rng: &mut R) -> Vec<u8> {
        let mut bits = vec![0u8; self.witness_bits()];
        for g in 0..self.groups {
            let base = g * self.group_bits();
            let mut product = 1u8;
            for j in 0..self.degree {
                let b: u8 = rng.random_range(0..2);
                bits[base + j] = b;
                product &= b;
            }
            bits[base + self.degree] = product;
            bits[base + self.degree + 1] = (bits[base] ^ 1) & bits[base + 1];
        }
        pack(&bits)
    }
}

fn pack(bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        out[i / 8] |= b << (i % 8);
    }
    out
}

impl Statement for Products {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        (self.groups * self.group_bits()).div_ceil(8) * 8
    }

    fn degree(&self) -> usize {
        self.degree
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/products");
        out.extend_from_slice(&(self.degree as u64).to_le_bytes());
        out.extend_from_slice(&(self.groups as u64).to_le_bytes());
    }

    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        for g in 0..self.groups {
            let base = g * self.group_bits();
            let mut product = e.bit(base);
            for j in 1..self.degree {
                product = e.mul(product, e.bit(base + j));
            }
            let c = e.add(product, e.bit(base + self.degree));
            e.constrain_zero(c);
            let t = e.mul(e.not(e.bit(base)), e.bit(base + 1));
            let c = e.add(t, e.bit(base + self.degree + 1));
            e.constrain_zero(c);
            // a public bit: x_{g,1} + x_{g,1} + 0 = 0
            let zero = e.constant_bit(0);
            let c = e.add(e.add(e.bit(base), e.bit(base)), zero);
            e.constrain_zero(c);
        }
    }
}

/// `n` triples of committed bytes `(a, b, c)` with `c = a·b` in GF(2⁸), and their products
/// combined with challenge coefficients into one constraint: `Σ_i γ_i (a_i b_i + c_i) = 0`.
struct ByteProducts {
    n: usize,
}

impl Statement for ByteProducts {
    type Prepared<L: Level> = Vec<L::Field>;

    fn witness_bits(&self) -> usize {
        24 * self.n
    }

    fn degree(&self) -> usize {
        2
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"test/byte-products");
        out.extend_from_slice(&(self.n as u64).to_le_bytes());
    }

    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Vec<L::Field> {
        chall2.coefficients(b"test/byte-products", self.n)
    }

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, gamma: &Vec<L::Field>, e: &mut E) {
        let mut acc = e.constant(L::Field::ZERO);
        for (i, &g) in gamma.iter().enumerate() {
            let (a, b, c) = (e.byte(24 * i), e.byte(24 * i + 8), e.byte(24 * i + 16));
            let t = e.add(e.mul(a, b), c);
            acc = e.add(acc, e.scale(t, g));
        }
        e.constrain_zero(acc);
        // and each product on its own
        for i in 0..self.n {
            let (a, b, c) = (e.byte(24 * i), e.byte(24 * i + 8), e.byte(24 * i + 16));
            let t = e.add(e.mul(a, b), c);
            e.constrain_zero(t);
        }
    }
}

fn byte_witness<R: RngExt>(n: usize, rng: &mut R) -> Vec<u8> {
    (0..n)
        .flat_map(|_| {
            let (a, b): (u8, u8) = (rng.random(), rng.random());
            [a, b, uov::field::mul(a, b)]
        })
        .collect()
}

/// The profiles of FAEST v3, the defaults, and of FAEST v2 at the level `L`.
fn profiles<L: Level>() -> [Profile<L>; 4] {
    [
        Profile::SMALL,
        Profile::FAST,
        Profile::SMALL_V2,
        Profile::FAST_V2,
    ]
}

fn completeness_at_several_degrees_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x636f_6d70);
    for profile in profiles::<L>() {
        for degree in [2, 3, 5, 8, 16] {
            let st = Products { degree, groups: 7 };
            let w = st.witness(&mut rng);
            let proof = prove(&profile, &st, &w, b"ctx", &mut rng).expect("prove");
            let shape = Shape::new(profile, st.witness_bits(), degree).unwrap();
            assert_eq!(proof.len(), shape.proof_bytes());
            assert_eq!(
                verify(&profile, &st, b"ctx", &proof),
                Ok(()),
                "{} d = {degree}",
                profile.name()
            );
        }
    }
}

#[test]
fn completeness_at_several_degrees() {
    completeness_at_several_degrees_at::<L128>();
    completeness_at_several_degrees_at::<L192>();
    completeness_at_several_degrees_at::<L256>();
}

fn embedded_bytes_and_challenge_coefficients_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x6279_7465);
    let st = ByteProducts { n: 20 };
    for profile in profiles::<L>() {
        let w = byte_witness(st.n, &mut rng);
        let proof = prove(&profile, &st, &w, b"", &mut rng).expect("prove");
        assert_eq!(verify(&profile, &st, b"", &proof), Ok(()));
    }
}

#[test]
fn embedded_bytes_and_challenge_coefficients() {
    embedded_bytes_and_challenge_coefficients_at::<L128>();
    embedded_bytes_and_challenge_coefficients_at::<L192>();
    embedded_bytes_and_challenge_coefficients_at::<L256>();
}

/// A false witness: the honest prover refuses it, and a prover that skips its checks produces a
/// proof that the verifier rejects, for every degree, in a few positions of the violation.
fn false_statements_are_rejected_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x6661_6c73);
    for profile in profiles::<L>() {
        for degree in [2, 3, 16] {
            let st = Products { degree, groups: 5 };
            // output bits only: flipping an input of a product can leave it satisfied
            for flip in [
                st.degree,
                st.group_bits() * 2 + st.degree,
                st.group_bits() * 4 + st.degree + 1,
            ] {
                let mut w = st.witness(&mut rng);
                w[flip / 8] ^= 1 << (flip % 8);
                assert!(matches!(
                    prove(&profile, &st, &w, b"ctx", &mut rng),
                    Err(Error::WitnessDoesNotSatisfy(_))
                ));
                let forged =
                    prove_unchecked(&profile, &st, &w, b"ctx", &mut rng).expect("cheating prover");
                assert_eq!(
                    verify(&profile, &st, b"ctx", &forged),
                    Err(Error::Rejected),
                    "{} d = {degree}, bit {flip}",
                    profile.name()
                );
            }
        }
        // a wrong product of bytes, visible only through the combined constraint and its own
        let st = ByteProducts { n: 8 };
        let mut w = byte_witness(st.n, &mut rng);
        w[3 * 5 + 2] ^= 0x10;
        assert!(prove(&profile, &st, &w, b"", &mut rng).is_err());
        let forged = prove_unchecked(&profile, &st, &w, b"", &mut rng).unwrap();
        assert_eq!(verify(&profile, &st, b"", &forged), Err(Error::Rejected));
    }
}

#[test]
fn false_statements_are_rejected() {
    false_statements_are_rejected_at::<L128>();
    false_statements_are_rejected_at::<L192>();
    false_statements_are_rejected_at::<L256>();
}

/// Every byte position class of the proof, flipped, is rejected: corrections, `ũ`, `d`, the
/// `ã_k`, the leaf commitments, the nodes, `chall3`, `iv_pre` and the counter. Every 97th byte at
/// λ = 128 under the profiles of FAEST v3 and v2. At 192 and 256, whose verifications cost several
/// times more (ten times more with the portable products and the `aes` crate's AES), under both
/// fast profiles, about forty positions spread over the proof: the encoding is the same code at
/// every level.
fn tampered_proofs_are_rejected_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x7461_6d70);
    let lb = L::LAMBDA / 8;
    let profiles: &[Profile<L>] = if L::LAMBDA == 128 {
        &profiles::<L>()
    } else {
        &[Profile::<L>::FAST, Profile::<L>::FAST_V2]
    };
    for &profile in profiles {
        let st = Products {
            degree: 3,
            groups: 9,
        };
        let w = st.witness(&mut rng);
        let proof = prove(&profile, &st, &w, b"ctx", &mut rng).unwrap();
        let n = proof.len();
        // a sample of positions in every field, and the last byte of each field boundary
        let mut positions: Vec<usize> = (0..n).step_by(97.max(n / 40)).collect();
        positions.extend([
            0,
            n - 1,
            n - 4,
            n - 5,
            n - TAIL,
            n - TAIL - 1,
            n - TAIL - lb,
            n - TAIL - lb - 1,
        ]);
        for pos in positions {
            for flip in [1u8, 0x80] {
                let mut t = proof.clone();
                t[pos] ^= flip;
                assert!(
                    verify(&profile, &st, b"ctx", &t).is_err(),
                    "{} byte {pos}",
                    profile.name()
                );
            }
        }
    }
}

#[test]
fn tampered_proofs_are_rejected() {
    tampered_proofs_are_rejected_at::<L128>();
    tampered_proofs_are_rejected_at::<L192>();
    tampered_proofs_are_rejected_at::<L256>();
}

/// Every bit of a proof, flipped alone, is refused: no bit of the encoding is left unbound, under
/// both profiles of FAEST v3, the defaults, and the fast one of FAEST v2, whose vector commitment
/// keys its leaves otherwise. Ignored by default, as it verifies tens of thousands of proofs:
/// `cargo test --release --test proofs -- --ignored every_bit`. At $`\lambda = 128`$: the encoding
/// is the same code at every level, which `tampered_proofs_are_rejected` samples at each.
#[test]
#[ignore]
fn every_bit_of_a_proof_is_bound() {
    let mut rng = StdRng::seed_from_u64(0x6269_7473);
    for profile in [
        Profile::<L128>::SMALL,
        Profile::<L128>::FAST,
        Profile::<L128>::FAST_V2,
    ] {
        let st = Products {
            degree: 2,
            groups: 5,
        };
        let w = st.witness(&mut rng);
        let proof = prove(&profile, &st, &w, b"ctx", &mut rng).unwrap();
        let mut t = proof.clone();
        for bit in 0..8 * proof.len() {
            t[bit / 8] ^= 1 << (bit % 8);
            assert!(
                verify(&profile, &st, b"ctx", &t).is_err(),
                "{} bit {bit}",
                profile.name()
            );
            t[bit / 8] ^= 1 << (bit % 8);
        }
    }
}

fn proofs_are_bound_to_context_statement_and_profile_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x6269_6e64);
    let st = Products {
        degree: 2,
        groups: 4,
    };
    let w = st.witness(&mut rng);
    let proof = prove(&Profile::<L>::FAST, &st, &w, b"session 1", &mut rng).unwrap();
    assert_eq!(
        verify(&Profile::<L>::FAST, &st, b"session 1", &proof),
        Ok(())
    );
    assert_eq!(
        verify(&Profile::<L>::FAST, &st, b"session 2", &proof),
        Err(Error::Rejected)
    );
    assert_eq!(
        verify(&Profile::<L>::FAST, &st, b"", &proof),
        Err(Error::Rejected)
    );
    // the same constraints under another public description
    struct Renamed<'a>(&'a Products);
    impl Statement for Renamed<'_> {
        type Prepared<L: Level> = ();
        fn witness_bits(&self) -> usize {
            self.0.witness_bits()
        }
        fn degree(&self) -> usize {
            self.0.degree()
        }
        fn write_public(&self, out: &mut Vec<u8>) {
            self.0.write_public(out);
            out.push(0);
        }
        fn prepare<L: Level>(&self, _c: &Challenge<L>) {}
        fn constraints<L: Level, E: Eval<F = L::Field>>(&self, p: &(), e: &mut E) {
            self.0.constraints::<L, E>(p, e)
        }
    }
    assert_eq!(
        verify(&Profile::<L>::FAST, &Renamed(&st), b"session 1", &proof),
        Err(Error::Rejected)
    );
    // another profile: another length
    assert!(matches!(
        verify(&Profile::<L>::SMALL, &st, b"session 1", &proof),
        Err(Error::ProofLength { .. })
    ));
    // FAEST v2's fast profile: another length at 128 and 256, the same parameters at 192, where
    // its name and its keys of LeafHash differ
    assert!(verify(&Profile::<L>::FAST_V2, &st, b"session 1", &proof).is_err());
    let v2 = prove(&Profile::<L>::FAST_V2, &st, &w, b"session 1", &mut rng).unwrap();
    assert_eq!(
        verify(&Profile::<L>::FAST_V2, &st, b"session 1", &v2),
        Ok(())
    );
    assert!(verify(&Profile::<L>::FAST, &st, b"session 1", &v2).is_err());
}

#[test]
fn proofs_are_bound_to_context_statement_and_profile() {
    proofs_are_bound_to_context_statement_and_profile_at::<L128>();
    proofs_are_bound_to_context_statement_and_profile_at::<L192>();
    proofs_are_bound_to_context_statement_and_profile_at::<L256>();
}

/// A proof of one level does not verify at another: its length differs under every profile.
#[test]
fn proofs_are_bound_to_their_level() {
    let mut rng = StdRng::seed_from_u64(0x6c65_766c);
    let st = Products {
        degree: 2,
        groups: 4,
    };
    let w = st.witness(&mut rng);
    let proof = prove(&Profile::<L192>::FAST, &st, &w, b"", &mut rng).unwrap();
    assert_eq!(verify(&Profile::<L192>::FAST, &st, b"", &proof), Ok(()));
    for result in [
        verify(&Profile::<L128>::FAST, &st, b"", &proof),
        verify(&Profile::<L128>::SMALL, &st, b"", &proof),
        verify(&Profile::<L256>::FAST, &st, b"", &proof),
        verify(&Profile::<L256>::SMALL, &st, b"", &proof),
    ] {
        assert!(matches!(result, Err(Error::ProofLength { .. })));
    }
}

fn malformed_encodings_are_rejected_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x6d61_6c66);
    let profile = Profile::<L>::FAST;
    let lb = L::LAMBDA / 8;
    let st = Products {
        degree: 2,
        groups: 4,
    };
    let w = st.witness(&mut rng);
    let proof = prove(&profile, &st, &w, b"", &mut rng).unwrap();
    let n = proof.len();
    assert!(matches!(
        verify(&profile, &st, b"", &proof[..n - 1]),
        Err(Error::ProofLength { .. })
    ));
    let mut longer = proof.clone();
    longer.push(0);
    assert!(matches!(
        verify(&profile, &st, b"", &longer),
        Err(Error::ProofLength { .. })
    ));
    // chall3 is the λ/8 bytes before iv_pre and the counter, and its top bits must be zero
    let mut t = proof.clone();
    t[n - TAIL - 1] |= 0x80;
    assert_eq!(
        verify(&profile, &st, b"", &t),
        Err(Error::ChallengeNotGround)
    );
    // the last node of the encoding is zero padding unless the opening uses all T_open nodes, as
    // about a third of honest openings do under the small profile and an eighth under the fast
    // one at λ = 128 (counted over 20,000 openings each): a changed byte there is refused, as
    // malformed padding or as a changed node
    let nodes_end = n - TAIL - lb;
    let mut t = proof.clone();
    t[nodes_end - 1] ^= 1;
    assert!(matches!(
        verify(&profile, &st, b"", &t),
        Err(Error::MalformedOpening) | Err(Error::Rejected)
    ));
    // a witness of the wrong length
    assert!(matches!(
        prove(&profile, &st, &w[1..], b"", &mut rng),
        Err(Error::WitnessLength { .. })
    ));
}

#[test]
fn malformed_encodings_are_rejected() {
    malformed_encodings_are_rejected_at::<L128>();
    malformed_encodings_are_rejected_at::<L192>();
    malformed_encodings_are_rejected_at::<L256>();
}

/// Two proofs of one statement differ (fresh randomness) and both verify.
fn proofs_are_randomized_at<L: Level>() {
    let mut rng = StdRng::seed_from_u64(0x7261_6e64);
    let st = Products {
        degree: 2,
        groups: 3,
    };
    let w = st.witness(&mut rng);
    let a = prove(&Profile::<L>::FAST, &st, &w, b"", &mut rng).unwrap();
    let b = prove(&Profile::<L>::FAST, &st, &w, b"", &mut rng).unwrap();
    assert_ne!(a, b);
    assert!(verify(&Profile::<L>::FAST, &st, b"", &a).is_ok());
    assert!(verify(&Profile::<L>::FAST, &st, b"", &b).is_ok());
}

#[test]
fn proofs_are_randomized() {
    proofs_are_randomized_at::<L128>();
    proofs_are_randomized_at::<L192>();
    proofs_are_randomized_at::<L256>();
}
