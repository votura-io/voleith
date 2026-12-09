//! Pinned proofs: the length and SHA-256 of proofs made with a deterministic random number
//! generator (`common::ShakeRng`), for every kind of statement that the tests use: products of
//! bits at the degrees 2, 3, 5 and 16, embedded GF(2⁸) products with challenge coefficients, a
//! SHAKE256 preimage under both layouts, the UOV equation, and the UOV verification circuit under
//! both layouts, each under both profiles.
//!
//! A change of any output fails here: of a proof, of the transcript, or of how much randomness the
//! prover draws. A release that keeps its proofs keeps this table. The table was recorded with
//! voleith 0.1.0.

mod common;

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use sha2::{Digest, Sha256};
use voleith::{L128, Profile, Statement, gadgets::keccak::Layout, prove, verify};

/// The case, the bytes of its proof and the SHA-256 of the proof.
const PINNED: &[(&str, usize, &str)] = &[
    (
        "products, degree 2, faest-v2-128s",
        2614,
        "085c5c82ca207f47d776be3a3ef71e3b4be2bde21cff3540669c19d6aa83857e",
    ),
    (
        "products, degree 2, faest-v2-128f",
        3172,
        "d8e0c289950c2c07b11837a438aeffb6eee4eb8dafd229a70c27d7321019c9b1",
    ),
    (
        "products, degree 3, faest-v2-128s",
        2801,
        "01329eb23629cb9cb5886b2efbb065a0884ce4f25475386521cde02d37b58711",
    ),
    (
        "products, degree 3, faest-v2-128f",
        3444,
        "56e8bc6d2630ed82e0c32c105652b62fb8b384d2e346a0454c60207ac01b7bae",
    ),
    (
        "products, degree 5, faest-v2-128s",
        3175,
        "a6ef8a7a06946bce027c9bc2b20ac6a8c8de12108e8e13604e8a0762b876fea5",
    ),
    (
        "products, degree 5, faest-v2-128f",
        3988,
        "1b3e9a84c1cab816f6a4b51150c55b2636ef6bb48ca582192e92340ec7ad5f73",
    ),
    (
        "products, degree 16, faest-v2-128s",
        5210,
        "7de9dc48f80ef7482e531a4eb6c214e6c843d5add9ccda09d81f57c16e54f8bb",
    ),
    (
        "products, degree 16, faest-v2-128f",
        6948,
        "5b149eddb8a8cda170a7012416016a305770341ac299ebdf055bd7a9db262620",
    ),
    (
        "byte products, faest-v2-128s",
        3230,
        "718a824f17a3e932b5043adb7d41a10a840552a69c626ecf9ef8eabee9f12b71",
    ),
    (
        "byte products, faest-v2-128f",
        4068,
        "b94ac40c6b45bd9ae97321943813f2cf8890d58d20350ecc13e711adaa5e1034",
    ),
    (
        "shake256 preimage, degree 2, faest-v2-128s",
        53610,
        "1e95a38d55340b7f359dfe0a424bfb970021d0b37afecd25551f961ba41e7c95",
    ),
    (
        "shake256 preimage, degree 2, faest-v2-128f",
        77348,
        "1295192672aa8529080fee9d973aeddc04e5afb54cdb0cc27f59bc69a00bac22",
    ),
    (
        "shake256 preimage, degree 16, faest-v2-128s",
        14274,
        "5d96ec6ea47ffffc563b5fb68f834c662493b1c83be472c4ec9b45a0cc5c2522",
    ),
    (
        "shake256 preimage, degree 16, faest-v2-128f",
        20132,
        "0c3aa7bc87ddcaa5015393b652dcf0271ee3470b6cbdae7dd6a46e7dcbcdd36a",
    ),
    (
        "uov equation, faest-v2-128s",
        3879,
        "5aeda742145d30aeaf3c3ddbd284c16afeee2eac14019478d6e4e8ac9f4e8d47",
    ),
    (
        "uov equation, faest-v2-128f",
        5012,
        "810454bceb4ee0e5b07511ba235610306431abac3c62569bb2088c190c0aeca6",
    ),
    (
        "uov circuit, degree 2, faest-v2-128s",
        55007,
        "f2f6eb7a4b11dee737c8c9a247fbdf9cd52322e1bb09e8ebcb9db4313f475a23",
    ),
    (
        "uov circuit, degree 2, faest-v2-128f",
        79380,
        "1fa61b4609f89d99cf0c433cdce55908c10edb08d7a7347578bac5ac953ef6f2",
    ),
    (
        "uov circuit, degree 16, faest-v2-128s",
        15671,
        "e1ce97a6be5401cac07c9cdaae9e95a0cb00e720d486e1f38df86fc9997b7048",
    ),
    (
        "uov circuit, degree 16, faest-v2-128f",
        22164,
        "bc4c3ac7fc0f19ca630501d4e0222d7ae21a4399d0c5cba9ec66fcb6ed004cab",
    ),
];

/// Proves `st` under both profiles, checks that the proofs verify, and records them.
fn record<S: Statement>(name: &str, st: &S, w: &[u8], out: &mut Vec<(String, usize, String)>) {
    for profile in Profile::<L128>::ALL {
        let case = format!("{name}, {}", profile.name());
        let mut rng = ShakeRng::new(&format!("prove {case}"));
        let proof = prove(&profile, st, w, b"pinned", &mut rng).expect("a proof");
        assert_eq!(verify(&profile, st, b"pinned", &proof), Ok(()), "{case}");
        let hex: String = Sha256::digest(&proof)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        out.push((case, proof.len(), hex));
    }
}

#[test]
fn proofs_are_pinned() {
    let mut actual = Vec::new();
    for degree in [2, 3, 5, 16] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new(&format!("witness products {degree}")));
        record(&format!("products, degree {degree}"), &st, &w, &mut actual);
    }
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("witness byte products"));
    record("byte products", &st, &w, &mut actual);
    let x = ShakeRng::new("witness shake256 preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = Preimage::new(layout, &x);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        record(&name, &st, &w, &mut actual);
    }
    let f = UovFixture::new("uov fixture");
    let (st, w) = UovEquation::new(&f);
    record("uov equation", &st, &w, &mut actual);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        record(&name, &st, &w, &mut actual);
    }
    let expected: Vec<(String, usize, String)> = PINNED
        .iter()
        .map(|&(case, bytes, hex)| (case.to_string(), bytes, hex.to_string()))
        .collect();
    let table: String = actual
        .iter()
        .map(|(case, bytes, hex)| format!("    (\"{case}\", {bytes}, \"{hex}\"),\n"))
        .collect();
    assert!(
        actual == expected,
        "the proofs differ from the pinned ones. Now they are:\n{table}"
    );
}
