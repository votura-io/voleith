//! Pinned proofs: the length and SHA-256 of proofs made with a deterministic random number
//! generator (`common::ShakeRng`), for every kind of statement that the tests use: products of
//! bits at the degrees 2, 3, 5 and 16, embedded GF(2⁸) products with challenge coefficients, a
//! SHAKE256 preimage under both layouts, the UOV equation, and the UOV verification circuit under
//! both layouts, each under both profiles, at every level (the UOV parameters of the level:
//! uov-Ip at λ = 128, uov-III at 192, uov-V at 256).
//!
//! A change of any output fails here: of a proof, of the transcript, or of how much randomness the
//! prover draws. A release that keeps its proofs keeps these tables. The table of λ = 128 was
//! recorded with voleith 0.1.0, those of 192 and 256 with 0.3.1.

mod common;

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use sha2::{Digest, Sha256};
use uov::Params;
use voleith::{
    L128, Level, Profile, Statement,
    gadgets::keccak::Layout,
    level::{L192, L256},
    prove, verify,
};

/// The case, the bytes of its proof and the SHA-256 of the proof, at $`\lambda = 128`$.
const PINNED_128: &[(&str, usize, &str)] = &[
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

/// At $`\lambda = 192`$.
const PINNED_192: &[(&str, usize, &str)] = &[
    (
        "products, degree 2, faest-v2-192s",
        5948,
        "18684fb40b69ad5411ff258eaec10c2b7b034ced8d1b654776b81c8ba2243e86",
    ),
    (
        "products, degree 2, faest-v2-192f",
        6980,
        "c8851577883ddd95a1bad52011f9f5fee40ecd88e45b30d0d7747dafea1a026b",
    ),
    (
        "products, degree 3, faest-v2-192s",
        6348,
        "a671ae3c8e54cc3ee82ddbdf4a9647b8452a704edd602bdab6ffd14defe4ae9d",
    ),
    (
        "products, degree 3, faest-v2-192f",
        7580,
        "260b30268ed401d4bdcad782cc58719f8c8afef58a6dde029c9aa7c679fde655",
    ),
    (
        "products, degree 5, faest-v2-192s",
        7148,
        "e5b4324bc2d6d364a1ef3938768fb1cd0277a70006c539bd919b94cae5f98ac8",
    ),
    (
        "products, degree 5, faest-v2-192f",
        8780,
        "1b2df74d81c2d5b00270a25492978d192dac10f862218bc9349afcc8ac980b35",
    ),
    (
        "products, degree 16, faest-v2-192s",
        11516,
        "25eb3e61eda46bda8e903cc87b1c2bbf64d241bd411ad23ba266a3a9a0c9c016",
    ),
    (
        "products, degree 16, faest-v2-192f",
        15332,
        "c619e17334ed465741a940f0331c5ae1b6a27e30260a13349db8c8cd20bf24b1",
    ),
    (
        "byte products, faest-v2-192s",
        6844,
        "3230439333f4688d3e6d7d9078a4af7ee09d4a086f35402d6e8037f445f883cd",
    ),
    (
        "byte products, faest-v2-192f",
        8324,
        "6316d707f7c6c19388d8b04d6b37a69a047dbb9bd86d4dd4f3999b5dde4580ef",
    ),
    (
        "shake256 preimage, degree 2, faest-v2-192s",
        80124,
        "43d90caadd073b0572b4f5ba5859a115f38ba139bb586e06197f3447b3e0bc55",
    ),
    (
        "shake256 preimage, degree 2, faest-v2-192f",
        118244,
        "fc375c59512a60e222e0ce9f7cbeca84faaa2f8cbb289ec5066dcc7f98c5c19b",
    ),
    (
        "shake256 preimage, degree 16, faest-v2-192s",
        24700,
        "0b007cfe2a5773282bd408f0a07fe8621c21b83a28828202a5e1fa583444a371",
    ),
    (
        "shake256 preimage, degree 16, faest-v2-192f",
        35108,
        "737b79609efec94e5c4a849c99e0e082ada20e66979960a674fc3847cb3eb94a",
    ),
    (
        "uov equation, faest-v2-192s",
        8972,
        "6469a5c9e350cc7d98a312f149189967a18238f47f68bd8f43be1b50d81b80aa",
    ),
    (
        "uov equation, faest-v2-192f",
        11516,
        "56eb9602961e07768b4213ce5c96b3e1251296b9dd9a68a4a7460a04f4ad9097",
    ),
    (
        "uov circuit, degree 2, faest-v2-192s",
        83340,
        "05d32235a0bd64b145931ac2b1a9e2e832a7edfaec96a7ec0f5bdc171ad35e46",
    ),
    (
        "uov circuit, degree 2, faest-v2-192f",
        123068,
        "95238fd47b04bb68144f65379b9eefe71d4290931a0b69ef8055957965fb9001",
    ),
    (
        "uov circuit, degree 16, faest-v2-192s",
        27916,
        "900e7eee449920b7e2714c0153a902e954a6822bd746be496295961922d4c52a",
    ),
    (
        "uov circuit, degree 16, faest-v2-192f",
        39932,
        "e6ae75b230322152243264fcc4da33df029e7f285801cdd9ecb6b1d4740d1963",
    ),
];

/// At $`\lambda = 256`$.
const PINNED_256: &[(&str, usize, &str)] = &[
    (
        "products, degree 2, faest-v2-256s",
        11544,
        "18c393fd717e6b3108b6937b82fda8cb1d6f686869039e326604d6b23109e489",
    ),
    (
        "products, degree 2, faest-v2-256f",
        13236,
        "9ed1389ad4738fce41352165f63a08b669a5951eb4bcc092cc2a636cee2d2ad1",
    ),
    (
        "products, degree 3, faest-v2-256s",
        12270,
        "b1758337ce7db8df2a26b781cb4178d8213328a317b640ff5ecd8a5e5f761612",
    ),
    (
        "products, degree 3, faest-v2-256f",
        14292,
        "e817de675941bfee17ec6b964568aaea79e0f48450042e41ab6d9f0abd2b9b43",
    ),
    (
        "products, degree 5, faest-v2-256s",
        13722,
        "8cfbdde3c1de409c5e949d6a85ec2eb8254202d97ea5443f18dff2b5c50ceb62",
    ),
    (
        "products, degree 5, faest-v2-256f",
        16404,
        "85e0456c05e4440826e7993483047d94db2c33de7906bdd099267bc0ca06e0f9",
    ),
    (
        "products, degree 16, faest-v2-256s",
        21664,
        "c2379b7d0b1827bfc605beb62dfe5ceaa0772a62faabf5007e912728ec2b1014",
    ),
    (
        "products, degree 16, faest-v2-256f",
        27956,
        "7bef230e380d2cfabf6773d3ba846c3fbc5d8246c808efd0c8956eaaea52b116",
    ),
    (
        "byte products, faest-v2-256s",
        12776,
        "872d8d55eab5a3c77d83e042f4115b5a7051d99d16ea2a84694e02843e8bd556",
    ),
    (
        "byte products, faest-v2-256f",
        15028,
        "e533e4e66fdf7a54564ce91ef3cc460d3dce2089739912b348eaa829066632cf",
    ),
    (
        "shake256 preimage, degree 2, faest-v2-256s",
        113536,
        "2f3063bcbcfe8f063432fef9f2b031afb9989c9706d07097995f4d0433f25eab",
    ),
    (
        "shake256 preimage, degree 2, faest-v2-256f",
        161588,
        "d30a3ec677d8cc3c39453d3ba44731481f3743a02004786667d2c52610335aac",
    ),
    (
        "shake256 preimage, degree 16, faest-v2-256s",
        39792,
        "95e4528a9525a0615ce339f2c25e48f5ccd8758638e74e58c3189715eb257957",
    ),
    (
        "shake256 preimage, degree 16, faest-v2-256f",
        54324,
        "52a549a2b616ca3b407587232ce91b21af11c9539085f60c6f050225432fe800",
    ),
    (
        "uov equation, faest-v2-256s",
        17154,
        "c6a98ebb9c09f8d8fec70bc799e807d93ec5dfdfc6caf6b5bce720234c618fe5",
    ),
    (
        "uov equation, faest-v2-256f",
        21396,
        "fe529f946eb3b3d4ea22530c34010dab4086434aad69138cbf4494e425002ddd",
    ),
    (
        "uov circuit, degree 2, faest-v2-256s",
        119410,
        "c218c46c3b9efbc1eb35da3ba4ea48aaaec649b560fd31f6bd29b1a25a22daaf",
    ),
    (
        "uov circuit, degree 2, faest-v2-256f",
        170132,
        "ef54abf7497332ba57c54121e0d46457474cfafe8462a9af2a7a890f20df14c6",
    ),
    (
        "uov circuit, degree 16, faest-v2-256s",
        45666,
        "2bb45190fe8c8e01199886edd340b18c9c59d6269453f23ea037107949037e33",
    ),
    (
        "uov circuit, degree 16, faest-v2-256f",
        62868,
        "4016b1718cec57c49389d6edd1a616cfa0ec752f3fb3df6395476e7ebcd16653",
    ),
];

/// Proves `st` under both profiles of the level `L`, checks that the proofs verify, and records
/// them.
fn record<L: Level, S: Statement>(
    name: &str,
    st: &S,
    w: &[u8],
    out: &mut Vec<(String, usize, String)>,
) {
    for profile in Profile::<L>::ALL {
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

/// The proofs of every case at the level `L`, with the UOV parameters `uov`, against `pinned`.
fn proofs_are_pinned_at<L: Level>(uov: &Params, pinned: &[(&str, usize, &str)]) {
    let mut actual = Vec::new();
    for degree in [2, 3, 5, 16] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new(&format!("witness products {degree}")));
        record::<L, _>(&format!("products, degree {degree}"), &st, &w, &mut actual);
    }
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("witness byte products"));
    record::<L, _>("byte products", &st, &w, &mut actual);
    let x = ShakeRng::new("witness shake256 preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = Preimage::new(layout, &x);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        record::<L, _>(&name, &st, &w, &mut actual);
    }
    let f = UovFixture::with_params("uov fixture", uov);
    let (st, w) = UovEquation::new(&f);
    record::<L, _>("uov equation", &st, &w, &mut actual);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        record::<L, _>(&name, &st, &w, &mut actual);
    }
    let expected: Vec<(String, usize, String)> = pinned
        .iter()
        .map(|&(case, bytes, hex)| (case.to_string(), bytes, hex.to_string()))
        .collect();
    let table: String = actual
        .iter()
        .map(|(case, bytes, hex)| format!("    (\"{case}\", {bytes}, \"{hex}\"),\n"))
        .collect();
    assert!(
        actual == expected,
        "the proofs at λ = {} differ from the pinned ones. Now they are:\n{table}",
        L::LAMBDA
    );
}

#[test]
fn proofs_are_pinned() {
    proofs_are_pinned_at::<L128>(&Params::IP, PINNED_128);
}

#[test]
fn proofs_are_pinned_at_192() {
    proofs_are_pinned_at::<L192>(&Params::III, PINNED_192);
}

#[test]
fn proofs_are_pinned_at_256() {
    proofs_are_pinned_at::<L256>(&Params::V, PINNED_256);
}
