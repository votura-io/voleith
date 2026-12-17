//! Pinned proofs: the length and SHA-256 of proofs made with a deterministic random number
//! generator (`common::ShakeRng`), for every kind of statement that the tests use: products of
//! bits at the degrees 2, 3, 5 and 16, embedded GF(2⁸) products with challenge coefficients, a
//! SHAKE256 preimage under both layouts, the UOV equation, and the UOV verification circuit under
//! both layouts, each under both profiles of FAEST v3, the defaults, and both of FAEST v2, at every
//! level (the UOV parameters of the level: uov-Ip at λ = 128, uov-III at 192, uov-V at 256).
//!
//! A change of any output fails here: of a proof, of the transcript, or of how much randomness the
//! prover draws. A release that keeps its proofs keeps these tables. The tables of FAEST v2's
//! profiles were recorded under `Profile::SMALL` and `Profile::FAST`, the defaults before 0.5.0: at
//! λ = 128 with voleith 0.1.0, at 192 and 256 with 0.3.1. Those of FAEST v3's were recorded with
//! 0.4.1 under `Profile::SMALL_V3` and `Profile::FAST_V3`, the names of the defaults since 0.5.0.
//! The name of the profile enters the hash of the statement, so each case names its profile.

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

/// The case, the bytes of its proof and the SHA-256 of the proof, at $`\lambda = 128`$, under FAEST
/// v2's profiles.
const PINNED_V2_128: &[(&str, usize, &str)] = &[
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
const PINNED_V2_192: &[(&str, usize, &str)] = &[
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
const PINNED_V2_256: &[(&str, usize, &str)] = &[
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

/// Proves `st` under `profiles` of the level `L`, checks that the proofs verify, and records them.
fn record<L: Level, S: Statement>(
    name: &str,
    st: &S,
    w: &[u8],
    profiles: &[Profile<L>],
    out: &mut Vec<(String, usize, String)>,
) {
    for &profile in profiles {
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

/// The proofs of every case at the level `L` under `profiles`, with the UOV parameters `uov`,
/// against `pinned`.
fn proofs_are_pinned_at<L: Level>(
    profiles: &[Profile<L>],
    uov: &Params,
    pinned: &[(&str, usize, &str)],
) {
    let mut actual = Vec::new();
    for degree in [2, 3, 5, 16] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new(&format!("witness products {degree}")));
        record::<L, _>(
            &format!("products, degree {degree}"),
            &st,
            &w,
            profiles,
            &mut actual,
        );
    }
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("witness byte products"));
    record::<L, _>("byte products", &st, &w, profiles, &mut actual);
    let x = ShakeRng::new("witness shake256 preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = Preimage::new(layout, &x);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        record::<L, _>(&name, &st, &w, profiles, &mut actual);
    }
    let f = UovFixture::with_params("uov fixture", uov);
    let (st, w) = UovEquation::new(&f);
    record::<L, _>("uov equation", &st, &w, profiles, &mut actual);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        record::<L, _>(&name, &st, &w, profiles, &mut actual);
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
    proofs_are_pinned_at::<L128>(&Profile::ALL, &Params::IP, PINNED_V3_128);
}

#[test]
fn proofs_are_pinned_at_192() {
    proofs_are_pinned_at::<L192>(&Profile::ALL, &Params::III, PINNED_V3_192);
}

#[test]
fn proofs_are_pinned_at_256() {
    proofs_are_pinned_at::<L256>(&Profile::ALL, &Params::V, PINNED_V3_256);
}

/// FAEST v2's profiles, the defaults before 0.5.0.
fn v2<L: Level>() -> [Profile<L>; 2] {
    [Profile::SMALL_V2, Profile::FAST_V2]
}

#[test]
fn v2_proofs_are_pinned() {
    proofs_are_pinned_at::<L128>(&v2(), &Params::IP, PINNED_V2_128);
}

#[test]
fn v2_proofs_are_pinned_at_192() {
    proofs_are_pinned_at::<L192>(&v2(), &Params::III, PINNED_V2_192);
}

#[test]
fn v2_proofs_are_pinned_at_256() {
    proofs_are_pinned_at::<L256>(&v2(), &Params::V, PINNED_V2_256);
}

/// The cases under FAEST v3's profiles at $`\lambda = 128`$, recorded with voleith 0.4.1, then
/// `Profile::SMALL_V3` and `Profile::FAST_V3`.
const PINNED_V3_128: &[(&str, usize, &str)] = &[
    (
        "products, degree 2, faest-v3-128s",
        2614,
        "989ede3ee8c70eb1641c962d133e4e16182edd419c047a4d11c33616915d43e9",
    ),
    (
        "products, degree 2, faest-v3-128f",
        3226,
        "4a9607cc2a023d726a55b8f726dff327b25334d3696ba045e74620b8216e0973",
    ),
    (
        "products, degree 3, faest-v3-128s",
        2801,
        "83fef18ad8408bd6c393286669418f0e8b54ef11e06771e1cdbde9f29c9c7244",
    ),
    (
        "products, degree 3, faest-v3-128f",
        3515,
        "eca220a65fed0cf6801eb982ba6e16ffa1b9e194d1615d16d786bd886b3f1cb1",
    ),
    (
        "products, degree 5, faest-v3-128s",
        3175,
        "53453e307af6a1c63b71a8dc34f934878d03fe1297cf3a2e46071110a78abda7",
    ),
    (
        "products, degree 5, faest-v3-128f",
        4093,
        "e8292720216e516cadab00ee51d6d664b589890e80294bb2538f649f939b4112",
    ),
    (
        "products, degree 16, faest-v3-128s",
        5210,
        "dbd1ab1c511f9b35da61df76d357b31cbd0bf2bee111f6867540514127055755",
    ),
    (
        "products, degree 16, faest-v3-128f",
        7238,
        "adc2aa556715b43d215e49ed56ddf75ba187dc835afb1524d17e345473dae95d",
    ),
    (
        "byte products, faest-v3-128s",
        3230,
        "2915840f3c17f87ba39b8fc435f4547d0b354ba7a70b031e64b18d140dcf4d66",
    ),
    (
        "byte products, faest-v3-128f",
        4178,
        "551e28bc276429134ee925c27d50d1b71413e4c414bbdf5c264a6cdbdca51379",
    ),
    (
        "shake256 preimage, degree 2, faest-v3-128s",
        53610,
        "fc31d01e93353cb9cac19fc78d859b847e142d9dd01f1a9a5709218f12f8c0b1",
    ),
    (
        "shake256 preimage, degree 2, faest-v3-128f",
        82038,
        "ff4e6c4df3ec0d2e85fd487567fab80cc7e58e36831817a74303e3fc7413da6a",
    ),
    (
        "shake256 preimage, degree 16, faest-v3-128s",
        14274,
        "79a9031e5fbfa03089fe6bc02b566238003546c2167f9becf300a2e73e2db59f",
    ),
    (
        "shake256 preimage, degree 16, faest-v3-128f",
        21246,
        "2535ef166e89fd486f5a5b69049e56dc18f99427cb990c80ab0be58aa84c729b",
    ),
    (
        "uov equation, faest-v3-128s",
        3879,
        "0783b48f0ab2f5f33fd6164ca802a718fa091ea395db495059d91e59d422c7a4",
    ),
    (
        "uov equation, faest-v3-128f",
        5181,
        "3edf93e9f0f0935d6f48d271be1ea36f39851887ba801dd5552412225d43c7ee",
    ),
    (
        "uov circuit, degree 2, faest-v3-128s",
        55007,
        "4a6d55524abe4575bf907dd955cea4ebe0f879dd44315a76ce69f3095fbe54fe",
    ),
    (
        "uov circuit, degree 2, faest-v3-128f",
        84197,
        "e556af3fb2e84665bdab1aa34282b9559531075ea67651e65960f512489a8fe9",
    ),
    (
        "uov circuit, degree 16, faest-v3-128s",
        15671,
        "0e1da75e9bf9f2948a1fff4cf01c04964c700f2417d73a958dcf05526b246410",
    ),
    (
        "uov circuit, degree 16, faest-v3-128f",
        23405,
        "6007c116d015610f0277144b108a167b635f90e0a7530e8fd4cb32ccb1f47de2",
    ),
];

/// The same at $`\lambda = 192`$.
const PINNED_V3_192: &[(&str, usize, &str)] = &[
    (
        "products, degree 2, faest-v3-192s",
        5948,
        "459f07e0022b3a67f64cdde0be437ea7c4da85dc19c76fcf1a473f9b92411a37",
    ),
    (
        "products, degree 2, faest-v3-192f",
        6980,
        "d9a7f08bc8541b4b9bc75f70ef3382e52441d44bdb54f0e675398b4cca18b76f",
    ),
    (
        "products, degree 3, faest-v3-192s",
        6348,
        "0e45cb18493b48c4d8ea10709dce51b380943dc9646c3115cbfc9bb25e6e0570",
    ),
    (
        "products, degree 3, faest-v3-192f",
        7580,
        "f4bd02c3f8cd405e55dc34e728c19745e9f5fe236249e24b2781db72d2571f90",
    ),
    (
        "products, degree 5, faest-v3-192s",
        7148,
        "db4551ebc23063ca3edbbd68879da3a8db09e1dde4cf8e0a0f75b20d2dcdce62",
    ),
    (
        "products, degree 5, faest-v3-192f",
        8780,
        "a3d6a1061fedf100f4e50950952d26fa7ae3e7dad43c818e8d55f10ecbb568e7",
    ),
    (
        "products, degree 16, faest-v3-192s",
        11516,
        "b1e3b84febd1243720ba0e386b08b931638b4d185d5d488dd6b68607046587f7",
    ),
    (
        "products, degree 16, faest-v3-192f",
        15332,
        "0360eab1cba140cdc4dc7c72923e428a26714744ad474ac016e98013ec358de7",
    ),
    (
        "byte products, faest-v3-192s",
        6844,
        "222b56714580333cd21a2abe5dde4249e8c54ad38cfe9652105a5bf341995afa",
    ),
    (
        "byte products, faest-v3-192f",
        8324,
        "2ed01eec55c074391a4f87b8e9fea3d36eea81710bf50aae3917e82976e9218e",
    ),
    (
        "shake256 preimage, degree 2, faest-v3-192s",
        80124,
        "001c34cd888b7556c4e7369558eed4f4f25b94aa285a5b6556ed4ae99f0b15d0",
    ),
    (
        "shake256 preimage, degree 2, faest-v3-192f",
        118244,
        "cd4e36f26e4b03b1695cd7c77256b9a7a726df4a2e5262b750288c35eea85f6f",
    ),
    (
        "shake256 preimage, degree 16, faest-v3-192s",
        24700,
        "0f61a4cc2ad2ab8189c37e40b9ed45b8df7b3cc6275caec9cb1f2681cb42de6b",
    ),
    (
        "shake256 preimage, degree 16, faest-v3-192f",
        35108,
        "dbd06b6395ba17b53e9676a04a609c3094f0b8460b23a955383065a09ca44ebf",
    ),
    (
        "uov equation, faest-v3-192s",
        8972,
        "c010c51b15f7a42ccaeea7ea736a46c9662b7c1b05b5b2233af10feb5bec201a",
    ),
    (
        "uov equation, faest-v3-192f",
        11516,
        "9d0c7a6745be84e44475e171167332d8f3e65eeccfddd5d91f33a4559e7f2e66",
    ),
    (
        "uov circuit, degree 2, faest-v3-192s",
        83340,
        "9c9df041f90383e29dc802ef00ec2955f3e6badd85b9fc774619fba02e198fe5",
    ),
    (
        "uov circuit, degree 2, faest-v3-192f",
        123068,
        "aa5c6004bf2a35c85ecb1082c169de19a69e5c8fac2cd09077d860a4345c0c4c",
    ),
    (
        "uov circuit, degree 16, faest-v3-192s",
        27916,
        "c9adf3d41eefa8b41bce2590c3982ba9a63a2696fad7c8815b32ab31c8acac10",
    ),
    (
        "uov circuit, degree 16, faest-v3-192f",
        39932,
        "dd255de7c717115b4455d4924d3ee04e7c8e876c778646ef02d8981e063354b5",
    ),
];

/// The same at $`\lambda = 256`$.
const PINNED_V3_256: &[(&str, usize, &str)] = &[
    (
        "products, degree 2, faest-v3-256s",
        10904,
        "d779eaf6956fb08fd7c144937e38ca7a966cc4cb03d82afa206f85f4f7c9dafa",
    ),
    (
        "products, degree 2, faest-v3-256f",
        12858,
        "c95488e8b6ccf2d4b0bd156559622a7eae6fb1afe7559d7a01f1960339d5a6dd",
    ),
    (
        "products, degree 3, faest-v3-256s",
        11630,
        "7d942f103c8dcc82b131f0867742e7f640b60d5e8cc83fde4b5027e9d4ba9a4d",
    ),
    (
        "products, degree 3, faest-v3-256f",
        13947,
        "8a5219c48aaa736c479d32f41ecfa6471df571e67ce5c75103d843b51085bc22",
    ),
    (
        "products, degree 5, faest-v3-256s",
        13082,
        "d5f836ce285813d31dba2c38515e250f2d8426596176111fc97ecee59fa706d4",
    ),
    (
        "products, degree 5, faest-v3-256f",
        16125,
        "5b9b3dbc74afb932f9fac9b4968c6420b4ef6812e1eb9295b957b441e4082d8b",
    ),
    (
        "products, degree 16, faest-v3-256s",
        21024,
        "76d4b03c533a86928c33b8a66c0d2d386cf751b4bd0861b6e41d4c376b2dab41",
    ),
    (
        "products, degree 16, faest-v3-256f",
        28038,
        "09b2184eb07472ca7e2aff0a4920e4bce67d789ae00241145c6315ca8ab8311d",
    ),
    (
        "byte products, faest-v3-256s",
        12136,
        "7a2cf5acf1a8a36ad5a1c7be703be33e03e7513a243fda450ce6a240a0f1cd24",
    ),
    (
        "byte products, faest-v3-256f",
        14706,
        "24cf16917c3b9f79c69c2d337c3beace0c7d0bdd423bbded720a31ea9a5f80c9",
    ),
    (
        "shake256 preimage, degree 2, faest-v3-256s",
        112896,
        "8dfa92d63c092fbd82abcfbfa8e30a391ffd606c4719cdb9917f27a50ebc2713",
    ),
    (
        "shake256 preimage, degree 2, faest-v3-256f",
        165846,
        "72ceda11735d87e3e2a7d9de29b39e9a7483f2684ba616f0477acc91a119e7db",
    ),
    (
        "shake256 preimage, degree 16, faest-v3-256s",
        39152,
        "5b5c5065d4889e7cb5847d2a6aa127a117ed06c2d2615f83f1c047543d9ff165",
    ),
    (
        "shake256 preimage, degree 16, faest-v3-256f",
        55230,
        "6e6ad5017927822c79e1266ae59fa2010c151e4d2870e9f5d4e1b83248e51d9a",
    ),
    (
        "uov equation, faest-v3-256s",
        16514,
        "4324ad98f2e02aea7036cab0651810889c6a6dc94ee912531362793dab3027eb",
    ),
    (
        "uov equation, faest-v3-256f",
        21273,
        "c0d82bbd8f00a31a33a71620be633d0ed5b7279473e2c9b4c9640e28b4ff0485",
    ),
    (
        "uov circuit, degree 2, faest-v3-256s",
        118770,
        "84641d6d8ebf954bea033d7d6e359ef29eb2bb8105992a8b0fd5a0586f0c94f9",
    ),
    (
        "uov circuit, degree 2, faest-v3-256f",
        174657,
        "92919a7390641d70715a4b5743170bf34af4c37cbd2099b9d04b340d032c07e3",
    ),
    (
        "uov circuit, degree 16, faest-v3-256s",
        45026,
        "cb6ae2e7b91ef7eff281af631082d9c901609e524e71abd28b968875a856a358",
    ),
    (
        "uov circuit, degree 16, faest-v3-256f",
        64041,
        "740505f657c980c0142bca9bf04f60b76c227be41306cb5e9c702352196b9eb3",
    ),
];
