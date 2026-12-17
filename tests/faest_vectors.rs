//! The FAEST anchor: the building blocks reproduce the test vectors of faest-rs (FAEST v2) byte
//! for byte, at λ = 128 for both profiles of FAEST v2 (`Profile::SMALL_V2` and `Profile::FAST_V2`,
//! the defaults before 0.5.0), and the fields at λ = 192 and 256 too. See
//! `tests/data/faest/README.md` for the provenance of the vectors. Large outputs are compared
//! through faest-rs's digest `hash_array`, the first 64 bytes of SHAKE256.

use serde_json::Value;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use voleith::{
    Gf128, Gf192, Gf256, L128, Profile, bavc,
    level::{Bytes, L192, L256, Level},
    prg::Prg,
    uhash::{VoleHasher, ZkHashKey, leaf_hash},
    vole,
};

fn data(name: &str) -> Value {
    let path = format!("{}/tests/data/faest/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

fn bytes(v: &Value) -> Vec<u8> {
    v.as_array()
        .expect("byte array")
        .iter()
        .map(|b| b.as_u64().expect("byte") as u8)
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// faest-rs `utils::test::hash_array`.
fn hash_array(data: &[u8]) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(data);
    let mut out = vec![0u8; 64];
    h.finalize_xof().read(&mut out);
    out
}

/// The products of one level's entry of `LargeFieldMul.json`, in the field `F`.
fn products_of<F: Copy + PartialEq + core::fmt::Debug + core::ops::Mul<Output = F>>(
    lambda: u64,
    from: impl Fn(&[u8]) -> F,
) -> usize {
    let mut n = 0;
    for entry in data("LargeFieldMul.json").as_array().unwrap() {
        if entry["lambda"] != lambda {
            continue;
        }
        for triple in entry["database"].as_array().unwrap() {
            let [a, b, c] = [0, 1, 2].map(|i| from(&hex(triple[i].as_str().unwrap())));
            assert_eq!(a * b, c, "lambda {lambda}");
            assert_eq!(b * a, c, "lambda {lambda}");
            n += 1;
        }
    }
    n
}

#[test]
fn large_field_multiplication() {
    assert!(products_of(128, Gf128::from_slice) >= 5);
    assert!(products_of(192, Gf192::from_slice) >= 5);
    assert!(products_of(256, Gf256::from_slice) >= 5);
}

/// The embeddings of one level's entry of `LargeFieldByteCombineBits.json`, in the field `F`.
fn embeddings_of<F: PartialEq + core::fmt::Debug>(
    lambda: u64,
    from: impl Fn(&[u8]) -> F,
    embed: impl Fn(u8) -> F,
) -> usize {
    let mut n = 0;
    for entry in data("LargeFieldByteCombineBits.json").as_array().unwrap() {
        if entry["lambda"] != lambda {
            continue;
        }
        for pair in entry["database"].as_array().unwrap() {
            let x = pair[0].as_u64().unwrap() as u8;
            let expected = from(&hex(pair[1].as_str().unwrap()));
            assert_eq!(embed(x), expected, "lambda {lambda}, byte {x}");
            n += 1;
        }
    }
    n
}

#[test]
fn byte_combine_bits() {
    assert!(embeddings_of(128, Gf128::from_slice, Gf128::embed) >= 3);
    assert!(embeddings_of(192, Gf192::from_slice, Gf192::embed) >= 3);
    assert!(embeddings_of(256, Gf256::from_slice, Gf256::embed) >= 3);
}

#[test]
fn leaf_hash_128() {
    for entry in data("leafhash_128.json").as_array().unwrap() {
        let uhash: [u8; 48] = bytes(&entry["uhash"]).try_into().unwrap();
        let x: [u8; 64] = bytes(&entry["x"]).try_into().unwrap();
        assert_eq!(leaf_hash(&uhash, &x).to_vec(), bytes(&entry["expected_h"]));
    }
}

/// The leaf commitments of one level's entry of `leaf_com.json`.
fn leaf_commitments_of<L: Level>(lambda: u64) -> usize {
    let mut n = 0;
    for entry in data("leaf_com.json").as_array().unwrap() {
        if entry["lambda"] != lambda {
            continue;
        }
        let key = bytes_of::<L::Seed>(&bytes(&entry["key"]));
        let iv: [u8; 16] = bytes(&entry["iv"]).try_into().unwrap();
        let tweak = entry["tweak"].as_u64().unwrap() as u32;
        let uhash = bytes_of::<L::LeafCom>(&bytes(&entry["uhash"]));
        let (sd, com) = bavc::leaf_commit::<L>(&key, &iv, tweak, &uhash);
        assert_eq!(
            com.as_bytes(),
            bytes(&entry["expectedCom"]),
            "lambda {lambda}"
        );
        assert_eq!(
            sd.as_bytes(),
            bytes(&entry["expectedSd"]),
            "lambda {lambda}"
        );
        n += 1;
    }
    n
}

/// The array of a level of `b`, which has its length.
fn bytes_of<B: Bytes>(b: &[u8]) -> B {
    let mut out = B::ZERO;
    out.as_bytes_mut().copy_from_slice(b);
    out
}

#[test]
fn leaf_commitments() {
    assert_eq!(leaf_commitments_of::<L128>(128), 1);
    assert_eq!(leaf_commitments_of::<L192>(192), 1);
    assert_eq!(leaf_commitments_of::<L256>(256), 1);
    // the PRG keeps its stream across reads (the leaf commitment reads 64 bytes at once)
    let mut a = Prg::new(&[1; 16], &[2; 16], 3);
    let mut whole = [0u8; 64];
    a.read(&mut whole);
    let mut b = Prg::new(&[1; 16], &[2; 16], 3);
    let mut parts = [0u8; 64];
    b.read(&mut parts[..5]);
    b.read(&mut parts[5..]);
    assert_eq!(whole, parts);
}

#[test]
fn vole_hash_128() {
    for entry in data("volehash_128.json").as_array().unwrap() {
        let sd: [u8; 88] = bytes(&entry["sd"]).try_into().unwrap();
        let hasher = VoleHasher::new(&sd);
        assert_eq!(
            hasher.hash(&bytes(&entry["xs"])).to_vec(),
            bytes(&entry["h"])
        );
    }
}

/// `VOLEHash` and `ZKHash` at λ = 192 and 256 (`uhash::wide`) over the field `F`.
fn wide_hashes_of<F: voleith::Field>(lambda: u64) {
    use voleith::uhash::wide::{VoleHasher, ZkHashKey, vole_hash_bytes};
    let from = F::from_le_slice;
    let mut n = 0;
    for entry in data(&format!("volehash_{lambda}.json")).as_array().unwrap() {
        let hasher = VoleHasher::<F>::new(&bytes(&entry["sd"]));
        let mut out = vec![0u8; vole_hash_bytes::<F>()];
        hasher.hash_into(&bytes(&entry["xs"]), &mut out);
        assert_eq!(out, bytes(&entry["h"]), "VOLEHash, lambda {lambda}");
        n += 1;
    }
    for entry in data(&format!("zkhash_{lambda}.json")).as_array().unwrap() {
        let key = ZkHashKey::<F>::new(&bytes(&entry["sd"]));
        let mut h = key.start();
        for x in entry["x0"].as_array().unwrap() {
            h.update(from(&bytes(x)));
        }
        let x1 = from(&bytes(&entry["x1"]));
        let mut got = vec![0u8; F::BYTES];
        h.finalize(x1).write_le(&mut got);
        assert_eq!(got, bytes(&entry["h"]), "ZKHash, lambda {lambda}");
        n += 1;
    }
    assert!(n >= 4, "{n} hashes at lambda {lambda}");
}

#[test]
fn vole_and_zk_hashes_192_and_256() {
    wide_hashes_of::<Gf192>(192);
    wide_hashes_of::<Gf256>(256);
}

#[test]
fn leaf_hash_192_and_256() {
    use voleith::uhash::wide::{leaf_hash192, leaf_hash256};
    for entry in data("leafhash_192.json").as_array().unwrap() {
        let uhash: [u8; 72] = bytes(&entry["uhash"]).try_into().unwrap();
        let x: [u8; 96] = bytes(&entry["x"]).try_into().unwrap();
        assert_eq!(
            leaf_hash192(&uhash, &x).to_vec(),
            bytes(&entry["expected_h"])
        );
    }
    for entry in data("leafhash_256.json").as_array().unwrap() {
        let uhash: [u8; 96] = bytes(&entry["uhash"]).try_into().unwrap();
        let x: [u8; 128] = bytes(&entry["x"]).try_into().unwrap();
        assert_eq!(
            leaf_hash256(&uhash, &x).to_vec(),
            bytes(&entry["expected_h"])
        );
    }
}

#[test]
fn zk_hash_128() {
    for entry in data("zkhash_128.json").as_array().unwrap() {
        let sd: [u8; 56] = bytes(&entry["sd"]).try_into().unwrap();
        let key = ZkHashKey::<Gf128>::new(&sd);
        let mut h = key.start();
        for x in entry["x0"].as_array().unwrap() {
            h.update(Gf128::from_slice(&bytes(x)));
        }
        let x1 = Gf128::from_slice(&bytes(&entry["x1"]));
        assert_eq!(h.finalize(x1), Gf128::from_slice(&bytes(&entry["h"])));
    }
}

/// faest-rs `bavc::test::bavc_test` at λ = 128: commitment, every key, seed and leaf
/// commitment, the opening (padded to `T_open` nodes) and the reconstruction.
/// The commitment, opening and reconstruction of each of one level's entries of `bavc.json`:
/// faest-rs's root seed, the bytes from 0 on, and its IV.
fn vector_commitments_of<L: Level>(lambda: u64) -> usize {
    let r = bytes_of::<L::Seed>(&(0..(L::LAMBDA / 8) as u8).collect::<Vec<u8>>());
    let iv: [u8; 16] = [
        0x64, 0x2b, 0xb1, 0xf9, 0x7c, 0x5f, 0x97, 0x9a, 0x72, 0xb1, 0xee, 0x39, 0xbe, 0x4e, 0x78,
        0x22,
    ];
    let mut n = 0;
    for entry in data("bavc.json").as_array().unwrap() {
        if entry["lambda"] != lambda {
            continue;
        }
        let profile = match entry["mode"].as_str().unwrap() {
            "s" => Profile::<L>::SMALL_V2,
            "f" => Profile::<L>::FAST_V2,
            other => panic!("mode {other}"),
        };
        let i_delta: Vec<usize> = entry["iDelta"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as usize)
            .collect();
        let commitment = bavc::commit(&profile, &r, &iv);
        assert_eq!(
            commitment.com.as_bytes(),
            bytes(&entry["h"]),
            "{}",
            profile.name()
        );
        let seeds = L::Seed::slice_bytes(&commitment.seeds);
        assert_eq!(
            hash_array(seeds),
            bytes(&entry["hashedSd"]),
            "{}",
            profile.name()
        );
        // the commitment keeps neither the node keys nor the leaf commitments: they are made again
        let keys = bavc::node_keys(&profile, &r, &iv);
        assert_eq!(
            hash_array(L::Seed::slice_bytes(&keys)),
            bytes(&entry["hashedK"])
        );
        let coms = bavc::leaf_commitments(&profile, &r, &iv);
        assert_eq!(
            hash_array(L::LeafCom::slice_bytes(&coms)),
            bytes(&entry["hashedCom"])
        );

        let opening = bavc::open(&profile, &commitment.decom, &i_delta).expect("within T_open");
        let mut decom: Vec<u8> = opening
            .coms
            .iter()
            .flat_map(|c| c.as_bytes().iter().copied())
            .collect();
        decom.extend(
            opening
                .nodes
                .iter()
                .flat_map(|n| n.as_bytes().iter().copied()),
        );
        decom.resize(profile.decommitment_bytes(), 0);
        assert_eq!(
            hash_array(&decom),
            bytes(&entry["hashedDecomI"]),
            "{}",
            profile.name()
        );

        let (c, s) = (3 * L::LAMBDA / 8, L::LAMBDA / 8);
        let (coms_part, nodes_part) = decom.split_at(profile.tau() * c);
        let coms: Vec<L::LeafCom> = coms_part.chunks(c).map(bytes_of).collect();
        let nodes: Vec<L::Seed> = nodes_part.chunks(s).map(bytes_of).collect();
        let (rec_com, rec_seeds) =
            bavc::reconstruct(&profile, &coms, &nodes, &i_delta, &iv).expect("reconstruct");
        assert_eq!(rec_com, commitment.com);
        // the seeds of every leaf but the hidden ones, which faest-rs's reconstruction leaves out
        let hidden: Vec<usize> = (0..profile.tau())
            .map(|i| profile.leaf_offset(i) + i_delta[i])
            .collect();
        let rec_seeds: Vec<L::Seed> = rec_seeds
            .iter()
            .enumerate()
            .filter(|(at, _)| !hidden.contains(at))
            .map(|(_, sd)| *sd)
            .collect();
        assert_eq!(
            hash_array(L::Seed::slice_bytes(&rec_seeds)),
            bytes(&entry["hashedRecSd"]),
            "{}",
            profile.name()
        );
        n += 1;
    }
    n
}

#[test]
fn batch_vector_commitment() {
    assert_eq!(vector_commitments_of::<L128>(128), 2);
    assert_eq!(vector_commitments_of::<L192>(192), 2);
    assert_eq!(vector_commitments_of::<L256>(256), 2);
}

/// faest-rs `vole::test::vole_test` at λ = 128 with the witness length of FAEST-128 v2
/// (`ℓ = 1280`, `ℓ̂ = ℓ + 3λ + B` = 210 bytes) and a zero IV.
/// `VOLECommit` and `VOLEReconstruct` of one level's entries of `vole.json`: faest-rs's root seed,
/// a zero IV, and rows of the length that FAEST's AES witness of the level gives,
/// $`\hat\ell = \ell + 3\lambda + B`$ bits with `l_bytes` the bytes of $`\ell`$.
fn vole_of<L: Level>(lambda: u64, l_bytes: usize) -> usize {
    let r = bytes_of::<L::Seed>(&(0..(L::LAMBDA / 8) as u8).collect::<Vec<u8>>());
    let iv = [0u8; 16];
    let lhat_bytes = l_bytes + 3 * L::LAMBDA / 8 + 2;
    let mut n = 0;
    for entry in data("vole.json").as_array().unwrap() {
        if entry["lambda"] != lambda {
            continue;
        }
        let profile = match entry["mode"].as_str().unwrap() {
            "s" => Profile::<L>::SMALL_V2,
            "f" => Profile::<L>::FAST_V2,
            other => panic!("mode {other}"),
        };
        let vc = vole::commit(&profile, &r, &iv, lhat_bytes);
        assert_eq!(vc.com.as_bytes(), bytes(&entry["h"]), "{}", profile.name());
        assert_eq!(
            hash_array(&vc.c),
            bytes(&entry["hashedC"]),
            "{}",
            profile.name()
        );
        assert_eq!(
            hash_array(&vc.u),
            bytes(&entry["hashedU"]),
            "{}",
            profile.name()
        );
        let v: Vec<u8> = (0..L::LAMBDA).flat_map(|b| vc.v.row(b).to_vec()).collect();
        assert_eq!(
            hash_array(&v),
            bytes(&entry["hashedV"]),
            "{}",
            profile.name()
        );

        let chall = bytes(&entry["chall"]);
        let i_delta = profile.decode_challenge(&chall);
        let opening = bavc::open(&profile, &vc.decom, &i_delta).expect("within T_open");
        let coms: Vec<L::LeafCom> = opening.coms;
        let mut nodes: Vec<L::Seed> = opening.nodes;
        nodes.resize(profile.t_open(), L::Seed::ZERO);
        let (com, q) = vole::reconstruct(&profile, &i_delta, &coms, &nodes, &vc.c, &iv, lhat_bytes)
            .expect("reconstruct");
        assert_eq!(com, vc.com);
        let q_rows: Vec<u8> = (0..L::LAMBDA).flat_map(|b| q.row(b).to_vec()).collect();
        assert_eq!(
            hash_array(&q_rows),
            bytes(&entry["hashedQ"]),
            "{}",
            profile.name()
        );
        // and the VOLE relation holds row by row: Q_b = V_b ⊕ Δ_b u
        for b in 0..L::LAMBDA {
            let delta_b = (chall[b / 8] >> (b % 8)) & 1;
            let expected: Vec<u8> =
                vc.v.row(b)
                    .iter()
                    .zip(vc.u.iter())
                    .map(|(v, u)| v ^ (u & 0u8.wrapping_sub(delta_b)))
                    .collect();
            assert_eq!(q.row(b), expected.as_slice(), "row {b}");
        }
        n += 1;
    }
    n
}

#[test]
fn vole_commit_and_reconstruct() {
    // faest-rs `OWF128`, `OWF192` and `OWF256`: the bytes of the AES witness, `LBytes`
    assert_eq!(vole_of::<L128>(128, 160), 2);
    assert_eq!(vole_of::<L192>(192, 312), 2);
    assert_eq!(vole_of::<L256>(256, 388), 2);
}
