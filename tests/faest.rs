//! FAEST v3 and FAEST-EM v3 signatures (`voleith::faest`, `voleith::faest::em`).
//!
//! The known answers of the NIST round 3 submission (`tests/data/faest-v3`): NIST's AES-256 CTR
//! DRBG (`rng.c`) seeded with the bytes 0 to 47 gives each count's seed and message, as
//! `PQCgenKAT_sign.c` draws them, and a DRBG seeded with a count's seed gives the requests of key
//! generation and of signing. The keys of all 100 counts must equal the known ones, and the
//! signatures of the first counts (all 100 with `VOLEITH_FAEST_KAT=all`) hash to the known SHA-256
//! and verify.
//!
//! Then the behavior of the API: a signature does not verify for another message or key, nor
//! with a bit flipped in any of its parts, nor with another length. It also checks the keys'
//! encodings and their errors, that the same randomness gives the same signature, and that a key of
//! a level serves both of its parameter sets.

use aes::{
    Aes256,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use sha2::{Digest, Sha256};
use voleith::{
    Error, L128, L192, L256, Level,
    faest::{self, ParameterSet, PublicKey, SecretKey, em},
    rand_core::{TryCryptoRng, TryRng, UnwrapErr},
};

/// NIST's AES-256 CTR DRBG of the KAT generators, without derivation function.
struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    /// `randombytes_init(seed, NULL, 256)`.
    fn new(seed: &[u8; 48]) -> Self {
        let mut d = Self {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(seed));
        d
    }

    fn increment(&mut self) {
        for b in self.v.iter_mut().rev() {
            if *b == 0xff {
                *b = 0;
            } else {
                *b += 1;
                break;
            }
        }
    }

    fn block(&self) -> [u8; 16] {
        let mut b = self.v.into();
        Aes256::new(&self.key.into()).encrypt_block(&mut b);
        b.into()
    }

    /// `AES256_CTR_DRBG_Update`.
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.as_chunks_mut::<16>().0 {
            self.increment();
            chunk.copy_from_slice(&self.block());
        }
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    /// `randombytes(x, xlen)`: one request.
    fn bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            self.increment();
            let b = self.block();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        self.update(None);
    }
}

impl TryRng for Drbg {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.bytes(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.bytes(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.bytes(dest);
        Ok(())
    }
}

impl TryCryptoRng for Drbg {}

/// The seeds and messages of the 100 counts, from the master DRBG of `PQCgenKAT_sign.c`.
fn counts() -> Vec<([u8; 48], Vec<u8>)> {
    let entropy: [u8; 48] = core::array::from_fn(|i| i as u8);
    let mut master = Drbg::new(&entropy);
    (0..100)
        .map(|i| {
            let mut seed = [0u8; 48];
            master.bytes(&mut seed);
            let mut msg = vec![0u8; 33 * (i + 1)];
            master.bytes(&mut msg);
            (seed, msg)
        })
        .collect()
}

/// One known answer: the keys and the SHA-256 of the signature.
struct Answer {
    pk: Vec<u8>,
    sk: Vec<u8>,
    sig_sha256: [u8; 32],
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The known answers of `kat_<name>.txt`.
fn answers(name: &str) -> Vec<Answer> {
    let path = format!(
        "{}/tests/data/faest-v3/kat_{name}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).expect("the known answers");
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .enumerate()
        .map(|(i, l)| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f[0], i.to_string(), "count {i}");
            Answer {
                pk: hex(f[1]),
                sk: hex(f[2]),
                sig_sha256: hex(f[3]).try_into().expect("32 bytes"),
            }
        })
        .collect()
}

/// The first counts of the known answers that a test checks: all 100 with
/// `VOLEITH_FAEST_KAT=all`, else the first `quick`.
fn checked(quick: usize) -> usize {
    match std::env::var("VOLEITH_FAEST_KAT").as_deref() {
        Ok("all") => 100,
        _ => quick,
    }
}

/// The keys of every count of the level `L` against the known answers of `name`.
fn keys_of<L: Level>(name: &str) {
    let answers = answers(name);
    for (i, ((seed, _), a)) in counts().iter().zip(&answers).enumerate() {
        let mut rng = UnwrapErr(Drbg::new(seed));
        let (sk, pk) = faest::keygen::<L, _>(&mut rng);
        assert_eq!(
            pk.as_bytes(),
            a.pk.as_slice(),
            "{name}: public key of count {i}"
        );
        assert_eq!(
            sk.as_bytes(),
            a.sk.as_slice(),
            "{name}: secret key of count {i}"
        );
    }
}

#[test]
fn master_drbg_gives_the_known_first_seed() {
    // count 0 of every .rsp file
    let (seed, msg) = &counts()[0];
    assert_eq!(
        seed.to_vec(),
        hex(
            "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1"
        )
    );
    assert_eq!(
        msg.to_vec(),
        hex("d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8")
    );
}

#[test]
fn keys_of_every_count() {
    keys_of::<L128>("128s");
    keys_of::<L192>("192s");
    keys_of::<L256>("256s");
}

/// The signatures of the first counts of `name` against the known answers, each verified.
fn signatures_of<L: Level>(set: &ParameterSet<L>, name: &str, quick: usize) {
    let answers = answers(name);
    for (i, ((seed, msg), a)) in counts()
        .iter()
        .zip(&answers)
        .take(checked(quick))
        .enumerate()
    {
        let mut rng = UnwrapErr(Drbg::new(seed));
        let (sk, pk) = faest::keygen::<L, _>(&mut rng);
        let sig = faest::sign(set, &sk, msg, &mut rng).expect("a signature");
        assert_eq!(sig.len(), set.signature_bytes());
        let digest: [u8; 32] = Sha256::digest(&sig).into();
        assert_eq!(digest, a.sig_sha256, "{name}: signature of count {i}");
        faest::verify(set, &pk, msg, &sig).expect("the known signature verifies");
    }
}

#[test]
fn signatures_of_faest_128s() {
    signatures_of(&ParameterSet::<L128>::SMALL, "128s", 4);
}

#[test]
fn signatures_of_faest_128f() {
    signatures_of(&ParameterSet::<L128>::FAST, "128f", 4);
}

#[test]
fn signatures_of_faest_192s() {
    signatures_of(&ParameterSet::<L192>::SMALL, "192s", 4);
}

#[test]
fn signatures_of_faest_192f() {
    signatures_of(&ParameterSet::<L192>::FAST, "192f", 4);
}

#[test]
fn signatures_of_faest_256s() {
    signatures_of(&ParameterSet::<L256>::SMALL, "256s", 4);
}

#[test]
fn signatures_of_faest_256f() {
    signatures_of(&ParameterSet::<L256>::FAST, "256f", 4);
}

/// The bytes of the parts of a signature of `set`, in order: the corrections, the gate
/// corrections, u_tilde, d, a_tilde_1 to a_tilde_6, the hidden leaves' commitments, the nodes of
/// the opening, chall3, iv_pre and the counter.
fn parts<L: Level>(set: &ParameterSet<L>) -> [(&'static str, usize); 10] {
    let lb = L::LAMBDA / 8;
    let (tau, ell, n_mult, t_open) = match set.name() {
        "FAEST-128s" => (11, 960, 312, 102),
        "FAEST-128f" => (17, 960, 312, 108),
        "FAEST-192s" => (16, 1728, 504, 162),
        "FAEST-192f" => (24, 1728, 504, 163),
        "FAEST-256s" => (22, 2208, 696, 225),
        _ => (33, 2208, 704, 229),
    };
    [
        ("c", (tau - 1) * ell / 8),
        ("c_mult", 10 * usize::div_ceil(n_mult, 8)),
        ("u_tilde", 4 * lb),
        ("d", ell / 8),
        ("a_tilde", 6 * lb),
        ("coms", 3 * tau * lb),
        ("nodes", t_open * lb),
        ("chall3", lb),
        ("iv_pre", 16),
        ("ctr", 4),
    ]
}

/// A signature of `set` refused for another message, another key, another length and a bit
/// flipped in each of its parts (the first, a middle and the last byte of each).
fn refusals<L: Level>(set: ParameterSet<L>) {
    let name = set.name();
    let mut rng = Drbg::new(&[7; 48]);
    let (sk, pk) = faest::keygen::<L, _>(&mut UnwrapErr(&mut rng));
    let (_, other_pk) = faest::keygen::<L, _>(&mut UnwrapErr(&mut rng));
    let sig = faest::sign(&set, &sk, b"message", &mut UnwrapErr(&mut rng)).expect("a signature");
    assert_eq!(faest::verify(&set, &pk, b"message", &sig), Ok(()), "{name}");
    assert_eq!(
        faest::verify(&set, &pk, b"massage", &sig),
        Err(Error::Rejected),
        "{name}: another message"
    );
    assert!(
        faest::verify(&set, &other_pk, b"message", &sig).is_err(),
        "{name}: another key"
    );
    let n = set.signature_bytes();
    for len in [0, n - 1, n + 1] {
        let mut s = sig.clone();
        s.resize(len, 0);
        assert_eq!(
            faest::verify(&set, &pk, b"message", &s),
            Err(Error::ProofLength {
                expected: n,
                actual: len
            }),
            "{name}: length {len}"
        );
    }
    let layout = parts(&set);
    assert_eq!(
        layout.iter().map(|p| p.1).sum::<usize>(),
        n,
        "{name}: the parts"
    );
    let mut at = 0;
    for (part, len) in layout {
        for byte in [at, at + len / 2, at + len - 1] {
            let mut s = sig.clone();
            s[byte] ^= 0x80;
            assert!(
                faest::verify(&set, &pk, b"message", &s).is_err(),
                "{name}: byte {byte} of {part} flipped"
            );
        }
        at += len;
    }
}

#[test]
fn signatures_are_refused_for_anything_else() {
    refusals(ParameterSet::<L128>::SMALL);
    refusals(ParameterSet::<L128>::FAST);
    refusals(ParameterSet::<L192>::SMALL);
    refusals(ParameterSet::<L192>::FAST);
    refusals(ParameterSet::<L256>::SMALL);
    refusals(ParameterSet::<L256>::FAST);
}

/// Every bit of a FAEST-128f signature flipped, one at a time, is refused, every 7th bit of it to
/// keep the test short.
#[test]
fn every_seventh_bit_of_a_signature_flipped_is_refused() {
    let set = ParameterSet::<L128>::FAST;
    let mut rng = Drbg::new(&[9; 48]);
    let (sk, pk) = faest::keygen::<L128, _>(&mut UnwrapErr(&mut rng));
    let sig = faest::sign(&set, &sk, b"flip", &mut UnwrapErr(&mut rng)).expect("a signature");
    for bit in (0..8 * sig.len()).step_by(7) {
        let mut s = sig.clone();
        s[bit / 8] ^= 1 << (bit % 8);
        assert!(
            faest::verify(&set, &pk, b"flip", &s).is_err(),
            "bit {bit} flipped"
        );
    }
}

/// The opening's padding, the nodes past those an opening reveals, must be zero.
#[test]
fn padding_of_the_opening_must_be_zero() {
    let set = ParameterSet::<L128>::FAST;
    let mut rng = Drbg::new(&[11; 48]);
    let (sk, pk) = faest::keygen::<L128, _>(&mut UnwrapErr(&mut rng));
    let sig = faest::sign(&set, &sk, b"pad", &mut UnwrapErr(&mut rng)).expect("a signature");
    // the last node slot, zero unless the opening took all T_open nodes
    let end = sig.len() - 4 - 16 - 16;
    assert!(
        sig[end - 16..end].iter().all(|&b| b == 0),
        "a padded opening"
    );
    let mut s = sig.clone();
    s[end - 1] = 1;
    assert_eq!(
        faest::verify(&set, &pk, b"pad", &s),
        Err(Error::MalformedOpening)
    );
}

#[test]
fn keys_encode_and_decode() {
    fn at<L: Level>() {
        let mut rng = Drbg::new(&[13; 48]);
        let (sk, pk) = faest::keygen::<L, _>(&mut UnwrapErr(&mut rng));
        assert_eq!(sk.as_bytes().len(), SecretKey::<L>::BYTES);
        assert_eq!(pk.as_bytes().len(), PublicKey::<L>::BYTES);
        let sk2 = SecretKey::<L>::from_bytes(sk.as_bytes()).expect("a secret key");
        assert_eq!(sk2.public_key(), pk);
        assert_eq!(PublicKey::<L>::from_bytes(pk.as_bytes()), Ok(pk.clone()));
        // x is the first 16 bytes of both
        assert_eq!(sk.as_bytes()[..16], pk.as_bytes()[..16]);
        let n = SecretKey::<L>::BYTES;
        assert_eq!(
            SecretKey::<L>::from_bytes(&sk.as_bytes()[..n - 1]).err(),
            Some(Error::KeyLength {
                expected: n,
                actual: n - 1
            })
        );
        assert_eq!(
            PublicKey::<L>::from_bytes(&pk.as_bytes()[1..]),
            Err(Error::KeyLength {
                expected: PublicKey::<L>::BYTES,
                actual: PublicKey::<L>::BYTES - 1
            })
        );
        // an AES key with bits 0 and 1 set is outside FAEST's key space
        let mut bad = sk.as_bytes().to_vec();
        bad[16] |= 0b11;
        assert_eq!(
            SecretKey::<L>::from_bytes(&bad).err(),
            Some(Error::InvalidKey)
        );
    }
    at::<L128>();
    at::<L192>();
    at::<L256>();
    assert_eq!(
        (
            SecretKey::<L128>::BYTES,
            SecretKey::<L192>::BYTES,
            SecretKey::<L256>::BYTES
        ),
        (32, 40, 48)
    );
    assert_eq!(
        (
            PublicKey::<L128>::BYTES,
            PublicKey::<L192>::BYTES,
            PublicKey::<L256>::BYTES
        ),
        (32, 48, 48)
    );
}

#[test]
fn the_same_randomness_gives_the_same_signature() {
    let mut rng = Drbg::new(&[15; 48]);
    let (sk, pk) = faest::keygen::<L192, _>(&mut UnwrapErr(&mut rng));
    // a key of a level serves both of its sets
    for set in [ParameterSet::<L192>::SMALL, ParameterSet::<L192>::FAST] {
        let det = faest::sign_with_randomness(&set, &sk, b"det", &[]).expect("a signature");
        assert_eq!(
            faest::sign_with_randomness(&set, &sk, b"det", &[]),
            Ok(det.clone()),
            "{}: deterministic",
            set.name()
        );
        let other = faest::sign_with_randomness(&set, &sk, b"det", &[1; 24]).expect("a signature");
        assert_ne!(det, other, "{}: another rho", set.name());
        for sig in [&det, &other] {
            assert_eq!(
                faest::verify(&set, &pk, b"det", sig),
                Ok(()),
                "{}",
                set.name()
            );
        }
    }
}

#[test]
fn the_signature_sizes_are_those_of_faest_v3() {
    // Table 3.2 of the specification
    assert_eq!(ParameterSet::<L128>::SMALL.signature_bytes(), 4066);
    assert_eq!(ParameterSet::<L128>::FAST.signature_bytes(), 5170);
    assert_eq!(ParameterSet::<L192>::SMALL.signature_bytes(), 9410);
    assert_eq!(ParameterSet::<L192>::FAST.signature_bytes(), 11738);
    assert_eq!(ParameterSet::<L256>::SMALL.signature_bytes(), 16626);
    assert_eq!(ParameterSet::<L256>::FAST.signature_bytes(), 20856);
}

// FAEST-EM

/// The keys of every count of the level `L` against the known answers of FAEST-EM's `name`.
fn em_keys_of<L: Level>(name: &str) {
    let answers = answers(name);
    for (i, ((seed, _), a)) in counts().iter().zip(&answers).enumerate() {
        let mut rng = UnwrapErr(Drbg::new(seed));
        let (sk, pk) = em::keygen::<L, _>(&mut rng);
        assert_eq!(
            pk.as_bytes(),
            a.pk.as_slice(),
            "{name}: public key of count {i}"
        );
        assert_eq!(
            sk.as_bytes(),
            a.sk.as_slice(),
            "{name}: secret key of count {i}"
        );
    }
}

#[test]
fn em_keys_of_every_count() {
    em_keys_of::<L128>("em_128s");
    em_keys_of::<L192>("em_192s");
    em_keys_of::<L256>("em_256s");
}

/// The signatures of the first counts of FAEST-EM's `name` against the known answers, each
/// verified.
fn em_signatures_of<L: Level>(set: &em::ParameterSet<L>, name: &str, quick: usize) {
    let answers = answers(name);
    for (i, ((seed, msg), a)) in counts()
        .iter()
        .zip(&answers)
        .take(checked(quick))
        .enumerate()
    {
        let mut rng = UnwrapErr(Drbg::new(seed));
        let (sk, pk) = em::keygen::<L, _>(&mut rng);
        let sig = em::sign(set, &sk, msg, &mut rng).expect("a signature");
        assert_eq!(sig.len(), set.signature_bytes());
        let digest: [u8; 32] = Sha256::digest(&sig).into();
        assert_eq!(digest, a.sig_sha256, "{name}: signature of count {i}");
        em::verify(set, &pk, msg, &sig).expect("the known signature verifies");
    }
}

#[test]
fn signatures_of_faest_em_128s() {
    em_signatures_of(&em::ParameterSet::<L128>::SMALL, "em_128s", 4);
}

#[test]
fn signatures_of_faest_em_128f() {
    em_signatures_of(&em::ParameterSet::<L128>::FAST, "em_128f", 4);
}

#[test]
fn signatures_of_faest_em_192s() {
    em_signatures_of(&em::ParameterSet::<L192>::SMALL, "em_192s", 4);
}

#[test]
fn signatures_of_faest_em_192f() {
    em_signatures_of(&em::ParameterSet::<L192>::FAST, "em_192f", 4);
}

#[test]
fn signatures_of_faest_em_256s() {
    em_signatures_of(&em::ParameterSet::<L256>::SMALL, "em_256s", 4);
}

#[test]
fn signatures_of_faest_em_256f() {
    em_signatures_of(&em::ParameterSet::<L256>::FAST, "em_256f", 4);
}

/// The bytes of the parts of a signature of FAEST-EM's `set`, as [`parts`]: its leaf commitments
/// have 2 lambda bits.
fn em_parts<L: Level>(set: &em::ParameterSet<L>) -> [(&'static str, usize); 10] {
    let lb = L::LAMBDA / 8;
    let (tau, ell, n_mult, t_open) = match set.name() {
        "FAEST-EM-128s" => (11, 640, 312, 103),
        "FAEST-EM-128f" => (17, 640, 312, 105),
        "FAEST-EM-192s" => (16, 1152, 504, 162),
        "FAEST-EM-192f" => (25, 1152, 504, 171),
        "FAEST-EM-256s" => (22, 1792, 696, 218),
        _ => (33, 1792, 704, 229),
    };
    [
        ("c", (tau - 1) * ell / 8),
        ("c_mult", 10 * usize::div_ceil(n_mult, 8)),
        ("u_tilde", 4 * lb),
        ("d", ell / 8),
        ("a_tilde", 6 * lb),
        ("coms", 2 * tau * lb),
        ("nodes", t_open * lb),
        ("chall3", lb),
        ("iv_pre", 16),
        ("ctr", 4),
    ]
}

/// A signature of FAEST-EM's `set` refused for another message, another key, another length and
/// a bit flipped in each of its parts (the first, a middle and the last byte of each).
fn em_refusals<L: Level>(set: em::ParameterSet<L>) {
    let name = set.name();
    let mut rng = Drbg::new(&[17; 48]);
    let (sk, pk) = em::keygen::<L, _>(&mut UnwrapErr(&mut rng));
    let (_, other_pk) = em::keygen::<L, _>(&mut UnwrapErr(&mut rng));
    let sig = em::sign(&set, &sk, b"message", &mut UnwrapErr(&mut rng)).expect("a signature");
    assert_eq!(em::verify(&set, &pk, b"message", &sig), Ok(()), "{name}");
    assert_eq!(
        em::verify(&set, &pk, b"massage", &sig),
        Err(Error::Rejected),
        "{name}: another message"
    );
    assert!(
        em::verify(&set, &other_pk, b"message", &sig).is_err(),
        "{name}: another key"
    );
    let n = set.signature_bytes();
    for len in [0, n - 1, n + 1] {
        let mut s = sig.clone();
        s.resize(len, 0);
        assert_eq!(
            em::verify(&set, &pk, b"message", &s),
            Err(Error::ProofLength {
                expected: n,
                actual: len
            }),
            "{name}: length {len}"
        );
    }
    let layout = em_parts(&set);
    assert_eq!(
        layout.iter().map(|p| p.1).sum::<usize>(),
        n,
        "{name}: the parts"
    );
    let mut at = 0;
    for (part, len) in layout {
        for byte in [at, at + len / 2, at + len - 1] {
            let mut s = sig.clone();
            s[byte] ^= 0x80;
            assert!(
                em::verify(&set, &pk, b"message", &s).is_err(),
                "{name}: byte {byte} of {part} flipped"
            );
        }
        at += len;
    }
}

#[test]
fn em_signatures_are_refused_for_anything_else() {
    em_refusals(em::ParameterSet::<L128>::SMALL);
    em_refusals(em::ParameterSet::<L128>::FAST);
    em_refusals(em::ParameterSet::<L192>::SMALL);
    em_refusals(em::ParameterSet::<L192>::FAST);
    em_refusals(em::ParameterSet::<L256>::SMALL);
    em_refusals(em::ParameterSet::<L256>::FAST);
}

#[test]
fn em_keys_encode_and_decode() {
    fn at<L: Level>() {
        let mut rng = Drbg::new(&[19; 48]);
        let (sk, pk) = em::keygen::<L, _>(&mut UnwrapErr(&mut rng));
        let lb = L::LAMBDA / 8;
        assert_eq!(sk.as_bytes().len(), em::SecretKey::<L>::BYTES);
        assert_eq!(pk.as_bytes().len(), em::PublicKey::<L>::BYTES);
        let sk2 = em::SecretKey::<L>::from_bytes(sk.as_bytes()).expect("a secret key");
        assert_eq!(sk2.public_key(), pk);
        assert_eq!(
            em::PublicKey::<L>::from_bytes(pk.as_bytes()),
            Ok(pk.clone())
        );
        // x is the first lambda / 8 bytes of both
        assert_eq!(sk.as_bytes()[..lb], pk.as_bytes()[..lb]);
        let n = em::SecretKey::<L>::BYTES;
        assert_eq!(
            em::SecretKey::<L>::from_bytes(&sk.as_bytes()[..n - 1]).err(),
            Some(Error::KeyLength {
                expected: n,
                actual: n - 1
            })
        );
        assert_eq!(
            em::PublicKey::<L>::from_bytes(&pk.as_bytes()[1..]),
            Err(Error::KeyLength {
                expected: em::PublicKey::<L>::BYTES,
                actual: em::PublicKey::<L>::BYTES - 1
            })
        );
        // a key with bits 0 and 1 set is outside FAEST-EM's key space
        let mut bad = sk.as_bytes().to_vec();
        bad[lb] |= 0b11;
        assert_eq!(
            em::SecretKey::<L>::from_bytes(&bad).err(),
            Some(Error::InvalidKey)
        );
    }
    at::<L128>();
    at::<L192>();
    at::<L256>();
    assert_eq!(
        (
            em::SecretKey::<L128>::BYTES,
            em::SecretKey::<L192>::BYTES,
            em::SecretKey::<L256>::BYTES
        ),
        (32, 48, 64)
    );
    assert_eq!(
        (
            em::PublicKey::<L128>::BYTES,
            em::PublicKey::<L192>::BYTES,
            em::PublicKey::<L256>::BYTES
        ),
        (32, 48, 64)
    );
}

#[test]
fn em_the_same_randomness_gives_the_same_signature() {
    let mut rng = Drbg::new(&[21; 48]);
    let (sk, pk) = em::keygen::<L256, _>(&mut UnwrapErr(&mut rng));
    // a key of a level serves both of its sets
    for set in [
        em::ParameterSet::<L256>::SMALL,
        em::ParameterSet::<L256>::FAST,
    ] {
        let det = em::sign_with_randomness(&set, &sk, b"det", &[]).expect("a signature");
        assert_eq!(
            em::sign_with_randomness(&set, &sk, b"det", &[]),
            Ok(det.clone()),
            "{}: deterministic",
            set.name()
        );
        let other = em::sign_with_randomness(&set, &sk, b"det", &[1; 32]).expect("a signature");
        assert_ne!(det, other, "{}: another rho", set.name());
        for sig in [&det, &other] {
            assert_eq!(em::verify(&set, &pk, b"det", sig), Ok(()), "{}", set.name());
        }
    }
}

#[test]
fn the_signature_sizes_are_those_of_faest_em_v3() {
    // Table 3.1 of the specification
    assert_eq!(em::ParameterSet::<L128>::SMALL.signature_bytes(), 3466);
    assert_eq!(em::ParameterSet::<L128>::FAST.signature_bytes(), 4170);
    assert_eq!(em::ParameterSet::<L192>::SMALL.signature_bytes(), 7874);
    assert_eq!(em::ParameterSet::<L192>::FAST.signature_bytes(), 9818);
    assert_eq!(em::ParameterSet::<L256>::SMALL.signature_bytes(), 14554);
    assert_eq!(em::ParameterSet::<L256>::FAST.signature_bytes(), 18084);
}
