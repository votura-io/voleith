//! The constant-time check of the prover under Valgrind's Memcheck, on the binary as built (the
//! method of ctgrind and TIMECOP, with side-channel-toolkit's hooks). The witness and every byte
//! that the random number generator returns are secret ([`SecretRng`]). Memcheck then reports each
//! branch and each memory address that depends on them, but for what the prover reveals on purpose
//! and marks public itself: the challenges, which hash commitments to the witness, and whether the
//! witness satisfies the constraints. On Linux, x86-64 or AArch64:
//!
//! ```text
//! cargo test --release --features constant-time,ctgrind --test ctgrind --no-run
//! CTGRIND_REQUIRED=1 valgrind --error-exitcode=1 --track-origins=yes <the binary that cargo names>
//! ```
//!
//! With `RUSTFLAGS='--cfg voleith_portable --cfg aes_backend="soft"'` the same check runs on the
//! portable carry-less multiplication and the software AES of the `aes` crate, which processors
//! without PCLMULQDQ, PMULL or the AES instructions run. With `VOLEITH_BACKEND` set to `pmull`,
//! `pclmulqdq` or `portable`, the check fails unless that is the product it runs, and with
//! `VOLEITH_AES` set to `armv8`, `aes-ni`, `vaes` or `aes crate`, unless that is the AES of the
//! PRG.
//!
//! At λ = 128 it proves, under both profiles (FAEST v3's), products of bits at the degrees 3 and 5
//! (passes of four points and of one), the first also under FAEST v2's profiles, products in the
//! embedded GF(2⁸), a SHAKE256 preimage under both layouts of the gadget (degree 2 and 16), the UOV
//! equation, and the UOV verification circuit under both layouts (statements of `tests/common`),
//! makes each proof public as a verifier receives it and verifies it, and has the prover refuse
//! false witnesses. At 192 and 256, whose code differs in the field, AES, SHAKE256 and the hashes
//! but runs the same steps, it proves under the fast profile products at the degree 3 (also under
//! FAEST v2's fast profile), the embedded products, the preimage at the degree 16, and the UOV
//! equation and circuit (degree 16) with the parameters of the level (uov-III, uov-V). It then
//! makes a FAEST v3 key pair and a signature with each of FAEST's six parameter sets: the AES key
//! is secret, and key generation makes the block `x`, the public key and whether it discards a draw
//! public, as FAEST does. The same with FAEST-EM's six sets, whose secret is the plaintext of
//! Rijndael. Without the feature `ctgrind`, or outside Valgrind, it runs the same operations and
//! checks nothing, and fails if `CTGRIND_REQUIRED=1`.
//!
//! With `CTGRIND_PROFILES=fast` it checks only the fast profile at λ = 128, as at 192 and 256, and
//! only FAEST's and FAEST-EM's fast sets: the same code with other parameters (fewer leaves per
//! tree), in a fraction of the time. CI's jobs on the portable products, where Memcheck took 29
//! minutes on x86-64 and 44 on 32-bit x86, do so on pushes and check everything in the weekly run.

mod common;

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use rand_core::{Rng, TryCryptoRng, TryRng};
use side_channel_toolkit::ctgrind::{public, running_on_valgrind, secret};
use voleith::{
    L128, L192, L256, Level, Profile, Statement,
    faest::{self, ParameterSet, em},
    field,
    gadgets::keccak::Layout,
    oracle, prg, prove, verify,
};

/// A random number generator whose every output is secret.
struct SecretRng(ShakeRng);

impl TryRng for SecretRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut x = self.0.next_u32();
        secret(&mut x);
        Ok(x)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut x = self.0.next_u64();
        secret(&mut x);
        Ok(x)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dest);
        secret(dest);
        Ok(())
    }
}

impl TryCryptoRng for SecretRng {}

/// Runs `f`, its name printed first, so that Memcheck's reports can be placed.
fn step<T>(name: &str, f: impl FnOnce() -> T) -> T {
    eprintln!("ctgrind: {name}");
    f()
}

/// Proves `st` for the secret witness `w` under `profiles`, makes each proof public and verifies
/// it: with the feature `parallel`, the passes over the constraints run as tasks. With
/// `false_byte`, flips a bit of that byte of the witness and has the prover refuse it.
fn check<L: Level, S: Statement>(
    name: &str,
    st: &S,
    w: &[u8],
    false_byte: Option<usize>,
    profiles: &[Profile<L>],
    rng: &mut SecretRng,
) {
    let mut w = w.to_vec();
    secret(&mut w[..]);
    for &profile in profiles {
        let case = format!("{name}, {}", profile.name());
        let mut proof = step(&format!("{case}: proving"), || {
            prove(&profile, st, &w, b"ctgrind", rng)
        })
        .expect("a proof");
        public(&mut proof[..]);
        step(&format!("{case}: verification"), || {
            verify(&profile, st, b"ctgrind", &proof)
        })
        .expect("the proof verifies");
    }
    if let Some(byte) = false_byte {
        let mut false_witness = w.clone();
        false_witness[byte] ^= 1;
        let refused = step(&format!("{name}: a false witness"), || {
            prove(&Profile::<L>::FAST, st, &false_witness, b"ctgrind", rng)
        });
        assert!(refused.is_err(), "the prover refuses a false witness");
    }
}

fn main() {
    let checked = running_on_valgrind();
    eprintln!(
        "ctgrind: {}",
        if checked {
            "under Valgrind, every secret marked undefined"
        } else {
            "not under Valgrind, or built without the feature `ctgrind`: nothing is checked"
        }
    );
    if !checked && std::env::var_os("CTGRIND_REQUIRED").is_some_and(|v| v == "1") {
        eprintln!("ctgrind: CTGRIND_REQUIRED=1, but this run would check nothing");
        std::process::exit(1);
    }
    eprintln!(
        "ctgrind: carry-less multiplication {}, AES {}{}, Keccak {}",
        field::backend(),
        prg::backend(),
        if prg::backend() == "aes crate" && cfg!(aes_backend = "soft") {
            " (its software AES, fixsliced)"
        } else {
            ""
        },
        oracle::backend(),
    );
    // CI names the product and the AES that each job means to check, so that a job cannot check
    // others in silence (voleith 0.1.0's arm64 job checked the portable product where it claimed
    // PMULL)
    if let Some(expected) = std::env::var_os("VOLEITH_BACKEND")
        && expected != field::backend()
    {
        eprintln!("ctgrind: VOLEITH_BACKEND={expected:?}, but this run multiplies otherwise");
        std::process::exit(1);
    }
    if let Some(expected) = std::env::var_os("VOLEITH_AES")
        && expected != prg::backend()
    {
        eprintln!("ctgrind: VOLEITH_AES={expected:?}, but this run encrypts otherwise");
        std::process::exit(1);
    }
    let mut rng = SecretRng(ShakeRng::new("ctgrind prover"));
    let small = std::env::var_os("CTGRIND_PROFILES").is_none_or(|v| v != "fast");
    let all: &[Profile<L128>] = if small {
        &Profile::<L128>::ALL
    } else {
        &[Profile::<L128>::FAST]
    };
    for degree in [3, 5] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new("ctgrind products"));
        check(
            &format!("products, degree {degree}"),
            &st,
            &w,
            Some(0),
            all,
            &mut rng,
        );
    }
    // FAEST v2's profiles, whose vector commitment keys each instance's leaves with a key of
    // their own
    let v2: &[Profile<L128>] = if small {
        &[Profile::<L128>::SMALL_V2, Profile::<L128>::FAST_V2]
    } else {
        &[Profile::<L128>::FAST_V2]
    };
    let st = Products {
        degree: 3,
        groups: 7,
    };
    let w = st.witness(&mut ShakeRng::new("ctgrind products"));
    check("products, degree 3", &st, &w, Some(0), v2, &mut rng);
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("ctgrind byte products"));
    check("byte products", &st, &w, Some(2), all, &mut rng);
    let x = ShakeRng::new("ctgrind preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (mut st, w) = Preimage::new(layout, &x);
        // the image is the statement, public
        public(&mut st.y);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        check(&name, &st, &w, Some(0), all, &mut rng);
    }
    let f = UovFixture::new("ctgrind uov");
    let (st, w) = UovEquation::new(&f);
    check("uov equation", &st, &w, Some(3), all, &mut rng);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        check(&name, &st, &w, Some(48), all, &mut rng);
    }
    wide::<L192>(&uov::Params::III, &mut rng);
    wide::<L256>(&uov::Params::V, &mut rng);
    if small {
        faest_check(ParameterSet::<L128>::SMALL, &mut rng);
    }
    faest_check(ParameterSet::<L128>::FAST, &mut rng);
    if small {
        faest_check(ParameterSet::<L192>::SMALL, &mut rng);
    }
    faest_check(ParameterSet::<L192>::FAST, &mut rng);
    if small {
        faest_check(ParameterSet::<L256>::SMALL, &mut rng);
    }
    faest_check(ParameterSet::<L256>::FAST, &mut rng);
    if small {
        em_check(em::ParameterSet::<L128>::SMALL, &mut rng);
    }
    em_check(em::ParameterSet::<L128>::FAST, &mut rng);
    if small {
        em_check(em::ParameterSet::<L192>::SMALL, &mut rng);
    }
    em_check(em::ParameterSet::<L192>::FAST, &mut rng);
    if small {
        em_check(em::ParameterSet::<L256>::SMALL, &mut rng);
    }
    em_check(em::ParameterSet::<L256>::FAST, &mut rng);
    eprintln!("ctgrind: done");
}

/// A FAEST-EM v3 key pair and a signature with `set`, as [`faest_check`].
fn em_check<L: Level>(set: em::ParameterSet<L>, rng: &mut SecretRng) {
    let name = set.name();
    let (sk, pk) = step(&format!("{name}: key generation"), || {
        em::keygen::<L, _>(rng)
    });
    let mut sig = step(&format!("{name}: signing"), || {
        em::sign(&set, &sk, b"ctgrind", rng)
    })
    .expect("a signature");
    public(&mut sig[..]);
    step(&format!("{name}: verification"), || {
        em::verify(&set, &pk, b"ctgrind", &sig)
    })
    .expect("the signature verifies");
}

/// A FAEST v3 key pair and a signature with `set`, the signature made public as a verifier
/// receives it and verified.
fn faest_check<L: Level>(set: ParameterSet<L>, rng: &mut SecretRng) {
    let name = set.name();
    let (sk, pk) = step(&format!("{name}: key generation"), || {
        faest::keygen::<L, _>(rng)
    });
    let mut sig = step(&format!("{name}: signing"), || {
        faest::sign(&set, &sk, b"ctgrind", rng)
    })
    .expect("a signature");
    public(&mut sig[..]);
    step(&format!("{name}: verification"), || {
        faest::verify(&set, &pk, b"ctgrind", &sig)
    })
    .expect("the signature verifies");
}

/// The checks of the level `L` (192 or 256) under its fast profile, with the UOV parameters `uov`.
fn wide<L: Level>(uov: &uov::Params, rng: &mut SecretRng) {
    let fast = [Profile::<L>::FAST];
    let st = Products {
        degree: 3,
        groups: 7,
    };
    let w = st.witness(&mut ShakeRng::new("ctgrind products"));
    check(
        "products, degree 3",
        &st,
        &w,
        Some(0),
        &[Profile::<L>::FAST, Profile::<L>::FAST_V2],
        rng,
    );
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("ctgrind byte products"));
    check("byte products", &st, &w, Some(2), &fast, rng);
    let x = ShakeRng::new("ctgrind preimage").bytes::<X_BYTES>();
    let (mut st, w) = Preimage::new(Layout::DEGREE_16, &x);
    public(&mut st.y);
    check("shake256 preimage, degree 16", &st, &w, Some(0), &fast, rng);
    let f = UovFixture::with_params("ctgrind uov", uov);
    let (st, w) = UovEquation::new(&f);
    check("uov equation", &st, &w, Some(3), &fast, rng);
    let (st, w) = UovCircuit::new(&f, Layout::DEGREE_16);
    check("uov circuit, degree 16", &st, &w, Some(48), &fast, rng);
}
