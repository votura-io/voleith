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
//! It proves, under both profiles, products of bits at the degrees 3 and 5 (passes of four points
//! and of one), products in the embedded GF(2⁸), a SHAKE256 preimage under both layouts of the
//! gadget (degree 2 and 16), the UOV equation, and the UOV verification circuit under both layouts
//! (statements of `tests/common`), makes each proof public as a verifier receives it and verifies
//! it, and has the prover refuse false witnesses. Without the feature `ctgrind`, or outside
//! Valgrind, it runs the same operations and checks nothing, and fails if `CTGRIND_REQUIRED=1`.

mod common;

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use rand_core::{Rng, TryCryptoRng, TryRng};
use side_channel_toolkit::ctgrind::{public, running_on_valgrind, secret};
use voleith::{Profile, Statement, field, gadgets::keccak::Layout, oracle, prg, prove, verify};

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

/// Proves `st` for the secret witness `w` under both profiles, makes each proof public and
/// verifies it, and with the feature `parallel` proves it again with the passes as tasks
/// (`prove_parallel`). With `false_byte`, flips a bit of that byte of the witness and has the
/// prover refuse it.
fn check<S: Statement + Sync>(
    name: &str,
    st: &S,
    w: &[u8],
    false_byte: Option<usize>,
    rng: &mut SecretRng,
) where
    S::Prepared: Sync,
{
    let mut w = w.to_vec();
    secret(&mut w[..]);
    for profile in Profile::ALL {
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
        #[cfg(feature = "parallel")]
        {
            let mut proof = step(&format!("{case}: proving, the passes as tasks"), || {
                voleith::prove_parallel(&profile, st, &w, b"ctgrind", rng)
            })
            .expect("a proof");
            public(&mut proof[..]);
            verify(&profile, st, b"ctgrind", &proof).expect("the proof verifies");
        }
    }
    if let Some(byte) = false_byte {
        let mut false_witness = w.clone();
        false_witness[byte] ^= 1;
        let refused = step(&format!("{name}: a false witness"), || {
            prove(&Profile::FAST, st, &false_witness, b"ctgrind", rng)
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
    for degree in [3, 5] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new("ctgrind products"));
        check(
            &format!("products, degree {degree}"),
            &st,
            &w,
            Some(0),
            &mut rng,
        );
    }
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("ctgrind byte products"));
    check("byte products", &st, &w, Some(2), &mut rng);
    let x = ShakeRng::new("ctgrind preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (mut st, w) = Preimage::new(layout, &x);
        // the image is the statement, public
        public(&mut st.y);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        check(&name, &st, &w, Some(0), &mut rng);
    }
    let f = UovFixture::new("ctgrind uov");
    let (st, w) = UovEquation::new(&f);
    check("uov equation", &st, &w, Some(3), &mut rng);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        check(&name, &st, &w, Some(48), &mut rng);
    }
    eprintln!("ctgrind: done");
}
