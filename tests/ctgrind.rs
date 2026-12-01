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
//! It proves knowledge of a SHAKE256 preimage under both layouts of the gadget (degree 2 and 16)
//! and both profiles, makes each proof public as a verifier receives it and verifies it, and has
//! the prover refuse a false witness. Without the feature `ctgrind`, or outside Valgrind, it runs
//! the same operations and checks nothing, and fails if `CTGRIND_REQUIRED=1`.

use rand::{CryptoRng, RngCore, SeedableRng, rngs::StdRng};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use side_channel_toolkit::ctgrind::{public, running_on_valgrind, secret};
use voleith::{
    Eval, Profile, Statement,
    gadgets::keccak::{
        Byte, Layout, constrain_permutation, shake256_block, shake256_input, write_state,
    },
    prove, verify,
};

/// A random number generator whose every output is secret.
struct SecretRng(StdRng);

impl RngCore for SecretRng {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0.next_u32();
        secret(&mut x);
        x
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0.next_u64();
        secret(&mut x);
        x
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
        secret(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SecretRng {}

/// Knowledge of a 40-byte preimage of a 32-byte SHAKE256 output.
struct Preimage {
    layout: Layout,
    y: [u8; 32],
}

impl Statement for Preimage {
    type Prepared = ();

    fn witness_bits(&self) -> usize {
        320 + self.layout.committed_bits()
    }

    fn degree(&self) -> usize {
        self.layout.degree()
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.y);
    }

    fn prepare(&self, _: &[u8; 56]) {}

    fn constraints<E: Eval>(&self, _: &(), e: &mut E) {
        let input: Vec<Byte> = (0..40).map(|i| Byte::Witness(8 * i)).collect();
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.layout, state, 320, 256);
        for (i, v) in out.iter().enumerate() {
            let bit = e.constant_bit((self.y[i / 8] >> (i % 8)) & 1);
            let c = e.add(*v, bit);
            e.constrain_zero(c);
        }
    }
}

/// Runs `f`, its name printed first, so that Memcheck's reports can be placed.
fn step<T>(name: &str, f: impl FnOnce() -> T) -> T {
    eprintln!("ctgrind: {name}");
    f()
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
    #[cfg(target_arch = "x86_64")]
    eprintln!(
        "ctgrind: x86-64 with PCLMULQDQ {} and AES-NI {} (the vector paths, else the portable ones)",
        std::arch::is_x86_feature_detected!("pclmulqdq"),
        std::arch::is_x86_feature_detected!("aes"),
    );
    let mut rng = SecretRng(StdRng::seed_from_u64(0x766f_6c65));
    let mut x = [0u8; 40];
    rng.fill_bytes(&mut x);
    let mut y = [0u8; 32];
    let mut h = Shake256::default();
    h.update(&x);
    h.finalize_xof().read(&mut y);
    // the image is the statement, public
    public(&mut y);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let statement = Preimage { layout, y };
        let mut witness = vec![0u8; statement.witness_bits() / 8];
        witness[..40].copy_from_slice(&x);
        let (committed, _) = layout.witness(&shake256_block(&x));
        for (k, s) in committed.iter().enumerate() {
            write_state(&mut witness, 320 + 1600 * k, s);
        }
        secret(&mut witness[..]);
        for profile in Profile::ALL {
            let name = format!("degree {} {}", layout.degree(), profile.name());
            let mut proof = step(&format!("{name}: proving"), || {
                prove(&profile, &statement, &witness, b"ctgrind", &mut rng)
            })
            .expect("a proof");
            public(&mut proof[..]);
            step(&format!("{name}: verification"), || {
                verify(&profile, &statement, b"ctgrind", &proof)
            })
            .expect("the proof verifies");
        }
        let mut false_witness = witness.clone();
        false_witness[0] ^= 1;
        let refused = step(
            &format!("degree {}: a false witness", layout.degree()),
            || {
                prove(
                    &Profile::FAST,
                    &statement,
                    &false_witness,
                    b"ctgrind",
                    &mut rng,
                )
            },
        );
        assert!(refused.is_err(), "the prover refuses a false witness");
    }
    eprintln!("ctgrind: done");
}
