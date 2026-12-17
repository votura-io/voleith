//! The stack of a proof, for each statement of the tests under both profiles of every level, of a
//! FAEST v3 and a FAEST-EM v3 signature with each of their parameter sets, of
//! `Layout::write_witness` and of the plain AES and Rijndael of the gadgets, against the bytes that
//! they overwrite afterwards with the feature `zeroize`: 24 KiB below the caller's frame for
//! `prove` at λ = 128 and 32 KiB at 192 and 256 (`src/proof.rs`), 24 KiB and 40 KiB for
//! `faest::sign` and `faest::em::sign` (`src/faest/sign.rs`), and 4 KiB for `write_witness`
//! (`src/gadgets/keccak.rs`) and for the `write_witness` and `owf` of `aes` and `em`
//! (`src/gadgets/aes.rs`, `src/gadgets/em.rs`).
//!
//! ```text
//! cargo run --release --no-default-features --features std --example stack_depth  # depth used
//! cargo run --release --no-default-features --example stack_depth  # the same, no std
//! cargo run --release --example stack_depth  # what the wipe leaves
//! ```
//!
//! Without the feature `std` the instructions are those that the target enables at compile time, so
//! that on x86-64 and arm64 Linux the AES and the products are the software ones, whose frames
//! differ.
//!
//! A probe fills 64 KiB below the caller's frame with a pattern, the work runs in that space, and
//! the deepest byte that no longer holds the pattern is reported, counted from the top of the
//! painted area.
//!
//! - Without the feature `zeroize` the wipes are off and the pattern is `0xa5`: the report is the
//!   depth that the work used. A byte that it wrote with the pattern's value would go unseen, so
//!   the depth is a lower bound, close in practice. Each depth must stay below four fifths of its
//!   wipe, so that the wipe is at least 1.25 times as large: room for frames that another compiler
//!   or a statement's own code makes deeper.
//! - With the feature the pattern is zero: the report is the deepest byte that the work left with
//!   data in it after its wipe, and the window from [`LEFT`] bytes, below the frames of the call
//!   itself, to the size of the wipe must hold none. The wipe's own frames lie just below the area
//!   that it overwrites, return addresses and saved registers, so the deepest byte with data can
//!   lie a little beyond the wipe (up to 16 bytes on x86-64 Linux, an AMD EPYC, 2026-12-10).
//!
//! The exit status is 1 when a report breaks its bound.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{hint::black_box, process::ExitCode};

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use side_channel_toolkit::wipe::ENABLED as WIPES;
use voleith::{
    L128, L192, L256, Level, Profile, Statement, faest,
    gadgets::{
        aes, em,
        keccak::{Layout, shake256_block},
    },
    prove,
};

/// The bytes of stack that `prove` overwrites after a proof at λ = 128 (`PROVER_STACK_WIPE`).
const PROVE_WIPE: usize = 24 * 1024;
/// At 192 and 256 (`WIDE_STACK_WIPE`).
const WIDE_PROVE_WIPE: usize = 32 * 1024;
/// The bytes of stack that `faest::sign` overwrites at λ = 128 (`SIGN_STACK_WIPE`).
const SIGN_WIPE: usize = 24 * 1024;
/// At 192 and 256 (`WIDE_SIGN_STACK_WIPE`).
const WIDE_SIGN_WIPE: usize = 40 * 1024;
/// The bytes of stack that `Layout::write_witness` overwrites (`WITNESS_STACK_WIPE`).
const WITNESS_WIPE: usize = 4 * 1024;
/// With the wipes on, the most that the frames of the call itself may hold: those of `prove` or
/// `write_witness` and of the closure that calls it. The wipe starts below them.
const LEFT: usize = 1024;
/// The bytes painted below the caller's frame.
const PAINT: usize = 64 * 1024;

/// Fills `PAINT` bytes of stack with `pattern` and returns the lowest address filled.
#[inline(never)]
fn paint(pattern: u8) -> usize {
    let mut area = [pattern; PAINT];
    black_box(&mut area);
    area.as_ptr() as usize
}

/// After `work`, the deepest byte below the top of the painted area that does not hold the
/// pattern, and the deepest such byte between `LEFT` and `window` bytes deep, if any.
#[inline(never)]
fn deepest(window: usize, work: impl FnOnce()) -> (usize, Option<usize>) {
    let pattern = if WIPES { 0 } else { 0xa5 };
    let low = paint(pattern);
    work();
    // No call from here on: it would write into the area below this frame.
    let high = low + PAINT;
    let (mut overall, mut within) = (0, None);
    let mut p = low;
    while p < high {
        // The painted area lies below this frame on this thread's stack, mapped and no longer in
        // use: its bytes are read as the work left them.
        #[allow(unsafe_code)]
        // SAFETY: `[low, high)` is memory of this thread's stack, below the current frame.
        let byte = unsafe { core::ptr::read_volatile(p as *const u8) };
        let depth = high - p;
        if byte != pattern {
            overall = overall.max(depth);
            if (LEFT..window).contains(&depth) {
                within = Some(within.unwrap_or(0).max(depth));
            }
        }
        p += 1;
    }
    (overall, within)
}

/// The largest depths of a report, and whether a wiped window held data.
#[derive(Default)]
struct Largest {
    depth: usize,
    left_in_window: bool,
    /// Whether a depth reached four fifths of its wipe.
    over: bool,
}

impl Largest {
    /// The report of `what`, whose wipe is `wipe` bytes.
    fn add(&mut self, what: &str, (depth, within): (usize, Option<usize>), wipe: usize) {
        match within {
            Some(d) if WIPES => println!("{what}: {depth} bytes, DATA LEFT {d} bytes deep"),
            _ => println!("{what}: {depth} bytes of {wipe}"),
        }
        self.depth = self.depth.max(depth);
        self.left_in_window |= WIPES && within.is_some();
        self.over |= depth * 5 >= wipe * 4;
    }
}

/// The report for a proof of `st` under each profile of the level `L`, FAEST v3's and v2's,
/// printed.
fn proofs<L: Level, S: Statement>(name: &str, st: &S, w: &[u8], largest: &mut Largest) {
    let wipe = if L::LAMBDA == 128 {
        PROVE_WIPE
    } else {
        WIDE_PROVE_WIPE
    };
    for profile in [
        Profile::<L>::SMALL,
        Profile::<L>::FAST,
        Profile::<L>::SMALL_V2,
        Profile::<L>::FAST_V2,
    ] {
        let mut rng = ShakeRng::new("stack depth");
        let report = deepest(wipe, || {
            black_box(prove(&profile, st, w, b"", &mut rng).expect("a proof"));
        });
        largest.add(&format!("prove, {name}, {}", profile.name()), report, wipe);
    }
}

fn main() -> ExitCode {
    println!(
        "{}",
        if WIPES {
            "the feature `zeroize`: the deepest byte left with data after the wipe"
        } else {
            "without the feature `zeroize`: the depth used"
        }
    );
    let mut largest = Largest::default();
    statements::<L128>(&uov::Params::IP, &mut largest);
    statements::<L192>(&uov::Params::III, &mut largest);
    statements::<L256>(&uov::Params::V, &mut largest);
    let mut sign_largest = Largest::default();
    faest_sets(
        faest::ParameterSet::<L128>::SMALL,
        faest::ParameterSet::<L128>::FAST,
        &mut sign_largest,
    );
    faest_sets(
        faest::ParameterSet::<L192>::SMALL,
        faest::ParameterSet::<L192>::FAST,
        &mut sign_largest,
    );
    faest_sets(
        faest::ParameterSet::<L256>::SMALL,
        faest::ParameterSet::<L256>::FAST,
        &mut sign_largest,
    );
    em_sets(
        faest::em::ParameterSet::<L128>::SMALL,
        faest::em::ParameterSet::<L128>::FAST,
        &mut sign_largest,
    );
    em_sets(
        faest::em::ParameterSet::<L192>::SMALL,
        faest::em::ParameterSet::<L192>::FAST,
        &mut sign_largest,
    );
    em_sets(
        faest::em::ParameterSet::<L256>::SMALL,
        faest::em::ParameterSet::<L256>::FAST,
        &mut sign_largest,
    );
    let x = ShakeRng::new("stack preimage").bytes::<X_BYTES>();
    let mut witness_largest = Largest::default();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let input = shake256_block(&x);
        let mut w = vec![0u8; layout.committed_bits() / 8];
        let report = deepest(WITNESS_WIPE, || layout.write_witness(&input, &mut w, 0));
        witness_largest.add(
            &format!("write_witness, degree {}", layout.degree()),
            report,
            WITNESS_WIPE,
        );
    }
    for layout in [
        aes::Layout::AES128,
        aes::Layout::AES192,
        aes::Layout::AES256,
    ] {
        let key = vec![0x3c; layout.key_bytes()];
        let input = [0x5a; 16];
        let mut w = vec![0u8; layout.witness_bits() / 8];
        let report = deepest(WITNESS_WIPE, || {
            aes::write_witness(&layout, &key, &input, &mut w, 0)
        });
        let name = format!("aes::write_witness, {} key bytes", layout.key_bytes());
        witness_largest.add(&name, report, WITNESS_WIPE);
        let mut out = vec![0u8; layout.output_bytes()];
        let report = deepest(WITNESS_WIPE, || aes::owf(&layout, &key, &input, &mut out));
        let name = format!("aes::owf, {} key bytes", layout.key_bytes());
        witness_largest.add(&name, report, WITNESS_WIPE);
    }
    for layout in [em::Layout::EM128, em::Layout::EM192, em::Layout::EM256] {
        let key = vec![0x3c; layout.key_bytes()];
        let input = vec![0x5a; layout.key_bytes()];
        let mut w = vec![0u8; layout.witness_bits() / 8];
        let report = deepest(WITNESS_WIPE, || {
            em::write_witness(&layout, &key, &input, &mut w, 0)
        });
        let name = format!("em::write_witness, {} key bytes", layout.key_bytes());
        witness_largest.add(&name, report, WITNESS_WIPE);
        let mut out = vec![0u8; layout.output_bytes()];
        let report = deepest(WITNESS_WIPE, || em::owf(&layout, &key, &input, &mut out));
        let name = format!("em::owf, {} key bytes", layout.key_bytes());
        witness_largest.add(&name, report, WITNESS_WIPE);
    }
    let ok = if WIPES {
        println!(
            "data left between {LEFT} bytes and the wipe: {}",
            if largest.left_in_window
                || sign_largest.left_in_window
                || witness_largest.left_in_window
            {
                "YES"
            } else {
                "none"
            }
        );
        !largest.left_in_window && !sign_largest.left_in_window && !witness_largest.left_in_window
    } else {
        println!(
            "largest: prove {} bytes (wipes of {PROVE_WIPE} at 128, {WIDE_PROVE_WIPE} at 192 and \
             256), faest::sign and faest::em::sign {} bytes (wipes of {SIGN_WIPE} and \
             {WIDE_SIGN_WIPE}), write_witness \
             {} of {WITNESS_WIPE}",
            largest.depth, sign_largest.depth, witness_largest.depth
        );
        !largest.over && !sign_largest.over && !witness_largest.over
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The reports for the statements of the tests at the level `L`, with the UOV parameters `uov`.
fn statements<L: Level>(uov: &uov::Params, largest: &mut Largest) {
    for degree in [2, 3, 5, 16] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new("stack products"));
        proofs::<L, _>(&format!("products of degree {degree}"), &st, &w, largest);
    }
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("stack byte products"));
    proofs::<L, _>("byte products", &st, &w, largest);
    let x = ShakeRng::new("stack preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = Preimage::new(layout, &x);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        proofs::<L, _>(&name, &st, &w, largest);
    }
    let f = UovFixture::with_params("stack uov", uov);
    let (st, w) = UovEquation::new(&f);
    proofs::<L, _>("uov equation", &st, &w, largest);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        proofs::<L, _>(&name, &st, &w, largest);
    }
}

/// The reports for a FAEST v3 signature with the two parameter sets of the level `L`.
fn em_sets<L: Level>(
    small: faest::em::ParameterSet<L>,
    fast: faest::em::ParameterSet<L>,
    largest: &mut Largest,
) {
    let wipe = if L::LAMBDA == 128 {
        SIGN_WIPE
    } else {
        WIDE_SIGN_WIPE
    };
    for set in [small, fast] {
        let mut rng = ShakeRng::new("stack faest-em");
        let (sk, _pk) = faest::em::keygen::<L, _>(&mut rng);
        let report = deepest(wipe, || {
            black_box(faest::em::sign(&set, &sk, b"", &mut rng).expect("a signature"));
        });
        largest.add(&format!("faest::em::sign, {}", set.name()), report, wipe);
    }
}

fn faest_sets<L: Level>(
    small: faest::ParameterSet<L>,
    fast: faest::ParameterSet<L>,
    largest: &mut Largest,
) {
    let wipe = if L::LAMBDA == 128 {
        SIGN_WIPE
    } else {
        WIDE_SIGN_WIPE
    };
    for set in [small, fast] {
        let mut rng = ShakeRng::new("stack faest");
        let (sk, _pk) = faest::keygen::<L, _>(&mut rng);
        let report = deepest(wipe, || {
            black_box(faest::sign(&set, &sk, b"", &mut rng).expect("a signature"));
        });
        largest.add(&format!("faest::sign, {}", set.name()), report, wipe);
    }
}
