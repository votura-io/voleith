//! The stack of a proof, for each statement of the tests under both profiles, and of
//! `Layout::write_witness`, against the bytes that they overwrite afterwards with the feature
//! `zeroize`: 16 KiB below the caller's frame for `prove` (`src/proof.rs`) and 4 KiB for
//! `write_witness` (`src/gadgets/keccak.rs`).
//!
//! ```text
//! cargo run --release --no-default-features --example stack_depth   # the depth used
//! cargo run --release --example stack_depth                          # what the wipe leaves
//! ```
//!
//! A probe fills 64 KiB below the caller's frame with a pattern, the work runs in that space, and
//! the deepest byte that no longer holds the pattern is reported, counted from the top of the
//! painted area.
//!
//! - Without the feature `zeroize` the wipes are off and the pattern is `0xa5`: the report is the
//!   depth that the work used. A byte that it wrote with the pattern's value would go unseen, so the
//!   depth is a lower bound, close in practice. Each depth must stay below its wipe.
//! - With the feature the pattern is zero: the report is the deepest byte that the work left with
//!   data in it after its wipe, and the window from [`LEFT`] bytes, below the frames of the call
//!   itself, to the size of the wipe must hold none. The wipe's own frames lie just below the area
//!   that it overwrites, return addresses and saved registers, so the deepest byte with data can
//!   lie a little beyond the wipe (24 bytes on x86-64 Linux).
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
    L128, Profile, Statement,
    gadgets::keccak::{Layout, shake256_block},
    prove,
};

/// The bytes of stack that `prove` overwrites after a proof (`PROVER_STACK_WIPE`).
const PROVE_WIPE: usize = 16 * 1024;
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
}

impl Largest {
    fn add(&mut self, what: &str, (depth, within): (usize, Option<usize>)) {
        match within {
            Some(d) if WIPES => println!("{what}: {depth} bytes, DATA LEFT {d} bytes deep"),
            _ => println!("{what}: {depth} bytes"),
        }
        self.depth = self.depth.max(depth);
        self.left_in_window |= WIPES && within.is_some();
    }
}

/// The report for a proof of `st` under each profile, printed.
fn proofs<S: Statement>(name: &str, st: &S, w: &[u8], largest: &mut Largest) {
    for profile in Profile::<L128>::ALL {
        let mut rng = ShakeRng::new("stack depth");
        let report = deepest(PROVE_WIPE, || {
            black_box(prove(&profile, st, w, b"", &mut rng).expect("a proof"));
        });
        largest.add(&format!("prove, {name}, {}", profile.name()), report);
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
    for degree in [2, 3, 5, 16] {
        let st = Products { degree, groups: 7 };
        let w = st.witness(&mut ShakeRng::new("stack products"));
        proofs(
            &format!("products of degree {degree}"),
            &st,
            &w,
            &mut largest,
        );
    }
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("stack byte products"));
    proofs("byte products", &st, &w, &mut largest);
    let x = ShakeRng::new("stack preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = Preimage::new(layout, &x);
        let name = format!("shake256 preimage, degree {}", layout.degree());
        proofs(&name, &st, &w, &mut largest);
    }
    let f = UovFixture::new("stack uov");
    let (st, w) = UovEquation::new(&f);
    proofs("uov equation", &st, &w, &mut largest);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        let name = format!("uov circuit, degree {}", layout.degree());
        proofs(&name, &st, &w, &mut largest);
    }
    let mut witness_largest = Largest::default();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let input = shake256_block(&x);
        let mut w = vec![0u8; layout.committed_bits() / 8];
        let report = deepest(WITNESS_WIPE, || layout.write_witness(&input, &mut w, 0));
        witness_largest.add(
            &format!("write_witness, degree {}", layout.degree()),
            report,
        );
    }
    let ok = if WIPES {
        println!(
            "data left between {LEFT} bytes and the wipe: {}",
            if largest.left_in_window || witness_largest.left_in_window {
                "YES"
            } else {
                "none"
            }
        );
        !largest.left_in_window && !witness_largest.left_in_window
    } else {
        println!(
            "largest: prove {} of {PROVE_WIPE} bytes wiped, write_witness {} of {WITNESS_WIPE}",
            largest.depth, witness_largest.depth
        );
        largest.depth < PROVE_WIPE && witness_largest.depth < WITNESS_WIPE
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
