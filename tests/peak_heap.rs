//! The peak heap of one proof and one verification of each statement of the tests, at each profile
//! and level, and of FAEST and FAEST-EM signing and verification at each of their sets: the most
//! bytes live during the call above what the process held before it, counted by a global
//! allocator. The kept buffers are released before each call, so that the call allocates every
//! buffer it uses, as the first proof of a process does, and after it the process must hold what
//! it held before.
//!
//! Each peak is pinned for one build, Linux on x86-64 with the default features ([`PINNED_BUILD`]):
//! a peak above its pin fails, and one below it is reported, so that the pin comes down with it.
//! The other builds print their peaks. One thread, without the test harness, so that nothing else
//! allocates during a call.

// the counting allocator
#![allow(unsafe_code)]

mod common;

use std::{
    alloc::{GlobalAlloc, Layout as AllocLayout, System},
    fmt::Write as _,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use uov::Params;
use voleith::{
    Challenge, Eval, L128, L192, L256, Level, Profile, Statement,
    faest::{self, em},
    gadgets::keccak::Layout,
    prove, release_buffers, verify,
};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The system's allocator, counting the bytes live and their peak.
struct Counting;

fn grew(by: usize) {
    let live = LIVE.fetch_add(by, Relaxed) + by;
    PEAK.fetch_max(live, Relaxed);
}

fn shrank(by: usize) {
    LIVE.fetch_sub(by, Relaxed);
}

// SAFETY: every call goes to `System` with the caller's arguments, and only counts beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: AllocLayout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc`, passed on.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: AllocLayout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc_zeroed`, passed on.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: AllocLayout) {
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(ptr, layout) };
        shrank(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: AllocLayout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract for `realloc`, passed on.
        let q = unsafe { System.realloc(ptr, layout, new_size) };
        if !q.is_null() {
            if new_size >= layout.size() {
                grew(new_size - layout.size());
            } else {
                shrank(layout.size() - new_size);
            }
        }
        q
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Runs `f` and returns its result with the peak of the bytes live during it, above those live
/// before it.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let out = f();
    (out, PEAK.load(Relaxed) - base)
}

/// `x0 * x1 = x2` over a byte, the smallest statement: what a proof needs beside its statement.
struct And;

impl Statement for And {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        8
    }

    fn degree(&self) -> usize {
        2
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"peak heap: x0 * x1 = x2");
    }

    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        let product = e.mul(e.bit(0), e.bit(1));
        let difference = e.add(product, e.bit(2));
        e.constrain_zero(difference);
    }
}

/// The peaks of the cases, in order: the name, the call and the peak in bytes.
type Peaks = Vec<(String, &'static str, usize)>;

/// The peaks of a proof and of its verification of `st` with the witness `w` under `profile`.
fn record<L: Level, S: Statement>(
    profile: &Profile<L>,
    case: &str,
    st: &S,
    w: &[u8],
    out: &mut Peaks,
) {
    let mut rng = ShakeRng::new(&format!("peak heap {case}"));
    let ctx = b"peak heap";
    let before = LIVE.load(Relaxed);
    release_buffers();
    let (proof, prove_peak) = peak_of(|| prove(profile, st, w, ctx, &mut rng).expect("a proof"));
    release_buffers();
    let (ok, verify_peak) = peak_of(|| verify(profile, st, ctx, &proof));
    ok.expect("the proof verifies");
    drop(proof);
    release_buffers();
    assert_eq!(
        LIVE.load(Relaxed),
        before,
        "{case}: the heap after the calls"
    );
    let name = format!("{case}, {}", profile.name());
    out.push((name.clone(), "prove", prove_peak));
    out.push((name, "verify", verify_peak));
}

/// Every statement of the tests at the level `L`, with the UOV parameters `uov`.
fn statements_at<L: Level>(uov: &Params, out: &mut Peaks) {
    let x = ShakeRng::new("witness shake256 preimage").bytes::<X_BYTES>();
    let fixture = UovFixture::with_params("uov fixture", uov);
    for profile in Profile::<L>::ALL {
        record(&profile, "and", &And, &[0b0000_0111], out);
        for (degree, groups) in [(2, 7), (3, 7), (5, 7), (16, 7), (16, 1024)] {
            let st = Products { degree, groups };
            let w = st.witness(&mut ShakeRng::new(&format!("witness products {degree}")));
            let case = format!("products, degree {degree}, {groups} groups");
            record(&profile, &case, &st, &w, out);
        }
        for n in [20, 2048] {
            let st = ByteProducts { n };
            let w = st.witness(&mut ShakeRng::new("witness byte products"));
            record(&profile, &format!("byte products, {n}"), &st, &w, out);
        }
        for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
            let (st, w) = Preimage::new(layout, &x);
            let case = format!("shake256 preimage, degree {}", layout.degree());
            record(&profile, &case, &st, &w, out);
        }
        let (st, w) = UovEquation::new(&fixture);
        record(&profile, "uov equation", &st, &w, out);
        for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
            let (st, w) = UovCircuit::new(&fixture, layout);
            let case = format!("uov circuit, degree {}", layout.degree());
            record(&profile, &case, &st, &w, out);
        }
    }
}

/// The peaks of signing with `sign` and of verifying the signature with `verify`, at the set
/// `name`.
fn record_signature(
    name: &str,
    sign: impl FnOnce() -> Vec<u8>,
    verify: impl FnOnce(&[u8]) -> Result<(), voleith::Error>,
    out: &mut Peaks,
) {
    let before = LIVE.load(Relaxed);
    release_buffers();
    let (sig, sign_peak) = peak_of(sign);
    release_buffers();
    let (ok, verify_peak) = peak_of(|| verify(&sig));
    ok.expect("the signature verifies");
    drop(sig);
    release_buffers();
    assert_eq!(
        LIVE.load(Relaxed),
        before,
        "{name}: the heap after the calls"
    );
    out.push((name.to_string(), "sign", sign_peak));
    out.push((name.to_string(), "verify", verify_peak));
}

/// The peaks of signing and verifying with FAEST and FAEST-EM at the sets `sets` and `em_sets`
/// of the level `L`.
fn signatures_at<L: Level>(
    sets: [faest::ParameterSet<L>; 2],
    em_sets: [em::ParameterSet<L>; 2],
    out: &mut Peaks,
) {
    let msg = b"peak heap";
    let mut rng = ShakeRng::new("peak heap keys");
    let (sk, pk) = faest::keygen::<L, _>(&mut rng);
    let (em_sk, em_pk) = em::keygen::<L, _>(&mut rng);
    for set in sets {
        record_signature(
            set.name(),
            || faest::sign_with_randomness(&set, &sk, msg, &[]).expect("a signature"),
            |sig| faest::verify(&set, &pk, msg, sig),
            out,
        );
    }
    for set in em_sets {
        record_signature(
            set.name(),
            || em::sign_with_randomness(&set, &em_sk, msg, &[]).expect("a signature"),
            |sig| em::verify(&set, &em_pk, msg, sig),
            out,
        );
    }
}

/// Whether the peaks of this build are those pinned: Linux on x86-64 with the default features,
/// whose buffers are kept from one call to the next. The other builds print theirs.
const PINNED_BUILD: bool = cfg!(all(
    target_os = "linux",
    target_arch = "x86_64",
    feature = "std",
    feature = "zeroize",
    not(feature = "low-memory"),
    not(feature = "parallel"),
    not(feature = "constant-time"),
    not(feature = "ctgrind"),
));

/// The pinned peaks: the case, the call and the peak in bytes, measured on an AMD EPYC (Zen 3).
#[rustfmt::skip]
const PINNED: &[(&str, &str, usize)] = &[
    ("and, faest-v2-128s", "prove", 2268274),
    ("and, faest-v2-128s", "verify", 1664223),
    ("products, degree 2, 7 groups, faest-v2-128s", "prove", 2268769),
    ("products, degree 2, 7 groups, faest-v2-128s", "verify", 1664646),
    ("products, degree 3, 7 groups, faest-v2-128s", "prove", 2275716),
    ("products, degree 3, 7 groups, faest-v2-128s", "verify", 1671169),
    ("products, degree 5, 7 groups, faest-v2-128s", "prove", 2285514),
    ("products, degree 5, 7 groups, faest-v2-128s", "verify", 1680119),
    ("products, degree 16, 7 groups, faest-v2-128s", "prove", 2334707),
    ("products, degree 16, 7 groups, faest-v2-128s", "verify", 1724714),
    ("products, degree 16, 1024 groups, faest-v2-128s", "prove", 3002563),
    ("products, degree 16, 1024 groups, faest-v2-128s", "verify", 2337658),
    ("byte products, 20, faest-v2-128s", "prove", 2286406),
    ("byte products, 20, faest-v2-128s", "verify", 1680939),
    ("byte products, 2048, faest-v2-128s", "prove", 4086464),
    ("byte products, 2048, faest-v2-128s", "verify", 3334999),
    ("shake256 preimage, degree 2, faest-v2-128s", "prove", 3841341),
    ("shake256 preimage, degree 2, faest-v2-128s", "verify", 3125972),
    ("shake256 preimage, degree 16, faest-v2-128s", "prove", 3364021),
    ("shake256 preimage, degree 16, faest-v2-128s", "verify", 2171052),
    ("uov equation, faest-v2-128s", "prove", 2587917),
    ("uov equation, faest-v2-128s", "verify", 1981034),
    ("uov circuit, degree 2, faest-v2-128s", "prove", 4177651),
    ("uov circuit, degree 2, faest-v2-128s", "verify", 3459234),
    ("uov circuit, degree 16, faest-v2-128s", "prove", 3544683),
    ("uov circuit, degree 16, faest-v2-128s", "verify", 2348666),
    ("and, faest-v2-128f", "prove", 323956),
    ("and, faest-v2-128f", "verify", 232894),
    ("products, degree 2, 7 groups, faest-v2-128f", "prove", 324517),
    ("products, degree 2, 7 groups, faest-v2-128f", "verify", 233308),
    ("products, degree 3, 7 groups, faest-v2-128f", "prove", 331838),
    ("products, degree 3, 7 groups, faest-v2-128f", "verify", 239780),
    ("products, degree 5, 7 groups, faest-v2-128f", "prove", 342384),
    ("products, degree 5, 7 groups, faest-v2-128f", "verify", 248628),
    ("products, degree 16, 7 groups, faest-v2-128f", "prove", 395647),
    ("products, degree 16, 7 groups, faest-v2-128f", "verify", 294972),
    ("products, degree 16, 1024 groups, faest-v2-128f", "prove", 1113839),
    ("products, degree 16, 1024 groups, faest-v2-128f", "verify", 898748),
    ("byte products, 20, faest-v2-128f", "prove", 343386),
    ("byte products, 20, faest-v2-128f", "verify", 249433),
    ("byte products, 2048, faest-v2-128f", "prove", 2277292),
    ("byte products, 2048, faest-v2-128f", "verify", 1885241),
    ("shake256 preimage, degree 2, faest-v2-128f", "prove", 1999081),
    ("shake256 preimage, degree 2, faest-v2-128f", "verify", 1680726),
    ("shake256 preimage, degree 16, faest-v2-128f", "prove", 1443089),
    ("shake256 preimage, degree 16, faest-v2-128f", "verify", 736534),
    ("uov equation, faest-v2-128f", "prove", 643873),
    ("uov equation, faest-v2-128f", "verify", 549351),
    ("uov circuit, degree 2, faest-v2-128f", "prove", 2338185),
    ("uov circuit, degree 2, faest-v2-128f", "verify", 2013607),
    ("uov circuit, degree 16, faest-v2-128f", "prove", 1626545),
    ("uov circuit, degree 16, faest-v2-128f", "verify", 913767),
    ("and, faest-v2-192s", "prove", 6093000),
    ("and, faest-v2-192s", "verify", 4630498),
    ("products, degree 2, 7 groups, faest-v2-192s", "prove", 6093765),
    ("products, degree 2, 7 groups, faest-v2-192s", "verify", 4631116),
    ("products, degree 3, 7 groups, faest-v2-192s", "prove", 6106354),
    ("products, degree 3, 7 groups, faest-v2-192s", "verify", 4642456),
    ("products, degree 5, 7 groups, faest-v2-192s", "prove", 6131532),
    ("products, degree 5, 7 groups, faest-v2-192s", "verify", 4665136),
    ("products, degree 16, 7 groups, faest-v2-192s", "prove", 6246055),
    ("products, degree 16, 7 groups, faest-v2-192s", "verify", 4771036),
    ("products, degree 16, 1024 groups, faest-v2-192s", "prove", 7267287),
    ("products, degree 16, 1024 groups, faest-v2-192s", "verify", 5675164),
    ("byte products, 20, faest-v2-192s", "prove", 6120698),
    ("byte products, 20, faest-v2-192s", "verify", 4655305),
    ("byte products, 2048, faest-v2-192s", "prove", 8870964),
    ("byte products, 2048, faest-v2-192s", "verify", 7107481),
    ("shake256 preimage, degree 2, faest-v2-192s", "prove", 8377841),
    ("shake256 preimage, degree 2, faest-v2-192s", "verify", 6688054),
    ("shake256 preimage, degree 16, faest-v2-192s", "prove", 7571737),
    ("shake256 preimage, degree 16, faest-v2-192s", "verify", 5319190),
    ("uov equation, faest-v2-192s", "prove", 7037289),
    ("uov equation, faest-v2-192s", "verify", 5565379),
    ("uov circuit, degree 2, faest-v2-192s", "prove", 9365047),
    ("uov circuit, degree 2, faest-v2-192s", "verify", 7665411),
    ("uov circuit, degree 16, faest-v2-192s", "prove", 8282463),
    ("uov circuit, degree 16, faest-v2-192s", "verify", 6020067),
    ("and, faest-v2-192f", "prove", 790436),
    ("and, faest-v2-192f", "verify", 504046),
    ("products, degree 2, 7 groups, faest-v2-192f", "prove", 791261),
    ("products, degree 2, 7 groups, faest-v2-192f", "verify", 504652),
    ("products, degree 3, 7 groups, faest-v2-192f", "prove", 804350),
    ("products, degree 3, 7 groups, faest-v2-192f", "verify", 515892),
    ("products, degree 5, 7 groups, faest-v2-192f", "prove", 830528),
    ("products, degree 5, 7 groups, faest-v2-192f", "verify", 538372),
    ("products, degree 16, 7 groups, faest-v2-192f", "prove", 950511),
    ("products, degree 16, 7 groups, faest-v2-192f", "verify", 643180),
    ("products, degree 16, 1024 groups, faest-v2-192f", "prove", 2017503),
    ("products, degree 16, 1024 groups, faest-v2-192f", "verify", 1538156),
    ("byte products, 20, faest-v2-192f", "prove", 819314),
    ("byte products, 20, faest-v2-192f", "verify", 528617),
    ("byte products, 2048, faest-v2-192f", "prove", 3691260),
    ("byte products, 2048, faest-v2-192f", "verify", 2956457),
    ("shake256 preimage, degree 2, faest-v2-192f", "prove", 3168057),
    ("shake256 preimage, degree 2, faest-v2-192f", "verify", 2543046),
    ("shake256 preimage, degree 16, faest-v2-192f", "prove", 2292673),
    ("shake256 preimage, degree 16, faest-v2-192f", "verify", 1188038),
    ("uov equation, faest-v2-192f", "prove", 1733547),
    ("uov equation, faest-v2-192f", "verify", 1438159),
    ("uov circuit, degree 2, faest-v2-192f", "prove", 4159283),
    ("uov circuit, degree 2, faest-v2-192f", "verify", 3519599),
    ("uov circuit, degree 16, faest-v2-192f", "prove", 3007419),
    ("uov circuit, degree 16, faest-v2-192f", "verify", 1888111),
    ("and, faest-v2-256s", "prove", 12102398),
    ("and, faest-v2-256s", "verify", 8171082),
    ("products, degree 2, 7 groups, faest-v2-256s", "prove", 12103409),
    ("products, degree 2, 7 groups, faest-v2-256s", "verify", 8171892),
    ("products, degree 3, 7 groups, faest-v2-256s", "prove", 12122816),
    ("products, degree 3, 7 groups, faest-v2-256s", "verify", 8189056),
    ("products, degree 5, 7 groups, faest-v2-256s", "prove", 12161630),
    ("products, degree 5, 7 groups, faest-v2-256s", "verify", 8223384),
    ("products, degree 16, 7 groups, faest-v2-256s", "prove", 12365699),
    ("products, degree 16, 7 groups, faest-v2-256s", "verify", 8411652),
    ("products, degree 16, 1024 groups, faest-v2-256s", "prove", 13713811),
    ("products, degree 16, 1024 groups, faest-v2-256s", "verify", 9597764),
    ("byte products, 20, faest-v2-256s", "prove", 12130998),
    ("byte products, 20, faest-v2-256s", "verify", 8195729),
    ("byte products, 2048, faest-v2-256s", "prove", 15781776),
    ("byte products, 2048, faest-v2-256s", "verify", 11438913),
    ("shake256 preimage, degree 2, faest-v2-256s", "prove", 15109005),
    ("shake256 preimage, degree 2, faest-v2-256s", "verify", 10866910),
    ("shake256 preimage, degree 16, faest-v2-256s", "prove", 14093797),
    ("shake256 preimage, degree 16, faest-v2-256s", "verify", 9118398),
    ("uov equation, faest-v2-256s", "prove", 14053565),
    ("uov equation, faest-v2-256s", "verify", 10104963),
    ("uov circuit, degree 2, faest-v2-256s", "prove", 17139067),
    ("uov circuit, degree 2, faest-v2-256s", "verify", 12879083),
    ("uov circuit, degree 16, faest-v2-256s", "prove", 15706067),
    ("uov circuit, degree 16, faest-v2-256s", "verify", 10712779),
    ("and, faest-v2-256f", "prove", 1467988),
    ("and, faest-v2-256f", "verify", 886830),
    ("products, degree 2, 7 groups, faest-v2-256f", "prove", 1469077),
    ("products, degree 2, 7 groups, faest-v2-256f", "verify", 887628),
    ("products, degree 3, 7 groups, faest-v2-256f", "prove", 1489342),
    ("products, degree 3, 7 groups, faest-v2-256f", "verify", 904660),
    ("products, degree 5, 7 groups, faest-v2-256f", "prove", 1529872),
    ("products, degree 5, 7 groups, faest-v2-256f", "verify", 938724),
    ("products, degree 16, 7 groups, faest-v2-256f", "prove", 1743327),
    ("products, degree 16, 7 groups, faest-v2-256f", "verify", 1125548),
    ("products, degree 16, 1024 groups, faest-v2-256f", "prove", 3150927),
    ("products, degree 16, 1024 groups, faest-v2-256f", "verify", 2302508),
    ("byte products, 20, faest-v2-256f", "prove", 1498122),
    ("byte products, 20, faest-v2-256f", "verify", 911241),
    ("byte products, 2048, faest-v2-256f", "prove", 5307084),
    ("byte products, 2048, faest-v2-256f", "verify", 4130089),
    ("shake256 preimage, degree 2, faest-v2-256f", "prove", 4595209),
    ("shake256 preimage, degree 2, faest-v2-256f", "verify", 3564102),
    ("shake256 preimage, degree 16, faest-v2-256f", "prove", 3492849),
    ("shake256 preimage, degree 16, faest-v2-256f", "verify", 1828998),
    ("uov equation, faest-v2-256f", "prove", 3417125),
    ("uov equation, faest-v2-256f", "verify", 2819679),
    ("uov circuit, degree 2, faest-v2-256f", "prove", 6632213),
    ("uov circuit, degree 2, faest-v2-256f", "verify", 5575207),
    ("uov circuit, degree 16, faest-v2-256f", "prove", 5112061),
    ("uov circuit, degree 16, faest-v2-256f", "verify", 3422311),
    ("FAEST-128s", "sign", 2534698),
    ("FAEST-128s", "verify", 1767633),
    ("FAEST-128f", "sign", 515256),
    ("FAEST-128f", "verify", 297023),
    ("FAEST-EM-128s", "sign", 1993498),
    ("FAEST-EM-128s", "verify", 1574521),
    ("FAEST-EM-128f", "sign", 296448),
    ("FAEST-EM-128f", "verify", 218559),
    ("FAEST-192s", "sign", 6511274),
    ("FAEST-192s", "verify", 4811163),
    ("FAEST-192f", "sign", 1210950),
    ("FAEST-192f", "verify", 682927),
    ("FAEST-EM-192s", "sign", 6308930),
    ("FAEST-EM-192s", "verify", 4938171),
    ("FAEST-EM-192f", "sign", 756856),
    ("FAEST-EM-192f", "verify", 515847),
    ("FAEST-256s", "sign", 12756688),
    ("FAEST-256s", "verify", 8454691),
    ("FAEST-256f", "sign", 1976884),
    ("FAEST-256f", "verify", 1093039),
    ("FAEST-EM-256s", "sign", 10469356),
    ("FAEST-EM-256s", "verify", 7823763),
    ("FAEST-EM-256f", "sign", 1449252),
    ("FAEST-EM-256f", "verify", 953711),
];

fn main() {
    // the first proof sets up what the process keeps for good, such as the pool of `parallel`
    let mut rng = ShakeRng::new("peak heap warm-up");
    let profile = Profile::<L128>::FAST;
    let proof = prove(&profile, &And, &[0b0000_0111], b"", &mut rng).expect("a proof");
    verify(&profile, &And, b"", &proof).expect("the proof verifies");
    drop(proof);
    release_buffers();

    let mut peaks = Peaks::new();
    statements_at::<L128>(&Params::IP, &mut peaks);
    statements_at::<L192>(&Params::III, &mut peaks);
    statements_at::<L256>(&Params::V, &mut peaks);
    signatures_at::<L128>(
        [
            faest::ParameterSet::<L128>::SMALL,
            faest::ParameterSet::<L128>::FAST,
        ],
        [
            em::ParameterSet::<L128>::SMALL,
            em::ParameterSet::<L128>::FAST,
        ],
        &mut peaks,
    );
    signatures_at::<L192>(
        [
            faest::ParameterSet::<L192>::SMALL,
            faest::ParameterSet::<L192>::FAST,
        ],
        [
            em::ParameterSet::<L192>::SMALL,
            em::ParameterSet::<L192>::FAST,
        ],
        &mut peaks,
    );
    signatures_at::<L256>(
        [
            faest::ParameterSet::<L256>::SMALL,
            faest::ParameterSet::<L256>::FAST,
        ],
        [
            em::ParameterSet::<L256>::SMALL,
            em::ParameterSet::<L256>::FAST,
        ],
        &mut peaks,
    );

    let pinned = PINNED_BUILD;
    let mut table = String::new();
    let (mut above, mut below, mut missing) = (0, 0, 0);
    for (case, call, peak) in &peaks {
        let _ = writeln!(table, "    (\"{case}\", \"{call}\", {peak}),");
        let pin = PINNED
            .iter()
            .find(|(c, k, _)| c == case && k == call)
            .map(|&(_, _, p)| p);
        let note = match pin {
            None => {
                missing += 1;
                "no pin".to_string()
            }
            Some(p) if *peak > p => {
                above += 1;
                format!("ABOVE its pin {p}")
            }
            Some(p) if *peak < p => {
                below += 1;
                format!("below its pin {p}")
            }
            Some(_) => String::new(),
        };
        println!("{case:<55} {call:<6} {peak:>10} {note}");
    }
    println!(
        "{} cases: {above} above their pins, {below} below, {missing} without one",
        peaks.len()
    );
    if pinned && (above > 0 || below > 0 || missing > 0) {
        println!("The peaks of this build, to pin:\n{table}");
    }
    assert!(
        !pinned || (above == 0 && missing == 0),
        "peaks above their pins or without one"
    );
}
