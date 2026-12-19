//! The peak heap of one proof and one verification of each statement of the tests, at each profile
//! (FAEST v3's) and level (FAEST v2's profiles for the smallest statement and the largest witness),
//! and of FAEST and FAEST-EM signing and verification at each of their sets: the most bytes live
//! during the call above what the process held before it, counted by a global allocator. The kept
//! buffers are released before each call, so that the call allocates every buffer it uses, as the
//! first proof of a process does, and after it the process must hold what it held before.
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

/// Checks that the heap holds what it held before the calls of `case`, its buffers given back and
/// freed: without the feature `parallel`, whose pool of threads (rayon's, and side-channel-toolkit's
/// with `constant-time`) allocates and frees for its queues on its own schedule, so that the heap
/// after a call can hold some of its bookkeeping (288 bytes once on a macOS runner with Rust 1.95,
/// after a proof that the same build elsewhere passed).
fn assert_heap_back(before: usize, case: &str) {
    if !cfg!(feature = "parallel") {
        assert_eq!(
            LIVE.load(Relaxed),
            before,
            "{case}: the heap after the calls"
        );
    }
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
    assert_heap_back(before, case);
    let name = format!("{case}, {}", profile.name());
    out.push((name.clone(), "prove", prove_peak));
    out.push((name, "verify", verify_peak));
}

/// Every statement of the tests at the level `L` under both profiles, FAEST v3's, with the UOV
/// parameters `uov`, and two of them under FAEST v2's profiles.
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
    // FAEST v2's profiles, whose VOLE parameters differ from v3's at some levels: the smallest
    // statement and the largest witness
    for profile in [Profile::<L>::SMALL_V2, Profile::<L>::FAST_V2] {
        record(&profile, "and", &And, &[0b0000_0111], out);
        let (st, w) = Preimage::new(Layout::DEGREE_2, &x);
        record(&profile, "shake256 preimage, degree 2", &st, &w, out);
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
    assert_heap_back(before, name);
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

/// The peaks of the masked signing (feature `masked`) with `N` shares at the sets `sets` and
/// `em_sets` of the level `L`, printed: the build with the feature is not pinned.
#[cfg(feature = "masked")]
fn masked_signatures_at<L: Level, const N: usize>(
    sets: [faest::ParameterSet<L>; 2],
    em_sets: [em::ParameterSet<L>; 2],
    out: &mut Peaks,
) where
    L::Field: voleith::masked::gf::MaskField,
{
    let msg = b"peak heap";
    let mut rng = ShakeRng::new("peak heap keys");
    let (sk, pk) = faest::keygen::<L, _>(&mut rng);
    let (em_sk, em_pk) = em::keygen::<L, _>(&mut rng);
    let mut masked = faest::MaskedSecretKey::<L, N>::mask(&sk, &mut rng);
    let mut em_masked = em::MaskedSecretKey::<L, N>::mask(&em_sk, &mut rng);
    for set in sets {
        record_signature(
            &format!("{} masked, {N} shares", set.name()),
            || faest::sign_masked(&set, &mut masked, msg, &mut rng).expect("a signature"),
            |sig| faest::verify(&set, &pk, msg, sig),
            out,
        );
    }
    for set in em_sets {
        record_signature(
            &format!("{} masked, {N} shares", set.name()),
            || em::sign_masked(&set, &mut em_masked, msg, &mut rng).expect("a signature"),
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
    not(feature = "masked"),
));

/// The pinned peaks: the case, the call and the peak in bytes, measured on an AMD EPYC (Zen 3).
#[rustfmt::skip]
const PINNED: &[(&str, &str, usize)] = &[
    ("and, faest-v3-128s", "prove", 396643),
    ("and, faest-v3-128s", "verify", 388767),
    ("products, degree 2, 7 groups, faest-v3-128s", "prove", 396913),
    ("products, degree 2, 7 groups, faest-v3-128s", "verify", 388773),
    ("products, degree 3, 7 groups, faest-v3-128s", "prove", 407660),
    ("products, degree 3, 7 groups, faest-v3-128s", "verify", 397701),
    ("products, degree 5, 7 groups, faest-v3-128s", "prove", 415415),
    ("products, degree 5, 7 groups, faest-v3-128s", "verify", 406277),
    ("products, degree 16, 7 groups, faest-v3-128s", "prove", 465103),
    ("products, degree 16, 7 groups, faest-v3-128s", "verify", 451141),
    ("products, degree 16, 1024 groups, faest-v3-128s", "prove", 1135877),
    ("products, degree 16, 1024 groups, faest-v3-128s", "verify", 1067099),
    ("byte products, 20, faest-v3-128s", "prove", 416204),
    ("byte products, 20, faest-v3-128s", "verify", 407042),
    ("byte products, 2048, faest-v3-128s", "prove", 2219954),
    ("byte products, 2048, faest-v3-128s", "verify", 2064440),
    ("shake256 preimage, degree 2, faest-v3-128s", "prove", 1974703),
    ("shake256 preimage, degree 2, faest-v3-128s", "verify", 1855413),
    ("shake256 preimage, degree 16, faest-v3-128s", "prove", 1497143),
    ("shake256 preimage, degree 16, faest-v3-128s", "verify", 900493),
    ("uov equation, faest-v3-128s", "prove", 717146),
    ("uov equation, faest-v3-128s", "verify", 706488),
    ("uov circuit, degree 2, faest-v3-128s", "prove", 2310997),
    ("uov circuit, degree 2, faest-v3-128s", "verify", 2188675),
    ("uov circuit, degree 16, faest-v3-128s", "prove", 1678157),
    ("uov circuit, degree 16, faest-v3-128s", "verify", 1078107),
    ("and, faest-v3-128f", "prove", 74500),
    ("and, faest-v3-128f", "verify", 64719),
    ("products, degree 2, 7 groups, faest-v3-128f", "prove", 75131),
    ("products, degree 2, 7 groups, faest-v3-128f", "verify", 64725),
    ("products, degree 3, 7 groups, faest-v3-128f", "prove", 83820),
    ("products, degree 3, 7 groups, faest-v3-128f", "verify", 73653),
    ("products, degree 5, 7 groups, faest-v3-128f", "prove", 93746),
    ("products, degree 5, 7 groups, faest-v3-128f", "verify", 82229),
    ("products, degree 16, 7 groups, faest-v3-128f", "prove", 147389),
    ("products, degree 16, 7 groups, faest-v3-128f", "verify", 127093),
    ("products, degree 16, 1024 groups, faest-v3-128f", "prove", 877103),
    ("products, degree 16, 1024 groups, faest-v3-128f", "verify", 735365),
    ("byte products, 20, faest-v3-128f", "prove", 94478),
    ("byte products, 20, faest-v3-128f", "verify", 82994),
    ("byte products, 2048, faest-v3-128f", "prove", 2051276),
    ("byte products, 2048, faest-v3-128f", "verify", 1721858),
    ("shake256 preimage, degree 2, faest-v3-128f", "prove", 1768681),
    ("shake256 preimage, degree 2, faest-v3-128f", "verify", 1517343),
    ("shake256 preimage, degree 16, faest-v3-128f", "prove", 1201849),
    ("shake256 preimage, degree 16, faest-v3-128f", "verify", 573151),
    ("uov equation, faest-v3-128f", "prove", 397309),
    ("uov equation, faest-v3-128f", "verify", 382440),
    ("uov circuit, degree 2, faest-v3-128f", "prove", 2108310),
    ("uov circuit, degree 2, faest-v3-128f", "verify", 1850224),
    ("uov circuit, degree 16, faest-v3-128f", "prove", 1385718),
    ("uov circuit, degree 16, faest-v3-128f", "verify", 750384),
    ("and, faest-v2-128s", "prove", 396659),
    ("and, faest-v2-128s", "verify", 388767),
    ("shake256 preimage, degree 2, faest-v2-128s", "prove", 1974735),
    ("shake256 preimage, degree 2, faest-v2-128s", "verify", 1855413),
    ("and, faest-v2-128f", "prove", 86966),
    ("and, faest-v2-128f", "verify", 76983),
    ("shake256 preimage, degree 2, faest-v2-128f", "prove", 1766987),
    ("shake256 preimage, degree 2, faest-v2-128f", "verify", 1529607),
    ("and, faest-v3-192s", "prove", 1051345),
    ("and, faest-v3-192s", "verify", 1036087),
    ("products, degree 2, 7 groups, faest-v3-192s", "prove", 1052679),
    ("products, degree 2, 7 groups, faest-v3-192s", "verify", 1036669),
    ("products, degree 3, 7 groups, faest-v3-192s", "prove", 1065644),
    ("products, degree 3, 7 groups, faest-v3-192s", "verify", 1047709),
    ("products, degree 5, 7 groups, faest-v3-192s", "prove", 1090022),
    ("products, degree 5, 7 groups, faest-v3-192s", "verify", 1069789),
    ("products, degree 16, 7 groups, faest-v3-192s", "prove", 1206569),
    ("products, degree 16, 7 groups, faest-v3-192s", "verify", 1177237),
    ("products, degree 16, 1024 groups, faest-v3-192s", "prove", 2227793),
    ("products, degree 16, 1024 groups, faest-v3-192s", "verify", 2081365),
    ("byte products, 20, faest-v3-192s", "prove", 1079340),
    ("byte products, 20, faest-v3-192s", "verify", 1060186),
    ("byte products, 2048, faest-v3-192s", "prove", 3831542),
    ("byte products, 2048, faest-v3-192s", "verify", 3513682),
    ("shake256 preimage, degree 2, faest-v3-192s", "prove", 3338483),
    ("shake256 preimage, degree 2, faest-v3-192s", "verify", 3094255),
    ("shake256 preimage, degree 16, faest-v3-192s", "prove", 2532507),
    ("shake256 preimage, degree 16, faest-v3-192s", "verify", 1725391),
    ("uov equation, faest-v3-192s", "prove", 1994067),
    ("uov equation, faest-v3-192s", "verify", 1968664),
    ("uov circuit, degree 2, faest-v3-192s", "prove", 4325601),
    ("uov circuit, degree 2, faest-v3-192s", "verify", 4071612),
    ("uov circuit, degree 16, faest-v3-192s", "prove", 3243321),
    ("uov circuit, degree 16, faest-v3-192s", "verify", 2426268),
    ("and, faest-v3-192f", "prove", 192950),
    ("and, faest-v3-192f", "verify", 173903),
    ("products, degree 2, 7 groups, faest-v3-192f", "prove", 193527),
    ("products, degree 2, 7 groups, faest-v3-192f", "verify", 174485),
    ("products, degree 3, 7 groups, faest-v3-192f", "prove", 205824),
    ("products, degree 3, 7 groups, faest-v3-192f", "verify", 185525),
    ("products, degree 5, 7 groups, faest-v3-192f", "prove", 231242),
    ("products, degree 5, 7 groups, faest-v3-192f", "verify", 207605),
    ("products, degree 16, 7 groups, faest-v3-192f", "prove", 351457),
    ("products, degree 16, 7 groups, faest-v3-192f", "verify", 310229),
    ("products, degree 16, 1024 groups, faest-v3-192f", "prove", 1421649),
    ("products, degree 16, 1024 groups, faest-v3-192f", "verify", 1208421),
    ("byte products, 20, faest-v3-192f", "prove", 220700),
    ("byte products, 20, faest-v3-192f", "verify", 198002),
    ("byte products, 2048, faest-v3-192f", "prove", 3095390),
    ("byte products, 2048, faest-v3-192f", "verify", 2626722),
    ("shake256 preimage, degree 2, faest-v3-192f", "prove", 2572083),
    ("shake256 preimage, degree 2, faest-v3-192f", "verify", 2213311),
    ("shake256 preimage, degree 16, faest-v3-192f", "prove", 1696707),
    ("shake256 preimage, degree 16, faest-v3-192f", "verify", 858303),
    ("uov equation, faest-v3-192f", "prove", 1135477),
    ("uov equation, faest-v3-192f", "verify", 1106480),
    ("uov circuit, degree 2, faest-v3-192f", "prove", 3563445),
    ("uov circuit, degree 2, faest-v3-192f", "verify", 3189864),
    ("uov circuit, degree 16, faest-v3-192f", "prove", 2411477),
    ("uov circuit, degree 16, faest-v3-192f", "verify", 1558376),
    ("and, faest-v2-192s", "prove", 1051409),
    ("and, faest-v2-192s", "verify", 1036087),
    ("shake256 preimage, degree 2, faest-v2-192s", "prove", 3338323),
    ("shake256 preimage, degree 2, faest-v2-192s", "verify", 3094255),
    ("and, faest-v2-192f", "prove", 192694),
    ("and, faest-v2-192f", "verify", 173903),
    ("shake256 preimage, degree 2, faest-v2-192f", "prove", 2572419),
    ("shake256 preimage, degree 2, faest-v2-192f", "verify", 2213311),
    ("and, faest-v3-256s", "prove", 2081758),
    ("and, faest-v3-256s", "verify", 2052007),
    ("products, degree 2, 7 groups, faest-v3-256s", "prove", 2082319),
    ("products, degree 2, 7 groups, faest-v3-256s", "verify", 2052781),
    ("products, degree 3, 7 groups, faest-v3-256s", "prove", 2101416),
    ("products, degree 3, 7 groups, faest-v3-256s", "verify", 2069549),
    ("products, degree 5, 7 groups, faest-v3-256s", "prove", 2138730),
    ("products, degree 5, 7 groups, faest-v3-256s", "verify", 2103085),
    ("products, degree 16, 7 groups, faest-v3-256s", "prove", 2346085),
    ("products, degree 16, 7 groups, faest-v3-256s", "verify", 2293381),
    ("products, degree 16, 1024 groups, faest-v3-256s", "prove", 3694709),
    ("products, degree 16, 1024 groups, faest-v3-256s", "verify", 3479493),
    ("byte products, 20, faest-v3-256s", "prove", 2109172),
    ("byte products, 20, faest-v3-256s", "verify", 2075946),
    ("byte products, 2048, faest-v3-256s", "prove", 5762722),
    ("byte products, 2048, faest-v3-256s", "verify", 5320642),
    ("shake256 preimage, degree 2, faest-v3-256s", "prove", 5089903),
    ("shake256 preimage, degree 2, faest-v3-256s", "verify", 4748639),
    ("shake256 preimage, degree 16, faest-v3-256s", "prove", 4074487),
    ("shake256 preimage, degree 16, faest-v3-256s", "verify", 3000127),
    ("uov equation, faest-v3-256s", "prove", 4030531),
    ("uov equation, faest-v3-256s", "verify", 3982792),
    ("uov circuit, degree 2, faest-v3-256s", "prove", 7119965),
    ("uov circuit, degree 2, faest-v3-256s", "verify", 6760812),
    ("uov circuit, degree 16, faest-v3-256s", "prove", 5686805),
    ("uov circuit, degree 16, faest-v3-256s", "verify", 4594508),
    ("and, faest-v3-256f", "prove", 322748),
    ("and, faest-v3-256f", "verify", 288415),
    ("products, degree 2, 7 groups, faest-v3-256f", "prove", 323387),
    ("products, degree 2, 7 groups, faest-v3-256f", "verify", 289189),
    ("products, degree 3, 7 groups, faest-v3-256f", "prove", 342326),
    ("products, degree 3, 7 groups, faest-v3-256f", "verify", 305957),
    ("products, degree 5, 7 groups, faest-v3-256f", "prove", 385885),
    ("products, degree 5, 7 groups, faest-v3-256f", "verify", 339493),
    ("products, degree 16, 7 groups, faest-v3-256f", "prove", 597567),
    ("products, degree 16, 7 groups, faest-v3-256f", "verify", 523429),
    ("products, degree 16, 1024 groups, faest-v3-256f", "prove", 2016207),
    ("products, degree 16, 1024 groups, faest-v3-256f", "verify", 1704629),
    ("byte products, 20, faest-v3-256f", "prove", 351456),
    ("byte products, 20, faest-v3-256f", "verify", 312354),
    ("byte products, 2048, faest-v3-256f", "prove", 4182172),
    ("byte products, 2048, faest-v3-256f", "verify", 3532210),
    ("shake256 preimage, degree 2, faest-v3-256f", "prove", 3465865),
    ("shake256 preimage, degree 2, faest-v3-256f", "verify", 2966223),
    ("shake256 preimage, degree 16, faest-v3-256f", "prove", 2353177),
    ("shake256 preimage, degree 16, faest-v3-256f", "verify", 1231119),
    ("uov equation, faest-v3-256f", "prove", 2272454),
    ("uov equation, faest-v3-256f", "verify", 2219200),
    ("uov circuit, degree 2, faest-v3-256f", "prove", 5504198),
    ("uov circuit, degree 2, faest-v3-256f", "verify", 4977328),
    ("uov circuit, degree 16, faest-v3-256f", "prove", 3973974),
    ("uov circuit, degree 16, faest-v3-256f", "verify", 2824432),
    ("and, faest-v2-256s", "prove", 2083150),
    ("and, faest-v2-256s", "verify", 2052647),
    ("shake256 preimage, degree 2, faest-v2-256s", "prove", 5090991),
    ("shake256 preimage, degree 2, faest-v2-256s", "verify", 4749279),
    ("and, faest-v2-256f", "prove", 347630),
    ("and, faest-v2-256f", "verify", 313431),
    ("shake256 preimage, degree 2, faest-v2-256f", "prove", 3477819),
    ("shake256 preimage, degree 2, faest-v2-256f", "verify", 2991239),
    ("FAEST-128s", "sign", 671720),
    ("FAEST-128s", "verify", 504816),
    ("FAEST-128f", "sign", 348894),
    ("FAEST-128f", "verify", 180208),
    ("FAEST-EM-128s", "sign", 490424),
    ("FAEST-EM-128s", "verify", 443216),
    ("FAEST-EM-128f", "sign", 167222),
    ("FAEST-EM-128f", "verify", 118448),
    ("FAEST-192s", "sign", 1479124),
    ("FAEST-192s", "verify", 1234880),
    ("FAEST-192f", "sign", 622352),
    ("FAEST-192f", "verify", 371672),
    ("FAEST-EM-192s", "sign", 1441994),
    ("FAEST-EM-192s", "verify", 1346368),
    ("FAEST-EM-192f", "sign", 365584),
    ("FAEST-EM-192f", "verify", 268168),
    ("FAEST-256s", "sign", 2748534),
    ("FAEST-256s", "verify", 2364032),
    ("FAEST-256f", "sign", 985686),
    ("FAEST-256f", "verify", 599328),
    ("FAEST-EM-256s", "sign", 2426842),
    ("FAEST-EM-256s", "verify", 2258016),
    ("FAEST-EM-256f", "sign", 670406),
    ("FAEST-EM-256f", "verify", 493184),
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

    #[cfg(feature = "masked")]
    {
        masked_signatures_at::<L128, 2>(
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
        masked_signatures_at::<L128, 3>(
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
        masked_signatures_at::<L192, 2>(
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
        masked_signatures_at::<L256, 2>(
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
    }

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
