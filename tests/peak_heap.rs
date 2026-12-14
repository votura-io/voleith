//! The peak heap of one proof and one verification of each statement of the tests, at each profile
//! of FAEST v2 and level (FAEST v3's profiles for the smallest statement and the largest witness), and of FAEST and FAEST-EM signing and verification at each of their sets: the most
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
    // FAEST v3's profiles, whose VOLE parameters differ from v2's at some levels: the smallest
    // statement and the largest witness
    for profile in [Profile::<L>::SMALL_V3, Profile::<L>::FAST_V3] {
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
    ("and, faest-v2-128s", "prove", 396659),
    ("and, faest-v2-128s", "verify", 388767),
    ("products, degree 2, 7 groups, faest-v2-128s", "prove", 396753),
    ("products, degree 2, 7 groups, faest-v2-128s", "verify", 388773),
    ("products, degree 3, 7 groups, faest-v2-128s", "prove", 407868),
    ("products, degree 3, 7 groups, faest-v2-128s", "verify", 397701),
    ("products, degree 5, 7 groups, faest-v2-128s", "prove", 415463),
    ("products, degree 5, 7 groups, faest-v2-128s", "verify", 406277),
    ("products, degree 16, 7 groups, faest-v2-128s", "prove", 465039),
    ("products, degree 16, 7 groups, faest-v2-128s", "verify", 451141),
    ("products, degree 16, 1024 groups, faest-v2-128s", "prove", 1135813),
    ("products, degree 16, 1024 groups, faest-v2-128s", "verify", 1067099),
    ("byte products, 20, faest-v2-128s", "prove", 416188),
    ("byte products, 20, faest-v2-128s", "verify", 407042),
    ("byte products, 2048, faest-v2-128s", "prove", 2219858),
    ("byte products, 2048, faest-v2-128s", "verify", 2064440),
    ("shake256 preimage, degree 2, faest-v2-128s", "prove", 1974735),
    ("shake256 preimage, degree 2, faest-v2-128s", "verify", 1855413),
    ("shake256 preimage, degree 16, faest-v2-128s", "prove", 1497223),
    ("shake256 preimage, degree 16, faest-v2-128s", "verify", 900493),
    ("uov equation, faest-v2-128s", "prove", 717146),
    ("uov equation, faest-v2-128s", "verify", 706488),
    ("uov circuit, degree 2, faest-v2-128s", "prove", 2310997),
    ("uov circuit, degree 2, faest-v2-128s", "verify", 2188675),
    ("uov circuit, degree 16, faest-v2-128s", "prove", 1678029),
    ("uov circuit, degree 16, faest-v2-128s", "verify", 1078107),
    ("and, faest-v2-128f", "prove", 86966),
    ("and, faest-v2-128f", "verify", 76983),
    ("products, degree 2, 7 groups, faest-v2-128f", "prove", 87047),
    ("products, degree 2, 7 groups, faest-v2-128f", "verify", 76989),
    ("products, degree 3, 7 groups, faest-v2-128f", "prove", 96166),
    ("products, degree 3, 7 groups, faest-v2-128f", "verify", 85917),
    ("products, degree 5, 7 groups, faest-v2-128f", "prove", 105784),
    ("products, degree 5, 7 groups, faest-v2-128f", "verify", 94493),
    ("products, degree 16, 7 groups, faest-v2-128f", "prove", 159185),
    ("products, degree 16, 7 groups, faest-v2-128f", "verify", 139357),
    ("products, degree 16, 1024 groups, faest-v2-128f", "prove", 881857),
    ("products, degree 16, 1024 groups, faest-v2-128f", "verify", 747629),
    ("byte products, 20, faest-v2-128f", "prove", 106762),
    ("byte products, 20, faest-v2-128f", "verify", 95258),
    ("byte products, 2048, faest-v2-128f", "prove", 2045070),
    ("byte products, 2048, faest-v2-128f", "verify", 1734122),
    ("shake256 preimage, degree 2, faest-v2-128f", "prove", 1766987),
    ("shake256 preimage, degree 2, faest-v2-128f", "verify", 1529607),
    ("shake256 preimage, degree 16, faest-v2-128f", "prove", 1210995),
    ("shake256 preimage, degree 16, faest-v2-128f", "verify", 585415),
    ("uov equation, faest-v2-128f", "prove", 409283),
    ("uov equation, faest-v2-128f", "verify", 394704),
    ("uov circuit, degree 2, faest-v2-128f", "prove", 2106299),
    ("uov circuit, degree 2, faest-v2-128f", "verify", 1862488),
    ("uov circuit, degree 16, faest-v2-128f", "prove", 1394515),
    ("uov circuit, degree 16, faest-v2-128f", "verify", 762648),
    ("and, faest-v2-192s", "prove", 1051409),
    ("and, faest-v2-192s", "verify", 1036087),
    ("products, degree 2, 7 groups, faest-v2-192s", "prove", 1052727),
    ("products, degree 2, 7 groups, faest-v2-192s", "verify", 1036669),
    ("products, degree 3, 7 groups, faest-v2-192s", "prove", 1065820),
    ("products, degree 3, 7 groups, faest-v2-192s", "verify", 1047709),
    ("products, degree 5, 7 groups, faest-v2-192s", "prove", 1089766),
    ("products, degree 5, 7 groups, faest-v2-192s", "verify", 1069789),
    ("products, degree 16, 7 groups, faest-v2-192s", "prove", 1206545),
    ("products, degree 16, 7 groups, faest-v2-192s", "verify", 1177237),
    ("products, degree 16, 1024 groups, faest-v2-192s", "prove", 2227689),
    ("products, degree 16, 1024 groups, faest-v2-192s", "verify", 2081365),
    ("byte products, 20, faest-v2-192s", "prove", 1079380),
    ("byte products, 20, faest-v2-192s", "verify", 1060186),
    ("byte products, 2048, faest-v2-192s", "prove", 3831438),
    ("byte products, 2048, faest-v2-192s", "verify", 3513682),
    ("shake256 preimage, degree 2, faest-v2-192s", "prove", 3338323),
    ("shake256 preimage, degree 2, faest-v2-192s", "verify", 3094255),
    ("shake256 preimage, degree 16, faest-v2-192s", "prove", 2532211),
    ("shake256 preimage, degree 16, faest-v2-192s", "verify", 1725391),
    ("uov equation, faest-v2-192s", "prove", 1994043),
    ("uov equation, faest-v2-192s", "verify", 1968664),
    ("uov circuit, degree 2, faest-v2-192s", "prove", 4325297),
    ("uov circuit, degree 2, faest-v2-192s", "verify", 4071612),
    ("uov circuit, degree 16, faest-v2-192s", "prove", 3243193),
    ("uov circuit, degree 16, faest-v2-192s", "verify", 2426268),
    ("and, faest-v2-192f", "prove", 192694),
    ("and, faest-v2-192f", "verify", 173903),
    ("products, degree 2, 7 groups, faest-v2-192f", "prove", 193679),
    ("products, degree 2, 7 groups, faest-v2-192f", "verify", 174485),
    ("products, degree 3, 7 groups, faest-v2-192f", "prove", 205992),
    ("products, degree 3, 7 groups, faest-v2-192f", "verify", 185525),
    ("products, degree 5, 7 groups, faest-v2-192f", "prove", 231602),
    ("products, degree 5, 7 groups, faest-v2-192f", "verify", 207605),
    ("products, degree 16, 7 groups, faest-v2-192f", "prove", 351265),
    ("products, degree 16, 7 groups, faest-v2-192f", "verify", 310229),
    ("products, degree 16, 1024 groups, faest-v2-192f", "prove", 1421857),
    ("products, degree 16, 1024 groups, faest-v2-192f", "verify", 1208421),
    ("byte products, 20, faest-v2-192f", "prove", 220604),
    ("byte products, 20, faest-v2-192f", "verify", 198002),
    ("byte products, 2048, faest-v2-192f", "prove", 3095086),
    ("byte products, 2048, faest-v2-192f", "verify", 2626722),
    ("shake256 preimage, degree 2, faest-v2-192f", "prove", 2572419),
    ("shake256 preimage, degree 2, faest-v2-192f", "verify", 2213311),
    ("shake256 preimage, degree 16, faest-v2-192f", "prove", 1696619),
    ("shake256 preimage, degree 16, faest-v2-192f", "verify", 858303),
    ("uov equation, faest-v2-192f", "prove", 1135453),
    ("uov equation, faest-v2-192f", "verify", 1106480),
    ("uov circuit, degree 2, faest-v2-192f", "prove", 3563317),
    ("uov circuit, degree 2, faest-v2-192f", "verify", 3189864),
    ("uov circuit, degree 16, faest-v2-192f", "prove", 2411517),
    ("uov circuit, degree 16, faest-v2-192f", "verify", 1558376),
    ("and, faest-v2-256s", "prove", 2083150),
    ("and, faest-v2-256s", "verify", 2052647),
    ("products, degree 2, 7 groups, faest-v2-256s", "prove", 2084287),
    ("products, degree 2, 7 groups, faest-v2-256s", "verify", 2053421),
    ("products, degree 3, 7 groups, faest-v2-256s", "prove", 2103256),
    ("products, degree 3, 7 groups, faest-v2-256s", "verify", 2070189),
    ("products, degree 5, 7 groups, faest-v2-256s", "prove", 2140522),
    ("products, degree 5, 7 groups, faest-v2-256s", "verify", 2103725),
    ("products, degree 16, 7 groups, faest-v2-256s", "prove", 2348101),
    ("products, degree 16, 7 groups, faest-v2-256s", "verify", 2294021),
    ("products, degree 16, 1024 groups, faest-v2-256s", "prove", 3696709),
    ("products, degree 16, 1024 groups, faest-v2-256s", "verify", 3480133),
    ("byte products, 20, faest-v2-256s", "prove", 2110452),
    ("byte products, 20, faest-v2-256s", "verify", 2076586),
    ("byte products, 2048, faest-v2-256s", "prove", 5764562),
    ("byte products, 2048, faest-v2-256s", "verify", 5321282),
    ("shake256 preimage, degree 2, faest-v2-256s", "prove", 5090991),
    ("shake256 preimage, degree 2, faest-v2-256s", "verify", 4749279),
    ("shake256 preimage, degree 16, faest-v2-256s", "prove", 4076279),
    ("shake256 preimage, degree 16, faest-v2-256s", "verify", 3000767),
    ("uov equation, faest-v2-256s", "prove", 4032131),
    ("uov equation, faest-v2-256s", "verify", 3983432),
    ("uov circuit, degree 2, faest-v2-256s", "prove", 7121869),
    ("uov circuit, degree 2, faest-v2-256s", "verify", 6761452),
    ("uov circuit, degree 16, faest-v2-256s", "prove", 5688229),
    ("uov circuit, degree 16, faest-v2-256s", "verify", 4595148),
    ("and, faest-v2-256f", "prove", 347630),
    ("and, faest-v2-256f", "verify", 313431),
    ("products, degree 2, 7 groups, faest-v2-256f", "prove", 349191),
    ("products, degree 2, 7 groups, faest-v2-256f", "verify", 314205),
    ("products, degree 3, 7 groups, faest-v2-256f", "prove", 368752),
    ("products, degree 3, 7 groups, faest-v2-256f", "verify", 330973),
    ("products, degree 5, 7 groups, faest-v2-256f", "prove", 411338),
    ("products, degree 5, 7 groups, faest-v2-256f", "verify", 364509),
    ("products, degree 16, 7 groups, faest-v2-256f", "prove", 622017),
    ("products, degree 16, 7 groups, faest-v2-256f", "verify", 548445),
    ("products, degree 16, 1024 groups, faest-v2-256f", "prove", 2033489),
    ("products, degree 16, 1024 groups, faest-v2-256f", "verify", 1729645),
    ("byte products, 20, faest-v2-256f", "prove", 376732),
    ("byte products, 20, faest-v2-256f", "verify", 337370),
    ("byte products, 2048, faest-v2-256f", "prove", 4189470),
    ("byte products, 2048, faest-v2-256f", "verify", 3557226),
    ("shake256 preimage, degree 2, faest-v2-256f", "prove", 3477819),
    ("shake256 preimage, degree 2, faest-v2-256f", "verify", 2991239),
    ("shake256 preimage, degree 16, faest-v2-256f", "prove", 2375635),
    ("shake256 preimage, degree 16, faest-v2-256f", "verify", 1256135),
    ("uov equation, faest-v2-256f", "prove", 2297263),
    ("uov equation, faest-v2-256f", "verify", 2244216),
    ("uov circuit, degree 2, faest-v2-256f", "prove", 5514711),
    ("uov circuit, degree 2, faest-v2-256f", "verify", 5002344),
    ("uov circuit, degree 16, faest-v2-256f", "prove", 3994319),
    ("uov circuit, degree 16, faest-v2-256f", "verify", 2849448),
    ("FAEST-128s", "sign", 662504),
    ("FAEST-128s", "verify", 495600),
    ("FAEST-128f", "sign", 340702),
    ("FAEST-128f", "verify", 170992),
    ("FAEST-EM-128s", "sign", 482232),
    ("FAEST-EM-128s", "verify", 434000),
    ("FAEST-EM-128f", "sign", 158006),
    ("FAEST-EM-128f", "verify", 109232),
    ("FAEST-192s", "sign", 1458836),
    ("FAEST-192s", "verify", 1214592),
    ("FAEST-192f", "sign", 602064),
    ("FAEST-192f", "verify", 351384),
    ("FAEST-EM-192s", "sign", 1421706),
    ("FAEST-EM-192s", "verify", 1326080),
    ("FAEST-EM-192f", "sign", 345296),
    ("FAEST-EM-192f", "verify", 247880),
    ("FAEST-256s", "sign", 2718070),
    ("FAEST-256s", "verify", 2333568),
    ("FAEST-256f", "sign", 963158),
    ("FAEST-256f", "verify", 568608),
    ("FAEST-EM-256s", "sign", 2396378),
    ("FAEST-EM-256s", "verify", 2227552),
    ("FAEST-EM-256f", "sign", 639686),
    ("FAEST-EM-256f", "verify", 462464),
    // FAEST v3's profiles (0.4.1)
    ("and, faest-v3-128s", "prove", 396643),
    ("and, faest-v3-128s", "verify", 388767),
    ("shake256 preimage, degree 2, faest-v3-128s", "prove", 1974703),
    ("shake256 preimage, degree 2, faest-v3-128s", "verify", 1855413),
    ("and, faest-v3-128f", "prove", 74500),
    ("and, faest-v3-128f", "verify", 64719),
    ("shake256 preimage, degree 2, faest-v3-128f", "prove", 1768681),
    ("shake256 preimage, degree 2, faest-v3-128f", "verify", 1517343),
    ("and, faest-v3-192s", "prove", 1051345),
    ("and, faest-v3-192s", "verify", 1036087),
    ("shake256 preimage, degree 2, faest-v3-192s", "prove", 3338483),
    ("shake256 preimage, degree 2, faest-v3-192s", "verify", 3094255),
    ("and, faest-v3-192f", "prove", 192950),
    ("and, faest-v3-192f", "verify", 173903),
    ("shake256 preimage, degree 2, faest-v3-192f", "prove", 2572083),
    ("shake256 preimage, degree 2, faest-v3-192f", "verify", 2213311),
    ("and, faest-v3-256s", "prove", 2081758),
    ("and, faest-v3-256s", "verify", 2052007),
    ("shake256 preimage, degree 2, faest-v3-256s", "prove", 5089903),
    ("shake256 preimage, degree 2, faest-v3-256s", "verify", 4748639),
    ("and, faest-v3-256f", "prove", 322748),
    ("and, faest-v3-256f", "verify", 288415),
    ("shake256 preimage, degree 2, faest-v3-256f", "prove", 3465865),
    ("shake256 preimage, degree 2, faest-v3-256f", "verify", 2966223),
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
