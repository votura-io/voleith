//! The wiping of a proof, checked by an allocator that inspects every block that comes back to it
//! while a test watches, on the calling thread and on rayon's threads, and by an inspection of
//! the buffers that the process keeps for the next proof (`voleith::keep`), emptied before each
//! watch, when it ends.
//!
//! A whole proof of each statement of `common` under each profile, at every level, hands nothing
//! back to the allocator with data in it with the feature `zeroize`, secret or public, and keeps
//! no buffer with data in it but the leaf commitments and the statement's encoding, two buffers
//! of public values that it does not wipe for speed, and does without it.
//! The statements of `common` keep their own allocations clean too: they reserve the length of
//! their public encoding and wipe their prepared values. So does each evaluation of the prover
//! ([`CheckEval`], [`ProverEval`] at four points and at one, and the plain check and the passes of
//! `prove`), and a gadget's output that a statement drops rather than gives back, a `Vals`, is
//! wiped too. The VOLE commitment frees and keeps nothing with data in it while it works, and its
//! drop wipes `u`, the rows of `V` and the node keys.

// The allocator that inspects freed blocks is unsafe code, which this test alone needs.
#![allow(unsafe_code)]

mod common;

use std::{
    alloc::{GlobalAlloc, Layout as AllocLayout, System},
    cell::Cell,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
};

use common::{
    ByteProducts, Preimage, Products, ShakeRng, UovCircuit, UovEquation, UovFixture, X_BYTES,
};
use voleith::{
    Challenge, Eval, Gf128, L128, L192, L256, Level, Profile, Statement,
    cs::{CheckEval, L4, Lanes, ProverEval},
    faest::{self, ParameterSet, em},
    gadgets::keccak::{Byte, Layout, constrain_permutation, shake256_input},
    level::Bytes,
    uhash::ZkHashKey,
    vole,
};

/// What the inspection saw on this thread while it watched, and in the buffers kept when it
/// ended.
#[derive(Clone, Copy, Debug)]
struct Freed {
    /// Blocks freed.
    blocks: usize,
    /// Blocks freed with a byte that is not zero.
    dirty: usize,
    /// The sizes of the first dirty blocks.
    dirty_sizes: [usize; 8],
    /// Buffers kept for the next proof.
    kept: usize,
    /// Buffers kept with a byte that is not zero.
    kept_dirty: usize,
    /// The kind and the length in bytes of the allocation of the first of those.
    kept_dirty_sizes: [(&'static str, usize); 4],
}

/// Whether proofs keep their buffers for the next one: with the feature `std`, without
/// `low-memory`. Otherwise every buffer goes back to the allocator when a proof is done with it.
const KEEPS: bool = cfg!(all(feature = "std", not(feature = "low-memory")));

const NOTHING: Freed = Freed {
    blocks: 0,
    dirty: 0,
    dirty_sizes: [0; 8],
    kept: 0,
    kept_dirty: 0,
    kept_dirty_sizes: [("", 0); 4],
};

/// What became of a block watched by its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block {
    NotFreed,
    Zero,
    NotZero,
}

/// Whether the frees of rayon's threads are inspected too, with the feature `parallel`, whose
/// tasks run there: what they free counts in `OTHERS` and `OTHERS_DIRTY`, and the tests take
/// turns (`TURNS`). The other tests run no tasks.
static EVERY_THREAD: AtomicBool = AtomicBool::new(false);
static OTHERS: AtomicUsize = AtomicUsize::new(0);
static OTHERS_DIRTY: AtomicUsize = AtomicUsize::new(0);
/// The sizes of the first dirty blocks that rayon's threads free.
static OTHERS_SIZES: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];
static TURNS: Mutex<()> = Mutex::new(());
/// Held by each test for its whole run: the buffers that the process keeps for the next proof are
/// the process's, and a test that ran meanwhile would take them, give its own back or empty them
/// (`watch`) between a test's work and its inspection of them.
static SERIAL: Mutex<()> = Mutex::new(());

/// The tests one at a time (`SERIAL`).
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    /// Whether this thread's frees are inspected. Each test runs on a thread of its own.
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static FREED: Cell<Freed> = const { Cell::new(NOTHING) };
    /// Blocks watched by their address, and what became of them.
    static TARGETS: Cell<[(usize, Block); 3]> = const { Cell::new([(0, Block::NotFreed); 3]) };
}

/// The system allocator, which inspects each block freed on a watching thread before it frees it.
struct Inspect;

// SAFETY: every call goes to the system allocator unchanged, and `dealloc` only reads the block
// that it is given before it frees it. Reallocations go through `alloc` and `dealloc` (the
// default `realloc`), so that the old block of a vector that grows is inspected too.
unsafe impl GlobalAlloc for Inspect {
    unsafe fn alloc(&self, layout: AllocLayout) -> *mut u8 {
        // SAFETY: the caller's promises, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: AllocLayout) {
        let this_thread = WATCHING.try_with(Cell::get).unwrap_or(false);
        // rayon's index of the thread is a thread-local pointer without a destructor, which
        // reading allocates nothing
        if !this_thread && EVERY_THREAD.load(Relaxed) && rayon::current_thread_index().is_some() {
            // SAFETY: as below.
            let bytes = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            OTHERS.fetch_add(1, Relaxed);
            if bytes.iter().any(|&b| b != 0) {
                let i = OTHERS_DIRTY.fetch_add(1, Relaxed);
                if let Some(size) = OTHERS_SIZES.get(i) {
                    size.store(layout.size(), Relaxed);
                }
            }
        }
        if this_thread {
            // SAFETY: the block is allocated and `layout.size()` bytes long until it is freed
            // below. Its bytes are read as the allocator gets them back, spare capacity included.
            let bytes = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            let dirty = bytes.iter().any(|&b| b != 0);
            let _ = FREED.try_with(|freed| {
                let mut f = freed.get();
                f.blocks += 1;
                if dirty {
                    if let Some(size) = f.dirty_sizes.get_mut(f.dirty) {
                        *size = layout.size();
                    }
                    f.dirty += 1;
                }
                freed.set(f);
            });
            let _ = TARGETS.try_with(|targets| {
                let mut t = targets.get();
                for (address, block) in &mut t {
                    if *address == ptr as usize {
                        *block = if dirty { Block::NotZero } else { Block::Zero };
                    }
                }
                targets.set(t);
            });
        }
        // SAFETY: the caller's promises, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Inspect = Inspect;

/// Runs `f` with this thread's frees inspected, the kept buffers emptied before and inspected
/// after.
fn watch(f: impl FnOnce()) -> Freed {
    let _turn = TURNS.lock().unwrap_or_else(|e| e.into_inner());
    voleith::release_buffers();
    // the pools of the tasks, started on every thread of theirs before the first inspection: their
    // threads free blocks of their own as they start
    #[cfg(feature = "parallel")]
    {
        static STARTED: std::sync::Once = std::sync::Once::new();
        STARTED.call_once(|| {
            rayon::broadcast(|_| ());
            side_channel_toolkit::dit::pool().broadcast(|_| ());
        });
    }
    let every = cfg!(feature = "parallel");
    OTHERS.store(0, Relaxed);
    OTHERS_DIRTY.store(0, Relaxed);
    for size in &OTHERS_SIZES {
        size.store(0, Relaxed);
    }
    FREED.set(NOTHING);
    EVERY_THREAD.store(every, Relaxed);
    WATCHING.set(true);
    f();
    WATCHING.set(false);
    EVERY_THREAD.store(false, Relaxed);
    let mut freed = FREED.get();
    // the dirty blocks of rayon's threads after those of this one
    let others = OTHERS_DIRTY.load(Relaxed);
    for (k, size) in OTHERS_SIZES.iter().take(others).enumerate() {
        if let Some(slot) = freed.dirty_sizes.get_mut(freed.dirty + k) {
            *slot = size.load(Relaxed);
        }
    }
    freed.blocks += OTHERS.load(Relaxed);
    freed.dirty += others;
    voleith::keep::inspect(|kind, ptr, len| {
        // SAFETY: the allocation of a kept vector, `len` bytes, which nothing writes or frees
        // while the slots are locked. Its bytes are read as the allocator's are, spare capacity
        // included.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
        freed.kept += 1;
        if bytes.iter().any(|&b| b != 0) {
            if let Some(slot) = freed.kept_dirty_sizes.get_mut(freed.kept_dirty) {
                *slot = (kind, len);
            }
            freed.kept_dirty += 1;
        }
    });
    freed
}

/// Runs `f` with this thread's frees inspected, and tells what became of the blocks at
/// `addresses`: freed or kept for the next proof, with data in them or not.
fn watch_blocks(addresses: [usize; 3], f: impl FnOnce()) -> [Block; 3] {
    TARGETS.set(addresses.map(|a| (a, Block::NotFreed)));
    watch(f);
    let mut blocks = TARGETS.get();
    voleith::keep::inspect(|_, ptr, len| {
        for (address, block) in &mut blocks {
            if *address == ptr as usize {
                // SAFETY: as in `watch`.
                let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
                *block = if bytes.iter().any(|&b| b != 0) {
                    Block::NotZero
                } else {
                    Block::Zero
                };
            }
        }
    });
    blocks.map(|(_, block)| block)
}

/// Tags for the witness bits, none of them zero.
fn tags(n: usize) -> Vec<Gf128> {
    (0..n as u128)
        .map(|i| Gf128(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834 ^ i))
        .collect()
}

/// One evaluation of `st` by the prover at the points `x`, watched.
fn prover_pass<S: Statement, L: Lanes<F = Gf128>>(st: &S, w: &[u8], x: L) -> Freed {
    let prepared = st.prepare(&Challenge::<L128>::from_slice(&[7; 56]).expect("a challenge"));
    let v = tags(st.witness_bits());
    let key = ZkHashKey::<Gf128>::new(&[3; 56]);
    watch(|| {
        let mut e = ProverEval::new(&v, w, x, st.degree() as u32, key.start());
        st.constraints::<L128, _>(&prepared, &mut e);
        drop(e.hashes());
    })
}

/// The plain check of `st` on `w`, watched.
fn plain_check<S: Statement>(st: &S, w: &[u8]) -> Freed {
    let prepared = st.prepare(&Challenge::<L128>::from_slice(&[7; 56]).expect("a challenge"));
    watch(|| {
        let mut e = CheckEval::<Gf128>::new(w, st.degree() as u32);
        st.constraints::<L128, _>(&prepared, &mut e);
        assert_eq!(e.first_failure(), None, "a satisfying witness");
    })
}

/// The plain check and the passes of `prove` on `st` and `w`, through the functions of `proof`
/// that `prove` runs, watched.
fn proof_passes<S: Statement>(st: &S, w: &[u8]) -> Freed {
    let prepared = st.prepare(&Challenge::<L128>::from_slice(&[7; 56]).expect("a challenge"));
    let v = tags(st.witness_bits());
    let key = ZkHashKey::<Gf128>::new(&[3; 56]);
    // the evaluator that `prove` chooses for the statement
    let kernels = voleith::proof::runs_kernels(st, &prepared, w);
    watch(|| {
        let failure = voleith::proof::plain_check(st, &prepared, w);
        assert_eq!(failure, None, "a satisfying witness");
        drop(voleith::proof::prover_hashes(
            st, &prepared, &v, w, &key, kernels,
        ));
    })
}

/// Every evaluation of the prover frees and keeps nothing with data in it with the feature
/// `zeroize`, and something without it.
fn evaluations_of<S: Statement>(name: &str, st: &S, w: &[u8]) {
    let four = L4([Gf128(0), Gf128(1), Gf128(2), Gf128(3)]);
    for (what, freed) in [
        ("the plain check", plain_check(st, w)),
        ("the prover at four points", prover_pass(st, w, four)),
        ("the prover at one point", prover_pass(st, w, Gf128(5))),
        ("the passes of prove", proof_passes(st, w)),
    ] {
        assert!(
            freed.blocks + freed.kept > 0,
            "{name}, {what}: nothing freed or kept"
        );
        if cfg!(feature = "zeroize") {
            assert_eq!(
                (freed.dirty, freed.kept_dirty),
                (0, 0),
                "{name}, {what}: {freed:?}"
            );
        } else {
            assert!(
                freed.dirty + freed.kept_dirty > 0,
                "{name}, {what}: {freed:?}"
            );
        }
    }
}

#[test]
fn evaluations_free_nothing_with_data() {
    let _serial = serial();
    let st = Products {
        degree: 16,
        groups: 7,
    };
    let w = st.witness(&mut ShakeRng::new("wipe products"));
    evaluations_of("products", &st, &w);
    let st = ByteProducts { n: 20 };
    let w = st.witness(&mut ShakeRng::new("wipe byte products"));
    evaluations_of("byte products", &st, &w);
    let x = ShakeRng::new("wipe preimage").bytes::<X_BYTES>();
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = Preimage::new(layout, &x);
        evaluations_of("shake256 preimage", &st, &w);
    }
    let f = UovFixture::new("wipe uov");
    let (st, w) = UovEquation::new(&f);
    evaluations_of("uov equation", &st, &w);
    for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
        let (st, w) = UovCircuit::new(&f, layout);
        evaluations_of("uov circuit", &st, &w);
    }
}

/// [`Preimage`], but its constraints drop the output of the permutation instead of giving it back.
struct Careless(Preimage);

impl Statement for Careless {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        self.0.witness_bits()
    }

    fn degree(&self) -> usize {
        self.0.degree()
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        self.0.write_public(out);
    }

    fn prepare<L: Level>(&self, _c: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        let input: [Byte; X_BYTES] = core::array::from_fn(|i| Byte::Witness(8 * i));
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.0.layout, state, 8 * X_BYTES, 256);
        for (i, v) in out.iter().enumerate() {
            let bit = e.constant_bit((self.0.y[i / 8] >> (i % 8)) & 1);
            let c = e.add(*v, bit);
            e.constrain_zero(c);
        }
    }
}

/// A gadget's output that the statement drops instead of giving it back is wiped all the same
/// with the feature `zeroize`: it is a `Vals`. The control: a vector of bytes dropped with data
/// in it, which the inspection sees, with the feature or without it.
#[test]
fn a_dropped_gadget_output_is_wiped() {
    let _serial = serial();
    let control = watch(|| drop(std::hint::black_box(vec![0x5au8; 64])));
    assert_eq!((control.blocks, control.dirty), (1, 1), "{control:?}");
    let x = ShakeRng::new("wipe careless").bytes::<X_BYTES>();
    let (st, w) = Preimage::new(Layout::DEGREE_16, &x);
    let st = Careless(st);
    let four = L4([Gf128(0), Gf128(1), Gf128(2), Gf128(3)]);
    let freed = prover_pass(&st, &w, four);
    if cfg!(feature = "zeroize") {
        assert_eq!((freed.dirty, freed.kept_dirty), (0, 0), "{freed:?}");
    } else {
        assert!(freed.dirty + freed.kept_dirty > 1, "{freed:?}");
    }
}

/// While it works, the VOLE commitment gives back the seeds of the leaves, the partial sums and
/// the `u_i`, all wiped, and frees the universal-hash keys of the leaf commitments, public but
/// wiped too. Dropped, it wipes `u`, which it frees, and the rows of `V` and the node keys, which
/// it keeps for the next proof.
#[test]
fn the_vole_commitment_frees_no_secret() {
    let _serial = serial();
    vole_commitment_at::<L128>();
    vole_commitment_at::<L192>();
    vole_commitment_at::<L256>();
}

/// [`the_vole_commitment_frees_no_secret`] at the level `L`.
fn vole_commitment_at<L: Level>() {
    let zeroize = cfg!(feature = "zeroize");
    let mut seed = L::Seed::ZERO;
    seed.as_bytes_mut().fill(0x11);
    for profile in Profile::<L>::ALL {
        let lhat_bytes = 1_500;
        let mut commitment = None;
        let during = watch(|| {
            commitment = Some(vole::commit_in_pool(
                &profile,
                &seed,
                &[0x22; 16],
                lhat_bytes,
            ));
        });
        let vc = commitment.expect("a commitment");
        if zeroize {
            assert_eq!(
                (during.dirty, during.kept_dirty),
                (0, 0),
                "{}: {during:?}",
                profile.name()
            );
        } else {
            assert!(
                during.dirty + during.kept_dirty > 1,
                "{}: {during:?}",
                profile.name()
            );
        }
        let blocks = [
            vc.u.as_ptr() as usize,
            vc.v.row(0).as_ptr() as usize,
            vc.decom.parts().0.as_ptr() as usize,
        ];
        let after = watch_blocks(blocks, || drop(vc));
        let expected = if zeroize { Block::Zero } else { Block::NotZero };
        assert_eq!(after, [expected; 3], "u, V, keys: {}", profile.name());
    }
}

/// One proof of `st` for `w` under each profile of the level `L`, watched: with the feature
/// `zeroize`, nothing that `prove` frees on any thread holds data, and of what it keeps for the
/// next proof, two buffers do, the leaf commitments of the vector commitment (a commitment of
/// $`3\lambda`$ bits per leaf) and the statement's encoding: the buffers of public values that it
/// does not wipe. Without it more do. The proof, which it returns, is not freed.
fn proofs_of<L: Level, S: Statement>(name: &str, st: &S, w: &[u8]) {
    // the encoding, for its length
    let mut encoding = Vec::new();
    st.write_public(&mut encoding);
    let mut rng = ShakeRng::new(name);
    let com = 3 * L::LAMBDA / 8;
    let com_kind = match com {
        48 => "[u8; 48]",
        72 => "[u8; 72]",
        _ => "[u8; 96]",
    };
    for profile in Profile::<L>::ALL {
        let mut proof = None;
        let freed = watch(|| proof = Some(voleith::prove(&profile, st, w, b"wipe", &mut rng)));
        let proof = proof.expect("run").expect("a proof");
        assert!(
            freed.blocks > 0 && (freed.kept > 0 || !KEEPS),
            "{name}, {}: nothing freed or kept",
            profile.name()
        );
        // a statement that streams its encoding hashes it where it is, in no buffer
        let streamed = st.public_len().is_some();
        if cfg!(feature = "zeroize") && KEEPS {
            let [coms, kept_encoding, ..] = freed.kept_dirty_sizes;
            assert_eq!(
                (freed.dirty, freed.kept_dirty, coms),
                (
                    0,
                    1 + usize::from(!streamed),
                    (com_kind, profile.leaves() * com)
                ),
                "{name}, {}: {freed:?}",
                profile.name()
            );
            if !streamed {
                assert!(
                    kept_encoding.0 == "encoding" && kept_encoding.1 >= encoding.len(),
                    "{name}, {}: {freed:?}",
                    profile.name()
                );
            }
        } else if cfg!(feature = "zeroize") {
            assert_eq!(
                (freed.dirty, freed.kept_dirty),
                (0, 0),
                "{name}, {}: {freed:?}",
                profile.name()
            );
        } else {
            assert!(
                freed.dirty + freed.kept_dirty > 2,
                "{name}, {}: {freed:?}",
                profile.name()
            );
        }
        drop(proof);
    }
}

/// Every statement at λ = 128, and at 192 and 256 those that run the kernels of the wider fields,
/// AES and hashes: the products, the SHAKE256 preimage and the UOV circuit at the degree 16.
///
/// With the feature `parallel`, each proof enters rayon's pool once from this thread, which takes a
/// slot of the pool's queue of injected jobs (`par::whole`). The queue frees each block of 63
/// slots once they are used, with pointers to jobs in it, which a watch that it fell in would count
/// as data: so this binary makes fewer than 63 entries in all. It made 59 on 2026-12-12, counted in
/// a copy of `src/par.rs` with the features `parallel` and `constant-time`: 29 for the proofs, 12
/// for the FAEST signatures, 12 for the FAEST-EM signatures and 6 for the VOLE commitment. Before
/// FAEST's signatures entered the pool once each, they made 70 alone, and the binary failed in the
/// order of its names.
#[test]
fn a_proof_frees_no_secret() {
    let _serial = serial();
    proofs_at::<L128>(&uov::Params::IP, true);
    proofs_at::<L192>(&uov::Params::III, false);
    proofs_at::<L256>(&uov::Params::V, false);
}

/// [`a_proof_frees_no_secret`] at the level `L`, with the UOV parameters `uov`: every statement if
/// `all`, else those of degree 16.
fn proofs_at<L: Level>(uov: &uov::Params, all: bool) {
    let st = Products {
        degree: 16,
        groups: 7,
    };
    let w = st.witness(&mut ShakeRng::new("wipe products"));
    // what a process does once, before the proofs that are watched: the detection of the
    // instructions, the start of rayon's pools, and the reading of `VOLEITH_TRACE`, which allocates
    // the variable's name on Windows. Inside `watch`, whose result is ignored, so that its frees on
    // rayon's threads fall in no other test's watch
    let _ = watch(|| {
        let proof = voleith::prove(
            &Profile::<L>::FAST,
            &st,
            &w,
            b"warm-up",
            &mut ShakeRng::new("warm-up"),
        );
        assert!(proof.is_ok(), "a proof");
    });
    proofs_of::<L, _>("products", &st, &w);
    let layouts: &[Layout] = if all {
        &[Layout::DEGREE_2, Layout::DEGREE_16]
    } else {
        &[Layout::DEGREE_16]
    };
    if all {
        let st = ByteProducts { n: 20 };
        let w = st.witness(&mut ShakeRng::new("wipe byte products"));
        proofs_of::<L, _>("byte products", &st, &w);
    }
    let x = ShakeRng::new("wipe preimage").bytes::<X_BYTES>();
    for &layout in layouts {
        let (st, w) = Preimage::new(layout, &x);
        proofs_of::<L, _>("shake256 preimage", &st, &w);
    }
    let f = UovFixture::with_params("wipe uov", uov);
    if all {
        let (st, w) = UovEquation::new(&f);
        proofs_of::<L, _>("uov equation", &st, &w);
    }
    for &layout in layouts {
        let (st, w) = UovCircuit::new(&f, layout);
        proofs_of::<L, _>("uov circuit", &st, &w);
    }
}

/// A FAEST v3 signature with each parameter set frees nothing with data in it, secret or public,
/// with the feature `zeroize`, and keeps no buffer with data in it but the leaf commitments of the
/// vector commitment, as a proof does. Without it more do. The signature, which it returns, is not
/// freed. With the feature `parallel`, a signature enters the pool once from this thread, as a
/// proof does, which takes one slot of the queue that [`a_proof_frees_no_secret`] counts.
#[test]
fn a_faest_signature_frees_no_secret() {
    let _serial = serial();
    faest_at(ParameterSet::<L128>::SMALL);
    faest_at(ParameterSet::<L128>::FAST);
    faest_at(ParameterSet::<L192>::SMALL);
    faest_at(ParameterSet::<L192>::FAST);
    faest_at(ParameterSet::<L256>::SMALL);
    faest_at(ParameterSet::<L256>::FAST);
}

/// [`a_faest_signature_frees_no_secret`] for FAEST-EM: every parameter set, whose leaf
/// commitments, the buffer kept with data, have $`2\lambda`$ bits.
#[test]
fn a_faest_em_signature_frees_no_secret() {
    let _serial = serial();
    em_at(em::ParameterSet::<L128>::SMALL);
    em_at(em::ParameterSet::<L128>::FAST);
    em_at(em::ParameterSet::<L192>::SMALL);
    em_at(em::ParameterSet::<L192>::FAST);
    em_at(em::ParameterSet::<L256>::SMALL);
    em_at(em::ParameterSet::<L256>::FAST);
}

/// [`a_faest_em_signature_frees_no_secret`] with the parameter set `set`.
fn em_at<L: Level>(set: em::ParameterSet<L>) {
    let mut rng = ShakeRng::new("wipe faest-em");
    let (sk, _pk) = em::keygen::<L, _>(&mut rng);
    // the work of a process's first signature, outside the watch that counts (`proofs_at`)
    let _ = watch(|| {
        assert!(em::sign(&set, &sk, b"warm-up", &mut rng).is_ok());
    });
    let com_kind = match 2 * L::LAMBDA / 8 {
        32 => "[u8; 32]",
        48 => "[u8; 48]",
        _ => "[u8; 64]",
    };
    let mut sig = None;
    let freed = watch(|| sig = Some(em::sign(&set, &sk, b"wipe", &mut rng)));
    let sig = sig.expect("run").expect("a signature");
    assert!(
        freed.blocks > 0 && (freed.kept > 0 || !KEEPS),
        "{}: nothing freed or kept",
        set.name()
    );
    if cfg!(feature = "zeroize") && KEEPS {
        let [coms, ..] = freed.kept_dirty_sizes;
        assert_eq!(
            (freed.dirty, freed.kept_dirty, coms.0),
            (0, 1, com_kind),
            "{}: {freed:?}",
            set.name()
        );
    } else if cfg!(feature = "zeroize") {
        assert_eq!(
            (freed.dirty, freed.kept_dirty),
            (0, 0),
            "{}: {freed:?}",
            set.name()
        );
    } else {
        assert!(
            freed.dirty + freed.kept_dirty > 1,
            "{}: {freed:?}",
            set.name()
        );
    }
    drop(sig);
}

/// [`a_faest_signature_frees_no_secret`] with the parameter set `set`.
fn faest_at<L: Level>(set: ParameterSet<L>) {
    let mut rng = ShakeRng::new("wipe faest");
    let (sk, _pk) = faest::keygen::<L, _>(&mut rng);
    // the work of a process's first signature, outside the watch that counts (`proofs_at`)
    let _ = watch(|| {
        assert!(faest::sign(&set, &sk, b"warm-up", &mut rng).is_ok());
    });
    let com = 3 * L::LAMBDA / 8;
    let com_kind = match com {
        48 => "[u8; 48]",
        72 => "[u8; 72]",
        _ => "[u8; 96]",
    };
    let mut sig = None;
    let freed = watch(|| sig = Some(faest::sign(&set, &sk, b"wipe", &mut rng)));
    let sig = sig.expect("run").expect("a signature");
    assert!(
        freed.blocks > 0 && (freed.kept > 0 || !KEEPS),
        "{}: nothing freed or kept",
        set.name()
    );
    if cfg!(feature = "zeroize") && KEEPS {
        let [coms, ..] = freed.kept_dirty_sizes;
        assert_eq!(
            (freed.dirty, freed.kept_dirty, coms.0),
            (0, 1, com_kind),
            "{}: {freed:?}",
            set.name()
        );
    } else if cfg!(feature = "zeroize") {
        assert_eq!(
            (freed.dirty, freed.kept_dirty),
            (0, 0),
            "{}: {freed:?}",
            set.name()
        );
    } else {
        assert!(
            freed.dirty + freed.kept_dirty > 1,
            "{}: {freed:?}",
            set.name()
        );
    }
    drop(sig);
}
