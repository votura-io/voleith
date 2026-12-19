//! A whole masked signature on a Cortex-M4, for the Unicorn emulator (../runner): a key from a
//! seeded generator, the key in shares (`faest::MaskedSecretKey`), a masked signature, and its
//! verification, at FAEST-128f, FAEST-EM-128f, FAEST-128s and FAEST-EM-128s with two shares and
//! FAEST-128f and FAEST-EM-128f with three. The heap is a first-fit list over a static arena
//! (linked_list_allocator) that counts the bytes in use and their peak, so that the runner can
//! say what a board would need.

#![no_std]
#![no_main]

extern crate alloc;

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::{Cell, UnsafeCell},
    ptr::NonNull,
};
use linked_list_allocator::Heap;
use voleith::{
    L128,
    faest::{self, em},
    rand_core,
};

/// The bytes of the heap's arena.
const ARENA: usize = 512 * 1024;

#[repr(align(8))]
struct Arena(UnsafeCell<[u8; ARENA]>);

// SAFETY: one thread, no interrupts: the emulator runs one call.
unsafe impl Sync for Arena {}

static ARENA_BYTES: Arena = Arena(UnsafeCell::new([0; ARENA]));

/// The heap, the bytes it holds for allocations and their peak, and the highest address used.
struct Counted {
    heap: UnsafeCell<Heap>,
    ready: Cell<bool>,
    peak: Cell<usize>,
    top: Cell<usize>,
}

// SAFETY: one thread, no interrupts.
unsafe impl Sync for Counted {}

#[global_allocator]
static ALLOC: Counted = Counted {
    heap: UnsafeCell::new(Heap::empty()),
    ready: Cell::new(false),
    peak: Cell::new(0),
    top: Cell::new(0),
};

impl Counted {
    /// The bytes the heap holds now (its own count, with its rounding).
    fn used(&self) -> usize {
        // SAFETY: one thread, and no other reference to the heap lives across this call.
        unsafe { (*self.heap.get()).used() }
    }

    /// The peak from now on starts at what the heap holds now.
    fn reset_peak(&self) {
        self.peak.set(self.used());
    }
}

// SAFETY: the allocations come from a `Heap` over a static arena that nothing else uses, one
// thread at a time.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: one thread, so this is the only reference to the heap during the call.
        let heap = unsafe { &mut *self.heap.get() };
        if !self.ready.get() {
            // SAFETY: the arena is static and only this heap uses it.
            unsafe { heap.init(ARENA_BYTES.0.get().cast::<u8>(), ARENA) };
            self.ready.set(true);
        }
        match heap.allocate_first_fit(layout) {
            Ok(p) => {
                self.peak.set(self.peak.get().max(heap.used()));
                let end = p.as_ptr() as usize + layout.size() - ARENA_BYTES.0.get() as usize;
                self.top.set(self.top.get().max(end));
                p.as_ptr()
            }
            Err(()) => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: one thread, so this is the only reference to the heap during the call.
        let heap = unsafe { &mut *self.heap.get() };
        // SAFETY: `ptr` came from `alloc` with this layout.
        unsafe { heap.deallocate(NonNull::new_unchecked(ptr), layout) };
    }
}

/// SplitMix64: a generator for the run's reproducibility, not a cryptographic one. The runner
/// draws the same values on the host to check the signature byte for byte.
pub struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for SplitMix {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let w = self.next().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SplitMix {}

/// The message signed.
const MSG: &[u8] = b"a masked signature on a Cortex-M4";

/// The bytes of `out`: room for the largest signature run, FAEST-128s's.
pub const OUT_BYTES: usize = 8192;

/// What a run reports in `stats`, word by word.
#[repr(usize)]
enum Stat {
    /// The peak of the heap while generating the key and masking it, bytes.
    KeyPeak,
    /// The peak while signing.
    SignPeak,
    /// The peak while verifying.
    VerifyPeak,
    /// The highest byte of the arena that any allocation reached, from its start.
    ArenaTop,
    /// The heap's bytes at the end.
    Left,
    /// The signature's length.
    Length,
    /// 1 if the signature verifies.
    Verified,
}

#[allow(dead_code)]
fn faest_sign<const N: usize>(
    set: &faest::ParameterSet<L128>,
    rng: &mut SplitMix,
    out: &mut [u8],
    stats: &mut [u32],
) -> u32 {
    ALLOC.reset_peak();
    let (sk, pk) = faest::keygen::<L128, _>(rng);
    let mut masked = faest::MaskedSecretKey::<L128, N>::mask(&sk, rng);
    drop(sk);
    stats[Stat::KeyPeak as usize] = ALLOC.peak.get() as u32;
    ALLOC.reset_peak();
    let Ok(sig) = faest::sign_masked(set, &mut masked, MSG, rng) else {
        return 2;
    };
    stats[Stat::SignPeak as usize] = ALLOC.peak.get() as u32;
    ALLOC.reset_peak();
    let ok = !cfg!(feature = "check") || faest::verify(set, &pk, MSG, &sig).is_ok();
    stats[Stat::VerifyPeak as usize] = ALLOC.peak.get() as u32;
    out[..sig.len()].copy_from_slice(&sig);
    stats[Stat::Length as usize] = sig.len() as u32;
    stats[Stat::Verified as usize] = u32::from(ok);
    0
}

#[allow(dead_code)]
fn em_sign<const N: usize>(
    set: &em::ParameterSet<L128>,
    rng: &mut SplitMix,
    out: &mut [u8],
    stats: &mut [u32],
) -> u32 {
    ALLOC.reset_peak();
    let (sk, pk) = em::keygen::<L128, _>(rng);
    let mut masked = em::MaskedSecretKey::<L128, N>::mask(&sk, rng);
    drop(sk);
    stats[Stat::KeyPeak as usize] = ALLOC.peak.get() as u32;
    ALLOC.reset_peak();
    let Ok(sig) = em::sign_masked(set, &mut masked, MSG, rng) else {
        return 2;
    };
    stats[Stat::SignPeak as usize] = ALLOC.peak.get() as u32;
    ALLOC.reset_peak();
    let ok = !cfg!(feature = "check") || em::verify(set, &pk, MSG, &sig).is_ok();
    stats[Stat::VerifyPeak as usize] = ALLOC.peak.get() as u32;
    out[..sig.len()].copy_from_slice(&sig);
    stats[Stat::Length as usize] = sig.len() as u32;
    stats[Stat::Verified as usize] = u32::from(ok);
    0
}

/// The plain signing, `faest::sign` or `faest::em::sign`, of a key from the same generator.
#[allow(dead_code)]
fn plain_sign(em_set: bool, rng: &mut SplitMix, out: &mut [u8], stats: &mut [u32]) -> u32 {
    ALLOC.reset_peak();
    let sig = if em_set {
        let set = em::ParameterSet::<L128>::FAST;
        let (sk, pk) = em::keygen::<L128, _>(rng);
        stats[Stat::KeyPeak as usize] = ALLOC.peak.get() as u32;
        ALLOC.reset_peak();
        let Ok(sig) = em::sign(&set, &sk, MSG, rng) else {
            return 2;
        };
        stats[Stat::SignPeak as usize] = ALLOC.peak.get() as u32;
        ALLOC.reset_peak();
        let ok = !cfg!(feature = "check") || em::verify(&set, &pk, MSG, &sig).is_ok();
        stats[Stat::Verified as usize] = u32::from(ok);
        sig
    } else {
        let set = faest::ParameterSet::<L128>::FAST;
        let (sk, pk) = faest::keygen::<L128, _>(rng);
        stats[Stat::KeyPeak as usize] = ALLOC.peak.get() as u32;
        ALLOC.reset_peak();
        let Ok(sig) = faest::sign(&set, &sk, MSG, rng) else {
            return 2;
        };
        stats[Stat::SignPeak as usize] = ALLOC.peak.get() as u32;
        ALLOC.reset_peak();
        let ok = !cfg!(feature = "check") || faest::verify(&set, &pk, MSG, &sig).is_ok();
        stats[Stat::Verified as usize] = u32::from(ok);
        sig
    };
    stats[Stat::VerifyPeak as usize] = ALLOC.peak.get() as u32;
    out[..sig.len()].copy_from_slice(&sig);
    stats[Stat::Length as usize] = sig.len() as u32;
    0
}

/// The run `which` with the generator seeded by `seed`: 0 FAEST-128f with two shares, 1 with
/// three, 2 FAEST-EM-128f with two, 3 with three, 4 FAEST-128s with two, 5 FAEST-EM-128s with
/// two, 6 and 7 the plain signing of FAEST-128f and FAEST-EM-128f, each if its feature is on. The signature into `out` (`OUT_BYTES`), the statistics into
/// `stats` (8 words). Returns 0, 1 for a run not built or unknown, 2 if the signing failed.
///
/// # Safety
/// `out` and `stats` must point to `OUT_BYTES` bytes and 8 words that nothing else uses.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sign_entry(which: u32, seed: u32, out: *mut u8, stats: *mut u32) -> u32 {
    // SAFETY: the caller's contract.
    let out = unsafe { core::slice::from_raw_parts_mut(out, OUT_BYTES) };
    // SAFETY: the caller's contract.
    let stats = unsafe { core::slice::from_raw_parts_mut(stats, 8) };
    let mut rng = SplitMix(u64::from(seed));
    let status = match which {
        #[cfg(feature = "faest-f2")]
        0 => faest_sign::<2>(&faest::ParameterSet::<L128>::FAST, &mut rng, out, stats),
        #[cfg(feature = "faest-f3")]
        1 => faest_sign::<3>(&faest::ParameterSet::<L128>::FAST, &mut rng, out, stats),
        #[cfg(feature = "em-f2")]
        2 => em_sign::<2>(&em::ParameterSet::<L128>::FAST, &mut rng, out, stats),
        #[cfg(feature = "em-f3")]
        3 => em_sign::<3>(&em::ParameterSet::<L128>::FAST, &mut rng, out, stats),
        #[cfg(feature = "faest-s2")]
        4 => faest_sign::<2>(&faest::ParameterSet::<L128>::SMALL, &mut rng, out, stats),
        #[cfg(feature = "em-s2")]
        5 => em_sign::<2>(&em::ParameterSet::<L128>::SMALL, &mut rng, out, stats),
        #[cfg(feature = "plain-f")]
        6 => plain_sign(false, &mut rng, out, stats),
        #[cfg(feature = "plain-f")]
        7 => plain_sign(true, &mut rng, out, stats),
        _ => 1,
    };
    stats[Stat::ArenaTop as usize] = ALLOC.top.get() as u32;
    stats[Stat::Left as usize] = ALLOC.used() as u32;
    status
}

/// Where a panic ends: the runner stops there and reports it.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn sign_panicked() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    sign_panicked()
}
