//! voleith's masked primitives, exported with the C ABI so that side_channel_toolkit::leakage can
//! call them by name on its Thumb interpreter: the product in GF(2^128), the S-box of AES, a row
//! of χ, Keccak-f[1600], and the one-way functions of FAEST-128 and FAEST-EM-128 with their
//! witnesses, each with two and three shares. Each reads its shares and its random words through
//! pointers, as a program reads them from memory, and writes its result through one.
//!
//! The calibration, as side-channel-toolkit's embedded/leakage: its AND of two secrets in two and
//! three shares, which must pass, and the same AND in the clear, which must leak.

#![no_std]
#![no_main]

use side_channel_toolkit::mask::Boolean;
use voleith::{
    Gf128,
    gadgets::{aes::Layout, em::Layout as EmLayout},
    masked::{aes, gf::Shares, keccak},
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

/// A bump allocator over a static arena, for the vectors of the masked AES. Each call of the
/// simulation starts from the loaded image, so the arena starts empty in every run.
struct Bump;

const ARENA: usize = 256 * 1024;

#[repr(align(16))]
struct Arena(core::cell::UnsafeCell<[u8; ARENA]>, core::cell::Cell<usize>);

// SAFETY: one thread, no interrupts: the simulation runs one call at a time.
unsafe impl Sync for Arena {}

static HEAP: Arena = Arena(
    core::cell::UnsafeCell::new([0; ARENA]),
    core::cell::Cell::new(0),
);

// SAFETY: hands out disjoint, aligned ranges of the arena, or null when it is full.
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let start = (HEAP.1.get() + layout.align() - 1) & !(layout.align() - 1);
        if start + layout.size() > ARENA {
            return core::ptr::null_mut();
        }
        HEAP.1.set(start + layout.size());
        // SAFETY: start + size is within the arena.
        unsafe { HEAP.0.get().cast::<u8>().add(start) }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
}

#[global_allocator]
static ALLOCATOR: Bump = Bump;

/// The entry that the linker asks for. The simulation calls the probes directly.
#[unsafe(no_mangle)]
pub extern "C" fn leakage_entry() -> ! {
    loop {}
}

/// The random words of a call, in order.
fn words(r: &[u64]) -> impl FnMut() -> u64 + '_ {
    let mut i = 0;
    move || {
        let w = r[i];
        i += 1;
        w
    }
}

// The calibration.

#[unsafe(no_mangle)]
pub extern "C" fn calib_mask_and_u32_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u64; 1],
    out: &mut [u32; 2],
) {
    let (a, b) = (Boolean::from_shares_ref(a), Boolean::from_shares_ref(b));
    a.and_into(b, &mut words(r), Boolean::from_shares_mut(out));
}

#[unsafe(no_mangle)]
pub extern "C" fn calib_mask_and_u32_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u64; 3],
    out: &mut [u32; 3],
) {
    let (a, b) = (Boolean::from_shares_ref(a), Boolean::from_shares_ref(b));
    a.and_into(b, &mut words(r), Boolean::from_shares_mut(out));
}

#[unsafe(no_mangle)]
pub extern "C" fn calib_plain_and_u32(a: &u32, b: &u32, out: &mut u32) {
    *out = *a & *b;
}

// The product in GF(2^128): each share two words, low then high, the shares one after the other.

fn gf<const N: usize>(w: &[u64]) -> Shares<Gf128, N> {
    Shares::from_fn(|s| Gf128(u128::from(w[2 * s]) | (u128::from(w[2 * s + 1]) << 64)))
}

fn gf_out<const N: usize>(z: &Shares<Gf128, N>, out: &mut [u64]) {
    z.for_each_share(|s, v| {
        // the halves of the share, cut on purpose
        out[2 * s] = v.0 as u64;
        out[2 * s + 1] = (v.0 >> 64) as u64;
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn m_gf128_mul_2(a: &[u64; 4], b: &[u64; 4], r: &[u64; 2], out: &mut [u64; 4]) {
    gf_out(&gf::<2>(a).mul(&gf::<2>(b), &mut words(r)), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_gf128_mul_3(a: &[u64; 6], b: &[u64; 6], r: &[u64; 6], out: &mut [u64; 6]) {
    gf_out(&gf::<3>(a).mul(&gf::<3>(b), &mut words(r)), out);
}

// The S-box on 32 bytes and a row of χ: words of side-channel-toolkit's maskings, the shares of a
// word side by side.

#[unsafe(no_mangle)]
pub extern "C" fn m_sbox_2(x: &[[u32; 2]; 8], r: &[u64; 32], out: &mut [[u32; 2]; 8]) {
    aes::sbox_words(x, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_sbox_3(x: &[[u32; 3]; 8], r: &[u64; 96], out: &mut [[u32; 3]; 8]) {
    aes::sbox_words(x, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_chi_2(x: &[[u32; 2]; 5], r: &[u64; 5], out: &mut [[u32; 2]; 5]) {
    keccak::chi_words(x, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_chi_3(x: &[[u32; 3]; 5], r: &[u64; 15], out: &mut [[u32; 3]; 5]) {
    keccak::chi_words(x, &mut words(r), out);
}

// Keccak-f[1600]: the shares one after the other, 25 lanes each.

fn keccak_probe<const N: usize>(s: &[u64], r: &[u64], out: &mut [u64]) {
    let shares: [[u64; 25]; N] = core::array::from_fn(|i| core::array::from_fn(|l| s[25 * i + l]));
    let mut state = keccak::State::<N>::from_shares(&shares);
    state.permute(&mut words(r));
    for (i, share) in state.shares().iter().enumerate() {
        out[25 * i..25 * i + 25].copy_from_slice(share);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn m_keccak_2(s: &[u64; 50], r: &[u64; 1200], out: &mut [u64; 50]) {
    keccak_probe::<2>(s, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_keccak_3(s: &[u64; 75], r: &[u64; 3600], out: &mut [u64; 75]) {
    keccak_probe::<3>(s, r, out);
}

// The one-way functions of FAEST-128 and FAEST-EM-128 with their witnesses: the key's shares one
// after the other, 16 bytes each, the witness's likewise, 120 bytes each with AES and 80 with EM.

/// The witness's shares, then the output's, one after the other: the interpreter passes at most
/// four arguments.
fn owf_out<const N: usize>(
    w: &[alloc::vec::Vec<u8>; N],
    o: &[alloc::vec::Vec<u8>; N],
    out: &mut [u8],
) {
    let mut at = 0;
    for v in w.iter().chain(o) {
        out[at..at + v.len()].copy_from_slice(v);
        at += v.len();
    }
}

extern crate alloc;

#[unsafe(no_mangle)]
pub extern "C" fn m_aes128_2(key: &[u8; 32], x: &[u8; 16], r: &[u64; 640], out: &mut [u8; 272]) {
    let k: [&[u8]; 2] = [&key[..16], &key[16..]];
    let (w, o) = aes::aes(&Layout::AES128, &k, x, &mut words(r));
    owf_out(&w, &o, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_aes128_3(key: &[u8; 48], x: &[u8; 16], r: &[u64; 1920], out: &mut [u8; 408]) {
    let k: [&[u8]; 3] = [&key[..16], &key[16..32], &key[32..]];
    let (w, o) = aes::aes(&Layout::AES128, &k, x, &mut words(r));
    owf_out(&w, &o, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_em128_2(key: &[u8; 32], x: &[u8; 16], r: &[u64; 320], out: &mut [u8; 192]) {
    let k: [&[u8]; 2] = [&key[..16], &key[16..]];
    let (w, o) = aes::em(&EmLayout::EM128, &k, x, &mut words(r));
    owf_out(&w, &o, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_em128_3(key: &[u8; 48], x: &[u8; 16], r: &[u64; 960], out: &mut [u8; 288]) {
    let k: [&[u8]; 3] = [&key[..16], &key[16..32], &key[32..]];
    let (w, o) = aes::em(&EmLayout::EM128, &k, x, &mut words(r));
    owf_out(&w, &o, out);
}
