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
    loop {
        core::hint::spin_loop();
    }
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
    loop {
        core::hint::spin_loop();
    }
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

// The pieces of the masked signing at FAEST-128f's parameters (voleith::masked::probes): the
// masked AES in counter mode, the check of a node's children, a leaf's commitment and its
// expansion into the small VOLE, the product of vectors that QuickSilver runs, H5 of a gate label
// and the refresh of a key's shares. Their shares one after the other, which the library splits
// and joins one share per call.

use voleith::masked::probes;

fn ctr<const N: usize>(key: &[u8], first: &[u8; 16], r: &[u64], out: &mut [u8]) {
    let mut rng = words(r);
    let k: [&[u8]; N] = core::array::from_fn(|s| &key[16 * s..16 * s + 16]);
    let c = aes::Ctr::<N>::new(&k, &mut rng);
    if let Ok(stream) = c.stream(first, 32, &mut rng) {
        for (s, v) in stream.iter().enumerate() {
            out[32 * s..32 * s + 32].copy_from_slice(v);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn m_ctr128_2(key: &[u8; 32], first: &[u8; 16], r: &[u64; 700], out: &mut [u8; 64]) {
    ctr::<2>(key, first, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_ctr128_3(
    key: &[u8; 48],
    first: &[u8; 16],
    r: &[u64; 2100],
    out: &mut [u8; 96],
) {
    ctr::<3>(key, first, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_check_2(stream: &[u8; 64], r: &[u64; 16], out: &mut [u8; 1]) {
    out[0] = u8::from(probes::check_distinct::<2>(stream, &mut words(r)));
}

#[unsafe(no_mangle)]
pub extern "C" fn m_check_3(stream: &[u8; 96], r: &[u64; 48], out: &mut [u8; 1]) {
    out[0] = u8::from(probes::check_distinct::<3>(stream, &mut words(r)));
}

#[unsafe(no_mangle)]
pub extern "C" fn m_leaf128_2(key: &[u8; 32], iv: &[u8; 16], r: &[u64; 1000], out: &mut [u8; 128]) {
    let _ = probes::leaf128::<2>(key, iv, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_leaf128_3(key: &[u8; 48], iv: &[u8; 16], r: &[u64; 3000], out: &mut [u8; 192]) {
    let _ = probes::leaf128::<3>(key, iv, &mut words(r), out);
}

/// The bytes of each leaf's expansion in the probe: $`u_0`$ and the 8 rows of instance 0, 32 bytes
/// each.
const LHAT: usize = 32;

fn expand<const N: usize>(seed: &[u8], public: &[u8; 17], r: &[u64], out: &mut [u8]) {
    let iv: &[u8; 16] = public[..16].try_into().expect("16 bytes");
    let j = usize::from(public[16]);
    let _ = probes::expand128::<N>(seed, iv, j, LHAT, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_expand_2(
    seed: &[u8; 32],
    public: &[u8; 17],
    r: &[u64; 700],
    out: &mut [u8; 576],
) {
    expand::<2>(seed, public, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_expand_3(
    seed: &[u8; 48],
    public: &[u8; 17],
    r: &[u64; 2100],
    out: &mut [u8; 864],
) {
    expand::<3>(seed, public, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_vecmul_2(a: &[u64; 8], b: &[u64; 8], r: &[u64; 16], out: &mut [u64; 8]) {
    probes::vector_mul::<2>(a, b, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_vecmul_3(a: &[u64; 12], b: &[u64; 12], r: &[u64; 48], out: &mut [u64; 12]) {
    probes::vector_mul::<3>(a, b, &mut words(r), out);
}

fn h5<const N: usize>(label: &[u8], public: &[u8; 20], r: &[u64], out: &mut [u64; N]) {
    let iv: &[u8; 16] = public[..16].try_into().expect("16 bytes");
    let e = u32::from_le_bytes(public[16..20].try_into().expect("4 bytes"));
    probes::h5_128::<N>(label, iv, e, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_h5_2(label: &[u8; 32], public: &[u8; 20], r: &[u64; 1300], out: &mut [u64; 2]) {
    h5::<2>(label, public, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_h5_3(label: &[u8; 48], public: &[u8; 20], r: &[u64; 3900], out: &mut [u64; 3]) {
    h5::<3>(label, public, r, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_refresh_2(key: &[u8; 32], r: &[u64; 4], out: &mut [u8; 32]) {
    probes::refresh::<2>(key, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_refresh_3(key: &[u8; 48], r: &[u64; 8], out: &mut [u8; 48]) {
    probes::refresh::<3>(key, &mut words(r), out);
}

// More of the masked signing: QuickSilver's S-box constraints on one byte, H3 of the key, the
// VOLE check's hashes, the gate labels of the build with `low-memory` and its transposition of the
// rows into tags. The last three are the plain code run one share per call.

#[unsafe(no_mangle)]
pub extern "C" fn m_qsbox_2(w: &[u8; 8], tags: &[u8; 256], r: &[u64; 100], out: &mut [u8; 64]) {
    probes::sbox_constraints::<2>(w, tags, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_qsbox_3(w: &[u8; 12], tags: &[u8; 384], r: &[u64; 300], out: &mut [u8; 96]) {
    probes::sbox_constraints::<3>(w, tags, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_h3_2(key: &[u8; 32], public: &[u8; 48], r: &[u64; 1300], out: &mut [u8; 32]) {
    probes::h3_128::<2>(key, public, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_h3_3(key: &[u8; 48], public: &[u8; 48], r: &[u64; 3900], out: &mut [u8; 48]) {
    probes::h3_128::<3>(key, public, &mut words(r), out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_volecheck_2(secret: &[u8; 1156], chall1: &[u8; 136], out: &mut [u8; 256]) {
    probes::vole_check_128::<2>(secret, chall1, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_volecheck_3(secret: &[u8; 1734], chall1: &[u8; 136], out: &mut [u8; 384]) {
    probes::vole_check_128::<3>(secret, chall1, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_gatelabel_2(rows: &[u8; 4096], out: &mut [u8; 128]) {
    probes::gate_labels_128::<2>(rows, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_gatelabel_3(rows: &[u8; 6144], out: &mut [u8; 192]) {
    probes::gate_labels_128::<3>(rows, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_transpose_2(rows: &[u8; 10240], out: &mut [u8; 10240]) {
    probes::transpose_128::<2>(rows, out);
}

#[unsafe(no_mangle)]
pub extern "C" fn m_transpose_3(rows: &[u8; 15360], out: &mut [u8; 15360]) {
    probes::transpose_128::<3>(rows, out);
}
