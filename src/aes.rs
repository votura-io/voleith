//! AES-128 encryption for the PRG ([`crate::prg`]): the AES instructions of AArch64 (`AESE`,
//! `AESMC`) and of x86-64 (AES-NI, and VAES for streams) where the processor has them, and the
//! `aes` crate elsewhere or with `--cfg voleith_portable`.
//!
//! A proof keys a cipher for every node of the seed tree, every leaf commitment and every leaf
//! expansion, and encrypts few blocks under most keys: two for a node, four for a commitment. One
//! key's schedule and rounds form a chain of dependent instructions, which leaves the AES units
//! idle, so the kernels work on several keys at once ([`blocks`], [`Ciphers`]) and on several
//! blocks of one stream at once ([`Ciphers::ctr`]). In [`blocks`] each round key exists only while
//! its round runs, in registers or in the compiler's spills on the stack, which `prove` overwrites
//! after it. The schedules that [`Ciphers`] keeps are wiped when it is dropped.
//!
//! The key schedule follows FIPS 197, section 5.2: `SubWord(RotWord(w))` is the AES S-box applied
//! to the last word of the previous round key, copied into the four columns of a block, on which
//! `ShiftRows` changes nothing, so that one `AESE` (AArch64, with a zero key) or `AESENCLAST`
//! (x86-64, with the round constant as its key) applies it. No instruction here depends on the
//! value of a key or of a block in its timing: the AES instructions and the vector operations
//! around them take constant time, and nothing indexes memory with a secret.

// The AES instructions, their loads and their stores (`core::arch`). The kernels are `#[inline]`:
// a caller compiled with the same instructions (the probes of the assembly checker, or a build
// with them enabled) takes them in whole rather than calling them through the GOT, which the
// checker does not follow, and a caller without them cannot take them in.
#![allow(unsafe_code)]

use side_channel_toolkit::wipe;

pub(crate) mod wide;

/// A 128-bit block.
pub(crate) type Block = [u8; 16];

/// The round constants of AES-128.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The bytes of `RotWord` of the last word in each of the four columns (`TBL`, `PSHUFB`).
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const ROT_WORD: Block = [
    13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
];

/// The eleven round keys of AES-128. Their holders wipe them ([`Ciphers`], [`stream`]).
pub(crate) struct RoundKeys([Block; 11]);

impl RoundKeys {
    const ZERO: Self = Self([[0; 16]; 11]);

    /// Overwrites the keys with zeros (with the feature `zeroize`): eleven stores that the compiler
    /// may not drop, as side-channel-toolkit's `wipe` makes them, here without a call, which in
    /// the probe of the assembly checker would go through the GOT (Linux).
    #[inline]
    fn wipe(&mut self) {
        if wipe::ENABLED {
            for block in &mut self.0 {
                // SAFETY: `block` is valid for writes and aligned for `[u8; 16]`.
                unsafe { core::ptr::write_volatile(block, [0; 16]) };
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// The instructions that encrypt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    /// `AESE` and `AESMC` of AArch64.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Armv8,
    /// AES-NI of x86-64.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    AesNi,
    /// AES-NI of x86-64, with VAES for streams.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vaes,
    /// The `aes` crate.
    Crate,
}

impl Backend {
    /// The backend of this processor: the AES instructions if it has them, else the `aes` crate.
    /// Run-time detection is skipped when the target features are enabled at compile time.
    #[inline]
    pub(crate) fn detect() -> Self {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if armv8::available() {
            return Self::Armv8;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if aesni::available() {
            return if aesni::vaes_available() {
                Self::Vaes
            } else {
                Self::AesNi
            };
        }
        Self::Crate
    }

    /// Its name: `"armv8"`, `"aes-ni"`, `"vaes"` or `"aes crate"`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Self::Armv8 => "armv8",
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::AesNi => "aes-ni",
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Vaes => "vaes",
            Self::Crate => "aes crate",
        }
    }
}

/// `block` with `j` added to its first 32-bit word (little endian, wrapping): the counter block
/// `j` of a stream of the PRG.
#[inline]
pub(crate) fn counter_block(block: &Block, j: u32) -> Block {
    let mut out = *block;
    let word = u32::from_le_bytes([block[0], block[1], block[2], block[3]]).wrapping_add(j);
    out[..4].copy_from_slice(&word.to_le_bytes());
    out
}

/// Copies the first `dst.len()` bytes of `src`, fewer than `N`, in pieces of 16, 8, 4, 2 and 1
/// bytes: a copy whose length is known only at run time would be a call of `memcpy`, which the
/// assembly checker does not follow. The branches are on the length, which is public.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline]
fn copy_short<const N: usize>(dst: &mut [u8], src: &[u8; N]) {
    let len = dst.len();
    let mut at = 0;
    macro_rules! piece {
        ($n:literal) => {
            if len & $n != 0 {
                if let (Some(d), Some(s)) = (dst.get_mut(at..at + $n), src.get(at..at + $n)) {
                    let d: &mut [u8; $n] = d.try_into().expect("a piece");
                    *d = s.try_into().expect("a piece");
                }
                at += $n;
            }
        };
    }
    piece!(16);
    piece!(8);
    piece!(4);
    piece!(2);
    piece!(1);
    let _ = at;
}

/// The blocks `0, …, B - 1` of the stream of each key `keys[n]` from the counter block
/// `bases[n]` ([`counter_block`]): `AES(keys[n], counter_block(bases[n], b))`. The keys are
/// expanded as their rounds run, `N` keys at a time.
#[inline]
pub(crate) fn blocks<const N: usize, const B: usize>(
    backend: Backend,
    keys: &[Block; N],
    bases: &[Block; N],
) -> [[Block; B]; N] {
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions.
        Backend::Armv8 => unsafe { armv8::blocks(keys, bases) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: both are detected only where the processor has AES-NI and SSSE3.
        Backend::AesNi | Backend::Vaes => unsafe { aesni::blocks(keys, bases) },
        Backend::Crate => soft::blocks(keys, bases),
    }
}

/// The stream of `key` from the counter block `block` into `out`, as [`Ciphers::ctr`]: the
/// schedule, the stream and the wiping of the schedule in a row, with no value whose drop would
/// add paths of unwinding (the probe of the assembly checker reads this function).
#[inline]
pub(crate) fn stream(backend: Backend, key: &Block, block: &Block, out: &mut [u8]) {
    let mut rk = [RoundKeys::ZERO];
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions.
        Backend::Armv8 => unsafe {
            armv8::schedule(&[*key], &mut rk);
            armv8::ctr(&rk[0], block, out);
        },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: `Backend::AesNi` is detected only where the processor has AES-NI and SSSE3.
        Backend::AesNi => unsafe {
            aesni::schedule(&[*key], &mut rk);
            aesni::ctr(&rk[0], block, out);
        },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: `Backend::Vaes` is detected only where the processor also has AVX2 and VAES.
        Backend::Vaes => unsafe {
            aesni::schedule(&[*key], &mut rk);
            aesni::ctr_vaes(&rk[0], block, out);
        },
        Backend::Crate => soft::Cipher::new(key).ctr(block, out),
    }
    rk[0].wipe();
}

/// AES-128 under `N` keys, their schedules kept for streams ([`Self::ctr`]), expanded together
/// and replaced in place ([`Self::rekey`]), and wiped when dropped.
pub(crate) enum Ciphers<const N: usize> {
    /// The round keys, for the AES instructions of the backend.
    Native(Backend, [RoundKeys; N]),
    /// The `aes` crate's ciphers.
    Crate([soft::Cipher; N]),
}

impl<const N: usize> Ciphers<N> {
    /// The schedules of `keys` on `backend`.
    pub(crate) fn new(backend: Backend, keys: &[Block; N]) -> Self {
        if backend == Backend::Crate {
            return Self::Crate(keys.each_ref().map(soft::Cipher::new));
        }
        let mut ciphers = Self::Native(backend, [const { RoundKeys::ZERO }; N]);
        ciphers.rekey(keys);
        ciphers
    }

    /// Replaces the schedules with those of `keys`.
    #[inline]
    pub(crate) fn rekey(&mut self, keys: &[Block; N]) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            // SAFETY: the processor has the AES instructions (`Backend::Armv8`).
            Self::Native(Backend::Armv8, rk) => unsafe { armv8::schedule(keys, rk) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AES-NI and SSSE3 (`Backend::AesNi`, `Backend::Vaes`).
            Self::Native(Backend::AesNi | Backend::Vaes, rk) => unsafe {
                aesni::schedule(keys, rk)
            },
            Self::Native(Backend::Crate, _) => unreachable!("no round keys for the aes crate"),
            Self::Crate(ciphers) => {
                for (cipher, key) in ciphers.iter_mut().zip(keys) {
                    *cipher = soft::Cipher::new(key);
                }
            }
        }
    }

    /// The blocks `0, 1, …` of the stream of key `n` from the counter block `block`
    /// ([`counter_block`]) into `out`, the last one cut to fit.
    #[inline]
    pub(crate) fn ctr(&self, n: usize, block: &Block, out: &mut [u8]) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            // SAFETY: the processor has the AES instructions (`Backend::Armv8`).
            Self::Native(Backend::Armv8, rk) => unsafe { armv8::ctr(&rk[n], block, out) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AES-NI and SSSE3 (`Backend::AesNi`).
            Self::Native(Backend::AesNi, rk) => unsafe { aesni::ctr(&rk[n], block, out) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AES-NI, SSSE3, AVX2 and VAES (`Backend::Vaes`).
            Self::Native(Backend::Vaes, rk) => unsafe { aesni::ctr_vaes(&rk[n], block, out) },
            Self::Native(Backend::Crate, _) => unreachable!("no round keys for the aes crate"),
            Self::Crate(ciphers) => ciphers[n].ctr(block, out),
        }
    }
}

impl<const N: usize> Drop for Ciphers<N> {
    fn drop(&mut self) {
        // the `aes` crate's ciphers wipe themselves
        if let Self::Native(_, rk) = self {
            for keys in rk {
                keys.wipe();
            }
        }
    }
}

/// AES-128 with the AES instructions of AArch64. Little-endian only, for the counter's place in a
/// vector.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod armv8 {
    use core::arch::aarch64::{
        uint8x16_t, vaddq_u32, vaeseq_u8, vaesmcq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vextq_u8,
        vld1q_u8, vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vsetq_lane_u32, vst1q_u8,
    };

    use super::{Block, RCON, ROT_WORD, RoundKeys};

    /// Blocks of one stream encrypted together, so that the AES units need not wait for one
    /// block's rounds.
    const LANES: usize = 8;

    /// Whether the processor has the AES instructions, and voleith may use them.
    #[inline]
    pub(super) fn available() -> bool {
        !cfg!(voleith_portable) && (cfg!(target_feature = "aes") || has_aarch64_feature!("aes"))
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn load(b: &Block) -> uint8x16_t {
        // SAFETY: `b` is sixteen bytes.
        unsafe { vld1q_u8(b.as_ptr()) }
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn store(b: &mut Block, v: uint8x16_t) {
        // SAFETY: `b` is sixteen bytes.
        unsafe { vst1q_u8(b.as_mut_ptr(), v) }
    }

    /// The round key after `k`, with the round constant `rcon`: `AESE` on a zero key is
    /// `SubBytes` after `ShiftRows`, and `ShiftRows` leaves four equal columns in place.
    #[target_feature(enable = "aes")]
    #[inline]
    fn next_key(k: uint8x16_t, rot: uint8x16_t, rcon: u8) -> uint8x16_t {
        let zero = vdupq_n_u8(0);
        let t = vaeseq_u8(vqtbl1q_u8(k, rot), zero);
        let t = veorq_u8(t, vreinterpretq_u8_u32(vdupq_n_u32(u32::from(rcon))));
        // each word plus the words before it
        let k = veorq_u8(k, vextq_u8::<12>(zero, k));
        let k = veorq_u8(k, vextq_u8::<8>(zero, k));
        veorq_u8(k, t)
    }

    /// `base` with `j` added to its first 32-bit word.
    #[target_feature(enable = "aes")]
    #[inline]
    fn plus(base: uint8x16_t, j: u32) -> uint8x16_t {
        let j = vsetq_lane_u32::<0>(j, vdupq_n_u32(0));
        vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(base), j))
    }

    /// The schedules of `N` keys into `out`, expanded together.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn schedule<const N: usize>(keys: &[Block; N], out: &mut [RoundKeys; N]) {
        let rot = load(&ROT_WORD);
        let mut k = [vdupq_n_u8(0); N];
        for n in 0..N {
            k[n] = load(&keys[n]);
            store(&mut out[n].0[0], k[n]);
        }
        for (r, &rcon) in RCON.iter().enumerate() {
            for n in 0..N {
                k[n] = next_key(k[n], rot, rcon);
                store(&mut out[n].0[r + 1], k[n]);
            }
        }
    }

    /// [`super::blocks`]: the round keys made as the rounds run.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn blocks<const N: usize, const B: usize>(
        keys: &[Block; N],
        bases: &[Block; N],
    ) -> [[Block; B]; N] {
        let rot = load(&ROT_WORD);
        let mut k = [vdupq_n_u8(0); N];
        let mut s = [[vdupq_n_u8(0); B]; N];
        for n in 0..N {
            k[n] = load(&keys[n]);
            let base = load(&bases[n]);
            for (b, x) in s[n].iter_mut().enumerate() {
                *x = plus(base, b as u32);
            }
        }
        // AESE adds the round key before the S-box: round r adds key r
        for &rcon in &RCON[..9] {
            for n in 0..N {
                for x in &mut s[n] {
                    *x = vaesmcq_u8(vaeseq_u8(*x, k[n]));
                }
                k[n] = next_key(k[n], rot, rcon);
            }
        }
        let mut out = [[[0u8; 16]; B]; N];
        for n in 0..N {
            let last = next_key(k[n], rot, RCON[9]);
            for (o, x) in out[n].iter_mut().zip(&s[n]) {
                store(o, veorq_u8(vaeseq_u8(*x, k[n]), last));
            }
        }
        out
    }

    /// AES-128 of each block in `s`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn encrypt<const N: usize>(k: &[uint8x16_t; 11], s: &mut [uint8x16_t; N]) {
        for &key in &k[..9] {
            for x in s.iter_mut() {
                *x = vaesmcq_u8(vaeseq_u8(*x, key));
            }
        }
        for x in s.iter_mut() {
            *x = veorq_u8(vaeseq_u8(*x, k[9]), k[10]);
        }
    }

    /// [`super::Ciphers::ctr`].
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn ctr(rk: &RoundKeys, block: &Block, out: &mut [u8]) {
        let mut k = [vdupq_n_u8(0); 11];
        for (key, bytes) in k.iter_mut().zip(&rk.0) {
            *key = load(bytes);
        }
        let base = load(block);
        let step = |j: u32| {
            let mut s = [vdupq_n_u8(0); LANES];
            for (l, x) in s.iter_mut().enumerate() {
                *x = plus(base, j.wrapping_add(l as u32));
            }
            encrypt(&k, &mut s);
            s
        };
        let mut j = 0u32;
        let (chunks, rest) = out.as_chunks_mut::<{ 16 * LANES }>();
        for chunk in chunks.iter_mut() {
            for (o, x) in chunk.as_chunks_mut::<16>().0.iter_mut().zip(step(j)) {
                store(o, x);
            }
            j = j.wrapping_add(LANES as u32);
        }
        if !rest.is_empty() {
            // the last blocks together, at most `LANES - 1` whole ones and a partial one
            let mut s = step(j).into_iter();
            let (whole, partial) = rest.as_chunks_mut::<16>();
            for (o, x) in whole.iter_mut().zip(&mut s) {
                store(o, x);
            }
            if let Some(x) = s.next() {
                let mut last = [0u8; 16];
                store(&mut last, x);
                super::copy_short(partial, &last);
            }
        }
    }
}

/// AES-128 with AES-NI of x86-64, and VAES for streams.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod aesni {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_add_epi32, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128,
        _mm_set_epi32, _mm_set1_epi32, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_si128,
        _mm_storeu_si128, _mm_xor_si128, _mm256_add_epi32, _mm256_aesenc_epi128,
        _mm256_aesenclast_epi128, _mm256_broadcastsi128_si256, _mm256_setr_epi32,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    use super::{Block, RCON, ROT_WORD, RoundKeys};

    /// Blocks of one stream encrypted together: eight registers, of one block (AES-NI) or two
    /// (VAES).
    const LANES: usize = 8;

    /// `rk` again, through an empty block of assembly that the compiler cannot see through, so
    /// that it reads the round keys again in each step of a stream ([`ctr`]). It emits no
    /// instruction. `core::hint::black_box` would do the same through a slot of the stack, which
    /// the assembly checker would then take for secret, and the pointer with it.
    #[inline(always)]
    // the pointer only passes through the block, which reads and writes nothing
    #[allow(clippy::pointers_in_nomem_asm_block)]
    fn opaque(rk: &RoundKeys) -> &RoundKeys {
        let mut ptr: *const RoundKeys = rk;
        // SAFETY: the block is empty: it reads and writes no memory and leaves `ptr` as it was.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) ptr, options(nomem, nostack, preserves_flags))
        };
        // SAFETY: `ptr` is `rk`, valid for the same lifetime.
        unsafe { &*ptr }
    }

    /// Whether the processor has AES-NI and SSSE3, and voleith may use them.
    #[inline]
    pub(super) fn available() -> bool {
        !cfg!(voleith_portable)
            && (cfg!(all(target_feature = "aes", target_feature = "ssse3"))
                || (has_x86_feature!("aes") && has_x86_feature!("ssse3")))
    }

    /// Whether the processor also has AVX2 and VAES.
    #[inline]
    pub(super) fn vaes_available() -> bool {
        cfg!(all(target_feature = "vaes", target_feature = "avx2"))
            || (has_x86_feature!("vaes") && has_x86_feature!("avx2"))
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn load(b: &Block) -> __m128i {
        // SAFETY: `b` is sixteen bytes, and the load takes any alignment.
        unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn store(b: &mut Block, v: __m128i) {
        // SAFETY: `b` is sixteen bytes, and the store takes any alignment.
        unsafe { _mm_storeu_si128(b.as_mut_ptr().cast(), v) }
    }

    /// The round key after `k`, with the round constant `rcon` in each word: `AESENCLAST` is
    /// `SubBytes` after `ShiftRows`, then the addition of its key, and `ShiftRows` leaves four
    /// equal columns in place.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn next_key(k: __m128i, rot: __m128i, rcon: __m128i) -> __m128i {
        let t = _mm_aesenclast_si128(_mm_shuffle_epi8(k, rot), rcon);
        // each word plus the words before it
        let k = _mm_xor_si128(k, _mm_slli_si128::<4>(k));
        let k = _mm_xor_si128(k, _mm_slli_si128::<8>(k));
        _mm_xor_si128(k, t)
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn rcon(r: usize) -> __m128i {
        _mm_set1_epi32(i32::from(RCON[r]))
    }

    /// `base` with `j` added to its first 32-bit word.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn plus(base: __m128i, j: u32) -> __m128i {
        _mm_add_epi32(base, _mm_set_epi32(0, 0, 0, j as i32))
    }

    /// The schedules of `N` keys into `out`, expanded together.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn schedule<const N: usize>(keys: &[Block; N], out: &mut [RoundKeys; N]) {
        let rot = load(&ROT_WORD);
        let mut k = [_mm_setzero_si128(); N];
        for n in 0..N {
            k[n] = load(&keys[n]);
            store(&mut out[n].0[0], k[n]);
        }
        for r in 0..10 {
            let c = rcon(r);
            for n in 0..N {
                k[n] = next_key(k[n], rot, c);
                store(&mut out[n].0[r + 1], k[n]);
            }
        }
    }

    /// [`super::blocks`]: the round keys made as the rounds run.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn blocks<const N: usize, const B: usize>(
        keys: &[Block; N],
        bases: &[Block; N],
    ) -> [[Block; B]; N] {
        let rot = load(&ROT_WORD);
        let mut k = [_mm_setzero_si128(); N];
        let mut s = [[_mm_setzero_si128(); B]; N];
        for n in 0..N {
            k[n] = load(&keys[n]);
            let base = load(&bases[n]);
            for (b, x) in s[n].iter_mut().enumerate() {
                *x = _mm_xor_si128(plus(base, b as u32), k[n]);
            }
        }
        for r in 0..9 {
            let c = rcon(r);
            for n in 0..N {
                k[n] = next_key(k[n], rot, c);
                for x in &mut s[n] {
                    *x = _mm_aesenc_si128(*x, k[n]);
                }
            }
        }
        let c = rcon(9);
        let mut out = [[[0u8; 16]; B]; N];
        for n in 0..N {
            let last = next_key(k[n], rot, c);
            for (o, x) in out[n].iter_mut().zip(&s[n]) {
                store(o, _mm_aesenclast_si128(*x, last));
            }
        }
        out
    }

    /// [`super::Ciphers::ctr`]. Each step reads the round keys from memory and applies each to
    /// all eight blocks before the next ([`opaque`]): with all eleven keys in registers, the
    /// compiler would have room for one block at a time and run the blocks one after the other,
    /// which leaves the AES units waiting (330 against 450 ns for 2857 bytes on the EPYC).
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn ctr(rk: &RoundKeys, block: &Block, out: &mut [u8]) {
        let base = load(block);
        let step = |j: u32| {
            let mut s = [base; LANES];
            for (l, x) in s.iter_mut().enumerate() {
                *x = plus(base, j.wrapping_add(l as u32));
            }
            let rk = opaque(rk);
            let k = load(&rk.0[0]);
            for x in s.iter_mut() {
                *x = _mm_xor_si128(*x, k);
            }
            for bytes in &rk.0[1..10] {
                let k = load(bytes);
                for x in s.iter_mut() {
                    *x = _mm_aesenc_si128(*x, k);
                }
            }
            let k = load(&rk.0[10]);
            for x in s.iter_mut() {
                *x = _mm_aesenclast_si128(*x, k);
            }
            s
        };
        let mut j = 0u32;
        let (chunks, rest) = out.as_chunks_mut::<{ 16 * LANES }>();
        for chunk in chunks.iter_mut() {
            for (o, x) in chunk.as_chunks_mut::<16>().0.iter_mut().zip(step(j)) {
                store(o, x);
            }
            j = j.wrapping_add(LANES as u32);
        }
        if !rest.is_empty() {
            // the last blocks together, at most `LANES - 1` whole ones and a partial one
            let mut s = step(j).into_iter();
            let (whole, partial) = rest.as_chunks_mut::<16>();
            for (o, x) in whole.iter_mut().zip(&mut s) {
                store(o, x);
            }
            if let Some(x) = s.next() {
                let mut last = [0u8; 16];
                store(&mut last, x);
                super::copy_short(partial, &last);
            }
        }
    }

    /// [`super::Ciphers::ctr`] with VAES: two blocks a register, sixteen in flight, the round keys
    /// read as in [`ctr`].
    #[target_feature(enable = "aes,ssse3,avx2,vaes")]
    #[inline]
    pub(super) fn ctr_vaes(rk: &RoundKeys, block: &Block, out: &mut [u8]) {
        // blocks j and j + 1 in the two halves
        let base = _mm256_add_epi32(
            _mm256_broadcastsi128_si256(load(block)),
            _mm256_setr_epi32(0, 0, 0, 0, 1, 0, 0, 0),
        );
        let step = |j: u32| {
            let mut s = [base; LANES];
            for (l, x) in s.iter_mut().enumerate() {
                let c = j.wrapping_add(2 * l as u32) as i32;
                *x = _mm256_add_epi32(base, _mm256_setr_epi32(c, 0, 0, 0, c, 0, 0, 0));
            }
            let rk = opaque(rk);
            let k = _mm256_broadcastsi128_si256(load(&rk.0[0]));
            for x in s.iter_mut() {
                *x = _mm256_xor_si256(*x, k);
            }
            for bytes in &rk.0[1..10] {
                let k = _mm256_broadcastsi128_si256(load(bytes));
                for x in s.iter_mut() {
                    *x = _mm256_aesenc_epi128(*x, k);
                }
            }
            let k = _mm256_broadcastsi128_si256(load(&rk.0[10]));
            for x in s.iter_mut() {
                *x = _mm256_aesenclast_epi128(*x, k);
            }
            s
        };
        let store2 = |o: &mut [u8; 32], x: __m256i| {
            // SAFETY: `o` is 32 bytes, and the store takes any alignment.
            unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), x) }
        };
        let mut j = 0u32;
        let (chunks, rest) = out.as_chunks_mut::<{ 32 * LANES }>();
        for chunk in chunks.iter_mut() {
            for (o, x) in chunk.as_chunks_mut::<32>().0.iter_mut().zip(step(j)) {
                store2(o, x);
            }
            j = j.wrapping_add(2 * LANES as u32);
        }
        if !rest.is_empty() {
            // the last pairs of blocks together, and the bytes of a last pair cut to fit
            let mut s = step(j).into_iter();
            let (whole, partial) = rest.as_chunks_mut::<32>();
            for (o, x) in whole.iter_mut().zip(&mut s) {
                store2(o, x);
            }
            if let Some(x) = s.next() {
                let mut last = [0u8; 32];
                store2(&mut last, x);
                super::copy_short(partial, &last);
            }
        }
    }
}

/// AES-128 from the `aes` crate: its software AES (fixsliced, without tables) or its own use of
/// the AES instructions.
mod soft {
    use aes::{
        Aes128Enc,
        cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16},
    };

    use super::{Block, counter_block};

    /// The crate's cipher, with its schedule, which the crate wipes when it is dropped (its
    /// feature `zeroize`, which voleith's turns on).
    pub(crate) struct Cipher(Aes128Enc);

    impl Cipher {
        pub(super) fn new(key: &Block) -> Self {
            Self(Aes128Enc::new(&Array::from(*key)))
        }

        /// [`super::Ciphers::ctr`], in batches of blocks that the crate pipelines.
        pub(super) fn ctr(&self, block: &Block, out: &mut [u8]) {
            let mut j = 0u32;
            let (whole, tail) = Array::<u8, U16>::slice_as_chunks_mut(out);
            for chunk in whole.chunks_mut(64) {
                for b in chunk.iter_mut() {
                    *b = Array::from(counter_block(block, j));
                    j = j.wrapping_add(1);
                }
                self.0.encrypt_blocks(chunk);
            }
            if !tail.is_empty() {
                let mut b = Array::from(counter_block(block, j));
                self.0.encrypt_block(&mut b);
                tail.copy_from_slice(&b[..tail.len()]);
            }
        }
    }

    /// [`super::blocks`].
    pub(super) fn blocks<const N: usize, const B: usize>(
        keys: &[Block; N],
        bases: &[Block; N],
    ) -> [[Block; B]; N] {
        let mut out = [[[0u8; 16]; B]; N];
        for ((o, key), base) in out.iter_mut().zip(keys).zip(bases) {
            let cipher = Aes128Enc::new(&Array::from(*key));
            let mut blocks: [Array<u8, U16>; B] =
                core::array::from_fn(|b| Array::from(counter_block(base, b as u32)));
            cipher.encrypt_blocks(&mut blocks);
            for (o, b) in o.iter_mut().zip(blocks) {
                *o = b.into();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use aes::{
        Aes128Enc,
        cipher::{Array, BlockCipherEncrypt, KeyInit},
    };
    use alloc::{vec, vec::Vec};

    use super::*;

    /// Every backend this processor has, the `aes` crate last.
    fn backends() -> Vec<Backend> {
        let mut all = vec![Backend::detect()];
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if all[0] == Backend::Vaes {
            all.push(Backend::AesNi);
        }
        if all[0] != Backend::Crate {
            all.push(Backend::Crate);
        }
        all
    }

    fn aes(key: &Block, block: &Block) -> Block {
        let mut b = Array::from(*block);
        Aes128Enc::new(&Array::from(*key)).encrypt_block(&mut b);
        b.into()
    }

    fn key(i: usize) -> Block {
        core::array::from_fn(|b| (31 * i + 7 * b + 1) as u8)
    }

    /// FIPS 197, appendix C.1: AES-128 of `00112233…` under `00010203…`.
    #[test]
    fn fips_197_known_answer() {
        let k: Block = core::array::from_fn(|i| i as u8);
        let p: Block = core::array::from_fn(|i| (17 * i) as u8);
        let c = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        for backend in backends() {
            let mut out = [0u8; 16];
            Ciphers::new(backend, &[k]).ctr(0, &p, &mut out);
            assert_eq!(out, c, "{}", backend.name());
            let [[b]] = blocks::<1, 1>(backend, &[k], &[p]);
            assert_eq!(b, c, "{}", backend.name());
        }
    }

    #[test]
    fn blocks_match_the_aes_crate() {
        for backend in backends() {
            let keys: [Block; 8] = core::array::from_fn(key);
            let bases: [Block; 8] = core::array::from_fn(|i| key(100 + i));
            let out = blocks::<8, 4>(backend, &keys, &bases);
            for (n, (blocks, (key, base))) in out.iter().zip(keys.iter().zip(&bases)).enumerate() {
                for (b, block) in blocks.iter().enumerate() {
                    let expected = aes(key, &counter_block(base, b as u32));
                    assert_eq!(*block, expected, "{} key {n} block {b}", backend.name());
                }
            }
            let out = blocks::<3, 2>(backend, &[keys[0], keys[1], keys[2]], &[bases[5]; 3]);
            for n in 0..3 {
                assert_eq!(out[n][1], aes(&keys[n], &counter_block(&bases[5], 1)));
            }
        }
    }

    /// Streams of every length up to 40 blocks and more, the counter wrapping in its first word,
    /// after a rekeying.
    #[test]
    fn streams_match_the_aes_crate() {
        let mut base = key(9);
        base[..4].copy_from_slice(&(u32::MAX - 5).to_le_bytes());
        for backend in backends() {
            let mut ciphers = Ciphers::<5>::new(backend, &[[0; 16]; 5]);
            ciphers.rekey(&core::array::from_fn(key));
            for n in 0..5 {
                for len in (0..=40 * 16).chain([1000, 2857, 4099]) {
                    let mut out = vec![0u8; len];
                    ciphers.ctr(n, &base, &mut out);
                    let expected: Vec<u8> = (0..len.div_ceil(16) as u32)
                        .flat_map(|j| aes(&key(n), &counter_block(&base, j)))
                        .take(len)
                        .collect();
                    assert_eq!(out, expected, "{} key {n} length {len}", backend.name());
                }
            }
        }
    }
}
