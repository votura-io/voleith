//! AES-192 and AES-256, for the PRG of the levels $`\lambda = 192`$ and $`256`$: FAEST's PRG is
//! AES-λ in counter mode under a λ-bit key. AES-128 keeps the kernels of the parent module.
//!
//! The schedules are made in vector registers, several keys in step: AES-256's round keys two at
//! a time (each word plus the words before it, with `SubWord` of the last word of the round key
//! before, rotated and with the round constant for the even ones), AES-192's six words at a time,
//! as a block of four and a block of two whose halves make up the round keys. `SubWord` runs on a
//! block of four copies of a word, on which `ShiftRows` changes nothing (`AESE` with a zero key on
//! AArch64, `AESENCLAST` on x86-64), as in AES-128's schedule. The rounds run over the round keys,
//! the blocks of two keys at once (the nodes and leaves of the tree) or eight blocks of one stream.
//! The `aes` crate elsewhere. No instruction depends on a key or a block in its timing, nothing
//! indexes memory with a secret, and the kernels call no function and reach no panic, so that the
//! assembly checker reads them whole (`examples/asmcheck_probes.rs`). The holders of round keys
//! wipe them (with the feature `zeroize`), without a call: [`WideCiphers`], [`blocks`] and
//! [`stream`], which drop theirs before they return.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16};
use side_channel_toolkit::wipe;

use super::{Backend, Block, counter_block};

/// The round keys of AES-192 (the first 13) or AES-256 (all 15).
pub(crate) struct WideRoundKeys([Block; 15]);

impl WideRoundKeys {
    const ZERO: Self = Self([[0; 16]; 15]);

    /// Overwrites the keys with zeros (with the feature `zeroize`): stores that the compiler may
    /// not drop, without a call, as AES-128's.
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

/// A key of AES-192 or AES-256.
pub(crate) trait WideKey: Copy + Send + Sync + 'static {
    /// The rounds, $`N_r`$: 12 for AES-192, 14 for AES-256.
    #[cfg_attr(
        not(any(
            all(target_arch = "aarch64", target_endian = "little"),
            all(target_arch = "x86_64", target_feature = "sse2")
        )),
        allow(dead_code, reason = "only the backends of the instructions use it")
    )]
    const NR: usize;
    /// The `aes` crate's cipher for this key size, which wipes its schedule when dropped.
    type Soft: BlockCipherEncrypt<BlockSize = U16> + Send + Sync;
    /// The `aes` crate's cipher under this key.
    fn soft(&self) -> Self::Soft;
    /// The key as two blocks: its first 16 bytes, then the others, zero padded.
    #[cfg_attr(
        not(any(
            all(target_arch = "aarch64", target_endian = "little"),
            all(target_arch = "x86_64", target_feature = "sse2")
        )),
        allow(dead_code, reason = "only the backends of the instructions use it")
    )]
    fn halves(&self) -> [Block; 2];
}

impl WideKey for [u8; 24] {
    const NR: usize = 12;
    type Soft = aes::Aes192Enc;
    fn soft(&self) -> Self::Soft {
        aes::Aes192Enc::new(&Array::from(*self))
    }
    #[inline(always)]
    fn halves(&self) -> [Block; 2] {
        let (first, last) = self.split_at(16);
        let mut out = [[0u8; 16]; 2];
        out[0].copy_from_slice(first);
        out[1][..8].copy_from_slice(last);
        out
    }
}

impl WideKey for [u8; 32] {
    const NR: usize = 14;
    type Soft = aes::Aes256Enc;
    fn soft(&self) -> Self::Soft {
        aes::Aes256Enc::new(&Array::from(*self))
    }
    #[inline(always)]
    fn halves(&self) -> [Block; 2] {
        let (first, last) = self.split_at(16);
        let mut out = [[0u8; 16]; 2];
        out[0].copy_from_slice(first);
        out[1].copy_from_slice(last);
        out
    }
}

/// The schedules of `keys` into `out` on `backend`, not the `aes` crate's.
#[inline]
fn schedules<K: WideKey, const N: usize>(
    backend: Backend,
    keys: &[K; N],
    out: &mut [WideRoundKeys; N],
) {
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions.
        Backend::Armv8 => unsafe { armv8::schedules(keys, out) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: both are detected only where the processor has AES-NI and SSSE3.
        Backend::AesNi | Backend::Vaes => unsafe { aesni::schedules(keys, out) },
        // the `aes` crate makes its own schedules
        Backend::Crate => {
            let _ = (keys, out);
        }
    }
}

/// The bytes of `RotWord` of the last word, in each of the four columns (`TBL`, `PSHUFB`).
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const ROT_W3: Block = [
    13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
];

/// The bytes of the last word, in each of the four columns.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const SPLAT_W3: Block = [
    12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15,
];

/// The bytes of `RotWord` of the second word, the last of a block of two, in each column.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const ROT_W1: Block = [5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4];

/// The counter blocks `j, j + 1, …` of the stream from `block`, encrypted into `out` in batches,
/// the last block cut to fit: the `aes` crate's.
fn ctr_soft<C: BlockCipherEncrypt<BlockSize = U16>>(c: &C, block: &Block, out: &mut [u8]) {
    const BATCH: usize = 8;
    let mut j = 0u32;
    let mut batch = [[0u8; 16]; BATCH];
    for chunk in out.chunks_mut(16 * BATCH) {
        let n = chunk.len().div_ceil(16);
        for b in &mut batch[..n] {
            *b = counter_block(block, j);
            j = j.wrapping_add(1);
        }
        encrypt_soft(c, &mut batch[..n]);
        for (o, b) in chunk.chunks_mut(16).zip(&batch) {
            o.copy_from_slice(&b[..o.len()]);
        }
    }
    if wipe::ENABLED {
        wipe::wipe(batch.as_flattened_mut());
    }
}

/// Encrypts `blocks` in place with the `aes` crate's cipher `c`.
fn encrypt_soft<C: BlockCipherEncrypt<BlockSize = U16>>(c: &C, blocks: &mut [Block]) {
    for b in blocks {
        let mut a = Array::from(*b);
        c.encrypt_block(&mut a);
        *b = a.into();
    }
}

/// The blocks `0, …, B - 1` of the stream of each key `keys[n]` from the counter block
/// `bases[n]`, as the parent module's `blocks` for AES-128: the blocks of two keys at a time,
/// their round keys made in registers. The output is written in place, each block once: an array
/// of a kilobyte made zero first would be a call of `bzero`, which the assembly checker does not
/// follow.
#[inline]
pub(crate) fn blocks<K: WideKey, const N: usize, const B: usize>(
    backend: Backend,
    keys: &[K; N],
    bases: &[Block; N],
) -> [[Block; B]; N] {
    let mut out = core::mem::MaybeUninit::<[[Block; B]; N]>::uninit();
    let first: *mut Block = out.as_mut_ptr().cast();
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions,
        // and `first` points to the `N B` blocks of `out`.
        Backend::Armv8 => unsafe { armv8::blocks::<K, N, B>(keys, bases, first) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: both are detected only where the processor has AES-NI and SSSE3, and `first`
        // points to the `N B` blocks of `out`.
        Backend::AesNi | Backend::Vaes => unsafe { aesni::blocks::<K, N, B>(keys, bases, first) },
        _ => {
            // for the backends of the instructions only
            let _ = first;
            let mut soft = [[[0u8; 16]; B]; N];
            for ((o, key), base) in soft.iter_mut().zip(keys).zip(bases) {
                for (b, x) in o.iter_mut().enumerate() {
                    *x = counter_block(base, b as u32);
                }
                encrypt_soft(&key.soft(), o);
            }
            out.write(soft);
        }
    }
    // SAFETY: each backend writes every block of `out`
    unsafe { out.assume_init() }
}

/// The stream of `key` from the counter block `block` into `out`, as the parent module's
/// `stream`: the schedule, the stream and the wiping of the schedule in a row, with no value whose
/// drop would add paths of unwinding (the probes of the assembly checker read this function).
#[inline]
pub(crate) fn stream<K: WideKey>(backend: Backend, key: &K, block: &Block, out: &mut [u8]) {
    let mut rk = [WideRoundKeys::ZERO];
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions.
        Backend::Armv8 => unsafe {
            armv8::schedules(core::array::from_ref(key), &mut rk);
            armv8::ctr::<K>(&rk[0], block, out);
        },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: both are detected only where the processor has AES-NI and SSSE3.
        Backend::AesNi | Backend::Vaes => unsafe {
            aesni::schedules(core::array::from_ref(key), &mut rk);
            aesni::ctr::<K>(&rk[0], block, out);
        },
        _ => ctr_soft(&key.soft(), block, out),
    }
    rk[0].wipe();
}

/// AES-192 or AES-256 under `N` keys, their schedules kept for streams ([`Self::ctr`]) and
/// replaced in place ([`Self::rekey`]), wiped when dropped: the parent module's `Ciphers`.
pub(crate) enum WideCiphers<K: WideKey, const N: usize> {
    /// The round keys, for the AES instructions of the backend.
    Native(Backend, [WideRoundKeys; N]),
    /// The `aes` crate's ciphers, which wipe their schedules when dropped.
    Crate([K::Soft; N]),
}

impl<K: WideKey, const N: usize> WideCiphers<K, N> {
    /// The schedules of `keys` on `backend`.
    pub(crate) fn new(backend: Backend, keys: &[K; N]) -> Self {
        if backend == Backend::Crate {
            return Self::Crate(keys.each_ref().map(WideKey::soft));
        }
        let mut ciphers = Self::Native(backend, [const { WideRoundKeys::ZERO }; N]);
        ciphers.rekey(keys);
        ciphers
    }

    /// Replaces the schedules with those of `keys`.
    #[inline]
    pub(crate) fn rekey(&mut self, keys: &[K; N]) {
        match self {
            Self::Native(backend, rk) => schedules(*backend, keys, rk),
            Self::Crate(ciphers) => *ciphers = keys.each_ref().map(WideKey::soft),
        }
    }

    /// The blocks `0, 1, …` of the stream of key `n` from the counter block `block` into `out`,
    /// the last one cut to fit.
    #[inline]
    pub(crate) fn ctr(&self, n: usize, block: &Block, out: &mut [u8]) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            // SAFETY: the processor has the AES instructions (`Backend::Armv8`).
            Self::Native(Backend::Armv8, rk) => unsafe { armv8::ctr::<K>(&rk[n], block, out) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AES-NI and SSSE3 (`Backend::AesNi`, `Backend::Vaes`).
            Self::Native(Backend::AesNi | Backend::Vaes, rk) => unsafe {
                aesni::ctr::<K>(&rk[n], block, out)
            },
            Self::Native(..) => unreachable!("no round keys for the aes crate"),
            Self::Crate(ciphers) => ctr_soft(&ciphers[n], block, out),
        }
    }
}

impl<K: WideKey, const N: usize> Drop for WideCiphers<K, N> {
    fn drop(&mut self) {
        // the `aes` crate's ciphers wipe themselves
        if let Self::Native(_, rk) = self {
            for keys in rk {
                keys.wipe();
            }
        }
    }
}

/// The AES instructions of AArch64.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod armv8 {
    use core::arch::aarch64::{
        uint8x16_t, vaddq_u32, vaeseq_u8, vaesmcq_u8, vcombine_u64, vdupq_n_u8, vdupq_n_u32,
        veorq_u8, vextq_u8, vget_high_u64, vget_low_u64, vld1q_u8, vqtbl1q_u8,
        vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u32_u8, vreinterpretq_u64_u8,
        vsetq_lane_u32, vst1q_u8,
    };

    use super::{Block, ROT_W1, ROT_W3, SPLAT_W3, WideKey, WideRoundKeys};
    use crate::aes::RCON;

    /// Blocks of one stream encrypted together, so that the AES units need not wait for one
    /// block's rounds.
    const LANES: usize = 8;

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

    /// Each word of `k` plus the words before it.
    #[target_feature(enable = "aes")]
    #[inline]
    fn prefix(k: uint8x16_t) -> uint8x16_t {
        let zero = vdupq_n_u8(0);
        let k = veorq_u8(k, vextq_u8::<12>(zero, k));
        veorq_u8(k, vextq_u8::<8>(zero, k))
    }

    /// `SubWord` of the word of `k` that `pick` selects (rotated or not), in every word, plus the
    /// round constant `rcon`: `AESE` on a zero key is `SubBytes` after `ShiftRows`, and
    /// `ShiftRows` leaves four equal columns in place.
    #[target_feature(enable = "aes")]
    #[inline]
    fn sub_word(k: uint8x16_t, pick: uint8x16_t, rcon: u8) -> uint8x16_t {
        let t = vaeseq_u8(vqtbl1q_u8(k, pick), vdupq_n_u8(0));
        veorq_u8(t, vreinterpretq_u8_u32(vdupq_n_u32(u32::from(rcon))))
    }

    /// The low half of `a`, then the low half of `b`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn low_low(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t {
        vreinterpretq_u8_u64(vcombine_u64(
            vget_low_u64(vreinterpretq_u64_u8(a)),
            vget_low_u64(vreinterpretq_u64_u8(b)),
        ))
    }

    /// The high half of `a`, then the low half of `b`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn high_low(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t {
        vreinterpretq_u8_u64(vcombine_u64(
            vget_high_u64(vreinterpretq_u64_u8(a)),
            vget_low_u64(vreinterpretq_u64_u8(b)),
        ))
    }

    /// The round keys of AES-192 of the key whose halves are `a` (its first four words) and `b`
    /// (its last two, in the low half), in registers, the last two zero: six words at a time, the
    /// first four in `a` and the last two in the low half of `b`. Of each six, the first is the
    /// first of the six before plus `SubWord(RotWord)` of the last before and the round constant,
    /// and each other one the word six before plus the one before it. Round key `3m` is the four
    /// of the `2m`-th six; `3m + 1` the two after them and the first two of the next six; `3m + 2`
    /// the last four of that six.
    #[target_feature(enable = "aes")]
    #[inline]
    fn round_keys_192(mut a: uint8x16_t, mut b: uint8x16_t) -> [uint8x16_t; 15] {
        let (rot, splat) = (load(&ROT_W1), load(&SPLAT_W3));
        let mut k = [vdupq_n_u8(0); 15];
        k[0] = a;
        for g in 1..9 {
            let next_a = veorq_u8(prefix(a), sub_word(b, rot, RCON[g - 1]));
            let next_b = veorq_u8(prefix(b), vqtbl1q_u8(next_a, splat));
            if g % 2 == 1 {
                k[3 * (g / 2) + 1] = low_low(b, next_a);
                k[3 * (g / 2) + 2] = high_low(next_a, next_b);
            } else {
                k[3 * (g / 2)] = next_a;
            }
            (a, b) = (next_a, next_b);
        }
        k
    }

    /// The round keys of AES-256 of the key whose halves are `k0` and `k1`, in registers: round
    /// key `r` is round key `r - 2` with each word plus the words before it, plus `SubWord` of the
    /// last word of round key `r - 1`, rotated and with the round constant for even `r`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn round_keys_256(mut k0: uint8x16_t, mut k1: uint8x16_t) -> [uint8x16_t; 15] {
        let (rot, splat) = (load(&ROT_W3), load(&SPLAT_W3));
        let mut k = [vdupq_n_u8(0); 15];
        (k[0], k[1]) = (k0, k1);
        for i in 0..7 {
            k0 = veorq_u8(prefix(k0), sub_word(k1, rot, RCON[i]));
            k[2 + 2 * i] = k0;
            if i < 6 {
                k1 = veorq_u8(prefix(k1), sub_word(k0, splat, 0));
                k[3 + 2 * i] = k1;
            }
        }
        k
    }

    /// The round keys of `key` in registers.
    #[target_feature(enable = "aes")]
    #[inline]
    fn round_keys<K: WideKey>(key: &K) -> [uint8x16_t; 15] {
        let [first, second] = key.halves();
        let (a, b) = (load(&first), load(&second));
        if K::NR == 12 {
            round_keys_192(a, b)
        } else {
            round_keys_256(a, b)
        }
    }

    /// The schedules of `keys` into `out`.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn schedules<K: WideKey, const N: usize>(
        keys: &[K; N],
        out: &mut [WideRoundKeys; N],
    ) {
        for (o, key) in out.iter_mut().zip(keys) {
            for (dst, k) in o.0.iter_mut().zip(round_keys(key)) {
                store(dst, k);
            }
        }
    }

    /// `base` with `j` added to its first 32-bit word.
    #[target_feature(enable = "aes")]
    #[inline]
    fn plus(base: uint8x16_t, j: u32) -> uint8x16_t {
        let j = vsetq_lane_u32::<0>(j, vdupq_n_u32(0));
        vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(base), j))
    }

    /// The round keys of `rk`, loaded into registers.
    #[target_feature(enable = "aes")]
    #[inline]
    fn loaded(rk: &WideRoundKeys) -> [uint8x16_t; 15] {
        let mut k = [vdupq_n_u8(0); 15];
        for (key, bytes) in k.iter_mut().zip(&rk.0) {
            *key = load(bytes);
        }
        k
    }

    /// AES of each block in `s` under the round keys `k`: `AESE` adds the round key before the
    /// S-box, so round `r` adds key `r`, and the last key comes after.
    #[target_feature(enable = "aes")]
    #[inline]
    fn encrypt<K: WideKey, const L: usize>(k: &[uint8x16_t; 15], s: &mut [uint8x16_t; L]) {
        for &key in &k[..K::NR - 1] {
            for x in s.iter_mut() {
                *x = vaesmcq_u8(vaeseq_u8(*x, key));
            }
        }
        for x in s.iter_mut() {
            *x = veorq_u8(vaeseq_u8(*x, k[K::NR - 1]), k[K::NR]);
        }
    }

    /// [`super::blocks`]: the blocks of two keys at a time, so that the AES units have several
    /// blocks of rounds in flight, their round keys made in registers, into the `N B` blocks from
    /// `out`, key after key.
    ///
    /// # Safety
    /// `out` is valid for the writes of `N B` blocks.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) unsafe fn blocks<K: WideKey, const N: usize, const B: usize>(
        keys: &[K; N],
        bases: &[Block; N],
        out: *mut Block,
    ) {
        let put = |n: usize, b: usize, v: uint8x16_t| {
            // SAFETY: block `n B + b` of `out`, which holds `N B` blocks (the caller's promise)
            unsafe { vst1q_u8(out.add(n * B + b).cast::<u8>(), v) };
        };
        let (pairs, rest) = keys.as_chunks::<2>();
        let (base_pairs, base_rest) = bases.as_chunks::<2>();
        for (p, (pair, base)) in pairs.iter().zip(base_pairs).enumerate() {
            let k = [round_keys(&pair[0]), round_keys(&pair[1])];
            let mut s = [[vdupq_n_u8(0); B]; 2];
            for (sk, base) in s.iter_mut().zip(base) {
                let base = load(base);
                for (b, x) in sk.iter_mut().enumerate() {
                    *x = plus(base, b as u32);
                }
            }
            for r in 0..K::NR - 1 {
                for (sk, kk) in s.iter_mut().zip(&k) {
                    for x in sk.iter_mut() {
                        *x = vaesmcq_u8(vaeseq_u8(*x, kk[r]));
                    }
                }
            }
            for (i, (sk, kk)) in s.iter().zip(&k).enumerate() {
                for (b, x) in sk.iter().enumerate() {
                    put(
                        2 * p + i,
                        b,
                        veorq_u8(vaeseq_u8(*x, kk[K::NR - 1]), kk[K::NR]),
                    );
                }
            }
        }
        for (key, base) in rest.iter().zip(base_rest) {
            let base = load(base);
            let mut s = [vdupq_n_u8(0); B];
            for (b, x) in s.iter_mut().enumerate() {
                *x = plus(base, b as u32);
            }
            encrypt::<K, B>(&round_keys(key), &mut s);
            for (b, x) in s.iter().enumerate() {
                put(N - 1, b, *x);
            }
        }
    }

    /// [`super::WideCiphers::ctr`] and [`super::stream`]: the blocks `j, j + 1, …` of the stream
    /// from `block`, `LANES` at a time, the last block cut to fit.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn ctr<K: WideKey>(rk: &WideRoundKeys, block: &Block, out: &mut [u8]) {
        let k = loaded(rk);
        let base = load(block);
        let step = |j: u32| {
            let mut s = [vdupq_n_u8(0); LANES];
            for (l, x) in s.iter_mut().enumerate() {
                *x = plus(base, j.wrapping_add(l as u32));
            }
            encrypt::<K, LANES>(&k, &mut s);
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
                crate::aes::copy_short(partial, &last);
            }
        }
    }
}

/// AES-NI of x86-64.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod aesni {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_castpd_si128,
        _mm_castsi128_pd, _mm_loadu_si128, _mm_set_epi32, _mm_set1_epi32, _mm_setzero_si128,
        _mm_shuffle_epi8, _mm_shuffle_pd, _mm_slli_si128, _mm_storeu_si128, _mm_unpacklo_epi64,
        _mm_xor_si128,
    };

    use super::{Block, ROT_W1, ROT_W3, SPLAT_W3, WideKey, WideRoundKeys};
    use crate::aes::RCON;

    /// Blocks of one stream encrypted together.
    const LANES: usize = 8;

    /// `rk` again, through an empty block of assembly that the compiler cannot see through, so
    /// that it reads the round keys again in each step of a stream ([`ctr`]), as AES-128's.
    #[inline(always)]
    // the pointer only passes through the block, which reads and writes nothing
    #[allow(clippy::pointers_in_nomem_asm_block)]
    fn opaque(rk: &WideRoundKeys) -> &WideRoundKeys {
        let mut ptr: *const WideRoundKeys = rk;
        // SAFETY: the block is empty: it reads and writes no memory and leaves `ptr` as it was.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) ptr, options(nomem, nostack, preserves_flags))
        };
        // SAFETY: `ptr` is `rk`, valid for the same lifetime.
        unsafe { &*ptr }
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

    /// Each word of `k` plus the words before it.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn prefix(k: __m128i) -> __m128i {
        let k = _mm_xor_si128(k, _mm_slli_si128::<4>(k));
        _mm_xor_si128(k, _mm_slli_si128::<8>(k))
    }

    /// `SubWord` of the word of `k` that `pick` selects (rotated or not), in every word, plus the
    /// round constant `rcon`: `AESENCLAST` is `SubBytes` after `ShiftRows`, then the addition of
    /// its key, and `ShiftRows` leaves four equal columns in place.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn sub_word(k: __m128i, pick: __m128i, rcon: u8) -> __m128i {
        _mm_aesenclast_si128(_mm_shuffle_epi8(k, pick), _mm_set1_epi32(i32::from(rcon)))
    }

    /// The low half of `a`, then the low half of `b`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn low_low(a: __m128i, b: __m128i) -> __m128i {
        _mm_unpacklo_epi64(a, b)
    }

    /// The high half of `a`, then the low half of `b`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn high_low(a: __m128i, b: __m128i) -> __m128i {
        _mm_castpd_si128(_mm_shuffle_pd::<0b01>(
            _mm_castsi128_pd(a),
            _mm_castsi128_pd(b),
        ))
    }

    /// The round keys of AES-192 in registers, as in `armv8`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn round_keys_192(mut a: __m128i, mut b: __m128i) -> [__m128i; 15] {
        let (rot, splat) = (load(&ROT_W1), load(&SPLAT_W3));
        let mut k = [_mm_setzero_si128(); 15];
        k[0] = a;
        for g in 1..9 {
            let next_a = _mm_xor_si128(prefix(a), sub_word(b, rot, RCON[g - 1]));
            let next_b = _mm_xor_si128(prefix(b), _mm_shuffle_epi8(next_a, splat));
            if g % 2 == 1 {
                k[3 * (g / 2) + 1] = low_low(b, next_a);
                k[3 * (g / 2) + 2] = high_low(next_a, next_b);
            } else {
                k[3 * (g / 2)] = next_a;
            }
            (a, b) = (next_a, next_b);
        }
        k
    }

    /// The round keys of AES-256 in registers, as in `armv8`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn round_keys_256(mut k0: __m128i, mut k1: __m128i) -> [__m128i; 15] {
        let (rot, splat) = (load(&ROT_W3), load(&SPLAT_W3));
        let mut k = [_mm_setzero_si128(); 15];
        (k[0], k[1]) = (k0, k1);
        for i in 0..7 {
            k0 = _mm_xor_si128(prefix(k0), sub_word(k1, rot, RCON[i]));
            k[2 + 2 * i] = k0;
            if i < 6 {
                k1 = _mm_xor_si128(prefix(k1), sub_word(k0, splat, 0));
                k[3 + 2 * i] = k1;
            }
        }
        k
    }

    /// The round keys of `key` in registers.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn round_keys<K: WideKey>(key: &K) -> [__m128i; 15] {
        let [first, second] = key.halves();
        let (a, b) = (load(&first), load(&second));
        if K::NR == 12 {
            round_keys_192(a, b)
        } else {
            round_keys_256(a, b)
        }
    }

    /// The schedules of `keys` into `out`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn schedules<K: WideKey, const N: usize>(
        keys: &[K; N],
        out: &mut [WideRoundKeys; N],
    ) {
        for (o, key) in out.iter_mut().zip(keys) {
            for (dst, k) in o.0.iter_mut().zip(round_keys(key)) {
                store(dst, k);
            }
        }
    }

    /// `base` with `j` added to its first 32-bit word.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn plus(base: __m128i, j: u32) -> __m128i {
        _mm_add_epi32(base, _mm_set_epi32(0, 0, 0, j as i32))
    }

    /// [`super::blocks`]: the blocks of two keys at a time, their round keys made in registers,
    /// into the `N B` blocks from `out`, key after key.
    ///
    /// # Safety
    /// `out` is valid for the writes of `N B` blocks.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) unsafe fn blocks<K: WideKey, const N: usize, const B: usize>(
        keys: &[K; N],
        bases: &[Block; N],
        out: *mut Block,
    ) {
        let put = |n: usize, b: usize, v: __m128i| {
            // SAFETY: block `n B + b` of `out`, which holds `N B` blocks (the caller's promise)
            unsafe { _mm_storeu_si128(out.add(n * B + b).cast(), v) };
        };
        let (pairs, rest) = keys.as_chunks::<2>();
        let (base_pairs, base_rest) = bases.as_chunks::<2>();
        for (p, (pair, base)) in pairs.iter().zip(base_pairs).enumerate() {
            let k = [round_keys(&pair[0]), round_keys(&pair[1])];
            let mut s = [[_mm_setzero_si128(); B]; 2];
            for ((sk, base), kk) in s.iter_mut().zip(base).zip(&k) {
                let base = load(base);
                for (b, x) in sk.iter_mut().enumerate() {
                    *x = _mm_xor_si128(plus(base, b as u32), kk[0]);
                }
            }
            for r in 1..K::NR {
                for (sk, kk) in s.iter_mut().zip(&k) {
                    for x in sk.iter_mut() {
                        *x = _mm_aesenc_si128(*x, kk[r]);
                    }
                }
            }
            for (i, (sk, kk)) in s.iter().zip(&k).enumerate() {
                for (b, x) in sk.iter().enumerate() {
                    put(2 * p + i, b, _mm_aesenclast_si128(*x, kk[K::NR]));
                }
            }
        }
        for (key, base) in rest.iter().zip(base_rest) {
            let k = round_keys(key);
            let base = load(base);
            let mut s = [_mm_setzero_si128(); B];
            for (b, x) in s.iter_mut().enumerate() {
                *x = _mm_xor_si128(plus(base, b as u32), k[0]);
            }
            for &kr in &k[1..K::NR] {
                for x in s.iter_mut() {
                    *x = _mm_aesenc_si128(*x, kr);
                }
            }
            for (b, x) in s.iter().enumerate() {
                put(N - 1, b, _mm_aesenclast_si128(*x, k[K::NR]));
            }
        }
    }

    /// [`super::WideCiphers::ctr`] and [`super::stream`]: the blocks `j, j + 1, …` of the stream
    /// from `block`, `LANES` at a time, each step reading the round keys from memory
    /// ([`opaque`]), the last block cut to fit.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn ctr<K: WideKey>(rk: &WideRoundKeys, block: &Block, out: &mut [u8]) {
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
            for bytes in &rk.0[1..K::NR] {
                let k = load(bytes);
                for x in s.iter_mut() {
                    *x = _mm_aesenc_si128(*x, k);
                }
            }
            let k = load(&rk.0[K::NR]);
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
                crate::aes::copy_short(partial, &last);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// The backends of this machine: the instructions if it has them, and the `aes` crate.
    fn backends() -> Vec<Backend> {
        let mut b = vec![Backend::Crate];
        if Backend::detect() != Backend::Crate {
            b.push(Backend::detect());
        }
        b
    }

    /// FIPS 197, appendix C.2 and C.3: the example vectors of AES-192 and AES-256, one block
    /// each, through `blocks` (whose first counter block is the base itself).
    #[test]
    fn fips_197_examples() {
        let plain: Block = hex("00112233445566778899aabbccddeeff");
        let k192: [u8; 24] = hex("000102030405060708090a0b0c0d0e0f1011121314151617");
        let k256: [u8; 32] =
            hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        for backend in backends() {
            let c = blocks::<_, 1, 1>(backend, &[k192], &[plain]);
            assert_eq!(
                c[0][0],
                hex::<16>("dda97ca4864cdfe06eaf70a0ec0d7191"),
                "{backend:?}"
            );
            let c = blocks::<_, 1, 1>(backend, &[k256], &[plain]);
            assert_eq!(
                c[0][0],
                hex::<16>("8ea2b7ca516745bfeafc49904b496089"),
                "{backend:?}"
            );
        }
    }

    /// FIPS 197, appendix A.2 and A.3: the last round keys of the examples of key expansion.
    #[test]
    fn fips_197_key_expansion() {
        let k192: [u8; 24] = hex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
        let k256: [u8; 32] =
            hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let detected = Backend::detect();
        if detected == Backend::Crate {
            return;
        }
        let mut rk = [WideRoundKeys::ZERO];
        schedules(detected, &[k192], &mut rk);
        assert_eq!(rk[0].0[12], hex::<16>("e98ba06f448c773c8ecc720401002202"));
        schedules(detected, &[k256], &mut rk);
        assert_eq!(rk[0].0[14], hex::<16>("fe4890d1e6188d0b046df344706c631e"));
        // every round key against the scalar schedule of FIPS 197, of several keys in step
        let mut rng = StdRng::seed_from_u64(0x7363_6865);
        let k192: [[u8; 24]; 5] = rng.random();
        let k256: [[u8; 32]; 5] = rng.random();
        let mut rks = [const { WideRoundKeys::ZERO }; 5];
        schedules(detected, &k192, &mut rks);
        for (rk, key) in rks.iter().zip(&k192) {
            assert_eq!(rk.0[..13], fips_schedule(key, 6, 12)[..13], "AES-192");
        }
        schedules(detected, &k256, &mut rks);
        for (rk, key) in rks.iter().zip(&k256) {
            assert_eq!(rk.0[..], fips_schedule(key, 8, 14)[..], "AES-256");
        }
    }

    /// The round keys of `key` word by word as FIPS 197 states them (section 5.2), with the `aes`
    /// crate's S-box through a block of four equal words: the reference of the vector schedules.
    fn fips_schedule(key: &[u8], nk: usize, nr: usize) -> [Block; 15] {
        const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        // the S-box from its definition: the inverse in GF(2^8) (b^254), then the affine map
        let sbox = |b: u8| -> u8 {
            let mul = |mut a: u8, mut b: u8| {
                let mut p = 0u8;
                while b != 0 {
                    if b & 1 != 0 {
                        p ^= a;
                    }
                    let hi = a & 0x80;
                    a <<= 1;
                    if hi != 0 {
                        a ^= 0x1b;
                    }
                    b >>= 1;
                }
                p
            };
            let mut inv = 1u8;
            for _ in 0..254 {
                inv = mul(inv, b);
            }
            let inv = if b == 0 { 0 } else { inv };
            inv ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63
        };
        let sub_word = |w: u32| u32::from_le_bytes(w.to_le_bytes().map(sbox));
        let mut w = [0u32; 60];
        for (wi, c) in w.iter_mut().zip(key.as_chunks::<4>().0) {
            *wi = u32::from_le_bytes(*c);
        }
        for i in nk..4 * (nr + 1) {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = sub_word(t.rotate_right(8)) ^ RCON[i / nk - 1];
            } else if nk > 6 && i % nk == 4 {
                t = sub_word(t);
            }
            w[i] = w[i - nk] ^ t;
        }
        let mut rk = [[0u8; 16]; 15];
        for (r, block) in rk.iter_mut().enumerate() {
            for (j, word) in w[4 * r..4 * r + 4].iter().enumerate() {
                block[4 * j..4 * j + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        rk
    }

    /// `blocks` of eight keys and of three, with the blocks of a node and of a leaf, against the
    /// `aes` crate key by key.
    #[test]
    fn blocks_of_several_keys() {
        fn check<K: WideKey, const N: usize, const B: usize>(keys: &[K; N], bases: &[Block; N]) {
            let expected = blocks::<K, N, B>(Backend::Crate, keys, bases);
            for backend in backends() {
                assert_eq!(
                    blocks::<K, N, B>(backend, keys, bases),
                    expected,
                    "{backend:?}"
                );
            }
        }
        let mut rng = StdRng::seed_from_u64(0x6b65_7973);
        for _ in 0..10 {
            let k192: [[u8; 24]; 8] = rng.random();
            let k256: [[u8; 32]; 8] = rng.random();
            let bases: [Block; 8] = rng.random();
            check::<_, 8, 3>(&k192, &bases);
            check::<_, 8, 6>(&k192, &bases);
            check::<_, 8, 4>(&k256, &bases);
            check::<_, 8, 8>(&k256, &bases);
            let three: [[u8; 24]; 3] = core::array::from_fn(|i| k192[i]);
            let bases3: [Block; 3] = core::array::from_fn(|i| bases[i]);
            check::<_, 3, 3>(&three, &bases3);
            let three: [[u8; 32]; 3] = core::array::from_fn(|i| k256[i]);
            check::<_, 3, 5>(&three, &bases3);
        }
    }

    /// Every backend agrees with the `aes` crate, on streams of every length up to a few batches
    /// and through `WideCiphers` after a rekey.
    #[test]
    fn backends_agree() {
        let mut rng = StdRng::seed_from_u64(0x7769_6465);
        for _ in 0..20 {
            let k192: [u8; 24] = rng.random();
            let k256: [u8; 32] = rng.random();
            let base: Block = rng.random();
            let len = rng.random_range(0..300usize);
            let mut expected = (vec![0u8; len], vec![0u8; len]);
            stream(Backend::Crate, &k192, &base, &mut expected.0);
            stream(Backend::Crate, &k256, &base, &mut expected.1);
            for backend in backends() {
                let mut out = vec![0u8; len];
                stream(backend, &k192, &base, &mut out);
                assert_eq!(out, expected.0, "{backend:?}");
                stream(backend, &k256, &base, &mut out);
                assert_eq!(out, expected.1, "{backend:?}");
                let mut c = WideCiphers::<[u8; 24], 2>::new(backend, &[[0; 24], k192]);
                c.rekey(&[k192, [0; 24]]);
                c.ctr(0, &base, &mut out);
                assert_eq!(out, expected.0, "{backend:?}");
                let b = blocks::<[u8; 32], 1, 3>(backend, &[k256], &[base]);
                let n = len.min(48);
                assert_eq!(b[0].as_flattened()[..n], expected.1[..n], "{backend:?}");
            }
        }
    }
}
