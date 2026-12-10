//! AES-192 and AES-256, for the PRG of the levels $`\lambda = 192`$ and $`256`$: FAEST's PRG is
//! AES-λ in counter mode under a λ-bit key. AES-128 keeps the kernels of the parent module, which
//! expand their keys as their rounds run.
//!
//! Here the schedule comes first, word by word as FIPS 197 states it (section 5.2), with
//! `SubWord` by the AES instruction on a block of four copies of the word, on which `ShiftRows`
//! changes nothing (`AESE` with a zero key on AArch64, `AESENCLAST` with a zero key on x86-64),
//! then the rounds over the round keys, several blocks at once. The `aes` crate elsewhere. No
//! instruction depends on a key or a block in its timing, and nothing indexes memory with a
//! secret, as in AES-128's kernels. The holders of round keys wipe them (with the feature
//! `zeroize`): [`WideCiphers`], [`blocks`] and [`stream`], which drop theirs before they return.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16};
use side_channel_toolkit::wipe;

use super::{Backend, Block, counter_block};

/// A key of AES-192 or AES-256.
pub(crate) trait WideKey: Copy + Send + Sync + 'static {
    /// The key's 32-bit words, $`N_k`$.
    const NK: usize;
    /// The rounds, $`N_r`$.
    const NR: usize;
    /// The $`N_r + 1`$ round keys.
    type RoundKeys: Copy + Send + Sync + AsRef<[Block]> + AsMut<[Block]>;
    /// Zero round keys.
    const ZERO: Self::RoundKeys;
    /// The `aes` crate's cipher for this key size, which wipes its schedule when dropped.
    type Soft: BlockCipherEncrypt<BlockSize = U16> + Send + Sync;
    /// The key's bytes.
    fn bytes(&self) -> &[u8];
    /// The `aes` crate's cipher under this key.
    fn soft(&self) -> Self::Soft;
}

impl WideKey for [u8; 24] {
    const NK: usize = 6;
    const NR: usize = 12;
    type RoundKeys = [Block; 13];
    const ZERO: Self::RoundKeys = [[0; 16]; 13];
    type Soft = aes::Aes192Enc;
    fn bytes(&self) -> &[u8] {
        self
    }
    fn soft(&self) -> Self::Soft {
        aes::Aes192Enc::new(&Array::from(*self))
    }
}

impl WideKey for [u8; 32] {
    const NK: usize = 8;
    const NR: usize = 14;
    type RoundKeys = [Block; 15];
    const ZERO: Self::RoundKeys = [[0; 16]; 15];
    type Soft = aes::Aes256Enc;
    fn bytes(&self) -> &[u8] {
        self
    }
    fn soft(&self) -> Self::Soft {
        aes::Aes256Enc::new(&Array::from(*self))
    }
}

/// Overwrites round keys with zeros (with the feature `zeroize`).
#[inline]
fn wipe_round_keys<K: WideKey>(rk: &mut K::RoundKeys) {
    if wipe::ENABLED {
        wipe::wipe(rk.as_mut().as_flattened_mut());
    }
}

/// The round constants: $`x^{i-1}`$ in $`\mathrm{GF}(2^8)`$.
const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The round keys of `key`, its words expanded one by one (FIPS 197, section 5.2), `SubWord` by
/// `sub_word`. A word is little endian, its first byte the low one, so that `RotWord` is a
/// rotation right by 8 bits and a round constant goes into the low byte. The expanded words, as
/// secret as the key, are wiped before the return.
#[inline(always)]
fn expand<K: WideKey>(key: &K, sub_word: impl Fn(u32) -> u32) -> K::RoundKeys {
    let total = 4 * (K::NR + 1);
    let mut w = [0u32; 60];
    for (wi, c) in w.iter_mut().zip(key.bytes().as_chunks::<4>().0) {
        *wi = u32::from_le_bytes(*c);
    }
    for i in K::NK..total {
        let mut t = w[i - 1];
        if i % K::NK == 0 {
            t = sub_word(t.rotate_right(8)) ^ RCON[i / K::NK - 1];
        } else if K::NK > 6 && i % K::NK == 4 {
            t = sub_word(t);
        }
        w[i] = w[i - K::NK] ^ t;
    }
    let mut rk = K::ZERO;
    for (r, block) in rk.as_mut().iter_mut().enumerate() {
        for (j, word) in w[4 * r..4 * r + 4].iter().enumerate() {
            block[4 * j..4 * j + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    if wipe::ENABLED {
        zeroize::Zeroize::zeroize(&mut w);
    }
    rk
}

/// The schedule of `key` on `backend`. Not for the `aes` crate's backend, whose ciphers keep
/// their own.
#[inline]
fn schedule<K: WideKey>(backend: Backend, key: &K) -> K::RoundKeys {
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions.
        Backend::Armv8 => unsafe { armv8::schedule(key) },
        #[cfg(target_arch = "x86_64")]
        // SAFETY: both are detected only where the processor has AES-NI and SSSE3.
        Backend::AesNi | Backend::Vaes => unsafe { aesni::schedule(key) },
        Backend::Crate => unreachable!("the aes crate keeps its own schedules"),
    }
}

/// Encrypts `blocks` in place under the round keys `rk` on `backend`.
#[inline]
fn encrypt<K: WideKey>(backend: Backend, rk: &K::RoundKeys, blocks: &mut [Block]) {
    match backend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        // SAFETY: as in `schedule`.
        Backend::Armv8 => unsafe { armv8::encrypt::<K>(rk, blocks) },
        #[cfg(target_arch = "x86_64")]
        // SAFETY: as in `schedule`.
        Backend::AesNi | Backend::Vaes => unsafe { aesni::encrypt::<K>(rk, blocks) },
        Backend::Crate => unreachable!("the aes crate keeps its own schedules"),
    }
}

/// The counter blocks `j, j + 1, …` of the stream from `block`, encrypted into `out` in batches,
/// the last block cut to fit.
fn ctr_with(block: &Block, out: &mut [u8], mut encrypt: impl FnMut(&mut [Block])) {
    const BATCH: usize = 8;
    let mut j = 0u32;
    let mut batch = [[0u8; 16]; BATCH];
    for chunk in out.chunks_mut(16 * BATCH) {
        let n = chunk.len().div_ceil(16);
        for b in &mut batch[..n] {
            *b = counter_block(block, j);
            j = j.wrapping_add(1);
        }
        encrypt(&mut batch[..n]);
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
/// `bases[n]`, as the parent module's `blocks` for AES-128.
pub(crate) fn blocks<K: WideKey, const N: usize, const B: usize>(
    backend: Backend,
    keys: &[K; N],
    bases: &[Block; N],
) -> [[Block; B]; N] {
    let mut out = [[[0u8; 16]; B]; N];
    for ((o, key), base) in out.iter_mut().zip(keys).zip(bases) {
        for (b, x) in o.iter_mut().enumerate() {
            *x = counter_block(base, b as u32);
        }
        if backend == Backend::Crate {
            encrypt_soft(&key.soft(), o);
        } else {
            let mut rk = schedule(backend, key);
            encrypt::<K>(backend, &rk, o);
            wipe_round_keys::<K>(&mut rk);
        }
    }
    out
}

/// The stream of `key` from the counter block `block` into `out`, as the parent module's `stream`.
// for the tests now, and for the PRG's streams of the levels 192 and 256 with their proofs
#[allow(dead_code)]
pub(crate) fn stream<K: WideKey>(backend: Backend, key: &K, block: &Block, out: &mut [u8]) {
    if backend == Backend::Crate {
        let c = key.soft();
        ctr_with(block, out, |b| encrypt_soft(&c, b));
    } else {
        let mut rk = schedule(backend, key);
        ctr_with(block, out, |b| encrypt::<K>(backend, &rk, b));
        wipe_round_keys::<K>(&mut rk);
    }
}

/// AES-192 or AES-256 under `N` keys, their schedules kept for streams ([`Self::ctr`]) and
/// replaced in place ([`Self::rekey`]), wiped when dropped: the parent module's `Ciphers`.
pub(crate) enum WideCiphers<K: WideKey, const N: usize> {
    /// The round keys, for the AES instructions of the backend.
    Native(Backend, [K::RoundKeys; N]),
    /// The `aes` crate's ciphers, which wipe their schedules when dropped.
    Crate([K::Soft; N]),
}

impl<K: WideKey, const N: usize> WideCiphers<K, N> {
    /// The schedules of `keys` on `backend`.
    pub(crate) fn new(backend: Backend, keys: &[K; N]) -> Self {
        if backend == Backend::Crate {
            return Self::Crate(keys.each_ref().map(WideKey::soft));
        }
        Self::Native(backend, keys.each_ref().map(|k| schedule(backend, k)))
    }

    /// Replaces the schedules with those of `keys`.
    pub(crate) fn rekey(&mut self, keys: &[K; N]) {
        match self {
            Self::Native(backend, rk) => {
                for (rk, key) in rk.iter_mut().zip(keys) {
                    wipe_round_keys::<K>(rk);
                    *rk = schedule(*backend, key);
                }
            }
            Self::Crate(ciphers) => *ciphers = keys.each_ref().map(WideKey::soft),
        }
    }

    /// The blocks `0, 1, …` of the stream of key `n` from the counter block `block` into `out`,
    /// the last one cut to fit.
    pub(crate) fn ctr(&self, n: usize, block: &Block, out: &mut [u8]) {
        match self {
            Self::Native(backend, rk) => {
                ctr_with(block, out, |b| encrypt::<K>(*backend, &rk[n], b))
            }
            Self::Crate(ciphers) => ctr_with(block, out, |b| encrypt_soft(&ciphers[n], b)),
        }
    }
}

impl<K: WideKey, const N: usize> Drop for WideCiphers<K, N> {
    fn drop(&mut self) {
        if let Self::Native(_, rk) = self {
            for rk in rk {
                wipe_round_keys::<K>(rk);
            }
        }
    }
}

/// The AES instructions of AArch64.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod armv8 {
    use core::arch::aarch64::{
        uint8x16_t, vaeseq_u8, vaesmcq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vgetq_lane_u32,
        vld1q_u8, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vst1q_u8,
    };

    use super::{Block, WideKey};

    /// Blocks encrypted together, so that the AES units need not wait for one block's rounds.
    const LANES: usize = 8;

    /// `SubWord(w)`: `AESE` with a zero key on four copies of `w`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn sub_word(w: u32) -> u32 {
        let s = vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0));
        vgetq_lane_u32::<0>(vreinterpretq_u32_u8(s))
    }

    /// The schedule of `key`.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn schedule<K: WideKey>(key: &K) -> K::RoundKeys {
        // a closure takes the target features of the function around it
        super::expand(key, |w| sub_word(w))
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

    /// Encrypts `blocks` in place under `rk`, `LANES` at a time: `AESE` adds the round key before
    /// the S-box, so round `r` adds key `r`, and the last key comes after.
    #[target_feature(enable = "aes")]
    #[inline]
    pub(super) fn encrypt<K: WideKey>(rk: &K::RoundKeys, blocks: &mut [Block]) {
        let rk = rk.as_ref();
        for chunk in blocks.chunks_mut(LANES) {
            let mut s = [vdupq_n_u8(0); LANES];
            for (x, b) in s.iter_mut().zip(chunk.iter()) {
                *x = load(b);
            }
            for k in &rk[..K::NR - 1] {
                let k = load(k);
                for x in &mut s {
                    *x = vaesmcq_u8(vaeseq_u8(*x, k));
                }
            }
            let (k1, k2) = (load(&rk[K::NR - 1]), load(&rk[K::NR]));
            for (x, b) in s.iter().zip(chunk.iter_mut()) {
                store(b, veorq_u8(vaeseq_u8(*x, k1), k2));
            }
        }
    }
}

/// AES-NI of x86-64.
#[cfg(target_arch = "x86_64")]
mod aesni {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_cvtsi128_si32, _mm_loadu_si128,
        _mm_set1_epi32, _mm_setzero_si128, _mm_storeu_si128, _mm_xor_si128,
    };

    use super::{Block, WideKey};

    /// Blocks encrypted together.
    const LANES: usize = 8;

    /// `SubWord(w)`: `AESENCLAST` with a zero key on four copies of `w`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn sub_word(w: u32) -> u32 {
        let s = _mm_aesenclast_si128(_mm_set1_epi32(w as i32), _mm_setzero_si128());
        _mm_cvtsi128_si32(s) as u32
    }

    /// The schedule of `key`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn schedule<K: WideKey>(key: &K) -> K::RoundKeys {
        // a closure takes the target features of the function around it
        super::expand(key, |w| sub_word(w))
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

    /// Encrypts `blocks` in place under `rk`, `LANES` at a time.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    pub(super) fn encrypt<K: WideKey>(rk: &K::RoundKeys, blocks: &mut [Block]) {
        let rk = rk.as_ref();
        for chunk in blocks.chunks_mut(LANES) {
            let k0 = load(&rk[0]);
            let mut s = [_mm_setzero_si128(); LANES];
            for (x, b) in s.iter_mut().zip(chunk.iter()) {
                *x = _mm_xor_si128(load(b), k0);
            }
            for k in &rk[1..K::NR] {
                let k = load(k);
                for x in &mut s {
                    *x = _mm_aesenc_si128(*x, k);
                }
            }
            let last = load(&rk[K::NR]);
            for (x, b) in s.iter().zip(chunk.iter_mut()) {
                store(b, _mm_aesenclast_si128(*x, last));
            }
        }
    }
}

#[cfg(test)]
mod tests {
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
        let rk = schedule(detected, &k192);
        assert_eq!(rk[12], hex::<16>("e98ba06f448c773c8ecc720401002202"));
        let rk = schedule(detected, &k256);
        assert_eq!(rk[14], hex::<16>("fe4890d1e6188d0b046df344706c631e"));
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
