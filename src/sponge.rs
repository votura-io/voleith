//! SHAKE128 and SHAKE256 of several inputs at once, as the oracles hash them (`oracle`), their
//! rate `R` a parameter ([`RATE_128`], [`RATE_256`]): four states in the
//! registers of AVX2 on x86-64 where the processor has it, two with the SHA3 instructions of
//! AArch64 where the processor has them (keccak's own permutation of two states), one at a time
//! elsewhere. H1 hashes the leaf commitments of each instance (`bavc`), which have the same
//! length in a group of instances, and the prover grinds `chall3` over several counters at once
//! (`proof`).
//!
//! The states absorb in step: inputs of the same length, so that every state permutes at the
//! same blocks.

use keccak::{Backend, BackendClosure, Keccak, ParFn1600, ParState1600};

use crate::keep::Buf;

/// The rate of SHAKE128 in bytes, the oracles of $`\lambda = 128`$.
pub(crate) const RATE_128: usize = 168;

/// The rate of SHAKE256 in bytes, the oracles of $`\lambda = 192`$ and $`256`$.
pub(crate) const RATE_256: usize = 136;

/// The byte of SHAKE's domain and the first bit of its padding.
const DOMAIN: u8 = 0x1f;

/// Keccak states that absorb in step, as a backend holds them.
trait Lanes {
    /// The number of states.
    fn width(&self) -> usize;
    /// Adds `v` to word `j` of state `k`.
    fn xor(&mut self, k: usize, j: usize, v: u64);
    /// Word `j` of state `k`.
    fn word(&self, k: usize, j: usize) -> u64;
    /// Sets every state to `s`.
    fn set_all(&mut self, s: &[u64; 25]);
    /// Keccak-f\[1600\] on every state.
    fn permute(&mut self);
    /// Absorbs the first `blocks` blocks of `R` bytes of each of `msgs` (at most
    /// [`Self::width`] of them), one permutation per block.
    fn absorb_blocks<const R: usize>(&mut self, msgs: &[&[u8]], blocks: usize) {
        for b in 0..blocks {
            for (k, m) in msgs.iter().enumerate() {
                let block = &m[b * R..(b + 1) * R];
                for (j, w) in block.as_chunks::<8>().0.iter().enumerate() {
                    self.xor(k, j, u64::from_le_bytes(*w));
                }
            }
            self.permute();
        }
    }
}

/// Adds byte `b` at position `i` of the block of state `k`.
#[inline(always)]
fn xor_byte<L: Lanes>(l: &mut L, k: usize, i: usize, b: u8) {
    l.xor(k, i / 8, u64::from(b) << (8 * (i % 8)));
}

/// The first `N` bytes (at most the rate) of state `k`.
#[inline(always)]
fn squeeze<L: Lanes, const N: usize>(l: &L, k: usize) -> [u8; N] {
    core::array::from_fn(|i| (l.word(k, i / 8) >> (8 * (i % 8))) as u8)
}

/// SHAKE of rate `R` of `msgs[k] ‖ sep` from the zero state, at most [`Lanes::width`] messages
/// of the same length, the first `N` bytes into `out[k]`.
fn hash_lanes<L: Lanes, const R: usize, const N: usize>(
    l: &mut L,
    msgs: &[&[u8]],
    sep: u8,
    out: &mut [[u8; N]],
) {
    let len = msgs.first().map_or(0, |m| m.len());
    let blocks = len / R;
    l.absorb_blocks::<R>(msgs, blocks);
    // the rest of each message and the separator, then the padding
    let rest = len - blocks * R;
    for (k, m) in msgs.iter().enumerate() {
        for (i, &b) in m[blocks * R..].iter().enumerate() {
            xor_byte(l, k, i, b);
        }
        xor_byte(l, k, rest, sep);
    }
    let mut pos = rest + 1;
    if pos == R {
        l.permute();
        pos = 0;
    }
    for k in 0..msgs.len() {
        xor_byte(l, k, pos, DOMAIN);
        xor_byte(l, k, R - 1, 0x80);
    }
    l.permute();
    for (k, o) in out.iter_mut().enumerate() {
        *o = squeeze(l, k);
    }
}

/// SHAKE of rate `R` (SHAKE128 or SHAKE256) of `msgs[k] ‖ sep` for each message, the first `N`
/// bytes (at most `R`) into `out[k]`: as many at once as the processor allows.
///
/// # Panics
/// If the messages do not all have the same length, or `out` is not as long as `msgs`.
pub(crate) fn hash_many<const R: usize, const N: usize>(
    msgs: &[&[u8]],
    sep: u8,
    out: &mut [[u8; N]],
) {
    assert!(N <= R && out.len() == msgs.len());
    assert!(msgs.iter().all(|m| m.len() == msgs[0].len()));
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        for (m, o) in msgs.chunks(4).zip(out.chunks_mut(4)) {
            hash_lanes::<_, R, N>(&mut x86::Lanes4::new(t), m, sep, o);
        }
        return;
    }
    struct Run<'a, const R: usize, const N: usize> {
        msgs: &'a [&'a [u8]],
        sep: u8,
        out: &'a mut [[u8; N]],
    }
    impl<const R: usize, const N: usize> BackendClosure for Run<'_, R, N> {
        fn call_once<B: Backend>(self) {
            let mut l = Par::<B>::new();
            let w = l.width();
            for (m, o) in self.msgs.chunks(w).zip(self.out.chunks_mut(w)) {
                l.set_all(&[0; 25]);
                hash_lanes::<_, R, N>(&mut l, m, self.sep, o);
            }
        }
    }
    Keccak::new().with_backend(Run::<R, N> { msgs, sep, out });
}

/// The permutation of several states at once on this processor: `"avx2"`, `"sha3"` or
/// `"keccak"` (`oracle::backend`).
pub(crate) fn backend() -> &'static str {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if x86::token().is_some() {
        return "avx2";
    }
    struct Width<'a>(&'a mut usize);
    impl BackendClosure for Width<'_> {
        fn call_once<B: Backend>(self) {
            *self.0 = Par::<B>::new().width();
        }
    }
    let mut w = 1;
    Keccak::new().with_backend(Width(&mut w));
    if w == 2 { "sha3" } else { "keccak" }
}

/// Keccak-f\[1600\] on four states, word `j` of state `k` in `s[j][k]`: with AVX2 where the
/// processor has it, else one state at a time.
#[inline]
pub(crate) fn f1600_x4(s: &mut [[u64; 4]; 25]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        return x86::f1600_x4(t, s);
    }
    for k in 0..4 {
        let mut one: [u64; 25] = core::array::from_fn(|j| s[j][k]);
        Keccak::new().with_f1600(|f| f(&mut one));
        for (w, v) in s.iter_mut().zip(one) {
            w[k] = v;
        }
    }
}

/// The blocks of input that [`Sponge4`] gathers for each state before it absorbs them, in one call
/// of the permutation's backend, which keeps the states in its own form from block to block: two
/// with the feature `low-memory`, whose streamed commitment keeps a sponge for every group of
/// four instances at once (`bavc`): a sponge's input then takes 1.3 or 1.1 KiB (the rates of
/// SHAKE128 and SHAKE256) rather than 5.3 or 4.3.
const GATHER_BLOCKS: usize = if cfg!(feature = "low-memory") { 2 } else { 8 };

/// Four SHAKE states of rate `rate` that absorb in step, as [`hash_many`] hashes four inputs of
/// the same length, but piece by piece: H1 over the leaf commitments of four instances as their
/// leaves are committed, without a buffer of all of them (`bavc`). It gathers up to
/// [`GATHER_BLOCKS`] blocks of each input and absorbs the whole ones at once, as `hash_many` does.
/// Fewer than four inputs leave the other states unused. The rate is a value, the level's
/// (`Level::XOF_RATE`). The states and the input live on the heap, in buffers wiped when they go
/// back, so that a sponge takes a few words of a frame and leaves no block with data.
pub(crate) struct Sponge4 {
    /// The four states, 200 bytes each, their words little-endian.
    states: Buf<u8>,
    /// The input of each state not yet absorbed, `len` bytes from `GATHER_BLOCKS * rate * k`.
    buf: Buf<u8>,
    len: usize,
    /// The rate in bytes, [`RATE_128`] or [`RATE_256`].
    rate: usize,
}

impl Sponge4 {
    pub(crate) fn new(rate: usize) -> Self {
        assert!(rate == RATE_128 || rate == RATE_256);
        Self {
            states: Buf::zeroed(4 * 200, true),
            buf: Buf::zeroed(4 * GATHER_BLOCKS * rate, true),
            len: 0,
            rate,
        }
    }

    /// Absorbs `pieces[k]` into state `k`, at most four pieces of the same length.
    ///
    /// # Panics
    /// If the pieces are more than four or differ in length.
    pub(crate) fn absorb(&mut self, pieces: &[&[u8]]) {
        assert!(pieces.len() <= 4);
        let n = pieces.first().map_or(0, |p| p.len());
        assert!(pieces.iter().all(|p| p.len() == n));
        let cap = GATHER_BLOCKS * self.rate;
        let mut at = 0;
        while at < n {
            let take = (cap - self.len).min(n - at);
            for (k, piece) in pieces.iter().enumerate() {
                let to = k * cap + self.len;
                self.buf[to..to + take].copy_from_slice(&piece[at..at + take]);
            }
            self.len += take;
            at += take;
            if self.len == cap {
                self.absorb_gathered();
            }
        }
    }

    /// Absorbs the whole blocks gathered, and keeps the rest of each input at its front.
    fn absorb_gathered(&mut self) {
        let (rate, cap) = (self.rate, GATHER_BLOCKS * self.rate);
        let blocks = self.len / rate;
        if blocks == 0 {
            return;
        }
        let mut s = [[0u64; 25]; 4];
        for (st, bytes) in s.iter_mut().zip(self.states.as_chunks::<200>().0) {
            for (w, b) in st.iter_mut().zip(bytes.as_chunks::<8>().0) {
                *w = u64::from_le_bytes(*b);
            }
        }
        {
            let msgs: [&[u8]; 4] =
                core::array::from_fn(|k| &self.buf[k * cap..k * cap + blocks * rate]);
            match rate {
                RATE_128 => absorb_states::<RATE_128>(&mut s, &msgs, blocks),
                _ => absorb_states::<RATE_256>(&mut s, &msgs, blocks),
            }
        }
        for (st, bytes) in s.iter().zip(self.states.as_chunks_mut::<200>().0) {
            for (w, b) in st.iter().zip(bytes.as_chunks_mut::<8>().0) {
                *b = w.to_le_bytes();
            }
        }
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(s.as_flattened_mut());
        }
        let rest = self.len - blocks * rate;
        for k in 0..4 {
            let from = k * cap + blocks * rate;
            self.buf.copy_within(from..from + rest, k * cap);
        }
        self.len = rest;
    }

    /// The byte `sep`, the padding, and the first bytes (at most the rate) of each of the first
    /// `out.len()` states into `out`, as many as an element of `out` has.
    pub(crate) fn finish<B: crate::level::Bytes>(mut self, sep: u8, out: &mut [B]) {
        assert!(out.len() <= 4);
        let sep = [sep];
        self.absorb(&[&sep[..]; 4]);
        // the padding completes the last block, in the buffer: the gathered input is shorter
        // than the room, a whole number of blocks
        let (rate, cap) = (self.rate, GATHER_BLOCKS * self.rate);
        let pos = self.len % rate;
        let start = self.len - pos;
        for k in 0..4 {
            let block = &mut self.buf[k * cap + start..k * cap + start + rate];
            block[pos..].fill(0);
            block[pos] ^= DOMAIN;
            block[rate - 1] ^= 0x80;
        }
        self.len = start + rate;
        self.absorb_gathered();
        for (o, state) in out.iter_mut().zip(self.states.as_chunks::<200>().0) {
            let o = o.as_bytes_mut();
            assert!(o.len() <= rate);
            o.copy_from_slice(&state[..o.len()]);
        }
    }
}

/// Absorbs the first `blocks` blocks of rate `R` of each of `msgs` into the states `s`, one
/// permutation per block: four in step in the registers of AVX2 where the processor has it, else
/// as many at a time as keccak's backend permutes (two with the SHA3 instructions of AArch64), the
/// states in the backend's form from the first block to the last.
fn absorb_states<const R: usize>(s: &mut [[u64; 25]; 4], msgs: &[&[u8]; 4], blocks: usize) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        return x86::absorb_states::<R>(t, s, msgs, blocks);
    }
    struct Run<'a, const R: usize> {
        s: &'a mut [[u64; 25]; 4],
        msgs: &'a [&'a [u8]; 4],
        blocks: usize,
    }
    impl<const R: usize> BackendClosure for Run<'_, R> {
        fn call_once<B: Backend>(self) {
            let mut l = Par::<B>::new();
            let w = l.width();
            for first in (0..4).step_by(w) {
                let states = first..(first + w).min(4);
                for (k, st) in states.clone().zip(l.s.iter_mut()) {
                    *st = self.s[k];
                }
                l.absorb_blocks::<R>(&self.msgs[states.clone()], self.blocks);
                for (k, st) in states.zip(l.s.iter()) {
                    self.s[k] = *st;
                }
            }
        }
    }
    Keccak::new().with_backend(Run::<R> { s, msgs, blocks });
}

/// A SHAKE state of rate `R` of one input, which absorbs byte by byte: for short inputs.
#[derive(Clone)]
struct Single<const R: usize> {
    a: [u64; 25],
    /// The bytes of the current block absorbed.
    pos: usize,
}

impl<const R: usize> Single<R> {
    fn new() -> Self {
        Self { a: [0; 25], pos: 0 }
    }

    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            self.a[self.pos / 8] ^= u64::from(b) << (8 * (self.pos % 8));
            self.pos += 1;
            if self.pos == R {
                Keccak::new().with_f1600(|f| f(&mut self.a));
                self.pos = 0;
            }
        }
    }

    /// The padding, the permutation and the first `N` bytes (at most `R`).
    fn finish<const N: usize>(mut self) -> [u8; N] {
        self.a[self.pos / 8] ^= u64::from(DOMAIN) << (8 * (self.pos % 8));
        self.a[R / 8 - 1] ^= 0x80u64 << 56;
        Keccak::new().with_f1600(|f| f(&mut self.a));
        core::array::from_fn(|i| (self.a[i / 8] >> (8 * (i % 8))) as u8)
    }
}

/// The first `N` bytes of SHAKE of rate `R` of `prefix ‖ ctr ‖ sep`, with `ctr` in 4 little-endian bytes,
/// for the counters from 0 up, until `accept` takes one: `accept` sees each counter and its hash
/// in order, so that it gets the first that it takes, as one at a time would. `None` if it takes
/// none of the $`2^{32}`$. Not inlined, so that its states do not add to the frame of the prover,
/// below which the constraint passes run.
#[inline(never)]
pub(crate) fn grind<const R: usize, const N: usize, T>(
    prefix: &[&[u8]],
    sep: u8,
    accept: impl FnMut(u32, [u8; N]) -> Option<T>,
) -> Option<T> {
    assert!(N <= R);
    let mut base = Single::<R>::new();
    for part in prefix {
        base.absorb(part);
    }
    // the block of a counter: the base state with the counter's 4 bytes, the separator and the
    // padding, all within its current block where they fit
    let at = base.pos;
    if at + 4 + 1 >= R {
        // the counter or the separator reach the next block: one state at a time
        let mut accept = accept;
        for ctr in 0..=u32::MAX {
            let mut s = base.clone();
            s.absorb(&ctr.to_le_bytes());
            s.absorb(&[sep]);
            if let Some(t) = accept(ctr, s.finish::<N>()) {
                return Some(t);
            }
        }
        return None;
    }
    let mut pre = base.a;
    pre[(at + 4) / 8] ^= u64::from(sep) << (8 * ((at + 4) % 8));
    pre[(at + 5) / 8] ^= u64::from(DOMAIN) << (8 * ((at + 5) % 8));
    pre[R / 8 - 1] ^= 0x80u64 << 56;
    let g = Grind { pre, at, accept };
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(t) = x86::token() {
        return g.run(&mut x86::Lanes4::new(t));
    }
    let mut out = None;
    Keccak::new().with_backend(GrindRun::<_, _, N> { g, out: &mut out });
    out
}

/// What [`grind`] hashes per counter: `pre`, the base state with the separator and the padding,
/// and the counter added at byte `at`.
struct Grind<F> {
    pre: [u64; 25],
    at: usize,
    accept: F,
}

impl<F> Grind<F> {
    /// The counters in batches of the width of `l`.
    fn run<L: Lanes, T, const N: usize>(mut self, l: &mut L) -> Option<T>
    where
        F: FnMut(u32, [u8; N]) -> Option<T>,
    {
        let w = l.width() as u64;
        let mut first = 0u64;
        while first <= u64::from(u32::MAX) {
            let n = w.min(u64::from(u32::MAX) + 1 - first) as usize;
            l.set_all(&self.pre);
            for k in 0..n {
                let ctr = (first + k as u64) as u32;
                for (i, b) in ctr.to_le_bytes().into_iter().enumerate() {
                    xor_byte(l, k, self.at + i, b);
                }
            }
            l.permute();
            for k in 0..n {
                let ctr = (first + k as u64) as u32;
                if let Some(t) = (self.accept)(ctr, squeeze(l, k)) {
                    return Some(t);
                }
            }
            first += w;
        }
        None
    }
}

/// [`Grind::run`] with keccak's permutation of this processor.
struct GrindRun<'a, F, T, const N: usize> {
    g: Grind<F>,
    out: &'a mut Option<T>,
}

impl<F: FnMut(u32, [u8; N]) -> Option<T>, T, const N: usize> BackendClosure
    for GrindRun<'_, F, T, N>
{
    fn call_once<B: Backend>(self) {
        *self.out = self.g.run(&mut Par::<B>::new());
    }
}

/// The states of keccak's backend `B`: two with the SHA3 instructions of AArch64, else one.
struct Par<B: Backend> {
    s: ParState1600<B>,
    f: ParFn1600<B>,
}

impl<B: Backend> Par<B> {
    fn new() -> Self {
        Self {
            s: Default::default(),
            f: B::get_par_f1600(),
        }
    }
}

impl<B: Backend> Lanes for Par<B> {
    #[inline(always)]
    fn width(&self) -> usize {
        self.s.len()
    }
    #[inline(always)]
    fn xor(&mut self, k: usize, j: usize, v: u64) {
        self.s[k][j] ^= v;
    }
    #[inline(always)]
    fn word(&self, k: usize, j: usize) -> u64 {
        self.s[k][j]
    }
    fn set_all(&mut self, s: &[u64; 25]) {
        for st in self.s.iter_mut() {
            *st = *s;
        }
    }
    #[inline(always)]
    fn permute(&mut self) {
        (self.f)(&mut self.s);
    }
}

impl<B: Backend> Drop for Par<B> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            for st in self.s.iter_mut() {
                zeroize::Zeroize::zeroize(st);
            }
        }
    }
}

/// Four states in the registers of AVX2, where the processor has it.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(unsafe_code)]
pub(crate) mod x86 {
    use core::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_or_si256, _mm256_set_epi64x,
        _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    use crate::gadgets::keccak::RC;

    /// The proof that the processor has AVX2, which only [`token`] makes.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Token(());

    /// A [`Token`] if the processor has AVX2 and voleith may use it (std caches the detection).
    #[inline(always)]
    pub(crate) fn token() -> Option<Token> {
        (!cfg!(voleith_portable) && (cfg!(target_feature = "avx2") || has_x86_feature!("avx2")))
            .then_some(Token(()))
    }

    /// Four states, word `j` of state `k` in `s[j][k]`, as a vector holds them.
    pub(super) struct Lanes4 {
        s: [[u64; 4]; 25],
        t: Token,
    }

    impl Lanes4 {
        pub(super) fn new(t: Token) -> Self {
            Self { s: [[0; 4]; 25], t }
        }
    }

    impl super::Lanes for Lanes4 {
        #[inline(always)]
        fn width(&self) -> usize {
            4
        }
        #[inline(always)]
        fn xor(&mut self, k: usize, j: usize, v: u64) {
            self.s[j][k] ^= v;
        }
        #[inline(always)]
        fn word(&self, k: usize, j: usize) -> u64 {
            self.s[j][k]
        }
        fn set_all(&mut self, s: &[u64; 25]) {
            for (w, &v) in self.s.iter_mut().zip(s) {
                *w = [v; 4];
            }
        }
        #[inline(always)]
        fn permute(&mut self) {
            f1600_x4(self.t, &mut self.s);
        }
        fn absorb_blocks<const R: usize>(&mut self, msgs: &[&[u8]], blocks: usize) {
            // the missing messages of a short group: zero blocks into states that are dropped
            let zero = [0u8; 0];
            let m: [&[u8]; 4] = core::array::from_fn(|k| msgs.get(k).copied().unwrap_or(&zero));
            absorb_x4::<R>(self.t, &mut self.s, m, blocks);
        }
    }

    impl Drop for Lanes4 {
        fn drop(&mut self) {
            if cfg!(feature = "zeroize") {
                zeroize::Zeroize::zeroize(self.s.as_flattened_mut());
            }
        }
    }

    /// [`super::absorb_states`] with AVX2: the four states in its registers' form for all the
    /// blocks.
    pub(super) fn absorb_states<const R: usize>(
        t: Token,
        s: &mut [[u64; 25]; 4],
        msgs: &[&[u8]; 4],
        blocks: usize,
    ) {
        let mut l = Lanes4::new(t);
        for (j, w) in l.s.iter_mut().enumerate() {
            *w = core::array::from_fn(|k| s[k][j]);
        }
        <Lanes4 as super::Lanes>::absorb_blocks::<R>(&mut l, msgs, blocks);
        for (j, w) in l.s.iter().enumerate() {
            for (k, v) in w.iter().enumerate() {
                s[k][j] = *v;
            }
        }
    }

    /// Keccak-f\[1600\] on four states, word `j` of state `k` in `s[j][k]`. Public (through
    /// `oracle`) for the assembly checker.
    #[inline(always)]
    pub(crate) fn f1600_x4(_: Token, s: &mut [[u64; 4]; 25]) {
        // SAFETY: the token shows that the processor has AVX2.
        unsafe { f1600_x4_tf(s) }
    }

    /// The first `blocks` blocks of each of `m` into the four states, the state in registers
    /// from block to block. A message shorter than that (none in a group of the same length but
    /// a short group's missing ones, which are empty) adds zero blocks.
    #[inline(always)]
    fn absorb_x4<const R: usize>(_: Token, s: &mut [[u64; 4]; 25], m: [&[u8]; 4], blocks: usize) {
        // SAFETY: the token shows that the processor has AVX2.
        unsafe { absorb_x4_tf::<R>(s, m, blocks) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn f1600_x4_tf(s: &mut [[u64; 4]; 25]) {
        let mut a = load(s);
        rounds(&mut a);
        store(s, &a);
    }

    #[target_feature(enable = "avx2")]
    fn absorb_x4_tf<const R: usize>(s: &mut [[u64; 4]; 25], m: [&[u8]; 4], blocks: usize) {
        let mut a = load(s);
        for b in 0..blocks {
            let at = b * R;
            for (j, aj) in a.iter_mut().take(R / 8).enumerate() {
                let mut w = [0u64; 4];
                for (wk, mk) in w.iter_mut().zip(m) {
                    if let Some(bytes) = mk.get(at + 8 * j..at + 8 * j + 8) {
                        *wk = u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
                    }
                }
                let v = _mm256_set_epi64x(w[3] as i64, w[2] as i64, w[1] as i64, w[0] as i64);
                *aj = _mm256_xor_si256(*aj, v);
            }
            rounds(&mut a);
        }
        store(s, &a);
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn load(s: &[[u64; 4]; 25]) -> [__m256i; 25] {
        let mut a = [_mm256_setzero_si256(); 25];
        for (v, w) in a.iter_mut().zip(s) {
            // SAFETY: each `[u64; 4]` is 32 bytes, and the load takes any alignment.
            *v = unsafe { _mm256_loadu_si256(w.as_ptr().cast::<__m256i>()) };
        }
        a
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn store(s: &mut [[u64; 4]; 25], a: &[__m256i; 25]) {
        for (w, v) in s.iter_mut().zip(a) {
            // SAFETY: as `load`.
            unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast::<__m256i>(), *v) };
        }
    }

    /// Rotates each word of `$v` left by `$n` (1 to 63).
    macro_rules! rol {
        ($v:expr, $n:literal) => {{
            let v = $v;
            _mm256_or_si256(
                _mm256_slli_epi64::<$n>(v),
                _mm256_srli_epi64::<{ 64 - $n }>(v),
            )
        }};
    }

    /// The 24 rounds, lane `x + 5y` of the four states in `a[x + 5y]` (as in
    /// `gadgets::keccak::round`).
    #[target_feature(enable = "avx2")]
    #[inline]
    fn rounds(a: &mut [__m256i; 25]) {
        for rc in RC {
            // θ (loops, not closures: a closure is compiled without AVX2)
            let mut c = [a[0]; 5];
            for (x, cx) in c.iter_mut().enumerate() {
                *cx = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[x], a[x + 5]), a[x + 10]),
                    _mm256_xor_si256(a[x + 15], a[x + 20]),
                );
            }
            let mut d = c;
            for (x, dx) in d.iter_mut().enumerate() {
                *dx = _mm256_xor_si256(c[(x + 4) % 5], rol!(c[(x + 1) % 5], 1));
            }
            // θ applied, ρ and π: lane (x, y) to (y, 2x + 3y) rotated by gadgets::keccak::RHO.
            // Into a second array: in place along the cycle of π, as keccak's own permutation
            // does it, H1 of a small commitment took 2.3 times as long on an AMD EPYC (Zen 3)
            let mut b = [a[0]; 25];
            b[0] = _mm256_xor_si256(a[0], d[0]);
            b[1] = rol!(_mm256_xor_si256(a[6], d[1]), 44);
            b[2] = rol!(_mm256_xor_si256(a[12], d[2]), 43);
            b[3] = rol!(_mm256_xor_si256(a[18], d[3]), 21);
            b[4] = rol!(_mm256_xor_si256(a[24], d[4]), 14);
            b[5] = rol!(_mm256_xor_si256(a[3], d[3]), 28);
            b[6] = rol!(_mm256_xor_si256(a[9], d[4]), 20);
            b[7] = rol!(_mm256_xor_si256(a[10], d[0]), 3);
            b[8] = rol!(_mm256_xor_si256(a[16], d[1]), 45);
            b[9] = rol!(_mm256_xor_si256(a[22], d[2]), 61);
            b[10] = rol!(_mm256_xor_si256(a[1], d[1]), 1);
            b[11] = rol!(_mm256_xor_si256(a[7], d[2]), 6);
            b[12] = rol!(_mm256_xor_si256(a[13], d[3]), 25);
            b[13] = rol!(_mm256_xor_si256(a[19], d[4]), 8);
            b[14] = rol!(_mm256_xor_si256(a[20], d[0]), 18);
            b[15] = rol!(_mm256_xor_si256(a[4], d[4]), 27);
            b[16] = rol!(_mm256_xor_si256(a[5], d[0]), 36);
            b[17] = rol!(_mm256_xor_si256(a[11], d[1]), 10);
            b[18] = rol!(_mm256_xor_si256(a[17], d[2]), 15);
            b[19] = rol!(_mm256_xor_si256(a[23], d[3]), 56);
            b[20] = rol!(_mm256_xor_si256(a[2], d[2]), 62);
            b[21] = rol!(_mm256_xor_si256(a[8], d[3]), 55);
            b[22] = rol!(_mm256_xor_si256(a[14], d[4]), 39);
            b[23] = rol!(_mm256_xor_si256(a[15], d[0]), 41);
            b[24] = rol!(_mm256_xor_si256(a[21], d[1]), 2);
            // χ and ι
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] = _mm256_xor_si256(
                        b[x + 5 * y],
                        _mm256_andnot_si256(b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]),
                    );
                }
            }
            a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    use shake::{
        Shake128, Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };

    use super::*;

    /// SHAKE of the rate `R`, 64 bytes of it.
    fn shake<const R: usize>(parts: &[&[u8]]) -> [u8; 64] {
        fn of<X: Default + Update + ExtendableOutput>(parts: &[&[u8]]) -> [u8; 64] {
            let mut h = X::default();
            for p in parts {
                h.update(p);
            }
            let mut out = [0u8; 64];
            h.finalize_xof().read(&mut out);
            out
        }
        match R {
            RATE_128 => of::<Shake128>(parts),
            RATE_256 => of::<Shake256>(parts),
            _ => unreachable!("a rate of SHAKE"),
        }
    }

    /// Every length around the block boundaries of rate `R`, groups of one to nine messages,
    /// outputs of `N` bytes.
    fn hash_many_is_shake<const R: usize, const N: usize>() {
        let mut rng = StdRng::seed_from_u64(0x7368_616b);
        for len in (0..=2 * R + 64).chain([1000, 6144, 12_288]) {
            for count in [1, 3, 4, 5, 9] {
                let msgs: Vec<Vec<u8>> = (0..count)
                    .map(|_| (0..len).map(|_| rng.random()).collect())
                    .collect();
                let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
                let mut out = vec![[0u8; N]; count];
                hash_many::<R, N>(&refs, 1, &mut out);
                for (m, o) in msgs.iter().zip(&out) {
                    assert_eq!(
                        o[..],
                        shake::<R>(&[m, &[1]])[..N],
                        "rate {R}, length {len}, {count} messages"
                    );
                }
            }
        }
    }

    #[test]
    fn hash_many_is_shake128_and_shake256() {
        hash_many_is_shake::<RATE_128, 32>();
        hash_many_is_shake::<RATE_256, 48>();
        hash_many_is_shake::<RATE_256, 64>();
    }

    /// The first counter that `accept` takes, and the hashes it saw, for prefixes that end at
    /// every place of a block (the counter and the separator in the same block or not).
    fn grind_tries_the_counters_in_order<const R: usize, const N: usize>() {
        let mut rng = StdRng::seed_from_u64(0x6772_696e);
        for len in (0..=2 * R + 4).step_by(7).chain(R - 8..=R + 2) {
            let prefix: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let (a, b) = prefix.split_at(len / 3);
            let mut seen = 0u32;
            let found = grind::<R, N, _>(&[a, b], 11, |ctr, h| {
                assert_eq!(ctr, seen, "in order");
                assert_eq!(
                    h[..],
                    shake::<R>(&[&prefix, &ctr.to_le_bytes(), &[11]])[..N]
                );
                seen += 1;
                (h[0] & 7 == 0 && ctr >= 3).then_some(ctr)
            });
            assert_eq!(found, Some(seen - 1), "rate {R}, length {len}");
        }
    }

    /// Messages of every length around two blocks of rate `R`, one to four at once, absorbed in
    /// pieces of random lengths: the hashes of [`hash_many`].
    fn sponge4_is_hash_many<const R: usize, const N: usize>()
    where
        [u8; N]: crate::level::Bytes,
    {
        let mut rng = StdRng::seed_from_u64(0x7370_6f34);
        for len in (0..=2 * R + 16).step_by(7).chain([3 * R, 3 * R + 1, 4096]) {
            for count in 1..=4 {
                let msgs: Vec<Vec<u8>> = (0..count)
                    .map(|_| (0..len).map(|_| rng.random()).collect())
                    .collect();
                let mut sponge = Sponge4::new(R);
                let mut at = 0;
                while at < len {
                    let n = rng.random_range(1..=(len - at).min(2 * R));
                    let pieces: Vec<&[u8]> = msgs.iter().map(|m| &m[at..at + n]).collect();
                    sponge.absorb(&pieces);
                    at += n;
                }
                let mut out = vec![[0u8; N]; count];
                sponge.finish(1, &mut out);
                let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
                let mut expected = vec![[0u8; N]; count];
                hash_many::<R, N>(&refs, 1, &mut expected);
                assert_eq!(out, expected, "{len} bytes, {count} states");
            }
        }
    }

    #[test]
    fn sponge4_is_hash_many_at_both_rates() {
        sponge4_is_hash_many::<RATE_128, 32>();
        sponge4_is_hash_many::<RATE_256, 48>();
    }

    #[test]
    fn grind_tries_the_counters_in_order_at_both_rates() {
        grind_tries_the_counters_in_order::<RATE_128, 16>();
        grind_tries_the_counters_in_order::<RATE_256, 24>();
        grind_tries_the_counters_in_order::<RATE_256, 32>();
    }

    /// The four states of AVX2 against keccak's permutation.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_four_states_permute_as_one() {
        let Some(t) = x86::token() else { return };
        let mut rng = StdRng::seed_from_u64(0x7834);
        let states: [[u64; 25]; 4] =
            core::array::from_fn(|_| core::array::from_fn(|_| rng.random()));
        let mut s: [[u64; 4]; 25] =
            core::array::from_fn(|j| core::array::from_fn(|k| states[k][j]));
        x86::f1600_x4(t, &mut s);
        for (k, st) in states.iter().enumerate() {
            let mut one = *st;
            Keccak::new().with_f1600(|f| f(&mut one));
            for j in 0..25 {
                assert_eq!(s[j][k], one[j], "state {k}, word {j}");
            }
        }
    }
}
