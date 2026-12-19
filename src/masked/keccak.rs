//! Keccak-f\[1600\] on a state in `N` Boolean shares, and SHAKE128 and SHAKE256 over it.
//!
//! Each lane of 64 bits is held as two words of 32 bits, its even bits and its odd bits, so that a
//! rotation of a lane is a rotation of each word and the words are those of side-channel-toolkit's
//! masked AND on a Cortex-M4. $`\theta`$, $`\rho`$ and $`\pi`$ run on each share alone
//! (`per_share`), and $`\chi`$ takes five ANDs a row of words: word `x` becomes
//! $`b_x \oplus b_{x+2} \oplus (b_{x+1} \wedge b_{x+2})`$, which is
//! $`b_x \oplus (\neg b_{x+1} \wedge b_{x+2})`$ with the complement folded into the sum, so that no
//! share is copied to be complemented. 50 ANDs a round, 1,200 a permutation, each with
//! `N (N - 1) / 2` random words, then the sums share by share, $`\iota`$ in the first share.
//!
//! [`Shake`] absorbs public bytes into the first share and masked bytes share by share, pads in
//! the first share, and squeezes the output in shares, or unmasked where the output becomes
//! public.

#[cfg(test)]
use super::Gates;
use super::{and_words, per_share};
use crate::gadgets::keccak::{RC, RHO, ROUNDS};
use alloc::{boxed::Box, vec::Vec};

/// The even bits of `x` packed into a word, then the odd bits: bit `2k` of `x` is bit `k` of the
/// first word, bit `2k + 1` bit `k` of the second.
#[inline(always)]
pub(crate) const fn interleave(x: u64) -> [u32; 2] {
    let (mut e, mut o) = (0u32, 0u32);
    let mut k = 0;
    while k < 32 {
        e |= (((x >> (2 * k)) & 1) as u32) << k;
        o |= (((x >> (2 * k + 1)) & 1) as u32) << k;
        k += 1;
    }
    [e, o]
}

/// The lane of a pair of words of [`interleave`].
#[inline(always)]
pub(crate) const fn deinterleave(w: [u32; 2]) -> u64 {
    let mut x = 0u64;
    let mut k = 0;
    while k < 32 {
        x |= ((w[0] >> k) as u64 & 1) << (2 * k);
        x |= ((w[1] >> k) as u64 & 1) << (2 * k + 1);
        k += 1;
    }
    x
}

/// The round constants of $`\iota`$, interleaved.
const RC_WORDS: [[u32; 2]; ROUNDS] = {
    let mut out = [[0u32; 2]; ROUNDS];
    let mut r = 0;
    while r < ROUNDS {
        out[r] = interleave(RC[r]);
        r += 1;
    }
    out
};

/// An interleaved lane rotated left by `r` bits, `r` below 64: a rotation of each word, and for
/// an odd `r` the words exchanged.
#[inline(always)]
fn rotate(l: [u32; 2], r: u32) -> [u32; 2] {
    if r.is_multiple_of(2) {
        [l[0].rotate_left(r / 2), l[1].rotate_left(r / 2)]
    } else {
        [l[1].rotate_left(r.div_ceil(2)), l[0].rotate_left(r / 2)]
    }
}

/// The XOR of two interleaved lanes.
#[inline(always)]
fn xor(a: [u32; 2], b: [u32; 2]) -> [u32; 2] {
    [a[0] ^ b[0], a[1] ^ b[1]]
}

/// $`\chi`$ on a row of five words, over [`Gates`] for the check of the probing model: the five
/// ANDs, then the sums, as [`State`] computes them.
#[cfg(test)]
pub(crate) fn chi_row<G: Gates>(b: &[&G; 5], rng: &mut impl FnMut() -> u64) -> [G; 5] {
    let t: [G; 5] = core::array::from_fn(|x| b[(x + 1) % 5].and(b[(x + 2) % 5], rng));
    core::array::from_fn(|x| b[x].xor(b[(x + 2) % 5]).xor(&t[x]))
}

/// χ on a row of five words in shares, into `out`, as [`State`] computes it: for the simulation of
/// the compiled code.
pub fn chi_words<const N: usize>(
    row: &[[u32; N]; 5],
    rng: &mut impl FnMut() -> u64,
    out: &mut [[u32; N]; 5],
) {
    let mut t = [[0u32; N]; 5];
    for (x, tx) in t.iter_mut().enumerate() {
        and_words(&row[(x + 1) % 5], &row[(x + 2) % 5], rng, tx);
    }
    per_share::<N>(|s| {
        for x in 0..5 {
            out[x][s] = row[x][s] ^ row[(x + 2) % 5][s] ^ t[x][s];
        }
    });
}

/// The words of a state: word `2 i + h` is half `h` of lane `i`, its even bits for `h` 0 and its
/// odd bits for `h` 1, each in shares.
type Words<const N: usize> = [[u32; N]; 50];

/// $`\theta`$, $`\rho`$ and $`\pi`$ on share `s` of `a` into share `s` of `b`.
#[inline(always)]
fn linear<const N: usize>(a: &Words<N>, b: &mut Words<N>, s: usize) {
    let lane = |i: usize| [a[2 * i][s], a[2 * i + 1][s]];
    // θ: the parity of each column, and what it adds to the columns beside it
    let c: [[u32; 2]; 5] = core::array::from_fn(|x| {
        xor(
            xor(xor(xor(lane(x), lane(x + 5)), lane(x + 10)), lane(x + 15)),
            lane(x + 20),
        )
    });
    let d: [[u32; 2]; 5] = core::array::from_fn(|x| xor(c[(x + 4) % 5], rotate(c[(x + 1) % 5], 1)));
    // ρ and π: lane (x, y) rotated to (y, 2x + 3y), so lane (nx, ny) comes from (3 ny + nx, nx)
    // modulo 5
    for i in 0..25 {
        let (nx, ny) = (i % 5, i / 5);
        let (x, y) = ((3 * ny + nx) % 5, nx);
        let v = rotate(xor(lane(x + 5 * y), d[x]), RHO[x + 5 * y]);
        b[2 * i][s] = v[0];
        b[2 * i + 1][s] = v[1];
    }
}

/// A state of Keccak-f\[1600\] in `N` shares, lane `x + 5y` as in the specification, each lane two
/// words of 32 bits. Its words are on the heap, so that a move of the state copies no share (a copy
/// of the words, the shares of each side by side, put two shares of a word on the memory bus in a
/// row), and they are wiped when dropped with the feature `zeroize`.
pub struct State<const N: usize> {
    w: Box<Words<N>>,
}

impl<const N: usize> State<N> {
    /// The state whose `N` shares are `shares`: their XOR is the state.
    pub fn from_shares(shares: &[[u64; 25]; N]) -> Self {
        let mut state = Self::zero();
        state.xor_shares(shares);
        state
    }

    /// The zero state, its shares all zero.
    pub fn zero() -> Self {
        Self {
            w: Box::new([[0u32; N]; 50]),
        }
    }

    /// The shares of the state, as `N` states.
    pub fn shares(&self) -> [[u64; 25]; N] {
        let mut out = [[0u64; 25]; N];
        per_share::<N>(|s| {
            for (i, lane) in out[s].iter_mut().enumerate() {
                *lane = deinterleave([self.w[2 * i][s], self.w[2 * i + 1][s]]);
            }
        });
        out
    }

    /// The state: the XOR of its shares. Only for a state that is about to become public.
    pub fn unmask(&self) -> [u64; 25] {
        core::array::from_fn(|i| {
            let fold = |h: usize| self.w[2 * i + h].iter().fold(0, |acc, v| acc ^ v);
            deinterleave([fold(0), fold(1)])
        })
    }

    /// The XOR of a state in shares into this one, share by share.
    pub fn xor_shares(&mut self, shares: &[[u64; 25]; N]) {
        let w = &mut *self.w;
        per_share::<N>(|s| {
            for (i, &lane) in shares[s].iter().enumerate() {
                let [e, o] = interleave(lane);
                w[2 * i][s] ^= e;
                w[2 * i + 1][s] ^= o;
            }
        });
    }

    /// Keccak-f\[1600\]: 24 rounds, 1,200 ANDs.
    pub fn permute(&mut self, rng: &mut impl FnMut() -> u64) {
        for r in 0..ROUNDS {
            self.round(r, rng);
        }
    }

    /// Round `r`.
    fn round(&mut self, r: usize, rng: &mut impl FnMut() -> u64) {
        let mut b = [[0u32; N]; 50];
        let a = &*self.w;
        per_share::<N>(|s| linear(a, &mut b, s));
        // χ's ANDs, in place, then its sums with ι, share by share
        let mut t = [[0u32; N]; 50];
        for y in 0..5 {
            for h in 0..2 {
                for x in 0..5 {
                    let (i, j) = (2 * ((x + 1) % 5 + 5 * y) + h, 2 * ((x + 2) % 5 + 5 * y) + h);
                    and_words(&b[i], &b[j], rng, &mut t[2 * (x + 5 * y) + h]);
                }
            }
        }
        let rc = RC_WORDS[r];
        let w = &mut *self.w;
        per_share::<N>(|s| {
            for y in 0..5 {
                for h in 0..2 {
                    for x in 0..5 {
                        let k = 2 * (x + 5 * y) + h;
                        w[k][s] = b[k][s] ^ b[2 * ((x + 2) % 5 + 5 * y) + h][s] ^ t[k][s];
                    }
                }
            }
            if s == 0 {
                w[0][0] ^= rc[0];
                w[1][0] ^= rc[1];
            }
        });
        wipe(&mut b);
        wipe(&mut t);
    }
}

/// Wipes words in shares, share by share, with the feature `zeroize`.
#[inline(always)]
fn wipe<const N: usize, const W: usize>(w: &mut [[u32; N]; W]) {
    if cfg!(feature = "zeroize") {
        per_share::<N>(|s| {
            for word in w.iter_mut() {
                zeroize::Zeroize::zeroize(&mut word[s]);
            }
        });
    }
}

impl<const N: usize> Drop for State<N> {
    fn drop(&mut self) {
        wipe(&mut self.w);
    }
}

/// The rate of SHAKE128 in bytes.
pub const RATE128: usize = 168;

/// The rate of SHAKE256 in bytes.
pub const RATE256: usize = 136;

/// SHAKE128 or SHAKE256 on a state in `N` shares, over public and masked input. Its block is
/// wiped when dropped with the feature `zeroize`.
pub struct Shake<const N: usize> {
    state: State<N>,
    /// The block being absorbed or squeezed, share by share, of `rate` bytes.
    block: [[u8; RATE128]; N],
    rate: usize,
    /// The next byte of the block.
    pos: usize,
    squeezing: bool,
}

impl<const N: usize> Shake<N> {
    /// SHAKE128.
    pub fn shake128() -> Self {
        Self::new(RATE128)
    }

    /// SHAKE256.
    pub fn shake256() -> Self {
        Self::new(RATE256)
    }

    fn new(rate: usize) -> Self {
        Self {
            state: State::zero(),
            block: [[0; RATE128]; N],
            rate,
            pos: 0,
            squeezing: false,
        }
    }

    /// Absorbs public bytes, into the first share.
    ///
    /// # Panics
    /// After the first squeeze.
    pub fn absorb_public(&mut self, data: &[u8], rng: &mut impl FnMut() -> u64) {
        assert!(!self.squeezing, "absorbing after squeezing");
        for &byte in data {
            self.block[0][self.pos] ^= byte;
            self.next_absorbed(rng);
        }
    }

    /// Absorbs bytes in shares: byte `k` of the input is the XOR of byte `k` of each share.
    ///
    /// # Panics
    /// If the shares differ in length, or after the first squeeze.
    pub fn absorb_masked(&mut self, shares: &[&[u8]; N], rng: &mut impl FnMut() -> u64) {
        assert!(!self.squeezing, "absorbing after squeezing");
        let len = shares[0].len();
        assert!(
            shares.iter().all(|s| s.len() == len),
            "shares of one length"
        );
        let mut at = 0;
        while at < len {
            let n = (len - at).min(self.rate - self.pos);
            let (pos, block) = (self.pos, &mut self.block);
            per_share::<N>(|s| {
                for (b, &x) in block[s][pos..pos + n]
                    .iter_mut()
                    .zip(&shares[s][at..at + n])
                {
                    *b ^= x;
                }
            });
            at += n;
            self.pos += n;
            if self.pos == self.rate {
                self.absorb_block(rng);
            }
        }
    }

    /// One more byte absorbed: the block into the state when it is full.
    #[inline(always)]
    fn next_absorbed(&mut self, rng: &mut impl FnMut() -> u64) {
        self.pos += 1;
        if self.pos == self.rate {
            self.absorb_block(rng);
        }
    }

    /// The block into the state, share by share, and the permutation.
    fn absorb_block(&mut self, rng: &mut impl FnMut() -> u64) {
        let (rate, block, w) = (self.rate, &self.block, &mut *self.state.w);
        per_share::<N>(|s| {
            for i in 0..rate / 8 {
                let bytes: [u8; 8] = block[s][8 * i..8 * i + 8].try_into().expect("8");
                let [e, o] = interleave(u64::from_le_bytes(bytes));
                w[2 * i][s] ^= e;
                w[2 * i + 1][s] ^= o;
            }
        });
        self.state.permute(rng);
        self.wipe_block();
        self.pos = 0;
    }

    /// The padding of SHAKE, its domain bits `1111` and the bits of the padding, then the first
    /// block of output in shares.
    fn finish(&mut self, rng: &mut impl FnMut() -> u64) {
        self.block[0][self.pos] ^= 0x1f;
        self.block[0][self.rate - 1] ^= 0x80;
        self.absorb_block(rng);
        self.squeezing = true;
        self.refill();
    }

    /// The first `rate` bytes of the state's shares into the block.
    fn refill(&mut self) {
        let (rate, block, w) = (self.rate, &mut self.block, &*self.state.w);
        per_share::<N>(|s| {
            for i in 0..rate / 8 {
                let lane = deinterleave([w[2 * i][s], w[2 * i + 1][s]]);
                block[s][8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
            }
        });
        self.pos = 0;
    }

    /// The next `n` bytes of output in shares, into `out` from `at` on, at most to the end of the
    /// block.
    fn squeeze_some(&mut self, out: &mut [Vec<u8>; N], n: usize, rng: &mut impl FnMut() -> u64) {
        if !self.squeezing {
            self.finish(rng);
        }
        if self.pos == self.rate {
            self.state.permute(rng);
            self.refill();
        }
        let n = n.min(self.rate - self.pos);
        let (pos, block) = (self.pos, &self.block);
        per_share::<N>(|s| out[s].extend_from_slice(&block[s][pos..pos + n]));
        self.pos += n;
    }

    /// The next `len` bytes of output in shares: byte `k` is the XOR of byte `k` of each share.
    pub fn squeeze_masked(&mut self, len: usize, rng: &mut impl FnMut() -> u64) -> [Vec<u8>; N] {
        let mut out: [Vec<u8>; N] = core::array::from_fn(|_| Vec::with_capacity(len));
        while out[0].len() < len {
            let n = len - out[0].len();
            self.squeeze_some(&mut out, n, rng);
        }
        out
    }

    /// The next `out.len()` bytes of output, unmasked: only for output that becomes public.
    pub fn squeeze_public(&mut self, out: &mut [u8], rng: &mut impl FnMut() -> u64) {
        let shares = self.squeeze_masked(out.len(), rng);
        for (k, o) in out.iter_mut().enumerate() {
            *o = shares.iter().fold(0, |acc, s| acc ^ s[k]);
        }
    }

    fn wipe_block(&mut self) {
        // the whole block, which may hold shares of secrets, whether or not `zeroize` wipes on
        // drop: a block absorbed is done with. Share by share.
        let block = &mut self.block;
        per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut block[s]));
    }
}

impl<const N: usize> Drop for Shake<N> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            self.wipe_block();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gadgets::keccak, masked::test_rng};
    use shake::{
        Shake128, Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };
    use side_channel_toolkit::mask::Boolean;

    /// `x` in `N` shares, the first `N - 1` random.
    fn share<const N: usize>(x: &[u64; 25], rng: &mut impl FnMut() -> u64) -> [[u64; 25]; N] {
        let mut s = [[0u64; 25]; N];
        let mut first = *x;
        for share in s.iter_mut().skip(1) {
            *share = core::array::from_fn(|_| rng());
            for (f, v) in first.iter_mut().zip(share.iter()) {
                *f ^= v;
            }
        }
        s[0] = first;
        s
    }

    #[test]
    fn interleaving_and_rotations() {
        let mut rng = test_rng(1);
        for _ in 0..100 {
            let x = rng();
            assert_eq!(deinterleave(interleave(x)), x);
            for r in 0..64 {
                assert_eq!(
                    deinterleave(rotate(interleave(x), r)),
                    x.rotate_left(r),
                    "rotation by {r}"
                );
            }
        }
    }

    fn permutation<const N: usize>() {
        let mut rng = test_rng(N as u64);
        for _ in 0..4 {
            let x: [u64; 25] = core::array::from_fn(|_| rng());
            let mut masked = State::<N>::from_shares(&share::<N>(&x, &mut rng));
            masked.permute(&mut rng);
            let mut plain = x;
            for r in 0..ROUNDS {
                plain = keccak::round(&plain, r);
            }
            assert_eq!(masked.unmask(), plain);
            let shares = masked.shares();
            let folded: [u64; 25] =
                core::array::from_fn(|i| shares.iter().fold(0, |acc, s| acc ^ s[i]));
            assert_eq!(folded, plain);
        }
        // the zero state
        let mut masked = State::<N>::zero();
        masked.permute(&mut rng);
        let mut plain = [0u64; 25];
        for r in 0..ROUNDS {
            plain = keccak::round(&plain, r);
        }
        assert_eq!(masked.unmask(), plain);
    }

    #[test]
    fn the_permutation_unmasks_to_keccak_f1600() {
        permutation::<2>();
        permutation::<3>();
        permutation::<4>();
    }

    /// The words of the state and of the check of the probing model compute the same shares from
    /// the same random words.
    fn chi_alike<const N: usize>() {
        let mut rng = test_rng(7 + N as u64);
        for _ in 0..50 {
            let row: [[u32; N]; 5] =
                core::array::from_fn(|_| core::array::from_fn(|_| rng() as u32));
            let seed = rng();
            let mut out = [[0u32; N]; 5];
            chi_words(&row, &mut test_rng(seed), &mut out);
            let masked: [Boolean<u32, N>; 5] =
                core::array::from_fn(|x| Boolean::from_shares(row[x]));
            let refs: [&Boolean<u32, N>; 5] = core::array::from_fn(|x| &masked[x]);
            let gates = chi_row(&refs, &mut test_rng(seed));
            for x in 0..5 {
                assert_eq!(*gates[x].shares(), out[x]);
            }
            let plain: [u32; 5] = core::array::from_fn(|x| row[x].iter().fold(0, |acc, v| acc ^ v));
            for x in 0..5 {
                let expect = plain[x] ^ (!plain[(x + 1) % 5] & plain[(x + 2) % 5]);
                assert_eq!(out[x].iter().fold(0, |acc, v| acc ^ v), expect);
            }
        }
    }

    #[test]
    fn chi_of_the_state_is_that_of_the_probing_check() {
        chi_alike::<2>();
        chi_alike::<3>();
    }

    /// SHAKE of a masked prefix then a public suffix, against RustCrypto's.
    fn shakes<const N: usize>() {
        let mut rng = test_rng(10 + N as u64);
        for (secret_len, public_len) in [
            (0, 0),
            (1, 0),
            (32, 7),
            (135, 1),
            (136, 0),
            (167, 1),
            (168, 0),
            (169, 200),
            (300, 33),
        ] {
            let secret: Vec<u8> = (0..secret_len).map(|_| rng() as u8).collect();
            let public: Vec<u8> = (0..public_len).map(|_| rng() as u8).collect();
            let mut shares: [Vec<u8>; N] =
                core::array::from_fn(|_| (0..secret_len).map(|_| rng() as u8).collect());
            for k in 0..secret_len {
                shares[0][k] = secret[k] ^ shares[1..].iter().fold(0, |acc, s| acc ^ s[k]);
            }
            let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..]);
            for wide in [false, true] {
                let mut expect = [0u8; 400];
                if wide {
                    let mut h = Shake256::default();
                    h.update(&secret);
                    h.update(&public);
                    h.finalize_xof().read(&mut expect);
                } else {
                    let mut h = Shake128::default();
                    h.update(&secret);
                    h.update(&public);
                    h.finalize_xof().read(&mut expect);
                }
                let mut masked = if wide {
                    Shake::<N>::shake256()
                } else {
                    Shake::<N>::shake128()
                };
                masked.absorb_masked(&refs, &mut rng);
                masked.absorb_public(&public, &mut rng);
                let out = masked.squeeze_masked(200, &mut rng);
                let unmasked: Vec<u8> = (0..200)
                    .map(|k| out.iter().fold(0, |acc, s| acc ^ s[k]))
                    .collect();
                assert_eq!(
                    unmasked,
                    expect[..200],
                    "{secret_len} + {public_len}, wide {wide}"
                );
                let mut rest = [0u8; 200];
                masked.squeeze_public(&mut rest, &mut rng);
                assert_eq!(
                    rest,
                    expect[200..],
                    "{secret_len} + {public_len}, wide {wide}"
                );
            }
        }
    }

    #[test]
    fn shake_unmasks_to_rustcrypto() {
        shakes::<2>();
        shakes::<3>();
    }
}
