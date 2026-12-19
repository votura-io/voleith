//! Keccak-f\[1600\] on a state in `N` Boolean shares, and SHAKE128 and SHAKE256 over it.
//!
//! Each lane of 64 bits is held as two words of 32 bits, its even bits and its odd bits, so that a
//! rotation of a lane is a rotation of each word and the words are those of side-channel-toolkit's
//! masked AND on a Cortex-M4. $`\theta`$, $`\rho`$ and $`\pi`$ act on each share alone, $`\iota`$
//! adds its constant to the first share, and $`\chi`$ takes five ANDs a row of words, the AND of
//! the complement of one word with the next: 50 a round, 1,200 a permutation, each with
//! `N (N - 1) / 2` random words. The two ANDs that take a word, as the second input of one and the
//! complemented first of the next, take it as it is.
//!
//! [`Shake`] absorbs public bytes into the first share and masked bytes share by share, pads in
//! the first share, and squeezes the output in shares, or unmasked where the output becomes
//! public.

use super::Gates;
use crate::gadgets::keccak::{RC, RHO, ROUNDS};
use alloc::vec::Vec;
use side_channel_toolkit::mask::Boolean;

/// A word of 32 bits in `N` shares.
type Word<const N: usize> = Boolean<u32, N>;

/// A lane in shares: the word of its even bits, then that of its odd bits.
type Lane<const N: usize> = [Word<N>; 2];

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

/// The lane rotated left by `r` bits, `r` below 64: a rotation of each word, and for an odd `r`
/// the words exchanged.
#[inline(always)]
fn rotate<const N: usize>(l: &Lane<N>, r: u32) -> Lane<N> {
    if r.is_multiple_of(2) {
        [l[0].rotate_left(r / 2), l[1].rotate_left(r / 2)]
    } else {
        [l[1].rotate_left(r.div_ceil(2)), l[0].rotate_left(r / 2)]
    }
}

/// The XOR of two lanes.
#[inline(always)]
fn xor<const N: usize>(a: &Lane<N>, b: &Lane<N>) -> Lane<N> {
    [a[0].xor(&b[0]), a[1].xor(&b[1])]
}

/// $`\chi`$ on a row of five words: word `x` XORed with the AND of the complement of word
/// `x + 1` and word `x + 2`, the ANDs in the order of `x`.
#[inline(always)]
pub(crate) fn chi_row<G: Gates>(b: &[&G; 5], rng: &mut impl FnMut() -> u64) -> [G; 5] {
    core::array::from_fn(|x| b[x].xor(&b[(x + 1) % 5].not().and(b[(x + 2) % 5], rng)))
}

/// A state of Keccak-f\[1600\] in `N` shares, lane `x + 5y` as in the specification. Its words
/// are wiped when dropped with the feature `zeroize`.
pub struct State<const N: usize> {
    lanes: [Lane<N>; 25],
}

impl<const N: usize> State<N> {
    /// The state whose `N` shares are `shares`: their XOR is the state.
    pub fn from_shares(shares: &[[u64; 25]; N]) -> Self {
        Self {
            lanes: core::array::from_fn(|i| {
                let w: [[u32; 2]; N] = core::array::from_fn(|s| interleave(shares[s][i]));
                [
                    Boolean::from_shares(core::array::from_fn(|s| w[s][0])),
                    Boolean::from_shares(core::array::from_fn(|s| w[s][1])),
                ]
            }),
        }
    }

    /// The zero state, its shares all zero.
    pub fn zero() -> Self {
        Self::from_shares(&[[0; 25]; N])
    }

    /// The shares of the state, as `N` states.
    pub fn shares(&self) -> [[u64; 25]; N] {
        core::array::from_fn(|s| {
            core::array::from_fn(|i| {
                deinterleave([self.lanes[i][0].shares()[s], self.lanes[i][1].shares()[s]])
            })
        })
    }

    /// The state: the XOR of its shares. Only for a state that is about to become public.
    pub fn unmask(&self) -> [u64; 25] {
        core::array::from_fn(|i| {
            deinterleave([self.lanes[i][0].unmask(), self.lanes[i][1].unmask()])
        })
    }

    /// The XOR of a state in shares into this one, share by share.
    pub fn xor_shares(&mut self, shares: &[[u64; 25]; N]) {
        let other = Self::from_shares(shares);
        for (lane, o) in self.lanes.iter_mut().zip(&other.lanes) {
            *lane = xor(lane, o);
        }
    }

    /// Keccak-f\[1600\]: 24 rounds, 1,200 ANDs.
    pub fn permute(&mut self, rng: &mut impl FnMut() -> u64) {
        for r in 0..ROUNDS {
            self.round(r, rng);
        }
    }

    /// Round `r`.
    fn round(&mut self, r: usize, rng: &mut impl FnMut() -> u64) {
        // θ: the parity of each column, and what it adds to the columns beside it
        let c: [Lane<N>; 5] = core::array::from_fn(|x| {
            let a = &self.lanes;
            xor(
                &xor(&xor(&xor(&a[x], &a[x + 5]), &a[x + 10]), &a[x + 15]),
                &a[x + 20],
            )
        });
        let d: [Lane<N>; 5] =
            core::array::from_fn(|x| xor(&c[(x + 4) % 5], &rotate(&c[(x + 1) % 5], 1)));
        // ρ and π: lane (x, y) rotated to (y, 2x + 3y), so lane (nx, ny) comes from
        // (3 ny + nx, nx) modulo 5
        let b: [Lane<N>; 25] = core::array::from_fn(|i| {
            let (nx, ny) = (i % 5, i / 5);
            let (x, y) = ((3 * ny + nx) % 5, nx);
            rotate(&xor(&self.lanes[x + 5 * y], &d[x]), RHO[x + 5 * y])
        });
        // χ, row by row, each half of the lanes alone
        for y in 0..5 {
            for h in 0..2 {
                let row: [&Word<N>; 5] = core::array::from_fn(|x| &b[x + 5 * y][h]);
                let out = chi_row(&row, rng);
                for (x, w) in out.into_iter().enumerate() {
                    self.lanes[x + 5 * y][h] = w;
                }
            }
        }
        // ι
        let rc = RC_WORDS[r];
        self.lanes[0] = [
            self.lanes[0][0].xor_public(rc[0]),
            self.lanes[0][1].xor_public(rc[1]),
        ];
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
        for k in 0..len {
            for (block, share) in self.block.iter_mut().zip(shares) {
                block[self.pos] ^= share[k];
            }
            self.next_absorbed(rng);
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
        let lanes: [[u64; 25]; N] = core::array::from_fn(|s| {
            core::array::from_fn(|i| {
                if i < self.rate / 8 {
                    let bytes: [u8; 8] = self.block[s][8 * i..8 * i + 8].try_into().expect("8");
                    u64::from_le_bytes(bytes)
                } else {
                    0
                }
            })
        });
        self.state.xor_shares(&lanes);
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
        let shares = self.state.shares();
        for (block, share) in self.block.iter_mut().zip(&shares) {
            for (i, lane) in share.iter().enumerate().take(self.rate / 8) {
                block[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
            }
        }
        self.pos = 0;
    }

    /// The next byte of output, in shares.
    fn next_squeezed(&mut self, rng: &mut impl FnMut() -> u64) -> [u8; N] {
        if !self.squeezing {
            self.finish(rng);
        }
        if self.pos == self.rate {
            self.state.permute(rng);
            self.refill();
        }
        let byte = core::array::from_fn(|s| self.block[s][self.pos]);
        self.pos += 1;
        byte
    }

    /// The next `len` bytes of output in shares: byte `k` is the XOR of byte `k` of each share.
    pub fn squeeze_masked(&mut self, len: usize, rng: &mut impl FnMut() -> u64) -> [Vec<u8>; N] {
        let mut out: [Vec<u8>; N] = core::array::from_fn(|_| Vec::with_capacity(len));
        for _ in 0..len {
            let byte = self.next_squeezed(rng);
            for (o, b) in out.iter_mut().zip(byte) {
                o.push(b);
            }
        }
        out
    }

    /// The next `out.len()` bytes of output, unmasked: only for output that becomes public.
    pub fn squeeze_public(&mut self, out: &mut [u8], rng: &mut impl FnMut() -> u64) {
        for o in out {
            *o = self.next_squeezed(rng).iter().fold(0, |acc, b| acc ^ b);
        }
    }

    fn wipe_block(&mut self) {
        // the whole block, which may hold shares of secrets, whether or not `zeroize` wipes on
        // drop: a block absorbed is done with
        zeroize::Zeroize::zeroize(&mut self.block);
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
            let l: Lane<2> = {
                let w = interleave(x);
                let m = rng();
                let m = interleave(m);
                [
                    Boolean::from_shares([w[0] ^ m[0], m[0]]),
                    Boolean::from_shares([w[1] ^ m[1], m[1]]),
                ]
            };
            for r in 0..64 {
                let rot = rotate(&l, r);
                assert_eq!(
                    deinterleave([rot[0].unmask(), rot[1].unmask()]),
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
