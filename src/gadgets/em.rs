//! The one-way function of FAEST-EM: the Even-Mansour construction over Rijndael with blocks and
//! keys of $`\lambda`$ bits, plain and as constraints of degree 7 (FAEST v3 specification, Sections
//! 3.1, 4.1 and 7).
//!
//! The statement is knowledge of $`k`$ with $`\mathrm{Rijndael}_x(k) \oplus k = y`$ for public
//! $`x`$ and $`y`$: Rijndael's key is the public input $`x`$, whose schedule is public, and its
//! plaintext the secret $`k`$. At $`\lambda = 128`$ Rijndael is AES-128. At 192 and 256 its blocks
//! have 6 and 8 columns, as its keys, and 12 and 14 rounds. With 8 columns ShiftRows shifts rows 2
//! and 3 by 3 and 4 places rather than 2 and 3.
//!
//! # The witness
//!
//! [`write_witness`] writes, under a [`Layout`]: $`k`$, then the state after ShiftRows of rounds
//! $`2, 4, \dots, R - 2`$ (column major, as the byte string of a block). A bit is bit `i mod 8` of
//! byte `i / 8`.
//!
//! # The constraints
//!
//! [`constrain_owf`] records, as the AES gadget does for each block ([`super::aes`]), one constraint
//! of degree 7 per byte of the state for each pair of rounds $`(2r + 1, 2r + 2)`$: the inputs of the
//! S-boxes of round $`2r + 2`$ computed forward from the state before round $`2r + 1`$ equal those
//! computed backward from the committed state after ShiftRows of round $`2r + 2`$, or in the last
//! pair from the output. The state before round 1 is $`k \oplus k_0`$, the output
//! $`k \oplus y`$, and the round keys $`k_0, \dots, k_R`$ of $`x`$ are public constants.
//!
//! The constraints of a statement that uses them must be of degree at least 7.

use super::aes::{
    bitwise_mix_columns, byte_bit, mix_column, sbox, sbox_backward, sbox_forward, xtime,
};
use crate::{
    cs::{Eval, Kernel, Lanes, Val},
    field::Field,
};

/// The witness layout of Rijndael with blocks and keys of `nst` 32-bit words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Layout {
    nst: usize,
}

impl Layout {
    /// Rijndael-128, that is AES-128: the one-way function of FAEST-EM-128.
    pub const EM128: Self = Self { nst: 4 };
    /// Rijndael-192, blocks of 192 bits: the one-way function of FAEST-EM-192.
    pub const EM192: Self = Self { nst: 6 };
    /// Rijndael-256, blocks of 256 bits: the one-way function of FAEST-EM-256.
    pub const EM256: Self = Self { nst: 8 };

    /// The bytes of $`k`$, $`x`$ and $`y`$ each: 16, 24 or 32.
    pub const fn key_bytes(&self) -> usize {
        4 * self.nst
    }

    /// The number of rounds $`R`$, 10, 12 or 14.
    pub const fn rounds(&self) -> usize {
        self.nst + 6
    }

    /// The bytes of the output, those of the key.
    pub const fn output_bytes(&self) -> usize {
        self.key_bytes()
    }

    /// The witness bits of the states, $`\ell_{enc}`$: the states after ShiftRows of the even
    /// rounds $`2, \dots, R - 2`$.
    pub const fn block_witness_bits(&self) -> usize {
        (self.rounds() / 2 - 1) * 32 * self.nst
    }

    /// The witness bits, $`\ell = \lambda + \ell_{enc}`$: 640, 1152 or 1792.
    pub const fn witness_bits(&self) -> usize {
        32 * self.nst + self.block_witness_bits()
    }

    /// The constraints that [`constrain_owf`] records: one per byte of the state and pair of rounds.
    pub const fn constraints(&self) -> usize {
        4 * self.nst * (self.rounds() / 2)
    }
}

// ---------------------------------------------------------------------------------------------
// Plain Rijndael, in time independent of the plaintext: no table and no branch on it.
// ---------------------------------------------------------------------------------------------

/// The words of the largest expanded key, Rijndael-256's $`8 \cdot 15`$.
pub(crate) const MAX_WORDS: usize = 120;

/// The offset of ShiftRows in row `row` of a state of `nst` columns: 0, 1, 2 and 3, or 0, 1, 3 and
/// 4 with 8 columns.
#[inline(always)]
pub(crate) const fn shift(nst: usize, row: usize) -> usize {
    if nst == 8 && row >= 2 { row + 1 } else { row }
}

/// The expanded key of a key of `NST` words for blocks of `NST` words into `w`, zeros on the
/// caller's stack: $`N_{st}(N_{st} + 7)`$ words of 4 bytes (Fig. 4.2), for the constraints. The
/// key is public, the input $`x`$ of the one-way function.
#[inline(always)]
pub(crate) fn expand_key<const NST: usize>(key: &[u8], w: &mut [[u8; 4]; MAX_WORDS]) {
    for (word, chunk) in w.iter_mut().zip(key.as_chunks::<4>().0).take(NST) {
        *word = *chunk;
    }
    // the round constant, doubled at each use: past 0x36 Rijndael-256 takes 0x6c, 0xd8, 0xab and
    // 0x4d
    let mut rcon = 1u8;
    for j in NST..NST * (NST + 7) {
        let mut t = w[j - 1];
        if j % NST == 0 {
            t = [sbox(t[1]), sbox(t[2]), sbox(t[3]), sbox(t[0])];
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if NST > 6 && j % NST == 4 {
            t = [sbox(t[0]), sbox(t[1]), sbox(t[2]), sbox(t[3])];
        }
        let prev = w[j - NST];
        w[j] = [
            prev[0] ^ t[0],
            prev[1] ^ t[1],
            prev[2] ^ t[2],
            prev[3] ^ t[3],
        ];
    }
}

/// The round keys of Rijndael with keys and blocks of `NST` words, one at a time: with as many
/// words of key as of block, round key r is words r `NST` to (r + 1) `NST` - 1 of the expanded key
/// (Fig. 4.2), made from round key r - 1 alone. The plain functions take them so, rather than from
/// an expanded key of up to 480 bytes, which a build without AVX2 zeroed with a call of `memset`
/// that the assembly checker does not follow.
struct RoundKeys<const NST: usize> {
    words: [[u8; 4]; NST],
    rcon: u8,
}

impl<const NST: usize> RoundKeys<NST> {
    /// Round key 0, the key.
    #[inline(always)]
    fn new(key: &[u8]) -> Self {
        let mut words = [[0u8; 4]; NST];
        for (word, chunk) in words.iter_mut().zip(key.as_chunks::<4>().0) {
            *word = *chunk;
        }
        Self { words, rcon: 1 }
    }

    /// The next round key: its word 0 from the last word of this one through RotWord, SubWord and
    /// the round constant, word 4 through SubWord with 8 words, each word plus the word `NST`
    /// before it.
    #[inline(always)]
    fn advance(&mut self) {
        let t = self.words[NST - 1];
        let t = [sbox(t[1]) ^ self.rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])];
        self.rcon = xtime(self.rcon);
        self.words[0] = xor_word(self.words[0], t);
        for i in 1..NST {
            let mut t = self.words[i - 1];
            if NST > 6 && i == 4 {
                t = [sbox(t[0]), sbox(t[1]), sbox(t[2]), sbox(t[3])];
            }
            self.words[i] = xor_word(self.words[i], t);
        }
    }
}

/// The sum of two words.
#[inline(always)]
fn xor_word(a: [u8; 4], b: [u8; 4]) -> [u8; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

/// AddRoundKey with the round key `k` on a state of `NST` columns, `B` = 4 `NST` bytes.
#[inline(always)]
fn add_round_key<const NST: usize, const B: usize>(state: &mut [u8; B], k: &[[u8; 4]; NST]) {
    for (c, word) in k.iter().enumerate() {
        for (row, &byte) in word.iter().enumerate() {
            state[4 * c + row] ^= byte;
        }
    }
}

/// SubBytes then ShiftRows.
#[inline(always)]
fn sub_shift<const NST: usize, const B: usize>(state: &mut [u8; B]) {
    let mut s = [0u8; B];
    for (o, &x) in s.iter_mut().zip(state.iter()) {
        *o = sbox(x);
    }
    for c in 0..NST {
        for r in 0..4 {
            state[4 * c + r] = s[4 * ((c + shift(NST, r)) % NST) + r];
        }
    }
}

/// MixColumns.
#[inline(always)]
fn mix_columns<const NST: usize, const B: usize>(state: &mut [u8; B]) {
    for c in 0..NST {
        let a = [
            state[4 * c],
            state[4 * c + 1],
            state[4 * c + 2],
            state[4 * c + 3],
        ];
        let b = [xtime(a[0]), xtime(a[1]), xtime(a[2]), xtime(a[3])];
        state[4 * c] = b[0] ^ a[1] ^ b[1] ^ a[2] ^ a[3];
        state[4 * c + 1] = a[0] ^ b[1] ^ a[2] ^ b[2] ^ a[3];
        state[4 * c + 2] = a[0] ^ a[1] ^ b[2] ^ a[3] ^ b[3];
        state[4 * c + 3] = a[0] ^ b[0] ^ a[1] ^ a[2] ^ b[3];
    }
}

/// The encryption of `block` under the key `key`, calling `even` with the state after ShiftRows of
/// each even round $`2, \dots, R - 2`$.
#[inline(always)]
fn encrypt<const NST: usize, const B: usize>(
    key: &[u8],
    block: &[u8; B],
    mut even: impl FnMut(&[u8; B]),
) -> [u8; B] {
    let rounds = NST + 6;
    let mut k = RoundKeys::<NST>::new(key);
    let mut s = *block;
    add_round_key::<NST, B>(&mut s, &k.words);
    for r in 1..rounds {
        sub_shift::<NST, B>(&mut s);
        if r % 2 == 0 && r < rounds - 1 {
            even(&s);
        }
        mix_columns::<NST, B>(&mut s);
        k.advance();
        add_round_key::<NST, B>(&mut s, &k.words);
    }
    sub_shift::<NST, B>(&mut s);
    k.advance();
    add_round_key::<NST, B>(&mut s, &k.words);
    s
}

/// Wipes a state or a copy of the key, secret, with the feature `zeroize`.
#[inline(always)]
fn wipe_bytes<const B: usize>(b: &mut [u8; B]) {
    if cfg!(feature = "zeroize") {
        zeroize::Zeroize::zeroize(b);
    }
}

/// The one-way function: $`\mathrm{Rijndael}_x(k) \oplus k`$ of the key $`k`$ and the input
/// $`x`$ into `output`, [`Layout::key_bytes`] bytes each. In time independent of `key`.
///
/// # Panics
/// If `key`, `input` or `output` does not have the length of `layout`.
pub fn owf(layout: &Layout, key: &[u8], input: &[u8], output: &mut [u8]) {
    assert_eq!(key.len(), layout.key_bytes(), "the key of the layout");
    assert_eq!(input.len(), layout.key_bytes(), "the input of the layout");
    assert_eq!(
        output.len(),
        layout.output_bytes(),
        "the output of the layout"
    );
    match layout.nst {
        4 => owf_inner::<4, 16>(key, input, output),
        6 => owf_inner::<6, 24>(key, input, output),
        _ => owf_inner::<8, 32>(key, input, output),
    }
    side_channel_toolkit::wipe::wipe_stack_after::<PLAIN_STACK_WIPE>();
}

#[inline(never)]
fn owf_inner<const NST: usize, const B: usize>(key: &[u8], input: &[u8], output: &mut [u8]) {
    owf_kernel::<NST, B>(key, input, output);
}

/// The work of [`owf`] for blocks of `NST` words (4, 6 or 8) and `B` = 4 `NST` bytes, without its
/// checks and the wipe of its stack after: for the probes of the assembly checker and the timing
/// screen (`examples/asmcheck_probes.rs`, `examples/timing_screen.rs`). Hidden: not part of the
/// API.
///
/// A shorter `key`, `input` or `output` gives a wrong output rather than a panic: [`owf`] checks
/// them.
#[doc(hidden)]
#[inline(always)]
pub fn owf_kernel<const NST: usize, const B: usize>(key: &[u8], input: &[u8], output: &mut [u8]) {
    let mut k = [0u8; B];
    for (a, &b) in k.iter_mut().zip(key) {
        *a = b;
    }
    let mut y = encrypt::<NST, B>(input, &k, |_| {});
    for ((o, &a), &b) in output.iter_mut().zip(&y).zip(&k) {
        *o = a ^ b;
    }
    wipe_bytes(&mut k);
    wipe_bytes(&mut y);
}

/// The bytes of stack that [`owf`] and [`write_witness`] overwrite after their work, where the
/// states and the bytes of the key may stay, several times what they use
/// (`examples/stack_depth.rs`).
const PLAIN_STACK_WIPE: usize = 4 * 1024;

/// Writes the witness of `key` and `input` ([`Layout::witness_bits`] bits) into `witness` from bit
/// `offset` on, a multiple of 8. In time independent of `key`.
///
/// # Panics
/// If `key` or `input` does not have the length of `layout`, `offset` is not a multiple of 8, or
/// the witness goes beyond `witness`.
pub fn write_witness(layout: &Layout, key: &[u8], input: &[u8], witness: &mut [u8], offset: usize) {
    assert_eq!(key.len(), layout.key_bytes(), "the key of the layout");
    assert_eq!(input.len(), layout.key_bytes(), "the input of the layout");
    assert!(offset.is_multiple_of(8), "a whole byte");
    let out = &mut witness[offset / 8..offset / 8 + layout.witness_bits() / 8];
    match layout.nst {
        4 => write_witness_inner::<4, 16>(key, input, out),
        6 => write_witness_inner::<6, 24>(key, input, out),
        _ => write_witness_inner::<8, 32>(key, input, out),
    }
    side_channel_toolkit::wipe::wipe_stack_after::<PLAIN_STACK_WIPE>();
}

#[inline(never)]
fn write_witness_inner<const NST: usize, const B: usize>(key: &[u8], input: &[u8], out: &mut [u8]) {
    let mut k = [0u8; B];
    for (a, &b) in k.iter_mut().zip(key) {
        *a = b;
    }
    let mut at = 0;
    let mut put = |bytes: &[u8]| {
        out[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    put(&k);
    let mut y = encrypt::<NST, B>(input, &k, |s| put(s));
    debug_assert_eq!(at, (32 * NST + (NST / 2 + 2) * 32 * NST) / 8);
    wipe_bytes(&mut k);
    wipe_bytes(&mut y);
}

// ---------------------------------------------------------------------------------------------
// The constraints.
// ---------------------------------------------------------------------------------------------

/// The constraints of the one-way function under `layout` (the module's notes): $`k`$ is the
/// witness bits from `offset` on, followed by the rest of the witness of [`write_witness`], `input`
/// is $`x`$ and `output` $`y`$.
///
/// # Panics
/// If `input` or `output` does not have the length of `layout`, or with a statement of degree
/// below 7.
pub fn constrain_owf<E: Eval>(
    e: &mut E,
    layout: &Layout,
    offset: usize,
    input: &[u8],
    output: &[u8],
) {
    assert_eq!(input.len(), layout.key_bytes(), "the input of the layout");
    assert_eq!(
        output.len(),
        layout.output_bytes(),
        "the output of the layout"
    );
    assert!(e.degree() >= 7, "the Rijndael constraints have degree 7");
    // the round keys of x, public
    let mut w = [[0u8; 4]; MAX_WORDS];
    match layout.nst {
        4 => expand_key::<4>(input, &mut w),
        6 => expand_key::<6>(input, &mut w),
        _ => expand_key::<8>(input, &mut w),
    }
    e.run_kernel(Owf {
        nst: layout.nst,
        offset,
        round_keys: &w,
        output,
    });
}

/// [`constrain_owf`] as a kernel of the evaluator ([`Eval::run_kernel`]), compiled once for the
/// three layouts: the number of columns is public, and so are the loops' bounds.
struct Owf<'a> {
    nst: usize,
    offset: usize,
    round_keys: &'a [[u8; 4]; MAX_WORDS],
    output: &'a [u8],
}

impl<L: Lanes> Kernel<L> for Owf<'_> {
    type Output = ();
    #[inline(always)]
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) {
        encryption(e, self.nst, self.round_keys, self.output, self.offset);
    }
}

/// Byte `i` of round key `r`, of `nst` columns.
#[inline(always)]
fn round_key_byte(w: &[[u8; 4]; MAX_WORDS], nst: usize, r: usize, i: usize) -> u8 {
    w[nst * r + i / 4][i % 4]
}

/// Bit `i` of round key `r`.
#[inline(always)]
fn round_key_bit(w: &[[u8; 4]; MAX_WORDS], nst: usize, r: usize, i: usize) -> u8 {
    (round_key_byte(w, nst, r, i / 8) >> (i % 8)) & 1
}

/// The constraints of the encryption (Fig. 7.17 with FAEST-EM's inputs): `w` holds the public
/// round keys, `offset` is the first witness bit, of $`k`$, and `output` is $`y`$.
#[inline(always)]
fn encryption<E: Eval>(
    e: &mut E,
    nst: usize,
    w: &[[u8; 4]; MAX_WORDS],
    output: &[u8],
    offset: usize,
) {
    let rounds = nst + 6;
    let (state_bits, state_bytes) = (32 * nst, 4 * nst);
    // the first committed state after k
    let states = offset + state_bits;
    // the state bits before round 1: k xor k_0
    let mut bits = e.take_vals(state_bits);
    for i in 0..state_bits {
        let v = e.add(
            e.bit(offset + i),
            e.constant_bit(round_key_bit(w, nst, 0, i)),
        );
        bits.push(v);
    }
    // the vectors of a round pair, from the evaluator, so that the frame holds no state of
    // values of degree 7
    let mut forward = e.take_vals(state_bytes);
    let mut saved = e.take_vals(state_bits);
    let mut shifted = e.take_vals(state_bits);
    let mut key_bits = e.take_vals(state_bits);
    for r in 0..rounds / 2 {
        let last = r == rounds / 2 - 1;
        // forward: the S-boxes of round 2r + 1
        forward.clear();
        for i in 0..state_bytes {
            let v = sbox_forward(e, &bits[8 * i..8 * i + 8]);
            forward.push(v);
        }
        // backward: the state after ShiftRows of round 2r + 2, from the witness or, in the last
        // pair, the output k xor y plus k_R, then InverseShiftRows on bits
        saved.clear();
        if last {
            for i in 0..state_bits {
                let c = byte_bit(output, i) ^ round_key_bit(w, nst, rounds, i);
                let v = e.add(e.bit(offset + i), e.constant_bit(c));
                saved.push(v);
            }
        } else {
            for i in 0..state_bits {
                saved.push(e.bit(states + state_bits * r + i));
            }
        }
        shifted.clear();
        for i in 0..state_bytes {
            let (c, row) = (i / 4, i % 4);
            let from = 4 * ((c + nst - shift(nst, row)) % nst) + row;
            shifted.extend_from_slice(&saved[8 * from..8 * from + 8]);
        }
        // per column: ShiftRows, MixColumns and k_{2r+1} forward, the S-box inputs of round
        // 2r + 2 backward, and the constraints of its bytes, in the order of the bytes
        for c in 0..nst {
            let x: [Val<E::L>; 4] =
                core::array::from_fn(|row| forward[4 * ((c + shift(nst, row)) % nst) + row]);
            for (row, v) in mix_column(e, &x).into_iter().enumerate() {
                let i = 4 * c + row;
                let k = <E::F as Field>::embed(round_key_byte(w, nst, 2 * r + 1, i));
                let fwd = e.add(v, e.constant(k));
                let b = sbox_backward(e, &shifted[8 * i..8 * i + 8]);
                e.constrain_zero(e.add(b, fwd));
            }
        }
        if !last {
            // the state bits before round 2r + 3: BitwiseMixColumns of the saved state, plus
            // k_{2r+2}
            key_bits.clear();
            for i in 0..state_bits {
                key_bits.push(e.constant_bit(round_key_bit(w, nst, 2 * r + 2, i)));
            }
            bitwise_mix_columns(e, nst, &saved, &key_bits, &mut bits);
        }
    }
    e.give_vals(key_bits);
    e.give_vals(shifted);
    e.give_vals(saved);
    e.give_vals(forward);
    e.give_vals(bits);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gadgets::aes;
    use alloc::{vec, vec::Vec};

    #[test]
    fn the_layouts_have_faest_em_parameters() {
        // Table 3.1 of the specification: l, and l_enc = l - lambda
        for (layout, l, constraints) in [
            (Layout::EM128, 640, 80),
            (Layout::EM192, 1152, 144),
            (Layout::EM256, 1792, 224),
        ] {
            assert_eq!(layout.witness_bits(), l);
            assert_eq!(layout.block_witness_bits(), l - 8 * layout.key_bytes());
            assert_eq!(layout.constraints(), constraints);
        }
    }

    #[test]
    fn rijndael_128_is_aes_128() {
        // y xor k = AES_x(k)
        let x: [u8; 16] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let k: [u8; 16] = core::array::from_fn(|i| (29 * i + 11) as u8);
        let mut y = [0u8; 16];
        owf(&Layout::EM128, &k, &x, &mut y);
        let mut aes_out = [0u8; 16];
        aes::owf(&aes::Layout::AES128, &x, &k, &mut aes_out);
        for i in 0..16 {
            assert_eq!(y[i] ^ k[i], aes_out[i]);
        }
    }

    /// The bytes of a hex string.
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn the_keys_of_the_known_answers() {
        // count 0 of KAT/faest_em_128s, 192s and 256s of the NIST round 3 submission: sk = x || k,
        // pk = x || y
        for (layout, sk, pk) in [
            (
                Layout::EM128,
                "91282214654CB55E7C2CACD53919604D7C9935A0B07694AA0C6D10E4DB6B1ADD",
                "91282214654CB55E7C2CACD53919604D0D059099F9081DE485B4505B390BF71E",
            ),
            (
                Layout::EM192,
                "8626ED79D451140800E03B59B956F8210E556067407D13DC7C9935A0B07694AA0C6D10E4DB6B1ADD2FD81A25CCB14803",
                "8626ED79D451140800E03B59B956F8210E556067407D13DC3B85AEE1ABD394131DDE28C0C05F679A672D04B1D71DCE7C",
            ),
            (
                Layout::EM256,
                "8626ED79D451140800E03B59B956F8210E556067407D13DC90FA9E8B872BFB8F7C9935A0B07694AA0C6D10E4DB6B1ADD2FD81A25CCB148032DCD739936737F2D",
                "8626ED79D451140800E03B59B956F8210E556067407D13DC90FA9E8B872BFB8FF6667C05051DEE8874ABB448BD1A066BFC25D2D8AD816BE26CBFDA4B238B761C",
            ),
        ] {
            let (sk, pk) = (hex(sk), hex(pk));
            let n = layout.key_bytes();
            let (x, k) = sk.split_at(n);
            let mut y = vec![0u8; n];
            owf(&layout, k, x, &mut y);
            assert_eq!(&pk[..n], x);
            assert_eq!(&pk[n..], &y[..], "y of {layout:?}");
            let mut wit = vec![0u8; layout.witness_bits() / 8];
            write_witness(&layout, k, x, &mut wit, 0);
            assert_eq!(&wit[..n], k);
        }
    }
}
