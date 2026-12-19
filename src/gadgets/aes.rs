//! AES-128, AES-192 and AES-256 as the one-way function of FAEST v3, plain and as constraints of
//! degree 7 (FAEST v3 specification, Section 7).
//!
//! The statement is knowledge of a key $`k`$ with $`\mathrm{AES}_k(x) = y`$ for public $`x`$ and
//! $`y`$, over one block for AES-128 and two for AES-192 and AES-256, the second of input
//! $`x \oplus 1`$ (bit 0 of byte 0 flipped), as FAEST's one-way function.
//!
//! # The witness
//!
//! [`write_witness`] writes, under a [`Layout`]: the key, then each word of the expanded key that
//! SubWord makes (one per 4 or 6 words), then for each block the state after ShiftRows of rounds
//! $`2, 4, \dots, R - 2`$ (column major, as AES's byte string). A bit is bit `i mod 8` of byte
//! `i / 8`.
//!
//! # The constraints
//!
//! [`constrain_owf`] records, in this order (Fig. 7.16 and 7.17 of the specification):
//!
//! * the key schedule, two constraints of degree 2 per S-box of the schedule:
//!   $`\hat k^2 \hat w = \hat k`$ and $`\hat k \hat w^2 = \hat w`$, where $`\hat k`$ is the S-box's
//!   input and $`\hat w`$ the inverse of it recovered from the committed word, both embedded in
//!   $`\mathrm{GF}(2^\lambda)`$
//! * for each block and each pair of rounds $`(2r + 1, 2r + 2)`$, one constraint of degree 7 per
//!   byte: the inputs of the S-boxes of round $`2r + 2`$ computed forward from the state before
//!   round $`2r + 1`$ (the S-box as a polynomial of degree 7 in the conjugates of its input)
//!   equal those computed backward from the committed state after ShiftRows of round $`2r + 2`$
//!   (or from the output in the last pair), as $`x \mapsto x^{254}`$ of the inverse affine map of
//!   its bits.
//!
//! The constraints of a statement that uses them must be of degree at least 7.

use crate::{
    cs::{Eval, Kernel, Lanes, Val, Vals},
    field::Field,
};

/// The bytes of a block.
pub const BLOCK_BYTES: usize = 16;

/// The bits of a block.
pub(crate) const BLOCK_BITS: usize = 8 * BLOCK_BYTES;

/// The words of a block, $`N_{st}`$.
const NST: usize = 4;

/// The round constants $`\mathrm{Rcon}[i] = 2^i`$ in $`\mathrm{GF}(2^8)`$.
pub(crate) const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The coefficients $`\chi_0, \dots, \chi_8`$ of the affine map of the S-box over the conjugates
/// of the inverse: $`S(x) = \chi_8 + \sum_{i<8} \chi_i (x^{254})^{2^i}`$ (specification, A.2).
pub(crate) const CHI: [u8; 9] = [0x05, 0x09, 0xf9, 0x25, 0xf4, 0x01, 0xb5, 0x8f, 0x63];

/// The witness layout of AES with a key of `nk` 32-bit words over `blocks` blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Layout {
    nk: usize,
    blocks: usize,
}

impl Layout {
    /// AES-128 over one block: the one-way function of FAEST-128.
    pub const AES128: Self = Self { nk: 4, blocks: 1 };
    /// AES-192 over two blocks: the one-way function of FAEST-192.
    pub const AES192: Self = Self { nk: 6, blocks: 2 };
    /// AES-256 over two blocks: the one-way function of FAEST-256.
    pub const AES256: Self = Self { nk: 8, blocks: 2 };

    /// The bytes of the key, 16, 24 or 32.
    pub const fn key_bytes(&self) -> usize {
        4 * self.nk
    }

    /// The number of blocks.
    pub const fn blocks(&self) -> usize {
        self.blocks
    }

    /// The number of rounds $`R`$, 10, 12 or 14.
    pub const fn rounds(&self) -> usize {
        self.nk + 6
    }

    /// The bytes of the output, 16 per block.
    pub const fn output_bytes(&self) -> usize {
        BLOCK_BYTES * self.blocks
    }

    /// The 32-bit words of the expanded key, $`4(R + 1)`$.
    pub(crate) const fn key_words(&self) -> usize {
        NST * (self.rounds() + 1)
    }

    /// Whether word `j` of the expanded key comes out of SubWord.
    pub(crate) const fn is_subword(&self, j: usize) -> bool {
        j.is_multiple_of(self.nk) || (self.nk > 6 && j % self.nk == 4)
    }

    /// The S-boxes of the key schedule, $`S_{ke}`$: 40, 32 or 52.
    pub const fn key_sboxes(&self) -> usize {
        let mut n = 0;
        let mut j = self.nk;
        while j < self.key_words() {
            if self.is_subword(j) {
                n += 4;
            }
            j += 1;
        }
        n
    }

    /// The witness bits of the key schedule, $`\ell_{ke}`$: the key and the words out of SubWord.
    pub const fn key_witness_bits(&self) -> usize {
        8 * self.key_bytes() + 8 * self.key_sboxes()
    }

    /// The witness bits of a block, $`\ell_{enc}`$: the states after ShiftRows of the even rounds
    /// $`2, \dots, R - 2`$.
    pub const fn block_witness_bits(&self) -> usize {
        (self.rounds() / 2 - 1) * BLOCK_BITS
    }

    /// The witness bits, $`\ell = \ell_{ke} + \beta \ell_{enc}`$.
    pub const fn witness_bits(&self) -> usize {
        self.key_witness_bits() + self.blocks * self.block_witness_bits()
    }

    /// The constraints that [`constrain_owf`] records: $`2 S_{ke}`$ and 8 per S-box of the even
    /// rounds' inputs of each block.
    pub const fn constraints(&self) -> usize {
        2 * self.key_sboxes() + self.blocks * BLOCK_BYTES * (self.rounds() / 2)
    }

    /// The period of the round constants among the S-boxes of the key schedule: one per subword,
    /// every other subword with AES-256.
    pub(crate) const fn rcon_every(&self) -> usize {
        if self.nk == 8 { 8 } else { 4 }
    }

    /// The bits of the expanded key between the words that consecutive subwords read.
    pub(crate) const fn subword_step(&self) -> usize {
        if self.nk == 6 { 192 } else { 128 }
    }
}

// ---------------------------------------------------------------------------------------------
// Plain AES, in time independent of the key and of the data: no table and no branch on them.
// ---------------------------------------------------------------------------------------------

/// The product in $`\mathrm{GF}(2^8) = \mathrm{GF}(2)[x]/(x^8 + x^4 + x^3 + x + 1)`$.
#[inline(always)]
fn gf256_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut r) = (a, 0u8);
    for i in 0..8 {
        r ^= a & 0u8.wrapping_sub((b >> i) & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
    }
    r
}

/// $`2x`$ in $`\mathrm{GF}(2^8)`$.
#[inline(always)]
pub(crate) fn xtime(a: u8) -> u8 {
    (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7))
}

/// The S-box: the affine map of $`x^{254}`$.
#[inline(always)]
pub(crate) fn sbox(x: u8) -> u8 {
    // x^254 = x^2 x^4 x^8 x^16 x^32 x^64 x^128
    let mut sq = gf256_mul(x, x);
    let mut inv = sq;
    for _ in 0..6 {
        sq = gf256_mul(sq, sq);
        inv = gf256_mul(inv, sq);
    }
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

/// The words of the largest expanded key, AES-256's $`4 \cdot 15`$.
const MAX_KEY_WORDS: usize = 60;

/// The expanded key of a key of `NK` words into `w`, zeros on the caller's stack: $`4(N_k + 7)`$
/// words of 4 bytes, those of AES-128 and AES-192 followed by the zeros. Every bound a constant, so
/// that no branch or address depends on the key, nor on a layout read from memory. In place: an
/// expanded key returned by value was copied, 240 bytes that a build without AVX2 left to
/// `memcpy`, a call that the assembly checker does not follow.
#[inline(always)]
fn expand_key<const NK: usize>(key: &[u8], w: &mut [[u8; 4]; MAX_KEY_WORDS]) {
    // the words of the key, without an index that could panic
    for (word, chunk) in w.iter_mut().zip(key.as_chunks::<4>().0).take(NK) {
        *word = *chunk;
    }
    // the round constant, doubled at each use rather than read from a table, so that no index
    // can fail a bounds check
    let mut rcon = 1u8;
    for j in NK..NST * (NK + 7) {
        let mut t = w[j - 1];
        if j % NK == 0 {
            t = [sbox(t[1]), sbox(t[2]), sbox(t[3]), sbox(t[0])];
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if NK > 6 && j % NK == 4 {
            t = [sbox(t[0]), sbox(t[1]), sbox(t[2]), sbox(t[3])];
        }
        let prev = w[j - NK];
        w[j] = [
            prev[0] ^ t[0],
            prev[1] ^ t[1],
            prev[2] ^ t[2],
            prev[3] ^ t[3],
        ];
    }
}

/// AddRoundKey with round key `r`.
#[inline(always)]
fn add_round_key(state: &mut [u8; 16], w: &[[u8; 4]; MAX_KEY_WORDS], r: usize) {
    for c in 0..NST {
        for row in 0..4 {
            state[4 * c + row] ^= w[NST * r + c][row];
        }
    }
}

/// SubBytes then ShiftRows.
#[inline(always)]
fn sub_shift(state: &mut [u8; 16]) {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = sbox(state[i]);
    }
    for c in 0..NST {
        for r in 0..4 {
            state[4 * c + r] = s[4 * ((c + r) % NST) + r];
        }
    }
}

/// MixColumns.
#[inline(always)]
fn mix_columns(state: &mut [u8; 16]) {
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

/// The encryption of `block` under the expanded key `w` of a key of `NK` words, calling `even`
/// with the state after ShiftRows of each even round $`2, \dots, R - 2`$.
#[inline(always)]
fn encrypt<const NK: usize>(
    w: &[[u8; 4]; MAX_KEY_WORDS],
    block: &[u8; 16],
    mut even: impl FnMut(&[u8; 16]),
) -> [u8; 16] {
    let rounds = NK + 6;
    let mut s = *block;
    add_round_key(&mut s, w, 0);
    for r in 1..rounds {
        sub_shift(&mut s);
        if r % 2 == 0 && r < rounds - 1 {
            even(&s);
        }
        mix_columns(&mut s);
        add_round_key(&mut s, w, r);
    }
    sub_shift(&mut s);
    add_round_key(&mut s, w, rounds);
    s
}

/// The input of block `b`: `input`, or `input` with bit 0 flipped for the second block.
#[inline(always)]
pub(crate) fn block_input(input: &[u8; 16], b: usize) -> [u8; 16] {
    let mut x = *input;
    x[0] ^= u8::from(b == 1);
    x
}

/// Wipes the expanded key, secret, with the feature `zeroize`.
#[inline(always)]
fn wipe_words(w: &mut [[u8; 4]; MAX_KEY_WORDS]) {
    if cfg!(feature = "zeroize") {
        zeroize::Zeroize::zeroize(w);
    }
}

/// The one-way function: the blocks $`\mathrm{AES}_k(x)`$, and $`\mathrm{AES}_k(x \oplus 1)`$ for
/// AES-192 and AES-256, into `output` ([`Layout::output_bytes`]). In time independent of `key`.
///
/// # Panics
/// If `key` or `output` does not have the length of `layout`.
pub fn owf(layout: &Layout, key: &[u8], input: &[u8; 16], output: &mut [u8]) {
    assert_eq!(key.len(), layout.key_bytes(), "the key of the layout");
    assert_eq!(
        output.len(),
        layout.output_bytes(),
        "the output of the layout"
    );
    match layout.nk {
        4 => owf_inner::<4>(key, input, output),
        6 => owf_inner::<6>(key, input, output),
        _ => owf_inner::<8>(key, input, output),
    }
    side_channel_toolkit::wipe::wipe_stack_after::<PLAIN_STACK_WIPE>();
}

#[inline(never)]
fn owf_inner<const NK: usize>(key: &[u8], input: &[u8; 16], output: &mut [u8]) {
    owf_kernel::<NK>(key, input, output);
}

/// The work of [`owf`] for a key of `NK` words (4, 6 or 8), without its checks and the wipe of
/// its stack after: for the probes of the assembly checker and the timing screen
/// (`examples/asmcheck_probes.rs`, `examples/timing_screen.rs`). Hidden: not part of the API.
///
/// A shorter `key` or `output` gives a wrong output rather than a panic: [`owf`] checks them.
#[doc(hidden)]
#[inline(always)]
pub fn owf_kernel<const NK: usize>(key: &[u8], input: &[u8; 16], output: &mut [u8]) {
    let mut w = [[0u8; 4]; MAX_KEY_WORDS];
    expand_key::<NK>(key, &mut w);
    // the blocks one after the other rather than in a loop: LLVM kept the loop's flag in the low
    // byte of a register whose other bytes held a secret, a branch on a secret to the assembly
    // checker, which follows whole registers (x86-64)
    let (blocks, _) = output.as_chunks_mut::<BLOCK_BYTES>();
    if let Some(out) = blocks.first_mut() {
        *out = encrypt::<NK>(&w, input, |_| {});
    }
    if NK != 4
        && let Some(out) = blocks.get_mut(1)
    {
        *out = encrypt::<NK>(&w, &block_input(input, 1), |_| {});
    }
    wipe_words(&mut w);
}

/// The bytes of stack that [`owf`] and [`write_witness`] overwrite after their work, where the
/// states and the bytes of the key may stay, several times what they use
/// (`examples/stack_depth.rs`).
const PLAIN_STACK_WIPE: usize = 4 * 1024;

/// Writes the witness of `key` and `input` ([`Layout::witness_bits`] bits) into `witness` from bit
/// `offset` on, a multiple of 8. In time independent of `key`.
///
/// # Panics
/// If `key` does not have the length of `layout`, `offset` is not a multiple of 8, or the witness
/// goes beyond `witness`.
pub fn write_witness(
    layout: &Layout,
    key: &[u8],
    input: &[u8; 16],
    witness: &mut [u8],
    offset: usize,
) {
    assert_eq!(key.len(), layout.key_bytes(), "the key of the layout");
    assert!(offset.is_multiple_of(8), "a whole byte");
    let out = &mut witness[offset / 8..offset / 8 + layout.witness_bits() / 8];
    match layout.nk {
        4 => write_witness_inner::<4>(key, input, out),
        6 => write_witness_inner::<6>(key, input, out),
        _ => write_witness_inner::<8>(key, input, out),
    }
    side_channel_toolkit::wipe::wipe_stack_after::<PLAIN_STACK_WIPE>();
}

#[inline(never)]
fn write_witness_inner<const NK: usize>(key: &[u8], input: &[u8; 16], out: &mut [u8]) {
    let layout = Layout {
        nk: NK,
        blocks: if NK == 4 { 1 } else { 2 },
    };
    let mut w = [[0u8; 4]; MAX_KEY_WORDS];
    expand_key::<NK>(key, &mut w);
    let mut at = 0;
    let mut put = |bytes: &[u8]| {
        out[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    put(key);
    for (j, word) in w.iter().enumerate().take(layout.key_words()).skip(NK) {
        if layout.is_subword(j) {
            put(word);
        }
    }
    for b in 0..layout.blocks {
        encrypt::<NK>(&w, &block_input(input, b), |s| put(s));
    }
    debug_assert_eq!(at, layout.witness_bits() / 8);
    wipe_words(&mut w);
}

// ---------------------------------------------------------------------------------------------
// The constraints.
// ---------------------------------------------------------------------------------------------

/// The constraints of the one-way function under `layout` (the module's notes): the key is the
/// witness bits from `offset` on, followed by the rest of the witness of [`write_witness`], and
/// `input` is $`x`$ and `output` $`y`$ ([`Layout::output_bytes`]).
///
/// # Panics
/// If `output` does not have the length of `layout`, or with a statement of degree below 7.
pub fn constrain_owf<E: Eval>(
    e: &mut E,
    layout: &Layout,
    offset: usize,
    input: &[u8; 16],
    output: &[u8],
) {
    assert_eq!(
        output.len(),
        layout.output_bytes(),
        "the output of the layout"
    );
    assert!(e.degree() >= 7, "the AES constraints have degree 7");
    e.run_kernel(Owf {
        layout,
        offset,
        input,
        output,
    });
}

/// [`constrain_owf`] as a kernel of the evaluator ([`Eval::run_kernel`]): compiled with the
/// instructions of the products where the evaluators of `prove` and `verify` detect them at run
/// time, everything that it calls inline.
struct Owf<'a> {
    layout: &'a Layout,
    offset: usize,
    input: &'a [u8; 16],
    output: &'a [u8],
}

impl<L: Lanes> Kernel<L> for Owf<'_> {
    type Output = ();
    #[inline(always)]
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) {
        let layout = self.layout;
        let k = key_schedule(e, layout, self.offset);
        for b in 0..layout.blocks {
            let w = self.offset + layout.key_witness_bits() + b * layout.block_witness_bits();
            let out = &self.output[BLOCK_BYTES * b..BLOCK_BYTES * (b + 1)];
            encryption(e, layout, &k, &block_input(self.input, b), out, w);
        }
        e.give_vals(k);
    }
}

/// Bit `i` of a byte string.
#[inline(always)]
pub(crate) fn byte_bit(bytes: &[u8], i: usize) -> u8 {
    (bytes[i / 8] >> (i % 8)) & 1
}

/// ByteCombine: $`\sum_i \beta^i b_i`$ of eight values of bits.
#[inline(always)]
fn combine<E: Eval>(e: &E, bits: &[Val<E::L>]) -> Val<E::L> {
    let mut acc = bits[0];
    for (b, &v) in bits.iter().enumerate().skip(1) {
        acc = e.add(acc, e.scale(v, <E::F as Field>::BETA[b]));
    }
    acc
}

/// SquareBits: the bits of the square of the byte of bits `x` (Fig. 7.5).
#[inline(always)]
fn square_bits<E: Eval>(e: &E, x: &[Val<E::L>]) -> [Val<E::L>; 8] {
    let add = |a: Val<E::L>, b: Val<E::L>| e.add(a, b);
    [
        add(add(x[0], x[4]), x[6]),
        add(add(x[4], x[6]), x[7]),
        add(x[1], x[5]),
        add(add(x[4], x[5]), add(x[6], x[7])),
        add(add(x[2], x[4]), x[7]),
        add(x[5], x[6]),
        add(x[3], x[5]),
        add(x[6], x[7]),
    ]
}

/// The conjugates $`x, x^2, \dots, x^{128}`$ of the byte of bits `x`, embedded (Fig. 7.5).
#[inline(always)]
fn conjugates<E: Eval>(e: &E, x: &[Val<E::L>]) -> [Val<E::L>; 8] {
    let mut bits: [Val<E::L>; 8] = x.try_into().expect("8 bits");
    let mut out = [Val::default(); 8];
    for (j, slot) in out.iter_mut().enumerate() {
        *slot = combine(e, &bits);
        if j < 7 {
            bits = square_bits(e, &bits);
        }
    }
    out
}

/// InverseAffine of a byte of bits (Fig. 7.6):
/// $`y_j = x_{j-1} + x_{j-3} + x_{j-6} + c_j`$ (indices mod 8), $`c = \mathtt{0x05}`$.
#[inline(always)]
fn inverse_affine<E: Eval>(e: &E, x: &[Val<E::L>]) -> [Val<E::L>; 8] {
    core::array::from_fn(|j| {
        let v = e.add(e.add(x[(j + 7) % 8], x[(j + 5) % 8]), x[(j + 2) % 8]);
        if j == 0 || j == 2 {
            e.add(v, e.constant_bit(1))
        } else {
            v
        }
    })
}

/// The S-box forward on a byte of bits, degree 7 (Fig. 7.7, `ZK.SBoxEval`):
/// $`\zeta_8 + \sum_i \zeta_i \prod_{k \ne i} x^{2^k}`$ in prefix products.
#[inline(always)]
pub(super) fn sbox_forward<E: Eval>(e: &E, x: &[Val<E::L>]) -> Val<E::L> {
    let s = conjugates(e, x);
    let zeta = |i: usize| <E::F as Field>::embed(CHI[i]);
    let p1: [Val<E::L>; 4] = core::array::from_fn(|i| e.mul(s[2 * i], s[2 * i + 1]));
    let f1: [Val<E::L>; 4] = core::array::from_fn(|i| {
        e.add(
            e.scale(s[2 * i + 1], zeta(2 * i)),
            e.scale(s[2 * i], zeta(2 * i + 1)),
        )
    });
    let p2: [Val<E::L>; 2] = core::array::from_fn(|i| e.mul(p1[2 * i], p1[2 * i + 1]));
    let f2: [Val<E::L>; 2] = core::array::from_fn(|i| {
        e.add(
            e.mul(f1[2 * i], p1[2 * i + 1]),
            e.mul(f1[2 * i + 1], p1[2 * i]),
        )
    });
    let sum = e.add(e.mul(f2[0], p2[1]), e.mul(f2[1], p2[0]));
    e.add(sum, e.constant(zeta(8)))
}

/// The input of the S-box backward from the byte of bits `x` of its output, degree 7 (Fig. 7.7,
/// `ZK.InverseSBoxEval`): $`y^{254}`$ of $`y`$ the inverse affine map of `x`.
#[inline(always)]
pub(super) fn sbox_backward<E: Eval>(e: &E, x: &[Val<E::L>]) -> Val<E::L> {
    let y = inverse_affine(e, x);
    let s = conjugates(e, &y);
    let mut acc = e.mul(s[1], s[2]);
    for &v in &s[3..] {
        acc = e.mul(acc, v);
    }
    acc
}

/// The forward and backward key schedule and its constraints (Fig. 7.14 to 7.16): returns the
/// bits of the $`R + 1`$ round keys, a vector of the evaluator, to give back.
#[inline(always)]
fn key_schedule<E: Eval>(e: &mut E, layout: &Layout, offset: usize) -> Vals<E::L> {
    let nk = layout.nk;
    let words = layout.key_words();
    // KeyExpFwd: the key, then each word out of SubWord from the witness, the others the sum of
    // the words Nk and 1 before
    let mut k = e.take_vals(32 * words);
    for i in 0..32 * nk {
        k.push(e.bit(offset + i));
    }
    let mut iwd = offset + 32 * nk;
    for j in nk..words {
        if layout.is_subword(j) {
            for i in 0..32 {
                k.push(e.bit(iwd + i));
            }
            iwd += 32;
        } else {
            for i in 0..32 {
                let v = e.add(k[32 * (j - nk) + i], k[32 * (j - 1) + i]);
                k.push(v);
            }
        }
    }
    // KeyExpBkwd: the inverses of the S-box inputs, from the committed words, the words Nk
    // before and the round constants
    let ske = layout.key_sboxes();
    let x = offset + 32 * nk;
    let mut wbar = e.take_vals(8 * ske);
    let mut iwd = 0;
    for j in 0..ske {
        let xt: [Val<E::L>; 8] = core::array::from_fn(|i| {
            let v = e.add(e.bit(x + 8 * j + i), k[iwd + 8 * (j % 4) + i]);
            if j % layout.rcon_every() == 0 {
                let c = (RCON[j / layout.rcon_every()] >> i) & 1;
                e.add(v, e.constant_bit(c))
            } else {
                v
            }
        });
        wbar.extend_from_slice(&inverse_affine(e, &xt));
        if j % 4 == 3 {
            iwd += layout.subword_step();
        }
    }
    // KeyExpCstrnts: per S-box, k^2 w = k and k w^2 = w, k the input (of the word before, rotated
    // by RotWord where it applies) and w the inverse
    let mut iwd = 32 * (nk - 1);
    for jj in 0..ske / 4 {
        let rot = nk != 8 || jj % 2 == 0;
        for r in 0..4 {
            let rp = if rot { (r + 1) % 4 } else { r };
            let kb = &k[iwd + 8 * rp..iwd + 8 * rp + 8];
            let wb = &wbar[8 * (4 * jj + r)..8 * (4 * jj + r) + 8];
            inverse_constraints(e, kb, wb);
        }
        iwd += layout.subword_step();
    }
    e.give_vals(wbar);
    k
}

/// The constraints that the byte of bits `w` is the inverse of the byte of bits `k`:
/// $`\hat k^2 \hat w = \hat k`$ and $`\hat k \hat w^2 = \hat w`$ (Fig. 7.16).
#[inline(always)]
fn inverse_constraints<E: Eval>(e: &mut E, k: &[Val<E::L>], w: &[Val<E::L>]) {
    let k_hat = combine(e, k);
    let k_sq = combine(e, &square_bits(e, k));
    let w_hat = combine(e, w);
    let w_sq = combine(e, &square_bits(e, w));
    let z0 = e.add(e.mul(k_sq, w_hat), k_hat);
    e.constrain_zero(z0);
    let z1 = e.add(e.mul(k_hat, w_sq), w_hat);
    e.constrain_zero(z1);
}

/// The constraints of one block (Fig. 7.17): `k` holds the bits of the round keys, `w` is the
/// first witness bit of the block's committed states.
#[inline(always)]
fn encryption<E: Eval>(
    e: &mut E,
    layout: &Layout,
    k: &[Val<E::L>],
    input: &[u8; 16],
    output: &[u8],
    w: usize,
) {
    let rounds = layout.rounds();
    // the state bits before round 1: input xor k_0
    let mut bits = e.take_vals(BLOCK_BITS);
    for (i, &ki) in k[..BLOCK_BITS].iter().enumerate() {
        bits.push(e.add(e.constant_bit(byte_bit(input, i)), ki));
    }
    // the vectors of a round pair, from the evaluator, so that the frame holds no state of
    // values of degree 7
    let mut forward = e.take_vals(BLOCK_BYTES);
    let mut saved = e.take_vals(BLOCK_BITS);
    let mut shifted = e.take_vals(BLOCK_BITS);
    for r in 0..rounds / 2 {
        let last = r == rounds / 2 - 1;
        // forward: the S-boxes of round 2r + 1
        forward.clear();
        for i in 0..BLOCK_BYTES {
            let v = sbox_forward(e, &bits[8 * i..8 * i + 8]);
            forward.push(v);
        }
        // backward: the state after ShiftRows of round 2r + 2, from the witness or, in the last
        // pair, the output plus k_R, then InverseShiftRows on bits
        saved.clear();
        if last {
            let rk = &k[BLOCK_BITS * rounds..BLOCK_BITS * (rounds + 1)];
            for (i, &ki) in rk.iter().enumerate() {
                saved.push(e.add(e.constant_bit(byte_bit(output, i)), ki));
            }
        } else {
            for i in 0..BLOCK_BITS {
                saved.push(e.bit(w + BLOCK_BITS * r + i));
            }
        }
        shifted.clear();
        for i in 0..BLOCK_BYTES {
            let (c, row) = (i / 4, i % 4);
            let from = 4 * ((c + NST - row) % NST) + row;
            shifted.extend_from_slice(&saved[8 * from..8 * from + 8]);
        }
        // per column: ShiftRows, MixColumns and k_{2r+1} forward, the S-box inputs of round
        // 2r + 2 backward, and the constraints of its bytes, in the order of the bytes
        let rk = &k[BLOCK_BITS * (2 * r + 1)..BLOCK_BITS * (2 * r + 2)];
        for c in 0..NST {
            let x: [Val<E::L>; 4] =
                core::array::from_fn(|row| forward[4 * ((c + row) % NST) + row]);
            for (row, v) in mix_column(e, &x).into_iter().enumerate() {
                let i = 4 * c + row;
                let fwd = e.add(v, combine(e, &rk[8 * i..8 * i + 8]));
                let b = sbox_backward(e, &shifted[8 * i..8 * i + 8]);
                e.constrain_zero(e.add(b, fwd));
            }
        }
        if !last {
            // the state bits before round 2r + 3: BitwiseMixColumns of the saved state, plus
            // k_{2r+2}
            let rk = &k[BLOCK_BITS * (2 * r + 2)..BLOCK_BITS * (2 * r + 3)];
            bitwise_mix_columns(e, NST, &saved, rk, &mut bits);
        }
    }
    e.give_vals(shifted);
    e.give_vals(saved);
    e.give_vals(forward);
    e.give_vals(bits);
}

/// BitwiseMixColumns of the state bits `s` of `nst` columns plus the round key bits `rk` (Fig. 7.9
/// and 7.12), into `out`, which it empties first.
#[inline(always)]
pub(super) fn bitwise_mix_columns<E: Eval>(
    e: &E,
    nst: usize,
    s: &[Val<E::L>],
    rk: &[Val<E::L>],
    out: &mut Vals<E::L>,
) {
    out.clear();
    for c in 0..nst {
        let a = |row: usize| &s[32 * c + 8 * row..32 * c + 8 * row + 8];
        for row in 0..4 {
            let (r1, r2, r3) = ((row + 1) % 4, (row + 2) % 4, (row + 3) % 4);
            let (b0, b1) = (xtime_bits(e, a(row)), xtime_bits(e, a(r1)));
            for t in 0..8 {
                let v = e.add(
                    e.add(b0[t], a(r1)[t]),
                    e.add(e.add(b1[t], a(r2)[t]), a(r3)[t]),
                );
                out.push(e.add(v, rk[32 * c + 8 * row + t]));
            }
        }
    }
}

/// MixColumns of one column of bytes $`x`$ (Fig. 7.8): $`(2, 3, 1, 1)`$ and its rotations.
#[inline(always)]
pub(super) fn mix_column<E: Eval>(e: &E, x: &[Val<E::L>; 4]) -> [Val<E::L>; 4] {
    let nu2 = <E::F as Field>::embed(2);
    let nu3 = <E::F as Field>::embed(3);
    [
        e.add(
            e.add(e.scale(x[0], nu2), e.scale(x[1], nu3)),
            e.add(x[2], x[3]),
        ),
        e.add(
            e.add(x[0], e.scale(x[1], nu2)),
            e.add(e.scale(x[2], nu3), x[3]),
        ),
        e.add(
            e.add(x[0], x[1]),
            e.add(e.scale(x[2], nu2), e.scale(x[3], nu3)),
        ),
        e.add(
            e.add(e.scale(x[0], nu3), x[1]),
            e.add(x[2], e.scale(x[3], nu2)),
        ),
    ]
}

/// The bits of $`2a`$ for the byte of bits `a` (Fig. 7.9):
/// $`(a_7, a_0 + a_7, a_1, a_2 + a_7, a_3 + a_7, a_4, a_5, a_6)`$.
#[inline(always)]
pub(super) fn xtime_bits<E: Eval>(e: &E, a: &[Val<E::L>]) -> [Val<E::L>; 8] {
    [
        a[7],
        e.add(a[0], a[7]),
        a[1],
        e.add(a[2], a[7]),
        e.add(a[3], a[7]),
        a[4],
        a[5],
        a[6],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};

    #[test]
    fn the_layouts_have_faest_v3s_parameters() {
        // Table 3.3 of the specification
        for (layout, ske, l_ke, l_enc, l, constraints) in [
            (Layout::AES128, 40, 448, 512, 960, 1121 - 960 - 1),
            (Layout::AES192, 32, 448, 640, 1728, 1985 - 1728 - 1),
            (Layout::AES256, 52, 672, 768, 2208, 2537 - 2208 - 1),
        ] {
            assert_eq!(layout.key_sboxes(), ske);
            assert_eq!(layout.key_witness_bits(), l_ke);
            assert_eq!(layout.block_witness_bits(), l_enc);
            assert_eq!(layout.witness_bits(), l);
            assert_eq!(layout.constraints(), constraints);
        }
    }

    #[test]
    fn the_sbox_and_the_square_bits() {
        // FIPS 197: S(0x00) = 0x63, S(0x01) = 0x7c, S(0x53) = 0xed
        assert_eq!(sbox(0x00), 0x63);
        assert_eq!(sbox(0x01), 0x7c);
        assert_eq!(sbox(0x53), 0xed);
        // the S-box is a permutation
        let mut seen = [false; 256];
        for x in 0..=255u8 {
            seen[sbox(x) as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn plain_aes_matches_the_aes_crate() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for _ in 0..20 {
            let block: [u8; 16] = core::array::from_fn(|_| next());
            let k16: [u8; 16] = core::array::from_fn(|_| next());
            let k24: [u8; 24] = core::array::from_fn(|_| next());
            let k32: [u8; 32] = core::array::from_fn(|_| next());
            let mut out = [0u8; 16];
            owf(&Layout::AES128, &k16, &block, &mut out);
            let mut b = block.into();
            aes::Aes128::new(&k16.into()).encrypt_block(&mut b);
            assert_eq!(out, <[u8; 16]>::from(b));
            for (layout, key) in [(Layout::AES192, &k24[..]), (Layout::AES256, &k32[..])] {
                let mut out = [0u8; 32];
                owf(&layout, key, &block, &mut out);
                for (i, half) in out.as_chunks::<16>().0.iter().enumerate() {
                    let mut b = block_input(&block, i).into();
                    if key.len() == 24 {
                        aes::Aes192::new(key.try_into().expect("24")).encrypt_block(&mut b);
                    } else {
                        aes::Aes256::new(key.try_into().expect("32")).encrypt_block(&mut b);
                    }
                    assert_eq!(half, <[u8; 16]>::from(b).as_slice());
                }
            }
        }
    }
}
