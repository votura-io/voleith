//! AES and Rijndael on a state in `N` Boolean shares, bitsliced: the one-way functions of FAEST
//! and FAEST-EM, with their witnesses in shares.
//!
//! A state is eight words of 32 bits, word `b` holding bit `b` of each byte, byte `p` at bit `p`:
//! one block of AES, two side by side (FAEST-192 and FAEST-256 encrypt two blocks under one key),
//! or one block of Rijndael's 24 or 32 bytes. The S-box is the circuit of Boyar, Peralta and Calik
//! as the `aes` crate writes it, 32 ANDs and 81 XORs on the eight words, every AND
//! side-channel-toolkit's AND of Ishai, Sahai and Wagner, so that it is correct at zero, which
//! FAEST v3's keys may give the S-box. The complements of its constant `0x63` go to the first
//! share. ShiftRows, MixColumns and the sums act on each share alone, and a public round key on
//! the first share. With AES's key in shares, the key schedule takes each SubWord through the same
//! circuit, four bytes at a time.
//!
//! [`aes`] and [`em`] give the witness and the output of the one-way functions in shares: once
//! unmasked, the bytes of `gadgets::aes::write_witness` and `gadgets::em::write_witness` and of
//! their `owf`.

use super::Gates;
use crate::gadgets::{aes as plain, em as plain_em};
use alloc::{vec, vec::Vec};
use side_channel_toolkit::mask::Boolean;

/// A word of 32 bits in `N` shares.
type Word<const N: usize> = Boolean<u32, N>;

/// A bitsliced state in shares: word `b` holds bit `b` of each byte.
type Slices<const N: usize> = [Word<N>; 8];

/// The S-box circuit of Boyar, Peralta and Calik, without the complements of its constant: the
/// `sub_bytes` of the `aes` crate's fixsliced AES, over [`Gates`]. Word `b` of `state` holds bit
/// `b` of each byte.
#[inline(always)]
pub(crate) fn sbox_circuit<G: Gates>(state: &[G; 8], rng: &mut impl FnMut() -> u64) -> [G; 8] {
    // the circuit of Boyar, Peralta and Calik, as the `aes` crate writes it
    let u7 = &state[0];
    let u6 = &state[1];
    let u5 = &state[2];
    let u4 = &state[3];
    let u3 = &state[4];
    let u2 = &state[5];
    let u1 = &state[6];
    let u0 = &state[7];
    let y14 = Gates::xor(u3, u5);
    let y13 = Gates::xor(u0, u6);
    let y12 = Gates::xor(&y13, &y14);
    let t1 = Gates::xor(u4, &y12);
    let y15 = Gates::xor(&t1, u5);
    let t2 = Gates::and(&y12, &y15, rng);
    let y6 = Gates::xor(&y15, u7);
    let y20 = Gates::xor(&t1, u1);
    let y9 = Gates::xor(u0, u3);
    let y11 = Gates::xor(&y20, &y9);
    let t12 = Gates::and(&y9, &y11, rng);
    let y7 = Gates::xor(u7, &y11);
    let y8 = Gates::xor(u0, u5);
    let t0 = Gates::xor(u1, u2);
    let y10 = Gates::xor(&y15, &t0);
    let y17 = Gates::xor(&y10, &y11);
    let t13 = Gates::and(&y14, &y17, rng);
    let t14 = Gates::xor(&t13, &t12);
    let y19 = Gates::xor(&y10, &y8);
    let t15 = Gates::and(&y8, &y10, rng);
    let t16 = Gates::xor(&t15, &t12);
    let y16 = Gates::xor(&t0, &y11);
    let y21 = Gates::xor(&y13, &y16);
    let t7 = Gates::and(&y13, &y16, rng);
    let y18 = Gates::xor(u0, &y16);
    let y1 = Gates::xor(&t0, u7);
    let y4 = Gates::xor(&y1, u3);
    let t5 = Gates::and(&y4, u7, rng);
    let t6 = Gates::xor(&t5, &t2);
    let t18 = Gates::xor(&t6, &t16);
    let t22 = Gates::xor(&t18, &y19);
    let y2 = Gates::xor(&y1, u0);
    let t10 = Gates::and(&y2, &y7, rng);
    let t11 = Gates::xor(&t10, &t7);
    let t20 = Gates::xor(&t11, &t16);
    let t24 = Gates::xor(&t20, &y18);
    let y5 = Gates::xor(&y1, u6);
    let t8 = Gates::and(&y5, &y1, rng);
    let t9 = Gates::xor(&t8, &t7);
    let t19 = Gates::xor(&t9, &t14);
    let t23 = Gates::xor(&t19, &y21);
    let y3 = Gates::xor(&y5, &y8);
    let t3 = Gates::and(&y3, &y6, rng);
    let t4 = Gates::xor(&t3, &t2);
    let t17 = Gates::xor(&t4, &y20);
    let t21 = Gates::xor(&t17, &t14);
    let t26 = Gates::and(&t21, &t23, rng);
    let t27 = Gates::xor(&t24, &t26);
    let t31 = Gates::xor(&t22, &t26);
    let t25 = Gates::xor(&t21, &t22);
    let t28 = Gates::and(&t25, &t27, rng);
    let t29 = Gates::xor(&t28, &t22);
    let z14 = Gates::and(&t29, &y2, rng);
    let z5 = Gates::and(&t29, &y7, rng);
    let t30 = Gates::xor(&t23, &t24);
    let t32 = Gates::and(&t31, &t30, rng);
    let t33 = Gates::xor(&t32, &t24);
    let t35 = Gates::xor(&t27, &t33);
    let t36 = Gates::and(&t24, &t35, rng);
    let t38 = Gates::xor(&t27, &t36);
    let t39 = Gates::and(&t29, &t38, rng);
    let t40 = Gates::xor(&t25, &t39);
    let t43 = Gates::xor(&t29, &t40);
    let z3 = Gates::and(&t43, &y16, rng);
    let tc12 = Gates::xor(&z3, &z5);
    let z12 = Gates::and(&t43, &y13, rng);
    let z13 = Gates::and(&t40, &y5, rng);
    let z4 = Gates::and(&t40, &y1, rng);
    let tc6 = Gates::xor(&z3, &z4);
    let t34 = Gates::xor(&t23, &t33);
    let t37 = Gates::xor(&t36, &t34);
    let t41 = Gates::xor(&t40, &t37);
    let z8 = Gates::and(&t41, &y10, rng);
    let z17 = Gates::and(&t41, &y8, rng);
    let t44 = Gates::xor(&t33, &t37);
    let z0 = Gates::and(&t44, &y15, rng);
    let z9 = Gates::and(&t44, &y12, rng);
    let z10 = Gates::and(&t37, &y3, rng);
    let z1 = Gates::and(&t37, &y6, rng);
    let tc5 = Gates::xor(&z1, &z0);
    let tc11 = Gates::xor(&tc6, &tc5);
    let z11 = Gates::and(&t33, &y4, rng);
    let t42 = Gates::xor(&t29, &t33);
    let t45 = Gates::xor(&t42, &t41);
    let z7 = Gates::and(&t45, &y17, rng);
    let tc8 = Gates::xor(&z7, &tc6);
    let z16 = Gates::and(&t45, &y14, rng);
    let z6 = Gates::and(&t42, &y11, rng);
    let tc16 = Gates::xor(&z6, &tc8);
    let z15 = Gates::and(&t42, &y9, rng);
    let tc20 = Gates::xor(&z15, &tc16);
    let tc1 = Gates::xor(&z15, &z16);
    let tc2 = Gates::xor(&z10, &tc1);
    let tc21 = Gates::xor(&tc2, &z11);
    let tc3 = Gates::xor(&z9, &tc2);
    let s0 = Gates::xor(&tc3, &tc16);
    let s3 = Gates::xor(&tc3, &tc11);
    let s1 = Gates::xor(&s3, &tc16);
    let tc13 = Gates::xor(&z13, &tc1);
    let z2 = Gates::and(&t33, u7, rng);
    let tc4 = Gates::xor(&z0, &z2);
    let tc7 = Gates::xor(&z12, &tc4);
    let tc9 = Gates::xor(&z8, &tc7);
    let tc10 = Gates::xor(&tc8, &tc9);
    let tc17 = Gates::xor(&z14, &tc10);
    let s5 = Gates::xor(&tc21, &tc17);
    let tc26 = Gates::xor(&tc17, &tc20);
    let s2 = Gates::xor(&tc26, &z17);
    let tc14 = Gates::xor(&tc4, &tc12);
    let tc18 = Gates::xor(&tc13, &tc14);
    let s6 = Gates::xor(&tc10, &tc18);
    let s7 = Gates::xor(&z12, &tc18);
    let s4 = Gates::xor(&tc14, &s3);
    [s7, s6, s5, s4, s3, s2, s1, s0]
}

/// The S-box of AES on eight words: the circuit, then the complements of bits 0, 1, 5 and 6, the
/// constant `0x63`, on the first share.
#[inline(always)]
pub(crate) fn sbox<G: Gates>(state: &[G; 8], rng: &mut impl FnMut() -> u64) -> [G; 8] {
    let mut s = sbox_circuit(state, rng);
    for b in [0, 1, 5, 6] {
        s[b] = s[b].not();
    }
    s
}

/// Bit `b` of byte `p` of `bytes` as bit `p` of word `b`, for up to 32 bytes.
#[inline(always)]
fn bitslice(bytes: &[u8]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (p, &byte) in bytes.iter().enumerate().take(32) {
        for (b, word) in w.iter_mut().enumerate() {
            *word |= u32::from((byte >> b) & 1) << p;
        }
    }
    w
}

/// The bytes of eight words of [`bitslice`] into `out`, as many as it holds.
#[inline(always)]
fn unbitslice(w: &[u32; 8], out: &mut [u8]) {
    for (p, o) in out.iter_mut().enumerate().take(32) {
        let mut byte = 0u8;
        for (b, word) in w.iter().enumerate() {
            // bit p of the word, cut to its byte on purpose
            byte |= (((word >> p) & 1) as u8) << b;
        }
        *o = byte;
    }
}

/// The state of bytes in shares: share `s` of byte `p` is `shares[s][p]`.
fn slices<const N: usize>(shares: &[&[u8]; N]) -> Slices<N> {
    let w: [[u32; 8]; N] = core::array::from_fn(|s| bitslice(shares[s]));
    core::array::from_fn(|b| Boolean::from_shares(core::array::from_fn(|s| w[s][b])))
}

/// The first `len` bytes of the state, share by share.
fn bytes<const N: usize>(x: &Slices<N>, len: usize) -> [Vec<u8>; N] {
    core::array::from_fn(|s| {
        let w: [u32; 8] = core::array::from_fn(|b| x[b].shares()[s]);
        let mut out = vec![0u8; len];
        unbitslice(&w, &mut out);
        out
    })
}

/// `f`, a map that is linear over $`\mathrm{GF}(2)`$ with no constant, on each share alone.
fn per_share<const N: usize>(x: &Slices<N>, f: impl Fn([u32; 8]) -> [u32; 8]) -> Slices<N> {
    let out: [[u32; 8]; N] =
        core::array::from_fn(|s| f(core::array::from_fn(|b| x[b].shares()[s])));
    core::array::from_fn(|b| Boolean::from_shares(core::array::from_fn(|s| out[s][b])))
}

/// The sum of two states, share by share.
fn add<const N: usize>(a: &Slices<N>, b: &Slices<N>) -> Slices<N> {
    core::array::from_fn(|i| a[i].xor(&b[i]))
}

/// The sum with a public state, in the first share.
fn add_public<const N: usize>(a: &Slices<N>, k: &[u32; 8]) -> Slices<N> {
    core::array::from_fn(|i| a[i].xor_public(k[i]))
}

/// The offset of ShiftRows in row `row` of a state of `nst` columns: 0, 1, 2 and 3, or 0, 1, 3
/// and 4 with 8 columns.
const fn shift(nst: usize, row: usize) -> usize {
    if nst == 8 && row >= 2 { row + 1 } else { row }
}

/// ShiftRows on `blocks` blocks of `nst` columns side by side, as a permutation of the bytes: byte
/// `p` of the output is byte `perm[p]` of the input.
const fn shift_rows(nst: usize, blocks: usize) -> [u8; 32] {
    let mut perm = [0u8; 32];
    let mut p = 0;
    while p < 32 {
        perm[p] = p as u8;
        p += 1;
    }
    let len = 4 * nst;
    let mut k = 0;
    while k < blocks {
        let mut c = 0;
        while c < nst {
            let mut r = 0;
            while r < 4 {
                perm[k * len + 4 * c + r] = (k * len + 4 * ((c + shift(nst, r)) % nst) + r) as u8;
                r += 1;
            }
            c += 1;
        }
        k += 1;
    }
    perm
}

/// The bits of `x` permuted: bit `p` of the result is bit `perm[p]` of `x`.
#[inline(always)]
fn permute_bits(x: u32, perm: &[u8; 32]) -> u32 {
    let mut out = 0;
    for (p, &from) in perm.iter().enumerate() {
        out |= ((x >> from) & 1) << p;
    }
    out
}

/// Row `r` of each column takes row `r + k` of the same column, `k` from 1 to 3: the rows of a
/// column are the four bits of a nibble.
#[inline(always)]
fn rotate_rows(x: u32, k: u32) -> u32 {
    let low = (0xf >> k) * 0x1111_1111u32;
    ((x >> k) & low) | ((x << (4 - k)) & !low)
}

/// MixColumns on the eight words of one share.
#[inline(always)]
fn mix_columns(s: [u32; 8]) -> [u32; 8] {
    // 2 times each byte: its bits shifted up, the top bit reduced by 0x1b
    let x = [
        s[7],
        s[0] ^ s[7],
        s[1],
        s[2] ^ s[7],
        s[3] ^ s[7],
        s[4],
        s[5],
        s[6],
    ];
    core::array::from_fn(|b| {
        x[b] ^ rotate_rows(s[b], 1)
            ^ rotate_rows(x[b], 1)
            ^ rotate_rows(s[b], 2)
            ^ rotate_rows(s[b], 3)
    })
}

/// The bytes of AES-256's expanded key, the largest: 60 words.
const KEY_SCHEDULE_BYTES: usize = 240;

/// SubWord on a word in shares.
fn sub_word<const N: usize>(t: &[[u8; 4]; N], rng: &mut impl FnMut() -> u64) -> [[u8; 4]; N] {
    let refs: [&[u8]; N] = core::array::from_fn(|s| &t[s][..]);
    let out = bytes(&sbox(&slices(&refs), rng), 4);
    core::array::from_fn(|s| [out[s][0], out[s][1], out[s][2], out[s][3]])
}

/// The expanded key of an AES key of `nk` words in shares: its `4 (nk + 7)` words, share `s` in
/// `w[s]`, word `j` at bytes `4 j` to `4 j + 3`.
fn expand_key<const N: usize>(
    nk: usize,
    key: &[&[u8]; N],
    rng: &mut impl FnMut() -> u64,
) -> [[u8; KEY_SCHEDULE_BYTES]; N] {
    let mut w = [[0u8; KEY_SCHEDULE_BYTES]; N];
    for (ws, k) in w.iter_mut().zip(key) {
        ws[..4 * nk].copy_from_slice(k);
    }
    let mut rcon = 1u8;
    for j in nk..4 * (nk + 7) {
        let mut t: [[u8; 4]; N] =
            core::array::from_fn(|s| core::array::from_fn(|i| w[s][4 * (j - 1) + i]));
        if j % nk == 0 {
            t = t.map(|t| [t[1], t[2], t[3], t[0]]);
            t = sub_word(&t, rng);
            t[0][0] ^= rcon;
            rcon = plain::xtime(rcon);
        } else if nk > 6 && j % nk == 4 {
            t = sub_word(&t, rng);
        }
        for (ws, ts) in w.iter_mut().zip(&t) {
            for i in 0..4 {
                ws[4 * j + i] = ws[4 * (j - nk) + i] ^ ts[i];
            }
        }
    }
    w
}

/// Round key `r` of an expanded key in shares, for `blocks` blocks side by side.
fn round_key<const N: usize>(
    w: &[[u8; KEY_SCHEDULE_BYTES]; N],
    r: usize,
    blocks: usize,
) -> Slices<N> {
    let rk: [[u8; 32]; N] = core::array::from_fn(|s| {
        let mut b = [0u8; 32];
        for k in 0..blocks {
            b[16 * k..16 * k + 16].copy_from_slice(&w[s][16 * r..16 * r + 16]);
        }
        b
    });
    let refs: [&[u8]; N] = core::array::from_fn(|s| &rk[s][..16 * blocks]);
    slices(&refs)
}

/// The witness and the output of FAEST's one-way function under `layout`, for a key in shares
/// (share `s` in `key[s]`), in shares. Once unmasked, the witness is that of
/// `gadgets::aes::write_witness` and the output that of `gadgets::aes::owf`.
///
/// # Panics
/// If a share of the key does not have the length of `layout`.
pub fn aes<const N: usize>(
    layout: &plain::Layout,
    key: &[&[u8]; N],
    input: &[u8; 16],
    rng: &mut impl FnMut() -> u64,
) -> ([Vec<u8>; N], [Vec<u8>; N]) {
    assert!(
        key.iter().all(|k| k.len() == layout.key_bytes()),
        "the key of the layout"
    );
    let nk = layout.key_bytes() / 4;
    let blocks = layout.blocks();
    let rounds = layout.rounds();
    let mut w = expand_key(nk, key, rng);
    let mut witness: [Vec<u8>; N] = core::array::from_fn(|s| key[s].to_vec());
    for j in nk..layout.key_words() {
        if layout.is_subword(j) {
            for (wit, ws) in witness.iter_mut().zip(&w) {
                wit.extend_from_slice(&ws[4 * j..4 * j + 4]);
            }
        }
    }
    // the blocks side by side, the second of the input with bit 0 flipped, public in the first
    // share
    let mut plaintext = [0u8; 32];
    for k in 0..blocks {
        plaintext[16 * k..16 * k + 16].copy_from_slice(input);
        plaintext[16 * k] ^= u8::from(k == 1);
    }
    let zero = [0u8; 32];
    let refs: [&[u8]; N] = core::array::from_fn(|s| {
        if s == 0 {
            &plaintext[..16 * blocks]
        } else {
            &zero[..16 * blocks]
        }
    });
    let mut x = add(&slices(&refs), &round_key(&w, 0, blocks));
    let perm = shift_rows(4, blocks);
    let mut states: Vec<[Vec<u8>; N]> = Vec::new();
    for r in 1..rounds {
        x = sbox(&x, rng);
        x = per_share(&x, |s| s.map(|v| permute_bits(v, &perm)));
        if r % 2 == 0 && r < rounds - 1 {
            states.push(bytes(&x, 16 * blocks));
        }
        x = per_share(&x, mix_columns);
        x = add(&x, &round_key(&w, r, blocks));
    }
    x = sbox(&x, rng);
    x = per_share(&x, |s| s.map(|v| permute_bits(v, &perm)));
    x = add(&x, &round_key(&w, rounds, blocks));
    // the states of the first block, then those of the second
    for k in 0..blocks {
        for state in &states {
            for (wit, st) in witness.iter_mut().zip(state) {
                wit.extend_from_slice(&st[16 * k..16 * k + 16]);
            }
        }
    }
    for state in &mut states {
        for st in state.iter_mut() {
            zeroize::Zeroize::zeroize(st);
        }
    }
    zeroize::Zeroize::zeroize(&mut w);
    (witness, bytes(&x, 16 * blocks))
}

/// The witness and the output of FAEST-EM's one-way function under `layout`,
/// $`\mathrm{Rijndael}_x(k) \oplus k`$, for $`k`$ in shares (share `s` in `key[s]`) and the public
/// input $`x`$, in shares. Once unmasked, the witness is that of `gadgets::em::write_witness` and
/// the output that of `gadgets::em::owf`.
///
/// # Panics
/// If a share of the key or the input does not have the length of `layout`.
pub fn em<const N: usize>(
    layout: &plain_em::Layout,
    key: &[&[u8]; N],
    input: &[u8],
    rng: &mut impl FnMut() -> u64,
) -> ([Vec<u8>; N], [Vec<u8>; N]) {
    let len = layout.key_bytes();
    assert!(key.iter().all(|k| k.len() == len), "the key of the layout");
    assert_eq!(input.len(), len, "the input of the layout");
    let nst = len / 4;
    let rounds = layout.rounds();
    // the key schedule of the public input
    let mut w = [[0u8; 4]; plain_em::MAX_WORDS];
    match nst {
        4 => plain_em::expand_key::<4>(input, &mut w),
        6 => plain_em::expand_key::<6>(input, &mut w),
        _ => plain_em::expand_key::<8>(input, &mut w),
    }
    let round_key = |r: usize| -> [u32; 8] {
        let mut b = [0u8; 32];
        for c in 0..nst {
            b[4 * c..4 * c + 4].copy_from_slice(&w[nst * r + c]);
        }
        bitslice(&b[..len])
    };
    let mut witness: [Vec<u8>; N] = core::array::from_fn(|s| key[s].to_vec());
    let mut x = add_public(&slices(key), &round_key(0));
    let perm = shift_rows(nst, 1);
    for r in 1..rounds {
        x = sbox(&x, rng);
        x = per_share(&x, |s| s.map(|v| permute_bits(v, &perm)));
        if r % 2 == 0 && r < rounds - 1 {
            let mut state = bytes(&x, len);
            for (wit, st) in witness.iter_mut().zip(state.iter_mut()) {
                wit.extend_from_slice(st);
                zeroize::Zeroize::zeroize(st);
            }
        }
        x = per_share(&x, mix_columns);
        x = add_public(&x, &round_key(r));
    }
    x = sbox(&x, rng);
    x = per_share(&x, |s| s.map(|v| permute_bits(v, &perm)));
    x = add_public(&x, &round_key(rounds));
    x = add(&x, &slices(key));
    (witness, bytes(&x, len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masked::test_rng;

    /// `secret` in `N` shares, the first `N - 1` random.
    fn share<const N: usize>(secret: &[u8], rng: &mut impl FnMut() -> u64) -> [Vec<u8>; N] {
        let mut s: [Vec<u8>; N] =
            core::array::from_fn(|_| secret.iter().map(|_| rng() as u8).collect());
        for (k, &byte) in secret.iter().enumerate() {
            s[0][k] = byte ^ s[1..].iter().fold(0, |acc, share| acc ^ share[k]);
        }
        s
    }

    fn unmask<const N: usize>(s: &[Vec<u8>; N]) -> Vec<u8> {
        (0..s[0].len())
            .map(|k| s.iter().fold(0, |acc, share| acc ^ share[k]))
            .collect()
    }

    fn sboxes<const N: usize>() {
        let mut rng = test_rng(20 + N as u64);
        for chunk in 0..8u8 {
            let input: Vec<u8> = (0..32).map(|p| 32 * chunk + p).collect();
            let shares = share::<N>(&input, &mut rng);
            let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..]);
            let out = bytes(&sbox(&slices(&refs), &mut rng), 32);
            let expect: Vec<u8> = input.iter().map(|&x| plain::sbox(x)).collect();
            assert_eq!(unmask(&out), expect);
        }
    }

    #[test]
    fn the_sbox_is_that_of_aes_on_every_byte() {
        sboxes::<2>();
        sboxes::<3>();
        sboxes::<4>();
    }

    fn aes_layouts<const N: usize>() {
        let mut rng = test_rng(30 + N as u64);
        for layout in [
            plain::Layout::AES128,
            plain::Layout::AES192,
            plain::Layout::AES256,
        ] {
            for round in 0..3 {
                let key: Vec<u8> = (0..layout.key_bytes())
                    .map(|_| if round == 0 { 0 } else { rng() as u8 })
                    .collect();
                let input: [u8; 16] = core::array::from_fn(|_| rng() as u8);
                let mut expect_w = vec![0u8; layout.witness_bits() / 8];
                plain::write_witness(&layout, &key, &input, &mut expect_w, 0);
                let mut expect_y = vec![0u8; layout.output_bytes()];
                plain::owf(&layout, &key, &input, &mut expect_y);
                let shares = share::<N>(&key, &mut rng);
                let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..]);
                let (w, y) = aes(&layout, &refs, &input, &mut rng);
                assert_eq!(unmask(&w), expect_w, "witness of {layout:?}");
                assert_eq!(unmask(&y), expect_y, "output of {layout:?}");
            }
        }
    }

    #[test]
    fn aes_unmasks_to_the_witness_and_output_of_the_gadget() {
        aes_layouts::<2>();
        aes_layouts::<3>();
    }

    fn em_layouts<const N: usize>() {
        let mut rng = test_rng(40 + N as u64);
        for layout in [
            plain_em::Layout::EM128,
            plain_em::Layout::EM192,
            plain_em::Layout::EM256,
        ] {
            for round in 0..3 {
                let key: Vec<u8> = (0..layout.key_bytes())
                    .map(|_| if round == 0 { 0 } else { rng() as u8 })
                    .collect();
                let input: Vec<u8> = (0..layout.key_bytes()).map(|_| rng() as u8).collect();
                let mut expect_w = vec![0u8; layout.witness_bits() / 8];
                plain_em::write_witness(&layout, &key, &input, &mut expect_w, 0);
                let mut expect_y = vec![0u8; layout.output_bytes()];
                plain_em::owf(&layout, &key, &input, &mut expect_y);
                let shares = share::<N>(&key, &mut rng);
                let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..]);
                let (w, y) = em(&layout, &refs, &input, &mut rng);
                assert_eq!(unmask(&w), expect_w, "witness of {layout:?}");
                assert_eq!(unmask(&y), expect_y, "output of {layout:?}");
            }
        }
    }

    #[test]
    fn rijndael_em_unmasks_to_the_witness_and_output_of_the_gadget() {
        em_layouts::<2>();
        em_layouts::<3>();
    }
}
