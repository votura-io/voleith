//! AES and Rijndael on a state in `N` Boolean shares, bitsliced: the one-way functions of FAEST
//! and FAEST-EM, with their witnesses in shares.
//!
//! A state is eight words of 32 bits, word `b` holding bit `b` of each byte, byte `p` at bit `p`:
//! one block of AES, two side by side (FAEST-192 and FAEST-256 encrypt two blocks under one key),
//! or one block of Rijndael's 24 or 32 bytes. The S-box is the circuit of Boyar, Peralta and Calik
//! as the `aes` crate writes it, 32 ANDs and 81 XORs on the eight words, every AND
//! side-channel-toolkit's AND of Ishai, Sahai and Wagner, so that it is correct at zero, which
//! FAEST v3's keys may give the S-box. Its gates run in 13 phases: the XORs of each AND depth
//! share by share (`per_share`), then the ANDs of the next depth. The
//! complements of its constant `0x63` go to the first share. ShiftRows, MixColumns, the round keys
//! and the conversions between bytes and bitsliced words run share by share, a public round key in
//! the first share. With AES's key in shares, the key schedule takes each SubWord through the same
//! circuit, four bytes at a time.
//!
//! [`aes`] and [`em`] give the witness and the output of the one-way functions in shares: once
//! unmasked, the bytes of `gadgets::aes::write_witness` and `gadgets::em::write_witness` and of
//! their `owf`.

#[cfg(test)]
use super::Gates;
use super::{Fault, and_words, per_share};
use crate::gadgets::{aes as plain, em as plain_em};
use alloc::{boxed::Box, vec::Vec};

/// A gate of the S-box circuit: the AND or the XOR of values `a` and `b`.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct Gate {
    a: u8,
    b: u8,
    and: bool,
}

/// The gates of the S-box circuit in the order that runs them: by phases, the XORs of each
/// AND depth, then the ANDs of the next, 13 phases. Gate `k` computes value `8 + k` from
/// values `a` and `b`, values 0 to 7 the input words. Generated from the `aes` crate's `sub_bytes`.
#[cfg(test)]
pub(crate) const SBOX_GATES: [Gate; 113] = [
    Gate {
        a: 4,
        b: 2,
        and: false,
    }, // y14 = u3 ^ u5
    Gate {
        a: 7,
        b: 1,
        and: false,
    }, // y13 = u0 ^ u6
    Gate {
        a: 9,
        b: 8,
        and: false,
    }, // y12 = y13 ^ y14
    Gate {
        a: 3,
        b: 10,
        and: false,
    }, // t1 = u4 ^ y12
    Gate {
        a: 11,
        b: 2,
        and: false,
    }, // y15 = t1 ^ u5
    Gate {
        a: 12,
        b: 0,
        and: false,
    }, // y6 = y15 ^ u7
    Gate {
        a: 11,
        b: 6,
        and: false,
    }, // y20 = t1 ^ u1
    Gate {
        a: 7,
        b: 4,
        and: false,
    }, // y9 = u0 ^ u3
    Gate {
        a: 14,
        b: 15,
        and: false,
    }, // y11 = y20 ^ y9
    Gate {
        a: 0,
        b: 16,
        and: false,
    }, // y7 = u7 ^ y11
    Gate {
        a: 7,
        b: 2,
        and: false,
    }, // y8 = u0 ^ u5
    Gate {
        a: 6,
        b: 5,
        and: false,
    }, // t0 = u1 ^ u2
    Gate {
        a: 12,
        b: 19,
        and: false,
    }, // y10 = y15 ^ t0
    Gate {
        a: 20,
        b: 16,
        and: false,
    }, // y17 = y10 ^ y11
    Gate {
        a: 20,
        b: 18,
        and: false,
    }, // y19 = y10 ^ y8
    Gate {
        a: 19,
        b: 16,
        and: false,
    }, // y16 = t0 ^ y11
    Gate {
        a: 9,
        b: 23,
        and: false,
    }, // y21 = y13 ^ y16
    Gate {
        a: 7,
        b: 23,
        and: false,
    }, // y18 = u0 ^ y16
    Gate {
        a: 19,
        b: 0,
        and: false,
    }, // y1 = t0 ^ u7
    Gate {
        a: 26,
        b: 4,
        and: false,
    }, // y4 = y1 ^ u3
    Gate {
        a: 26,
        b: 7,
        and: false,
    }, // y2 = y1 ^ u0
    Gate {
        a: 26,
        b: 1,
        and: false,
    }, // y5 = y1 ^ u6
    Gate {
        a: 29,
        b: 18,
        and: false,
    }, // y3 = y5 ^ y8
    Gate {
        a: 10,
        b: 12,
        and: true,
    }, // t2 = y12 & y15
    Gate {
        a: 15,
        b: 16,
        and: true,
    }, // t12 = y9 & y11
    Gate {
        a: 8,
        b: 21,
        and: true,
    }, // t13 = y14 & y17
    Gate {
        a: 18,
        b: 20,
        and: true,
    }, // t15 = y8 & y10
    Gate {
        a: 9,
        b: 23,
        and: true,
    }, // t7 = y13 & y16
    Gate {
        a: 27,
        b: 0,
        and: true,
    }, // t5 = y4 & u7
    Gate {
        a: 28,
        b: 17,
        and: true,
    }, // t10 = y2 & y7
    Gate {
        a: 29,
        b: 26,
        and: true,
    }, // t8 = y5 & y1
    Gate {
        a: 30,
        b: 13,
        and: true,
    }, // t3 = y3 & y6
    Gate {
        a: 33,
        b: 32,
        and: false,
    }, // t14 = t13 ^ t12
    Gate {
        a: 34,
        b: 32,
        and: false,
    }, // t16 = t15 ^ t12
    Gate {
        a: 36,
        b: 31,
        and: false,
    }, // t6 = t5 ^ t2
    Gate {
        a: 42,
        b: 41,
        and: false,
    }, // t18 = t6 ^ t16
    Gate {
        a: 43,
        b: 22,
        and: false,
    }, // t22 = t18 ^ y19
    Gate {
        a: 37,
        b: 35,
        and: false,
    }, // t11 = t10 ^ t7
    Gate {
        a: 45,
        b: 41,
        and: false,
    }, // t20 = t11 ^ t16
    Gate {
        a: 46,
        b: 25,
        and: false,
    }, // t24 = t20 ^ y18
    Gate {
        a: 38,
        b: 35,
        and: false,
    }, // t9 = t8 ^ t7
    Gate {
        a: 48,
        b: 40,
        and: false,
    }, // t19 = t9 ^ t14
    Gate {
        a: 49,
        b: 24,
        and: false,
    }, // t23 = t19 ^ y21
    Gate {
        a: 39,
        b: 31,
        and: false,
    }, // t4 = t3 ^ t2
    Gate {
        a: 51,
        b: 14,
        and: false,
    }, // t17 = t4 ^ y20
    Gate {
        a: 52,
        b: 40,
        and: false,
    }, // t21 = t17 ^ t14
    Gate {
        a: 53,
        b: 44,
        and: false,
    }, // t25 = t21 ^ t22
    Gate {
        a: 50,
        b: 47,
        and: false,
    }, // t30 = t23 ^ t24
    Gate {
        a: 53,
        b: 50,
        and: true,
    }, // t26 = t21 & t23
    Gate {
        a: 47,
        b: 56,
        and: false,
    }, // t27 = t24 ^ t26
    Gate {
        a: 44,
        b: 56,
        and: false,
    }, // t31 = t22 ^ t26
    Gate {
        a: 54,
        b: 57,
        and: true,
    }, // t28 = t25 & t27
    Gate {
        a: 58,
        b: 55,
        and: true,
    }, // t32 = t31 & t30
    Gate {
        a: 59,
        b: 44,
        and: false,
    }, // t29 = t28 ^ t22
    Gate {
        a: 60,
        b: 47,
        and: false,
    }, // t33 = t32 ^ t24
    Gate {
        a: 57,
        b: 62,
        and: false,
    }, // t35 = t27 ^ t33
    Gate {
        a: 50,
        b: 62,
        and: false,
    }, // t34 = t23 ^ t33
    Gate {
        a: 61,
        b: 62,
        and: false,
    }, // t42 = t29 ^ t33
    Gate {
        a: 61,
        b: 28,
        and: true,
    }, // z14 = t29 & y2
    Gate {
        a: 61,
        b: 17,
        and: true,
    }, // z5 = t29 & y7
    Gate {
        a: 47,
        b: 63,
        and: true,
    }, // t36 = t24 & t35
    Gate {
        a: 62,
        b: 27,
        and: true,
    }, // z11 = t33 & y4
    Gate {
        a: 65,
        b: 16,
        and: true,
    }, // z6 = t42 & y11
    Gate {
        a: 65,
        b: 15,
        and: true,
    }, // z15 = t42 & y9
    Gate {
        a: 62,
        b: 0,
        and: true,
    }, // z2 = t33 & u7
    Gate {
        a: 57,
        b: 68,
        and: false,
    }, // t38 = t27 ^ t36
    Gate {
        a: 68,
        b: 64,
        and: false,
    }, // t37 = t36 ^ t34
    Gate {
        a: 62,
        b: 74,
        and: false,
    }, // t44 = t33 ^ t37
    Gate {
        a: 61,
        b: 73,
        and: true,
    }, // t39 = t29 & t38
    Gate {
        a: 75,
        b: 12,
        and: true,
    }, // z0 = t44 & y15
    Gate {
        a: 75,
        b: 10,
        and: true,
    }, // z9 = t44 & y12
    Gate {
        a: 74,
        b: 30,
        and: true,
    }, // z10 = t37 & y3
    Gate {
        a: 74,
        b: 13,
        and: true,
    }, // z1 = t37 & y6
    Gate {
        a: 54,
        b: 76,
        and: false,
    }, // t40 = t25 ^ t39
    Gate {
        a: 61,
        b: 81,
        and: false,
    }, // t43 = t29 ^ t40
    Gate {
        a: 81,
        b: 74,
        and: false,
    }, // t41 = t40 ^ t37
    Gate {
        a: 80,
        b: 77,
        and: false,
    }, // tc5 = z1 ^ z0
    Gate {
        a: 65,
        b: 83,
        and: false,
    }, // t45 = t42 ^ t41
    Gate {
        a: 77,
        b: 72,
        and: false,
    }, // tc4 = z0 ^ z2
    Gate {
        a: 82,
        b: 23,
        and: true,
    }, // z3 = t43 & y16
    Gate {
        a: 82,
        b: 9,
        and: true,
    }, // z12 = t43 & y13
    Gate {
        a: 81,
        b: 29,
        and: true,
    }, // z13 = t40 & y5
    Gate {
        a: 81,
        b: 26,
        and: true,
    }, // z4 = t40 & y1
    Gate {
        a: 83,
        b: 20,
        and: true,
    }, // z8 = t41 & y10
    Gate {
        a: 83,
        b: 18,
        and: true,
    }, // z17 = t41 & y8
    Gate {
        a: 85,
        b: 21,
        and: true,
    }, // z7 = t45 & y17
    Gate {
        a: 85,
        b: 8,
        and: true,
    }, // z16 = t45 & y14
    Gate {
        a: 87,
        b: 67,
        and: false,
    }, // tc12 = z3 ^ z5
    Gate {
        a: 87,
        b: 90,
        and: false,
    }, // tc6 = z3 ^ z4
    Gate {
        a: 96,
        b: 84,
        and: false,
    }, // tc11 = tc6 ^ tc5
    Gate {
        a: 93,
        b: 96,
        and: false,
    }, // tc8 = z7 ^ tc6
    Gate {
        a: 70,
        b: 98,
        and: false,
    }, // tc16 = z6 ^ tc8
    Gate {
        a: 71,
        b: 99,
        and: false,
    }, // tc20 = z15 ^ tc16
    Gate {
        a: 71,
        b: 94,
        and: false,
    }, // tc1 = z15 ^ z16
    Gate {
        a: 79,
        b: 101,
        and: false,
    }, // tc2 = z10 ^ tc1
    Gate {
        a: 102,
        b: 69,
        and: false,
    }, // tc21 = tc2 ^ z11
    Gate {
        a: 78,
        b: 102,
        and: false,
    }, // tc3 = z9 ^ tc2
    Gate {
        a: 104,
        b: 99,
        and: false,
    }, // s0 = tc3 ^ tc16
    Gate {
        a: 104,
        b: 97,
        and: false,
    }, // s3 = tc3 ^ tc11
    Gate {
        a: 106,
        b: 99,
        and: false,
    }, // s1 = s3 ^ tc16
    Gate {
        a: 89,
        b: 101,
        and: false,
    }, // tc13 = z13 ^ tc1
    Gate {
        a: 88,
        b: 86,
        and: false,
    }, // tc7 = z12 ^ tc4
    Gate {
        a: 91,
        b: 109,
        and: false,
    }, // tc9 = z8 ^ tc7
    Gate {
        a: 98,
        b: 110,
        and: false,
    }, // tc10 = tc8 ^ tc9
    Gate {
        a: 66,
        b: 111,
        and: false,
    }, // tc17 = z14 ^ tc10
    Gate {
        a: 103,
        b: 112,
        and: false,
    }, // s5 = tc21 ^ tc17
    Gate {
        a: 112,
        b: 100,
        and: false,
    }, // tc26 = tc17 ^ tc20
    Gate {
        a: 114,
        b: 92,
        and: false,
    }, // s2 = tc26 ^ z17
    Gate {
        a: 86,
        b: 95,
        and: false,
    }, // tc14 = tc4 ^ tc12
    Gate {
        a: 108,
        b: 116,
        and: false,
    }, // tc18 = tc13 ^ tc14
    Gate {
        a: 111,
        b: 117,
        and: false,
    }, // s6 = tc10 ^ tc18
    Gate {
        a: 88,
        b: 117,
        and: false,
    }, // s7 = z12 ^ tc18
    Gate {
        a: 116,
        b: 106,
        and: false,
    }, // s4 = tc14 ^ s3
];

/// The value of each output word, bit `b` of the S-box (before the constant).
#[cfg(test)]
pub(crate) const SBOX_OUT: [usize; 8] = [119, 118, 113, 120, 106, 115, 107, 105];

/// The S-box of AES on eight words in shares, word `b` holding bit `b` of up to 32 bytes, from
/// `x` into `out`: the inputs copied in share by share, then the gates of the circuit phase by
/// phase as straight-line code (generated with the table of the tests, `SBOX_GATES`), the XORs of a phase share by share and
/// its ANDs by side-channel-toolkit's gadget, the complements of the constant in the first share.
pub fn sbox_words<const N: usize>(
    x: &[[u32; N]; 8],
    rng: &mut impl FnMut() -> u64,
    out: &mut [[u32; N]; 8],
) {
    // value i in v[i]: the inputs, then gate k in v[8 + k]
    let mut v = [[0u32; N]; 121];
    per_share::<N>(|s| {
        for (vi, xi) in v.iter_mut().zip(x) {
            vi[s] = xi[s];
        }
    });
    per_share::<N>(|s| {
        v[8][s] = v[4][s] ^ v[2][s]; // y14 = u3 ^ u5
        v[9][s] = v[7][s] ^ v[1][s]; // y13 = u0 ^ u6
        v[10][s] = v[9][s] ^ v[8][s]; // y12 = y13 ^ y14
        v[11][s] = v[3][s] ^ v[10][s]; // t1 = u4 ^ y12
        v[12][s] = v[11][s] ^ v[2][s]; // y15 = t1 ^ u5
        v[13][s] = v[12][s] ^ v[0][s]; // y6 = y15 ^ u7
        v[14][s] = v[11][s] ^ v[6][s]; // y20 = t1 ^ u1
        v[15][s] = v[7][s] ^ v[4][s]; // y9 = u0 ^ u3
        v[16][s] = v[14][s] ^ v[15][s]; // y11 = y20 ^ y9
        v[17][s] = v[0][s] ^ v[16][s]; // y7 = u7 ^ y11
        v[18][s] = v[7][s] ^ v[2][s]; // y8 = u0 ^ u5
        v[19][s] = v[6][s] ^ v[5][s]; // t0 = u1 ^ u2
        v[20][s] = v[12][s] ^ v[19][s]; // y10 = y15 ^ t0
        v[21][s] = v[20][s] ^ v[16][s]; // y17 = y10 ^ y11
        v[22][s] = v[20][s] ^ v[18][s]; // y19 = y10 ^ y8
        v[23][s] = v[19][s] ^ v[16][s]; // y16 = t0 ^ y11
        v[24][s] = v[9][s] ^ v[23][s]; // y21 = y13 ^ y16
        v[25][s] = v[7][s] ^ v[23][s]; // y18 = u0 ^ y16
        v[26][s] = v[19][s] ^ v[0][s]; // y1 = t0 ^ u7
        v[27][s] = v[26][s] ^ v[4][s]; // y4 = y1 ^ u3
        v[28][s] = v[26][s] ^ v[7][s]; // y2 = y1 ^ u0
        v[29][s] = v[26][s] ^ v[1][s]; // y5 = y1 ^ u6
        v[30][s] = v[29][s] ^ v[18][s]; // y3 = y5 ^ y8
    });
    {
        // t2 = y12 & y15
        let (done, rest) = v.split_at_mut(31);
        and_words(&done[10], &done[12], rng, &mut rest[0]);
    }
    {
        // t12 = y9 & y11
        let (done, rest) = v.split_at_mut(32);
        and_words(&done[15], &done[16], rng, &mut rest[0]);
    }
    {
        // t13 = y14 & y17
        let (done, rest) = v.split_at_mut(33);
        and_words(&done[8], &done[21], rng, &mut rest[0]);
    }
    {
        // t15 = y8 & y10
        let (done, rest) = v.split_at_mut(34);
        and_words(&done[18], &done[20], rng, &mut rest[0]);
    }
    {
        // t7 = y13 & y16
        let (done, rest) = v.split_at_mut(35);
        and_words(&done[9], &done[23], rng, &mut rest[0]);
    }
    {
        // t5 = y4 & u7
        let (done, rest) = v.split_at_mut(36);
        and_words(&done[27], &done[0], rng, &mut rest[0]);
    }
    {
        // t10 = y2 & y7
        let (done, rest) = v.split_at_mut(37);
        and_words(&done[28], &done[17], rng, &mut rest[0]);
    }
    {
        // t8 = y5 & y1
        let (done, rest) = v.split_at_mut(38);
        and_words(&done[29], &done[26], rng, &mut rest[0]);
    }
    {
        // t3 = y3 & y6
        let (done, rest) = v.split_at_mut(39);
        and_words(&done[30], &done[13], rng, &mut rest[0]);
    }
    per_share::<N>(|s| {
        v[40][s] = v[33][s] ^ v[32][s]; // t14 = t13 ^ t12
        v[41][s] = v[34][s] ^ v[32][s]; // t16 = t15 ^ t12
        v[42][s] = v[36][s] ^ v[31][s]; // t6 = t5 ^ t2
        v[43][s] = v[42][s] ^ v[41][s]; // t18 = t6 ^ t16
        v[44][s] = v[43][s] ^ v[22][s]; // t22 = t18 ^ y19
        v[45][s] = v[37][s] ^ v[35][s]; // t11 = t10 ^ t7
        v[46][s] = v[45][s] ^ v[41][s]; // t20 = t11 ^ t16
        v[47][s] = v[46][s] ^ v[25][s]; // t24 = t20 ^ y18
        v[48][s] = v[38][s] ^ v[35][s]; // t9 = t8 ^ t7
        v[49][s] = v[48][s] ^ v[40][s]; // t19 = t9 ^ t14
        v[50][s] = v[49][s] ^ v[24][s]; // t23 = t19 ^ y21
        v[51][s] = v[39][s] ^ v[31][s]; // t4 = t3 ^ t2
        v[52][s] = v[51][s] ^ v[14][s]; // t17 = t4 ^ y20
        v[53][s] = v[52][s] ^ v[40][s]; // t21 = t17 ^ t14
        v[54][s] = v[53][s] ^ v[44][s]; // t25 = t21 ^ t22
        v[55][s] = v[50][s] ^ v[47][s]; // t30 = t23 ^ t24
    });
    {
        // t26 = t21 & t23
        let (done, rest) = v.split_at_mut(56);
        and_words(&done[53], &done[50], rng, &mut rest[0]);
    }
    per_share::<N>(|s| {
        v[57][s] = v[47][s] ^ v[56][s]; // t27 = t24 ^ t26
        v[58][s] = v[44][s] ^ v[56][s]; // t31 = t22 ^ t26
    });
    {
        // t28 = t25 & t27
        let (done, rest) = v.split_at_mut(59);
        and_words(&done[54], &done[57], rng, &mut rest[0]);
    }
    {
        // t32 = t31 & t30
        let (done, rest) = v.split_at_mut(60);
        and_words(&done[58], &done[55], rng, &mut rest[0]);
    }
    per_share::<N>(|s| {
        v[61][s] = v[59][s] ^ v[44][s]; // t29 = t28 ^ t22
        v[62][s] = v[60][s] ^ v[47][s]; // t33 = t32 ^ t24
        v[63][s] = v[57][s] ^ v[62][s]; // t35 = t27 ^ t33
        v[64][s] = v[50][s] ^ v[62][s]; // t34 = t23 ^ t33
        v[65][s] = v[61][s] ^ v[62][s]; // t42 = t29 ^ t33
    });
    {
        // z14 = t29 & y2
        let (done, rest) = v.split_at_mut(66);
        and_words(&done[61], &done[28], rng, &mut rest[0]);
    }
    {
        // z5 = t29 & y7
        let (done, rest) = v.split_at_mut(67);
        and_words(&done[61], &done[17], rng, &mut rest[0]);
    }
    {
        // t36 = t24 & t35
        let (done, rest) = v.split_at_mut(68);
        and_words(&done[47], &done[63], rng, &mut rest[0]);
    }
    {
        // z11 = t33 & y4
        let (done, rest) = v.split_at_mut(69);
        and_words(&done[62], &done[27], rng, &mut rest[0]);
    }
    {
        // z6 = t42 & y11
        let (done, rest) = v.split_at_mut(70);
        and_words(&done[65], &done[16], rng, &mut rest[0]);
    }
    {
        // z15 = t42 & y9
        let (done, rest) = v.split_at_mut(71);
        and_words(&done[65], &done[15], rng, &mut rest[0]);
    }
    {
        // z2 = t33 & u7
        let (done, rest) = v.split_at_mut(72);
        and_words(&done[62], &done[0], rng, &mut rest[0]);
    }
    per_share::<N>(|s| {
        v[73][s] = v[57][s] ^ v[68][s]; // t38 = t27 ^ t36
        v[74][s] = v[68][s] ^ v[64][s]; // t37 = t36 ^ t34
        v[75][s] = v[62][s] ^ v[74][s]; // t44 = t33 ^ t37
    });
    {
        // t39 = t29 & t38
        let (done, rest) = v.split_at_mut(76);
        and_words(&done[61], &done[73], rng, &mut rest[0]);
    }
    {
        // z0 = t44 & y15
        let (done, rest) = v.split_at_mut(77);
        and_words(&done[75], &done[12], rng, &mut rest[0]);
    }
    {
        // z9 = t44 & y12
        let (done, rest) = v.split_at_mut(78);
        and_words(&done[75], &done[10], rng, &mut rest[0]);
    }
    {
        // z10 = t37 & y3
        let (done, rest) = v.split_at_mut(79);
        and_words(&done[74], &done[30], rng, &mut rest[0]);
    }
    {
        // z1 = t37 & y6
        let (done, rest) = v.split_at_mut(80);
        and_words(&done[74], &done[13], rng, &mut rest[0]);
    }
    per_share::<N>(|s| {
        v[81][s] = v[54][s] ^ v[76][s]; // t40 = t25 ^ t39
        v[82][s] = v[61][s] ^ v[81][s]; // t43 = t29 ^ t40
        v[83][s] = v[81][s] ^ v[74][s]; // t41 = t40 ^ t37
        v[84][s] = v[80][s] ^ v[77][s]; // tc5 = z1 ^ z0
        v[85][s] = v[65][s] ^ v[83][s]; // t45 = t42 ^ t41
        v[86][s] = v[77][s] ^ v[72][s]; // tc4 = z0 ^ z2
    });
    {
        // z3 = t43 & y16
        let (done, rest) = v.split_at_mut(87);
        and_words(&done[82], &done[23], rng, &mut rest[0]);
    }
    {
        // z12 = t43 & y13
        let (done, rest) = v.split_at_mut(88);
        and_words(&done[82], &done[9], rng, &mut rest[0]);
    }
    {
        // z13 = t40 & y5
        let (done, rest) = v.split_at_mut(89);
        and_words(&done[81], &done[29], rng, &mut rest[0]);
    }
    {
        // z4 = t40 & y1
        let (done, rest) = v.split_at_mut(90);
        and_words(&done[81], &done[26], rng, &mut rest[0]);
    }
    {
        // z8 = t41 & y10
        let (done, rest) = v.split_at_mut(91);
        and_words(&done[83], &done[20], rng, &mut rest[0]);
    }
    {
        // z17 = t41 & y8
        let (done, rest) = v.split_at_mut(92);
        and_words(&done[83], &done[18], rng, &mut rest[0]);
    }
    {
        // z7 = t45 & y17
        let (done, rest) = v.split_at_mut(93);
        and_words(&done[85], &done[21], rng, &mut rest[0]);
    }
    {
        // z16 = t45 & y14
        let (done, rest) = v.split_at_mut(94);
        and_words(&done[85], &done[8], rng, &mut rest[0]);
    }
    per_share::<N>(|s| {
        v[95][s] = v[87][s] ^ v[67][s]; // tc12 = z3 ^ z5
        v[96][s] = v[87][s] ^ v[90][s]; // tc6 = z3 ^ z4
        v[97][s] = v[96][s] ^ v[84][s]; // tc11 = tc6 ^ tc5
        v[98][s] = v[93][s] ^ v[96][s]; // tc8 = z7 ^ tc6
        v[99][s] = v[70][s] ^ v[98][s]; // tc16 = z6 ^ tc8
        v[100][s] = v[71][s] ^ v[99][s]; // tc20 = z15 ^ tc16
        v[101][s] = v[71][s] ^ v[94][s]; // tc1 = z15 ^ z16
        v[102][s] = v[79][s] ^ v[101][s]; // tc2 = z10 ^ tc1
        v[103][s] = v[102][s] ^ v[69][s]; // tc21 = tc2 ^ z11
        v[104][s] = v[78][s] ^ v[102][s]; // tc3 = z9 ^ tc2
        v[105][s] = v[104][s] ^ v[99][s]; // s0 = tc3 ^ tc16
        v[106][s] = v[104][s] ^ v[97][s]; // s3 = tc3 ^ tc11
        v[107][s] = v[106][s] ^ v[99][s]; // s1 = s3 ^ tc16
        v[108][s] = v[89][s] ^ v[101][s]; // tc13 = z13 ^ tc1
        v[109][s] = v[88][s] ^ v[86][s]; // tc7 = z12 ^ tc4
        v[110][s] = v[91][s] ^ v[109][s]; // tc9 = z8 ^ tc7
        v[111][s] = v[98][s] ^ v[110][s]; // tc10 = tc8 ^ tc9
        v[112][s] = v[66][s] ^ v[111][s]; // tc17 = z14 ^ tc10
        v[113][s] = v[103][s] ^ v[112][s]; // s5 = tc21 ^ tc17
        v[114][s] = v[112][s] ^ v[100][s]; // tc26 = tc17 ^ tc20
        v[115][s] = v[114][s] ^ v[92][s]; // s2 = tc26 ^ z17
        v[116][s] = v[86][s] ^ v[95][s]; // tc14 = tc4 ^ tc12
        v[117][s] = v[108][s] ^ v[116][s]; // tc18 = tc13 ^ tc14
        v[118][s] = v[111][s] ^ v[117][s]; // s6 = tc10 ^ tc18
        v[119][s] = v[88][s] ^ v[117][s]; // s7 = z12 ^ tc18
        v[120][s] = v[116][s] ^ v[106][s]; // s4 = tc14 ^ s3
    });
    per_share::<N>(|s| {
        out[0][s] = if s == 0 { !v[119][s] } else { v[119][s] };
        out[1][s] = if s == 0 { !v[118][s] } else { v[118][s] };
        out[2][s] = v[113][s];
        out[3][s] = v[120][s];
        out[4][s] = v[106][s];
        out[5][s] = if s == 0 { !v[115][s] } else { v[115][s] };
        out[6][s] = if s == 0 { !v[107][s] } else { v[107][s] };
        out[7][s] = v[105][s];
    });
    wipe(&mut v);
}

/// The S-box over [`Gates`], for the check of the probing model: the gates in the order of
/// [`sbox_words`], which computes the same values from the same random words.
#[cfg(test)]
pub(crate) fn sbox<G: Gates + Clone>(state: &[G; 8], rng: &mut impl FnMut() -> u64) -> [G; 8] {
    let mut v: Vec<G> = state.to_vec();
    for g in &SBOX_GATES {
        let (a, b) = (&v[usize::from(g.a)], &v[usize::from(g.b)]);
        let next = if g.and { a.and(b, rng) } else { a.xor(b) };
        v.push(next);
    }
    core::array::from_fn(|b| {
        let w = v[SBOX_OUT[b]].clone();
        if matches!(b, 0 | 1 | 5 | 6) {
            w.not()
        } else {
            w
        }
    })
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

/// Share `s` of eight words in shares.
#[inline(always)]
fn share_of<const N: usize>(x: &[[u32; N]; 8], s: usize) -> [u32; 8] {
    core::array::from_fn(|b| x[b][s])
}

/// Share `s` of eight words in shares set to `w`.
#[inline(always)]
fn set_share<const N: usize>(x: &mut [[u32; N]; 8], s: usize, w: &[u32; 8]) {
    for (xb, &wb) in x.iter_mut().zip(w) {
        xb[s] = wb;
    }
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

/// An expanded key in shares, share `s` in row `s`, word `j` at bytes `4 j` to `4 j + 3`.
type Schedule<const N: usize> = [[u8; KEY_SCHEDULE_BYTES]; N];

/// The expanded key of an AES key of `nk` words in shares into `w`: its `4 (nk + 7)` words. Each
/// SubWord through the masked S-box, the words between two SubWords in one pass a share.
fn expand_key<const N: usize>(
    nk: usize,
    key: &[&[u8]; N],
    rng: &mut impl FnMut() -> u64,
    w: &mut Schedule<N>,
) {
    let words = 4 * (nk + 7);
    per_share::<N>(|s| w[s][..4 * nk].copy_from_slice(key[s]));
    let mut rcon = 1u8;
    let mut j = nk;
    while j < words {
        // word j comes out of SubWord: of RotWord of word j - 1 with the round constant, or with
        // AES-256 every fourth word of word j - 1 alone
        let rotated = j.is_multiple_of(nk);
        let mut sin = [[0u32; N]; 8];
        per_share::<N>(|s| {
            let p = &w[s][4 * (j - 1)..4 * j];
            let word = if rotated {
                [p[1], p[2], p[3], p[0]]
            } else {
                [p[0], p[1], p[2], p[3]]
            };
            set_share(&mut sin, s, &bitslice(&word));
        });
        let mut sout = [[0u32; N]; 8];
        sbox_words(&sin, rng, &mut sout);
        // word j, then the plain words after it up to the next SubWord
        let next = (j + 1..words)
            .find(|&k| k.is_multiple_of(nk) || (nk > 6 && k % nk == 4))
            .unwrap_or(words);
        let c = rcon;
        per_share::<N>(|s| {
            let mut t = [0u8; 4];
            unbitslice(&share_of(&sout, s), &mut t);
            if rotated && s == 0 {
                t[0] ^= c;
            }
            for i in 0..4 {
                w[s][4 * j + i] = w[s][4 * (j - nk) + i] ^ t[i];
            }
            for k in j + 1..next {
                for i in 0..4 {
                    w[s][4 * k + i] = w[s][4 * (k - nk) + i] ^ w[s][4 * (k - 1) + i];
                }
            }
        });
        if rotated {
            rcon = plain::xtime(rcon);
        }
        wipe(&mut sin);
        wipe(&mut sout);
        j = next;
    }
}

/// Round key `r` of share `s` of an expanded key, bitsliced, for `blocks` blocks side by side.
#[inline(always)]
fn round_key_share<const N: usize>(w: &Schedule<N>, s: usize, r: usize, blocks: usize) -> [u32; 8] {
    let mut b = [0u8; 32];
    for k in 0..blocks {
        b[16 * k..16 * k + 16].copy_from_slice(&w[s][16 * r..16 * r + 16]);
    }
    bitslice(&b[..16 * blocks])
}

/// AES of `blocks` public blocks (1 or 2) side by side, `plaintext` their 16 or 32 bytes, under
/// the expanded key `w` of `nk` words in shares: the state after the last round, bitsliced in
/// shares, into `x`. With `states`, the state after ShiftRows of each even round
/// $`2, \dots, R - 2`$ is appended to it share by share, `16 blocks` bytes a round, the blocks side
/// by side. The state goes out through `x` rather than by value: a state returned by value was
/// copied with the shares of each word side by side, which put two shares of a word on the memory
/// bus in a row (the simulation's bus model, |t| 11.4 in the AES-128 probe with two shares).
fn encrypt_state<const N: usize>(
    w: &Schedule<N>,
    nk: usize,
    blocks: usize,
    plaintext: &[u8],
    rng: &mut impl FnMut() -> u64,
    mut states: Option<&mut [Vec<u8>; N]>,
    x: &mut [[u32; N]; 8],
) {
    let rounds = nk + 6;
    let len = 16 * blocks;
    // the plaintext, public, in the first share, plus round key 0
    per_share::<N>(|s| {
        let mut pt = [0u8; 32];
        if s == 0 {
            pt[..len].copy_from_slice(plaintext);
        }
        let p = bitslice(&pt[..len]);
        let k = round_key_share(w, s, 0, blocks);
        set_share(x, s, &core::array::from_fn(|b| p[b] ^ k[b]));
    });
    let perm = shift_rows(4, blocks);
    let mut y = [[0u32; N]; 8];
    for r in 1..=rounds {
        sbox_words(x, rng, &mut y);
        let last = r == rounds;
        let record = r % 2 == 0 && r < rounds - 1;
        per_share::<N>(|s| {
            let mut v = share_of(&y, s).map(|v| permute_bits(v, &perm));
            if record && let Some(states) = states.as_deref_mut() {
                let mut bytes = [0u8; 32];
                unbitslice(&v, &mut bytes[..len]);
                states[s].extend_from_slice(&bytes[..len]);
            }
            if !last {
                v = mix_columns(v);
            }
            let k = round_key_share(w, s, r, blocks);
            set_share(x, s, &core::array::from_fn(|b| v[b] ^ k[b]));
        });
    }
    wipe(&mut y);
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
    let len = 16 * blocks;
    let mut w: Box<Schedule<N>> = Box::new([[0u8; KEY_SCHEDULE_BYTES]; N]);
    expand_key(nk, key, rng, &mut w);
    let mut witness: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    per_share::<N>(|s| {
        witness[s].extend_from_slice(key[s]);
        for j in nk..layout.key_words() {
            if layout.is_subword(j) {
                witness[s].extend_from_slice(&w[s][4 * j..4 * j + 4]);
            }
        }
    });
    // the blocks side by side, the second of the input with bit 0 flipped
    let mut plaintext = [0u8; 32];
    for k in 0..blocks {
        plaintext[16 * k..16 * k + 16].copy_from_slice(input);
        plaintext[16 * k] ^= u8::from(k == 1);
    }
    let mut states: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    let mut x = [[0u32; N]; 8];
    encrypt_state(
        &w,
        nk,
        blocks,
        &plaintext[..len],
        rng,
        Some(&mut states),
        &mut x,
    );
    // the states of the first block, then those of the second
    let mut output: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    per_share::<N>(|s| {
        for k in 0..blocks {
            for st in states[s].chunks(len) {
                witness[s].extend_from_slice(&st[16 * k..16 * k + 16]);
            }
        }
        zeroize::Zeroize::zeroize(&mut states[s]);
        let mut bytes = [0u8; 32];
        unbitslice(&share_of(&x, s), &mut bytes[..len]);
        output[s].extend_from_slice(&bytes[..len]);
        zeroize::Zeroize::zeroize(&mut w[s]);
    });
    wipe(&mut x);
    (witness, output)
}

/// AES in counter mode under a key in shares of 16, 24 or 32 bytes, on public counter blocks: the
/// PRG of FAEST at each level (`crate::prg`), whose block `j` is its first block with `j` added
/// to the first 32-bit word, little endian, wrapping. The key schedule runs once, two blocks a
/// bitsliced encryption. Its expanded key is wiped when it is dropped.
pub struct Ctr<const N: usize> {
    w: Box<Schedule<N>>,
    nk: usize,
}

impl<const N: usize> Ctr<N> {
    /// The cipher of the key in shares (share `s` in `key[s]`).
    ///
    /// # Panics
    /// If the shares are not 16, 24 or 32 bytes, all as long.
    pub fn new(key: &[&[u8]; N], rng: &mut impl FnMut() -> u64) -> Self {
        let len = key[0].len();
        assert!(matches!(len, 16 | 24 | 32), "an AES key");
        assert!(key.iter().all(|k| k.len() == len), "shares of one length");
        let mut w: Box<Schedule<N>> = Box::new([[0u8; KEY_SCHEDULE_BYTES]; N]);
        expand_key(len / 4, key, rng, &mut w);
        Self { w, nk: len / 4 }
    }

    /// The first `len` bytes of the stream from the counter block `first`, in shares.
    ///
    /// # Errors
    /// [`Fault`] if a counter block is not what it should be when it is encrypted: `first` with
    /// its counter, recomputed, and two blocks encrypted together different (a fault check: a
    /// skipped counter step gives two equal blocks, which makes the two children of a node of the
    /// tree equal, a fault that the verification of the signature does not see).
    pub fn stream(
        &self,
        first: &[u8; 16],
        len: usize,
        rng: &mut impl FnMut() -> u64,
    ) -> Result<[Vec<u8>; N], Fault> {
        let blocks = len.div_ceil(16);
        let mut out: [Vec<u8>; N] = core::array::from_fn(|_| Vec::with_capacity(16 * blocks));
        let base = u32::from_le_bytes([first[0], first[1], first[2], first[3]]);
        let mut j = 0;
        while j < blocks {
            let two = (blocks - j).min(2);
            let mut counters = [0u8; 32];
            for k in 0..two {
                let block = &mut counters[16 * k..16 * k + 16];
                block.copy_from_slice(first);
                let c = base.wrapping_add((j + k) as u32);
                block[..4].copy_from_slice(&c.to_le_bytes());
            }
            #[cfg(test)]
            if two == 2 && super::INJECT.with(core::cell::Cell::get) == 1 {
                counters[16..20].copy_from_slice(&first[..4]);
            }
            // checked as they are, not as the compiler knows them to be
            let counters = core::hint::black_box(counters);
            if !counters_hold(&counters, first, base, j, two) {
                per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut out[s]));
                return Err(Fault);
            }
            let mut x = [[0u32; N]; 8];
            encrypt_state(
                &self.w,
                self.nk,
                two,
                &counters[..16 * two],
                rng,
                None,
                &mut x,
            );
            per_share::<N>(|s| {
                let mut bytes = [0u8; 32];
                unbitslice(&share_of(&x, s), &mut bytes[..16 * two]);
                out[s].extend_from_slice(&bytes[..16 * two]);
            });
            wipe(&mut x);
            j += two;
        }
        per_share::<N>(|s| out[s].truncate(len));
        Ok(out)
    }
}

/// Whether the `two` counter blocks of `counters` are `first` with the counters `base + j` and
/// `base + j + 1` in their first word, little endian, and differ from each other.
fn counters_hold(counters: &[u8; 32], first: &[u8; 16], base: u32, j: usize, two: usize) -> bool {
    let mut ok = true;
    for k in 0..two {
        let block = &counters[16 * k..16 * k + 16];
        let c = base.wrapping_add((j + k) as u32).to_le_bytes();
        ok &= block[..4] == c && block[4..] == first[4..];
    }
    ok && (two == 1 || counters[..16] != counters[16..])
}

impl<const N: usize> Drop for Ctr<N> {
    fn drop(&mut self) {
        let w = &mut *self.w;
        per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut w[s]));
    }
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
    let mut witness: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    // the key bitsliced, kept for the sum of the output, and the state with round key 0
    let mut k = [[0u32; N]; 8];
    let mut x = [[0u32; N]; 8];
    per_share::<N>(|s| {
        witness[s].extend_from_slice(key[s]);
        let ks = bitslice(key[s]);
        set_share(&mut k, s, &ks);
        let rk = if s == 0 { round_key(0) } else { [0; 8] };
        set_share(&mut x, s, &core::array::from_fn(|b| ks[b] ^ rk[b]));
    });
    let perm = shift_rows(nst, 1);
    let mut y = [[0u32; N]; 8];
    for r in 1..=rounds {
        sbox_words(&x, rng, &mut y);
        let last = r == rounds;
        let record = r % 2 == 0 && r < rounds - 1;
        let rk = round_key(r);
        per_share::<N>(|s| {
            let mut v = share_of(&y, s).map(|v| permute_bits(v, &perm));
            if record {
                let mut bytes = [0u8; 32];
                unbitslice(&v, &mut bytes[..len]);
                witness[s].extend_from_slice(&bytes[..len]);
            }
            if !last {
                v = mix_columns(v);
            }
            let ks = share_of(&k, s);
            let out: [u32; 8] = core::array::from_fn(|b| {
                let v = if s == 0 { v[b] ^ rk[b] } else { v[b] };
                // the last round adds the key, for the output
                if last { v ^ ks[b] } else { v }
            });
            set_share(&mut x, s, &out);
        });
    }
    let mut output: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    per_share::<N>(|s| {
        let mut bytes = [0u8; 32];
        unbitslice(&share_of(&x, s), &mut bytes[..len]);
        output[s].extend_from_slice(&bytes[..len]);
    });
    wipe(&mut k);
    wipe(&mut x);
    wipe(&mut y);
    (witness, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masked::test_rng;
    use alloc::vec;
    use side_channel_toolkit::mask::Boolean;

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
            let mut x = [[0u32; N]; 8];
            for (s, sh) in shares.iter().enumerate() {
                set_share(&mut x, s, &bitslice(sh));
            }
            let seed = rng();
            let mut out = [[0u32; N]; 8];
            sbox_words(&x, &mut test_rng(seed), &mut out);
            let bytes: [Vec<u8>; N] = core::array::from_fn(|s| {
                let mut b = vec![0u8; 32];
                unbitslice(&share_of(&out, s), &mut b);
                b
            });
            let expect: Vec<u8> = input.iter().map(|&x| plain::sbox(x)).collect();
            assert_eq!(unmask(&bytes), expect);
            // the gates of the probing check compute the same shares from the same words
            let masked: [Boolean<u32, N>; 8] = core::array::from_fn(|b| Boolean::from_shares(x[b]));
            let gates = sbox(&masked, &mut test_rng(seed));
            for b in 0..8 {
                assert_eq!(*gates[b].shares(), out[b], "word {b}");
            }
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

    fn ctr<const N: usize>() {
        let mut rng = test_rng(50 + N as u64);
        for key_len in [16usize, 24, 32] {
            for len in [1usize, 15, 16, 17, 32, 33, 64, 100, 300] {
                let key: Vec<u8> = (0..key_len).map(|_| rng() as u8).collect();
                let iv: [u8; 16] = core::array::from_fn(|_| rng() as u8);
                let tweak = rng() as u32;
                let mut expect = vec![0u8; len];
                match key_len {
                    16 => crate::prg::stream(&key[..].try_into().unwrap(), &iv, tweak, &mut expect),
                    24 => crate::prg::stream_192(
                        &key[..].try_into().unwrap(),
                        &iv,
                        tweak,
                        &mut expect,
                    ),
                    _ => crate::prg::stream_256(
                        &key[..].try_into().unwrap(),
                        &iv,
                        tweak,
                        &mut expect,
                    ),
                }
                let shares = share::<N>(&key, &mut rng);
                let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..]);
                let c = Ctr::<N>::new(&refs, &mut rng);
                let out = c
                    .stream(&crate::prg::first_block(&iv, tweak), len, &mut rng)
                    .expect("no fault");
                assert_eq!(unmask(&out), expect, "key {key_len} bytes, {len} bytes");
            }
        }
    }

    #[test]
    fn ctr_unmasks_to_the_prg() {
        ctr::<2>();
        ctr::<3>();
    }

    /// A skipped write of a counter gives two equal blocks: the check of the counters stops the
    /// stream.
    #[test]
    fn a_skipped_counter_is_detected() {
        let mut rng = test_rng(7);
        let key: Vec<u8> = (0..16).map(|_| rng() as u8).collect();
        let shares = share::<2>(&key, &mut rng);
        let refs: [&[u8]; 2] = core::array::from_fn(|s| &shares[s][..]);
        let c = Ctr::<2>::new(&refs, &mut rng);
        let first = crate::prg::first_block(&[3; 16], 5);
        assert!(c.stream(&first, 32, &mut rng).is_ok());
        super::super::INJECT.with(|f| f.set(1));
        let faulted = c.stream(&first, 32, &mut rng);
        super::super::INJECT.with(|f| f.set(0));
        assert_eq!(faulted.err(), Some(Fault));
    }

    #[test]
    fn rijndael_em_unmasks_to_the_witness_and_output_of_the_gadget() {
        em_layouts::<2>();
        em_layouts::<3>();
    }
}
