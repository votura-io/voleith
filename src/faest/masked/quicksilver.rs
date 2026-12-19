//! QuickSilver of FAEST's and FAEST-EM's statements (`super::super::owf`) on a witness and its tags
//! in shares: the coefficients $`A_0, \dots, A_{d-1}`$ of the constraints combined with ZKHash, in
//! shares, as `proof::combined_coefficients` gives them for the plain witness.
//!
//! As the plain prover, it evaluates the constraints at the points $`x = 1, \dots, d`$, bit `i`
//! being $`v_i + w_i x`$, and interpolates. Here every value is a vector of elements in shares
//! ([`Vector`]): the bits of many bytes at once, the S-boxes of a round as one vector each, so that
//! each linear step runs share by share over the whole vector and each product of the S-box
//! polynomials is one product of Ishai, Sahai and Wagner over all the bytes. Every product refreshes
//! one factor first, since the factors of the S-box polynomials are conjugates of one byte, which
//! are linear in each other. The bit constraints $`w_i (1 + w_i)`$ need no product: in
//! characteristic 2, $`m (m + x) = m^2 + x m`$ is linear in $`m`$, so they run share by share. The
//! constraints go to ZKHash in the order of the plain gadgets, each share into a hasher of its own,
//! and the interpolation is linear.

use super::super::{D_ZK, Owf as Function};
use crate::{
    gadgets::{aes as gaes, em as gem},
    masked::{
        gf::{MaskField, Vector},
        per_share, per_share_deep,
    },
    uhash::{ZkHashKey, ZkHasher},
};
use alloc::vec::Vec;

/// A value of the evaluation at one point: elements of one degree, in shares.
struct V<F: MaskField, const N: usize> {
    v: Vector<F, N>,
    deg: u32,
}

/// The bits of bytes: bit `b` of every byte in element `k` of `[b]`.
type Bytes8<F, const N: usize> = [V<F, N>; 8];

/// The evaluation at one point $`x`$: the powers of $`x`$, the witness bits and their tags in
/// shares, and a ZKHash for each share.
struct Point<'a, F: MaskField, const N: usize> {
    x_pows: Vec<F>,
    degree: u32,
    tags: [&'a [F]; N],
    w: [&'a [u8]; N],
    hashers: [ZkHasher<F>; N],
}

impl<F: MaskField, const N: usize> Point<'_, F, N> {
    /// The committed bits at `idx`: $`v_i + w_i x`$, share by share (degree 1).
    fn bits(&self, idx: &[usize]) -> V<F, N> {
        let x = self.x_pows[1];
        let (tags, w) = (&self.tags, &self.w);
        V {
            v: Vector::from_fn(idx.len(), |s, k| {
                let i = idx[k];
                tags[s][i] + F::from_bit((w[s][i / 8] >> (i % 8)) & 1) * x
            }),
            deg: 1,
        }
    }

    /// `a` lifted to degree `deg`, times $`x^{\mathit{deg} - \deg a}`$.
    fn lift(&self, a: &V<F, N>, deg: u32) -> V<F, N> {
        debug_assert!(deg >= a.deg);
        V {
            v: a.v.scale(self.x_pows[(deg - a.deg) as usize]),
            deg,
        }
    }

    /// The sum, the lower degree lifted.
    fn add(&self, a: &V<F, N>, b: &V<F, N>) -> V<F, N> {
        if a.deg == b.deg {
            V {
                v: a.v.add(&b.v),
                deg: a.deg,
            }
        } else if a.deg < b.deg {
            V {
                v: self.lift(a, b.deg).v.add(&b.v),
                deg: b.deg,
            }
        } else {
            V {
                v: self.lift(b, a.deg).v.add(&a.v),
                deg: a.deg,
            }
        }
    }

    /// `a` plus the public constants `c` (degree 0), lifted to its degree.
    fn add_const(&self, a: &V<F, N>, c: &[F]) -> V<F, N> {
        let p = self.x_pows[a.deg as usize];
        let lifted: Vec<F> = c.iter().map(|&c| c * p).collect();
        V {
            v: a.v.add_public(&lifted),
            deg: a.deg,
        }
    }

    /// `a` plus the public bits `bits` (degree 0).
    fn add_bits(&self, a: &V<F, N>, bits: &[u8]) -> V<F, N> {
        let c: Vec<F> = bits.iter().map(|&b| F::from_bit(b)).collect();
        self.add_const(a, &c)
    }

    /// `a` times the public `c`.
    fn scale(&self, a: &V<F, N>, c: F) -> V<F, N> {
        V {
            v: a.v.scale(c),
            deg: a.deg,
        }
    }

    /// The product, `b` refreshed first.
    fn mul(&self, a: &V<F, N>, b: &V<F, N>, rng: &mut impl FnMut() -> u64) -> V<F, N> {
        V {
            v: a.v.mul_refreshed(&b.v, rng),
            deg: a.deg + b.deg,
        }
    }

    /// The elements at `idx`.
    fn gather(&self, a: &V<F, N>, idx: &[usize]) -> V<F, N> {
        V {
            v: a.v.gather(idx),
            deg: a.deg,
        }
    }

    /// The constraints `zs[0][k], zs[1][k], ...` for each `k` in turn into ZKHash, lifted to the
    /// degree of the statement, share by share.
    fn constrain(&mut self, zs: &[&V<F, N>]) {
        let lifted: Vec<V<F, N>> = zs.iter().map(|z| self.lift(z, self.degree)).collect();
        let len = lifted[0].v.len();
        let hashers = &mut self.hashers;
        per_share_deep::<N>(|s| {
            for k in 0..len {
                for z in &lifted {
                    hashers[s].update(z.v.s[s][k]);
                }
            }
        });
    }

    // ---- the helpers of `gadgets::aes`, on bytes ----

    /// ByteCombine: $`\sum_b \beta^b x_b`$ of each byte.
    fn combine(&self, x: &Bytes8<F, N>) -> V<F, N> {
        let mut acc = self.scale(&x[0], F::ONE);
        for (b, xb) in x.iter().enumerate().skip(1) {
            acc = self.add(&acc, &self.scale(xb, F::BETA[b]));
        }
        acc
    }

    /// The bits of the sum of three or four bit vectors.
    fn sum(&self, parts: &[&V<F, N>]) -> V<F, N> {
        let mut acc = self.add(parts[0], parts[1]);
        for p in &parts[2..] {
            acc = self.add(&acc, p);
        }
        acc
    }

    /// SquareBits (Fig. 7.5).
    fn square_bits(&self, x: &Bytes8<F, N>) -> Bytes8<F, N> {
        [
            self.sum(&[&x[0], &x[4], &x[6]]),
            self.sum(&[&x[4], &x[6], &x[7]]),
            self.add(&x[1], &x[5]),
            self.sum(&[&x[4], &x[5], &x[6], &x[7]]),
            self.sum(&[&x[2], &x[4], &x[7]]),
            self.add(&x[5], &x[6]),
            self.add(&x[3], &x[5]),
            self.add(&x[6], &x[7]),
        ]
    }

    /// The conjugates $`x, x^2, \dots, x^{128}`$ of each byte, embedded (Fig. 7.5).
    fn conjugates(&self, x: &Bytes8<F, N>) -> Bytes8<F, N> {
        let mut bits: Bytes8<F, N> = core::array::from_fn(|b| self.scale(&x[b], F::ONE));
        let mut out: Vec<V<F, N>> = Vec::with_capacity(8);
        for j in 0..8 {
            out.push(self.combine(&bits));
            if j < 7 {
                bits = self.square_bits(&bits);
            }
        }
        out.try_into().ok().expect("8 conjugates")
    }

    /// InverseAffine of each byte (Fig. 7.6).
    fn inverse_affine(&self, x: &Bytes8<F, N>) -> Bytes8<F, N> {
        let ones = alloc::vec![F::ONE; x[0].v.len()];
        core::array::from_fn(|j| {
            let v = self.sum(&[&x[(j + 7) % 8], &x[(j + 5) % 8], &x[(j + 2) % 8]]);
            if j == 0 || j == 2 {
                self.add_const(&v, &ones)
            } else {
                v
            }
        })
    }

    /// The S-box forward on each byte, degree 7 (Fig. 7.7).
    fn sbox_forward(&self, x: &Bytes8<F, N>, rng: &mut impl FnMut() -> u64) -> V<F, N> {
        let s = self.conjugates(x);
        let zeta = |i: usize| F::embed(gaes::CHI[i]);
        let p1: [V<F, N>; 4] = core::array::from_fn(|i| self.mul(&s[2 * i], &s[2 * i + 1], rng));
        let f1: [V<F, N>; 4] = core::array::from_fn(|i| {
            self.add(
                &self.scale(&s[2 * i + 1], zeta(2 * i)),
                &self.scale(&s[2 * i], zeta(2 * i + 1)),
            )
        });
        let p2: [V<F, N>; 2] = core::array::from_fn(|i| self.mul(&p1[2 * i], &p1[2 * i + 1], rng));
        let f2: [V<F, N>; 2] = core::array::from_fn(|i| {
            self.add(
                &self.mul(&f1[2 * i], &p1[2 * i + 1], rng),
                &self.mul(&f1[2 * i + 1], &p1[2 * i], rng),
            )
        });
        let sum = self.add(
            &self.mul(&f2[0], &p2[1], rng),
            &self.mul(&f2[1], &p2[0], rng),
        );
        let c = alloc::vec![zeta(8); sum.v.len()];
        self.add_const(&sum, &c)
    }

    /// The input of the S-box backward from its output bits, degree 7 (Fig. 7.7).
    fn sbox_backward(&self, x: &Bytes8<F, N>, rng: &mut impl FnMut() -> u64) -> V<F, N> {
        let y = self.inverse_affine(x);
        let s = self.conjugates(&y);
        let mut acc = self.mul(&s[1], &s[2], rng);
        for v in &s[3..] {
            acc = self.mul(&acc, v, rng);
        }
        acc
    }

    /// MixColumns of columns of bytes, `x[row]` holding row `row` of each column (Fig. 7.8).
    fn mix_column(&self, x: &[V<F, N>; 4]) -> [V<F, N>; 4] {
        let nu2 = F::embed(2);
        let nu3 = F::embed(3);
        let (s2, s3) = (
            |v: &V<F, N>| self.scale(v, nu2),
            |v: &V<F, N>| self.scale(v, nu3),
        );
        [
            self.sum(&[&s2(&x[0]), &s3(&x[1]), &x[2], &x[3]]),
            self.sum(&[&x[0], &s2(&x[1]), &s3(&x[2]), &x[3]]),
            self.sum(&[&x[0], &x[1], &s2(&x[2]), &s3(&x[3])]),
            self.sum(&[&s3(&x[0]), &x[1], &x[2], &s2(&x[3])]),
        ]
    }

    /// The bits of $`2a`$ of each byte (Fig. 7.9).
    fn xtime_bits(&self, a: &Bytes8<F, N>) -> Bytes8<F, N> {
        let id = |v: &V<F, N>| self.scale(v, F::ONE);
        [
            id(&a[7]),
            self.add(&a[0], &a[7]),
            id(&a[1]),
            self.add(&a[2], &a[7]),
            self.add(&a[3], &a[7]),
            id(&a[4]),
            id(&a[5]),
            id(&a[6]),
        ]
    }

    /// The bits of the bytes at `idx` of each bit vector.
    fn gather8(&self, x: &Bytes8<F, N>, idx: &[usize]) -> Bytes8<F, N> {
        core::array::from_fn(|b| self.gather(&x[b], idx))
    }

    /// BitwiseMixColumns of the state bytes `s` of `nst` columns (byte `4c + row`), plus the round
    /// key `rk`: its bits in shares, or public bits.
    fn bitwise_mix_columns(
        &self,
        nst: usize,
        s: &Bytes8<F, N>,
        rk: RoundKey<'_, F, N>,
    ) -> Bytes8<F, N> {
        let rot = |k: usize| -> Vec<usize> {
            (0..4 * nst)
                .map(|i| 4 * (i / 4) + (i % 4 + k) % 4)
                .collect()
        };
        let a0 = self.gather8(s, &rot(0));
        let a1 = self.gather8(s, &rot(1));
        let a2 = self.gather8(s, &rot(2));
        let a3 = self.gather8(s, &rot(3));
        let (b0, b1) = (self.xtime_bits(&a0), self.xtime_bits(&a1));
        core::array::from_fn(|t| {
            let v = self.sum(&[&b0[t], &a1[t], &b1[t], &a2[t], &a3[t]]);
            match rk {
                RoundKey::Masked(k) => self.add(&v, &k[t]),
                RoundKey::Public(bits) => self.add_bits(&v, &bits[t]),
            }
        })
    }
}

/// A round key: bits in shares (AES's, from the witness), or public bits (FAEST-EM's), bit `t` of
/// byte `i` in `[t][i]`.
#[derive(Clone, Copy)]
enum RoundKey<'a, F: MaskField, const N: usize> {
    Masked(&'a Bytes8<F, N>),
    Public(&'a [Vec<u8>; 8]),
}

/// Bit `t` of each byte of the witness bits from `start`, `count` bytes: their indices.
fn bit_indices(start: usize, count: usize, t: usize) -> Vec<usize> {
    (0..count).map(|i| start + 8 * i + t).collect()
}

/// The constraints of the AES gadget (`gadgets::aes::constrain_owf`), at one point.
fn aes_constraints<F: MaskField, const N: usize>(
    p: &mut Point<'_, F, N>,
    layout: &gaes::Layout,
    offset: usize,
    input: &[u8; 16],
    output: &[u8],
    rng: &mut impl FnMut() -> u64,
) {
    let nk = layout.key_bytes() / 4;
    let words = layout.key_words();
    // KeyExpBkwd: the inverses of the S-box inputs, every S-box of the schedule at once
    let ske = layout.key_sboxes();
    let x = offset + 32 * nk;
    let (mut kbytes, mut rcon_bits) = (Vec::with_capacity(ske), [const { Vec::new() }; 8]);
    let mut iwd = 0;
    for j in 0..ske {
        kbytes.push(iwd / 8 + j % 4);
        for (t, rb) in rcon_bits.iter_mut().enumerate() {
            let c = if j % layout.rcon_every() == 0 {
                (gaes::RCON[j / layout.rcon_every()] >> t) & 1
            } else {
                0
            };
            rb.push(c);
        }
        if j % 4 == 3 {
            iwd += layout.subword_step();
        }
    }
    // KeyExpCstrnts takes the S-box inputs: the last word before each SubWord, rotated
    let mut kidx = Vec::with_capacity(ske);
    let mut iwd = 32 * (nk - 1);
    for jj in 0..ske / 4 {
        let rot = nk != 8 || jj.is_multiple_of(2);
        for r in 0..4 {
            let rp = if rot { (r + 1) % 4 } else { r };
            kidx.push(iwd / 8 + rp);
        }
        iwd += layout.subword_step();
    }
    // the key bytes at `kbytes` and at `kidx`, both in the order of the words, in one pass of the
    // schedule, which keeps its last Nk words only
    let empty = |cap: usize| -> Bytes8<F, N> {
        core::array::from_fn(|_| V {
            v: Vector::with_capacity(cap),
            deg: 1,
        })
    };
    let (mut xk, mut kb) = (empty(ske), empty(ske));
    let (mut ex, mut ei) = (0, 0);
    let mut schedule = KeyWords::new(layout, offset);
    for _ in 0..words {
        if ex == ske && ei == ske {
            break;
        }
        let (w, word) = schedule.next(p);
        for (list, at, out) in [(&kbytes, &mut ex, &mut xk), (&kidx, &mut ei, &mut kb)] {
            while *at < ske && list[*at] / 4 == w {
                let b = list[*at] % 4;
                for (o, wt) in out.iter_mut().zip(word) {
                    o.v.push_from(&wt.v, b);
                }
                *at += 1;
            }
        }
    }
    debug_assert!(ex == ske && ei == ske);
    drop(schedule);
    let xt: Bytes8<F, N> = core::array::from_fn(|t| {
        let v = p.add(&p.bits(&bit_indices(x, ske, t)), &xk[t]);
        p.add_bits(&v, &rcon_bits[t])
    });
    drop(xk);
    let wbar = p.inverse_affine(&xt);
    drop(xt);
    // KeyExpCstrnts: per S-box, k^2 w = k and k w^2 = w
    let k_hat = p.combine(&kb);
    let k_sq = p.combine(&p.square_bits(&kb));
    let w_hat = p.combine(&wbar);
    let w_sq = p.combine(&p.square_bits(&wbar));
    let z0 = p.add(&p.mul(&k_sq, &w_hat, rng), &k_hat);
    let z1 = p.add(&p.mul(&k_hat, &w_sq, rng), &w_hat);
    p.constrain(&[&z0, &z1]);
    drop((kb, k_hat, k_sq, w_hat, w_sq, z0, z1, wbar));
    // the blocks, each with the schedule again, its round keys as they come
    let rounds = layout.rounds();
    for b in 0..layout.blocks() {
        let w = offset + layout.key_witness_bits() + b * layout.block_witness_bits();
        let out = &output[gaes::BLOCK_BYTES * b..gaes::BLOCK_BYTES * (b + 1)];
        let block = gaes::block_input(input, b);
        let mut schedule = KeyWords::new(layout, offset);
        // the state before round 1: input xor k_0
        let k0 = schedule.round_key(p, 0);
        let mut bits: Bytes8<F, N> = core::array::from_fn(|t| {
            let ib: Vec<u8> = (0..16).map(|i| gaes::byte_bit(&block, 8 * i + t)).collect();
            p.add_bits(&k0[t], &ib)
        });
        drop(k0);
        for r in 0..rounds / 2 {
            let last = r == rounds / 2 - 1;
            let rk_odd = schedule.round_key(p, 2 * r + 1);
            let rk_even = schedule.round_key(p, 2 * r + 2);
            let forward = p.sbox_forward(&bits, rng);
            let saved: Bytes8<F, N> = if last {
                core::array::from_fn(|t| {
                    let ob: Vec<u8> = (0..16).map(|i| gaes::byte_bit(out, 8 * i + t)).collect();
                    p.add_bits(&rk_even[t], &ob)
                })
            } else {
                core::array::from_fn(|t| p.bits(&bit_indices(w + gaes::BLOCK_BITS * r, 16, t)))
            };
            let from: Vec<usize> = (0..16)
                .map(|i| {
                    let (c, row) = (i / 4, i % 4);
                    4 * ((c + 4 - row) % 4) + row
                })
                .collect();
            let shifted = p.gather8(&saved, &from);
            // ShiftRows and MixColumns forward, column by column, plus k_{2r+1}
            let rows: [V<F, N>; 4] = core::array::from_fn(|row| {
                let idx: Vec<usize> = (0..4).map(|c| 4 * ((c + row) % 4) + row).collect();
                p.gather(&forward, &idx)
            });
            let mixed = p.mix_column(&rows);
            // byte i = 4c + row: row `row` of column c
            let parts: Vec<&Vector<F, N>> = mixed.iter().map(|v| &v.v).collect();
            let all = V {
                v: Vector::concat(&parts),
                deg: mixed[0].deg,
            };
            let order: Vec<usize> = (0..16).map(|i| 4 * (i % 4) + i / 4).collect();
            let fwd = p.add(&p.gather(&all, &order), &p.combine(&rk_odd));
            let back = p.sbox_backward(&shifted, rng);
            let z = p.add(&back, &fwd);
            p.constrain(&[&z]);
            if !last {
                bits = p.bitwise_mix_columns(4, &saved, RoundKey::Masked(&rk_even));
            }
        }
    }
}

/// The forward key schedule (KeyExpFwd) over the witness, word by word in order, keeping only the
/// last Nk words: the key's words and the words out of SubWord from the witness, every other word
/// the sum of the words Nk and 1 before it.
struct KeyWords<'l, F: MaskField, const N: usize> {
    layout: &'l gaes::Layout,
    offset: usize,
    nk: usize,
    /// The index of the next word.
    j: usize,
    /// The witness position of the next word out of SubWord.
    iwd: usize,
    /// Word `i` at `i % nk`, for the last Nk words.
    window: Vec<Bytes8<F, N>>,
}

impl<'l, F: MaskField, const N: usize> KeyWords<'l, F, N> {
    fn new(layout: &'l gaes::Layout, offset: usize) -> Self {
        let nk = layout.key_bytes() / 4;
        Self {
            layout,
            offset,
            nk,
            j: 0,
            iwd: offset + 32 * nk,
            window: Vec::with_capacity(nk),
        }
    }

    /// The next word: its index, and its bytes' bits.
    fn next(&mut self, p: &Point<'_, F, N>) -> (usize, &Bytes8<F, N>) {
        let (j, nk) = (self.j, self.nk);
        let word: Bytes8<F, N> = if j < nk {
            core::array::from_fn(|t| p.bits(&bit_indices(self.offset + 32 * j, 4, t)))
        } else if self.layout.is_subword(j) {
            let iwd = self.iwd;
            self.iwd += 32;
            core::array::from_fn(|t| p.bits(&bit_indices(iwd, 4, t)))
        } else {
            let (a, b) = (&self.window[(j - nk) % nk], &self.window[(j - 1) % nk]);
            core::array::from_fn(|t| p.add(&a[t], &b[t]))
        };
        if j < nk {
            self.window.push(word);
        } else {
            self.window[j % nk] = word;
        }
        self.j += 1;
        (j, &self.window[j % nk])
    }

    /// Round key `r`, the words `4 r` to `4 r + 3`, which must come next: its bytes' bits.
    fn round_key(&mut self, p: &Point<'_, F, N>, r: usize) -> Bytes8<F, N> {
        debug_assert_eq!(self.j, 4 * r);
        let mut rk: Bytes8<F, N> = core::array::from_fn(|_| V {
            v: Vector::with_capacity(16),
            deg: 1,
        });
        for _ in 0..4 {
            let (_, word) = self.next(p);
            for (k, w) in rk.iter_mut().zip(word) {
                k.v.append(&w.v);
            }
        }
        rk
    }
}

/// The constraints of the Rijndael-EM gadget (`gadgets::em::constrain_owf`), at one point.
fn em_constraints<F: MaskField, const N: usize>(
    p: &mut Point<'_, F, N>,
    layout: &gem::Layout,
    offset: usize,
    input: &[u8],
    output: &[u8],
    rng: &mut impl FnMut() -> u64,
) {
    let nst = layout.key_bytes() / 4;
    let rounds = nst + 6;
    let (state_bits, state_bytes) = (32 * nst, 4 * nst);
    let mut w = [[0u8; 4]; gem::MAX_WORDS];
    match nst {
        4 => gem::expand_key::<4>(input, &mut w),
        6 => gem::expand_key::<6>(input, &mut w),
        _ => gem::expand_key::<8>(input, &mut w),
    }
    let rk_byte = |r: usize, i: usize| w[nst * r + i / 4][i % 4];
    let rk_bits = |r: usize| -> [Vec<u8>; 8] {
        core::array::from_fn(|t| (0..state_bytes).map(|i| (rk_byte(r, i) >> t) & 1).collect())
    };
    let states = offset + state_bits;
    // the state before round 1: k xor k_0
    let rk0 = rk_bits(0);
    let mut bits: Bytes8<F, N> = core::array::from_fn(|t| {
        p.add_bits(&p.bits(&bit_indices(offset, state_bytes, t)), &rk0[t])
    });
    for r in 0..rounds / 2 {
        let last = r == rounds / 2 - 1;
        let forward = p.sbox_forward(&bits, rng);
        let saved: Bytes8<F, N> = if last {
            let rkr = rk_bits(rounds);
            core::array::from_fn(|t| {
                let c: Vec<u8> = (0..state_bytes)
                    .map(|i| gaes::byte_bit(output, 8 * i + t) ^ rkr[t][i])
                    .collect();
                p.add_bits(&p.bits(&bit_indices(offset, state_bytes, t)), &c)
            })
        } else {
            core::array::from_fn(|t| p.bits(&bit_indices(states + state_bits * r, state_bytes, t)))
        };
        let from: Vec<usize> = (0..state_bytes)
            .map(|i| {
                let (c, row) = (i / 4, i % 4);
                4 * ((c + nst - gem::shift(nst, row)) % nst) + row
            })
            .collect();
        let shifted = p.gather8(&saved, &from);
        let rows: [V<F, N>; 4] = core::array::from_fn(|row| {
            let idx: Vec<usize> = (0..nst)
                .map(|c| 4 * ((c + gem::shift(nst, row)) % nst) + row)
                .collect();
            p.gather(&forward, &idx)
        });
        let mixed = p.mix_column(&rows);
        let parts: Vec<&Vector<F, N>> = mixed.iter().map(|v| &v.v).collect();
        let all = V {
            v: Vector::concat(&parts),
            deg: mixed[0].deg,
        };
        let order: Vec<usize> = (0..state_bytes).map(|i| nst * (i % 4) + i / 4).collect();
        let k: Vec<F> = (0..state_bytes)
            .map(|i| F::embed(rk_byte(2 * r + 1, i)))
            .collect();
        let fwd = p.add_const(&p.gather(&all, &order), &k);
        let back = p.sbox_backward(&shifted, rng);
        let z = p.add(&back, &fwd);
        p.constrain(&[&z]);
        if !last {
            let rk = rk_bits(2 * r + 2);
            bits = p.bitwise_mix_columns(nst, &saved, RoundKey::Public(&rk));
        }
    }
}

/// QuickSilver's S-box constraints on one byte at the point `point`, for the simulation's probes
/// (`crate::masked::probes`): the evaluation of `sbox_forward` and of `sbox_backward` on witness
/// bits 0 to 7 and their tags, in shares, into `fwd` and `back`.
pub(crate) fn probe_sbox<F: MaskField, const N: usize>(
    tags: [&[F]; N],
    w: [&[u8]; N],
    point: u64,
    rng: &mut impl FnMut() -> u64,
    fwd: &mut [F; N],
    back: &mut [F; N],
) {
    let d = D_ZK;
    let x = F::from_u64(point);
    let mut x_pows = Vec::with_capacity(d + 1);
    let mut acc = F::ONE;
    for _ in 0..=d {
        x_pows.push(acc);
        acc *= x;
    }
    let seed = alloc::vec![0u8; crate::uhash::wide::zk_hash_seed_bytes::<F>()];
    let key = ZkHashKey::<F>::new(&seed);
    let p = Point {
        x_pows,
        degree: d as u32,
        tags,
        w,
        hashers: core::array::from_fn(|_| key.start()),
    };
    let bits: Bytes8<F, N> = core::array::from_fn(|t| p.bits(&[t]));
    let f = p.sbox_forward(&bits, rng);
    let b = p.sbox_backward(&bits, rng);
    per_share::<N>(|s| {
        fwd[s] = f.v.s[s][0];
        back[s] = b.v.s[s][0];
    });
}

/// The witness bits whose constraints of being bits are built at a time: vectors of `CHUNK`
/// elements in shares rather than of the whole witness.
const CHUNK: usize = 128;

/// The coefficients $`A_0, \dots, A_{d-1}`$ of FAEST's or FAEST-EM's statement (`function`, its
/// public `input` and `output`) for the witness `w` and its `tags` in shares, combined with ZKHash
/// under `key`, in shares: once unmasked, `proof::combined_coefficients` of the plain witness.
pub(crate) fn combined_coefficients<F: MaskField, const N: usize>(
    function: &Function,
    input: &[u8],
    output: &[u8],
    tags: [&[F]; N],
    w: [&[u8]; N],
    key: &ZkHashKey<F>,
    rng: &mut impl FnMut() -> u64,
) -> [Vec<F>; N] {
    let d = D_ZK;
    let ell = function.witness_bits();
    let mut z: [Vec<F>; N] = core::array::from_fn(|_| Vec::with_capacity(d));
    for point in 1..=d as u64 {
        let x = F::from_u64(point);
        let mut x_pows = Vec::with_capacity(d + 1);
        let mut acc = F::ONE;
        for _ in 0..=d {
            x_pows.push(acc);
            acc *= x;
        }
        let mut p = Point {
            x_pows,
            degree: d as u32,
            tags,
            w,
            hashers: core::array::from_fn(|_| key.start()),
        };
        // w_i (1 + w_i) = 0, that is m (m + x) = m^2 + x m, share by share, in chunks of
        // `CHUNK` bits in their order, so that the vectors stay small
        let mut chunk = Vec::with_capacity(CHUNK);
        for first in (0..ell).step_by(CHUNK) {
            chunk.clear();
            chunk.extend(first..(first + CHUNK).min(ell));
            let m = p.bits(&chunk);
            let c = V {
                v: m.v.map(|v| v.square() + v * x),
                deg: 2,
            };
            p.constrain(&[&c]);
        }
        // the key space: bits 0 and 1 not both set
        let b0 = p.bits(&[0]);
        let b1 = p.bits(&[1]);
        let c = p.mul(&b0, &b1, rng);
        p.constrain(&[&c]);
        drop((b0, b1, c));
        match function {
            Function::Aes(layout) => {
                let input: &[u8; 16] = input.try_into().expect("a block");
                aes_constraints(&mut p, layout, 0, input, output, rng);
            }
            Function::Em(layout) => em_constraints(&mut p, layout, 0, input, output, rng),
        }
        let hashers = &p.hashers;
        per_share_deep::<N>(|s| z[s].push(hashers[s].linear()));
    }
    let mut coeffs: [Vec<F>; N] = core::array::from_fn(|_| Vec::new());
    per_share_deep::<N>(|s| {
        coeffs[s] = crate::proof::interpolate(&z[s]);
        zeroize::Zeroize::zeroize(&mut z[s]);
    });
    coeffs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        faest::owf::Owf,
        field::Field,
        level::{L128, L192, L256, Level},
        masked::test_rng,
    };
    use alloc::{vec, vec::Vec};

    /// The coefficients of the masked witness and tags against `proof::combined_coefficients`.
    fn alike<L: Level, const N: usize>(function: Function)
    where
        L::Field: MaskField,
    {
        let mut rng = test_rng(80 + N as u64);
        let ell = function.witness_bits();
        let key: Vec<u8> = (0..L::LAMBDA / 8).map(|_| rng() as u8).collect();
        let input: Vec<u8> = (0..function.input_bytes()).map(|_| rng() as u8).collect();
        let mut output = vec![0u8; function.output_bytes()];
        function.eval(&key, &input, &mut output);
        let mut w = vec![0u8; ell / 8];
        function.write_witness(&key, &input, &mut w);
        let tags: Vec<L::Field> = (0..ell).map(|_| L::Field::random(&mut rng)).collect();
        let seed: Vec<u8> = (0..3 * <L::Field as Field>::BYTES + 8)
            .map(|_| rng() as u8)
            .collect();
        let zk = ZkHashKey::<L::Field>::new(&seed);
        let statement = Owf {
            function,
            input: &input,
            output: &output,
        };
        let plain =
            crate::proof::combined_coefficients::<L, _>(&statement, &(), &tags, &w, &zk, true);
        // the witness and the tags in shares, the first N - 1 random
        let mut ws: [Vec<u8>; N] =
            core::array::from_fn(|_| (0..w.len()).map(|_| rng() as u8).collect());
        let mut ts: [Vec<L::Field>; N] =
            core::array::from_fn(|_| (0..ell).map(|_| L::Field::random(&mut rng)).collect());
        for k in 0..w.len() {
            ws[0][k] = w[k] ^ ws[1..].iter().fold(0, |acc, x| acc ^ x[k]);
        }
        for k in 0..ell {
            ts[0][k] = tags[k]
                + ts[1..]
                    .iter()
                    .fold(<L::Field as Field>::ZERO, |acc, x| acc + x[k]);
        }
        let wr: [&[u8]; N] = core::array::from_fn(|s| &ws[s][..]);
        let tr: [&[L::Field]; N] = core::array::from_fn(|s| &ts[s][..]);
        let masked =
            combined_coefficients::<L::Field, N>(&function, &input, &output, tr, wr, &zk, &mut rng);
        for (j, a) in plain.iter().enumerate() {
            let m = masked[1..].iter().fold(masked[0][j], |acc, x| acc + x[j]);
            assert!(m == *a, "coefficient {j}");
        }
    }

    #[test]
    fn the_coefficients_unmask_to_those_of_the_plain_prover() {
        alike::<L128, 2>(Function::Aes(gaes::Layout::AES128));
        alike::<L128, 3>(Function::Aes(gaes::Layout::AES128));
        alike::<L192, 2>(Function::Aes(gaes::Layout::AES192));
        alike::<L256, 2>(Function::Aes(gaes::Layout::AES256));
        alike::<L128, 2>(Function::Em(gem::Layout::EM128));
        alike::<L192, 2>(Function::Em(gem::Layout::EM192));
        alike::<L256, 3>(Function::Em(gem::Layout::EM256));
    }
}
