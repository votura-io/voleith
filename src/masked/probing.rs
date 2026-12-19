//! The check of the probing model for the masked circuits over bits: the S-box of AES and the rows
//! of Keccak's χ, run on [`Bits`], a masking of 64 runs side by side that records every value it
//! takes.
//!
//! Each AND records the values of side-channel-toolkit's AND in Rust (`mask::gadget::and_into`): the
//! products of the shares, each random bit, and the sums in the order of the gadget. The check
//! compares the values for a fixed secret with those for random secrets, as a laboratory's test
//! of a fixed input against random ones: at order 1 the frequency of ones of each value, at order 2
//! that of the XOR of each pair of values, which with the frequencies of the two values gives
//! their joint distribution. Sampled, not exhaustive: a difference is a leak when its z-score
//! passes a threshold set for the number of comparisons. Each check also runs on planted flaws,
//! which it must find.

use super::Gates;
use alloc::{vec, vec::Vec};
use core::cell::RefCell;

std::thread_local! {
    /// The values that the masked bits took, in order.
    static LOG: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// `v`, recorded.
fn rec(v: u64) -> u64 {
    LOG.with(|l| l.borrow_mut().push(v));
    v
}

/// The flaw that the check must find in an AND, for the parameter `FLAW` of [`Bits`]: the cross
/// products summed before their random bit. With `FLAW` 0 the AND is side-channel-toolkit's.
pub(crate) const CROSS_FIRST: u8 = 1;

/// A bit in `N` shares for 64 runs: bit `i` of each share belongs to run `i`.
#[derive(Clone)]
pub(crate) struct Bits<const N: usize, const FLAW: u8>(pub(crate) [u64; N]);

impl<const N: usize, const FLAW: u8> Gates for Bits<N, FLAW> {
    fn xor(&self, other: &Self) -> Self {
        Self(core::array::from_fn(|i| rec(self.0[i] ^ other.0[i])))
    }

    fn not(&self) -> Self {
        let mut s = self.0;
        s[0] = rec(!s[0]);
        Self(s)
    }

    fn and(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        let (a, b) = (&self.0, &other.0);
        let mut z: [u64; N] = core::array::from_fn(|i| rec(a[i] & b[i]));
        for i in 0..N {
            for j in i + 1..N {
                let r = rec(rng());
                z[i] = rec(z[i] ^ r);
                let cross = if FLAW == CROSS_FIRST {
                    let t = rec(rec(a[i] & b[j]) ^ rec(a[j] & b[i]));
                    rec(t ^ r)
                } else {
                    let t = rec(r ^ rec(a[i] & b[j]));
                    rec(t ^ rec(a[j] & b[i]))
                };
                z[j] = rec(z[j] ^ cross);
            }
        }
        Self(z)
    }
}

/// The counts of a class of runs: of the ones of each value, and of the XOR of each pair.
struct Counts {
    runs: u64,
    ones: Vec<u64>,
    pairs: Vec<u64>,
}

/// A circuit of the check: its `IN` input maskings, the randomness, its outputs.
pub(crate) type Circuit<'a, const N: usize, const FLAW: u8, const IN: usize, const OUT: usize> =
    &'a (dyn Fn(&[Bits<N, FLAW>; IN], &mut dyn FnMut() -> u64) -> [Bits<N, FLAW>; OUT] + Sync);

/// The values that one run of 64 recorded: the input shares (`N - 1` random words each and the
/// secret's XOR with them), then every value of the circuit.
fn values<const N: usize, const FLAW: u8, const IN: usize, const OUT: usize>(
    circuit: Circuit<'_, N, FLAW, IN, OUT>,
    secret: &[u64; IN],
    rng: &mut impl FnMut() -> u64,
) -> Vec<u64> {
    LOG.with(|l| l.borrow_mut().clear());
    let inputs: [Bits<N, FLAW>; IN] = core::array::from_fn(|k| {
        let mut s = [0u64; N];
        let mut first = secret[k];
        for share in s.iter_mut().skip(1) {
            *share = rng();
            first ^= *share;
        }
        s[0] = first;
        Bits(s.map(rec))
    });
    let mut draw = || rng();
    let _ = circuit(&inputs, &mut draw);
    LOG.with(|l| l.borrow().clone())
}

/// The counts of `batches` runs of 64, the secret of each run from `secret`, on several threads.
fn count<const N: usize, const FLAW: u8, const IN: usize, const OUT: usize>(
    circuit: Circuit<'_, N, FLAW, IN, OUT>,
    secret: &(dyn Fn(&mut dyn FnMut() -> u64) -> [u64; IN] + Sync),
    batches: usize,
    order: usize,
    seed: u64,
) -> Counts {
    use rayon::prelude::*;
    let len = values(circuit, &[0; IN], &mut super::test_rng(0)).len();
    let pairs = if order >= 2 { len * (len - 1) / 2 } else { 0 };
    let threads = 32;
    let per = batches.div_ceil(threads);
    let parts: Vec<Counts> = (0..threads)
        .into_par_iter()
        .map(|t| {
            let mut rng = super::test_rng(seed ^ ((t as u64 + 1) << 40));
            let mut c = Counts {
                runs: 0,
                ones: vec![0; len],
                pairs: vec![0; pairs],
            };
            for _ in 0..per {
                let s = secret(&mut rng);
                let v = values(circuit, &s, &mut rng);
                c.runs += 64;
                for (o, x) in c.ones.iter_mut().zip(&v) {
                    *o += u64::from(x.count_ones());
                }
                if order >= 2 {
                    let mut at = 0;
                    for i in 0..len {
                        for j in i + 1..len {
                            c.pairs[at] += u64::from((v[i] ^ v[j]).count_ones());
                            at += 1;
                        }
                    }
                }
            }
            c
        })
        .collect();
    let mut total = Counts {
        runs: 0,
        ones: vec![0; len],
        pairs: vec![0; pairs],
    };
    for p in parts {
        total.runs += p.runs;
        for (t, x) in total.ones.iter_mut().zip(&p.ones) {
            *t += x;
        }
        for (t, x) in total.pairs.iter_mut().zip(&p.pairs) {
            *t += x;
        }
    }
    total
}

/// The z-score of the difference of two frequencies of ones, `a` of `n` and `b` of `m`, with the
/// pooled frequency: infinite where both are constant and differ.
fn z(a: u64, n: u64, b: u64, m: u64) -> f64 {
    let (p, q) = (a as f64 / n as f64, b as f64 / m as f64);
    let pooled = (a + b) as f64 / (n + m) as f64;
    let var = pooled * (1.0 - pooled) * (1.0 / n as f64 + 1.0 / m as f64);
    if var == 0.0 {
        if p == q { 0.0 } else { f64::INFINITY }
    } else {
        (p - q).abs() / var.sqrt()
    }
}

/// The largest z-scores of a fixed secret against random ones: of a single value, and of a pair
/// with `order` 2, with the value or pair where they are.
pub(crate) struct Assessment {
    pub(crate) first: (f64, usize),
    pub(crate) second: (f64, (usize, usize)),
    pub(crate) values: usize,
}

/// The check of `circuit` with the secret `fixed` against random secrets, `batches` runs of 64 a
/// class.
pub(crate) fn assess<const N: usize, const FLAW: u8, const IN: usize, const OUT: usize>(
    circuit: Circuit<'_, N, FLAW, IN, OUT>,
    fixed: [bool; IN],
    batches: usize,
    order: usize,
    seed: u64,
) -> Assessment {
    let f = count(
        circuit,
        &|_| fixed.map(|b| if b { u64::MAX } else { 0 }),
        batches,
        order,
        seed,
    );
    let r = count(
        circuit,
        &|rng| core::array::from_fn(|_| rng()),
        batches,
        order,
        seed ^ 0x5555,
    );
    let mut first = (0.0, 0);
    for (k, (a, b)) in f.ones.iter().zip(&r.ones).enumerate() {
        let t = z(*a, f.runs, *b, r.runs);
        if t > first.0 {
            first = (t, k);
        }
    }
    let mut second = (0.0, (0, 0));
    if order >= 2 {
        let len = f.ones.len();
        let mut at = 0;
        for i in 0..len {
            for j in i + 1..len {
                let t = z(f.pairs[at], f.runs, r.pairs[at], r.runs);
                if t > second.0 {
                    second = (t, (i, j));
                }
                at += 1;
            }
        }
    }
    Assessment {
        first,
        second,
        values: f.ones.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masked::{aes, keccak};

    /// The z-score above which a difference of frequencies is a leak: about 2e-9 by chance for one
    /// comparison, so below one in 1,000 for the 539,000 pairs of the largest check.
    const THRESHOLD: f64 = 6.0;

    fn chi<const N: usize, const FLAW: u8>(
        b: &[Bits<N, FLAW>; 5],
        rng: &mut dyn FnMut() -> u64,
    ) -> [Bits<N, FLAW>; 5] {
        let refs: [&Bits<N, FLAW>; 5] = core::array::from_fn(|x| &b[x]);
        keccak::chi_row(&refs, &mut &mut *rng)
    }

    fn sbox<const N: usize, const FLAW: u8>(
        b: &[Bits<N, FLAW>; 8],
        rng: &mut dyn FnMut() -> u64,
    ) -> [Bits<N, FLAW>; 8] {
        aes::sbox(b, &mut &mut *rng)
    }

    fn bits<const IN: usize>(v: u32) -> [bool; IN] {
        core::array::from_fn(|k| (v >> k) & 1 == 1)
    }

    #[test]
    fn chi_is_secure_in_the_probing_model() {
        // two shares, order 1, every fixed row
        for v in 0..32 {
            let a = assess::<2, 0, 5, 5>(&chi, bits(v), 1 << 12, 1, v.into());
            assert!(
                a.first.0 < THRESHOLD,
                "row {v:05b}: value {} at z {}",
                a.first.1,
                a.first.0
            );
        }
        // three shares, orders 1 and 2
        for v in [0, 0b11111, 0b10101, 0b00110] {
            let a = assess::<3, 0, 5, 5>(&chi, bits(v), 1 << 12, 2, v.into());
            assert!(
                a.first.0 < THRESHOLD,
                "row {v:05b}: value {} at z {}",
                a.first.1,
                a.first.0
            );
            assert!(
                a.second.0 < THRESHOLD,
                "row {v:05b}: pair {:?} of {} at z {}",
                a.second.1,
                a.values,
                a.second.0
            );
        }
    }

    #[test]
    fn the_sbox_is_secure_at_the_first_order() {
        for v in [0x00, 0x01, 0x10, 0x52, 0x63, 0x80, 0xa5, 0xff] {
            let a = assess::<2, 0, 8, 8>(&sbox, bits(v), 1 << 13, 1, v.into());
            assert!(
                a.first.0 < THRESHOLD,
                "byte {v:#04x}: value {} at z {}",
                a.first.1,
                a.first.0
            );
        }
    }

    /// Three shares at order 2: 1,039 values and 539,241 pairs, 524,288 runs a class. On 2026-12-19
    /// on the EPYC the largest z of a pair was 4.58 to 5.27 for the four bytes, of a value 2.93 to
    /// 3.32: what chance gives for so many comparisons.
    #[test]
    fn the_sbox_is_secure_at_the_second_order() {
        for v in [0x00, 0x63, 0xa5, 0xff] {
            let a = assess::<3, 0, 8, 8>(&sbox, bits(v), 1 << 13, 2, v.into());
            std::eprintln!(
                "byte {v:#04x}: {} values, largest z {:.2} (value {}) and {:.2} (pair {:?})",
                a.values,
                a.first.0,
                a.first.1,
                a.second.0,
                a.second.1
            );
            assert!(
                a.first.0 < THRESHOLD,
                "byte {v:#04x}: value {} at z {}",
                a.first.1,
                a.first.0
            );
            assert!(
                a.second.0 < THRESHOLD,
                "byte {v:#04x}: pair {:?} at z {}",
                a.second.1,
                a.second.0
            );
        }
    }

    #[test]
    fn the_check_finds_planted_flaws() {
        const CROSS: u8 = CROSS_FIRST;
        // the cross products summed first: a value with two shares, a pair with three
        let a = assess::<2, CROSS, 5, 5>(&chi, bits(0), 1 << 12, 1, 1);
        assert!(a.first.0 > THRESHOLD, "χ, two shares: z {}", a.first.0);
        let a = assess::<2, CROSS, 8, 8>(&sbox, bits(0), 1 << 12, 1, 2);
        assert!(a.first.0 > THRESHOLD, "S-box, two shares: z {}", a.first.0);
        let a = assess::<3, CROSS, 5, 5>(&chi, bits(0), 1 << 12, 2, 3);
        assert!(
            a.first.0 < THRESHOLD,
            "χ, three shares, a value: z {}",
            a.first.0
        );
        assert!(
            a.second.0 > THRESHOLD,
            "χ, three shares, a pair: z {}",
            a.second.0
        );
        // an AND of a masking with itself
        let square = |b: &[Bits<2, 0>; 1], rng: &mut dyn FnMut() -> u64| -> [Bits<2, 0>; 1] {
            [b[0].and(&b[0], &mut &mut *rng)]
        };
        let a = assess::<2, 0, 1, 1>(&square, [false], 1 << 12, 1, 4);
        assert!(a.first.0 > THRESHOLD, "x AND x: z {}", a.first.0);
    }
}
