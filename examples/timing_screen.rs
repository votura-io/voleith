//! A timing screen of the prover's work on secrets, with side-channel-toolkit's `timing` (dudect's
//! test): each target runs on a fixed secret and on random ones, and must show no difference, and
//! once more with the fixed secret in both classes (the control), which must show none either. A
//! power by square and multiply with a secret exponent, documented for public exponents only, must
//! show one: it shows that the test sees a leak where there is one.
//!
//! ```text
//! cargo run --release --example timing_screen -- [--measurements N] [--no-dit] [--batch N]
//!     [--detail] [FILTER]
//! ```
//!
//! Each line is the report of one test (`timing::Report`): the measurements, the means per call
//! of the two classes, their difference with its 95 % interval, and the smallest difference that
//! the run would have found. A test whose verdict is not the expected one runs once more with
//! another seed, in a new process of this program, and fails only if the repeat agrees, since a
//! statistic lands beyond the threshold now and then without a leak (side-channel-toolkit's
//! README). The new process matters: on AMD EPYC processors, a test of operations that have no
//! branch or address that depends on their data, a load or a store of 64 bytes among them, can
//! flag in one process and in every repeat within it, and pass in the next process
//! (docs/side-channels.md). The exit status is 0 when every test behaves as expected.
//!
//! A secret that fits in a register enters in two random shares that the operation recombines,
//! so that what the operation loads is random in both classes: on the Apple M4 a loaded value
//! takes a time that depends on whether it repeats from one call to the next, which a fixed class
//! makes it do (side-channel-toolkit's `timing_repeated_values`). Witnesses, seeds of leaves and
//! rows stay as they are. On AArch64 the targets run with DIT set, as `prove` sets it with the
//! feature `constant-time`, unless `--no-dit`.
//!
//! A target of the kind `Named` runs only when a filter names it, so not in CI's screen, which
//! gives no filter: the transposition of 192 rows on other fixed inputs than `0x6d` in every byte
//! (random bytes, the bytes `0x00`, `0xff`, `0x55` and `0x0f`, one random row repeated), to tell
//! which inputs make that transposition flag on AMD EPYC processors (docs/side-channels.md), whose
//! filter `transposition of 192` runs them all, and FAEST-128f signing under one secret key against
//! signing under others, a whole signature a measurement (filter `FAEST-128f signing`).
//!
//! `--batch N` sets the calls of a measurement of the product in GF(2^128) of the build's backend,
//! rather than the toolkit's choice ([`BATCH`]), to compare the two on one machine
//! (`.github/workflows/screen.yml`). `--detail` adds lines to each test: the calls of a
//! measurement, the largest first-order and second-order statistics with their crops, and every
//! statistic with its sign, positive where the fixed class is the slower.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{
    hint::black_box,
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use common::Products;
use side_channel_toolkit::{
    ct::Mask,
    dit,
    timing::{Clock, Order, Report, Rng, Test},
};
use voleith::{
    Field, Gf128, Gf192, Gf256, L128, L192, L256, Level, Statement,
    cs::{L4, byte_term, fold_failure, x_if_bit},
    faest, field, oracle, prg,
    uhash::{
        self, VoleHasher, ZkHashKey, leaf_hash,
        wide::{VoleHasher as WideVoleHasher, leaf_hash256},
    },
    vole,
};

/// The fixed secrets.
const SECRET: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
const SECRET_BYTE: u8 = 0b1010_1100;
/// The bytes of a row of `VOLEHash`, and of a leaf's expansion.
const ROW: usize = 1100;
const LEAF: usize = 2857;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Clean,
    Leaky,
    /// A clean target that runs only when a filter names it, not in CI's screen.
    Named,
}

struct Target {
    name: &'static str,
    kind: Kind,
    /// Runs the test, with the fixed input in both classes when the flag is set.
    run: fn(Test, bool) -> Report,
}

/// The random inputs of a target, or the fixed ones again in the control.
fn draw<I>(
    control: bool,
    mut fixed: impl FnMut(&mut Rng) -> I,
    mut random: impl FnMut(&mut Rng) -> I,
) -> impl FnMut(&mut Rng) -> I {
    move |rng| if control { fixed(rng) } else { random(rng) }
}

fn u128_of(rng: &mut Rng) -> u128 {
    u128::from(rng.next_u64()) << 64 | u128::from(rng.next_u64())
}

/// A secret in two fresh shares, `s ^ r` and `r`.
fn shares(secret: u128, rng: &mut Rng) -> (u128, u128) {
    let r = u128_of(rng);
    (secret ^ r, r)
}

/// A secret of `N` limbs in two fresh shares, as [`shares`].
fn limb_shares<const N: usize>(secret: [u64; N], rng: &mut Rng) -> ([u64; N], [u64; N]) {
    let r: [u64; N] = core::array::from_fn(|_| rng.next_u64());
    (core::array::from_fn(|i| secret[i] ^ r[i]), r)
}

/// The fixed secrets of 192 and 256 bits.
const SECRET_192: [u64; 3] = [
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
];
const SECRET_256: [u64; 4] = [
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x8796_a5b4_c3d2_e1f0,
];

/// Random bytes. Every input is an array inside the batch that the test keeps, not a buffer on the
/// heap: two classes whose buffers were allocated in a different order would differ in where they
/// lie, and so possibly in their time.
fn bytes<const N: usize>(rng: &mut Rng) -> [u8; N] {
    let mut x = [0u8; N];
    rng.fill(&mut x);
    x
}

/// The same `N` random-looking bytes on every call, of every process: SplitMix64 from a constant
/// seed, a fixed input with as many set bits as random ones on average.
fn fixed_random<const N: usize>() -> [u8; N] {
    let mut x = [0u8; N];
    let mut state = 0x6d6d_6d6d_6d6d_6d6du64;
    for chunk in x.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
    }
    x
}

/// The transposition of 192 rows of 32 bytes on the fixed rows of `fixed` against random rows: the
/// `Named` targets of other fixed inputs than `0x6d`, one compiled body for all of them.
fn transposition_192(test: Test, control: bool, fixed: fn(&mut Rng) -> [u8; 192 * 32]) -> Report {
    expect(
        test.run(fixed, draw(control, fixed, bytes::<{ 192 * 32 }>), |rows| {
            let (mut m, mut out) = ([[0u64; 4]; 64], [[0u64; 3]; 256]);
            vole::transpose_group_wide::<3>(&rows[..], 32, 0, &mut m, &mut out);
            let _ = black_box(out);
        }),
    )
}

/// 192 copies of the first row of [`fixed_random`]: rows all equal, of random bytes.
fn repeated_row() -> [u8; 192 * 32] {
    let row = fixed_random::<32>();
    let mut x = [0u8; 192 * 32];
    for r in x.chunks_mut(32) {
        r.copy_from_slice(&row);
    }
    x
}

/// 257 secret keys of FAEST-128 from key generation with a fixed seed: the first is the fixed
/// class's, the others the random class's.
fn signature_keys() -> Vec<[u8; 32]> {
    let mut rng = common::ShakeRng::new("timing screen, signature keys");
    (0..257)
        .map(|_| {
            let (sk, _) = faest::keygen::<L128, _>(&mut rng);
            sk.as_bytes().try_into().expect("32 bytes")
        })
        .collect()
}

/// The input of a signature: the secret key, then a random message of 32 bytes and a random rho of
/// 16 bytes, which make every signature of either class another one.
fn signature_input(key: &[u8; 32], rng: &mut Rng) -> [u8; 80] {
    let mut x = [0u8; 80];
    x[..32].copy_from_slice(key);
    rng.fill(&mut x[32..]);
    x
}

/// One FAEST-128f signature of the input of [`signature_input`]. Its time includes the grinding of
/// the challenge, whose tries are public and alike in both classes.
fn sign_input(x: &mut [u8; 80]) {
    let sk = faest::SecretKey::<L128>::from_bytes(&x[..32]).expect("a key");
    let set = faest::ParameterSet::<L128>::FAST;
    let sig = faest::sign_with_randomness(&set, &sk, &x[32..64], &x[64..80]).expect("a signature");
    let _ = black_box(sig);
}

fn expect(result: Result<Report, side_channel_toolkit::timing::Error>) -> Report {
    result.unwrap_or_else(|e| {
        eprintln!("timing_screen: {e}");
        std::process::exit(2)
    })
}

/// The statement of the prover's pass and of the plain check: products of degree 16.
const PRODUCTS: Products = Products {
    degree: 16,
    groups: 7,
};

/// The bytes and bits of a witness of [`PRODUCTS`]: 7 groups of 18 bits, padded to bytes.
const WITNESS_BYTES: usize = 16;
const WITNESS_BITS: usize = 8 * WITNESS_BYTES;

/// A satisfying witness of [`PRODUCTS`], the fixed secret of the two targets on it.
fn products_witness() -> [u8; WITNESS_BYTES] {
    let w = PRODUCTS.witness(&mut common::ShakeRng::new("timing screen"));
    assert_eq!(PRODUCTS.witness_bits(), WITNESS_BITS);
    w.try_into().expect("16 bytes")
}

/// Tags of the witness bits, public: drawn afresh for every input of either class.
fn tags(rng: &mut Rng) -> [Gf128; WITNESS_BITS] {
    core::array::from_fn(|_| Gf128(u128_of(rng)))
}

/// `--batch`: the calls of a measurement of the product in GF(2^128) of the build's backend, 0 (the
/// default) for the toolkit's choice: about 50 steps of a clock that moves at every reading, as
/// rdtsc, and since side-channel-toolkit 0.2 about 600 of a coarser one, as Apple's 24 MHz
/// counter. With 50 steps there, the target's control flagged on 4 of 5 first tries of CI from
/// 0.3.2 on, and in runs of `.github/workflows/screen.yml` with both batches on GitHub's M1 and M2
/// Pro runners the toolkit's flagged in each of four, 16,384 calls (about 590 steps) in none of
/// eight tests. On an Intel Xeon 6975P-C 16,384 calls made both the clean test and the control
/// flag (CI of 14fc088, |t| 10.42 and 10.13).
static BATCH: AtomicUsize = AtomicUsize::new(0);

/// `test` with the calls of a measurement that `--batch` sets, if it sets them.
fn batched(test: Test) -> Test {
    match BATCH.load(Relaxed) {
        0 => test,
        n => test.batch(n),
    }
}

const TARGETS: &[Target] = &[
    Target {
        name: "product in GF(2^128), the build's backend, secret factor",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(SECRET, rng), u128_of(rng));
            let random = |rng: &mut Rng| (shares(u128_of(rng), rng), u128_of(rng));
            expect(
                batched(test).run(fixed, draw(control, fixed, random), |((a, b), p)| {
                    let _ = black_box(Gf128(*a ^ *b) * Gf128(*p));
                }),
            )
        },
    },
    Target {
        name: "product in GF(2^128), portable, secret factor",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(SECRET, rng), u128_of(rng));
            let random = |rng: &mut Rng| (shares(u128_of(rng), rng), u128_of(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), p)| {
                    let _ = black_box(Gf128(*a ^ *b).mul_portable(Gf128(*p)));
                }),
            )
        },
    },
    Target {
        name: "four products in GF(2^128) in one call (field::mul4_batched), secret factors",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(SECRET, rng), u128_of(rng));
            let random = |rng: &mut Rng| (shares(u128_of(rng), rng), u128_of(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), p)| {
                    // four factors from the secret, in registers, and four public ones
                    let s = *a ^ *b;
                    let x: [Gf128; 4] = core::array::from_fn(|i| Gf128(s ^ i as u128));
                    let y: [Gf128; 4] = core::array::from_fn(|i| Gf128(*p ^ (i as u128) << 64));
                    let _ = black_box(field::mul4_batched(&x, &y));
                }),
            )
        },
    },
    Target {
        name: "a committed bit's term at four points (x_if_bit), secret bit",
        kind: Kind::Clean,
        run: |test, control| {
            let x = |rng: &mut Rng| L4(core::array::from_fn(|_| Gf128(u128_of(rng))));
            let fixed = move |rng: &mut Rng| {
                let r = rng.next_u64() as u8;
                ((SECRET_BYTE ^ r, r), x(rng))
            };
            let random = move |rng: &mut Rng| {
                let (s, r) = (rng.next_u64() as u8, rng.next_u64() as u8);
                ((s ^ r, r), x(rng))
            };
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), x)| {
                    let _ = black_box(x_if_bit(*x, *a ^ *b, 3));
                }),
            )
        },
    },
    Target {
        name: "a committed byte's term at four points (cs::byte_term), secret byte",
        kind: Kind::Clean,
        run: |test, control| {
            let c = |rng: &mut Rng| -> [L4; 8] {
                core::array::from_fn(|_| L4(core::array::from_fn(|_| Gf128(u128_of(rng)))))
            };
            // the byte straddles two bytes of the witness, each in two shares
            let fixed = move |rng: &mut Rng| {
                let r = [rng.next_u64() as u8, rng.next_u64() as u8];
                let s = [SECRET_BYTE, SECRET_BYTE.rotate_left(3)];
                (([s[0] ^ r[0], s[1] ^ r[1]], r), c(rng))
            };
            let random = move |rng: &mut Rng| {
                let s = [rng.next_u64() as u8, rng.next_u64() as u8];
                let r = [rng.next_u64() as u8, rng.next_u64() as u8];
                (([s[0] ^ r[0], s[1] ^ r[1]], r), c(rng))
            };
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), c)| {
                    let w = [a[0] ^ b[0], a[1] ^ b[1]];
                    let _ = black_box(byte_term(c, &w, 3));
                }),
            )
        },
    },
    Target {
        name: "the plain check's fold, 8 values, all zero against some not",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed =
                |rng: &mut Rng| -> [(u128, u128); 8] { core::array::from_fn(|_| shares(0, rng)) };
            let random = |rng: &mut Rng| -> [(u128, u128); 8] {
                core::array::from_fn(|_| {
                    let v = if rng.next_u64() & 1 == 0 {
                        0
                    } else {
                        u128_of(rng)
                    };
                    shares(v, rng)
                })
            };
            expect(test.run(fixed, draw(control, fixed, random), |values| {
                let (mut failed, mut leading) = (Mask::FALSE, 0);
                for &(a, b) in values.iter() {
                    (failed, leading) = fold_failure(failed, leading, a ^ b);
                }
                let _ = black_box(leading);
            }))
        },
    },
    Target {
        name: "the prover's passes at its 16 points, products of degree 16, secret witness",
        kind: Kind::Clean,
        run: |test, control| {
            let witness = products_witness();
            let key = ZkHashKey::<Gf128>::new(&[0x33; 56]);
            // the evaluator that `prove` chooses for the statement, which runs no kernel
            let kernels = voleith::proof::runs_kernels(&PRODUCTS, &(), &witness);
            let fixed = |rng: &mut Rng| (witness, tags(rng));
            let random = |rng: &mut Rng| (bytes::<WITNESS_BYTES>(rng), tags(rng));
            // the passes that `prove` runs, with the products of this processor
            expect(test.run(fixed, draw(control, fixed, random), |(w, v)| {
                let _ = black_box(voleith::proof::prover_hashes(
                    &PRODUCTS,
                    &(),
                    v,
                    w,
                    &key,
                    kernels,
                ));
            }))
        },
    },
    Target {
        name: "the plain check, products of degree 16, satisfying witness against random",
        kind: Kind::Clean,
        run: |test, control| {
            let witness = products_witness();
            let fixed = |_: &mut Rng| witness;
            let random = bytes::<WITNESS_BYTES>;
            // the plain check that `prove` runs
            expect(test.run(fixed, draw(control, fixed, random), |w| {
                let _ = black_box(voleith::proof::plain_check(&PRODUCTS, &(), w));
            }))
        },
    },
    Target {
        name: "a leaf's expansion (prg::stream), 2857 bytes under a secret seed",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(SECRET, rng), [0u8; LEAF]);
            let random = |rng: &mut Rng| (shares(u128_of(rng), rng), [0u8; LEAF]);
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), out)| {
                    prg::stream(
                        &(*a ^ *b).to_le_bytes(),
                        &[7; 16],
                        0x8000_0001,
                        &mut out[..],
                    );
                    let _ = black_box(out[0]);
                }),
            )
        },
    },
    Target {
        name: "eight nodes of the seed tree (prg::node_blocks), secret keys",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(SECRET, rng);
            let random = |rng: &mut Rng| shares(u128_of(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                // eight keys from the secret, in registers
                let keys: [[u8; 16]; 8] =
                    core::array::from_fn(|n| (*a ^ *b ^ n as u128).to_le_bytes());
                let tweaks = [7, 8, 9, 10, 11, 12, 13, 14];
                let _ = black_box(prg::node_blocks(&keys, &[7; 16], &tweaks));
            }))
        },
    },
    Target {
        name: "four leaves' blocks (prg::leaf_blocks), secret keys",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(SECRET, rng);
            let random = |rng: &mut Rng| shares(u128_of(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                let keys: [[u8; 16]; 4] =
                    core::array::from_fn(|n| (*a ^ *b ^ n as u128).to_le_bytes());
                let _ = black_box(prg::leaf_blocks(&keys, &[7; 16], 5));
            }))
        },
    },
    Target {
        name: "LeafHash of a secret leaf",
        kind: Kind::Clean,
        run: |test, control| {
            const LEAF_HASH_KEY: [u8; 48] = [0x5c; 48];
            let fixed = |_: &mut Rng| [0x3a; 64];
            expect(test.run(fixed, draw(control, fixed, bytes::<64>), |x| {
                let _ = black_box(leaf_hash(&LEAF_HASH_KEY, x));
            }))
        },
    },
    Target {
        name: "LeafHash of 16 secret leaves in one call (uhash::leaf_hashes)",
        kind: Kind::Clean,
        run: |test, control| {
            const LEAF_HASH_KEY: [u8; 48] = [0x5c; 48];
            let fixed = |_: &mut Rng| [0x3a; 16 * 64];
            expect(
                test.run(fixed, draw(control, fixed, bytes::<{ 16 * 64 }>), |x| {
                    let (x0s, rest) = x.split_at(16 * 16);
                    let mut coms: [[u8; 48]; 16] = core::array::from_fn(|j| {
                        rest[48 * j..48 * j + 48].try_into().expect("48 bytes")
                    });
                    uhash::leaf_hashes(&LEAF_HASH_KEY, x0s.as_chunks::<16>().0, &mut coms);
                    let _ = black_box(coms);
                }),
            )
        },
    },
    Target {
        name: "VOLEHash of a secret row of 1100 bytes",
        kind: Kind::Clean,
        run: |test, control| {
            let hasher = VoleHasher::new(&[0x6e; 88]);
            let fixed = |_: &mut Rng| [0xa7; ROW];
            expect(test.run(fixed, draw(control, fixed, bytes::<ROW>), |row| {
                let _ = black_box(hasher.hash(&row[..]));
            }))
        },
    },
    Target {
        name: "the transposition of 128 secret rows of 32 bytes (vole::transpose_group)",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |_: &mut Rng| [0x6d; 128 * 32];
            expect(
                test.run(fixed, draw(control, fixed, bytes::<{ 128 * 32 }>), |rows| {
                    let (mut m, mut out) = ([[0u64; 4]; 64], [Gf128::ZERO; 256]);
                    vole::transpose_group(&rows[..], 32, 0, &mut m, &mut out);
                    let _ = black_box(out);
                }),
            )
        },
    },
    Target {
        name: "H1 of four secret inputs of 1344 bytes in step (oracle::hash_many)",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |_: &mut Rng| [0x95; 4 * 1344];
            expect(
                test.run(fixed, draw(control, fixed, bytes::<{ 4 * 1344 }>), |x| {
                    let inputs: [&[u8]; 4] = core::array::from_fn(|k| &x[1344 * k..1344 * (k + 1)]);
                    let mut out = [[0u8; 32]; 4];
                    oracle::hash_many(oracle::Oracle::H1, &inputs, &mut out);
                    let _ = black_box(out);
                }),
            )
        },
    },
    Target {
        name: "product in GF(2^192), the build's backend, secret factor",
        kind: Kind::Clean,
        run: |test, control| {
            let other = |rng: &mut Rng| -> [u64; 3] { core::array::from_fn(|_| rng.next_u64()) };
            let fixed = |rng: &mut Rng| (limb_shares(SECRET_192, rng), other(rng));
            let random = |rng: &mut Rng| (limb_shares(other(rng), rng), other(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), p)| {
                    let s = Gf192(core::array::from_fn(|i| a[i] ^ b[i]));
                    let _ = black_box(s * Gf192(*p));
                }),
            )
        },
    },
    Target {
        name: "product in GF(2^256), the build's backend, secret factor",
        kind: Kind::Clean,
        run: |test, control| {
            let other = |rng: &mut Rng| -> [u64; 4] { core::array::from_fn(|_| rng.next_u64()) };
            let fixed = |rng: &mut Rng| (limb_shares(SECRET_256, rng), other(rng));
            let random = |rng: &mut Rng| (limb_shares(other(rng), rng), other(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), p)| {
                    let s = Gf256(core::array::from_fn(|i| a[i] ^ b[i]));
                    let _ = black_box(s * Gf256(*p));
                }),
            )
        },
    },
    Target {
        name: "product in GF(2^256), portable, secret factor",
        kind: Kind::Clean,
        run: |test, control| {
            let other = |rng: &mut Rng| -> [u64; 4] { core::array::from_fn(|_| rng.next_u64()) };
            let fixed = |rng: &mut Rng| (limb_shares(SECRET_256, rng), other(rng));
            let random = |rng: &mut Rng| (limb_shares(other(rng), rng), other(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), p)| {
                    let s = Gf256(core::array::from_fn(|i| a[i] ^ b[i]));
                    let _ = black_box(s.mul_portable(Gf256(*p)));
                }),
            )
        },
    },
    Target {
        name: "a committed bit's term at four points of GF(2^256) (x_if_bit), secret bit",
        kind: Kind::Clean,
        run: |test, control| {
            let x = |rng: &mut Rng| -> L4<Gf256> {
                L4(core::array::from_fn(|_| {
                    Gf256(core::array::from_fn(|_| rng.next_u64()))
                }))
            };
            // the byte in two shares, as for GF(2^128)
            let fixed = move |rng: &mut Rng| {
                let r = rng.next_u64() as u8;
                ((SECRET_BYTE ^ r, r), x(rng))
            };
            let random = move |rng: &mut Rng| {
                let (s, r) = (rng.next_u64() as u8, rng.next_u64() as u8);
                ((s ^ r, r), x(rng))
            };
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), x)| {
                    let _ = black_box(x_if_bit(*x, *a ^ *b, 5));
                }),
            )
        },
    },
    Target {
        name: "the plain check's fold over GF(2^256), 8 values, all zero against some not",
        kind: Kind::Clean,
        run: |test, control| {
            // each value in two shares, zero in the fixed class, zero or random in the other, as
            // for GF(2^128)
            let fixed = |rng: &mut Rng| -> [([u64; 4], [u64; 4]); 8] {
                core::array::from_fn(|_| limb_shares([0; 4], rng))
            };
            let random = |rng: &mut Rng| -> [([u64; 4], [u64; 4]); 8] {
                core::array::from_fn(|_| {
                    let v: [u64; 4] = if rng.next_u64() & 1 == 0 {
                        [0; 4]
                    } else {
                        core::array::from_fn(|_| rng.next_u64())
                    };
                    limb_shares(v, rng)
                })
            };
            expect(test.run(fixed, draw(control, fixed, random), |values| {
                let (mut failed, mut leading) = (Mask::FALSE, 0);
                for (a, b) in values.iter() {
                    let v = Gf256(core::array::from_fn(|i| a[i] ^ b[i]));
                    (failed, leading) = fold_failure(failed, leading, v.or_limbs());
                }
                let _ = black_box(leading);
            }))
        },
    },
    Target {
        name: "a leaf's expansion at 256 (prg::stream_256), 2857 bytes under a secret seed",
        kind: Kind::Clean,
        run: |test, control| {
            let seed = |s: [u64; 4]| -> [u8; 32] {
                let mut b = [0u8; 32];
                for (o, l) in b.as_chunks_mut::<8>().0.iter_mut().zip(s) {
                    *o = l.to_le_bytes();
                }
                b
            };
            let other = |rng: &mut Rng| -> [u64; 4] { core::array::from_fn(|_| rng.next_u64()) };
            let fixed = |rng: &mut Rng| (limb_shares(SECRET_256, rng), [0u8; LEAF]);
            let random = |rng: &mut Rng| (limb_shares(other(rng), rng), [0u8; LEAF]);
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), out)| {
                    let sd = seed(core::array::from_fn(|i| a[i] ^ b[i]));
                    prg::stream_256(&sd, &[7; 16], 0x8000_0001, &mut out[..]);
                    let _ = black_box(out[0]);
                }),
            )
        },
    },
    Target {
        name: "eight nodes of the seed tree at 192 (AES-192), secret keys",
        kind: Kind::Clean,
        run: |test, control| {
            let other = |rng: &mut Rng| -> [u64; 3] { core::array::from_fn(|_| rng.next_u64()) };
            let fixed = |rng: &mut Rng| limb_shares(SECRET_192, rng);
            let random = |rng: &mut Rng| limb_shares(other(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                // eight keys from the secret, in registers
                let keys: [[u8; 24]; 8] = core::array::from_fn(|n| {
                    let mut k = [0u8; 24];
                    for (i, o) in k.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                        *o = (a[i] ^ b[i] ^ n as u64).to_le_bytes();
                    }
                    k
                });
                let tweaks = [7, 8, 9, 10, 11, 12, 13, 14];
                let _ = black_box(L192::node_children::<8>(&keys, &[7; 16], &tweaks));
            }))
        },
    },
    Target {
        name: "eight leaves' blocks at 256 (AES-256), secret keys",
        kind: Kind::Clean,
        run: |test, control| {
            let other = |rng: &mut Rng| -> [u64; 4] { core::array::from_fn(|_| rng.next_u64()) };
            let fixed = |rng: &mut Rng| limb_shares(SECRET_256, rng);
            let random = |rng: &mut Rng| limb_shares(other(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                let keys: [[u8; 32]; 8] = core::array::from_fn(|n| {
                    let mut k = [0u8; 32];
                    for (i, o) in k.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                        *o = (a[i] ^ b[i] ^ n as u64).to_le_bytes();
                    }
                    k
                });
                let _ = black_box(L256::leaf_bits::<8>(&keys, &[7; 16], 5));
            }))
        },
    },
    Target {
        name: "LeafHash at 256 of a secret leaf",
        kind: Kind::Clean,
        run: |test, control| {
            const LEAF_HASH_KEY: [u8; 96] = [0x5c; 96];
            let fixed = |_: &mut Rng| [0x3a; 128];
            expect(test.run(fixed, draw(control, fixed, bytes::<128>), |x| {
                let _ = black_box(leaf_hash256(&LEAF_HASH_KEY, x));
            }))
        },
    },
    Target {
        name: "VOLEHash over GF(2^256) of a secret row of 1100 bytes",
        kind: Kind::Clean,
        run: |test, control| {
            let hasher = WideVoleHasher::<Gf256>::new(&[0x6e; 168]);
            let fixed = |_: &mut Rng| [0xa7; ROW];
            expect(test.run(fixed, draw(control, fixed, bytes::<ROW>), |row| {
                let mut out = [0u8; 34];
                hasher.hash_into(&row[..], &mut out);
                let _ = black_box(out);
            }))
        },
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide)",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |_: &mut Rng| [0x6d; 192 * 32];
            expect(
                test.run(fixed, draw(control, fixed, bytes::<{ 192 * 32 }>), |rows| {
                    let (mut m, mut out) = ([[0u64; 4]; 64], [[0u64; 3]; 256]);
                    vole::transpose_group_wide::<3>(&rows[..], 32, 0, &mut m, &mut out);
                    let _ = black_box(out);
                }),
            )
        },
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide), \
               fixed rows of random bytes",
        kind: Kind::Named,
        run: |test, control| {
            let fixed = |_: &mut Rng| fixed_random::<{ 192 * 32 }>();
            expect(
                test.run(fixed, draw(control, fixed, bytes::<{ 192 * 32 }>), |rows| {
                    let (mut m, mut out) = ([[0u64; 4]; 64], [[0u64; 3]; 256]);
                    vole::transpose_group_wide::<3>(&rows[..], 32, 0, &mut m, &mut out);
                    let _ = black_box(out);
                }),
            )
        },
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide), \
               fixed rows of 0x00 bytes",
        kind: Kind::Named,
        run: |test, control| transposition_192(test, control, |_| [0x00; 192 * 32]),
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide), \
               fixed rows of 0xff bytes",
        kind: Kind::Named,
        run: |test, control| transposition_192(test, control, |_| [0xff; 192 * 32]),
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide), \
               fixed rows of 0x55 bytes",
        kind: Kind::Named,
        run: |test, control| transposition_192(test, control, |_| [0x55; 192 * 32]),
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide), \
               fixed rows of 0x0f bytes",
        kind: Kind::Named,
        run: |test, control| transposition_192(test, control, |_| [0x0f; 192 * 32]),
    },
    Target {
        name: "the transposition of 192 secret rows of 32 bytes (vole::transpose_group_wide), \
               one fixed row of random bytes, repeated",
        kind: Kind::Named,
        run: |test, control| transposition_192(test, control, |_| repeated_row()),
    },
    Target {
        name: "FAEST-128f signing (faest::sign_with_randomness) under a fixed secret key, against \
               256 other keys, random message and rho",
        kind: Kind::Named,
        run: |test, control| {
            let keys = signature_keys();
            let fixed = |rng: &mut Rng| signature_input(&keys[0], rng);
            let random = |rng: &mut Rng| {
                let i = 1 + (rng.next_u64() % (keys.len() as u64 - 1)) as usize;
                signature_input(&keys[i], rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), sign_input))
        },
    },
    Target {
        name: "H1 at 256 of four secret inputs of 2688 bytes in step (SHAKE256)",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |_: &mut Rng| [0x95; 4 * 2688];
            expect(
                test.run(fixed, draw(control, fixed, bytes::<{ 4 * 2688 }>), |x| {
                    let inputs: [&[u8]; 4] = core::array::from_fn(|k| &x[2688 * k..2688 * (k + 1)]);
                    let mut out = [[0u8; 64]; 4];
                    L256::hash_many(&inputs, oracle::Oracle::H1 as u8, &mut out);
                    let _ = black_box(out);
                }),
            )
        },
    },
    Target {
        name: "AES-128 of the AES gadget (aes::owf_kernel), secret key",
        kind: Kind::Clean,
        run: |test, control| {
            use voleith::gadgets::aes::owf_kernel;
            let fixed = |rng: &mut Rng| shares(SECRET, rng);
            let random = |rng: &mut Rng| shares(u128_of(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                let mut out = [0u8; 16];
                owf_kernel::<4>(&(*a ^ *b).to_le_bytes(), &[0x3c; 16], &mut out);
                let _ = black_box(out);
            }))
        },
    },
    Target {
        name: "AES-256 over two blocks of the AES gadget (aes::owf_kernel), secret key",
        kind: Kind::Clean,
        run: |test, control| {
            use voleith::gadgets::aes::owf_kernel;
            let fixed = |_: &mut Rng| [0x6b; 32];
            expect(test.run(fixed, draw(control, fixed, bytes::<32>), |key| {
                let mut out = [0u8; 32];
                owf_kernel::<8>(key, &[0x3c; 16], &mut out);
                let _ = black_box(out);
            }))
        },
    },
    Target {
        name: "Rijndael-128 of the FAEST-EM gadget (em::owf_kernel), secret plaintext",
        kind: Kind::Clean,
        run: |test, control| {
            use voleith::gadgets::em::owf_kernel;
            let fixed = |rng: &mut Rng| shares(SECRET, rng);
            let random = |rng: &mut Rng| shares(u128_of(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                let mut out = [0u8; 16];
                owf_kernel::<4, 16>(&(*a ^ *b).to_le_bytes(), &[0x3c; 16], &mut out);
                let _ = black_box(out);
            }))
        },
    },
    Target {
        name: "Rijndael-192 of the FAEST-EM gadget (em::owf_kernel), secret plaintext",
        kind: Kind::Clean,
        run: |test, control| {
            use voleith::gadgets::em::owf_kernel;
            let fixed = |_: &mut Rng| [0x6b; 24];
            expect(test.run(fixed, draw(control, fixed, bytes::<24>), |key| {
                let mut out = [0u8; 24];
                owf_kernel::<6, 24>(key, &[0x3c; 24], &mut out);
                let _ = black_box(out);
            }))
        },
    },
    Target {
        name: "Rijndael-256 of the FAEST-EM gadget (em::owf_kernel), secret plaintext",
        kind: Kind::Clean,
        run: |test, control| {
            use voleith::gadgets::em::owf_kernel;
            let fixed = |_: &mut Rng| [0x6b; 32];
            expect(test.run(fixed, draw(control, fixed, bytes::<32>), |key| {
                let mut out = [0u8; 32];
                owf_kernel::<8, 32>(key, &[0x3c; 32], &mut out);
                let _ = black_box(out);
            }))
        },
    },
    Target {
        name: "the kernels of a FAEST CRT mask (faest::crt), secret mask",
        kind: Kind::Clean,
        run: |test, control| {
            use voleith::faest::crt;
            const ROWS: [u64; 64] = {
                let mut r = [0u64; 64];
                let mut i = 0;
                while i < 64 {
                    r[i] = 0x9e37_79b9_7f4a_7c15u64.rotate_left(i as u32);
                    i += 1;
                }
                r
            };
            const M_TREE: [u64; 2] = [0x62c2_47a7_a751_124f, 0x0213_83f9_1013_18ac];
            let fixed = |rng: &mut Rng| shares(SECRET, rng);
            let random = |rng: &mut Rng| shares(u128_of(rng), rng);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                let m = *a ^ *b;
                let mask = [m as u64, (m >> 64) as u64];
                let forms: [u64; 1] = crt::mat_vec(&ROWS, 2, 32, &mask);
                // the counts as the commitment has them, not constants that LLVM unrolls
                let product: [u64; 3] = crt::poly_mul_small(mask[0] & 0x7f, black_box(7), &M_TREE);
                let residue = crt::reduce_small(mask[1] & 0x3f_ffff, 0x805, black_box(11));
                let _ = black_box((forms, product, residue));
            }))
        },
    },
    Target {
        name: "leaky: a power by square and multiply, secret exponent (public only)",
        kind: Kind::Leaky,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(u128::MAX, rng), u128_of(rng));
            let random = |rng: &mut Rng| (shares(u128_of(rng) >> 64, rng), u128_of(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), base)| {
                    let _ = black_box(Gf128(*base).pow(*a ^ *b));
                }),
            )
        },
    },
];

fn usage() -> ExitCode {
    eprintln!("usage: timing_screen [--measurements N] [--no-dit] [--batch N] [--detail] [FILTER]");
    ExitCode::from(2)
}

/// `--detail`: whether a report's line is followed by that of its statistics, 1 if so.
static DETAIL: AtomicUsize = AtomicUsize::new(0);

/// The report's line, and with `--detail` a line with the calls of a measurement and the largest
/// statistic of each order, with its crop.
fn print_report(verdict: &str, label: &str, report: &Report) {
    println!("{verdict:<5} {label:<8} {report}");
    if DETAIL.load(Relaxed) == 0 {
        return;
    }
    let largest = |order: Order| {
        report
            .analysis
            .statistics
            .iter()
            .filter(|s| s.order == order)
            .max_by(|a, b| a.t.abs().total_cmp(&b.t.abs()))
            .map_or(String::from("none"), |s| match s.crop {
                Some(c) => format!("|t| {:.2} cropped at {:.1} %", s.t.abs(), 100.0 * c),
                None => format!("|t| {:.2} uncropped", s.t.abs()),
            })
    };
    println!(
        "      detail: batch {}, first order {}, second order {}",
        report.batch,
        largest(Order::First),
        largest(Order::Second)
    );
    // every statistic with its sign, positive where the fixed class is the slower (first order) or
    // the more spread (second), with its crop and the measurements of each class that it covers
    let signed = |order: Order| {
        report
            .analysis
            .statistics
            .iter()
            .filter(|s| s.order == order)
            .map(|s| {
                let crop = s
                    .crop
                    .map_or(String::from("all"), |c| format!("{:.1}", 100.0 * c));
                format!("{crop}:{:+.2}[{}/{}]", s.t, s.samples[0], s.samples[1])
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    println!("      signed first {}", signed(Order::First));
    println!("      signed second {}", signed(Order::Second));
}

/// Runs test `control` of the target at `index` with the seed of a repeat and prints its line:
/// the second attempt of a test that did not behave as expected, which `main` runs in a process of
/// its own (`--repeat INDEX clean|control`). Whether it behaved as expected, `None` if there is no
/// such target.
fn repeat(index: usize, control: bool, clock: Clock, measurements: Option<usize>) -> Option<bool> {
    let target = TARGETS.get(index)?;
    let expected = !control && target.kind == Kind::Leaky;
    let label = match (control, target.kind) {
        (true, _) => "control",
        (false, Kind::Clean | Kind::Named) => "clean",
        (false, Kind::Leaky) => "leaky",
    };
    let name = format!("{} (repeat)", target.name);
    let mut test = Test::new(name.as_str()).clock(clock);
    if let Some(n) = measurements {
        test = test.measurements(n);
    }
    let report = (target.run)(test, control);
    let ok = report.leak() == expected;
    print_report(if ok { "ok" } else { "FAIL" }, label, &report);
    Some(ok)
}

/// The repeat of test `control` of the target at `index` in a new process of this program, with
/// the options of this one: whether it behaved as expected, `None` if the process did not run.
fn repeat_in_new_process(
    index: usize,
    control: bool,
    measurements: Option<usize>,
    use_dit: bool,
) -> Option<bool> {
    let mut cmd = std::process::Command::new(std::env::current_exe().ok()?);
    if let Some(n) = measurements {
        cmd.arg("--measurements").arg(n.to_string());
    }
    if !use_dit {
        cmd.arg("--no-dit");
    }
    if BATCH.load(Relaxed) != usize::MAX {
        cmd.arg("--batch").arg(BATCH.load(Relaxed).to_string());
    }
    if DETAIL.load(Relaxed) != 0 {
        cmd.arg("--detail");
    }
    cmd.arg("--repeat")
        .arg(index.to_string())
        .arg(if control { "control" } else { "clean" });
    let out = cmd.output().ok()?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    match out.status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

fn main() -> ExitCode {
    let mut measurements = None;
    let mut use_dit = true;
    let mut filter = String::new();
    // the repeat of one test, which this program runs in a new process of itself
    let mut repeat_of = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--measurements" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => measurements = Some(n),
                None => return usage(),
            },
            "--no-dit" => use_dit = false,
            "--batch" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => BATCH.store(n, Relaxed),
                None => return usage(),
            },
            "--detail" => DETAIL.store(1, Relaxed),
            "--repeat" => {
                let index = args.next().and_then(|i| i.parse::<usize>().ok());
                let control = match args.next().as_deref() {
                    Some("clean") => false,
                    Some("control") => true,
                    _ => return usage(),
                };
                match index {
                    Some(i) => repeat_of = Some((i, control)),
                    None => return usage(),
                }
            }
            _ if arg.starts_with('-') => return usage(),
            _ => filter = arg,
        }
    }
    let clock = Clock::best();
    let _dit = use_dit.then(dit::DitGuard::new);
    if let Some((index, control)) = repeat_of {
        return match repeat(index, control, clock, measurements) {
            Some(true) => ExitCode::SUCCESS,
            Some(false) => ExitCode::FAILURE,
            None => usage(),
        };
    }
    println!(
        "timing_screen: clock {clock}, DIT {}, carry-less multiplication {}, Keccak {}",
        if dit::is_enabled() {
            "set"
        } else if dit::is_supported() {
            "supported, not set"
        } else {
            "not available"
        },
        field::backend(),
        oracle::backend(),
    );
    let (mut checked, mut failed, mut repeated) = (0, 0, 0);
    let targets = TARGETS.iter().enumerate();
    let selected =
        |t: &Target| t.name.contains(&filter) && (t.kind != Kind::Named || !filter.is_empty());
    for (index, target) in targets.filter(|(_, t)| selected(t)) {
        for control in [false, true] {
            let expected = !control && target.kind == Kind::Leaky;
            let label = match (control, target.kind) {
                (true, _) => "control",
                (false, Kind::Clean | Kind::Named) => "clean",
                (false, Kind::Leaky) => "leaky",
            };
            let mut test = Test::new(target.name).clock(clock);
            if let Some(n) = measurements {
                test = test.measurements(n);
            }
            let report = (target.run)(test, control);
            let mut ok = report.leak() == expected;
            if ok {
                print_report("ok", label, &report);
            } else {
                // a verdict that is not the expected one is tested again, with another seed, in a
                // new process (the module's docs), or in this one if the program cannot run itself
                print_report("again", label, &report);
                repeated += 1;
                ok = match repeat_in_new_process(index, control, measurements, use_dit) {
                    Some(ok) => ok,
                    None => repeat(index, control, clock, measurements) == Some(true),
                };
            }
            checked += 1;
            if !ok {
                failed += 1;
            }
        }
    }
    if checked == 0 {
        eprintln!("timing_screen: no target matches {filter:?}");
        return ExitCode::from(2);
    }
    let note = match repeated {
        0 => String::new(),
        n => format!(" ({n} repeated)"),
    };
    if failed == 0 {
        println!("timing_screen: {checked} tests, all as expected{note}");
        ExitCode::SUCCESS
    } else {
        println!("timing_screen: {failed} of {checked} tests not as expected{note}");
        ExitCode::FAILURE
    }
}
