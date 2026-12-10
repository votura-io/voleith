//! A timing screen of the prover's work on secrets, with side-channel-toolkit's `timing` (dudect's
//! test): each target runs on a fixed secret and on random ones, and must show no difference, and
//! once more with the fixed secret in both classes (the control), which must show none either. A
//! power by square and multiply with a secret exponent, documented for public exponents only, must
//! show one: it shows that the test sees a leak where there is one.
//!
//! ```text
//! cargo run --release --example timing_screen -- [--measurements N] [--no-dit] [FILTER]
//! ```
//!
//! Each line is the report of one test (`timing::Report`): the measurements, the means per call
//! of the two classes, their difference with its 95 % interval, and the smallest difference that
//! the run would have found. A test whose verdict is not the expected one runs once more with
//! another seed, and fails only if the repeat agrees, since a statistic lands beyond the threshold
//! now and then without a leak (side-channel-toolkit's README). The exit status is 0 when every
//! test behaves as expected.
//!
//! A secret that fits in a register enters in two random shares that the operation recombines,
//! so that what the operation loads is random in both classes: on the Apple M4 a loaded value
//! takes a time that depends on whether it repeats from one call to the next, which a fixed class
//! makes it do (side-channel-toolkit's `timing_repeated_values`). Witnesses, seeds of leaves and
//! rows stay as they are. On AArch64 the targets run with DIT set, as `prove` sets it with the
//! feature `constant-time`, unless `--no-dit`.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{hint::black_box, process::ExitCode};

use common::Products;
use side_channel_toolkit::{
    ct::Mask,
    dit,
    timing::{Clock, Report, Rng, Test},
};
use voleith::{
    Gf128, Statement,
    cs::{L4, byte_term, fold_failure, x_if_bit},
    field, oracle, prg,
    uhash::{self, VoleHasher, ZkHashKey, leaf_hash},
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

/// Random bytes. Every input is an array inside the batch that the test keeps, not a buffer on the
/// heap: two classes whose buffers were allocated in a different order would differ in where they
/// lie, and so possibly in their time.
fn bytes<const N: usize>(rng: &mut Rng) -> [u8; N] {
    let mut x = [0u8; N];
    rng.fill(&mut x);
    x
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

const TARGETS: &[Target] = &[
    Target {
        name: "product in GF(2^128), the build's backend, secret factor",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(SECRET, rng), u128_of(rng));
            let random = |rng: &mut Rng| (shares(u128_of(rng), rng), u128_of(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |((a, b), p)| {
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
    eprintln!("usage: timing_screen [--measurements N] [--no-dit] [FILTER]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut measurements = None;
    let mut use_dit = true;
    let mut filter = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--measurements" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => measurements = Some(n),
                None => return usage(),
            },
            "--no-dit" => use_dit = false,
            _ if arg.starts_with('-') => return usage(),
            _ => filter = arg,
        }
    }
    let clock = Clock::best();
    let _dit = use_dit.then(dit::DitGuard::new);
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
    for target in TARGETS.iter().filter(|t| t.name.contains(&filter)) {
        for control in [false, true] {
            let expected = !control && target.kind == Kind::Leaky;
            let label = match (control, target.kind) {
                (true, _) => "control",
                (false, Kind::Clean) => "clean",
                (false, Kind::Leaky) => "leaky",
            };
            // a verdict that is not the expected one is tested again, with another seed
            let mut name = target.name.to_string();
            let ok = loop {
                let mut test = Test::new(name.as_str()).clock(clock);
                if let Some(n) = measurements {
                    test = test.measurements(n);
                }
                let report = (target.run)(test, control);
                let ok = report.leak() == expected;
                if ok || name != target.name {
                    println!("{:<5} {label:<8} {report}", if ok { "ok" } else { "FAIL" });
                    break ok;
                }
                println!("{:<5} {label:<8} {report}", "again");
                name.push_str(" (repeat)");
                repeated += 1;
            };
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
