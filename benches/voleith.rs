//! Criterion benchmarks of the building blocks of `voleith`:
//!
//! ```text
//! cargo bench -p voleith --bench voleith
//! ```
//!
//! | group | id | what it measures |
//! |---|---|---|
//! | `field` | `mul/1024`, `mul_portable/1024` | 1024 independent products in GF(2¹²⁸), PMULL and portable |
//! | `prg` | `leaf/2857` | one leaf expanded to 2857 bytes by `Prg` (a new AES key and 179 blocks) |
//! | `prg` | `stream/2857`, `nodes/8`, `leaves/4` | the kernels of the vector commitment and of the expansion: a key and 2857 bytes (`prg::stream`), eight nodes of the tree (`prg::node_blocks`), four leaves (`prg::leaf_blocks`) |
//! | `vole` | `commit/<profile>`, `reconstruct/<profile>` | the VOLE commitment of 2857-byte rows (the length of an attestation) |
//! | `vole` | `transpose/22856` | 22,856 columns of 128 rows to field elements |
//! | `keccak` | `prover-passes/16-points`, `verifier-pass/1-point`, `plain-check` | one permutation's constraints (degree-16 layout) as `prove` and `verify` run them: the prover at its 16 points, the verifier at Δ, and the plain check of the witness |
//! | `own-products` | `<statement>/prover-passes`, `<statement>/verifier-pass`, `<statement>/plain-check` | the same for statements that multiply committed bits and bytes in their own code, outside the gadgets: `tests/common`'s `Products` of degree 16 (1024 groups, 18,432 bits) and `ByteProducts` (2048 products in GF(2⁸), degree 2) |
//! | `faest` | `sign/<set>`, `verify/<set>` | a FAEST v3 signature of a 33-byte message and its verification, with each of the six parameter sets |
//! | `faest-em` | `sign/<set>`, `verify/<set>` | the same with FAEST-EM v3's six parameter sets |

#[path = "../tests/common/mod.rs"]
mod common;

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use voleith::{
    Challenge, Eval, Gf128, L128, L192, L256, Level, Profile, Statement, bavc, faest,
    gadgets::keccak::{Byte, Layout, constrain_permutation, shake256_input},
    prg::{self, Prg},
    proof,
    uhash::ZkHashKey,
    vole,
};

fn field(c: &mut Criterion) {
    let mut rng = StdRng::seed_from_u64(1);
    let a: Vec<Gf128> = (0..1024).map(|_| Gf128(rng.random())).collect();
    let b: Vec<Gf128> = (0..1024).map(|_| Gf128(rng.random())).collect();
    let mut group = c.benchmark_group("field");
    group.throughput(Throughput::Elements(1024));
    group.bench_function("mul/1024", |bench| {
        bench.iter(|| {
            let mut acc = Gf128::ZERO;
            for (x, y) in a.iter().zip(&b) {
                acc += *x * *y;
            }
            black_box(acc)
        })
    });
    group.bench_function("mul_chain/1024", |bench| {
        bench.iter(|| {
            let mut acc = Gf128::ONE;
            for x in &a {
                acc *= *x;
            }
            black_box(acc)
        })
    });
    group.bench_function("mul_portable/1024", |bench| {
        bench.iter(|| {
            let mut acc = Gf128::ZERO;
            for (x, y) in a.iter().zip(&b) {
                acc += x.mul_portable(*y);
            }
            black_box(acc)
        })
    });
    group.finish();
}

fn prg(c: &mut Criterion) {
    let mut group = c.benchmark_group("prg");
    let mut out = vec![0u8; 2857];
    group.throughput(Throughput::Bytes(out.len() as u64));
    group.bench_function("leaf/2857", |b| {
        let mut sd = [1u8; 16];
        b.iter(|| {
            sd[0] = sd[0].wrapping_add(1);
            Prg::new(&sd, &[2; 16], 0x8000_0001).read(&mut out);
            black_box(out[0])
        })
    });
    group.bench_function("stream/2857", |b| {
        let mut sd = [1u8; 16];
        b.iter(|| {
            sd[0] = sd[0].wrapping_add(1);
            prg::stream(&sd, &[2; 16], 0x8000_0001, &mut out);
            black_box(out[0])
        })
    });
    // the inputs pass through `black_box`, since a key that does not change would let the
    // compiler compute its blocks once, outside the loop
    group.throughput(Throughput::Elements(8));
    group.bench_function("nodes/8", |b| {
        let keys: [[u8; 16]; 8] = core::array::from_fn(|i| [i as u8; 16]);
        let tweaks = [7, 8, 9, 10, 11, 12, 13, 14];
        b.iter(|| prg::node_blocks(black_box(&keys), black_box(&[2; 16]), black_box(&tweaks)))
    });
    group.throughput(Throughput::Elements(4));
    group.bench_function("leaves/4", |b| {
        let keys: [[u8; 16]; 4] = core::array::from_fn(|i| [i as u8; 16]);
        b.iter(|| prg::leaf_blocks(black_box(&keys), black_box(&[2; 16]), black_box(5)))
    });
    group.finish();
}

fn vole_layer(c: &mut Criterion) {
    let lhat = 2857;
    let mut group = c.benchmark_group("vole");
    group.sample_size(10);
    for profile in Profile::<L128>::ALL {
        let r = [7u8; 16];
        let iv = [9u8; 16];
        group.bench_with_input(
            BenchmarkId::new("commit", profile.name()),
            &profile,
            |b, p| b.iter(|| vole::commit(p, &r, &iv, lhat)),
        );
        let vc = vole::commit(&profile, &r, &iv, lhat);
        let chall = {
            let mut ch = [0x5au8; 16];
            for bit in profile.delta_bits()..128 {
                ch[bit / 8] &= !(1 << (bit % 8));
            }
            ch
        };
        let i_delta = profile.decode_challenge(&chall);
        if let Some(opening) = bavc::open(&profile, &vc.decom, &i_delta) {
            let coms: Vec<[u8; 48]> = opening.coms.iter().map(|x| **x).collect();
            let mut nodes: Vec<[u8; 16]> = opening.nodes.iter().map(|x| **x).collect();
            nodes.resize(profile.t_open(), [0; 16]);
            group.bench_with_input(
                BenchmarkId::new("reconstruct", profile.name()),
                &profile,
                |b, p| b.iter(|| vole::reconstruct(p, &i_delta, &coms, &nodes, &vc.c, &iv, lhat)),
            );
        }
        if profile == Profile::<L128>::SMALL {
            group.bench_function("transpose/22856", |b| {
                b.iter(|| vole::transpose(&vc.v, 0, 22_856))
            });
        }
    }
    group.finish();
}

/// One permutation of SHAKE256 under the degree-16 layout, its output bits constrained to zero.
struct Permutation;

impl Statement for Permutation {
    type Prepared<L: Level> = ();
    fn witness_bits(&self) -> usize {
        320 + Layout::DEGREE_16.committed_bits()
    }
    fn degree(&self) -> usize {
        16
    }
    fn write_public(&self, _: &mut Vec<u8>) {}
    fn prepare<L: Level>(&self, _: &Challenge<L>) {}
    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        let input: Vec<Byte> = (0..40).map(|i| Byte::Witness(8 * i)).collect();
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &Layout::DEGREE_16, state, 320, 256);
        for v in &out {
            e.constrain_zero(*v);
        }
        e.give_vals(out);
    }
}

/// One permutation's constraints (degree-16 layout) as `prove` and `verify` run them: the prover
/// at its 16 points, the verifier at Δ, and the plain check (on a witness that does not satisfy
/// them, which takes the same time).
fn keccak_gadget(c: &mut Criterion) {
    let bits = Permutation.witness_bits();
    let mut rng = StdRng::seed_from_u64(2);
    let v: Vec<Gf128> = (0..bits).map(|_| Gf128(rng.random())).collect();
    let w: Vec<u8> = (0..bits / 8).map(|_| rng.random()).collect();
    let key = ZkHashKey::<Gf128>::new(&[3; 56]);
    let kernels = proof::runs_kernels(&Permutation, &(), &w);
    let mut group = c.benchmark_group("keccak");
    group.bench_function("prover-passes/16-points", |b| {
        b.iter(|| {
            black_box(proof::prover_hashes(
                &Permutation,
                &(),
                &v,
                &w,
                &key,
                kernels,
            ))
        })
    });
    group.bench_function("verifier-pass/1-point", |b| {
        b.iter(|| {
            black_box(proof::verifier_hash(
                &Permutation,
                &(),
                &v,
                Gf128(0x1234),
                &key,
            ))
        })
    });
    group.bench_function("plain-check", |b| {
        b.iter(|| black_box(proof::plain_check(&Permutation, &(), &w)))
    });
    group.finish();
}

/// The passes of one statement with random tags, as in [`keccak_gadget`].
fn passes<S: Statement>(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    name: &str,
    st: &S,
    w: &[u8],
) {
    let mut rng = StdRng::seed_from_u64(3);
    let v: Vec<Gf128> = (0..st.witness_bits())
        .map(|_| Gf128(rng.random()))
        .collect();
    let key = ZkHashKey::<Gf128>::new(&[3; 56]);
    let prepared = st.prepare(&Challenge::<L128>::from_slice(&[1; 56]).expect("a challenge"));
    // the evaluator that `prove` chooses for the statement
    let kernels = proof::runs_kernels(st, &prepared, w);
    group.bench_function(format!("{name}/prover-passes"), |b| {
        b.iter(|| black_box(proof::prover_hashes(st, &prepared, &v, w, &key, kernels)))
    });
    group.bench_function(format!("{name}/verifier-pass"), |b| {
        b.iter(|| black_box(proof::verifier_hash(st, &prepared, &v, Gf128(0x1234), &key)))
    });
    group.bench_function(format!("{name}/plain-check"), |b| {
        b.iter(|| black_box(proof::plain_check(st, &prepared, w)))
    });
}

/// Statements that multiply committed bits and bytes in their own code, outside the gadgets: the
/// code that the passes of `prove` and `verify` evaluate homogeneous (`cs`).
fn own_products(c: &mut Criterion) {
    let mut rng = common::ShakeRng::new("bench/own-products");
    let products = common::Products {
        degree: 16,
        groups: 1024,
    };
    let w = products.witness(&mut rng);
    let bytes = common::ByteProducts { n: 2048 };
    let wb = bytes.witness(&mut rng);
    let mut group = c.benchmark_group("own-products");
    passes(&mut group, "products-d16", &products, &w);
    passes(&mut group, "byte-products-d2", &bytes, &wb);
    group.finish();
}

/// A FAEST v3 signature and its verification with the parameter set `set`.
fn faest_set<L: Level>(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    set: faest::ParameterSet<L>,
) {
    let mut rng = common::ShakeRng::new("bench/faest");
    let (sk, pk) = faest::keygen::<L, _>(&mut rng);
    let msg = [0x5a; 33];
    let sig = faest::sign(&set, &sk, &msg, &mut rng).expect("a signature");
    group.bench_function(format!("sign/{}", set.name()), |b| {
        b.iter(|| black_box(faest::sign_with_randomness(&set, &sk, &msg, &[1; 32])))
    });
    group.bench_function(format!("verify/{}", set.name()), |b| {
        b.iter(|| black_box(faest::verify(&set, &pk, &msg, &sig)))
    });
}

/// A FAEST-EM v3 signature and its verification with the parameter set `set`.
fn em_set<L: Level>(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    set: faest::em::ParameterSet<L>,
) {
    let mut rng = common::ShakeRng::new("bench/faest-em");
    let (sk, pk) = faest::em::keygen::<L, _>(&mut rng);
    let msg = [0x5a; 33];
    let sig = faest::em::sign(&set, &sk, &msg, &mut rng).expect("a signature");
    group.bench_function(format!("sign/{}", set.name()), |b| {
        b.iter(|| black_box(faest::em::sign_with_randomness(&set, &sk, &msg, &[1; 32])))
    });
    group.bench_function(format!("verify/{}", set.name()), |b| {
        b.iter(|| black_box(faest::em::verify(&set, &pk, &msg, &sig)))
    });
}

/// FAEST-EM v3 with each of its six parameter sets.
fn em_sets(c: &mut Criterion) {
    let mut group = c.benchmark_group("faest-em");
    em_set(&mut group, faest::em::ParameterSet::<L128>::SMALL);
    em_set(&mut group, faest::em::ParameterSet::<L128>::FAST);
    em_set(&mut group, faest::em::ParameterSet::<L192>::SMALL);
    em_set(&mut group, faest::em::ParameterSet::<L192>::FAST);
    em_set(&mut group, faest::em::ParameterSet::<L256>::SMALL);
    em_set(&mut group, faest::em::ParameterSet::<L256>::FAST);
    group.finish();
}

/// FAEST v3 with each of its six parameter sets.
fn faest_sets(c: &mut Criterion) {
    let mut group = c.benchmark_group("faest");
    faest_set(&mut group, faest::ParameterSet::<L128>::SMALL);
    faest_set(&mut group, faest::ParameterSet::<L128>::FAST);
    faest_set(&mut group, faest::ParameterSet::<L192>::SMALL);
    faest_set(&mut group, faest::ParameterSet::<L192>::FAST);
    faest_set(&mut group, faest::ParameterSet::<L256>::SMALL);
    faest_set(&mut group, faest::ParameterSet::<L256>::FAST);
    group.finish();
}

fn main() {
    let mut c = Criterion::default().configure_from_args();
    faest_sets(&mut c);
    em_sets(&mut c);
    keccak_gadget(&mut c);
    own_products(&mut c);
    field(&mut c);
    prg(&mut c);
    vole_layer(&mut c);
    c.final_summary();
}
