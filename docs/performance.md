# Performance

All numbers are for voleith 0.2.2, with one thread but in the section on threads. Times are given
as small / fast, for `Profile::SMALL` and `Profile::FAST`.

## Proof sizes

The size of a proof depends only on the profile, the number of witness bits and the degree, and
`Shape::proof_bytes` gives it before proving.

| statement | witness bits | small | fast |
|---|---|---|---|
| SHAKE256 preimage, degree 2 | 37,120 | 53,610 B | 77,348 B |
| SHAKE256 preimage, degree 16 | 6,720 | 14,274 B | 20,132 B |
| UOV signature (uov-Ip) on a secret message, degree 16 | 7,736 | 15,671 B | 22,164 B |

## Proofs

**Apple M4**, macOS 27.2.1, rustc 1.100.1, the default build, with the desktop in use (load average
2 to 4), 2026-12-08, the median of 12 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 10.8 / 2.51 ms | 10.1 / 1.99 ms |
| SHAKE256 preimage, degree 16 | 5.60 / 2.68 ms | 3.29 / 0.68 ms |
| UOV signature on a secret message, degree 16 | 6.69 / 3.41 ms | 3.92 / 1.15 ms |

**AMD EPYC** (Milan, Zen 3), one idle core of a shared virtual machine whose other cores carried a
load average of about 109, rustc 1.100.0, the default build, 2026-12-08, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 20.1 / 5.24 ms | 18.2 / 3.82 ms |
| SHAKE256 preimage, degree 16 | 11.9 / 6.24 ms | 6.58 / 1.48 ms |
| UOV signature on a secret message, degree 16 | 14.2 / 7.94 ms | 7.97 / 2.65 ms |

The numbers of 0.2.1 on this page came from a core that other work shared: against 0.2.1 in the
same runs, the EPYC proves under the small profile in 0.90 to 0.91 times the time, and the rest
within 3 %.

## Statements with their own products

Statements that multiply committed bits and bytes in their own code, outside the gadgets, under
`Profile::FAST`, the median of 12 runs on the M4 and 16 on the EPYC, on the same machines and days:

| statement | witness bits | Apple M4, prove / verify | AMD EPYC, prove / verify |
|---|---|---|---|
| products of degree 16: 1,024 groups of 16 bits with their product, and a product of degree 2 | 18,432 | 1.66 / 1.06 ms | 3.93 / 1.97 ms |
| products in GF(2⁸): 2,048 products of committed bytes, combined and each on its own, degree 2 | 49,152 | 2.57 / 2.38 ms | 6.31 / 5.35 ms |

Where the instructions of the products are detected at run time, as on x86-64 and on AArch64
Linux, each product of a statement's own code is a call. Marking the statement's `constraints`
`#[inline(always)]` compiles it into the passes, which run with the instructions, so that its
products inline:

```rust
impl Statement for MyStatement {
    // …
    #[inline(always)]
    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, prepared: &Self::Prepared<L>, e: &mut E) {
        // …
    }
}
```

With 0.2.1 on the EPYC, the two statements then proved in 4.24 and 6.70 ms, 1.15 and 1.09 times as
fast. Built as for Linux AArch64 on the M4, the first proved in 1.67 against 1.80 ms. In the M4's
own build, where the products inline already, it changes nothing.

## Threads

With the feature `parallel`, `prove` and `verify` run the VOLE commitment and its reconstruction,
the VOLE check and the transposition as tasks on rayon's threads, and `prove_parallel` runs the
passes of the constraints as tasks too. `RAYON_NUM_THREADS` sets the number of threads of rayon's
global pool. Under each, the default build with one thread from the same runs, then the feature's
build with 2, 4 and the most threads.

**Apple M4**, 4 performance and 6 efficiency cores, the same conditions, the median of 6 runs:

| statement | prove, one thread | `prove_parallel`, 2 / 4 / 10 threads | verify, one thread | verify, 2 / 4 / 10 threads |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2, small | 10.9 ms | 6.26 / 3.88 / 3.25 ms | 10.2 ms | 5.87 / 3.37 / 2.79 ms |
| SHAKE256 preimage, degree 2, fast | 2.51 ms | 1.40 / 1.19 / 1.22 ms | 2.01 ms | 1.28 / 1.00 / 1.07 ms |
| SHAKE256 preimage, degree 16, small | 5.68 ms | 3.30 / 2.35 / 2.23 ms | 3.32 ms | 2.04 / 1.29 / 1.31 ms |
| SHAKE256 preimage, degree 16, fast | 2.68 ms | 1.44 / 0.92 / 1.02 ms | 0.69 ms | 0.51 / 0.45 / 0.53 ms |
| UOV signature on a secret message, small | 6.78 ms | 4.06 / 2.91 / 2.91 ms | 3.93 ms | 2.57 / 1.79 / 1.76 ms |
| UOV signature on a secret message, fast | 3.42 ms | 1.95 / 1.36 / 1.53 ms | 1.16 ms | 0.96 / 0.90 / 0.96 ms |
| products of degree 16, fast | 1.67 ms | 1.02 / 0.74 / 0.85 ms | 1.06 ms | 0.67 / 0.55 / 0.64 ms |
| products in GF(2⁸), fast | 2.56 ms | 1.54 / 1.18 / 1.22 ms | 2.38 ms | 1.43 / 1.03 / 1.11 ms |

**AMD EPYC**, the 8 idle cores of one NUMA node (cores 52 to 63), the median of 8 runs:

| statement | prove, one thread | `prove_parallel`, 2 / 4 / 8 threads | verify, one thread | verify, 2 / 4 / 8 threads |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2, small | 20.1 ms | 13.9 / 9.11 / 7.88 ms | 18.2 ms | 11.4 / 6.78 / 5.31 ms |
| SHAKE256 preimage, degree 2, fast | 5.24 ms | 3.10 / 2.66 / 2.59 ms | 3.82 ms | 2.87 / 2.32 / 2.21 ms |
| SHAKE256 preimage, degree 16, small | 11.9 ms | 8.83 / 6.05 / 5.67 ms | 6.57 ms | 4.66 / 3.01 / 2.61 ms |
| SHAKE256 preimage, degree 16, fast | 6.26 ms | 3.41 / 2.15 / 2.22 ms | 1.48 ms | 1.37 / 1.19 / 1.19 ms |
| UOV signature on a secret message, small | 14.2 ms | 10.7 / 7.74 / 7.32 ms | 7.97 ms | 5.81 / 4.12 / 3.94 ms |
| UOV signature on a secret message, fast | 7.93 ms | 4.73 / 3.32 / 3.50 ms | 2.64 ms | 2.54 / 2.35 / 2.42 ms |
| products of degree 16, fast | 3.93 ms | 2.86 / 1.86 / 2.09 ms | 1.97 ms | 1.48 / 1.21 / 1.14 ms |
| products in GF(2⁸), fast | 6.29 ms | 4.35 / 3.25 / 3.55 ms | 5.34 ms | 3.17 / 2.44 / 2.30 ms |

* `prove` keeps the passes on the calling thread and gains less where they are most of a proof: the
  SHAKE256 preimage of degree 16 under the fast profile proves in 2.34 ms with 4 threads on the M4
  and 5.59 ms on the EPYC, against 0.92 and 2.15 ms with `prove_parallel`.
* The efficiency cores of the M4 slow the fast profile at 10 threads, and more threads gain little
  where a proof's parts are few: 16 instances, the points of the passes in fours.
* The feature's build with one thread of rayon's (`RAYON_NUM_THREADS=1`, which still runs a task
  beside the calling thread) takes 0.91 to 1.03 times the time of the default build on the M4 and
  0.92 to 1.14 times on the EPYC.
* On the EPYC the same binary varied by 10 % to 25 % with the cores it ran on and with what its
  process had run before: the SHAKE256 preimage of degree 16 under the small profile took from 4.6
  to 6.1 ms with 4 threads. Measure on your machine.

## Building blocks

From the same runs, the medians of the building blocks (small / fast where a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 6.46 / 0.97 ms | 11.4 / 1.64 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.34 / 0.94 ms | 11.4 / 1.63 ms |
| H1 of the leaf commitments of a small commitment: 11 instances of 2048 | 470 µs | 859 µs |
| `VOLEHash` of the 129 rows of a VOLE check, rows of 1098 / 4674 bytes | 10.6 / 45.6 µs | 29.5 / 102 µs |
| the transposition of the rows into 8,640 / 37,376 field elements | 19.2 / 78.2 µs | 30.3 / 150 µs |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.93 ms | 4.70 ms |
| the same: the verifier at Δ | 174 µs | 518 µs |
| the same: the plain check of the witness | 167 µs | 453 µs |
| 1024 independent products in GF(2¹²⁸) | 0.96 µs | 6.7 µs |
| 1024 dependent products (latency) | 7.5 µs | 10.5 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 167 ns | 301 ns |

`VOLEHash` multiplies two blocks per instruction with VPCLMULQDQ on the EPYC: 1.71 and 1.93 times
as fast as with PCLMULQDQ alone in 0.2.1, in the same runs.

The products on the M4 are those of PMULL, which inline there. On the EPYC they are calls of the
backend that `field` detects at run time, which the passes of `prove` and `verify` avoid
(`docs/design.md`). These benchmarks call the building blocks directly, outside `prove`, so they
do not include the DIT setting that the feature `constant-time` puts around a proof.

## Building for your processor

Where the target does not guarantee the instructions, as on x86-64 and on AArch64 Linux, voleith
detects them at run time. Building with them enabled lets every product inline, a statement's own
included:

```sh
RUSTFLAGS='-C target-cpu=native' cargo build --release
```

On the same EPYC with 0.2.1, proving the statements of the first tables then took 0 % to 11 % less
time and verifying 8 % to 14 % less, and the products of degree 16 above proved in 3.99 ms, 18 %
less. A binary built this way runs only on processors with those instructions.

## How the numbers were measured

The proofs were timed by a harness that calls the public API on the statements of
`tests/common`, and on two like its `Products` and `ByteProducts` for the statements with their
own products. Each run had an environment of a different size. This moves where the stack lands,
which can change a proof's time: on an Apple M4, a proof of degree 2 built as for
Linux AArch64 took up to 1.5 times as long at some placements, with 0.1.2 and 0.1.3 alike. The
median over many placements is a fairer figure than any single run. Where the functions land counts
too: on the M4, two builds of the statements with their own products, a commit apart, took 5 % more
time in one than in the other, until every function was aligned to 64 bytes, when they took the
same.

The [changelog](../CHANGELOG.md) compares each release with the one before it.

## Measuring it yourself

* `cargo bench --bench voleith` runs the benchmarks of the building blocks (criterion), among them
  the passes of statements with their own products (`own-products/*`).
* `cargo run --release --example timing` times proofs of a SHAKE256 preimage under both layouts
  and both profiles.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
