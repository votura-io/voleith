# Performance

All numbers are for voleith 0.3.0, with one thread but in the section on threads. Times are given
as small / fast, for `Profile::<L128>::SMALL` and `Profile::<L128>::FAST`.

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
2.7 to 4.5), 2026-12-09, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 10.9 / 2.52 ms | 10.0 / 2.01 ms |
| SHAKE256 preimage, degree 16 | 5.69 / 2.70 ms | 3.25 / 0.68 ms |
| UOV signature on a secret message, degree 16 | 6.70 / 3.45 ms | 3.89 / 1.16 ms |

**AMD EPYC** (Milan, Zen 3), one idle core of a shared virtual machine whose other cores carried a
load average of 140 to 170, rustc 1.100.0, the default build with glibc's allocator as it comes,
2026-12-09, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 25.3 / 6.12 ms | 21.0 / 4.42 ms |
| SHAKE256 preimage, degree 16 | 15.5 / 7.35 ms | 7.61 / 1.73 ms |
| UOV signature on a secret message, degree 16 | 18.2 / 9.34 ms | 9.24 / 3.08 ms |

The EPYC was busier than on 2026-12-08: 0.2.2 itself took 1.15 to 1.16 times its time of that day
in these runs, in every case. Against 0.2.2 in the same runs:

* On the M4, proofs take 0.99 to 1.01 times the time, verifications 0.98 to 1.02, and the
  building blocks below are within 2 %.
* On the EPYC, verifications take 1.00 to 1.01 times the time and proofs under the fast profile
  1.01 to 1.02, but proofs under the small profile 1.09 to 1.12. This comes from glibc's
  allocator, not from the work: with its heap kept between proofs (`MALLOC_TRIM_THRESHOLD_` and
  `MALLOC_TOP_PAD_` raised, `MALLOC_MMAP_THRESHOLD_` fixed), proofs take 1.00 to 1.02 times the
  time of 0.2.2 and verifications 0.99 to 1.01, in 12 runs.

glibc gives the top of its heap back to the system when a free leaves enough room there, and the
next proof then faults its megabytes of buffers in again. Whether a proof's last frees leave the
top free depends on where small blocks of the same proof land, which no code decides on purpose:
0.2.2's interpolation allocated some 240 small vectors per proof, which happened to hold the top,
and 0.3.0's builds them in one buffer. For the products of degree 16 below, 0.3.0 makes 2.5 times
as many page faults as 0.2.2 and the heap grows and shrinks twice as often, and a copy of 0.3.0
with 0.2.2's interpolation is as fast as 0.2.2. A program that proves many times on glibc can keep
its heap with `mallopt` or these variables, or use another allocator: voleith does not change the
allocator of the process it runs in.

## Statements with their own products

Statements that multiply committed bits and bytes in their own code, outside the gadgets, under
`Profile::<L128>::FAST`, the median of 24 runs on the M4 and 16 on the EPYC, on the same machines
and days:

| statement | witness bits | Apple M4, prove / verify | AMD EPYC, prove / verify |
|---|---|---|---|
| products of degree 16: 1,024 groups of 16 bits with their product, and a product of degree 2 | 18,432 | 1.68 / 1.06 ms | 5.16 / 2.71 ms |
| products in GF(2⁸): 2,048 products of committed bytes, combined and each on its own, degree 2 | 49,152 | 2.58 / 2.38 ms | 7.65 / 6.32 ms |

Against 0.2.2 in the same runs, the M4 takes 1.00 to 1.02 times the time. The EPYC takes 1.14 and
1.20 times for the first, from the allocator as above (1.01 and 1.00 with the heap kept), and 1.05
and 1.03 for the second.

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

With the feature `parallel`, `prove` and `verify` run as one task of rayon's pool while the calling
thread waits, and their parts as tasks within it: the VOLE commitment and its reconstruction, the
VOLE check, the transposition, and the prover's passes over the constraints, beside the statement's
own work. `RAYON_NUM_THREADS` sets the number of threads of rayon's global pool. Under each, the
default build with one thread from the same runs, then the feature's build with 2, 4 and 10 threads.

**Apple M4**, 4 performance and 6 efficiency cores, the desktop in use (load average 2.6 to 3.9),
the median of 8 runs:

| statement | prove, one thread | prove, 2 / 4 / 10 threads | verify, one thread | verify, 2 / 4 / 10 threads |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2, small | 10.9 ms | 6.40 / 4.20 / 3.45 ms | 10.1 ms | 5.96 / 3.65 / 2.84 ms |
| SHAKE256 preimage, degree 2, fast | 2.54 ms | 1.51 / 1.20 / 1.21 ms | 2.02 ms | 1.33 / 1.05 / 1.10 ms |
| SHAKE256 preimage, degree 16, small | 5.73 ms | 3.42 / 2.50 / 2.43 ms | 3.32 ms | 2.03 / 1.35 / 1.32 ms |
| SHAKE256 preimage, degree 16, fast | 2.72 ms | 1.50 / 1.09 / 1.18 ms | 0.70 ms | 0.52 / 0.48 / 0.57 ms |
| UOV signature on a secret message, small | 6.75 ms | 4.12 / 3.29 / 3.08 ms | 3.93 ms | 2.57 / 1.99 / 1.80 ms |
| UOV signature on a secret message, fast | 3.48 ms | 1.97 / 1.79 / 1.73 ms | 1.18 ms | 0.97 / 0.94 / 1.03 ms |
| products of degree 16, fast | 1.68 ms | 1.01 / 0.68 / 0.85 ms | 1.07 ms | 0.70 / 0.51 / 0.65 ms |
| products in GF(2⁸), fast | 2.58 ms | 1.55 / 1.14 / 1.22 ms | 2.40 ms | 1.46 / 1.02 / 1.13 ms |

* Four threads on four performance cores, with other work on the desktop, vary by about 10 %
  between runs: in an earlier run of 6 the same day, the same code proved the UOV signature in
  2.76 / 1.34 ms with 4 threads.
* In 0.2.2 the calling thread worked beside the pool, the statement's work on it, so that a pool of
  one thread ran two. Against 0.2.2's `prove_parallel` on the M4, 0.3.0 takes up to 1.11 times the
  time with 1 thread and up to 1.08 with 2, and 0.92 to 1.13 with 4 and 0.95 to 1.03 with 10 across
  two runs. A proof enters the pool once, and its parts then enter it from a thread of the pool.
* The feature's build with one thread of rayon's takes 1.01 to 1.04 times the time of the default
  build on the M4.
* The efficiency cores of the M4 slow the fast profile at 10 threads, and more threads gain little
  where a proof's parts are few: 16 instances, the points of the passes in fours.

**AMD EPYC**: not measured for 0.3.0, as no node of the shared machine had idle cores on
2026-12-09. With 0.2.2 on the 8 idle cores of one node, `prove_parallel` proved the SHAKE256
preimage of degree 16 under the fast profile in 2.15 ms with 4 threads against 6.26 ms with one, and
the same binary varied by 10 % to 25 % with the cores it ran on and with what its process had run
before.

## Building blocks

From the same runs, the medians of the building blocks (small / fast where a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 6.49 / 0.97 ms | 14.7 / 1.90 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.34 / 0.95 ms | 13.2 / 1.88 ms |
| H1 of the leaf commitments of a small commitment: 11 instances of 2048 | 471 µs | 993 µs |
| `VOLEHash` of the 129 rows of a VOLE check, rows of 1098 / 4674 bytes | 10.7 / 45.1 µs | 33.7 / 118 µs |
| the transposition of the rows into 8,640 / 37,376 field elements | 19.3 / 78.1 µs | 35.0 / 174 µs |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.96 ms | 5.57 ms |
| the same: the verifier at Δ | 175 µs | 619 µs |
| the same: the plain check of the witness | 168 µs | 555 µs |
| 1024 independent products in GF(2¹²⁸) | 0.96 µs | 8.0 µs |
| 1024 dependent products (latency) | 8.3 µs | 12.2 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 170 ns | 350 ns |

Against 0.2.2 in the same runs, the M4's are within 2 %. On the EPYC, the passes over the
constraints and the products take 1.00 to 1.06 times the time, the same with the heap kept, a
difference that this page does not explain and that moved with the harness that ran them, and
`VOLECommit` of the small profile 1.12 times (1.00 with the heap kept), from the allocator as above.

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
time and verifying 8 % to 14 % less, and the products of degree 16 proved in 3.99 ms, 18 % less. A
binary built this way runs only on processors with those instructions.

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
