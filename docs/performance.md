# Performance

All numbers are for voleith 0.3.0 at λ = 128, with one thread but in the section on threads, but
those of the levels λ = 192 and 256 and of 0.3.1 against 0.3.0, which are for 0.3.1. Times are
given as small / fast, for `Profile::<L>::SMALL` and `Profile::<L>::FAST`.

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
4 to 8), 2026-12-09, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 11.0 / 2.46 ms | 10.3 / 1.89 ms |
| SHAKE256 preimage, degree 16 | 5.72 / 2.77 ms | 3.33 / 0.66 ms |
| UOV signature on a secret message, degree 16 | 6.49 / 3.56 ms | 3.99 / 1.15 ms |

**AMD EPYC** (Milan, Zen 3), one idle core of a shared virtual machine whose other cores carried a
load average of 106 to 120, rustc 1.100.0, the default build with glibc's allocator as it comes,
2026-12-09, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 20.0 / 5.18 ms | 18.2 / 3.74 ms |
| SHAKE256 preimage, degree 16 | 11.9 / 6.39 ms | 6.56 / 1.48 ms |
| UOV signature on a secret message, degree 16 | 13.6 / 8.07 ms | 7.99 / 2.65 ms |

Against 0.2.2 in the same runs:

* On the M4, proofs take 0.97 to 1.02 times the time and verifications 0.93 to 1.01. The
  same binaries differ by 1 % to 2 % between runs on the desktop in use.
* On the EPYC, proofs take 0.98 to 1.02 times the time and verifications 0.97 to 1.01. Proofs of
  degree 16 under the fast profile take 1.02 times the time, as they did before the buffers below
  were kept: the passes over the constraints take a few percent more there (the building blocks
  below).

voleith 0.3.1 against 0.3.0 at λ = 128, the same harness built against both, 12 runs alternated,
2026-12-10: on the EPYC (one idle core, load average 100 on the others), proofs and verifications
take 0.997 to 1.013 times the time, most of them 1.004 to 1.009, and the VOLE commitment under the
small profile 1.012 times; on the M4 (load average 3), 0.988 to 1.016 times. `VOLEHash` took 1.04
times the time on the M4 and 0.995 on the EPYC: its code at λ = 128 is that of 0.3.0, inlined into
the harness's own loop, so that we take it for the placement of code, unverified, as is the
verifier's pass over the constraints, 1.06 times on the M4 (faster in 6 runs of 12) and 1.006 on the
EPYC.

## The levels λ = 192 and 256

voleith 0.3.1, the statements of the tables above with the UOV parameters of the level (uov-III at
192, uov-V at 256), one thread, the median of 6 runs, 2026-12-10. The sizes of the proofs:

| statement | 192 | 256 |
|---|---|---|
| SHAKE256 preimage, degree 2 | 80,124 / 118,244 B | 113,536 / 161,588 B |
| SHAKE256 preimage, degree 16 | 24,700 / 35,108 B | 39,792 / 54,324 B |
| UOV signature on a secret message, degree 16 | 27,916 / 39,932 B | 45,666 / 62,868 B |

**Apple M4**, the desktop in use (load average 3):

| statement | 192: prove | 192: verify | 256: prove | 256: verify |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2 | 25.3 / 5.36 ms | 23.6 / 4.30 ms | 43.5 / 9.09 ms | 41.6 / 7.08 ms |
| SHAKE256 preimage, degree 16 | 16.5 / 6.64 ms | 9.61 / 1.70 ms | 29.4 / 12.7 ms | 19.5 / 3.15 ms |
| UOV signature on a secret message, degree 16 | 22.2 / 11.6 ms | 13.0 / 4.30 ms | 42.5 / 24.5 ms | 26.7 / 8.93 ms |

**AMD EPYC**, one idle core of the shared machine (load average 100 on the others):

| statement | 192: prove | 192: verify | 256: prove | 256: verify |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2 | 59.1 / 15.5 ms | 53.2 / 11.1 ms | 98.9 / 23.2 ms | 92.9 / 17.0 ms |
| SHAKE256 preimage, degree 16 | 46.5 / 26.4 ms | 21.1 / 4.40 ms | 73.1 / 38.8 ms | 41.9 / 7.37 ms |
| UOV signature on a secret message, degree 16 | 63.0 / 40.7 ms | 29.4 / 10.7 ms | 113 / 75.3 ms | 60.4 / 22.5 ms |

The vector commitments have 1.8 and 2.7 times the leaves of λ = 128 under the small profile and 1.7
and 2.3 times under the fast one, each leaf's PRG gives 1.5 and 2 times the blocks of AES, of 12
and 14 rounds, and a product in GF(2¹⁹²) or GF(2²⁵⁶) takes 6 or 9 carry-less products of 64 bits,
against 3 by Karatsuba in GF(2¹²⁸). Those products run one at a time, each detecting the
instructions, without the batched kernels of GF(2¹²⁸) and without passes compiled with the
instructions. On the M4, whose target has PMULL, they inline all the same. On x86-64, whose
default target does not have PCLMULQDQ, each one is a call: the EPYC takes 2.5 to 4.0 times the
M4's time for the statements of degree 16 at 192 and 256, against 2.0 to 2.4 times at 128. Passes
of the larger fields compiled with the instructions, as those of GF(2¹²⁸), would close part of
that gap, and a build with them enabled (below) lets them inline, which this page has not measured
at these levels.

### Memory and the allocator

A proof and a verification keep their large buffers for the next ones rather than free them: the
node keys, the seeds and the commitments of the leaves, the rows of the VOLE, the columns of the
tags and the vectors of values of the evaluators, among others (`docs/side-channels.md` lists them
and how they are wiped). After a proof and a verification of the statements above, the process keeps
1.4 to 3.9 MB, and 2.6 to 6.3 MB with the feature `parallel`, whose passes run at once.
`voleith::release_buffers()` frees them.

Kept buffers make a proof's time independent of what the allocator does with megabytes that are
freed and asked for again. glibc gives the top of its heap back to the system when a free leaves
enough room there, and the next proof then faults the pages in again one by one. Without kept
buffers, in the same runs on the EPYC, proofs under the small profile took 1.09 to 1.13 times the
time of 0.2.2. A run of the SHAKE256 proof of degree 2 under the small profile (18 proofs) made
15,428 page faults, against 1,943 with 0.2.2 and 1,852 with the kept buffers. Whether a proof's
frees left that room depended on where small blocks of the same proof landed, which no code decides
on purpose: 0.2.2's interpolation allocated some 240 small vectors per proof, which happened to hold
the top of the heap.

What your statement's own code allocates is up to the allocator. glibc maps a block of 128 KiB or
more on its own, and faults its pages in at each allocation, until the free of such a block raises
that threshold. 0.2.2 freed megabytes after each proof, which raised it, and voleith now keeps
them, so a statement that allocates such a block at each call takes longer than it did with 0.2.2.
The UOV statement of the benchmarks, written to encode its public key afresh at each call
(`pk.to_bytes()`, 278 KB), proved in 1.02 / 1.06 times the time of 0.2.2 and verified in 1.04 /
1.12 on the EPYC: 3,704 page faults against 1,149 in a run of 18 verifications and the proof they
check. Written to keep the key's bytes, as the statement of the tests does and as the table above
measures, it takes 1.00 / 1.02 and 1.00 / 1.01 times the time. Keep large buffers in the
statement, or set glibc's thresholds (`mallopt`, `MALLOC_MMAP_THRESHOLD_`), or use another
allocator: voleith does not change the allocator of the process it runs in.

## Statements with their own products

Statements that multiply committed bits and bytes in their own code, outside the gadgets, under
`Profile::<L128>::FAST`, the median of 16 runs, on the same machines and days:

| statement | witness bits | Apple M4, prove / verify | AMD EPYC, prove / verify |
|---|---|---|---|
| products of degree 16: 1,024 groups of 16 bits with their product, and a product of degree 2 | 18,432 | 1.60 / 0.99 ms | 3.92 / 1.95 ms |
| products in GF(2⁸): 2,048 products of committed bytes, combined and each on its own, degree 2 | 49,152 | 2.42 / 2.19 ms | 5.43 / 4.47 ms |

Against 0.2.2 in the same runs, the M4 takes 0.90 to 0.94 times the time. The EPYC takes 1.00 and
0.99 times for the first, where 0.3.0 without kept buffers took 1.14 and 1.19 from the allocator
as above, and 0.86 and 0.84 for the second, whose rows and columns of 0.8 MB each 0.2.2 asked the
allocator for at each proof.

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
own work. `RAYON_NUM_THREADS` sets the number of threads of rayon's global pool. Below, the
feature's build with 1, 2, 4 and 10 threads on the M4 and 1, 2, 4 and 8 on the EPYC, small and fast
on separate rows.

**Apple M4**, 4 performance and 6 efficiency cores, the desktop in use (load average 4 to 5), the
median of 8 runs:

| statement | prove, 1 / 2 / 4 / 10 threads | verify, 1 / 2 / 4 / 10 threads |
|---|---|---|
| SHAKE256 preimage, degree 2, small | 11.0 / 6.22 / 4.22 / 3.38 ms | 10.1 / 5.87 / 3.72 / 2.98 ms |
| SHAKE256 preimage, degree 2, fast | 2.50 / 1.38 / 1.09 / 1.13 ms | 1.88 / 1.16 / 0.94 / 0.97 ms |
| SHAKE256 preimage, degree 16, small | 5.75 / 3.31 / 2.59 / 2.42 ms | 3.31 / 2.01 / 1.44 / 1.36 ms |
| SHAKE256 preimage, degree 16, fast | 2.81 / 1.55 / 1.29 / 1.34 ms | 0.66 / 0.47 / 0.44 / 0.53 ms |
| UOV signature on a secret message, small | 6.56 / 3.72 / 3.11 / 2.95 ms | 3.98 / 2.56 / 1.95 / 1.83 ms |
| UOV signature on a secret message, fast | 3.56 / 1.94 / 1.76 / 1.87 ms | 1.15 / 0.94 / 0.89 / 0.99 ms |
| products of degree 16, fast | 1.67 / 0.93 / 0.77 / 0.82 ms | 1.01 / 0.62 / 0.50 / 0.58 ms |
| products in GF(2⁸), fast | 2.50 / 1.38 / 1.09 / 1.17 ms | 2.23 / 1.27 / 0.97 / 0.98 ms |

**AMD EPYC**, the 8 idle cores of one NUMA node of the shared machine, glibc's allocator as it
comes, the median of 8 runs:

| statement | prove, 1 / 2 / 4 / 8 threads | verify, 1 / 2 / 4 / 8 threads |
|---|---|---|
| SHAKE256 preimage, degree 2, small | 20.1 / 11.7 / 7.16 / 5.64 ms | 18.2 / 10.9 / 6.27 / 4.95 ms |
| SHAKE256 preimage, degree 2, fast | 5.28 / 3.13 / 2.42 / 2.35 ms | 3.76 / 2.61 / 2.05 / 1.96 ms |
| SHAKE256 preimage, degree 16, small | 11.9 / 7.09 / 4.37 / 3.96 ms | 6.57 / 4.29 / 2.66 / 2.37 ms |
| SHAKE256 preimage, degree 16, fast | 6.42 / 3.50 / 2.07 / 2.18 ms | 1.49 / 1.24 / 1.08 / 1.07 ms |
| UOV signature on a secret message, small | 13.6 / 8.07 / 5.35 / 4.98 ms | 7.98 / 5.52 / 3.87 / 3.57 ms |
| UOV signature on a secret message, fast | 8.11 / 4.64 / 3.19 / 3.23 ms | 2.65 / 2.38 / 2.22 / 2.18 ms |
| products of degree 16, fast | 3.98 / 2.32 / 1.52 / 1.53 ms | 1.95 / 1.31 / 1.00 / 0.95 ms |
| products in GF(2⁸), fast | 5.49 / 3.43 / 2.56 / 2.49 ms | 4.46 / 2.90 / 2.12 / 1.98 ms |

* In 0.2.2 the calling thread worked beside the pool, the statement's work on it, so that a pool of
  one thread ran two. Against 0.2.2's `prove_parallel` in the same runs, 0.3.0's proofs take 1.00
  to 1.11 times the time with 1 thread on the M4 and 0.88 to 1.08 on the EPYC, 0.97 to 1.07 and
  0.80 to 1.04 with 2, 0.87 to 0.99 and 0.73 to 0.98 with 4, and 0.88 to 1.01 with 10 on the M4
  and 0.74 to 0.97 with 8 on the EPYC. Verifications take 0.85 to 1.00 times the time on the M4
  and 0.87 to 0.97 on the EPYC. A proof enters the pool once, and its parts then enter it from a
  thread of the pool.
* Four threads on four performance cores, with other work on the desktop, vary by about 10 %
  between runs.
* The efficiency cores of the M4 slow the fast profile at 10 threads, and more threads gain little
  where a proof's parts are few: 16 instances, the points of the passes in fours.

## Building blocks

From the same runs, the medians of the building blocks (small / fast where a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 6.52 / 0.93 ms | 11.3 / 1.59 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.50 / 0.87 ms | 11.3 / 1.56 ms |
| H1 of the leaf commitments of a small commitment: 11 instances of 2048 | 484 µs | 864 µs |
| `VOLEHash` of the 129 rows of a VOLE check, rows of 1098 / 4674 bytes | 10.9 / 46.2 µs | 29.5 / 103 µs |
| the transposition of the rows into 8,640 / 37,376 field elements, with its buffer | 37.9 / 96.6 µs | 45.9 / 163 µs |
| the same, the transposition alone | 16.6 / 70.5 µs | 26.7 / 130 µs |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.99 ms | 4.83 ms |
| the same: the verifier at Δ | 180 µs | 540 µs |
| the same: the plain check of the witness | 173 µs | 478 µs |
| 1024 independent products in GF(2¹²⁸) | 1.0 µs | 6.7 µs |
| 1024 dependent products (latency) | 8.4 µs | 10.6 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 167 ns | 301 ns |

The transposition takes its buffer from those that the process keeps, zeroes it, and wipes it as it
goes back, which 0.2.2's prover did after it and its benchmark did not: 1.94 and 1.21 times the
time of 0.2.2 on the M4 and 1.51 and 1.09 on the EPYC, the transposition alone within 1 %. Against
0.2.2 in the same runs, the M4's others are within 2 %, but `VOLECommit` and `VOLEReconstruct` of
the fast profile, 0.94 and 0.90, and the BAVC commitment, 0.95 / 1.03, whose benchmark now includes
the wiping of the leaf seeds that the VOLE commitment did before. On the EPYC, the passes over the
constraints take 0.99 to 1.08 times the time, as in 0.3.0 without kept buffers, a difference that
this page does not explain and that moved with the harness that ran them, and the commitments and
reconstructions 0.96 to 1.00.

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
