# Performance

All numbers are for voleith 0.3.0 at λ = 128, with one thread but in the section on threads, but
those of 0.3.1 against 0.3.0, which are for 0.3.1, those of FAEST v3's and FAEST-EM v3's
signatures, which are for 0.4.0, and those of the levels λ = 192 and 256 and of FAEST v3's
profiles, which are for 0.4.1.
Times are given as small / fast, for `Profile::<L>::SMALL` and
`Profile::<L>::FAST`.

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
small profile 1.012 times, and on the M4 (load average 3), 0.988 to 1.016 times. `VOLEHash` took
1.04 times the time on the M4 and 0.995 on the EPYC: its code at λ = 128 is that of 0.3.0, inlined
into the harness's own loop, so that we take it for the placement of code, unverified, as is the
verifier's pass over the constraints, 1.06 times on the M4 (faster in 6 runs of 12) and 1.006 on the
EPYC.

## The levels λ = 192 and 256

voleith 0.4.1, the statements of the tables above with the UOV parameters of the level (uov-III at
192, uov-V at 256), one thread, the median of 6 runs alternated with those of 0.4.0, 2026-12-14.
Against 0.4.0 a proof takes 0.89 to 1.00 times the time at 192 and 0.90 to 0.99 at 256 on the M4,
0.96 to 0.99 and 0.97 to 1.00 on the EPYC, and a verification 0.87 to 0.99 and 0.89 to 0.99 on
the M4, 0.95 to 0.99 and 0.96 to 1.00 on the EPYC, from `VOLEHash` over the rows in vector
registers. With 0.4.0, against 0.3.3, a proof took 0.57 to 0.97 times the time and a verification
0.83 to 0.99, from the products of these fields in vector registers. The sizes of the proofs:

| statement | 192 | 256 |
|---|---|---|
| SHAKE256 preimage, degree 2 | 80,124 / 118,244 B | 113,536 / 161,588 B |
| SHAKE256 preimage, degree 16 | 24,700 / 35,108 B | 39,792 / 54,324 B |
| UOV signature on a secret message, degree 16 | 27,916 / 39,932 B | 45,666 / 62,868 B |

**Apple M4**, the desktop in use (load average 2.1 to 2.5), rustc 1.100.1:

| statement | 192: prove | 192: verify | 256: prove | 256: verify |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2 | 23.7 / 4.24 ms | 22.2 / 3.50 ms | 39.4 / 6.38 ms | 38.6 / 5.47 ms |
| SHAKE256 preimage, degree 16 | 14.2 / 4.61 ms | 9.03 / 1.43 ms | 22.0 / 6.71 ms | 17.8 / 2.45 ms |
| UOV signature on a secret message, degree 16 | 18.9 / 8.70 ms | 12.2 / 3.83 ms | 32.1 / 15.4 ms | 24.5 / 7.80 ms |

**AMD EPYC**, the idlest core of the shared machine at each round (load average 115 to 117 on the
others), rustc 1.100.0:

| statement | 192: prove | 192: verify | 256: prove | 256: verify |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2 | 54.2 / 10.6 ms | 51.2 / 8.99 ms | 93.8 / 17.7 ms | 90.4 / 14.1 ms |
| SHAKE256 preimage, degree 16 | 34.0 / 13.8 ms | 20.0 / 3.52 ms | 54.9 / 20.5 ms | 40.6 / 6.08 ms |
| UOV signature on a secret message, degree 16 | 45.1 / 23.1 ms | 27.6 / 9.23 ms | 81.8 / 43.9 ms | 58.1 / 20.0 ms |

The vector commitments have 1.8 and 2.7 times the leaves of λ = 128 under the small profile and 1.7
and 2.3 times under the fast one, each leaf's PRG gives 1.5 and 2 times the blocks of AES, of 12
and 14 rounds, and a product in GF(2¹⁹²) or GF(2²⁵⁶) takes 13 or 21 carry-less products of 64 bits
with PMULL and 10 or 14 with PCLMULQDQ, the reduction's among them, against 6 in GF(2¹²⁸). The
products run in vector registers on the backend that the proof chooses, in passes compiled with
its instructions as those of GF(2¹²⁸), with kernels of their own for four products at once, for
`ZKHash`'s absorption and, since 0.4.1, for `VOLEHash` over the rows of a proof, which took one
product at a time, each detecting the instructions. The EPYC takes 2.2 to 3.1 times the
M4's time at 192 and 256, against 1.8 to 2.4 times at 128 in the same runs.

### FAEST v3's profiles

`Profile::SMALL_V3` and `Profile::FAST_V3` (voleith 0.4.1), the same statements, three runs of one
build under the profiles of FAEST v2 and v3 on each machine, 2026-12-14. Their proofs have the
sizes of FAEST v2's but at 128f, 5.5 to 6.1 % larger (17 instances against 16), at 256s, 640 bytes
smaller (`T_open = 225` against 245), and at 256f, 1.7 to 2.6 % larger (33 instances against 32).
They take 0.85 to 0.98 times the time of FAEST v2's at 128f and 0.92 to 0.99 at 256f on both
machines, with fewer leaves (2,304 against 3,072, and 6,400 against 7,168), over which the vector
commitment and the conversion to VOLE run. Elsewhere their verifications take 0.99 to 1.00 times
the time, and their proofs 0.95 to 1.05 times, from the grinding. The harness's seeds are fixed,
so that every run on either machine makes the same proofs, and at 128s and 192s a proof tries
thousands of counters before one is admissible, each in about 70 to 90 ns on the M4. At 128s the
proofs of the UOV circuit try 7,984 counters at the median under v2 and 3,486 under v3 (the counter
is the last four bytes of a proof), 4,498 fewer, 0.41 ms at 90 ns each, where their times differ by
0.37 ms on the M4. At 192s those of SHAKE256 at degree 16 try 15,516 and 24,365, 8,849 more,
0.66 ms at 75 ns each, against 0.62 ms.

### Memory and the allocator

A proof and a verification keep their large buffers for the next ones rather than free them: the
seeds of the leaves, the rows of the VOLE, the columns of the tags and the vectors of values of the
evaluators, among others (`docs/side-channels.md` lists them and how they are wiped). After a proof
and a verification of a SHAKE256 preimage at λ = 128, of degree 2 or 16 with either profile, the
process keeps 1.2 to 1.9 MB, and 2.2 to 3.3 MB with the feature `parallel`, whose passes run at
once: 0.3.0 kept 1.4 to 3.9 MB and 2.6 to 6.3 MB, with the node keys and the commitments of the
leaves. `voleith::release_buffers()` frees them.

The feature `low-memory` keeps nothing and trades time for memory (`docs/design.md`). On the AMD
EPYC the peaks of `tests/peak_heap.rs` are 0.05 to 0.87 times those of the default build (median
0.46): a proof of the smallest statement takes 36 kB at 128s, signing with FAEST-128s 83 kB. On the
M4 (four rounds alternated) the prover's passes at one point make proofs of degree 16 take 1.24
(128s) and 1.45 times (128f) as long, those of degree 2 1.01 to 1.06 times, and verifications
1.01 to 1.06 times, and FAEST and FAEST-EM signatures 0.97 to 1.05 times.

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

## FAEST v3 signatures

`faest::sign` and `faest::verify` with each parameter set of FAEST v3 ([FAEST v3
signatures](faest.md)), a message of 33 bytes, one thread, the default build of voleith 0.4.1,
2026-12-14: the median of criterion's estimates over 3 rounds on the M4 (7 for verifying) and 6 on
the EPYC, each benchmark run for 0.4.0's code of FAEST and 0.4.1 back to back in alternated order,
30 samples each (`cargo bench --bench voleith -- faest/`). The signatures have the sizes of FAEST
v3.

| set | signature | M4: sign | M4: verify | EPYC: sign | EPYC: verify |
|---|---|---|---|---|---|
| FAEST-128s | 4,066 B | 3.27 ms | 1.66 ms | 7.13 ms | 3.45 ms |
| FAEST-128f | 5,170 B | 0.581 ms | 0.299 ms | 1.43 ms | 0.680 ms |
| FAEST-192s | 9,410 B | 9.45 ms | 5.93 ms | 19.2 ms | 11.6 ms |
| FAEST-192f | 11,738 B | 1.90 ms | 1.05 ms | 4.75 ms | 2.26 ms |
| FAEST-256s | 16,626 B | 13.1 ms | 12.1 ms | 31.2 ms | 26.7 ms |
| FAEST-256f | 20,856 B | 3.18 ms | 1.77 ms | 8.71 ms | 4.34 ms |

The Apple M4 with the desktop in use (load average 2.7 to 5.7), rustc 1.100.1. The AMD EPYC on the
idlest of its cores 64 to 127 at each benchmark, while they carried a load average of 116 to 138,
rustc 1.100.0. Against 0.4.0 in the same runs, FAEST and FAEST-EM sign in 0.95 to 1.01 times the
time on the M4 and 0.98 to 1.00 on the EPYC, and verify in 0.92 to 1.02 and 0.95 to 1.00 times:
the lifted tags by the method of the four Russians ([FAEST v3 signatures](faest.md)), whose
product takes 0.35 to 0.49 times its time of 0.4.0 on the M4 and 0.56 to 0.67 on the EPYC. The
three cases above 1.01 are FAEST-192's on the M4: verifying with 192f and 192s (1.02 times) and
signing with 192s (1.01). With every function of both builds aligned to 64 bytes, the two
verifications took 0.95 and 0.99 times (5 rounds): there the placement of the code costs more than
the product saves, as for 0.3.3 below.

In 0.4.1 the verifications of FAEST-192f and FAEST-EM-192f ran on the M4 at one of two speeds by the
process, about 0.96 or 1.04 ms and 0.72 or 0.80: the same binary at the same clock, as a chain of
multiplications timed beside each verification showed, following the addresses at which the code was
loaded, and always the slower with ASLR disabled. The labels of the gates, each the sum of a hundred
or so rows into bytes in memory that the row before had just stored, took 122 µs of a FAEST-EM-192f
verification in the slower processes. 0.4.2 sums them in registers, 39 µs in every process, and its
FAEST and FAEST-EM sign and verify in 0.92 to 1.01 times the time of 0.4.1 on the M4 and 0.95 to
1.01 on the EPYC (6 rounds alternated, 2026-12-15).

In 0.4.3 the labels come from the method of the four Russians, as the lifted tags do: the
rows in groups of six, a table of the 64 sums of each group, and each gate adds the entry that its
bits of `G` pick, every label at once into a kept buffer of 5, 12 or 22.5 KiB. The labels of a
signature or a verification take 6.1, 14.3 to 14.8 and 25.1 to 29.2 µs at λ = 128, 192 and 256 on
the M4, against 13.2 to 13.8, 35.8 to 37.8 and 66.5 to 68.6 summed in registers, and 13.0 to 13.9,
30.3 to 31.4 and 60.3 to 62.3 on the EPYC, against 33.1 to 33.5, 79.0 to 81.6 and 145.6 to 147.9.
Verifying with an f set takes 0.970 to 0.987 times the time of 0.4.2's code on the M4 and 0.981 to
0.989 on the EPYC (6 rounds alternated, by the median).

On the M4, `VOLEITH_TRACE=1` puts 37 % to 39 % of a signature of FAEST-192f and FAEST-256f in the
passes over the constraints of degree 7 at seven points, about 45 % with 0.3.3, and 35 % to 39 %
in the tree and its leaves (three rounds, 2026-12-14). With 0.3.2 the tree and its leaves took 63
% and 75 % of a signature of FAEST-128s and FAEST-256s (the M4 in use, load average 7 to 11).

The specification of FAEST v3 gives, in its Table 9.1, the times of its architecture-specific
implementation in C on an Apple M1 (Apple Clang for armv8-a+crypto, the mean of 1,000 runs): sign
and verify in 0.727 and 0.480 ms with FAEST-128f, 4.758 and 3.354 ms with 128s, 2.191 and 1.701 ms
with 192f, 17.090 and 10.625 ms with 192s, 3.229 and 2.658 ms with 256f, and 20.616 and 20.050 ms
with 256s. An M4 is three generations newer than an M1, and those are means where the table above
gives medians, so the two say little about each other beyond the order of magnitude. voleith 0.4.1
signs and verifies with every set in less time on the M4 than that implementation on the M1.

## FAEST-EM v3 signatures

`faest::em::sign` and `faest::em::verify` with each parameter set of FAEST-EM v3, in the same runs
as above (`cargo bench --bench voleith -- faest-em/`).

| set | signature | M4: sign | M4: verify | EPYC: sign | EPYC: verify |
|---|---|---|---|---|---|
| FAEST-EM-128s | 3,466 B | 1.79 ms | 1.31 ms | 3.96 ms | 2.79 ms |
| FAEST-EM-128f | 4,170 B | 0.519 ms | 0.253 ms | 1.20 ms | 0.576 ms |
| FAEST-EM-192s | 7,874 B | 6.20 ms | 5.36 ms | 12.0 ms | 10.4 ms |
| FAEST-EM-192f | 9,818 B | 1.46 ms | 0.746 ms | 3.41 ms | 1.60 ms |
| FAEST-EM-256s | 14,554 B | 9.27 ms | 7.95 ms | 18.9 ms | 15.0 ms |
| FAEST-EM-256f | 18,084 B | 2.67 ms | 1.34 ms | 6.82 ms | 2.93 ms |

The specification gives FAEST-EM's times on the Apple M1 in the same Table 9.1 (the mean of 1,000
runs): sign and verify in 0.685 and 0.386 ms with FAEST-EM-128f, 3.595 and 2.574 ms with 128s,
1.520 and 1.174 ms with 192f, 10.987 and 9.589 ms with 192s, 2.701 and 2.147 ms with 256f, and
16.393 and 15.170 ms with 256s. With the same caveats as above, voleith 0.4.1 signs and verifies
with every set in less time on the M4 than that implementation on the M1, FAEST-EM-192f's
signature in 1.46 against 1.520 ms, where 0.4.0 took 1.519 ms in the runs of its release.

For 0.3.3, against 0.3.2 in the runs of its release, alternated, voleith's proofs and their
building blocks took 0.99 to 1.02 times the time on the M4 and 0.97 to 1.01 times on the EPYC, and FAEST's signatures and
verifications 0.95 to 1.03 times on the M4 and 0.93 to 1.00 times on the EPYC. The one case above
1.02, signing with FAEST-128f on the M4 (0.655 against 0.634 ms), took 0.97 times on the M4 with
every function of both builds aligned to 64 bytes (0.642 against 0.662 ms, the least of three
alternated runs), and 0.98 times on the EPYC (1.85 against 1.89 ms): the placement of the code,
which now compiles in the library rather than in the crate of the benchmark.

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
  the passes of statements with their own products (`own-products/*`), and the signing and
  verification of FAEST and FAEST-EM with each parameter set (`faest/*`, `faest-em/*`).
* `cargo run --release --example timing` times proofs of a SHAKE256 preimage under both layouts
  and both profiles.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
