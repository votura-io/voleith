# Performance

The proofs, their sizes and the building blocks are those of voleith 0.5.0 with one thread, under
its default profiles, FAEST v3's since 0.5.0 (`Profile::<L>::SMALL` and `Profile::<L>::FAST`),
measured on 2026-12-19. Times are given as small / fast. The sections on threads and on
statements with their own products give numbers of 0.3.0 under FAEST v2's profiles, the defaults
until 0.4.3 (`Profile::SMALL_V2` and `Profile::FAST_V2` since 0.5.0), the section on memory those of
0.4.0 and 0.5.0, and the tables of the signatures of FAEST v3 and FAEST-EM v3 those of 0.4.1, as
each says.

## Proof sizes

The size of a proof depends only on the profile, the number of witness bits and the degree, and
`Shape::proof_bytes` gives it before proving.

| statement | witness bits | small | fast |
|---|---|---|---|
| SHAKE256 preimage, degree 2 | 37,120 | 53,610 B | 82,038 B |
| SHAKE256 preimage, degree 16 | 6,720 | 14,274 B | 21,246 B |
| UOV signature (uov-Ip) on a secret message, degree 16 | 7,736 | 15,671 B | 23,405 B |

Under FAEST v2's profiles the small proofs have the same sizes and the fast ones 77,348, 20,132 and
22,164 bytes: v3's fast profile has 17 instances where v2's has 16, and opens 108 nodes rather than
110 ([Specification](specification.md#the-proof-format)).

## Proofs

**Apple M4**, macOS 27.2.1, rustc 1.100.1, the default build, with the desktop in use (load average
1.9 to 3.1), 2026-12-19, the median of 16 rounds:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 10.7 / 2.05 ms | 10.0 / 1.56 ms |
| SHAKE256 preimage, degree 16 | 5.38 / 2.48 ms | 3.31 / 0.572 ms |
| UOV signature on a secret message, degree 16 | 6.31 / 3.17 ms | 3.93 / 1.01 ms |

**AMD EPYC** (Milan, Zen 3), the idlest of the cores 64 to 127 of a shared virtual machine at each
round, whose other cores carried a load average of 64 to 126, rustc 1.100.0, the default build
with glibc's allocator as it comes, 2026-12-19, the median of 20 rounds:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 25.1 / 5.86 ms | 22.5 / 3.97 ms |
| SHAKE256 preimage, degree 16 | 14.7 / 7.68 ms | 8.20 / 1.66 ms |
| UOV signature on a secret message, degree 16 | 17.1 / 9.70 ms | 9.80 / 2.95 ms |

The EPYC was slower in these runs than on 2026-12-16, from the load of other jobs on its cores: the
code of 0.4.3 took 1.21 to 1.29 times its time of then (median 1.26). The comparisons between
versions below come from the same runs, the versions alternated round by round.

Against 0.4.3 in the same runs, rounds alternated, by the median: under the defaults, which were
FAEST v2's profiles in 0.4.3, the fast profile's proofs take 0.86 to 0.93 times the time on the M4
and 0.90 to 0.98 on the EPYC, and its verifications 0.85 to 0.91 and 0.86 to 0.94, with 2,304 leaves
rather than 3,072. The small profile's, whose parameters did not change, take 0.95 to 1.02 times the
time on the M4 and 0.97 to 1.01 on the EPYC, where the proofs try other counters in their grinding
([FAEST v3's profiles](#faest-v3s-profiles-against-faest-v2s)). Its verifications on the M4, 1.01 to
1.02, took 1.00 with every function of both builds aligned to 64 bytes: the placement of the code.

## The levels λ = 192 and 256

voleith 0.5.0, the statements of the tables above with the UOV parameters of the level (uov-III at
192, uov-V at 256), one thread, the median of 8 rounds on the M4 and 10 on the EPYC, alternated with
those of 0.4.3, 2026-12-19. The sizes of the proofs:

| statement | 192 | 256 |
|---|---|---|
| SHAKE256 preimage, degree 2 | 80,124 / 118,244 B | 112,896 / 165,846 B |
| SHAKE256 preimage, degree 16 | 24,700 / 35,108 B | 39,152 / 55,230 B |
| UOV signature on a secret message, degree 16 | 27,916 / 39,932 B | 45,026 / 64,041 B |

**Apple M4**, the desktop in use (load average about 2.3), rustc 1.100.1:

| statement | 192: prove | 192: verify | 256: prove | 256: verify |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2 | 23.6 / 4.10 ms | 21.9 / 3.47 ms | 39.2 / 5.74 ms | 38.5 / 5.04 ms |
| SHAKE256 preimage, degree 16 | 13.0 / 4.41 ms | 8.93 / 1.43 ms | 21.8 / 6.31 ms | 17.7 / 2.27 ms |
| UOV signature on a secret message, degree 16 | 17.4 / 8.43 ms | 12.1 / 3.79 ms | 31.9 / 15.1 ms | 24.4 / 7.53 ms |

**AMD EPYC**, the idlest of the cores 64 to 127 at each round (load average about 126 on the
others), rustc 1.100.0:

| statement | 192: prove | 192: verify | 256: prove | 256: verify |
|---|---|---|---|---|
| SHAKE256 preimage, degree 2 | 68.3 / 13.2 ms | 63.6 / 11.1 ms | 116 / 20.5 ms | 112 / 16.1 ms |
| SHAKE256 preimage, degree 16 | 40.2 / 17.1 ms | 25.0 / 4.33 ms | 68.5 / 25.2 ms | 50.4 / 6.99 ms |
| UOV signature on a secret message, degree 16 | 53.5 / 28.9 ms | 34.4 / 11.3 ms | 101 / 53.9 ms | 72.0 / 23.8 ms |

Against 0.4.3 under the defaults, in the same runs, proofs at 192, whose parameters did not change,
take 0.91 to 1.00 times the time on the M4 and 0.94 to 1.02 on the EPYC, the spread of the grinding,
at 256s 0.98 to 1.00 and 0.99 to 1.00, and at 256f 0.90 to 0.97 and 0.93 to 0.97, and verifications
at 256f 0.92 to 0.97 and 0.92 to 0.95.

The transposition of 192 and 256 rows runs with AVX2 on x86-64 where the processor has it since
2026-12-18, as that of 128 rows (`docs/design.md`, `docs/side-channels.md`). On the EPYC, against
the code before it (d7fbc1d) in 10 rounds alternated on its idlest core (load average 64 to 82 on
the others, 2026-12-18), proofs at 192 and 256 take 0.986 to 0.999 times the time and verifications
0.986 to 1.002, the fast profiles gaining 0.3 to 1.4 %, where λ = 128, whose code did not change,
gave 0.985 to 1.002. On the M4, whose code changes only in its layout, they take 0.99 to 1.01 times
the time by the least of 6 rounds.

The vector commitments have 1.8 and 2.7 times the leaves of λ = 128 under the small profile and 2.2
and 2.8 times under the fast one, each leaf's PRG gives 1.5 and 2 times the blocks of AES, of 12
and 14 rounds, and a product in GF(2¹⁹²) or GF(2²⁵⁶) takes 13 or 21 carry-less products of 64 bits
with PMULL and 10 or 14 with PCLMULQDQ, the reduction's among them, against 6 in GF(2¹²⁸). The
products run in vector registers on the backend that the proof chooses, in passes compiled with
its instructions as those of GF(2¹²⁸), with kernels of their own for four products at once, for
`ZKHash`'s absorption and, since 0.4.1, for `VOLEHash` over the rows of a proof. The EPYC took
2.8 to 4.0 times the M4's time at 192 and 256, against 2.3 to 3.1 times at 128, in these runs under
its load.

### FAEST v3's profiles against FAEST v2's

`Profile::SMALL` and `Profile::FAST` have FAEST v3's parameters since 0.5.0, and FAEST v2's are
`Profile::SMALL_V2` and `Profile::FAST_V2`. FAEST v3's proofs have the sizes of FAEST v2's at 128s,
192s and 192f, are 5.5 to 6.1 % larger at 128f for the statements of the tables (17 instances
against 16), 640 bytes smaller at 256s (`T_open = 225` against 245), and 1.7 to 2.6 % larger at
256f (33 instances against 32, but 229 nodes against 246, so that the proofs of small statements
are shorter, [Specification](specification.md#the-proof-format)).

In the runs above, 0.5.0 took, against 0.4.3's defaults, FAEST v2's, 0.84 to 0.93 times the time
at 128f on the M4 and 0.86 to 0.98 on the EPYC, and 0.90 to 0.97 and 0.92 to 0.97 at 256f, with
fewer leaves (2,304 against 3,072, and 6,400 against 7,168), over which the vector commitment and
the conversion to VOLE run: on the same code, `VOLECommit` and `VOLEReconstruct` of rows of 2857
bytes take 0.77 to 0.78 times their time under FAEST v2's fast profile on both machines. Under the
same parameters 0.5.0's code takes 0.94 to 1.02 times the time of 0.4.3's on the M4 and 0.98 to
1.01 on the EPYC by the median, and 0.94 to 1.00 on the M4 with every function of both builds
aligned to 64 bytes: the fast profiles' proofs gain from side-channel-toolkit 0.2.5's wipe, which
writes with `memset` (the building blocks below), and the rest is the placement of the code.

At 128s, 192s and 192f a proof under FAEST v3's profile tries other counters in its grinding than
under FAEST v2's, whose name enters the hash, so that the harness's fixed seeds make other proofs,
which take 0.91 to 1.02 times the time on the M4 by the median of their rounds. At 256s the smaller
`T_open` has the prover try about 538 counters a proof where FAEST v2's tried 64: the opening fits
in 225 nodes for 11.9 % of the challenges and in 245 for 99.7 %, a Monte Carlo estimate over 200,000
challenges. At 256f it tries 298 rather than 256, and at 128f 400 rather than 375. At 128s the
opening fits for 2.3 % of the challenges, 5,520 counters a proof, and at 192s for 15.5 %, 26,364
counters, under either version.

The peaks of `tests/peak_heap.rs` under FAEST v3's profiles are 0.84 to 1.00 times those of FAEST
v2's at 128f (median 0.97) and 0.92 to 1.00 at 256f (median 0.98), with fewer leaves, and within
0.1 % elsewhere. Each level's deepest proof takes the same stack under both.

### Memory and the allocator

A proof and a verification keep their large buffers for the next ones rather than free them: the
seeds of the leaves, the rows of the VOLE, the columns of the tags and the vectors of values of the
evaluators, among others (`docs/side-channels.md` lists them and how they are wiped). After a proof
and a verification of a SHAKE256 preimage at λ = 128, of degree 2 or 16 with either profile of FAEST
v2, the process kept 1.2 to 1.9 MB in 0.4.0, and 2.2 to 3.3 MB with the feature `parallel`, whose
passes run at once: 0.3.0 kept 1.4 to 3.9 MB and 2.6 to 6.3 MB, with the node keys and the
commitments of the leaves. `voleith::release_buffers()` frees them.

The feature `low-memory` keeps nothing and trades time for memory (`docs/design.md`). On the AMD
EPYC the peaks of `tests/peak_heap.rs` are 0.05 to 0.88 times those of the default build (median
0.46, 0.5.0): a proof of the smallest statement takes 36 kB at 128s, signing with FAEST-128s 83 kB.
On the M4 (0.4.0, four rounds alternated) the prover's passes at one point make proofs of degree 16
take 1.24 (128s) and 1.45 times (128f) as long, those of degree 2 1.01 to 1.06 times, and
verifications 1.01 to 1.06 times, and FAEST and FAEST-EM signatures 0.97 to 1.05 times.

Kept buffers make a proof's time independent of what the allocator does with megabytes that are
freed and asked for again. glibc gives the top of its heap back to the system when a free leaves
enough room there, and the next proof then faults the pages in again one by one. Without kept
buffers, in the runs of 0.3.0 on the EPYC, proofs under the small profile took 1.09 to 1.13 times
the time of 0.2.2. A run of the SHAKE256 proof of degree 2 under the small profile (18 proofs) made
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

In 0.5.0 voleith's code of FAEST and FAEST-EM is that of 0.4.3 but for the transposition of 192 and
256 rows on x86-64 (below), and its wipes are those of side-channel-toolkit 0.2.5. Against 0.4.3, by
the median of rounds alternated (3 on the M4, 6 on the EPYC, 2026-12-19), FAEST and FAEST-EM sign in
0.958 to 1.003 times the time on the M4 and 0.985 to 1.004 on the EPYC, under its load, and verify
in 0.988 to 1.010 and 0.987 to 1.004. The three verifications above 1.005 on the M4, of FAEST-128s,
FAEST-EM-192f and FAEST-EM-256f, took 0.999 to 1.000 times the time with every function of both
builds aligned to 64 bytes (6 rounds): the placement of the code.

With the transposition of 192 and 256 rows in AVX2 (2026-12-18, the levels above), FAEST and
FAEST-EM sign at 192 and 256 on the EPYC in 0.996 to 1.002 times the time of the code before it
and verify in 0.992 to 1.005, by the median of 6 rounds alternated (load average 66 to 70 on the
other cores): the transposition is a small part of a signature. The verification of FAEST-EM-192s,
the one at 1.005, every round above 1.00, took 1.002 times with every function of both builds
aligned to 64 bytes, its rounds 0.988 to 1.006: the placement of the code.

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
FAEST v2's fast profile (then `Profile::<L128>::FAST`), voleith 0.3.0, the median of 16 runs, on the
same machines, 2026-12-09:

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
feature's build of voleith 0.3.0 with 1, 2, 4 and 10 threads on the M4 and 1, 2, 4 and 8 on the
EPYC, under FAEST v2's profiles, small and fast on separate rows.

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

From the runs of the proofs above, the medians of the building blocks of 0.5.0 (small / fast where
a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 6.30 / 0.676 ms | 14.1 / 1.55 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.34 / 0.667 ms | 14.2 / 1.52 ms |
| H1 of the leaf commitments of a small commitment: 11 instances of 2048 | 473 µs | 1.06 ms |
| `VOLEHash` of the 129 rows of a VOLE check, rows of 1098 / 4674 bytes | 10.7 / 45.5 µs | 33.3 / 100 µs |
| the transposition of the rows into 8,640 / 37,376 field elements, with its buffer | 23.0 / 79.6 µs | 51.6 / 193 µs |
| the same, the transposition alone | 19.7 / 69.2 µs | 32.9 / 160 µs |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.86 ms | 5.94 ms |
| the same: the verifier at Δ | 174 µs | 675 µs |
| the same: the plain check of the witness | 164 µs | 596 µs |
| 1024 independent products in GF(2¹²⁸) | 0.96 µs | 8.59 µs |
| 1024 dependent products (latency) | 8.21 µs | 12.9 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 167 ns | 361 ns |

The transposition takes its buffer from those that the process keeps, zeroes it, and wipes it as it
goes back, since side-channel-toolkit 0.2.5 with `memset`: with its buffer it takes 0.62 and 0.84
times the time of 0.4.3 on the M4 and 0.90 and 0.96 on the EPYC, the transposition alone the same.
`VOLECommit` and `VOLEReconstruct` under the fast profile take 0.77 to 0.78 times their time under
FAEST v2's fast profile, on the same code, with 2,304 leaves against 3,072. The others take 0.95 to
1.02 times the time of 0.4.3 on the M4 and 0.97 to 1.01 on the EPYC in the same runs.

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
