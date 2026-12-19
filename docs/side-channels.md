# Side channels and wiping

voleith keeps the witness out of the prover's timing, and wipes the secrets of a proof from memory
once they are no longer needed. This page says what the prover does to that end, how it is
checked, what the checks found and where they stop.

## What the prover does with secrets

* It builds the values of the witness bits and bytes with side-channel-toolkit's `ct::Mask`,
  without branches (`cs::x_if_bit`, `cs::byte_term`).
* Its other work on the witness is XOR, Keccak without tables, the transposition of the rows of
  `V` by shifts and masks, with the feature `low-memory` after moving their cells in their own
  buffer to addresses that depend on the numbers of rows and cells only, and products in the field
  of the level, GF(2¹²⁸), GF(2¹⁹²) or GF(2²⁵⁶):
  * PMULL on AArch64, whose timing Arm guarantees for all data under its DIT setting. `prove` sets
    DIT where the processor has it, with the feature `constant-time`.
  * PCLMULQDQ on x86-64, which multiplies in registers.
  * Elsewhere, a carry-less multiplication built from integer products, constant time where
    integer multiplication is.
* Its check of the witness evaluates every constraint and finds the first one broken without a
  branch on any value. A false witness shows only by the refusal, not by where it fails.
* The challenges are public: they are hashes of commitments to the witness.
* FAEST's key generation and signing (`faest`) add the AES of the gadget in the clear, for the
  public key and the witness, written without tables and with every bound a constant, and the
  kernels of the CRT-based masks: linear forms over bits, small products and reductions of
  polynomials over GF(2), and H5 over labels made from the VOLE. Key generation reveals whether it
  discards a draw of the AES key, and makes the block `x` and the public key public, as FAEST's
  reference implementation does. FAEST-EM's (`faest::em`) add the Rijndael of its gadget in the
  clear, of the secret plaintext `k` under the public key `x`, written as the AES, and reveal the
  same.
* The verifier works on public data only.
* With the feature `parallel`, the tasks of a proof run on rayon's threads, and with
  `constant-time` on side-channel-toolkit's pool, whose threads keep DIT set for their life, as
  the calling thread does during the proof. The tasks are the same code on the same data, and
  each writes its results in place, so that no secret passes through rayon's own frames.

## Constant time under Memcheck

`tests/ctgrind.rs` marks the witness and the prover's randomness as undefined to Valgrind's
Memcheck, which then reports any branch or memory address that depends on them. It runs whole proofs
at λ = 128 under both profiles: products of bits at degrees 3 and 5, products in GF(2⁸), a SHAKE256
preimage under both layouts, the UOV equation, and the UOV verification under both layouts. At 192
and 256, whose code differs in the field, AES, SHAKE256 and the hashes but runs the same steps, it
proves under the fast profile products at degree 3, products in GF(2⁸), the preimage at degree 16,
and the UOV equation and verification (degree 16) with uov-III and uov-V. For each it also checks
the refusal of a false witness. It then makes a FAEST v3 key pair and a signature with each of the
six parameter sets, its AES key secret, and verifies the signature, and the same with FAEST-EM's six
sets, the plaintext of Rijndael secret. Memcheck must report nothing. On 2026-12-10 the check at the
three levels reported nothing on an AMD EPYC (Zen 3) under Valgrind 3.22.0, with PCLMULQDQ, AES-NI
and AVX2. On 2026-12-11, on the same machine, its first run with FAEST found a branch on the bits of
a secret residue in FAEST's commitment of its masks, at the three levels and in both builds: LLVM
had made the mask `0 - bit` of `faest::crt::reduce_small` a `bt` and a `jb`, where the degree of the
modulus is not a constant. The probe of the assembly checker and the target of the timing screen had
missed it, since they gave that degree as a constant and LLVM unrolled the loop. With the selection
of side-channel-toolkit's `ct::Mask`, which ends in assembly, Memcheck reports nothing in both
builds.

CI runs it, with the features `constant-time` and `ctgrind`, on the systems below, and on x86-64
Linux a second time with the feature `parallel`, where Memcheck follows the tasks on rayon's
threads, the passes over the constraints among them:

| system | products | AES | SHAKE of several inputs |
|---|---|---|---|
| x86-64 Linux | PCLMULQDQ | AES-NI (Valgrind has no VAES) | four states with AVX2 |
| arm64 Linux | PMULL | `AESE` and `AESMC` | `keccak`, one state at a time (Valgrind hides SHA3) |
| x86-64 and arm64 Linux | portable | the `aes` crate's software AES | `keccak`, one state at a time |
| 32-bit x86 Linux | portable | the `aes` crate | `keccak`, one state at a time |

With the portable products, where Memcheck took 29 minutes on x86-64 and 44 on 32-bit x86, pushes
check the fast profile and FAEST's and FAEST-EM's fast sets only (`CTGRIND_PROFILES=fast`): the
same code as the small ones with other parameters. The weekly run checks them all, and the jobs on
PCLMULQDQ and PMULL check them all on every push.

## Constant time in the machine code

side-channel-toolkit's assembly checker reads the machine code of the kernels that the prover
applies to secrets (`examples/asmcheck_probes.rs`) and reports any branch, memory address or
division that depends on a secret. It reads:

* the products of each backend, four products in one call, and VPCLMULQDQ on x86-64
* the absorption of `ZKHash`, `VOLEHash`, and `LeafHash` of a leaf and of an instance's leaves
* the transposition of a group of 256 bit positions of the rows, with AVX2 on x86-64
* Keccak-f\[1600\] on four states with AVX2 on x86-64, as H1 hashes four instances' leaf
  commitments at once
* the terms of a committed bit and of a committed byte, as the public evaluator and the passes of
  `prove` make them, and the search of the plain check
* rounds of Keccak, as the SHAKE256 gadget computes them
* AES: eight nodes of the tree, four leaves, a key schedule, and a stream of 2857 bytes
* at λ = 192 and 256: the products of GF(2¹⁹²) and GF(2²⁵⁶) of each backend and the portable ones,
  one and four in a call, the terms of a committed bit and byte at four points of these fields, the search of the plain
  check over their elements, the absorption of `ZKHash`, `VOLEHash` and `LeafHash`, the
  transposition of 192 and 256 rows, and AES-192 and AES-256: eight nodes and eight leaves, their
  schedules made together, and streams of 2857 bytes
* for FAEST: the AES of the gadget in the clear, AES-128 over one block and AES-256 over two, and
  the kernels of the CRT-based masks
* for FAEST-EM: the Rijndael of its gadget in the clear, with 4, 6 and 8 columns, the plaintext
  secret (the checker takes the key `x` for secret too)

It finds nothing in them. The kernels of FAEST passed on an Apple M4 on 2026-12-11, both builds,
once the AES in the clear took its sizes as constants: in its first form, which read them from a
layout in memory and indexed a table of round constants, the checker took the bounds for secrets
and followed a bounds check into the standard library. They passed on x86-64 Linux with the flags
of CI, on the AMD EPYC, both builds, once the AES in the clear expanded its key in place and wrote
its blocks without a loop: the build without AVX2 copied an expanded key returned by value with
`memcpy`, a call that the checker does not follow, and LLVM kept the loop's flag in the low byte of
a register whose other bytes held a secret, which the checker, following whole registers, took for
a branch on a secret. The probe of FAEST's masks takes the degree of the modulus and the counts in
registers, as public values, as the commitment has them, and flags `reduce_small` with the mask
`0 - bit` of plain Rust on x86-64 Linux. FAEST-EM's Rijndael in the clear passed on the Apple M4,
both builds, at its first run on 2026-12-12, with the assembly checker 0.1.10. On x86-64 Linux the
build without AVX2 zeroed its expanded key, up to 480 bytes, with a call of `memset`, which the
checker does not follow, and the checker then took the loop's registers for secrets: it makes its
round keys one at a time now, 32 bytes at most, and passed there too, both builds, the same day.
The kernels of 192 and 256 passed on an
Apple M4 on 2026-12-10, both builds, after they were written to keep calls, panics and arrays made zero by `bzero` out of the
code that the checker reads: in their first form it followed panics of bounds checks into the
standard library, and stopped at calls of `bzero`, `memcpy` and side-channel-toolkit's `wipe`. As a
check that it would see a leak, it flags the two functions that are documented for public values
only: the table of the embedding of GF(2⁸), and a power by square and multiply. CI runs it on x86-64
and arm64 Linux and on macOS, which Memcheck cannot check.

With the feature `low-memory` the rows of `V` can become their columns in their own buffer: the
bytes after each row's whole cells of 32 bytes go aside, the cells close up and move to their
places in a group (`vole::permute_cells`), and each group is transposed. The copies and the
permutation work at addresses that depend on the numbers of rows and cells only, and the
permutation, which follows its cycles, marks the cells moved in a buffer of its own, on whose bits
it branches. The
checker takes every value that a function loads from memory, but from its own stack, for a secret,
so it would take those public marks for secrets: the permutation has no probe, and Memcheck checks
it, in CI's job with `low-memory`, with the vector commitment that streams its seeds into the VOLE.

## Timing

`examples/timing_screen.rs` runs dudect's test (side-channel-toolkit's `timing`) on the same
kernels, AES among them, and on the prover's passes and the plain check that `prove` runs. Each
test times a fixed secret against random ones and flags beyond |t| = 4.5. Each target has a
control, which gives both classes the same input and must pass, and a power by square and
multiply is a leak that must show. A test that flags is repeated once with another seed, in a new
process, and fails only if the repeat flags too. Since 0.3.1 the repeat runs in a new process,
because on AMD EPYC processors a flag can hold in every repeat within one process and not in the
next process (below). CI builds the screen with every function aligned to 64 bytes
(`RUSTFLAGS="-C llvm-args=-align-all-functions=6"`), so that where the timed code lands does not
move with unrelated code (below), and a screen run by hand is best built so too. On GitHub's macOS
runners CI takes 25,000 measurements a test rather than the toolkit's 100,000: a measurement there
lasts about 600 steps of the 24 MHz counter since side-channel-toolkit 0.2 (50 before), and the
job took 27 minutes, against 3.5 before. Each target is still timed three times as long as with
0.1's 100,000 measurements of 50 steps.

On 2026-12-08, for voleith 0.2.1 with side-channel-toolkit 0.1.8, with 100,000 measurements per
test, every one of the 34 tests behaved as expected and none needed a repeat (the targets of
λ = 192 and 256 came with 0.3.1, below):

| machine | largest \|t\|, clean | largest \|t\|, controls | the leak |
|---|---|---|---|
| AMD EPYC (Zen 3), one run | 2.82 | 3.11 | 8,179 |
| Apple M4, two runs with DIT set and one without | 2.97 | 2.83 | 4,161 to 4,330 |

A screen that finds nothing shows that no leak was larger than what its runs could detect, not that
there is none.

voleith 0.3.1 adds 12 targets for the kernels of 192 and 256: the products of both fields, the
portable one of GF(2²⁵⁶), the term of a committed bit at four points and the search of the plain
check over GF(2²⁵⁶), AES-192 on eight nodes, AES-256 on eight leaves and on a stream of 2857 bytes,
`LeafHash` and `VOLEHash` at 256, the transposition of 192 rows and H1 with SHAKE256. On an Apple
M4 with DIT set, on 2026-12-10, with 100,000 measurements per test, all 24 of their tests behaved as
expected and none needed a repeat: largest |t| 3.39 clean and 2.93 in the controls. The first form
of the target of the bit's term flagged in every one of 4 runs (|t| 15 to 26) and its control
passed: it gave the secret byte as it was, the same byte in every call of the fixed class, where
the target of GF(2¹²⁸) gives it in two shares that the call recombines, since on the M4 a load whose
value repeats from one call to the next takes another time (side-channel-toolkit's
`timing_repeated_values`). With the shares, it passed 4 runs of 4.

FAEST's signatures add three targets: the AES of the gadget in the clear, AES-128 under a secret
key in two shares and AES-256 over two blocks, and the kernels of a CRT-based mask (linear forms of
a public matrix, a residue modulo a tree modulus and a product by `M_tree`), whose degree and count
of bits the target hides from the compiler, as the commitment takes them from the parameters. With
them constant, the target had passed on both machines while the commitment's residue had a branch
on a secret bit on x86-64 (Memcheck, above): LLVM unrolled the target's loop without one. On
2026-12-11, with 100,000 measurements per test, the code as it is now passed all six tests as
expected, none needing a repeat, on an Apple M4 with DIT set (largest |t| 2.77 clean and 2.35 in
the controls) and on the AMD EPYC (Zen 3) of `docs/performance.md`, one core 83 to 90 % idle (1.93
clean and 2.45 in the controls).

FAEST-EM's signatures add three more: the Rijndael of its gadget in the clear with 4, 6 and 8
columns, of a secret plaintext, the first in two shares. On 2026-12-12, with 100,000 measurements
per test, all six tests passed as expected on the Apple M4 with DIT set, the screen built as CI
builds it (largest |t| 2.50 clean and 2.58 in the controls), and on the AMD EPYC, the same build,
one core 100 % idle (1.87 clean and 1.93 in the controls).

On GitHub's Linux runner, on 2026-12-07, the clean test of a committed bit's term
(`cs::x_if_bit`) flagged in one run and in its repeat, |t| 11.31 and 10.10, from a crop of the
slowest measurements: the means of the two classes differed by 0.003 ticks of about 6.4 a call,
inside the interval of the test, and the control passed (2.51). The run again on another runner
passed (2.30), and in the same run Memcheck found no branch or address that depends on the bit.
The term has not changed since 0.1.1. We count it a false alarm of that runner, and the screen
keeps the target. Its repeat ran in the same process, as the screen's repeats did up to 0.3.0,
which does not tell a flag of the process from one of the code (below).

On GitHub's x86-64 runner, on 2026-12-08, the clean test of the transposition
(`vole::transpose_group`), in the form that 0.2.1 releases and 0.2.2 keeps, flagged in one run and
in its repeat, |t| 8.59 and 8.63, in the first-order test of the fastest 29.3 % of the
measurements. The means of the two classes, about 1,812 ticks a call, differed by −0.60 and
2.31 ticks, inside the interval of the test, and the control passed (1.39). The log did not name
the processor, and CI prints it since. It was most likely an AMD EPYC 7763 (Zen 3), which we infer
from its times alone: in each of its 16 clean tests the time per call is within 3 % of that of the
7763 that ran the same code later that day (median ratio 1.00), while the runs of the same code on
three other processors differ from it by 8 % to 23 % at the median. The runs of the following days
passed:

| machine | runs | largest \|t\|, clean |
|---|---|---|
| GitHub, AMD EPYC 7763 | 3 | 2.73, 2.08 and 1.77 |
| GitHub, Intel Xeon Platinum 8573C, Intel Xeon 6975P-C, AMD EPYC 9V74 and 9V45 | one each, two on the 9V74 | at most 2.86 |
| the AMD EPYC (Zen 3) of `docs/performance.md` | 13, two with 1,000,000 measurements a test | at most 2.80 |

The first run on a 7763 had its largest |t| in the test that flagged, the first-order test of the
fastest 29.3 %, and the other two in second-order tests. Memcheck and the assembly checker find no
branch or address that depends on the rows. With ten times the measurements the flag came back on
AMD processors, and operations that have no branch or address that depends on their data flag in
the same way (below).

At CI's 100,000 measurements it came back on 2026-12-19, in the run of a commit that changed a
dependency and none of voleith's code (2366ebb): on an AMD EPYC 7763 the clean test flagged, |t|
16.18 in the first-order test of the fastest 50.0 % of the measurements, and so did its repeat in a
new process, 7.54 in that of the fastest 64.6 %. The means of the two classes, about 1,950 ticks a
call in the first process and 1,845 in the second, differed by 0.68 and −4.66 ticks, inside the
intervals of the tests, and the control passed (2.66). The job again on an AMD EPYC 9V45 passed
(1.94).

### Flags that hold within one process, on AMD processors

With a million measurements a test, on 2026-12-10, the clean test of the transposition of 128 rows
failed, flag and repeat, on GitHub's AMD EPYC 7763 (|t| 4.59 and 7.49) and 9V45 (7.79 and 4.87),
its control passing. Of 5 more runs on AMD runners (7763, 9V45 and 9V74), one flagged and passed
its repeat (5.46, then 4.34) and the others passed (at most 4.44). On Intel Xeon runners it passed
3 runs (at most 2.48), and in a fourth, on a Platinum 8573C, the control failed too (7.17 and
6.60), so that run says nothing. The transposition of 192 rows, new in 0.3.1, passed on five AMD
runners (at most 4.35) and one Intel runner. On the AMD EPYC (Zen 3) of `docs/performance.md`, a
screen of every target with a million measurements failed the transposition of 192 rows (18.99 and
14.01) and the control of `LeafHash` of 16 leaves (5.39 and 6.10), where both classes get the same
input, and passed the other tests. On 2026-12-11, CI's screen at 100,000 measurements failed the
eight nodes of AES-192 on an AMD EPYC 9V74 (14.51 and 14.08), a target that then passed six runs on
GitHub's runners (7763, 9V45, 9V74 and Intel Xeon 6975P-C, at most 2.22, two of them with a
million measurements) and six on the EPYC of `docs/performance.md`, one after a repeat.

To see what flags, we copied side-channel-toolkit 0.1.8's loop of measurements into a program of
our own and ran on that EPYC, with a million measurements each, the transposition on other fixed
inputs, and two operations that have no branch and no address that depends on their data: a store
of 64 bytes to the same place in every call, and a load of 64 bytes XORed into one word.

| what is timed | fixed input | runs | flagged |
|---|---|---|---|
| the transposition of 192 rows | 0x6d in every byte (the screen's), zero, other constant bytes, 0x6d with one random byte in each row, a random row repeated | 65 | 8, \|t\| 7.6 to 23.1 |
| | one random array | 10 | 0 |
| | fresh random bytes with about 1 or 7 of their 8 bits set | 8 | 0 |
| the transposition of 128 rows | 0x6d in every byte, zero, 0xff, a random row repeated | 24 | 1, \|t\| 5.4 |
| | one random array | 9 | 0 |
| a copy, and an XOR of the rows into one, of the same bytes | 0x6d in every byte | 24 | 0 |
| a store of 64 bytes | zero, 0x6d, 0xff or one random array | 52 | 8, \|t\| 4.5 to 36.8 |
| a load of 64 bytes, XORed into one word | zero or 0x6d | 24 | 4, \|t\| 5.4 to 21.2 |
| controls of the above | | 13 | 0 |

A load or a store of 64 bytes flags about as often as the transposition, with either class the
faster. The same test, with the same seed and so the same classes and data, flagged at 36.75 in one
process, passed four times over in a second, and flagged at 7.69 with the other sign in a third.
Within a process a result held, and between processes it changed: it follows something that each
process sets anew, most likely where its memory lies, and a repeat within the process does not
tell it from a leak. So CI's screen repeats a test that flags in a new process. That clears most
of these flags, not all: in 4 runs of the transposition of 192 rows with a million measurements
and the new repeat, two clean tests flagged and passed in the new process, and a control failed in
both processes (9.21 and 6.06). The rate of the flags varied from one batch of runs to the next:
21 of the 229 runs of the table flagged, at a load average of the machine near 120 from other
programs, then 1 of 40 runs of the store, the load, the transposition and its control at a load
near 56, and at that load 3 of the 8 first attempts of the screen's own runs above. The random
input never flagged the transposition (19 runs) against 9 flags in 89 runs of the others, but at
these rates the difference could be chance, and the prover transposes pseudorandom rows.

A control's classes differ only in which of the two inputs that the toolkit draws for each
measurement it keeps, read from its place. Keeping it by a blend of the bytes of both instead, so
that no memory access depends on the class, gave no flag in 40 runs, against 1 in 40 the
toolkit's way, interleaved with them: too few flags either way to tell.

We do not know the mechanism. These runs show that on these processors a flag at this scale, also
one that holds in a repeat within its process, does not show that an operation's time depends on
its secret through its code. For the transposition, Memcheck and the assembly checker, which find
no branch or address that depends on the rows, remain the evidence. The screen keeps the target
and its input.

On 2026-12-14 the code of 0.4.1 ran the screen of both transpositions with a million measurements
a test on GitHub's runners, built as CI builds it, a flag repeated in a new process (20 runs,
`.github/workflows/screen.yml`). The transposition of 128 rows passed all 10 of its runs, one
after a repeat. The clean test of the transposition of 192 rows failed, flag and repeat, in 4 of 7
runs on an AMD EPYC 7763 (first tests 4.28 to 26.63, repeats 3.58 to 7.21) and in 1 of 6 on a
9V74, and passed on a 9V45 (3 runs) and on Intel Xeon 8573C and 6975P-C (4 runs). Its control
flagged twice on the 7763 and passed both repeats. In each failure the means of the classes lay
within 5 ticks of each other, of about 5,300 a call on the 7763, inside their intervals, and the
statistic came from the fastest 29.3 % to 98.9 % of the measurements. So on the 7763 the repeat
in a new process does not clear this flag.

To tell whether it follows the fixed input's constant bytes, the screen has a target that only a
filter selects (`transposition of 192`), the same transposition on a fixed input of random bytes,
and 20 more runs on 2026-12-15 timed both inputs in each run. On the bytes `0x6d` the clean test
failed in all 5 runs on a 7763 (first tests 6.52 to 10.52, repeats 5.21 to 7.38) and in the one run
on an Intel Xeon Platinum 8370C (53.18 and 36.64, the fixed class 12.35 and 6.31 ticks slower a
call, of 5,762 to 5,880, both intervals above zero), and passed on the 9V74 (3 runs, two after a
repeat), the 9V45 (6) and the Xeon 6975P-C and 6973P-C (5). On the random bytes it failed in none of
the 20, two first tests on the 7763 passing their repeat, and the controls of both passed in every
run. So the flags follow the constant bytes of the fixed input, not the comparison of one fixed
input with random ones as such: random bytes, as fixed from one call to the next as the bytes
`0x6d`, showed no difference, and a proof transposes pseudorandom rows. Why the time of a
transposition of constant bytes differs on these processors is not known. Its code has no branch or
address that depends on the rows (Memcheck, the assembly checker). That the time follows the values
computed on, through the processor's power and clock for example, as Hertzbleed showed on Intel and
AMD processors (Wang et al., USENIX Security 2022), was a hypothesis that these runs do not test:
what we found since is under Power and frequency, below. CI's screen keeps the fixed input `0x6d`,
where such an effect shows.

### Flags that move with the placement of the code, on AMD processors

On 2026-12-11, once FAEST's code was added, the clean test of VOLEHash over GF(2²⁵⁶) failed, flag
and repeat, in both runs of CI on GitHub's AMD EPYC 7763 (|t| 14.58 and 9.74, then 7.61 and 8.37),
where it had passed in the 5 runs before (1.64 to 3.41). Its code had not changed. On the AMD EPYC
(Zen 3) of `docs/performance.md`, one idle core, the screen of 0.3.1 passed the test in 8 of 8
runs, alternated with the screen of the new code, which failed it in 8 of 8, the repeats in new
processes too, while its control passed in all 16 runs. The means of the two classes stayed within
a few ticks of each other, inside their intervals (3,244 and 3,247 ticks a call, for example): the
flags came from the cropped tests. The machine code that the test times was the same in both
builds, aligned to 64 bytes in 0.3.1 and 16 bytes past a boundary of 64 in the new one. Built with
every function aligned to 64 bytes, the new code passed the test in 8 of 8 runs, alternated with
the plain build, which failed it in 6 of 8 (7 first tests flagged), and passed the whole screen in
3 of 3 runs, one of which repeated the transposition of 192 rows once.

So on these processors where a function lands can make the time of the same instructions differ
between a fixed input and random ones, as the placement of its input in memory can (above).
Memcheck and the assembly checker find no branch or address that depends on the row. CI builds the
screen with every function aligned since, so that its flags do not come and go with unrelated
changes. Where a function lands in a program that uses voleith stays outside what the screen
tests.

### What the flag of the transposition of 192 rows follows

On 2026-12-18, on the AMD EPYC (Zen 3) of `docs/performance.md`, cores 64 to 127 at a load average
of 62 to 124, a program of our own ran each test in a process of its own with side-channel-toolkit
0.2.2's `Test` as the screen runs it: a million measurements in the counter's ticks, the screen's
fixed input of the bytes `0x6d`, every function aligned to 64 bytes as CI builds the screen. Each
target ran its clean test and its control in 32 processes, the targets in a fresh random order in
each round, in two batches of runs whose builds differed in the targets they held:

| what is timed | clean tests flagged | controls flagged |
|---|---|---|
| `vole::transpose_group_wide::<3>` as the screen calls it, scalar (below) | 14 and 26 of 32 | 2 and 3 |
| the same, its scratch and output filled with `0x5a` rather than zeroed | 25 of 32 | 3 |
| its source copied into a function of the program, which has the stride 32 as a constant | 3 of 32 | 3 |
| that copy compiled with AVX2 | 2 of 32 | 0 |
| `vole::transpose_group_wide::<3>` with its AVX2 kernel (below) | 4 of 32 | 2 |
| the same, filled with `0x5a` | 3 of 32 | 3 |
| a store of 64 bytes to one place | 5 and 8 of 32 | 0 and 0 |
| the same store, then the complement of the bytes | 0 of 32 | 0 |
| a load of 64 bytes, XORed into one word | 0 of 32 | 0 |

Every flag came from a cropped statistic, and in all but 5 of the 134 flagged tests the 95 %
interval of the difference of the means held zero.

* voleith's own kernel flagged in 14 and 26 of 32 processes, the fixed class the slower in all but
  one, and the same source in another function in no more than its control (Fisher's exact test
  against voleith's 14, p = 0.004). Of one source, the two differ in their machine code and their
  place: voleith's computes the rows' addresses from a stride that it gets at run time, the copy's
  from the constant. So on
  this processor the flag follows one compiled form of the kernel, not the transposition, as the
  flags that moved with the placement of the code did (above).
* It is not the zero words that the identical rows' columns store over the zeroed output: filled
  with `0x5a`, so that those stores change memory, the kernel flagged as often (25 against 26).
* The store's fixed class was the faster in all 13 of its flags, and a store followed by the
  complement of its bytes, after which no store writes what the place holds and every bit flips,
  flagged in none of 32 (p = 0.005 against 8 of 32). That fits stores that leave memory unchanged
  taking less time in some processes, and not the toggling of the bits, which predicted flags with
  the fixed class the slower. These rates support it without establishing it, and it does not
  explain the kernel's flags, whose fixed class is the slower.

The kernel of 192 and 256 rows, built for x86-64's baseline, ran on general registers alone, without
a vector instruction, the 32 words of a round's eight rows going through the stack, where the kernel
of 128 rows ran with AVX2. Since this finding it runs the same Rust compiled with AVX2 where the
processor has it, as the kernel of 128 rows does. In the runs above the screen's target then flagged
in as many processes as its control (4 and 2 of 32, p = 4 · 10⁻⁸ against the scalar kernel's 26 of
32), and the screen's call took 0.49 times the time of the scalar one's, 2,253 against 4,580 ticks
(the medians of 64 tests, the zeroing of its 8 KiB of buffers included).

The screen itself, built as CI builds it from the code before and after, ran its target of 192
rows and the targets of the other fixed inputs (above) in 16 processes of each build, a million
measurements a test, a test that flags repeated in a new process as in CI (load average 78 to 98):

| fixed input | before: flagged, then failed in the repeat | after: flagged, then failed |
|---|---|---|
| `0x6d` in every byte (the screen's) | 15, 13 | 3, 0 |
| `0x00` | 13, 9 | 5, 1 |
| `0x0f` | 11, 7 | 4, 0 |
| `0x55` | 5, 2 | 4, 0 |
| `0xff` | 4, 1 | 2, 0 |
| one random row of 32 bytes, repeated | 2, 0 | 4, 0 |
| random rows | 5, 0 | 0, 0 |
| the controls of all seven | 1, 1 | 1, 0 |

So the screen's own target failed, flag and repeat, in 13 of 16 processes with the scalar kernel,
and in none with AVX2, where three first tests flagged and passed their repeat. Since the flag
follows the compiled form of the code, a later change can bring it back, as the placement of the
code did for `VOLEHash` over GF(2²⁵⁶). CI's screen keeps the fixed input `0x6d`.

### A false alarm on Apple silicon, fixed in side-channel-toolkit 0.1.7

Before side-channel-toolkit 0.1.7, the product in GF(2¹²⁸) flagged on Apple silicon with DIT set,
even in its control, where both classes get the same input. On an Apple M4 its control failed in
8 of 10 processes, and the timing job on GitHub's macOS runner failed in 3 of 5 runs on
2026-12-05.

The cause was in side-channel-toolkit 0.1.5 and 0.1.6. To give a measurement the input of its
class, the toolkit swapped that input to the front of a pair, and for one class only the swap moved
the input onto itself. On the M4 with DIT set, this difference outlived the preparation and made
the next measurement about 0.1 % faster. Only this target was affected: at about a nanosecond per
call it is the shortest, and the only one with one measurement after each preparation. voleith
found it, and side-channel-toolkit 0.1.7 reads the input from its place instead.

voleith's screen requires 0.1.7 since 0.1.3. With it, the M4 results above passed, and the job on
GitHub's macOS runner passed five runs in a row, so it fails the run again. In one of those runs
the product's clean test flagged on its first attempt (|t| 12.77) and passed its repeat (2.05), so
the runner still gives a false alarm now and then, which the repeat absorbs. side-channel-toolkit's
`docs/timing.md` lists the false alarms seen on that runner.

## Power and frequency

Constant time, as Memcheck, the assembly checker and the timing screen check it, concerns the
instructions and the addresses that secrets choose. The power that a processor draws also depends
on the values it computes on, and where its clock follows its power, so does its time. Hertzbleed
(Wang, Paccagnella, He, Shacham, Fletcher and Kohlbrenner, USENIX Security 2022) showed on Intel
and AMD processors that "DVFS-induced variations in CPU frequency depend on the current power
consumption (and hence, data) at the granularity of milliseconds", once a sustained load holds the
processor at its power or thermal limits, and that a remote attacker observes them as time. The
frequency follows "the aggregate power consumption over millions of CPU cycles", so a secret leaks
this way only where it changes the power of a long stretch of work. Each attack published so far
had a way to make one:

* SIKE (the same paper): chosen ciphertexts that make the decapsulation under a server's key get
  stuck on zeros or not, by the next bit of the key. The keys came out in 36 and 89 hours.
* ECDSA in BearSSL (Wang et al., IEEE S&P 2023): nonces derived from the message (RFC 6979), so
  that a message signed again and again repeats its nonce, and nonces with leading zero bits make
  the scalar multiplication work on zeros. The authors call the attack "on the edge of
  practicality".
* Classic McEliece (the same paper): ciphertexts whose errors exceed the correction bound or not,
  a whole plaintext in 17.5 days over a LAN.

FAEST's signing and voleith's proving offer no such stretch:

* The work after `H3` combines the witness with values from the root seed `r = H3(k ‖ µ ‖ ρ)`,
  which no attacker can predict before the signature exists, so that no input that an attacker
  chooses sets the values of that work, to zeros or to any other pattern. In voleith's own proofs
  the statement's code also works on its public inputs: where an attacker chooses those, whether
  that code could turn them into such a stretch is a question for each statement, as constant
  time is.
* The work on the key alone, the AES or Rijndael of the witness and of the public key, is the same
  in every signature of the key, whatever the message.
* `faest::sign`, `faest::em::sign` and `prove` draw a fresh ρ from the caller's generator for
  every call, so that signing a message again does not repeat the work, as the attack on ECDSA
  needed. `sign_with_randomness` with a fixed or empty ρ (FAEST's deterministic signatures)
  repeats it.

What remains is the leakage that power analysis works with, which voleith does not mask. Once a
signature is out, the values of its computation are known up to the witness bits: `d = w ⊕ u`
gives each bit of `u` up to its witness bit, and with it the bit's tag and its bits in the rows of
the VOLE. With a probe on the device that is a first-order target, and published work attacks a
masked FAEST on an Arm Cortex-M4 through its side channels and faults, up to its key (Jendral and
Dubrova, ePrint 2025/378). Through the frequency an attacker sees only the sum of it all over a
millisecond or more, of which each witness bit is a small part. We know of no attack that
recovers a key from that sum without a stretch as above. We have not measured the frequency
channel itself: that needs a machine held at its power limit by signatures on every core, and the
machines we test on are shared.

What we measured on 2026-12-15, on one core of the AMD EPYC (Zen 3) of `docs/performance.md` at a
load average of 115 to 122 from other work, the screen built as CI builds it, with a million
measurements a test unless stated:

* The time of whole signatures does not show the key. FAEST-128f signatures under one key against
  signatures under 256 others, with random messages and ρ, 100,000 signatures a test (a target
  added for these runs only): in 3 runs no test flagged (largest |t| 1.69 to 1.95, the controls
  1.72 to 1.99), and the means of the classes lay within 1,003 ticks of each other, of 2,964,000 to
  3,003,000 a signature (1.5 ms), where the test's detectable difference was 4,772 to 5,344 ticks.
* The flags of the transposition of 192 rows (above) do not come from the frequency scaling of
  Hertzbleed. dudect draws the class of each measurement at random, each one call of about 2.3 µs
  here, so that a frequency that the processor sets from its power over milliseconds is the same
  for both classes: what differs comes within a call. On this EPYC the screen's own targets failed
  the bytes `0x6d` in 5 of 6 runs and the random bytes held fixed in none of 6. In targets added
  for these runs, one compiled body each, 6 runs each, every fixed input of identical rows failed
  in some runs (`0x00`, `0x0f`, `0x55` and `0xff` in 6, `0x6d` and one random row repeated in 3)
  and distinct random rows in none, the fixed class the faster for some bytes and the slower for
  others.

  Nor do they come from the clock within a call. A copy of the screen with the right to count
  (`CAP_PERFMON`) timed the core's cycles (side-channel-toolkit's `Clock::Cycles`, through
  `perf_event_open`), and the same binary without it the counter's ticks, on the same core, in 4
  rounds of the targets as the repository has them, where the new ones share one body:

  | fixed input | runs failed, ticks | runs failed, cycles |
  |---|---|---|
  | `0x6d` in every byte (the screen's) | 4 of 4 | 4 of 4 |
  | `0x00` | 0 of 4 | 3 of 4 |
  | `0xff` | 2 of 4 | 3 of 4 |
  | `0x0f` | 1 of 4 | 2 of 4 |
  | `0x55` | 0 of 4 | 0 of 4 |
  | one random row of 32 bytes, repeated | 1 of 4 | 1 of 4 |
  | random rows | 0 of 4 | 0 of 4 |

  A call takes about 7,040 cycles, or 4,500 to 4,700 ticks, and the test detects a difference of
  the means of 0.8 to 3.2 cycles against 19 to 29 ticks. The bytes `0x6d` fail as often in cycles
  as in ticks, the fixed class the faster in all 16 of their tests (t −5.5 to −10.4 in ticks, −7.7
  to −13.2 in cycles), with means within a cycle of each other: the core spends other cycles on
  them, which a change of its clock alone would not do. These counts rule out the clock rate, not
  every effect of power, since a limit that stalls the core rather than slowing its clock would
  show in cycles too. What in the core makes the difference is not known, and the code has no
  branch or address that depends on the rows. No control failed in cycles (28 tests), one in ticks.
  Which inputs fail, and in which direction, moved with the build: in the runs with a body each,
  `0xff` and `0x55` were the slower class, and here most inputs make the fixed class the faster
  under both clocks, as the placement of the code moved flags before (above). On GitHub's Intel
  Xeon Platinum 8370C the bytes `0x6d` were the slower class. A proof transposes pseudorandom rows,
  distinct but for a negligible chance: the case of the random rows.

  Counted around each call (2026-12-16), the classes run the same instructions and differ in the
  load and store unit. A program that measures as side-channel-toolkit does, the inputs of both
  classes made by the same code, but reads a group of the core's counters around each call in
  place of a clock (`perf_event_open`, the events that `perf` names for Zen 3, some of which read
  zero in this virtual machine, the data cache's accesses among them), ran the transposition on
  fixed inputs of identical rows against random rows, 1,000,000 measurements a run. In every run
  both classes retired the same number of instructions, and their operations and the loads and
  stores that they dispatched differed by no more than chance (|t| at most 2.6). What differed, in
  some processes and with either sign, were the cycles in which dispatch waited for a full load
  queue (19 of 28 runs, at most 0.63 cycles a call), the loads that a store forwarded (11 of 28,
  about one more or one fewer of 576 to 708 a call), the loads that waited for a store (5 of 28,
  at most 2.8 a call) and the cycles (6 of 68, at most 2.8 a call). The controls, random rows in
  both classes, flagged nothing in 16 runs. The transposition alone, without the zeroing and the
  copy of its buffers that the screen's call adds, did the same: the bytes `0x6d` 1.1 and 1.7
  cycles a call faster in both of their runs. Stores of the values that memory already holds took
  the time and the counts of stores of other values (6 runs of 2 KiB, |t| at most 2.8), so that is
  not it. Which part of the load and store unit the data reach is not known.

Where an attacker who can time many signatures is in scope, sign with a fresh ρ (`sign`), not a
fixed one. The workaround that the authors of Hertzbleed give, independent of the workload, is to
turn off frequency boost (Turbo Boost, Precision Boost), at a cost in speed, and they note that it
may not be enough where the power limits were changed. Masking, which would remove the leakage
itself, is not in voleith.

## Wiping

With the feature `zeroize`, the secrets of a proof are wiped when they are dropped:

* the mask `u` of the VOLE commitment and every `u_i`, and the decommitments of the vector
  commitment
* the expansions of the leaves and their partial sums, which add up to `u_i`, in slots reused and
  wiped each round
* the tags, the masks and the unmasked coefficients of the polynomial
* the hashers of the evaluations
* the vectors of values that the prover's evaluators and the plain check hand out and get back,
  `Vals`, which wipe the allocation they move out of when they grow and their whole allocation
  when they are dropped, so that a statement that drops one rather than give it back leaves
  nothing behind either
* the sponges of the random oracles, those that hash several inputs at once among them, and the
  key schedules of AES

The buffers of public values are wiped too, so that a proof neither frees nor keeps a block with
data in it, but one, which it keeps for the next proof as it is: the encoding of your statement,
which `prove` hashes into µ, unless the statement passes it piece by piece
(`Statement::stream_public`). The leaf commitments of the vector commitment are hashed as they are
made, a few at a time, and no buffer holds them all.

A proof and a verification keep their large buffers for the next ones rather than free them, so
that their time does not depend on what the allocator does with megabytes freed and asked for again
(`docs/performance.md`): the seeds of the leaves, the states and input of the hashes of their
commitments, the rows of the VOLE, the partial sums of the leaves, the `u_i`, the columns of the
tags, the vectors of values of the evaluators, the tables of the UOV gadget and the statement's
encoding go back to buffers that the process keeps, at most 32 of each kind, a few megabytes in
all. A buffer of secrets is wiped as it goes back, its whole allocation, and a buffer is zeroed
when a proof takes it again. A buffer that leaves them for the allocator, given up for a larger one
or freed by `voleith::release_buffers()`, is wiped first, public values too.

After a proof, `prove` overwrites 24 KiB of stack below its frame at λ = 128 and 32 KiB at 192 and
256, whose wider elements and AES states make the frames deeper: at least 1.67 times what a proof of
the test statements uses at λ = 128 and 1.84 times at 192 and 256, on the machines below, and
`examples/stack_depth.rs` fails in CI if a depth reaches four fifths of its wipe. It was 16 KiB at
λ = 128 until 2026-12-14, when the frames there grew to leave it 1.11 times as large. Round keys
that the AES kernels make as they go may stay there otherwise. Your statement's constraint code runs
inside the proof and counts toward that depth. With the feature `parallel`, each task of a proof
does the same on the thread that ran it: it runs in a frame of its own below one that overwrites as
many bytes under it when the task is done, as a task is a proof, which runs on a thread of the pool,
or a part of one. `Layout::write_witness` writes the witness of the SHAKE256 gadget without a copy
on the heap, and overwrites the stack after it too. FAEST's and FAEST-EM's `sign` overwrite 24 KiB
at λ = 128 and 40 KiB at 192 and 256 after a signature, and the `owf` and `write_witness` of the
AES and Rijndael gadgets, which keep the key and the states on the stack, 4 KiB after their work.
The secret keys of FAEST and FAEST-EM wipe themselves when they are dropped.

Two things are up to you:

* The witness that you pass to `prove` is yours to wipe.
* What your statement's own code allocates is its own: a vector of values that it builds itself,
  rather than takes from the evaluator (`Eval::take_vals`), goes back to the allocator with the
  prover's values in it. Give back with `Eval::give_vals` every vector that it takes or gets from
  a gadget, so that the evaluator reuses it.

How the wiping is checked:

* `tests/wipe.rs` installs an allocator that inspects every block freed while a test watches, and
  inspects the buffers kept for the next proof when the test ends, after it emptied them before the
  test began. A whole proof of each statement of the tests under both profiles at λ = 128, and at
  192 and 256 of those of degree 16, which run the kernels of the larger fields, AES and hashes,
  frees nothing with data in it and keeps nothing with data in it but the two buffers above, which
  the test recognizes by their kinds and lengths: the statements of the tests reserve the length of
  their encoding and wipe their prepared values, so that what their own code allocates leaves
  nothing either. The prover's evaluations, the plain check and the passes that `prove` runs among
  them, free and keep nothing with data in it, a gadget output that a statement drops is wiped, and
  the VOLE commitment frees and keeps nothing with data in it and wipes `u`, the rows of `V` and the
  keys of the nodes when it is dropped, at every level. With the feature `parallel` it inspects the
  blocks that rayon's threads free as well, with the same result: the tasks of a proof are rayon's
  jobs on the stack, and a thread outside the pool waits on a latch that rayon keeps for it, so that
  they allocate nothing of their own. A proof or a FAEST signature enters the pool once from
  outside, which takes a slot of rayon's queue of injected jobs, whose blocks of 63 slots rayon
  frees once they are used, with pointers to jobs in them: the test makes fewer than 63 entries in
  all, 47 on 2026-12-11 and 59 with FAEST-EM's on 2026-12-12, counted, so that no such block falls
  in a watch. A FAEST or FAEST-EM signature with each of the six sets frees nothing with data in it
  and keeps nothing with data in it but the leaf commitments. FAEST's first form entered the pool
  once for each of its parts, 70 entries for the test's signatures alone, and CI's macOS runner
  caught a freed block in a watch. FAEST-EM's first form kept its leaf commitments of 64 bytes at
  λ = 256 in buffers of a kind that `keep::inspect` did not list, nor `release_buffers`, which the
  test caught.
* `examples/stack_depth.rs` measures the stack that a proof uses at each level. At λ = 128, at most
  11,848 bytes on x86-64 Linux (an AMD EPYC) and 8,280 on AArch64 macOS (an Apple M4) for 0.3.1 on
  2026-12-10, against 10,152 on the EPYC and on CI's x86-64 Linux, 8,776 on AArch64 Linux and 8,328
  on macOS for 0.3.0: the code over the levels made the frames of 128 deeper by 1.7 KB on x86-64. On
  the M4 the depth at 128 rose to 9,000 bytes on the way and came back down with a change to the
  code of GF(2¹⁹²) and GF(2²⁵⁶) alone: it moves with changes outside the code that runs. At 192 and
  256, at most 13,784 and 16,472 bytes on the EPYC and 15,112 and 17,848 on the M4. With the feature
  `parallel` the proof runs as a task on a thread of the pool, and the calling thread uses at most
  3,960 bytes (an Apple M4, 0.3.0). A FAEST signature used at most 13,000, 16,424 and 22,648 bytes
  at the three levels on the EPYC and 10,904, 16,056 and 20,488 on the M4 on 2026-12-11, once the
  AES gadget's rounds kept their values in the evaluator's vectors rather than on the stack: its
  first form used 21,496 bytes at λ = 128 on the M4. The AES gadget's `owf` and `write_witness` used
  at most 520 bytes of their 4 KiB. On 2026-12-12, with the signing of FAEST and FAEST-EM compiled
  in the library, a FAEST signature used at most 11,688, 15,616 and 20,672 bytes on the EPYC and
  11,960, 16,472 and 20,216 on the M4, a FAEST-EM signature 12,264, 15,584 and 19,920 and 11,496,
  16,472 and 19,992, and the Rijndael gadget's `owf` and `write_witness` at most 616 bytes of their
  4 KiB. On 2026-12-14, after the vector commitment stopped keeping its tree and the other changes
  of that milestone, measured with the standard library and without `zeroize`, as since then (the
  build without default features has no `std`, and so only the instructions that the target enables
  at compile time), a proof used at most 14,664, 15,272 and 17,352 bytes on the EPYC (Rust 1.100.0)
  and 10,416, 14,952 and 17,784 on the M4 (Rust 1.100.1), against 11,672, 13,672 and 16,392 and
  8,216, 15,048 and 17,848 for 0.3.3 with the same compilers, a FAEST signature 13,528, 15,600 and
  20,672 bytes and 11,928, 16,408 and 20,168, and a FAEST-EM signature 12,856, 15,568 and 19,920 and
  11,464, 16,408 and 19,944. Without `std`, whose AES and products are then the software ones on
  x86-64 and arm64 Linux, the deepest at λ = 128 were a proof of 12,848 bytes on the EPYC and a
  FAEST signature of 14,168 on CI's arm64 Linux. In 0.4.1 the table of the four Russians, 8 KiB on
  the stack, made a FAEST signature use at most 17,136, 23,316 and 25,908 bytes on the EPYC and
  17,000, 24,760 and 27,160 on the M4. In 0.4.2, with the table in a kept buffer and the labels of
  the gates summed in registers, a FAEST signature uses at most 13,416, 15,220 and 19,168 bytes and
  11,896, 16,632 and 19,032, and a FAEST-EM signature 12,712, 15,880 and 19,408 and 11,432, 16,632
  and 19,304. In 0.4.3, with the labels by the four Russians, a FAEST signature uses at most 13,464,
  15,284 and 19,168 bytes on the EPYC, 64 more at 128 and 192 than the code of 0.4.2 built the same
  day, and a FAEST-EM signature 12,792, 15,880 and 19,408, and on the M4 as many as that code:
  11,896, 16,648 and 19,032, and 11,432, 16,648 and 19,304. With the transposition of 192 and 256
  rows compiled with AVX2 (2026-12-18), a proof uses at most 14,680, 15,288 and 17,728 bytes on the
  EPYC, 376 more at 256 than the code before it, a FAEST signature 13,480, 16,976 and 19,536, 1,692
  and 368 more at 192 and 256, and a FAEST-EM signature 12,776, 16,976 and 19,520, 1,096 and 112
  more, and on the M4, whose code that change leaves as it was, a proof 10,416, 14,968 and 17,784
  bytes and the signatures as many as in 0.4.3. side-channel-toolkit 0.2.5 moved none of these by
  more than 32 bytes against 0.2.2. It also checks that nothing is left in the bytes that `prove`,
  `sign` and those functions overwrite. CI runs it on x86-64 and arm64 Linux and on macOS. It does
  not measure the tasks on rayon's threads, each a proof or a part of one that overwrites as many
  bytes.

## Limits

* Not audited.
* Not masked: the power that the prover draws follows the witness, and where a processor's clock
  follows its power, its time may too (Power and frequency, above).
* Timing was screened on an AMD EPYC (Zen 3), an Apple M4 and GitHub's runners, and only for the
  kernels and statements of the screen.
* Memcheck runs on Linux only. On x86-64 the assembly checker reads the AES stream and the four
  products as they run with VAES and VPCLMULQDQ, not with AES-NI and PCLMULQDQ alone, so for those
  paths Memcheck is the check.
* The assembly checker does not read `uhash::ZkHasher` and `prg::Prg`, whose state passes
  through memory that it takes for secret. It reads their kernels. Nor does it read `keccak`'s
  permutation, which hashes the leaf commitments one or two at a time where AVX2 does not: a call
  into another crate, which it does not follow. Memcheck checks the one at a time. Its permutation
  of two states with the SHA3 instructions of AArch64, which the tests run on arm64 and the Apple
  M4, Memcheck does not check, as Valgrind hides SHA3 from the program, and neither did it check
  SHA3's permutation of one state in `shake` before. The timing screen times it.
* The inspection of freed memory covers the prover's evaluators and the VOLE commitment, not a
  whole proof. The other secrets of a proof live in buffers that side-channel-toolkit's `wipe`
  wipes on drop.
* Without PMULL or PCLMULQDQ, products are constant time only where integer multiplication is.
