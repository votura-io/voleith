# Side channels and wiping

voleith keeps the witness out of the prover's timing, and wipes the secrets of a proof from memory
once they are no longer needed. This page says what the prover does to that end, how it is
checked, what the checks found and where they stop.

## What the prover does with secrets

* It builds the values of the witness bits with side-channel-toolkit's `ct::Mask`, without
  branches (`cs::ProverEval::bit`).
* Its other work on the witness is XOR, Keccak without tables, and products in GF(2¹²⁸):
  * PMULL on AArch64, whose timing Arm guarantees for all data under its DIT setting. `prove` sets
    DIT where the processor has it, with the feature `constant-time`.
  * PCLMULQDQ on x86-64, which multiplies in registers.
  * Elsewhere, a carry-less multiplication built from integer products, constant time where
    integer multiplication is.
* Its check of the witness evaluates every constraint and finds the first one broken without a
  branch on any value. A false witness shows only by the refusal, not by where it fails.
* The challenges are public: they are hashes of commitments to the witness.
* The verifier works on public data only.

## Constant time under Memcheck

`tests/ctgrind.rs` marks the witness and the prover's randomness as undefined to Valgrind's
Memcheck, which then reports any branch or memory address that depends on them. It runs whole
proofs under both profiles: products of bits at degrees 3 and 5, products in GF(2⁸), a SHAKE256
preimage under both layouts, the UOV equation, and the UOV verification under both layouts. For
each it also checks the refusal of a false witness. Memcheck must report nothing.

CI runs it, with the features `constant-time` and `ctgrind`, on:

| system | products | AES |
|---|---|---|
| x86-64 Linux | PCLMULQDQ | AES-NI (Valgrind has no VAES) |
| arm64 Linux | PMULL | `AESE` and `AESMC` |
| x86-64 and arm64 Linux | portable | the `aes` crate's software AES |
| 32-bit x86 Linux | portable | the `aes` crate |

## Constant time in the machine code

side-channel-toolkit's assembly checker reads the machine code of the kernels that the prover
applies to secrets (`examples/asmcheck_probes.rs`) and reports any branch, memory address or
division that depends on a secret. It reads:

* the products of each backend, four products in one call, and VPCLMULQDQ on x86-64
* the absorption of `ZKHash`, `VOLEHash`, and `LeafHash` of a leaf and of an instance's leaves
* the term of a committed bit and the search of the plain check
* rounds of Keccak
* AES: eight nodes of the tree, four leaves, a key schedule, and a stream of 2857 bytes

It finds nothing in them. As a check that it would see a leak, it flags the two functions that are
documented for public values only: the table of the embedding of GF(2⁸), and a power by square and
multiply. CI runs it on x86-64 and arm64 Linux and on macOS, which Memcheck cannot check.

## Timing

`examples/timing_screen.rs` runs dudect's test (side-channel-toolkit's `timing`) on the same
kernels, AES among them, on a prover's pass and on the plain check. Each test times a fixed secret
against random ones and flags beyond |t| = 4.5. Each target has a control, which gives both classes
the same input and must pass, and a power by square and multiply is a leak that must show. A test
that flags is repeated once with another seed, and fails only if the repeat flags too.

On 2026-12-05, for voleith 0.1.3, with 100,000 measurements per test, every test behaved as
expected and none needed a repeat:

| machine | largest \|t\|, clean | largest \|t\|, controls | the leak |
|---|---|---|---|
| AMD EPYC (Zen 3), one run | 2.78 | 2.95 | 8,812 |
| Apple M4, two runs with DIT set and one without | 3.02 | 3.33 | 3,366 to 3,769 |

A screen that finds nothing shows that no leak was larger than what its runs could detect, not that
there is none.

### A false alarm on Apple silicon

On Apple silicon with DIT set, the product in GF(2¹²⁸) flagged even in its control, where both
classes get the same input. On an Apple M4 its control failed in 8 of 10 processes.

The cause is in side-channel-toolkit 0.1.5 and 0.1.6. To give a measurement the input of its class,
the toolkit swaps that input to the front of a pair, and for one class only the swap moves the
input onto itself. On the M4 with DIT set, this difference outlived the preparation and made the
next measurement about 0.1 % faster. Only this target was affected: at about a nanosecond per call
it is the shortest, and the only one with one measurement after each preparation.

With the input read from its place instead, the control failed in none of 10 processes, and the
full screen passed. The M4 results above were measured that way. Until voleith depends on a
release of side-channel-toolkit with this fix, CI's timing job on GitHub's macOS runner, where the
product flags in most runs, shows its result without failing the run. Whether the runner's flags
have the same cause has not been checked.

## Wiping

With the feature `zeroize`, the secrets of a proof are wiped when they are dropped:

* the mask `u` of the VOLE commitment and every `u_i`, and the decommitments of the vector
  commitment
* the expansions of the leaves and their partial sums, which add up to `u_i`, in slots reused and
  wiped each round
* the tags, the masks and the unmasked coefficients of the polynomial
* the hashers of the evaluations
* the vectors of values that the prover's evaluators and the plain check hand out and get back
* the sponges of the random oracles, and the key schedules of AES

After a proof, `prove` overwrites 16 KiB of stack below its frame, about twice what a proof of the
test statements uses. Round keys that the AES kernels make as they go may stay there otherwise.
Your statement's constraint code runs inside the proof and counts toward that depth.
`Layout::write_witness` writes the witness of the SHAKE256 gadget without a copy on the heap, and
overwrites the stack after it too.

Two things are up to you:

* The witness that you pass to `prove` is yours to wipe.
* A statement must give back with `Eval::give_vals` every vector of values that it takes from the
  evaluator (`Eval::take_vals`) or gets from a gadget. A vector that it drops goes back to the
  allocator with the prover's values in it.

How the wiping is checked:

* `tests/wipe.rs` installs an allocator that inspects every block freed while a test watches. The
  prover's evaluation of each statement frees nothing with data in it, a gadget output that a
  statement drops is seen, and the VOLE commitment frees no secret and wipes `u`, the rows of `V`
  and the keys of the nodes when it is dropped.
* `examples/stack_depth.rs` measures the stack that a proof uses: at most 8,936 bytes on x86-64
  Linux and 8,216 on AArch64 macOS (rustc 1.100, 2026-12-05). It also checks that nothing is left
  in the 16 KiB that `prove` overwrites. CI runs it on x86-64 and arm64 Linux and on macOS.

## Limits

* Not audited.
* Timing was screened on an AMD EPYC (Zen 3), an Apple M4 and GitHub's runners, and only for the
  kernels and statements of the screen.
* Memcheck runs on Linux only. On x86-64 the assembly checker reads the AES stream and the four
  products as they run with VAES and VPCLMULQDQ, not with AES-NI and PCLMULQDQ alone, so for those
  paths Memcheck is the check.
* The assembly checker does not read the transposition, nor `uhash::ZkHasher` and `prg::Prg`,
  whose state passes through memory that it takes for secret. It reads their kernels.
* The inspection of freed memory covers the prover's evaluators and the VOLE commitment, not a
  whole proof. The other secrets of a proof live in buffers that side-channel-toolkit's `wipe`
  wipes on drop.
* Without PMULL or PCLMULQDQ, products are constant time only where integer multiplication is.
