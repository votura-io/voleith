# voleith

VOLE-in-the-head zero-knowledge proofs of polynomial constraints over committed bits, built on the
building blocks of FAEST (version 2 of its specification), with constraints of any degree, a
context string bound into the Fiat–Shamir transform, and two hardening changes of FAEST
version 3. Its gadgets constrain one block of SHAKE256 and the verification equation of UOV
([quadric-uov](https://crates.io/crates/quadric-uov)), so that one proof can show knowledge of a
UOV signature on a hash of committed values.

Version 0.1, not audited.

```toml
[dependencies]
voleith = "0.1"
```

A statement implements `Statement`: the number of its witness bits, its degree, the encoding of
its public inputs, and its constraints, written once over an evaluator. `prove` and `verify` take
a profile, the statement and a context string. `examples/timing.rs` proves knowledge of a
SHAKE256 preimage.

## What it is

* **The VOLE layer** (`prg`, `bavc`, `vole`, `uhash`, `oracle`, `field`) is ported from faest-rs
  0.3.0 (FAEST v2, Apache-2.0 or MIT, credited in `NOTICE`) with run-time sizes: the
  AES-128-CTR PRG with IV and tweak, the batch all-but-one vector commitment with its leaf
  commitments and `T_open`, `ConvertToVOLE`, `VOLEHash`, `ZKHash`, `LeafHash`, the decoding and
  grinding of `chall3`. Multiplication in $`\mathrm{GF}(2^{128})`$ uses PMULL on AArch64 and
  PCLMULQDQ on x86-64 where the processor has them (detected at run time, unless the target has
  them, as Apple's have PMULL), with VPCLMULQDQ for four products at once where the processor
  also has it, and a constant-time portable carry-less multiplication elsewhere (`field::backend`
  names the one that runs). Where the instructions are detected at run time, a statement's code,
  compiled without them, reaches each product through a call, but voleith's own loops run inside
  one call each, compiled with them: the prover's four points per operation, a batch of `ZKHash`
  (its sums reduced once), a row of `VOLEHash` and `LeafHash` of all the leaves of an instance.
  AES runs on the AES
  instructions in the same way,
  `AESE` and `AESMC` on AArch64 and AES-NI on x86-64, with VAES for the leaves' expansions where
  the processor has it, and on the software AES of the `aes` crate elsewhere (`prg::backend`). The
  vector commitment expands eight nodes of its tree at a time and commits four leaves at a time,
  their key schedules made as their rounds run, and the expansion makes eight schedules at a time
  and runs eight blocks of a stream at a time (sixteen with VAES), so that the AES units do not
  wait for one key's chain of rounds.
* **Constraint systems** (`cs`): a statement writes its constraints once, generically over an
  evaluator, with values that carry their degree so that sums of different degrees are made
  homogeneous. The verifier evaluates at $`X = \Delta`$. The prover evaluates at $`d`$ points and
  interpolates the coefficients of the combined constraint polynomial, which costs $`d`$
  evaluations instead of polynomial products. A plain evaluation on the witness gives every
  constraint's value, so the prover refuses a false witness before it commits.
* **The protocol** (`proof`): FAEST v2 with the statement in place of AES, constraints of degree
  $`d \ge 2`$ masked by $`d - 1`$ VOLE masks, and from v3 `iv = H4(iv_pre ‖ µ)` and `iv_pre` in
  `chall1`. Fixed-length proofs (`Shape::proof_bytes`).
* **Profiles** (`profile`): `Profile::SMALL` and `Profile::FAST`, the VOLE parameters of
  FAEST-128s and FAEST-128f v2 ($`\lambda = 128`$).
* **Gadgets** (`gadgets`): one block of SHAKE256 with committed intermediate states under a
  `Layout` of degree 2 (every state, 23 per permutation) or 16 (four segments of four forward
  rounds meeting one inverse round, four final rounds: 4 states, no inverse of $`\theta`$), and
  the UOV verification equation as one constraint (the $`m`$ equations combined with coefficients
  from `chall2`).

## What is tested

* **The FAEST anchor** (`tests/faest_vectors.rs`): the vectors of faest-rs at $`\lambda = 128`$,
  byte for byte, for both profiles: products in $`\mathrm{GF}(2^{128})`$, the embedding of
  $`\mathrm{GF}(2^8)`$, `LeafHash`, the leaf commitment, `VOLEHash`, `ZKHash`, the commitment,
  opening and reconstruction of the vector commitment (every key, seed and leaf commitment), and
  `VOLECommit` and `VOLEReconstruct` (`u`, `V`, the corrections, `Q`). The random oracles
  reproduce faest-rs's known answers (unit test). Provenance in `tests/data/faest/README.md`.
* **Proofs** (`tests/proofs.rs`): completeness at degrees 2, 3, 5, 8 and 16 under both profiles,
  embedded $`\mathrm{GF}(2^8)`$ products with challenge coefficients, and the rejections: false
  statements proved by a prover that skips its checks (`proof::prove_unchecked`), every field of
  a proof tampered with, and every bit of a proof under both profiles flipped alone (an ignored
  test that CI runs), another context, another statement, another profile, proofs of the wrong
  length, a challenge that is not ground, a malformed opening.
* **Fuzzing** (`fuzz/`, cargo-fuzz): `verify` on arbitrary bytes cut or padded to a proof's length,
  and on valid proofs with changes that the fuzzer chooses, must refuse every changed proof without
  a panic and accept the unchanged ones. CI runs each target for a minute.
* **Gadgets** (`tests/gadgets.rs`): a SHAKE256 preimage under both layouts against RustCrypto's
  SHAKE256, the UOV equation on a signature of quadric-uov, and the UOV verification circuit
  `P(s) = SHAKE256(msg ‖ salt)` over one witness, each with a forged proof rejected. Unit tests:
  the plain rounds against RustCrypto's Keccak-f[1600], $`\chi^{-1}`$ against $`\chi`$, one block
  against SHAKE256.
* **Units**: field laws, PMULL and PCLMULQDQ against portable multiplication (PCLMULQDQ tested as
  x86-64 code under Rosetta 2 on Apple silicon), the kernels of every instruction set that the
  processor has against the portable ones (four products, VPCLMULQDQ on the EPYC, `ZKHash`'s
  absorption, `VOLEHash`'s chains, `LeafHash` of 0 to 17 leaves in one call, also against shift and
  add), the $`\mathrm{GF}(2^8)`$ embedding as a ring
  homomorphism (every pair), the transposition, the PRG stream, AES on every backend of the
  processor against the `aes` crate and FIPS 197 (the tree's and the leaves' kernels, streams of
  every length up to 40 blocks and longer, the counter wrapping), the batched `ZKHash` against its
  definition, interpolation, the three evaluators agreeing on a small system, and two proofs of
  one statement differing (`tests/proofs.rs`).
* **Pinned proofs** (`tests/pinned_proofs.rs`): the length and SHA-256 of 20 proofs from a
  deterministic random number generator, of every kind of statement above under both profiles,
  recorded with 0.1.0, so that a release that keeps its proofs shows it.
* **Wiping** (`tests/wipe.rs`): an allocator that inspects every block freed while a test watches.
  The prover's evaluations of each statement free nothing with data in it, a gadget output that a
  statement drops is seen, and the VOLE commitment frees no secret and wipes `u`, the rows of `V`
  and the node keys when it is dropped. `examples/stack_depth.rs`: a proof uses at most 8,936
  bytes of stack on x86-64 Linux and 8,216 on AArch64 macOS (rustc 1.100, 2026-12-05), and leaves
  nothing in the 16 KiB that `prove` overwrites after it.
* **Constant time under Memcheck** (`tests/ctgrind.rs`): proofs under both profiles of products
  of bits at the degrees 3 and 5, embedded $`\mathrm{GF}(2^8)`$ products, a SHAKE256 preimage
  under both layouts, the UOV equation and the UOV verification circuit under both layouts, and
  the refusal of a false witness of each, with the witness and the prover's randomness marked
  undefined. CI runs it with the feature `constant-time` on x86-64 Linux with PCLMULQDQ and AES-NI
  (Valgrind offers no VAES), on arm64 Linux with PMULL and the AES instructions, on both with the
  portable product and the software AES of the `aes` crate, and on 32-bit x86, each job naming the
  product and the AES that it checks, and Memcheck must report nothing. Until 0.1.1 the arm64 job
  checked the portable product, not PMULL, which Linux builds then did not use.
* **Constant time in the machine code** (`examples/asmcheck_probes.rs`): side-channel-toolkit's
  assembly checker reads the kernels that the prover applies to secrets (the products of each
  backend, four products in one call, VPCLMULQDQ on x86-64, `ZKHash`'s absorption, the term of a
  committed bit, the plain check's search, `LeafHash` of a leaf and of an instance's leaves,
  `VOLEHash`, rounds of Keccak, and AES:
  eight nodes of the tree, four leaves, a key schedule and a stream of 2857 bytes) and finds no branch, memory address or division that depends on a secret, while it flags
  two functions documented for public values (the table of the $`\mathrm{GF}(2^8)`$ embedding, a
  power by square and multiply). CI runs it on x86-64 and arm64 Linux and on macOS, whose Apple
  builds Memcheck cannot check.
* **Timing** (`examples/timing_screen.rs`): dudect's test (side-channel-toolkit's `timing`) of the
  same kernels, AES among them, of a prover's pass and of the plain check, on fixed against random
  secrets, with a control for each and the power by square and multiply as the leak that must
  show. On 2026-12-05 for 0.1.3, a hundred thousand measurements per test, every test behaved as
  expected on an AMD EPYC (Zen 3), none repeated: no clean target beyond |t| 2.78, no control
  beyond 2.95, and the power at |t| 8,812. On an Apple M4, with the screen built against
  side-channel-toolkit with its preparation of the inputs fixed (below), every test behaved as
  expected in two runs with DIT set and one without, none repeated: no clean target beyond |t|
  3.02, no control beyond 3.33, and the power at |t| 3,366 to 3,769. Built against
  side-channel-toolkit 0.1.5, as released, the product in GF(2^128) flags on the M4 with DIT set
  (see below).

What is not tested: the FAEST signature end to end (the AES statement of FAEST is not
implemented here, so the NIST known answers of FAEST are not reproduced), timing on other
processors, and timing beyond the kernels and statements of the screen. A timing screen that
finds nothing shows no leak larger than what its runs could detect, not that none exists. The
inspection of freed memory covers the prover's evaluators and the VOLE commitment, not a whole
proof, whose other secrets are in buffers that side-channel-toolkit's `wipe` wipes on drop. The
assembly checker does not read `uhash::ZkHasher` and `prg::Prg` (it reads their kernels), whose
state passes through memory that it takes for secret, nor the transposition, and on x86-64 it
reads the stream of AES and the four products as they run with VAES and VPCLMULQDQ, not with
AES-NI and PCLMULQDQ alone: Memcheck checks these in every proof of `tests/ctgrind.rs`, on Linux
only. The timing screen's product in GF(2^128) flags a leak on the first attempt in most runs on
GitHub's macOS runner, with equal means in both classes, and twice its repeat flagged too, which
failed the job. Twice it was its control that flagged, the same input in both classes, so the
flags come from the measurement, not from the data. On an Apple M4 with DIT set, as the screen
sets it there too, its control failed in 8 of 10 processes on 2026-12-05, each time on the repeat
too. The cause is in side-channel-toolkit 0.1.5: it keeps the input of a measurement's class by
swapping it to the front of the two inputs that it draws, and for one class only that swap moves
an input onto itself. On the M4 with DIT set, the difference outlived the preparation and reached
the measurements after it, by about 0.1 % of their time. This target, the shortest of the screen
at about a nanosecond per call, has one measurement after each preparation. With the input read
from its place instead, the control flagged in none of 10 processes and the full screen passed.
In a copy of the toolkit's loop, 200 µs of other work before each measurement removed the
difference as well. The runner's flags likely have the same cause, not checked there. Since 0.1.3
that job's result is shown in CI but does not fail it, until a release of side-channel-toolkit
changes the preparation.

## Performance

Proofs on an AMD EPYC (Milan, Zen 3), one core of a shared virtual machine under load (load
average about 76), rustc 1.100.0, the default build, 2026-12-05, with voleith 0.1.3: the median of
24 runs of a harness that calls the public API, the statements of `tests/common`, small / fast
profile, each run with an environment of another size. The placement of the stack that this
moves can change a proof's time: on an Apple M4, a proof of degree 2 built as for Linux AArch64
took up to 1.5 times as long at some placements, with 0.1.2 as with 0.1.3. The CHANGELOG compares
each release with the one before it.

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, constraints of degree 2 | 30.9 / 10.0 ms | 22.9 / 6.87 ms |
| SHAKE256 preimage, degree 16 | 26.3 / 15.7 ms | 9.31 / 2.74 ms |
| UOV verification circuit, degree 16 | 27.7 / 17.9 ms | 10.8 / 4.00 ms |
| `VOLECommit` / `VOLEReconstruct`, rows of 2857 bytes | 14.8 / 1.90 ms | 13.1 / 1.88 ms |
| a leaf's expansion by `prg::Prg`: a new AES key and 2857 bytes | 301 ns | |

Built with the instructions enabled at compile time
(`RUSTFLAGS='-C target-feature=+pclmulqdq,+avx2,+vpclmulqdq,+aes,+ssse3,+vaes'`, or
`-C target-cpu=native` on the machine that runs it), the products of a statement's code inline
instead of being calls, and on the same EPYC proving and verifying take 9 % to 15 % less time
(three runs).

Building blocks on an Apple M4 (performance cores), macOS 27.2.1, rustc 1.100.1, 2026-12-05, with
voleith 0.1.3: the mean of criterion's means over three runs (`cargo bench --bench voleith`), which
agree within 6 %, with the desktop running (load average about 3).

| benchmark | time |
|---|---|
| 1024 independent products in $`\mathrm{GF}(2^{128})`$ (PMULL) | 0.976 µs (0.95 ns each) |
| 1024 dependent products (latency) | 7.94 µs |
| 1024 products, portable | 18.8 µs |
| the transposition of 22,856 columns | 330 µs |
| one SHAKE256 permutation's constraints (degree 16), prover at 4 points / verifier at 1 | 619 / 208 µs |

The benchmarks call the building blocks directly, outside `prove`, so the guard of Arm's DIT that
the feature `constant-time` sets around a proof is not part of them.

## Side channels

The prover builds the values of the witness bits with side-channel-toolkit's `ct::Mask`, without
branches (`cs::ProverEval::bit`), and its other work on the witness is XOR, Keccak without
tables, and products in $`\mathrm{GF}(2^{128})`$: PMULL on AArch64, whose timing for all data Arm
guarantees under its DIT setting, which `prove` sets where the processor has it with the feature
`constant-time` (side-channel-toolkit's `dit`), PCLMULQDQ on x86-64, which multiplies in
registers, and elsewhere a carry-less multiplication from integer products, constant time where
integer multiplication is. The prover's check of the witness evaluates every constraint and finds
the first violated one without a branch on any value, so that a false witness shows by the
refusal only, not by where it fails. Under Valgrind's Memcheck (`tests/ctgrind.rs`), no branch and
no memory address of the prover depends on the witness or its randomness, the challenges aside,
which hash commitments to the witness and are public. Verification works on public data.

The secret values of a proof are wiped on drop: the mask `u` of the VOLE commitment and every
`u_i`, the leaves' expansions and their partial sums, which add up to `u_i`, in slots reused and
wiped per round, the tags, the masks and the unmasked coefficients of the polynomial, the hashers
of the evaluations, the vectors of values that the prover's evaluators and the plain check of the
witness hand out and get back (`cs::Eval::take_vals`), and the sponges of the random oracles
(`shake` with its feature `zeroize`). A statement gives back with `Eval::give_vals` every vector of
values that it takes from the evaluator or that a gadget returns: one that it drops goes back to
the allocator with the prover's values in it. After the proof, `prove` overwrites 16 KiB of stack
below its frame, about twice what a proof of the statements of the tests uses, where the round
keys that the AES kernels make as they go may stay. The key schedules that they keep are wiped
when they are dropped. The code of a statement's constraints runs inside the proof and counts
toward that depth. `Layout::write_witness` writes the witness of the SHAKE256 gadget
without a copy on the heap. The witness that the caller passes is the caller's to wipe.

## Features

`zeroize` is on by default and `constant-time` off, and both are forwarded to quadric-uov:

* `constant-time`: Arm's DIT around a proof, and the measures of quadric-uov that cost time. The
  prover's own constant-time code, which costs nothing, stays without it.
* `zeroize`: the drops of a proof's secrets, of the decommitments and of the prover's evaluators
  and their pools, the overwriting of the stack after a proof and after `Layout::write_witness`,
  the sponges (`shake/zeroize`) and the AES key schedules (`aes/zeroize` where the `aes` crate
  serves), through side-channel-toolkit's `wipe`.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.

## Notes

* `--cfg voleith_portable` selects the portable product and the `aes` crate everywhere. With
  `--cfg aes_backend="soft"` as well, the crate's own, the crate runs its software AES.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
* Single-threaded.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/voleith/blob/main/LICENSE). The building blocks of FAEST are
ported from faest-rs (Apache-2.0 or MIT), see [`NOTICE`](NOTICE).
