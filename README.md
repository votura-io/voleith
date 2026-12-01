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
  grinding of `chall3`. Multiplication in $`\mathrm{GF}(2^{128})`$ uses PMULL on AArch64,
  PCLMULQDQ on x86-64 where the processor has it (detected at run time), and a constant-time
  portable carry-less multiplication elsewhere.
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
  a proof tampered with, another context, another statement, another profile, proofs of the
  wrong length, a challenge that is not ground, a malformed opening.
* **Gadgets** (`tests/gadgets.rs`): a SHAKE256 preimage under both layouts against RustCrypto's
  SHAKE256, the UOV equation on a signature of quadric-uov, and the UOV verification circuit
  `P(s) = SHAKE256(msg ‖ salt)` over one witness, each with a forged proof rejected. Unit tests:
  the plain rounds against RustCrypto's Keccak-f[1600], $`\chi^{-1}`$ against $`\chi`$, one block
  against SHAKE256.
* **Units**: field laws, PMULL and PCLMULQDQ against portable multiplication (PCLMULQDQ tested as
  x86-64 code under Rosetta 2 on Apple silicon), the $`\mathrm{GF}(2^8)`$ embedding as a ring
  homomorphism (every pair), the transposition, the PRG stream, the batched `ZKHash` against its
  definition, interpolation, the three evaluators agreeing on a small system, and two proofs of
  one statement differing (`tests/proofs.rs`).
* **Constant time** (`tests/ctgrind.rs`): proofs of a SHAKE256 preimage under both layouts and
  both profiles, and the refusal of a false witness, under Valgrind's Memcheck with the witness
  and the prover's randomness marked undefined. CI runs it with the feature `constant-time` on
  x86-64 Linux (PCLMULQDQ) and arm64 Linux (PMULL), and Memcheck must report nothing.

What is not tested: the FAEST signature end to end (the AES statement of FAEST is not
implemented here, so the NIST known answers of FAEST are not reproduced), and timing on real
hardware beyond what Memcheck sees (branches and memory addresses).

## Performance

Apple M4 (performance cores), macOS 27.2.1, rustc 1.100.1, 2026-11-30, the default build: the
mean of criterion's means over two runs (`cargo bench --bench voleith`), which agree within 3 %,
but for the verifier's pass (6 %), with the desktop running (load average about 4.5).

| benchmark | time |
|---|---|
| 1024 independent products in $`\mathrm{GF}(2^{128})`$ (PMULL) | 1.01 µs (0.99 ns each) |
| 1024 dependent products (latency) | 8.62 µs |
| 1024 products, portable | 19.9 µs |
| one leaf of 2857 bytes (a new AES key and 179 blocks) | 237 ns |
| `VOLECommit`, rows of 2857 bytes, small / fast profile | 11.2 / 1.63 ms |
| `VOLEReconstruct`, the same | 11.3 / 1.63 ms |
| the transposition of 22,856 columns | 341 µs |
| one SHAKE256 permutation's constraints (degree 16), prover at 4 points / verifier at 1 | 663 / 233 µs |

The benchmarks call the building blocks directly, outside `prove`, so the guard of Arm's DIT that
the feature `constant-time` sets around a proof is not part of them.

## Side channels

The prover builds the values of the witness bits without branches (`cs::ProverEval::bit`), and
its other work on the witness is XOR, Keccak without tables, and products in
$`\mathrm{GF}(2^{128})`$: PMULL on AArch64, whose timing for all data Arm guarantees under its DIT
setting, which `prove` sets where the processor has it with the feature `constant-time`
(side-channel-toolkit's `dit`), PCLMULQDQ on x86-64, which multiplies in registers, and elsewhere
a carry-less multiplication from integer products, constant time where integer multiplication is.
The prover's check of the witness evaluates every constraint and finds the first violated one
without a branch on any value, so that a false witness shows by the refusal only, not by where it
fails. Under Valgrind's Memcheck (`tests/ctgrind.rs`), no branch and no memory address of the
prover depends on the witness or its randomness, the challenges aside, which hash commitments to
the witness and are public. Verification works on public data.

The secret values of a proof are wiped on drop: the mask `u` of the VOLE commitment and every
`u_i`, the leaves' expansions and their partial sums, which add up to `u_i`, in slots reused and
wiped per round, the tags, the masks and the unmasked coefficients of the polynomial, the hashers
of the evaluations, the vectors of values of the gadgets, which the prover's evaluator keeps in
a pool and wipes when a pass ends (`cs::Eval::take_vals`), and the sponges of the random oracles
(`shake` with its feature `zeroize`). After the proof, `prove` overwrites 16 KiB of stack below
its frame, about 1.5 times what a proof uses, where the key schedules of the PRGs stayed.

## Features

`zeroize` is on by default and `constant-time` off, and both are forwarded to quadric-uov:

* `constant-time`: Arm's DIT around a proof, and the measures of quadric-uov that cost time. The
  prover's own constant-time code, which costs nothing, stays without it.
* `zeroize`: the drops of a proof's secrets, of the decommitments and of the prover's hashers and
  pool, the overwriting of the stack after a proof, and the sponges (`shake/zeroize`), through
  side-channel-toolkit's `wipe`.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.

## Notes

* `aes` with its feature `zeroize`, which other crates of a build may enable, wipes every AES key
  schedule on drop. The PRG holds its cipher in `ManuallyDrop` instead (`prg`): a proof keys tens
  of thousands of PRGs, and the wiping doubled the time of a verification. The seeds are wiped by
  their owners.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
* Single-threaded.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/voleith/blob/main/LICENSE). The building blocks of FAEST are
ported from faest-rs (Apache-2.0 or MIT), see [`NOTICE`](NOTICE).
