# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.1] - 2026-12-04

Proofs are those of 0.1.0 byte for byte, pinned by `tests/pinned_proofs.rs`, and the API of 0.1.0
holds, with additions.

### Fixed

- The prover's plain check of the witness (`cs::CheckEval`) handed its vectors of values back to
  the allocator unwiped: the witness's bits and every value that the constraints compute from
  them, 105 blocks and 3.4 MB in a proof of the SHAKE256 statement of `tests/ctgrind.rs` (degree
  16). It wipes each of them when the statement gives it back. The claim of 0.1.0's README that
  the secret values of a proof are wiped did not hold for these.
- A vector of values that a gadget returns, the output bits of
  `gadgets::keccak::constrain_permutation`, went back to the allocator unwiped unless the
  statement gave it back with `Eval::give_vals`, which no statement of the crate's tests, examples
  and benchmarks did, and nothing in the documentation asked for. They give it back now, and the
  documentation of `Eval::take_vals`, `Statement::constraints` and the gadgets says that a
  statement must.
- On AArch64 targets other than Apple's, whose target features Rust does not assume to include
  PMULL (Linux among them), the products in GF(2¹²⁸) and GF(2⁶⁴) ran the portable carry-less
  multiplication, and CI's Memcheck job on arm64 Linux checked that product where the README said
  PMULL. PMULL is now detected at run time there, as PCLMULQDQ is on x86-64, and CI names the
  product that each of its Memcheck jobs checks (`VOLEITH_BACKEND`).
- `prove` and `verify` read the clock even with tracing off, and reading it panics on targets
  without one, such as wasm32-unknown-unknown. They read it only with `VOLEITH_TRACE` set.

### Added

- `tests/pinned_proofs.rs`: the length and SHA-256 of 20 proofs made with a deterministic random
  number generator, of products of bits at the degrees 2, 3, 5 and 16, embedded GF(2⁸) products,
  a SHAKE256 preimage under both layouts, the UOV equation, and the UOV verification circuit under
  both layouts, each under both profiles. Recorded with 0.1.0.
- `tests/wipe.rs`: an allocator that inspects every block freed while a test watches. The prover's
  evaluations of every statement of the tests free nothing with data in it with the feature
  `zeroize`, a gadget output that a statement drops is seen, and the VOLE commitment frees no
  secret while it works and wipes `u`, the rows of `V` and the node keys when it is dropped.
- `gadgets::keccak::Layout::write_witness`, which writes the committed states into the witness
  without a copy on the heap and, with the feature `zeroize`, overwrites 4 KiB of stack after the
  rounds.
- `field::backend`, the name of the carry-less multiplication that a build runs on the processor:
  `"pmull"`, `"pclmulqdq"` or `"portable"`. `--cfg voleith_portable` selects the portable one
  everywhere.
- `tests/ctgrind.rs` proves products of bits at the degrees 3 and 5, embedded GF(2⁸) products, the
  UOV equation and the UOV verification circuit under both layouts, besides the SHAKE256
  preimage, each under both profiles, and has the prover refuse a false witness of each.
- `examples/asmcheck_probes.rs`: the kernels that the prover applies to secrets for
  side-channel-toolkit's assembly checker, and two functions documented for public values that it
  must flag. `examples/timing_screen.rs`: dudect's test of these kernels, of a prover's pass and of
  the plain check, with side-channel-toolkit's `timing`. `examples/stack_depth.rs`: the stack that
  a proof uses, and what is left after the wipe.
- CI runs Memcheck on the default and the portable builds of x86-64 and arm64 Linux and on 32-bit
  x86, the assembly checker on x86-64 and arm64 Linux and on macOS, the timing screen, the stack
  check, the tests with the portable products, a build for wasm32, the tests of the packaged crate,
  cargo-deny (`deny.toml`) and cargo-semver-checks.

### Changed

- The prover's evaluators select with side-channel-toolkit's `ct::Mask`: the term of a committed
  bit (`cs::x_if_bit`) and the plain check's search for the first violated constraint
  (`cs::fold_failure`, its result declassified by `Mask::declassify`). Both are public for the
  assembly checker and hidden from the documentation.
- `cs::ProverEval` wipes everything it allocated when it is dropped, its pool kept in slots of the
  evaluator rather than in a list on the heap. `cs::CheckEval` keeps no pool, which would have
  cost it `Sync` and `RefUnwindSafe`: it wipes each vector when it comes back.
- `uhash::ZkHasher::linear` reads the state in place, where it made a copy of the whole state,
  evaluations of the witness to the prover, on the stack.
- The plain rounds of Keccak, `VOLEHash` and `LeafHash` are `#[inline]`, so that the assembly
  checker reads them whole.
- side-channel-toolkit 0.1.5 (from 0.1.1), quadric-uov 0.1.2 in the lockfile, and sha2 0.11 for
  the tests. Lints: no unsafe code outside the products with PMULL and PCLMULQDQ, documentation
  for every public item.
- A proof of the statements of the tests uses at most 8,632 bytes of stack on x86-64 Linux and
  8,152 on AArch64 macOS, against the 16 KiB that `prove` overwrites after it, and leaves nothing
  in that area (`examples/stack_depth.rs`).
- Time: proving takes 0.5 % to 2.3 % longer than with 0.1.0 and verifying as long, on an AMD
  EPYC (Zen 3) with PCLMULQDQ, the median of five alternated runs of the same harness built against
  both versions (rustc 1.100.0, one core, the host under other load). The cost is the plain check
  of the witness, which takes 11 % longer (1.20 against 1.07 ms for the SHAKE256 statement of
  degree 16) to wipe every vector of values as it comes back. The prover's and the verifier's
  passes, `ZKHash`, the PRG and the VOLE commitment take as long as before, within 1 %.

## [0.1.0] - 2026-12-01

First release.

### Added

- VOLE-in-the-head proofs of polynomial constraints of any degree over committed bits, on the
  building blocks of FAEST v2 (the PRG, the batch all-but-one vector commitment,
  `ConvertToVOLE`, `VOLEHash`, `ZKHash`, the decoding and grinding of the last challenge), which
  reproduce the test vectors of faest-rs byte for byte, with a context string and two changes of
  FAEST v3. The profiles of FAEST-128s and FAEST-128f.
- Gadgets for one block of SHAKE256, at degree 2 or 16, and for the verification equation of UOV
  (quadric-uov 0.1).
- The features `constant-time` (off by default) and `zeroize` (on by default), with
  side-channel-toolkit 0.1.1 for Arm's DIT, the wiping of secrets and the hooks of the check under
  Valgrind (`tests/ctgrind.rs`, the feature `ctgrind`).
