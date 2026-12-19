# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [Unreleased]

### Added

- The feature `masked`, the start of a FAEST signing that withstands power analysis: primitives on
  secrets in `N` Boolean shares, in a hidden module (`voleith::masked`) that is not part of the API
  until the masked signing comes. Products in GF(2^λ) by the multiplication of Ishai, Sahai and
  Wagner, with a refresh. Keccak-f[1600], and SHAKE128 and SHAKE256 over masked and public input.
  AES-128, AES-192, AES-256 and Rijndael-EM bitsliced on words of 32 bits, the S-box the circuit of
  Boyar, Peralta and Calik as the `aes` crate writes it (32 ANDs, see NOTICE), with the witnesses of
  FAEST's and FAEST-EM's one-way functions in shares. Every AND is side-channel-toolkit's gadget, in
  assembly with two and three shares on 32-bit Arm, and everything linear runs one share at a time,
  a call for each share, with a separation between two calls that on 32-bit Arm clears the
  registers, overwrites the 616 bytes of stack below the stack pointer (4,160 after the calls that
  go deep, below) and puts zeros on the buses. Unmasked, every result is that of the plain code
  (tests with 2, 3 and 4 shares). A check of the probing model runs the product on all its
  randomness in GF(16) with two shares and in GF(4) with three, and the S-box and Keccak's χ on a
  masking that records every value, a fixed secret against random ones (sampled, 524,288 runs a
  class, z below 6): it finds no value with two shares and no pair of values with three whose
  distribution depends on the secret, and it finds each flaw planted for it. The same check runs a
  product of an element by its square, as QuickSilver's products of conjugates are: without a
  refresh of one factor it leaks at the first order, with one it holds at the first order with two
  shares and at the second with three. CI runs the tests in a job of its own and builds the feature
  for the Cortex-M4.
- The masked signing of FAEST and FAEST-EM at their twelve parameter sets, with the feature `masked`
  and hidden from the documentation like the primitives: `faest::MaskedSecretKey` and
  `faest::sign_masked`, `faest::em::MaskedSecretKey` and `faest::em::sign_masked`, a key in `N`
  Boolean shares. H3 of the key runs on the masked SHAKE. The vector commitment's tree, its leaves
  and their expansions run on AES in counter mode under keys in shares, and what is linear in them
  runs the plain code on each share: LeafHash, ConvertToVOLE, the residues and the CRT lift of the
  masks, the gate labels, the masks' tags, the lifted tags, VOLEHash, ZKHash and the interpolation.
  H5 of the gate labels runs on the masked SHAKE, the witness on the masked AES or Rijndael, and
  QuickSilver's products by the product of Ishai, Sahai and Wagner over vectors of all the bytes of
  a round, one factor refreshed first, since the factors of the S-box polynomials are conjugates of
  one byte. The bit constraints need no product: $`m (m + x) = m^2 + x m`$ is linear in
  characteristic 2. What the signature makes public is unmasked as it is made: `iv_pre`, the
  corrections, the hashes of the VOLE check, the masked witness, the coefficients and the opened
  nodes. Each signature refreshes the key's shares first, draws $`\rho`$ from the caller's generator
  as `faest::sign` does, and is verified before it is returned, a new error `Error::FaultDetected`
  with the feature. For the same generator the signature is byte for byte that of the plain signing
  (tests with two shares at the twelve sets, and with three at FAEST-128f, FAEST-192f, FAEST-EM-128f
  and FAEST-EM-192f).
- The masked signing streams its vector commitment: the tree is walked from the root so that the
  leaves come in the order of their positions, each leaf committed and expanded as it comes, and the
  opening expands the hidden paths again from the root, so that no tree and no leaf seeds are kept.
  With `low-memory` as well, a signature's peak heap on x86-64 is 96,294 bytes for FAEST-128f with
  two shares and 141,718 with three (83,646 for the plain signing), 71,166 and 104,558 for
  FAEST-EM-128f (52,548 plain), the FAEST-128s figures within 1 kB of FAEST-128f's. Fault checks:
  every counter block of the PRG is checked before it is encrypted, the blocks of every node's
  expansion are checked pairwise distinct on their shares (a skipped counter step makes a node's two
  children equal, which gives the key with a valid signature, Jendral and Dubrova, TCHES 2026(1)),
  the grinding runs twice and must stop at the same counter, and the signature is verified before it
  is returned. Shuffling: the leaves and the gates run in windows of 16 in an order drawn masked by
  side-channel-toolkit's `shuffle::Permutation`, each leaf's expansion added to every row of its
  instance through a mask of its index's bit.
- The simulation of the compiled masked code on a Cortex-M4 (`embedded/leakage`, with
  side-channel-toolkit 0.2.5's `leakage`): probes of the product in GF(2^128), the S-box, a row of
  χ, Keccak-f[1600], and the one-way functions of FAEST-128 and FAEST-EM-128 with their witnesses,
  TVLA of a fixed secret against random ones with fresh shares and random words in every run, in the
  value, transition and bus models, with two shares at the first order and with three at the first
  order and for each pair of shares. A first version, which computed one share after the other of
  each word, leaked in the transition and bus models (|t| 35 to 277 at 5,000 runs a class): the
  compiler put two shares of a value through one register in a row, and copies of the words moved
  two shares over the memory bus in a row. Once each share had a call of its own, the next call
  stored its values over those of the share before, in the same slots of the stack. With the calls,
  the separations and the shares on the heap, no instruction of any probe reaches |t| 6 in any model
  and test at 5,000 runs a class (the largest 5.16, Keccak-f[1600] with three shares), where the
  plain calibration reaches 479. These are the simulation's models, not a measurement of a board.
  The cost against the first version, in the simulation's instructions with two and three shares:
  the product 1.20 and 1.15 times, the S-box 1.70 and 1.42, Keccak-f[1600] 1.03 and 1.05, AES-128
  with its witness 1.29 and 1.18, EM-128 1.15 and 1.13. CI runs the simulation, 1,000 runs a class,
  |t| 7 the limit. Probes of the masked signing's pieces followed, with two and three shares: the
  AES in counter mode, the check of a node's children, a leaf's commitment (in shares, before the
  signing unmasks it: a public value that depends on the key differs between a fixed key and random
  ones, which TVLA finds), a leaf's expansion into the small VOLE, the product of vectors that
  QuickSilver runs, H5 of a gate label and the refresh of a key's shares, 240 tests in all, none
  above the limit (the largest masked |t| 5.45, the plain calibration above 40). The probes hand
  their shares to the library, which splits and joins them one share per call: a probe that copied
  the shares itself in one loop leaked in its own glue.
- A whole masked signature as Cortex-M4 code (`embedded/sign`, new, each part a workspace of its
  own): the firmware builds the masked signing for thumbv7em-none-eabihf with `low-memory`, with a
  first-fit heap that counts its peak, and the runner runs it in the Unicorn emulator's Cortex-M4
  (QEMU's CPU as a library, GPL 2.0, a dependency of the runner only), counts its instructions,
  measures its stack and checks the signature byte for byte against the host's. FAEST-128f with two
  shares: 3,497,918,085 instructions, 6.95 times the plain signing's 503,229,428 on the same
  processor, 22,000 bytes of stack and 94,488 of heap, 975,881 bytes of flash for one configuration
  (docs/masking.md has the other sets). The signing's verification before release links the verifier
  of its own level only (`verify_level`), where `verify_id` linked all three, 0.86 MB of flash less.
  CI builds the firmware, checks its stack and runs FAEST-128f and FAEST-EM-128f with two shares (a
  job `firmware`), and its i686 job runs the masked tests on 32-bit words.
- The share calls that go deep into the plain code take a separation that wipes 4,160 bytes of stack
  (`masked::per_share_deep`), the others 616 (528 before): the new probes of the VOLE check's hashes
  found its share calls leaking in the transition model (|t| 86 with two shares), 2,328 bytes deep
  where the separation wiped 528, so that the next share's call stored over the values of the one
  before. The VOLE check, ZKHash, the interpolation, the residues, the lifted tags (3,440 bytes
  deep) and LeafHash take the deep separation, which adds 0.4 to 0.6% to a signature's instructions.
  `embedded/sign/stackcheck.py` checks the image: the deepest path of direct calls of each share's
  call against the wipe of the separation after it, and CI runs it. New probes, with two and three
  shares: QuickSilver's S-box constraints on a byte, H3 of the key, the VOLE check's hashes, the
  gate labels and the transposition into tags, the probes built with `low-memory` as a board's image
  would be. All 324 tests pass at 1,000 runs a class (the largest masked |t| 5.80), CI's check all
  but QuickSilver's S-box with three shares, a million instructions a run.
- docs/masking.md: what the masked signing masks, what it unmasks and why, the fault checks, the
  shuffling, its memory, the simulation and its findings, its time against the plain signing on an
  Apple M4 and an AMD EPYC, and what the measurements on a board will decide.

## [0.5.0] - 2026-12-19

`Profile::SMALL` and `Profile::FAST` have the VOLE parameters of FAEST v3, which changes every proof
made under them while no type or signature of the API changes, and FAEST v2's stay as
`Profile::SMALL_V2` and `Profile::FAST_V2`, under which the proofs of 0.4 still verify. A proof
under `SMALL_V2` or `FAST_V2` is byte for byte one that 0.4.3 made under `SMALL` or `FAST`, and one
under `SMALL` or `FAST` one that 0.4.3 made under `SMALL_V3` or `FAST_V3`
(`tests/pinned_proofs.rs`). The signatures of FAEST and FAEST-EM are those of 0.4.3 (their known
answers). voleith requires quadric-uov 0.3, whose `PublicKey` `gadgets::uov::combine` takes, and
side-channel-toolkit 0.2.5, whose stack wipe calls nothing, so that it leaves no registers of its
own below the area that it wipes. Against v0.4.3, rounds alternated, by the median: under the
defaults, the fast profile's proofs at λ = 128 take 0.86 to 0.93 times the time on an Apple M4 and
0.90 to 0.98 on an AMD EPYC, and its verifications 0.85 to 0.91 and 0.86 to 0.94, and at 256 0.90 to
0.97 and 0.93 to 0.97, verifications 0.92 to 0.97 and 0.92 to 0.95. The other profiles, whose
parameters change only in 256s's `T_open`, take 0.91 to 1.02 times the time on the M4 and 0.94 to
1.02 on the EPYC, as the benchmarks' fixed seeds make other proofs, which try other counters in
their grinding: under the same parameters 0.5.0's code takes 0.94 to 1.02 times the time of 0.4.3's
on the M4 (0.94 to 1.00 with every function aligned to 64 bytes), the fast profiles gaining from
side-channel-toolkit 0.2.5's wipe, and 0.98 to 1.01 on the EPYC. FAEST's and FAEST-EM's signing and
verification take 0.958 to 1.010 times the time on the M4 and 0.985 to 1.004 on the EPYC.

### Changed (breaking)

- `Profile::SMALL` and `Profile::FAST` have the VOLE parameters of FAEST v3 (Table 3.2 of its
  specification) at every level, and their vector commitment keys every leaf's LeafHash with the
  same key, drawn from `iv`: those of `Profile::SMALL_V3` and `Profile::FAST_V3` since 0.4.1. At
  λ = 128 the fast profile has 17 instances, 1 of 8 bits and 16 of 7, and `T_open = 108`, 2,304
  leaves against 3,072, and at 256 the small profile has `T_open = 225` and the fast one 33
  instances, 17 of 8 bits and 16 of 7, and `T_open = 229`, 6,400 leaves against 7,168. Their names,
  which enter the hash of the statement, are "faest-v3-128s" and the like. So every proof that they
  make differs from 0.4's, and a proof that 0.4 made with them does not verify under them, while no
  type or signature of the API changes: a break that cargo-semver-checks cannot see. A proof under
  `SMALL` or `FAST` is byte for byte one that 0.4.1 to 0.4.3 made under `SMALL_V3` or `FAST_V3`
  (`tests/pinned_proofs.rs`). The signatures of FAEST and FAEST-EM already follow v3 and do not
  change (their known answers).
- Their proofs have the sizes of FAEST v2's at 128s, 192s and 192f, ℓ/8 + 16d + 18 bytes more at
  128f (5.5 to 6.1 % for the statements of the benchmarks), 640 bytes fewer at 256s, and
  ℓ/8 + 32d − 446 bytes more at 256f (1.7 to 2.6 % for those statements, 378 bytes fewer for the
  products of degree 2 of the tests). At 256s the prover tries about 538 counters of its grinding a
  proof where FAEST v2's tried 64, as fewer openings fit in 225 nodes than in 245 (a Monte Carlo
  estimate, 200,000 draws), a fraction of a millisecond. The peaks of `tests/peak_heap.rs` are 0.84
  to 1.00 times those of FAEST v2's profiles at 128f (median 0.97) and 0.92 to 1.00 at 256f (median
  0.98), with fewer leaves, and within 0.1 % elsewhere.
- quadric-uov 0.3, where voleith required 0.2.5, and 0.3.0 in the lockfiles of the crate and of
  `fuzz/`. `gadgets::uov::combine` takes its `PublicKey`, so the keys of a caller come from
  quadric-uov 0.3 as well: code that passes it a key of 0.2 does not compile. 0.3.0 breaks the type
  that its secret keys' `to_bytes` returns, now its own `SecretBytes`, which voleith does not call,
  and requires side-channel-toolkit 0.2.5, as voleith does. What the gadget reads of a key, its
  parameters and the rows of its public map, did not change. Against 0.2.6, rounds alternated: on an
  Apple M4 (rustc 1.100.1) the proofs and verifications of the UOV statements of the levels harness
  take 0.993 to 1.022 times the time by the median of 12 rounds, 0.999 to 1.006 with every function
  aligned to 64 bytes (the placement of the code), and those of the SHAKE256 preimages, which run
  none of its code, 0.990 to 1.002. On an AMD EPYC (rustc 1.100.0, cores 64-127, a load of 64 to
  126) the UOV statements take 0.991 to 1.014 times the time by the median of the ratios of 10
  rounds, each of which ran both builds on one core, and the SHAKE256 preimages 0.994 to 1.017.
  There the whole suite in release with every known answer under CI's six sets of features (the
  peak heap at its pins), clippy under CI's five sets, the docs, a check of the fuzz targets and
  `ct-asmcheck` 0.2.5 on CI's two x86-64 builds (45 and 29 clean, 2 leaky, as expected) passed, and
  the stack depth's three runs report the same bytes as with 0.2.6.

### Added

- `Profile::SMALL_V2` and `Profile::FAST_V2` at every level: the profiles of FAEST v2, the defaults
  until 0.4.3, under which a proof is byte for byte one that 0.4.3 and the versions before it made
  under `SMALL` and `FAST`, so that a verifier can check those proofs and a prover make them for a
  verifier that has not moved. Their names enter the hash of the statement as before
  ("faest-v2-128s" and the like). `SMALL_V3` and `FAST_V3` stay, as other names of `SMALL` and
  `FAST`.

### Changed

- The tests follow the defaults. `tests/pinned_proofs.rs` checks its tables of FAEST v3's profiles
  under `SMALL` and `FAST` and those of FAEST v2's under `SMALL_V2` and `FAST_V2`, the tables
  unchanged. `tests/peak_heap.rs` measures every statement under the defaults (132 new pins) and
  two of them under FAEST v2's profiles, as it did FAEST v3's. The test vectors of faest-rs run
  under FAEST v2's profiles. The tests of completeness and tampering, the stack depth, the fuzz
  targets (eight cases) and the wiping of the VOLE commitment cover the profiles of both versions,
  the last with the feature `parallel` only the defaults, so that the binary keeps below 63 entries
  into rayon's pool. Memcheck's check takes FAEST v2's profiles where it took FAEST v3's.
- The specification, `docs/design.md`, `docs/faest.md`, `docs/testing.md`, `docs/performance.md`
  and the README give FAEST v3's parameters as the defaults, and the README's table and
  `docs/performance.md` the times of 0.5.0 on an Apple M4 and an AMD EPYC, the latter under a load
  that made 0.4.3's own code take 1.21 to 1.29 times its time of 2026-12-16. The README has the
  badges of crates.io, docs.rs, CI, the MSRV and the license. `docs/side-channels.md` has the flag
  of the transposition of 128 rows that CI's timing screen found on an AMD EPYC 7763 on 2026-12-19,
  in its first test and its repeat in a new process, the control passing, and the run again on an
  AMD EPYC 9V45 passing.
- CI runs the tests with Rust 1.95 under the five sets of features on arm64 Linux rather than on
  macOS, whose runners are the scarcest: on 2026-12-16 every push needed reruns of macOS jobs that
  never got one. macOS keeps a job on Rust 1.95 with the default features, which also checks the
  library under the other four sets, since Apple's arm64 target enables AES, SHA-3 and DIT at
  compile time and arm64 Linux's does not. 7 test jobs on macOS rather than 11, 60 jobs in all.
- The transposition of 192 and 256 rows (`vole::transpose_group_wide`, at λ = 192 and 256 in proofs
  and in FAEST's and FAEST-EM's signatures) runs with AVX2 on x86-64 where the processor has it, as
  that of 128 rows has: the same Rust compiled with AVX2. Built for x86-64's baseline, it ran on
  general registers alone, without a vector instruction, its rows going through the stack. On an AMD
  EPYC (Zen 3) the timing screen's call of it takes 0.49 times the time (2,253 against 4,580 ticks,
  the medians of 64 tests), and the screen's target of it, on rows that are all equal, flagged in 4
  of 32 processes, as its control in 2, where it flagged in 26 of 32 before. The screen itself,
  built as CI builds it, failed that target, flag and repeat in a new process, in 13 of 16 runs
  before and in none after (`docs/side-channels.md`, "What the flag of the transposition of 192 rows
  follows"). The transposition is a small part of a proof: on the EPYC proofs at 192 and 256 take
  0.986 to 0.999 times the time and verifications 0.986 to 1.002 (10 rounds alternated, 0.985 to
  1.002 at 128, whose code did not change), and FAEST's and FAEST-EM's signing and verification at
  192 and 256 0.992 to 1.005 (6 rounds, the 1.005 of FAEST-EM-192s verification 1.002 with every
  function aligned to 64 bytes, the placement of the code). On an Apple M4, whose code changes only
  where the compiler lays it out, proofs at 192 and 256 take 0.99 to 1.01 times the time by the
  least of 6 rounds (0.97 to 1.01 by the median). On the EPYC a proof at 256 uses 376 more bytes of
  stack, and FAEST's and FAEST-EM's signatures up to 1,692 more at 192, well within the bytes that
  their wipes overwrite (`docs/side-channels.md`, the stack's depth).
- side-channel-toolkit 0.2.5 in the lockfiles of the crate and of `fuzz/`, and as the least version
  that voleith requires, where it required 0.2: a build that depends on voleith resolves the toolkit
  itself, whatever voleith's lockfile holds, so it could take 0.2.3 or 0.2.4, whose stack wipe fails
  voleith's stack check on macOS (below). CI's assembly checker `ct-asmcheck` is 0.2.5 on its three
  jobs. Since 0.2.3 the toolkit's wipe writes with `memset`, then hands the bytes to an
  empty block of inline assembly that the compiler must take as reading them, where 0.2.2 made
  volatile writes of eight bytes, and in 0.2.5 its stack wipe fills the area by a block of assembly
  of its own, without a call. 0.2.3 and 0.2.4 called the fill out of line, whose frame kept the
  caller's registers below the area that the wipe overwrites: voleith's stack check found 8 of those
  bytes in its window on macOS, so 0.5.0's code kept 0.2.2 until the toolkit fixed it, which it did
  in 0.2.5 on voleith's report. With 0.2.5 the check finds no data in its window on an Apple M4 and
  on an AMD EPYC, where the deepest byte left with data lies 288 bytes deep, from the code after the
  wipe, while 0.2.2 left data 16 to 256 bytes beyond the size of every wipe (16 bytes in 131 of its
  146 reports, 24,592 bytes deep after a wipe of 24,576 for example). Against 0.2.2, by the median,
  on the M4: proofs take 0.951 to 1.016 times the time (the levels harness, 6 rounds), the fast
  profiles 0.951 to 0.970, FAEST and FAEST-EM sign in 0.924 to 1.013 and verify in 0.971 to 1.015 (4
  rounds), the four verifications above 1.005 at 0.995 to 1.000 with every function of both builds
  aligned to 64 bytes (6 rounds): the placement of the code. On the EPYC: proofs 0.986 to 1.006 (10
  rounds), the two verifications at 128s above 1.004 at 1.000 with every function aligned, FAEST and
  FAEST-EM sign in 0.990 to 1.010 and verify in 0.991 to 1.004 (6 rounds). There the whole suite
  with every known answer under CI's six sets of features, clippy, the docs, the stack depth's three
  runs, a check of the fuzz targets, `ct-asmcheck` 0.2.5 on CI's two x86-64 builds (and on macOS on
  the M4) and CI's timing screen passed, as before.
- block-buffer 0.12.3 in the lockfiles of the crate and of `fuzz/`: the buffer of RustCrypto's
  `digest`, under the SHAKE of `shake` that hashes the transcript of a proof (`src/oracle.rs`),
  whose change is a bound of its sealed trait. Against 0.12.2, rounds alternated: on an Apple M4
  (rustc 1.100.1) the proofs and verifications of the levels harness take 0.981 to 1.012 times the
  time by the median of 12 rounds, and on an AMD EPYC (rustc 1.100.0, cores 64-127) 0.992 to 1.012
  by the median of the ratios of 10 rounds. On the EPYC the whole suite in release with every known
  answer under CI's six sets of features (the pinned proofs among them), clippy under CI's five
  sets, the docs, a check of the fuzz targets and `ct-asmcheck` 0.2.5 on CI's two x86-64 builds
  passed, and the stack depth's three runs report the same depths, the deepest byte that the code
  after a wipe leaves with `zeroize` lying 127 bytes deep rather than 128 in 60 of the 146 cases.

## [0.4.3] - 2026-12-17

FAEST's and FAEST-EM's gate labels by the method of the four Russians, at the cost of a kept buffer
of 5, 12 or 22.5 KiB, a section of `docs/side-channels.md` on what the core's counters show of the
flags of the transposition on an AMD EPYC, and side-channel-toolkit 0.2.2 and keccak 0.2.4 in the
lockfiles, without a change of the API. The proofs and the signatures of FAEST and FAEST-EM are
those of 0.4.2 byte for byte (`tests/pinned_proofs.rs`, the known answers of every signature of
both). Against v0.4.2, by the median of rounds alternated: on an Apple M4, FAEST's and FAEST-EM's
signing and verification take 0.977 to 1.001 times the time (3 rounds), the verifications of the f
sets 0.977 to 0.984, and voleith's own proofs and verifications 0.992 to 1.006 (12 rounds) and 0.977
to 1.006 at the three levels (6 rounds). On an AMD EPYC, FAEST's and FAEST-EM's signing and
verification take 0.981 to 1.007 times the time (6 rounds), the verifications of the f sets 0.981 to
0.989, and voleith's own proofs and verifications 0.982 to 0.999 (12 rounds) and 0.983 to 1.004 at
the three levels (6 rounds). The most is FAEST-EM-128f's signing on the EPYC (1.012 by the least),
which builds with every function aligned to 64 bytes put at 0.978: the placement of the code.

### Changed

- FAEST's and FAEST-EM's gate labels come from the method of the four Russians, as their lifted tags
  do: the rows of Δ′ in groups of six, a table of the 64 sums of each group, and each gate adds the
  entry that its bits of `G` pick, every gate's label at once into a kept buffer (`keep::Buf`, wiped
  with the feature `zeroize` when signing). The labels of a signature or a verification take 0.37 to
  0.47 times the time of 0.4.2's sums on an Apple M4 and 0.38 to 0.42 on an AMD EPYC. Against the
  code before, 6 rounds alternated by the median, verifying with an f set takes 0.970 to 0.987 times
  the time on the M4 and 0.981 to 0.989 on the EPYC, signing with one 0.989 to 0.999 and 0.980 to
  1.012, and the s sets 0.981 to 1.009 and 0.988 to 1.008. The 1.012, FAEST-EM-128f signing on the
  EPYC in all 6 rounds, is the placement of the code: with every function of both builds aligned to
  64 bytes it took 0.978 times the time, and the f sets and the 128s signing 0.976 to 1.004. In
  exchange the peaks of `tests/peak_heap.rs` rise in 22 of its 24 cases of FAEST and FAEST-EM, by
  the table's 1,024 bytes at λ = 128, where the labels fit a kept buffer free at that point, and by
  the labels' 12,096 bytes at 192 and 22,272 or 22,528 at 256 (pins raised). Without `std`, and
  with `low-memory`, which makes each label as before, no peak moves. Signing uses 64 bytes more
  stack in half of its cases on the EPYC, with and without `std`, and with `std` as much as before
  on the M4 (`docs/side-channels.md`). The proofs and signatures are those of 0.4.2 byte for byte.
- `docs/side-channels.md` says what the core's counters show of the flags of the transposition of
  192 rows on an AMD EPYC (Zen 3). Counted around each call, as side-channel-toolkit measures but
  with a group of hardware events in place of a clock, both classes retire the same instructions and
  dispatch the same loads and stores, and what differs, in some processes and with either sign, is
  in the load and store unit: the cycles in which dispatch waits for a full load queue (19 of 28
  runs), the loads that a store forwards (11 of 28) and those that wait for a store (5 of 28), and
  the cycles (6 of 68). The controls flagged nothing in 16 runs. The transposition alone, without
  the zeroing and the copy of its buffers that the screen's call adds, does the same, and a store of
  the value that memory already holds is not it (6 runs). Which part of the unit the data reach is
  not known.
- Dependencies: the lockfiles of the crate and of `fuzz/` have side-channel-toolkit 0.2.2, whose
  changes are in its assembly checker and its masking gadgets, which voleith does not use: the
  modules that voleith compiles (`wipe`, `ct`, `dit`, `ctgrind`, `timing`) are those of 0.2.1 byte
  for byte. CI's assembly checker is ct-asmcheck 0.2.2 on its three jobs rather than 0.2.0. It
  follows a stack pointer that a function aligns and the copies of a loop counter on every
  architecture, and keeps a secret stored through an address loaded from the stack, where 0.2.0
  could hide a finding. On an AMD EPYC it reports voleith's probes as 0.2.0 does, finding for
  finding, in CI's two x86-64 builds, and CI passes with it on x86-64 and arm64 Linux and on macOS.
- Dependencies: the lockfiles of the crate and of `fuzz/` have keccak 0.2.4, whose one change
  unrolls the round loop of its software backend, the same operations in the same order with no
  branch or index on data. That code is also the permutation of a single state in its AVX2 backend
  on x86-64, which voleith's sponge takes, and its backend for AArch64 with SHA3 does not change. On
  an AMD EPYC the whole suite passes with it, every known answer under CI's six sets of features
  and once more with keccak's software backend forced, and proofs, verifications and FAEST's and
  FAEST-EM's signing and verification take 0.973 to 1.007 times the time with 0.2.3 by the median
  (6 to 12 rounds alternated).
- Dependencies: the lockfile of `fuzz/` has jobserver 0.1.36, which the build of its fuzz targets
  uses (through `cc`), whose changes are in how it hands its descriptors to the processes that it
  starts. The library does not use it.

## [0.4.2] - 2026-12-16

FAEST's and FAEST-EM's gate labels summed in registers, which takes away the two speeds of their
verifications at 192f on an Apple M4, the table of the four Russians in a kept buffer rather than on
the stack, so that signing is back at about the stack depth of 0.4.0, a section of
`docs/side-channels.md` on power and frequency (Hertzbleed), and quadric-uov 0.2.6 in the lockfile,
without a change of the API. The proofs and the signatures of FAEST and FAEST-EM are those of 0.4.1
byte for byte (`tests/pinned_proofs.rs`, the known answers of every signature of both). FAEST's and
FAEST-EM's signing and verification take 0.92 to 1.01 times the time of 0.4.1 on the M4 and 0.95
to 1.01 on an AMD EPYC by the median of 6 rounds alternated: the least FAEST-192f's verification on
the M4, whose processes all ran at the slower of its two speeds with 0.4.1, and the most
FAEST-128s's signing on the EPYC (1.02 by the least). voleith's own proofs, whose code is that of
0.4.1, take 0.99 to 1.01 times its time on the EPYC and 0.96 to 1.02 on the M4.

### Changed

- FAEST's and FAEST-EM's lifted tags keep the table of the four Russians, 8 KiB, in a kept buffer
  (`keep::Buf`: kept from one signature to the next with `std`, freed after each with `low-memory`,
  wiped with the feature `zeroize`) rather than on the stack, so that signing is back at about the
  stack depth of 0.4.0: with the gate labels below, FAEST signatures use at most 11,896, 16,632 and
  19,032 bytes at λ = 128, 192 and 256 on an Apple M4, where 0.4.1 used 17,000, 24,760 and 27,160,
  and 13,416, 15,220 and 19,168 on an AMD EPYC (x86-64 Linux), where 0.4.1 used 17,136, 23,316 and
  25,908. In exchange the peaks of `tests/peak_heap.rs` rise by the table's 8,192 bytes in 23 of
  its 24 cases of FAEST and FAEST-EM, whose pins follow, and with the feature `low-memory`, which
  frees its buffers as it goes, no peak moves. The table's place costs no time: on an AMD EPYC, 14
  rounds alternated, FAEST-128s signing took 7.25 against 7.23 ms by the median and the other cases
  within 2 %, and on an Apple M4 five verifications built with every function aligned to 64 bytes
  took 0.99 to 1.01 times the time by the least of 6 rounds. `docs/testing.md` gives the peak
  test's 204 cases, not 180.
- FAEST's and FAEST-EM's gate labels, the free-XOR labels of the bits of Δ′ that `H5` hashes in
  signing and verification, are summed in λ/64 words that the compiler keeps in registers, rather
  than in memory, where each of the hundred or so rows of a gate loaded the bytes that the row
  before had just stored. On an Apple M4 that chain made the verifications of FAEST-192f and
  FAEST-EM-192f run at one of two speeds by the process, following the addresses at which the code
  was loaded: about 0.96 or 1.04 ms for FAEST-192f and 0.72 or 0.80 for FAEST-EM-192f, the same
  binary at the same clock (by a chain of multiplications timed beside them), always the slower
  with ASLR disabled. The labels took 122 µs of a FAEST-EM-192f verification in the slower
  processes and take 39 now, in every process: in 20 processes each, those whose clock was normal
  (17 and 18) verified FAEST-192f in 0.945 to 0.956 ms and FAEST-EM-192f in 0.703 to 0.709. The
  signatures do not change (the known answers of every set).
- `docs/side-channels.md` has a section on power and frequency (Hertzbleed): constant time does not
  cover the power that the prover draws, which follows the witness, nor the time of a processor
  whose clock follows its power. The published attacks of that kind each needed a long stretch of
  work whose power one secret condition decides and an attacker can bring about, and FAEST's signing
  and voleith's proving offer none: the work after `H3` follows a root seed that no attacker can
  predict, and `sign`, `em::sign` and `prove` draw a fresh ρ for every call, so that a repeated
  message does not repeat the work. On an AMD EPYC (Zen 3), 100,000 FAEST-128f signatures under one
  key against signatures under 256 others showed no difference in 3 runs, where the test detects
  0.16 to 0.18 % of a signature. The flags of the transposition of 192 rows come with fixed inputs
  of identical rows (zeros, `0xff`, `0x55`, `0x0f`, `0x6d`, a random row repeated), never with
  distinct random rows, within a call rather than from the frequency scaling of Hertzbleed, which
  acts over milliseconds, and in the core's cycles: counted beside the counter's ticks, the bytes
  `0x6d` failed in 4 of 4 runs under either clock, the fixed class the faster in every test, so the
  core spends other cycles on them, which a change of its clock alone would not do. Which inputs
  fail, and in which direction, moved with the build. The docs of `sign_with_randomness` (FAEST and
  FAEST-EM) and `docs/faest.md` say that deterministic signatures repeat the computation of a
  repeated message.
- Dependencies: the lockfiles of the crate and of `fuzz/` have quadric-uov 0.2.6, whose changes
  (the products of its key generation and of the expansion of a secret key with SSSE3 and AVX2 in
  `asm!`, the pieces of the public seed's stream shorter than a block copied by
  `copy_nonoverlapping`) leave the parts of it that voleith's library uses as they were: the
  parameters and rows of a public key, which the UOV gadget reads (and the product of GF(256),
  which a unit test compares with voleith's). The tests make their UOV keys and signatures with its
  key generation and signing, and the proofs of the UOV statements of `tests/pinned_proofs.rs`,
  which hold them, do not change. The UOV cases of the end-to-end harness take 0.99 to 1.00 times
  the time with 0.2.5 on an AMD EPYC (12 rounds alternated).

## [0.4.1] - 2026-12-15

FAEST v3's VOLE parameters as profiles of voleith's own proofs, faster `VOLEHash` (batches in vector
registers at λ = 192 and 256, sixteen blocks a batch with VPCLMULQDQ), and FAEST's lifted tags by
the method of the four Russians, added to the API of 0.4.0 without a change. The proofs under the
profiles of 0.4.0 and the signatures of FAEST and FAEST-EM are those of 0.4.0 byte for byte
(`tests/pinned_proofs.rs`, the known answers of every signature of both). Proofs at λ = 192 and 256
take 0.89 to 1.00 times the time of 0.4.0 on an Apple M4 and 0.96 to 1.00 on an AMD EPYC, their
verifications 0.87 to 0.99 and 0.95 to 1.00, and the signatures of FAEST and FAEST-EM 0.95 to 1.01
and 0.98 to 1.00. A longer timing screen of the transposition found flags on AMD EPYC 7763 runners
that follow the screen's fixed input of constant bytes, not a fixed input of random ones
(`docs/side-channels.md`).

### Added

- `Profile::SMALL_V3` and `Profile::FAST_V3` at every level: the VOLE parameters of FAEST v3
  (Table 3.2 of its specification), whose vector commitment keys the leaves of every instance with
  one key of `LeafHash`, the first of `H0(iv)`, where version 2 gives each instance a key of its
  own. Their parameters differ from version 2's at 128f (17 instances, `T_open = 108`), 256s
  (`T_open = 225`) and 256f (33 instances, `T_open = 229`), where their proofs are 5.5 to 6.1 %
  larger, 640 bytes smaller and 1.7 to 2.6 % larger, and at 128f and 256f they take 0.85 to 0.98
  and 0.92 to 0.99 times the time of version 2's on an Apple M4 and an AMD EPYC, with fewer leaves
  (`docs/performance.md`). The profiles of FAEST v2 and their proofs do not change
  (`tests/pinned_proofs.rs`), and those of v3 are pinned beside them. The tests, the peak heap,
  the stack depth and the constant-time check under Memcheck cover them.
- A target of the timing screen that runs only when a filter names it, so not in CI's screen: the
  transposition of 192 rows on a fixed input of random bytes rather than `0x6d` in every byte
  (`examples/timing_screen.rs`). With a million measurements a test on GitHub's runners
  (`screen.yml`), the screen of the transpositions passed the one of 128 rows in 10 of 10 runs,
  and the clean test of the one of 192 rows failed, flag and repeat in a new process, in 4 of 7
  runs on an AMD EPYC 7763 and 1 of 6 on a 9V74, its control in none. In 20 more runs that timed
  both fixed inputs, the bytes `0x6d` failed in 5 of 5 runs on a 7763 and in the one on an Intel
  Xeon Platinum 8370C, the random bytes in none of the 20, so the flags follow the constant bytes
  of the fixed input (`docs/side-channels.md`).

### Changed

- `VOLEHash` over GF(2^192) and GF(2^256) of the rows of a proof absorbs batches of eight blocks
  in vector registers with PMULL and PCLMULQDQ, each sum of products reduced once per batch, as at
  λ = 128, where it took one product at a time, each a call that detected the instructions. The
  λ + 1 rows of 1,098 or 4,674 bytes take 0.08 to 0.15 times the time on an Apple M4 and 0.41 to
  0.47 times on an AMD EPYC (three rounds alternated). Proofs at 192 and 256 take 0.89 to 1.00
  times the time of 0.4.0 on the M4 and 0.96 to 1.00 on the EPYC, and verifications 0.87 to 0.99
  and 0.95 to 1.00 (6 rounds alternated). The portable products keep one block at a time.
- `VOLEHash` over GF(2^128) with VPCLMULQDQ takes sixteen blocks a batch rather than eight, and a
  block's product by its power of the key in Karatsuba's three carry-less products of 64 bits
  rather than the schoolbook's four: 129 rows of 1,098 and 4,674 bytes take 0.90 and 0.79 times
  the time on an AMD EPYC, where either change alone gave 0.91 to 1.02 (three rounds, four builds
  alternated). Proofs and verifications at 128 take 0.99 to 1.01 times the time of 0.4.0 on both
  machines (12 rounds alternated).
- FAEST's and FAEST-EM's lifted tags: the product over GF(2) of the public `W_crt` and the rows
  of the witness's VOLE, which gives the prover the tags of the witness bits and the verifier their
  keys, takes the rows six at a time by the method of the four Russians, a table of the 64 sums of
  each six rows from which each lifted row adds the sum that its six bits of `W_crt` select, where
  it added the row of each set bit. What it reads and writes depends on `W_crt` only. The product
  takes 0.35 to 0.49 times the time on an Apple M4 and 0.56 to 0.67 on an AMD EPYC, and signing
  takes 0.95 to 1.01 times the time of 0.4.0 on the M4 and 0.98 to 1.00 on the EPYC, verifying
  0.92 to 1.02 and 0.95 to 1.00 (3 rounds alternated on the M4, 7 for verifying, 6 on the EPYC).
  The three cases above 1.01 are FAEST-192's on the M4, where the placement of the code costs more
  than the product saves: with every function of both builds aligned to 64 bytes, its
  verifications take 0.95 and 0.99 times. The table, 8 KiB on the stack and wiped, makes signing
  up to 8,320 bytes deeper, within the stack check's bound of four fifths of the bytes that signing
  wipes. The signatures do not change (the known answers of every set).
- Dependencies: the lockfile has side-channel-toolkit 0.2.1, whose changes leave the modules that
  voleith uses (`wipe`, `ct`, `dit`, `ctgrind` and `timing`) as they were in 0.2.0.

## [0.4.0] - 2026-12-14

Less memory, `no_std`, faster signatures and proofs at λ = 192 and 256, and a CI that takes a
fraction of the time. **Breaking**: the standard library is behind the default feature `std`, so
that a build without default features loses what needs it (the run-time detection of the
instructions, the buffers kept from one proof to the next, `VOLEITH_TRACE`). Proofs and the
signatures of FAEST and FAEST-EM are those of 0.3.3 byte for byte (`tests/pinned_proofs.rs`, the
known answers of every signature of both, on an AMD EPYC with and without `low-memory`). The peak
heap of a proof or a signature is 0.17 to 0.92 times that of 0.3.3 with the default features
(median 0.36), and 0.009 to 0.50 times with the feature `low-memory`. Against 0.3.3, alternated,
FAEST and FAEST-EM sign in 0.61 to 0.98 times the time on an Apple M4 and 0.62 to 0.97 on the
EPYC, FAEST-EM-256f in 2.61 ms on the M4, and verify in 0.68 to 1.00 times. Proofs at λ = 192 and
256 take 0.57 to 0.97 times the time, and at 128 0.99 to 1.02 times, their verification 0.99 to
1.03 times (`docs/performance.md`). CI's build of the tests takes a third of the time, and a run
of CI on 4b89e7e took 32 minutes and 369 runner minutes for its 59 jobs, against 131 and 1,757 for
the 72 of 13a00d3 (two jobs ran again when GitHub gave them no macOS runner).

### Added

- `Statement::public_len` and `Statement::stream_public`, with `PublicStream`: a statement can
  pass its public encoding piece by piece, which `prove` and `verify` hash as it comes, rather
  than write it into a vector. The default methods keep `write_public`, and proofs do not change.
  The UOV statements of the tests stream their keys, and their peak heap is lower by the size of
  the key, 321 kB at uov-Ip, 1.35 MB at uov-III and 3.23 MB at uov-V.
- The feature `low-memory`: a proof frees its buffers when it is done with them rather than keeping
  them for the next one, the prover evaluates the constraints at one point per pass rather than
  four, in more passes, the vector commitment hands each leaf's seed to `ConvertToVOLE` as it is
  made rather than gathering all L seeds first, where the instances' stacks of partial sums take
  less than those seeds, without the feature `parallel`, and the rows of the VOLE become their
  columns in their own buffer once the VOLE check has hashed them, where that takes less memory
  than a buffer of the columns (`docs/design.md`). Proofs do not change. On an AMD EPYC its peaks
  are 0.05 to 0.87 times those of the default build (median 0.46) and 0.009 to 0.50 times those of
  0.3.3 (`tests/peak_heap.rs`): a proof of the smallest statement takes 36 kB at 128s and 106 kB at
  256s, signing with FAEST-128s 83 kB, and verifying a SHAKE256 preimage of degree 2 at 128f 826 kB,
  where it took 1.42 MB without the transposition in place. On an Apple M4 (four rounds
  alternated), signing with FAEST and FAEST-EM takes 0.97 to 1.05 times as long as with the default
  features, proving and verifying a SHAKE256 preimage of degree 2 1.01 to 1.06 times, and proving
  one of degree 16 1.24 times (128s) and 1.45 times (128f), from the passes at one point, which its
  verification, 1.06 times, does not have.
- `tests/peak_heap.rs`: the peak heap of one proof and one verification of each statement of the
  tests at each profile and level, and of FAEST and FAEST-EM at each set, pinned for Linux on
  x86-64 with the default features.

### Changed

- The vector commitment keeps no tree. Its leaf keys expand subtree by subtree, each node once,
  into one buffer of seeds in the order of the instances, where each key becomes its leaf's seed
  as the leaf is committed. H1 absorbs the commitments of four instances in step as they are made
  (`sponge::Sponge4`), so that no buffer holds them all, and the opening expands again, from the
  root, the paths of the hidden leaves. The verifier rebuilds the seeds in the same way from the
  revealed nodes. Proofs and signatures do not change (`tests/pinned_proofs.rs`, the known answers
  of FAEST and FAEST-EM, faest-rs's vectors of the vector commitment). On an AMD EPYC with the
  default features, every peak heap of `tests/peak_heap.rs` is 0.17 to 0.92 times what it was
  (median 0.36): a proof of the smallest statement takes 397 kB at 128s instead of 2.27 MB and
  2.08 MB at 256s instead of 12.1 MB, signing with FAEST-128s 663 kB instead of 2.53 MB. On an
  Apple M4, FAEST and FAEST-EM signatures take 0.98 to 1.01 times as long as before, the tree and
  its leaves 0.94 to 1.03 times (`VOLEITH_TRACE`, four rounds alternated).
- **Breaking.** The crate is `no_std` and needs `alloc`, with the standard library behind the
  default feature `std`. Without it, the instructions that voleith and quadric-uov use are those
  that the target enables at compile time rather than detected at run time, no buffers are kept,
  and `VOLEITH_TRACE` prints nothing. The feature `parallel` turns `std` on. `voleith::Error`
  implements `core::error::Error`. The crate builds without `std` for `thumbv7em-none-eabihf`,
  `riscv32imac-unknown-none-elf` and `x86_64-unknown-none`, whose code for x86-64 needs SSE2: the
  AES and carry-less code of x86 is compiled where the target has SSE2, as for every x86-64 and
  i686 target with an operating system.
- `prove` overwrites 24 KiB of stack after a proof at λ = 128 rather than 16 KiB, as much as signing
  does: with the changes above a proof of the statements of the tests used at most 14,664 bytes
  there on an AMD EPYC (Rust 1.100.0) and 10,416 on an Apple M4 (Rust 1.100.1), against 11,672 and
  8,216 for 0.3.3, which left 16 KiB only 1.11 times as large, and 24 KiB is 1.67 times.
  `examples/stack_depth.rs` now fails when a depth reaches four fifths of its wipe, and CI runs it
  with `--no-default-features --features std` as well as without `std`: since `std` became a
  feature, `--no-default-features` alone measured the build whose AES and products are the software
  ones on x86-64 and arm64 Linux, 12,848 bytes at λ = 128 on the EPYC, and missed the deeper frames
  of the default build. A signature used at most 13,528 bytes at λ = 128 (12,264 before), and 14,168
  without `std` on CI's arm64 Linux, within the 24 KiB of `sign`.
- Products in GF(2^192) and GF(2^256), the fields of λ = 192 and 256, stay in vector registers
  with PMULL and PCLMULQDQ, where each 64-bit product went into the general registers to be added
  and reduced there: the schoolbook's products with PMULL (9 and 16 of 64 bits) and Karatsuba's
  with PCLMULQDQ (6 and 9), whose throughput is lower, then the reduction by carry-less products of
  the high limbs with the modulus's low terms. Four products in one call of a kernel that makes
  them in step serve the prover's four points, `ZKHash`'s absorption reduces each sum once, as in
  GF(2^128), and FAEST's `VOLEHash` runs four of its five chains through the kernel of four. A
  signature with FAEST or FAEST-EM at 192f or 256f spent 41 % to 51 % of its time in the passes over
  the constraints on an Apple M4. Those passes now take 0.64 to 0.67 (192f) and 0.48 to 0.50 (256f)
  times as long on the M4 and 0.53 to 0.59 times on an AMD EPYC, and the signatures 0.83 to 0.86 and
  0.73 to 0.75 times on the M4 and 0.72 to 0.74 times on the EPYC (`VOLEITH_TRACE`, four runs of
  three rounds alternated on the M4, whose load varied, one on the EPYC). Proofs and signatures do
  not change.
- FAEST's VOLE commitment adds up the rows that a row of its public tables selects, for the labels
  of the gates of the CRT-based masks and for the lifted rows of the witness, a word of the table's
  row at a time, the set bits found by counting trailing zeros, where a branch on each bit, which
  the processor mispredicted about half the time, took most of the time of those steps. On an
  Apple M4 the masks and gates take 0.43 to 0.66 times as long, the lifted tags 0.76 to 0.96
  times, and signing with FAEST and FAEST-EM at the fast sets 0.84 to 0.92 times
  (`VOLEITH_TRACE`, three rounds alternated). Signatures do not change.
- A product that falls back to the portable one, without the instructions, calls it rather than
  inlining it at every product of the code, beside the call of the instructions where they are
  detected at run time, which multiplied the code that the compiler optimizes: CI's build of the
  tests took 1,044 s on four cores of an AMD EPYC (3,390 s of CPU), against 349 s (1,375 s) with the
  call, built at the same time on other cores, and without default features, where the portable
  product is the only one, 979 s against 249 s. The passes over the constraints still inline the
  portable products of their backend, and proofs with the portable products took 0.99 to 1.01 times
  as long as with the product inlined (x86-64, `--cfg voleith_portable`, three rounds alternated).
  The build with `--cfg voleith_portable` keeps it inlined: there the assembly checker reads the
  portable products, and after a call the loop of `VOLEHash` over GF(2^256) reloads its pointers
  from the stack, which the checker takes for secrets.
- CI: Windows runs two sets of features rather than ten, Rust 1.95 runs on x86-64 Linux and macOS
  rather than on every system, the portable job and the job on 32-bit x86 run one build each, the
  portable job only the test vectors, the known answers and the pinned proofs, and Memcheck over
  the portable products, on x86-64, arm64 and 32-bit x86, checks the fast profile and parameter
  sets on pushes (`CTGRIND_PROFILES`, `tests/ctgrind.rs`), everything in the weekly run. The timing
  screen on GitHub's macOS runners takes 25,000 measurements a test rather than 100,000, each about
  600 steps of the 24 MHz counter since side-channel-toolkit 0.2. The assembly checker reads the
  four products in one call of GF(2^192) and GF(2^256) (`examples/asmcheck_probes.rs`).
- The timing screen takes `--batch N`, the calls of a measurement of the product in GF(2^128) of
  the build's backend rather than the toolkit's choice, and `--detail`, the largest statistic of
  each order with its crop, so that `screen.yml` compares batches on one runner (its input
  `batches`).
- side-channel-toolkit 0.2. Its timing makes a measurement last about 600 steps of a clock that
  two readings in a row see unchanged, as Apple's 24 MHz counter, rather than 50: with 50, the
  control of the screen of the product in GF(2^128) flagged on 4 of 5 first tries of CI from 0.3.2
  on, and in four runs of `screen.yml` with both batches on GitHub's M1 and M2 Pro runners, at
  1,000,000 measurements, the toolkit's batch flagged in every run, the clean test failing twice on
  the M2 Pro, and 16,384 calls, about 590 steps, in none of the eight tests. Its assembly checker
  0.2.0, which CI runs on its three jobs again, finds voleith's probes as expected on arm64 Linux,
  where 0.1.11 flagged the 3 of FAEST-EM's Rijndael and 2 of LeafHash in the portable build.
- quadric-uov 0.2.5 at least (0.2.2 before), the first to require side-channel-toolkit 0.2, so that
  the graph of dependencies holds one version of the toolkit. Its new backends (AVX-512 with GFNI on
  x86-64, SSE2 on 32-bit x86) make the tests' UOV keys and signatures, and the gadget takes from it
  only the public key, so that no proof changes (the pinned proofs pass as before).

## [0.3.3] - 2026-12-13

FAEST-EM v3 signatures, the variant of FAEST v3 on the Even-Mansour construction, at its six
parameter sets, added to the API of 0.3.2 without a change. Their keys and signatures are those of
the submission's known answers byte for byte (`tests/faest.rs`): all 600 signatures were reproduced
on an Apple M4 and on an AMD EPYC. On the M4 FAEST-EM-128f signs in 0.573 ms and verifies in 0.290
ms, and FAEST-EM-256s in 11.6 and 9.05 ms (`docs/performance.md`). voleith's proofs and FAEST's
signatures are those of 0.3.2 byte for byte (`tests/pinned_proofs.rs`, `tests/faest.rs`). The proofs
and their building blocks take 0.99 to 1.02 times the time of 0.3.2 on the M4 and 0.97 to 1.01 times
on the EPYC, and FAEST's signatures and verifications 0.95 to 1.03 and 0.93 to 1.00 times: the 1.03,
signing with FAEST-128f on the M4, was 0.97 with every function aligned to 64 bytes.

### Added

- `faest::em`: `keygen`, `sign`, `sign_with_randomness` and `verify` for
  `em::ParameterSet::<L>::SMALL` and `FAST` at each level, FAEST-EM-128s to FAEST-EM-256f, with
  `em::SecretKey<L>` and `em::PublicKey<L>` in FAEST-EM's encodings, `x ‖ k` and `x ‖ y`, λ/8 bytes
  each part. It differs from FAEST in its one-way function, `y = Rijndael_x(k) ⊕ k`, in its leaf
  commitments, the PRG's 2λ bits without LeafHash, and in its CRT tables at λ = 192, taken from the
  reference implementation. The keys of all 100 counts of the submission's known answers at each
  level, and the signatures of the first 4 counts of each set (all 100 with
  `VOLEITH_FAEST_KAT=all`), are reproduced and the signatures verify. See `docs/faest.md`.
- `gadgets::em`: Rijndael with blocks and keys of 128, 192 and 256 bits as FAEST-EM's one-way
  function: `Layout`, the function in the clear (`owf`), the witness (`write_witness`) and the
  constraints of degree 7 (`constrain_owf`), for voleith's own statements too. The Rijndael in the
  clear has no tables and no bound that depends on a value in memory.
- The checks of FAEST-EM: Memcheck over key generation, signing and verification with each of the
  six sets (`tests/ctgrind.rs`), probes of the assembly checker and targets of the timing screen
  for the Rijndael in the clear with 4, 6 and 8 columns, the inspection of freed and kept memory
  (`tests/wipe.rs`) and the depth of the stack (`examples/stack_depth.rs`) of a signature, a fuzz
  target of `faest::em::verify`, and benchmarks of signing and verifying.
- CI keeps cargo's times of each unit that each test job builds, as an artifact of the run.

### Changed

- The signing and the verification of FAEST, and of FAEST-EM, are compiled once, in the library,
  for each level and kind of leaves: the public functions, generic over the level, call functions
  that are not. A crate that signs no longer compiles them. Built as CI builds the tests, without
  incremental compilation, on four cores of an AMD EPYC, every test with FAEST-EM took 3,617 s of
  CPU, against 4,898 s with the signing compiled in each crate that signs (one round). Against
  0.3.2's tests it took 0.99 to 1.08 times the CPU and 1.10 to 1.25 times the wall time (three
  rounds): no test links before the library is built, which took 6 to 8 s in 0.3.2 and 494 to
  582 s now. On GitHub's runners a step of tests took 17 to 18 min rather than 12 to 13.5 on Linux, and
  62 to 69 min rather than 46 to 52 on Windows.
- CI runs the tests with each of their five sets of features (default, `constant-time`, without
  default features, `parallel`, and `parallel` with `constant-time`) as a job of its own, on each
  system and toolchain: the five in one job took over 6 hours, GitHub's limit for a job, on
  Windows with Rust 1.95.
- Hidden from the API, and free to change in any version: the vector commitment takes the kind of
  its leaves as a type (`bavc::Leaves`, `Hashed` and `Plain`, `commit_with`, `reconstruct_with`),
  `Level::Com` is kept in the process's buffers, and those of `[u8; 64]` are among the kept kinds
  (`release_buffers` frees them too).
- Dependencies: the lockfile has quadric-uov 0.2.4 and side-channel-toolkit 0.1.11, and CI's
  assembly checker is 0.1.11, but 0.1.10 on arm64 Linux. voleith still requires 0.2.2 and 0.1.8.
  Of what voleith calls, neither changed: quadric-uov changed its key generation, its signing and
  the expansion of compressed keys, and the toolkit its assembly checker and its masking. The
  checker of 0.1.3 to 0.1.10 missed a secret stored through a register that held an address on the
  stack, and with 0.1.11 voleith's probes are as expected on x86-64 (43 clean in the native build
  and 29 in the portable one, beside the 2 leaky twins that it must flag) and on macOS. On arm64
  Linux 0.1.11 fails the 3 probes of FAEST-EM's Rijndael, and in the portable build 2 of LeafHash
  too: it neither reads `mov xd, xzr` as a zero nor narrows a loop's counter that the code copies
  after comparing it. In the Rijndael's probes an S-box then stores a secret anywhere on the stack
  to it, and the address of the output spilled there turns secret. With both closed in a copy of
  0.1.11, the probes there are as expected in both builds (42 and 29 clean), as with 0.1.10, and
  the toolkit has the report. Against the lockfile before them, on an AMD EPYC in 12 alternated
  rounds, proofs and verifications take 0.99 to 1.01 times the time and their building blocks
  1.00 to 1.02 times, but the transposition of 8,640 columns and a loop of 1,024 products 1.05
  times, which with every function aligned to 64 bytes take 0.99 and 1.00 times (all of them 0.99
  to 1.01): the placement of their code. A first run of 6 rounds, on a core 80 % idle while other
  programs loaded the machine to 221, gave 0.98 to 1.09.

## [0.3.2] - 2026-12-12

FAEST v3 signatures, the NIST round 3 submission, at its six parameter sets, added to the API of
0.3.1 without a change. Their keys and signatures are those of the submission's known answers byte
for byte (`tests/faest.rs`): all 600 signatures were reproduced on an Apple M4 and on an AMD EPYC.
On the M4 FAEST-128f signs in 0.613 ms and verifies in 0.335 ms, and FAEST-256s in 16.2 and
13.4 ms (`docs/performance.md`). voleith's proofs are those of 0.3.1 byte for byte
(`tests/pinned_proofs.rs`), and they and their building blocks take 0.96 to 1.03 times the time of
0.3.1 on the M4 and 0.96 to 1.01 times on the EPYC: in one run of 12 rounds on the M4 the
transposition of 37,376 columns took 1.07 times, and 0.99 times in a run of 24 rounds of its own.

### Added

- `faest`: `keygen`, `sign`, `sign_with_randomness` and `verify` for `ParameterSet::<L>::SMALL` and
  `FAST` at each level, FAEST-128s to FAEST-256f, with `SecretKey<L>` and `PublicKey<L>` in FAEST's
  encodings, `x ‖ k` and `x ‖ y`. It follows FAEST v3 where it differs from the version 2 blocks of
  voleith's proofs: one key of LeafHash for every leaf, the masks committed through the Chinese
  remainder theorem with the tables of the reference implementation, which a test checks against
  the identity of Appendix B.6 of the specification, the VOLE check of four outputs, the hash H5,
  and the QuickSilver proof of degree 7 over the AES gadget. With the feature `parallel`, a
  signature or a verification runs as one task of the pool, as a proof does. The keys of all 100
  counts of the submission's known answers at each level, and the signatures of its first 4 counts
  of each set (all 100 with `VOLEITH_FAEST_KAT=all`), are reproduced and the signatures verify
  (`tests/data/faest-v3`). See `docs/faest.md`.
- `gadgets::aes`: AES-128, AES-192 and AES-256 over one or two blocks as FAEST v3's one-way
  function: `Layout`, the AES in the clear (`owf`), the witness (`write_witness`) and the
  constraints of degree 7 (`constrain_owf`), for voleith's own statements too. The AES in the clear
  has no tables and no bound that depends on a value in memory.
- `Error::KeyLength` and `Error::InvalidKey`.
- The checks of FAEST: Memcheck over key generation, signing and verification with each of the six
  sets (`tests/ctgrind.rs`), probes of the assembly checker for the AES in the clear and the
  kernels of the masks, three targets of the timing screen, the inspection of freed and kept memory
  (`tests/wipe.rs`) and the depth of the stack (`examples/stack_depth.rs`) of a signature, a fuzz
  target of `faest::verify`, and benchmarks of signing and verifying.
- `.github/workflows/release.yml`: a tag `vX.Y.Z` publishes that version to crates.io through
  crates.io's trusted publishing, with no token stored in the repository, once it has checked
  that the version in `Cargo.toml`, an entry of this changelog and a passing run of CI on a
  commit of `main` agree with the tag.

### Changed

- The vector commitment takes up to 33 instances, as FAEST-256f v3 has, and the profiles of FAEST
  v3 choose one key of LeafHash for every leaf. The profiles of voleith's proofs are unchanged.
- Hidden from the API, and free to change in any version: the VOLE expansion and its
  reconstruction are factored out of `vole::commit` and `vole::reconstruct`, for FAEST's
  commitment, whose corrections cover the witness's positions only, and `oracle::Oracle` has
  FAEST's `H5`.
- CI builds the timing screen with every function aligned to 64 bytes: on AMD EPYC processors the
  clean test of VOLEHash over GF(2²⁵⁶), whose code did not change, failed in every run once its
  code landed 16 bytes past a boundary of 64, and passed aligned (`docs/side-channels.md`).
- Dependencies: the lockfile has quadric-uov 0.2.3 and side-channel-toolkit 0.1.10, and CI's
  assembly checker is 0.1.10. voleith still requires 0.2.2 and 0.1.8. Of what voleith calls,
  quadric-uov now starts the rows of an expanded public key at a multiple of 128 bytes, with its
  outputs unchanged, and the toolkit's `wipe::Scratch::zeroed` is inlined into its caller.
  Against the lockfile before them, proofs and their building blocks take 0.99 to 1.02 times the
  time on an AMD EPYC (6 alternated rounds). A loop of 1,024 products took 1.05 times in that
  build and 1.00 times with every function aligned to 64 bytes: the placement of its code.

## [0.3.1] - 2026-12-11

The security levels λ = 192 and 256, with the parameters of FAEST-192s, FAEST-192f, FAEST-256s and
FAEST-256f, version 2, added to the API of 0.3.0 without a change: a statement written for 0.3.0
proves at every level as it is. Proofs at λ = 128 are those of 0.3.0 byte for byte
(`tests/pinned_proofs.rs`).

### Added

- `L192` and `L256`, with `Profile::<L192>::SMALL`, `Profile::<L192>::FAST` and those of `L256`.
  Their fields are `Gf192` and `Gf256`, GF(2¹⁹²) and GF(2²⁵⁶), whose products use PCLMULQDQ on
  x86-64 and PMULL on AArch64 where the processor has them, and a portable carry-less
  multiplication elsewhere, all of constant time. Their PRG is AES-192 and AES-256 (AES-NI,
  `AESE` and `AESMC`, the `aes` crate elsewhere), their oracles SHAKE256, and their `VOLEHash`,
  `ZKHash` and `LeafHash` those of FAEST v2 at those levels. faest-rs's test vectors at 192 and 256
  are reproduced byte for byte: the fields and the embedding of GF(2⁸), `LeafHash`, `VOLEHash` and
  `ZKHash`, the leaf commitments, the vector commitment and its opening, and the VOLE correlations.
- The gadgets at every level: the UOV equation with uov-III at λ = 192 and uov-V at 256, the
  parameter sets of matching strength, and SHAKE256.
- Pinned proofs at 192 and 256, 20 at each level. The portable products and the `aes` crate make
  the same proofs as the instructions.
- The checks of side channels and wiping at 192 and 256: Memcheck over whole proofs
  (`tests/ctgrind.rs`), the probes of the assembly checker for their kernels, 12 targets of the
  timing screen, the inspection of freed and kept memory (`tests/wipe.rs`) and the depth of the
  stack (`examples/stack_depth.rs`).
- `docs/specification.md` specifies the proofs at every level.

### Changed

- `Challenge::coefficients` reads its elements from the XOF of the level's oracles, λ/8 bytes each:
  SHAKE128 and 16 bytes at λ = 128 as before, SHAKE256 at 192 and 256.
- After a proof, and after each task of a proof with the feature `parallel`, the prover overwrites
  32 KiB of stack at 192 and 256, whose frames are deeper, and 16 KiB at 128 as before.
- `release_buffers` also frees the vectors of values of the evaluators of 192 and 256.
- Hidden from the API, and free to change in any version: the level's internals (`Level::Seed`,
  `LeafCom`, `Com`, `LeafBits`, `Xof`, `Expansion`, `VoleHasher`, `transpose`, `grind` and the
  like, in place of `Level::prove`, `verify`, `coefficients` and `challenge_bytes`), the hidden
  methods of `Field`, `field::Products` and `PlainProducts` over any field, `L4` over any field,
  `uhash::ZkHasher` over any field and `uhash::wide`, `vole::commit_in_pool`,
  `vole::transpose_group_wide`, and `prg::stream_192` and `prg::stream_256`.
- The timing screen (`examples/timing_screen.rs`) repeats a test that flags in a new process of
  itself rather than in the same one. On AMD EPYC processors a test can flag in one process and in
  every repeat within it, and pass in the next, also for a plain load or store of 64 bytes
  (`docs/side-channels.md`). CI's screen failed in this way on 2026-12-11 on an AMD EPYC 9V74, in
  the eight nodes of AES-192, which passed 12 runs after it on GitHub's runners and an AMD EPYC.
- Dependencies: the lockfile has `keccak` 0.2.3, whose permutation of one state runs with AVX2 or
  AVX-512VL on x86-64 where the processor has them. voleith still requires 0.2. Against 0.2.2,
  under the same code and in 6 rounds alternated, proofs and verifications take 0.957 to 1.003
  times the time on an AMD EPYC (Zen 3), the verification of UOV up to 4 % less, and 0.979 to 1.011
  times on an Apple M4, within the spread of its runs.

### Performance

At λ = 128, against 0.3.0 in 12 rounds alternated on the same machines (`docs/performance.md`):
proofs and verifications take 0.997 to 1.013 times the time on an AMD EPYC (Zen 3), most of them
0.5 % to 1 % more, and 0.988 to 1.016 times on an Apple M4. At 192 and 256, on the M4, the SHAKE256
preimage of degree 16 proves in 16.4 / 6.5 ms and 29.3 / 12.6 ms (small / fast), against
5.6 / 2.7 ms at 128 in the same runs. The products of GF(2¹⁹²) and GF(2²⁵⁶) run in passes compiled
with the instructions, as those of GF(2¹²⁸), but one at a time, without its batched kernels: the
EPYC takes 2.1 to 2.8 times the M4's time at 192 and 256, against 1.8 to 2.3 times at 128.

## [0.3.0] - 2026-12-10

Proofs are those of 0.2.2 and the versions before it byte for byte, pinned by
`tests/pinned_proofs.rs`. The API changes so that a later version can add the security levels
λ = 192 and 256 without changing it again.

### Changed (breaking)

- The security level is a type: `Level`, sealed, with `L128` (λ = 128) its one implementation.
  `Profile<L>` (`Profile::<L128>::SMALL` and `Profile::<L128>::FAST`, the parameters of FAEST-128s
  and FAEST-128f as before) and `Shape<L>` take it, and so do `prove` and `verify`, through the
  profile.
- `Statement` is written once for every level: `prepare` and `constraints` take the level as a type
  parameter, the prepared values are `type Prepared<L: Level>`, `prepare` receives a `Challenge<L>`
  instead of the 56 bytes of `chall2`, and `constraints` takes an evaluator over the level's field,
  `E: Eval<F = L::Field>`. A statement proves at every level that voleith has, those of later
  versions too. `Challenge::coefficients` replaces `cs::challenge_coefficients` and gives the same
  elements, and `Challenge::as_bytes` the bytes.
- `Statement` requires `Sync`, and its prepared values `Send` and `Sync`, so that with the feature
  `parallel` `prove` runs the passes over the constraints as tasks, as `prove_parallel` did in
  0.2.2, and the statement's own work, the plain check and `prepare`, runs as a task beside the
  proof's own rather than on the calling thread. `prove_parallel` goes.
- The vectors of values that `Eval::take_vals` gives and `Eval::give_vals` takes back, and those
  that the gadgets return (`shake256_input`, `constrain_permutation`), are `Vals` instead of
  `Vec`: a vector that wipes the allocation it moves out of when it grows and its whole
  allocation when it is dropped, with the feature `zeroize`, and derefs to a slice. A vector that
  a statement drops rather than gives back no longer goes back to the allocator with the prover's
  values in it.
- `Field`, sealed: what a statement's code needs of the field of a level, `ZERO`, `ONE`,
  `from_bit`, `embed` (of GF(2⁸)), `square`, `inv` and the operations. `Gf128` implements it.
  `Eval` has the field as `type F`, which its constants and `scale` take. `Eval` and `Lanes` are
  sealed, and the methods of `Lanes` hidden.
- `Error` is `#[non_exhaustive]`.
- Hidden from the API, for the tests, the benchmarks and the side-channel probes, and free to
  change in any version: the modules `bavc`, `vole`, `uhash`, `oracle` and `prg`, the evaluators
  `CheckEval`, `ProverEval` and `VerifierEval`, `L4`, the field's kernels, `Gf64`, `ALPHA` and
  `field::portable`, and the profile's internals (`depth`, `leaves`, `decode_challenge` and the
  like). `profile::LAMBDA` and `LAMBDA_BYTES` go, for `L128::LAMBDA`.

### Added

- `backends()`: the code that the build runs on the processor, the products, Keccak and AES, in
  place of `field::backend`, `oracle::backend` and `prg::backend`.
- `release_buffers()`: frees the buffers that proofs and verifications keep for the next ones
  (below), wiped.
- `Vals`, the vector of values above.
- `docs/specification.md`: the proof system and the bytes of a proof at λ = 128, and each place
  where they differ from FAEST version 2. A prover and a verifier written from it alone, in
  Python, reproduced 5 of the pinned proofs byte for byte (products of degrees 2, 3 and 5 and
  bytes under the fast profile, products of degree 2 under the small one).
- `tests/wipe.rs` checks whole proofs of every statement of the tests under both profiles, on
  every thread, and the buffers kept after them: a proof frees nothing with data in it, and keeps
  nothing with data in it but two buffers of public values, the leaf commitments and the
  statement's encoding, which the test recognizes by their kinds and lengths.

### Fixed

- `gadgets::uov::combine` refuses, by a panic, a key over GF(16): uov-Is, the parameter set that
  quadric-uov 0.2.2 adds. The gadget embeds the elements of GF(2⁸), whose arithmetic on the bytes
  below 16 is not that of GF(16), so that with such a key it constrained another equation than the
  key's: an honest signature failed the plain check, and the statement was not the one its key
  stated. quadric-uov 0.2.2 is the minimum. uov-Ip, uov-III and uov-V are as before.

### Changed

- A proof and a verification keep their large buffers for the next ones rather than free them:
  the node keys, the seeds and the commitments of the leaves, the rows of the VOLE, the partial
  sums of the leaves and the `u_i`, the columns of the tags, the marks of the tree, the vectors of
  values of the evaluators, the tables of the UOV gadget's `combine` and the statement's encoding
  go back to buffers that the process keeps, at most 32 of each kind, so that the next proof takes
  them back zeroed rather than ask the allocator for them. Those of secrets are wiped as they go
  back, eight bytes at a time rather than one as `zeroize` wiped the node keys and the rows before,
  and what leaves them for the allocator is wiped first. After a proof and a verification of the
  statements of the benchmarks the process keeps 1.4 to 3.9 MB, 2.6 to 6.3 MB with the feature
  `parallel`, and `release_buffers` frees them. On glibc, whose allocator gives the top of its heap
  back to the system after a proof, the next proof no longer faults its megabytes in again
  (below).
- A proof wipes the buffers of public values that it frees, as it wipes its secrets, but the leaf
  commitments of the vector commitment and the statement's encoding, which can take a megabyte or
  so each. Among them: the keys of LeafHash, the corrections `c`, the opening, the marks of its
  tree, the decoded challenges of grinding, which it now decodes into one buffer, the masked
  coefficients, the basis polynomials of the interpolation, which it now builds in one buffer, and
  the tables of the UOV gadget's `combine`.
- With the feature `parallel`, a proof and a verification run as one task of the pool while the
  calling thread waits, so that each of their parts enters the pool from a thread of the pool
  rather than wake one from outside, and their tasks are rayon's jobs on the stack (`rayon::join`)
  rather than a scope's jobs on the heap: a proof allocates nothing for its tasks. In 0.2.2 the
  calling thread worked beside the pool, the statement's work on it, so that a pool of one thread
  ran two.
- The plain check and the verifier's passes reuse their vectors of values from a pool, as the
  prover's passes do. The plain check wiped each vector as it came back, and its pool wipes them
  once when it ends. The verifier's values are public, and its pool wipes nothing.
- A proof uses at most 10,152 bytes of stack on x86-64 Linux (0.2.2: 9,576), 8,776 on AArch64 Linux
  and 8,328 on AArch64 macOS (0.2.2: 8,064), in CI (`examples/stack_depth.rs`), within the 16 KiB
  that `prove` overwrites after it.
- Time, against 0.2.2 in the same runs, one thread (`docs/performance.md`): on an Apple M4, proofs
  take 0.97 to 1.02 times the time, verifications 0.93 to 1.01 (24 runs), and the statements with
  their own products 0.90 to 0.94 (16 runs). On an AMD EPYC (Zen 3) with glibc's allocator as it
  comes, proofs take 0.98 to 1.02 times the time, verifications 0.97 to 1.01, and the statements
  with their own products 0.84 to 1.00. Without the kept buffers, in the same runs, proofs under the
  small profile took 1.09 to 1.13 times the time of 0.2.2 and the products of degree 16 1.14 and
  1.19: glibc gave the top of its heap back after a proof, and the next faulted its megabytes in
  again, which small blocks of 0.2.2's interpolation happened to prevent.
- On glibc, a statement whose own code allocates 128 KiB or more at each call takes longer than
  with 0.2.2: 0.2.2 freed megabytes after each proof, which raised glibc's threshold for mapping a
  block on its own, so that such blocks came from the heap, and now nothing does. The UOV
  statement of the benchmarks, written to encode its key afresh at each call (278 KB), proves in
  1.02 / 1.06 times the time of 0.2.2 and verifies in 1.04 / 1.12 on the EPYC, and written to keep
  the key's bytes, as the tests' statement does, in 1.00 / 1.02 and 1.00 / 1.01.
- With the feature `parallel` on the M4, against 0.2.2's `prove_parallel`: proofs take 0.87 to 0.99
  times the time with 4 threads and verifications 0.85 to 0.97, and up to 1.11 with 1 thread, where
  0.2.2's calling thread worked beside a pool of one.

## [0.2.2] - 2026-12-09

Proofs are those of 0.2.1 and the versions before it byte for byte, with or without the new
feature, pinned by `tests/pinned_proofs.rs`. The API of 0.2.1 holds, with additions.

### Added

- The feature `parallel`: proofs and verifications on rayon's threads. `prove` and `verify` run the
  parts of a proof that do not touch the statement as tasks, beside the statement's own work on the
  calling thread: the levels of the GGM tree, the leaves of each instance with their LeafHash and
  H1 of each group of instances, `ConvertToVOLE` of each instance, the VOLE check in tasks of 16
  rows, and the transposition in tasks of 2,048 positions. The witness check runs beside the VOLE
  commitment, and the statement's preparation beside the transposition. `Statement` asks for no
  `Sync`, so no signature changes, and `prove_parallel` runs the passes of the constraints as tasks
  too, for a statement that threads can share (`Statement + Sync` with `Sync` prepared values).
  Each task runs in a frame of its own below one that overwrites 16 KiB of the stack it used when
  it is done, as `prove` does after a proof, and writes its results in place, so that no secret
  passes through rayon's own frames. The verifier's tasks, on public data, do not overwrite their
  stack. With `constant-time` the tasks run on side-channel-toolkit's pool, whose threads keep DIT
  set, otherwise in the pool of the caller. With 4 threads, `prove_parallel` proves the SHAKE256
  preimage of degree 16 under the fast profile in 0.92 ms on an Apple M4 and 2.15 ms on an AMD EPYC,
  against 2.68 and 6.26 ms with one thread. Verification with 4 threads takes 0.33 to 0.52 times
  the time of one thread under the small profile on both machines, and 0.43 to 0.89 times under
  the fast one (docs/performance.md).
- CI runs the tests, clippy and Memcheck's constant-time check with the feature, the last on
  x86-64 Linux with `prove_parallel` as well. `tests/wipe.rs` inspects the blocks that rayon's
  threads free when the feature is on.

### Changed

- `prove` draws its 32 random bytes before anything else, so a refused witness draws them too.
  With the feature `parallel` the commitment needs them while the witness is checked.
- `bavc::reconstruct` returns `None` when it is given other than one hidden commitment and one
  index per instance, which a proof's encoding always gives.
- `VOLEHash` multiplies two blocks per instruction with VPCLMULQDQ on x86-64 where the processor
  has it and AVX2, in batches of eight blocks as before. On an AMD EPYC (Zen 3) PCLMULQDQ and
  VPCLMULQDQ both take one instruction every two cycles and four cycles of latency (measured on its
  core), and the products, about seven instructions per block with PCLMULQDQ, bound the hash at
  some 16 cycles per block. The 129 rows of a VOLE check hash 1.93 times as fast there with rows
  of 4,674 bytes (197.2 against 102.4 µs) and 1.71 times with rows of 1,098 bytes (50.5 against
  29.5 µs), in 24 alternated runs. Its first and last batches come from copies and the others are
  read in place, with no index checked at run time: the assembly checker reads its probe without a
  panic's path.
- With one thread on the EPYC, against 0.2.1 in the same runs: proofs under the small profile take
  0.90 to 0.91 times the time (the BAVC commitment of that profile 0.66 times, 2.10 against
  3.17 ms), and the statements with their own products prove and verify in 0.84 to 0.96 times the
  time, also with every function aligned to 64 bytes. Other proofs and verifications are within
  3 %. The parts that the feature `parallel` splits into tasks write their results in place now,
  but which change gives these gains is not identified. On the Apple M4, proofs are within 1 % of
  0.2.1 and verifications take 1.01 to 1.03 times the time, 1.00 to 1.02 with every function
  aligned (12 runs, the M4 in use).

## [0.2.1] - 2026-12-08

Proofs are those of 0.2.0 and the versions before it byte for byte, pinned by
`tests/pinned_proofs.rs`, and the same random bytes give the same proof. The API of 0.2.0 holds,
with additions.

### Changed

- `VOLEHash` absorbs eight blocks of a row at a time in both of its hashes, the one in GF(2¹²⁸)
  over the blocks and the one in GF(2⁶⁴) over their words: each batch accumulates its products
  unreduced and reduces once, with the powers of the keys made once per hash function
  (`uhash::VoleHasher`). One block at a time, as before, the latency of the products bound it. The
  129 rows of a proof's VOLE check hash 7.8 to 8.3 times as fast on an Apple M4 and 2.3 to 2.5
  times on an AMD EPYC (Zen 3), for rows of 1,098 and of 4,674 bytes.
- The transposition of the rows of `V` and `Q` into one field element per bit position
  (`vole::transpose`) works on groups of 256 positions: four blocks of 64 × 64 bits, each
  transposed by six rounds of exchanges between rows (Eklundh's method), the four side by side in
  vector registers, with AVX2 on x86-64 where the processor has it. It gathered each position's
  bits through transposes of 8 × 8 bits before. On the EPYC it runs 11.9 to 13.6 times as fast
  (37,376 positions in 0.16 against 1.96 ms), on the M4 6.5 to 6.7 times (12 alternated runs
  each).
- SHAKE128 hashes several inputs in step where the processor allows it: four states in the
  registers of AVX2 on x86-64, two with the SHA3 instructions of AArch64 (`keccak`'s own
  permutation of two states), one at a time elsewhere. H1 hashes the leaf commitments of up to four
  instances with the same number of leaves at once, in the commitment and in its reconstruction, as
  soon as their leaves are committed, and the prover grinds `chall3` over as many counters at once,
  tried in order, so that it finds the counter that it found one at a time. H1 of a small
  commitment runs 3.1 times as fast on the EPYC (0.93 against 2.91 ms) and 1.8 times on the M4, the
  vector commitment of the small profile (`bavc::commit`) 1.57 and 1.36 times, and the grinding,
  in traces of the phases of a proof, 2.9 to 3.1 times and 1.7 to 2.0 times.
- The grinding checks whether an opening keeps within `T_open` nodes in a buffer that it marks and
  clears, allocated once per proof, where it allocated one of 2L − 1 flags for each challenge whose
  last bits are zero. Under the small profile only 2.3 % of those open within `T_open` (simulated
  over 200,000 uniform challenges), so that a proof tries about 5,500 counters on average, 43 of
  them with their last bits zero.
- The expansion of the leaves of an instance (`ConvertToVOLE`) runs in a function of its own, not
  inlined into the commitment, so that its frame (3.5 KiB on x86-64) lies beside the hashing of the
  leaf commitments rather than above it. A proof uses at most 8,920 bytes of stack on x86-64 Linux
  (rustc 1.100.0) and 8,432 on AArch64 macOS (rustc 1.100.1), against 9,640 and 8,888 with 0.2.0,
  inside the 16 KiB that `prove` overwrites, 1.8 times as much, and leaves nothing there
  (`examples/stack_depth.rs`).
- Time: on an AMD EPYC (Milan, Zen 3), one core of a shared virtual machine under load (load average
  about 105), the median of 24 runs of the same harness built against 0.2.0 and this version, in
  alternated order, each run with an environment of another size (rustc 1.100.0): proving a
  SHAKE256 preimage or a UOV signature on a secret message takes 8 % to 30 % less time and
  verifying 17 % to 35 % less, and 7 % to 30 % and 18 % to 38 % less in a build with
  `-C target-cpu=native` (12 runs). On an Apple M4 (rustc 1.100.1, the same method), in its own
  build, proving takes 7 % to 26 % less and verifying 10 % to 30 % less, and built as for Linux
  AArch64 (12 runs) 7 % to 26 % and 11 % to 30 % less. Statements that multiply bits and bytes in
  their own code, whose witnesses are larger (the fast profile, 16 runs), prove in 22 % and 30 %
  less time on the EPYC and 19 % and 25 % less on the M4, and verify in 35 % and 32 % less and 26 %
  less. The passes of the constraints and the other building blocks are unchanged within 3 %, but
  for the loop of 1,024 independent products in the harness on the M4, 4 % slower, whose code did
  not change. These runs predate the last change of the transposition, which takes up to 2 % more
  off proving and verifying on the EPYC (24 alternated runs).
- The binaries grow a little: a harness of three statements is 2.5 % larger on the M4 than with
  0.2.0 (975 against 952 kB).
- `--cfg voleith_portable` also turns off AVX2 on x86-64 for the transposition and SHAKE128.
- Dependencies: `keccak` 0.2, the crate whose permutation `shake` runs, is a dependency with its
  feature `parallel` rather than a dependency of the tests only. It adds `hybrid-array`, which
  `digest` brings already, so the build gains no crate.
- side-channel-toolkit 0.1.8 at least, from 0.1.7. Nothing that voleith calls changed in it, and
  proofs take the same time within 1 % (the EPYC, 24 alternated runs). CI runs its assembly
  checker 0.1.8 rather than 0.1.5. That version follows a call through the global offset table of
  a shared library into the library's own functions, keeps a public word that AArch64's `stp`
  stores next to a secret one public, and no longer takes the test of a public low byte of an
  x86-64 register for a branch on a secret. The probes pass as before.

### Added

- `oracle::backend`: the permutation that hashes several inputs at once on this processor,
  `"avx2"`, `"sha3"` or `"keccak"`. The check under Memcheck and the timing screen print it.
- Hidden from the documentation, not part of the API: `oracle::hash_many` and `oracle::f1600_x4`
  (several calls of an oracle at once, and Keccak-f\[1600\] on four states), and
  `vole::transpose_group`, for the assembly checker, the timing screen and the benchmarks.
- The assembly checker reads the transposition of a group (`voleith_probe_transpose`) and, on
  x86-64, Keccak-f\[1600\] on four states with AVX2 (`voleith_probe_keccak_x4`). The timing screen
  times both on secrets, the transposition of 128 rows and H1 of four inputs in step: 34 tests.
- Tests of SHAKE128 of one to nine inputs at once against RustCrypto's, for every length up to 400
  bytes and longer, of the grinding trying its counters in order, with prefixes that end at every
  place of a block, and of the four states of AVX2 against `keccak`'s permutation. Tests of the
  transposition from several starts, on rows shorter than a group and longer, and with AVX2
  against without, and of `VOLEHash` on rows of up to three batches, full or not.

## [0.2.0] - 2026-12-07

Proofs are those of 0.1.3 and the versions before it byte for byte, pinned by
`tests/pinned_proofs.rs`, and the same random bytes give the same proof. The API changes where it
meets quadric-uov and `rand_core`, to follow quadric-uov 0.2.0, with hidden additions besides.

### Changed (breaking)

- quadric-uov 0.2.0: `gadgets::uov::combine` takes its `PublicKey`, so the keys of a UOV
  statement come from that version. Its key generation and signing take a `CryptoRng` of
  `rand_core` 0.10, its `Params::ALL` is a slice, and its `Error` is `#[non_exhaustive]`. voleith
  turns on its feature `std`, which detects AVX2, SSSE3, AES-NI and VAES on x86-64 and the AES
  instructions on AArch64 at run time, as voleith itself does.
- `prove` takes a `CryptoRng` of `rand_core` 0.10, the version of `rand` 0.10 and of quadric-uov
  0.2.0, instead of `RngCore + CryptoRng` of `rand_core` 0.6 (`rand` 0.8), so that a caller needs
  one version of the crate. `rand::rng()` fits as it is, and the operating system's generator goes
  in wrapped, `rand_core::UnwrapErr(rand::rngs::SysRng)`, which panics if it fails, as `OsRng` of
  `rand_core` 0.6 did. voleith re-exports the crate as `voleith::rand_core`. A proof still makes
  one request of 32 bytes.

### Changed

- The constraint passes of `prove` and `verify` evaluate the loops of voleith's gadgets
  dehomogenized. At a point x ≠ 0, the homogeneous value of degree e of a constraint is xᵉ times
  its value at yᵢ = wᵢ + vᵢ·x⁻¹, so a sum of values of different degrees, a NOT and a lift need no
  product: Keccak's χ makes one product per bit instead of two, χ⁻¹ two instead of four, and a
  constraint none instead of one. Reading a committed bit costs a product in that form, which the
  homogeneous form reads for free, so a statement's own code stays homogeneous, where a chain of
  products of the bits that it reads is cheaper. A gadget converts the values that it receives,
  the values that it returns keep their form, flagged in their degree, and an operation that meets
  both forms converts one operand with one product at most. The hash of the constraints is
  multiplied by x⁻ᵈ when a gadget starts and by xᵈ when it ends. The plain check finds whether a
  statement runs a gadget, and the prover's passes of a statement without gadgets skip the tests
  of the flag, which cost them 5 % on an AMD EPYC. The prover's points are 1, …, d instead of
  0, …, d − 1, which gives the same polynomial, with the inverses of the points from one inversion
  per proof. The verifier falls back to the homogeneous evaluation where Δ = 0. The public
  evaluators `ProverEval`, `VerifierEval` and `CheckEval` give what they gave, and `CheckEval` no
  longer multiplies by one when it lifts a value.
- A committed byte (`Eval::byte`) in the passes of `prove` and `verify`: its witness bits are
  summed from masks, without a product, and its eight tags or keys combined with products of
  single elements, two calls of four. The prover's value of a byte at its four points takes 8
  products instead of 28 in a statement's code and 12 instead of 28 in the UOV equation, and the
  plain check makes none instead of 7.
- The products of the passes come from a backend chosen once per proof, without a detection per
  product where the instructions are detected at run time (x86-64, and AArch64 but on Apple's
  targets). Each pass runs inside a function compiled with that backend's instructions, and so do
  the SHAKE256 permutation and the UOV equation (`Eval::run_kernel`, hidden), whose products
  inline. A statement's own code reaches each product through one call, as before, without the
  detection, unless its `constraints` is `#[inline(always)]`: it is then compiled into the pass,
  with its products inline. On an AMD EPYC that makes products of degree 16 prove 1.11 times as
  fast, and products in GF(2⁸) 1.07 times.
- The permutation's layers write by index into vectors that it takes once and reuses round after
  round. Pushing each value cost the prover's pass 20 % on an Apple M4, and loops through iterator
  adapters and closures kept their products as calls under the kernel on x86-64 (14 % of the
  prover's pass on an AMD EPYC).
- The timing screen times the passes and the plain check that `prove` runs (the hidden
  `proof::prover_hashes` and `proof::plain_check`) instead of the public evaluators, the criterion
  benchmarks `keccak/*` likewise, and the assembly checker reads the new terms of a committed bit
  and of a committed byte (`voleith_probe_bit_term`, `voleith_probe_byte_term`,
  `voleith_probe_byte_term_one`), which the timing screen times too.
- Time: on an AMD EPYC (Milan, Zen 3), one core of a shared virtual machine under load (load average
  about 76), the median of 24 runs of the same harness built against 0.1.3 and this version, before
  its move to quadric-uov 0.2.0 and `rand_core` 0.10, which change no code that a proof runs, in
  alternated order, each run with an environment of another size (rustc 1.100.0): proving a SHAKE256
  preimage or a UOV signature on a secret message takes 7 % to 55 % less time (degree 16: 33 % under
  the small profile, 51 % to 55 % under the fast one), verifying 3 % to 21 % less. The prover's
  passes at its 16 points run 2.70 times as fast, the verifier's pass 2.03 times and the plain check
  2.38 to 2.44 times. On an Apple M4 (rustc 1.100.1, the same method), in its own build, where the
  products inlined already, proving takes 2 % to 17 % less time and verifying 0 % to 3 % less, the
  passes 1.21 to 1.83 times as fast. Built as for Linux AArch64, where the instructions are detected
  at run time, proving takes 4 % to 38 % less and verifying 0 % to 14 % less, the passes 1.84 to
  2.48 times as fast. Statements that multiply bits and bytes in their own code, outside the gadgets
  (the fast profile, 16 runs in the same way): products of degree 16 prove as fast as with 0.1.3
  within 1 % on both machines (5.79 against 5.75 ms on the EPYC, 2.24 against 2.23 ms on the M4, 2 %
  faster as for Linux AArch64), and products in GF(2⁸) 4 % to 13 % faster, verification of both
  within 2 %. The other building blocks are unchanged within 2 %.
- A proof uses at most 9,640 bytes of stack on x86-64 Linux (rustc 1.100.0) and 8,888 on AArch64
  macOS (rustc 1.100.1), against 8,936 and 8,216 with 0.1.3, inside the 16 KiB that `prove`
  overwrites, and leaves nothing there (`examples/stack_depth.rs`).
- The binaries grow: a harness of three statements is 18 % larger on the M4 than with 0.1.3 (968
  against 823 kB, before the move to quadric-uov 0.2.0), since the prover's passes of a
  statement's code are compiled for both of its evaluators.
- Dependencies besides: side-channel-toolkit 0.1.7 at least instead of 0.1.5. `prove` relies on
  its `wipe::wipe_stack_after` being inlined, so that the 16 KiB that it overwrites start right
  below its frame, and on the assembly back ends of its `ct` on 32-bit Arm and RISC-V (0.1.6). In
  the lockfile, block-buffer 0.12.2, and for the benchmarks `rand` 0.10 and serde_json 1.0.157
  (RUSTSEC-2026-0649, which does not reach the library). The minimum Rust version stays 1.95.

### Added

- `voleith::rand_core`, the re-export of `rand_core` 0.10, whose `CryptoRng` `prove` takes.
- Hidden from the documentation, not part of the API: `cs::Kernel`, `cs::KernelOutput`,
  `Eval::run_kernel`, `Eval::kernel_input` and `Eval::lifted_constant`, for the gadgets,
  `cs::byte_term`, for the assembly checker and the timing screen, and `proof::plain_check`,
  `proof::runs_kernels`, `proof::prover_hashes` and `proof::verifier_hash`, for the tests of
  wiping, the timing screen and benchmarks.
- A test that the evaluators of `prove` and `verify` agree with the public ones: on a small system,
  on the SHAKE256 permutation of degree 16, and on a statement that mixes the values of a kernel
  with its own in every combination of form, degree and order, for both of the prover's
  evaluators, at four points, at one, at Δ and in the plain check, with the portable products and
  with this processor's. A test that the plain check finds whether a statement runs a gadget.
  `tests/wipe.rs` watches the plain check and the passes of `prove` too.
- The criterion benchmarks `own-products/*`: the passes of `tests/common`'s `Products` of degree
  16 and `ByteProducts`, statements with their own products.

### Fixed

- In a build with the instructions compiled in on x86-64 (`-C target-cpu=native` on a processor
  with VPCLMULQDQ), the prover's four points ran as four single products instead of VPCLMULQDQ's
  kernel, since 0.1.3: on an AMD EPYC its passes took 1.23 times as long as in the default build.
  They use the kernel now, and such a build proves 2 % to 12 % and verifies 8 % to 14 % faster
  than the default one.

## [0.1.3] - 2026-12-06

Proofs are those of 0.1.2, 0.1.1 and 0.1.0 byte for byte, pinned by `tests/pinned_proofs.rs` and
by the vectors of faest-rs, and the API of 0.1.2 holds, with additions.

### Changed

- `SECURITY.md`, the policy for reporting vulnerabilities since 0.1.0, is in the package and the
  README links it. Its examples now include a proof that verifies for another statement,
  context or profile than its own.
- Where the instructions of the products in GF(2^128) are detected at run time (x86-64, and AArch64
  but on Apple's targets), voleith's own loops of products run inside one call each, compiled with
  the instructions, where each product was a call of its own: the prover's four points per
  operation (`cs::L4`), with VPCLMULQDQ two at a time where the processor has it and AVX2, a batch
  of eight inputs of `ZKHash`, whose sums of products are now reduced once, a row of `VOLEHash`,
  and `LeafHash` of all the leaves of an instance, which the vector commitment and its
  reconstruction now hash in one call per instance, where each of a leaf's three products was a
  call. `LeafHash` of a single leaf (`uhash::leaf_hash`, which `bavc::leaf_commit` uses) is one
  call too. The products of a statement's own code, compiled without the instructions, still go
  one call each. The kernels are written once over the carry-less multiplication of an
  instruction set (`field`) and compiled for each, and the functions that run the instructions
  take a token that only their detection makes, so that calling them is safe.
- On x86-64 the products inside those calls keep their operands in vector registers. A single
  product, which code compiled without the instructions calls, still moves each half through the
  general registers around each PCLMULQDQ, as before: kept in vector registers it made the plain
  check of the witness 5 % to 6 % slower than with 0.1.2 on an AMD EPYC (1.24 against 1.17 ms,
  nine alternated runs) and gained only in a chain of dependent products.
- Where the target has the instructions (every Apple target), the prover's four points stay four
  products that inline: the call of one function for the four ran slower there (the prover's pass
  on the M4, 630 against 590 µs).
- `field::backend` names `"vpclmulqdq"` where the four points run on it.
- The timing screen needs side-channel-toolkit 0.1.7 (the dev-dependency's minimum). Before it,
  the product in GF(2^128) flagged on Apple silicon with DIT set, its control too, the same input
  in both classes: on an Apple M4 the control failed in 8 of 10 processes, and on GitHub's macOS
  runner the product flagged in most runs since 0.1.1. The cause was in side-channel-toolkit 0.1.5
  and 0.1.6, whose preparation of the inputs swapped the input of the class to the front of a
  pair, which for one class moved it onto itself. voleith found it, and 0.1.7 reads the input from
  its place. With 0.1.7 the screen passed three runs on the M4, two with DIT set, and five runs in
  a row on the macOS runner, one after a repeat of the product's clean test (|t| 12.77, then 2.05),
  so that job fails the run again (`docs/side-channels.md`). The library's minimum of
  side-channel-toolkit stays 0.1.5.
- Time: on an AMD EPYC (Milan, Zen 3), one core of a shared virtual machine under load, the median
  of 24 runs of the same harness built against both versions in alternated order, each pair of
  runs with an environment of another size so that no one placement of the stack decides (rustc
  1.100.0): proving takes 5 % to 25 % less time than with 0.1.2, the most for the constraints of
  degree 16 (18 % to 25 %), and verifying 2 % to 6 % less: the verifier's products come from the
  statement's code, one call each. The prover's pass at four points is 1.40 times as fast,
  `ZKHash` 1.98 times, a row of `VOLEHash` 1.17 times, `LeafHash` of a small commitment's 22,528
  leaves 4.8 times (263 µs in 11 calls against 1.25 ms in a call per leaf) and of a single leaf
  2.0 times, and the vector commitment takes 16 % to 19 % less time. The plain check of the
  witness and a loop of independent single products take the time they took with 0.1.2. On an
  Apple M4, 24 runs in the same way: built as for Linux AArch64 (`-C target-feature=-aes`, PMULL
  detected at run time), proving takes 5 % to 26 % less time, verifying 3 % to 7 % less, and the
  prover's pass is 1.42 times as fast. In the M4's own build, where PMULL is compiled in, proving
  takes between 1 % more and 2 % less time, verifying within 1 % of its time with 0.1.2, `ZKHash`
  is 1.22 times as fast, and the plain check is unchanged.
- A proof of the statements of the tests uses at most 8,936 bytes of stack on x86-64 Linux and
  8,216 on AArch64 macOS (9,400 and 7,960 with 0.1.2).

### Added

- `docs/`: how voleith works (`design.md`), what is tested (`testing.md`), side channels and
  wiping (`side-channels.md`) and performance (`performance.md`), in the package too. The README
  is shorter, with a usage example that runs, the size of proofs, and the time of proofs on an
  Apple M4. The crate's documentation opens with a shorter overview and has the same example,
  as a test.
- Fuzzing of `verify` (`fuzz/`, cargo-fuzz): arbitrary bytes cut or padded to a proof's length, and
  valid proofs with changes that the fuzzer chooses, must be refused without a panic, the unchanged
  proofs accepted. CI runs each target for a minute. And `tests/proofs.rs` flips every bit of a
  proof of a small statement under both profiles, each to be refused (ignored by default, run by
  CI): none of the proof is left unbound.
- `uhash::leaf_hashes`, hidden from the documentation: `LeafHash` of the leaves of an instance in
  one call, public for side-channel-toolkit's assembly checker, whose probes read it with a number
  of leaves known at run time, and a target of the timing screen for it.
- `field::mul4_batched` and `field::zk_absorb`, hidden from the documentation: the four products in
  one call and the absorption of `ZKHash`, public for side-channel-toolkit's assembly checker,
  whose probes now read them (`examples/asmcheck_probes.rs`), VPCLMULQDQ among the instructions
  that CI enables for it on x86-64.
- Unit tests of the kernels of every instruction set that the processor has against the portable
  ones, and a target of the timing screen for the four products in one call.

## [0.1.2] - 2026-12-05

Proofs are those of 0.1.1 and 0.1.0 byte for byte, pinned by `tests/pinned_proofs.rs` and by the
vectors of faest-rs, and the API of 0.1.1 holds, with additions.

### Changed

- AES-128, the PRG of the vector commitment and of the VOLE expansion, runs on voleith's own use
  of the AES instructions: `AESE` and `AESMC` on little-endian AArch64, AES-NI on x86-64, with VAES
  for the leaves' expansions where the processor has it, detected at run time unless the target
  has them. The `aes` crate serves elsewhere (32-bit x86, wasm32, other targets) and with
  `--cfg voleith_portable`. In 0.1.1 the `aes` crate ran everywhere.
- The vector commitment expands eight nodes of its seed tree at a time and commits four leaves at
  a time, the keys' schedules made as their rounds run, and the VOLE expansion makes the schedules
  of eight leaves at a time and runs eight blocks of a stream at once, sixteen with VAES, so that
  the AES units do not wait for one key's chain of dependent instructions. On x86-64 a stream
  applies each round key to all its blocks before the next, as the compiler, short of registers,
  ran the blocks one after the other (450 against 330 ns for 2857 bytes with AES-NI on the EPYC
  below, 200 ns with VAES).
- `prg::Prg` wipes its key schedule and the rest of its last block when it is dropped (with the
  feature `zeroize`). In 0.1.1 it held the `aes` crate's cipher in `ManuallyDrop` and wiped
  nothing, as a proof keyed tens of thousands of them and the `aes` crate's wiping doubled the
  time of a verification. A proof no longer uses `Prg`. A `Prg` of 64 bytes takes 100 against
  90 ns on the EPYC below, one of 32 bytes as long as before.
- The feature `zeroize` turns on that of the `aes` crate, whose ciphers then wipe their schedules
  where the crate serves.
- A proof of the statements of the tests uses at most 9,400 bytes of stack on x86-64 Linux and
  7,960 on AArch64 macOS (8,632 and 8,152 with 0.1.1), against the 16 KiB that `prove` overwrites
  after it.
- Time: on an AMD EPYC (Milan, Zen 3), one core of a shared virtual machine under load, the median
  of five runs of the same harness built against both versions in alternated order (rustc
  1.100.0), proving takes 3 % to 29 % less time than with 0.1.1 and verifying 19 % to 39 % less,
  the most under the small profile, where the VOLE layer weighs most, and the least for the
  SHAKE256 preimage and the UOV circuit of degree 16 under the fast profile (3 %). A VOLE
  commitment of rows of 2857 bytes takes 15.9 against 25.4 ms under the small profile and a
  reconstruction 13.9 against 24.0 ms, and the expansion of a leaf of 2857 bytes by `Prg` 310
  against 541 ns. On an Apple M4, three runs under the desktop's load (rustc 1.100.1), proving
  takes 12 % to 33 % less time and verifying 17 % to 50 % less. The work without AES takes as long
  as before, within 2 % on the EPYC: the constraint passes, the plain check, `ZKHash`, `LeafHash`
  and the hashing of the leaf commitments.

### Added

- `prg::backend`, the AES that the PRG runs on the processor: `"armv8"`, `"aes-ni"`, `"vaes"` or
  `"aes crate"`.
- `prg::node_blocks`, `prg::leaf_blocks` and `prg::stream`, hidden from the documentation: the
  kernels of the tree, of the leaves and of a leaf's expansion, public for side-channel-toolkit's
  assembly checker, which now reads them (`examples/asmcheck_probes.rs`), on x86-64 with VAES
  enabled at compile time so that the run-time detection does not hide them.
- Unit tests of AES on every backend that the processor has, against the `aes` crate and the
  known answer of FIPS 197.
- `tests/ctgrind.rs` names the AES that it runs, and fails unless it is the one in `VOLEITH_AES`,
  which each job of CI sets: AES-NI on x86-64 (Valgrind offers no VAES), the AES instructions on
  arm64, the `aes` crate in the portable jobs and on 32-bit x86.
- The timing screen (`examples/timing_screen.rs`) tests the three kernels of AES, and
  `benches/voleith.rs` times them (`prg/stream/2857`, `prg/nodes/8`, `prg/leaves/4`).

### Fixed

- The README of 0.1.1 counted the PRG on AArch64 among the kernels that the assembly checker
  reads, which no probe of 0.1.1 did, while it said further down that the checker did not read
  the PRG. The probes of 0.1.2 read it.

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
