# What is tested

CI runs the tests with the default features, with `constant-time`, without default features, with
`parallel`, and with `parallel` and `constant-time`, each a job of its own, with the latest stable
Rust on x86-64 and arm64 Linux and on macOS, and with Rust 1.95 on x86-64 and arm64 Linux. On macOS
Rust 1.95 runs the default features and checks the library under the other sets. Windows runs the
default features and `parallel` with `constant-time`, and `low-memory` runs on x86-64 Linux and
macOS. It runs them again
with the portable code (`--cfg voleith_portable`) and on 32-bit x86. The checks of constant time
and wiping are described in [side-channels.md](side-channels.md).

## Known answers of FAEST

`tests/faest_vectors.rs` reproduces the test vectors of faest-rs byte for byte at λ = 128, 192 and
256:

* products in GF(2¹²⁸), GF(2¹⁹²) and GF(2²⁵⁶), and the embedding of GF(2⁸) into each
* `LeafHash`, the leaf commitment, `VOLEHash` and `ZKHash`
* the commitment, opening and reconstruction of the vector commitment under both profiles of
  FAEST v2 (`Profile::SMALL_V2` and `Profile::FAST_V2`): every key, seed and leaf commitment
* `VOLECommit` and `VOLEReconstruct` under both profiles of FAEST v2: `u`, `V`, the corrections and
  `Q`

Unit tests check the random oracles against the known answers of faest-rs, H0 and H1 over
SHAKE128 and H1 over SHAKE256, and AES-192 and AES-256 against FIPS 197 (its examples, and every
round key of its key expansions against the schedule word by word). Where the vectors come from:
`tests/data/faest/README.md`.

## Known answers of FAEST v3 and FAEST-EM v3

`tests/faest.rs` reproduces the known answers of the NIST round 3 submission of FAEST, of FAEST and
of FAEST-EM, with NIST's AES-256 CTR DRBG for the seeds, the messages and the randomness of each
count: the keys of all 100 counts at each level, and the signatures of the first 4 counts of each
of the twelve sets, all 100 with `VOLEITH_FAEST_KAT=all`, against their SHA-256 in
`tests/data/faest-v3`. Each known signature must verify. Unit tests check the CRT tables of every
set against the identity of Appendix B.6 of the specification on every basis pair, that the VOLE
commitment and its reconstruction correlate, the masks too (Proposition 6.1), at every set with
both kinds of leaves, `H5` of four gates against one at a time, the AES of the gadget in the clear
against RustCrypto's `aes` for AES-128, AES-192 and AES-256, and FAEST-EM's Rijndael in the clear
against the public keys of the known answers at the three levels, and against AES-128.

The same file checks that a signature is refused with another message, public key or length,
with a byte changed in each part, with every 7th bit of a FAEST-128f signature flipped alone, and
with padding in its opening that is not zero, that keys encode and decode and refuse a key outside
FAEST's key space, and that the same randomness gives the same signature, and the same for
FAEST-EM but the flipped bits and the padding. `tests/gadgets.rs` proves and verifies statements
of both one-way functions alone at every level, and has the prover refuse false witnesses. See
[FAEST v3 and FAEST-EM v3 signatures](faest.md).

## Proofs

`tests/proofs.rs` checks at every level that honest proofs verify, at degrees 2, 3, 5, 8 and 16
under both profiles, FAEST v3's, and both of FAEST v2, and for a statement of products in GF(2⁸)
that uses coefficients from the challenge. It also checks that the verifier rejects:

* false statements, proved by a prover that skips its own check (`proof::prove_unchecked`)
* a proof with any of its fields changed: every 97th byte under the profiles of FAEST v3 and v2 at
  λ = 128, and about forty bytes spread over a proof under the fast profiles of both at 192 and
  256, with the last byte of each field
* a proof with any single bit flipped, under both profiles and FAEST v2's fast profile at λ = 128
  (an ignored test that CI runs: the encoding is the same code at every level)
* a proof checked with another context, another statement, another profile or another level
* a proof of the wrong length, a challenge that was not ground, and a malformed opening

## Fuzzing

`fuzz/` has cargo-fuzz targets for `verify`: arbitrary bytes cut or padded to the length of a proof,
and valid proofs with changes that the fuzzer chooses, under both profiles and both of FAEST v2, and
one for `faest::verify` and one for `faest::em::verify`, valid signatures of the six sets of each
with changes that it chooses. Every changed proof or signature must be refused without a panic, and
every unchanged one accepted. CI runs each target for a minute.

## Gadgets

`tests/gadgets.rs` proves at every level a SHAKE256 preimage under both layouts, checked against
RustCrypto's SHAKE256, the UOV equation on a signature made by quadric-uov, and the whole UOV
verification, P(s) = SHAKE256(msg ‖ salt), over one witness, with the UOV parameters of the level
(uov-Ip at λ = 128, uov-III at 192, uov-V at 256), and AES as FAEST's one-way function at every
level, AES-128 at 256 too, with a key outside FAEST's key space. For each, a forged proof is
rejected, and for AES a false witness is refused. Unit tests check the plain rounds against
RustCrypto's Keccak-f[1600], χ⁻¹ against χ, and one block against SHAKE256.

## Pinned proofs

`tests/pinned_proofs.rs` records the length and SHA-256 of 20 proofs at each level made from a
deterministic random number generator, covering every kind of statement above under both profiles,
FAEST v3's, and again under both of FAEST v2. Those of FAEST v2's profiles were recorded at λ = 128
with 0.1.0 and at 192 and 256 with 0.3.1, when they were the defaults, and those of FAEST v3's with
0.4.1, so a release that keeps them makes the same proofs. CI checks them with the instructions of
each runner and with the portable code, so that every backend makes the same proofs.

## Peak heap

`tests/peak_heap.rs` counts the bytes that one proof and one verification of each statement of the
tests allocate at their peak, at each profile and level (FAEST v2's profiles for two of them), and
those of signing and verifying with FAEST and FAEST-EM at each of their sets, 204 cases, with a
global allocator that counts. The kept buffers are released before each call, so that the call
allocates every buffer it uses, and after the calls the process must hold what it held before. The
peaks are pinned for Linux on x86-64 with the default features: one above its pin fails. The other
builds print theirs.

## Unit tests

* the field laws in GF(2¹²⁸), GF(2¹⁹²) and GF(2²⁵⁶), and the embedding of GF(2⁸) as a ring
  homomorphism, on every pair
* each instruction set that the processor has against the portable code: products, the four
  products of one call, VPCLMULQDQ where present, the absorption of `ZKHash`, the chains of
  `VOLEHash` against Horner's rule one block at a time on rows of 0 to 400 bytes (up to three
  batches of eight blocks, full or not) and longer, and `LeafHash` of 0 to 17 leaves in one call
  and of each leaf alone. PCLMULQDQ is also run as x86-64 code under Rosetta 2 on Apple silicon.
* SHAKE128 and SHAKE256 of several inputs at once against RustCrypto's, on one to nine inputs of
  every length up to two blocks and more and longer, the grinding of `chall3` at both rates trying
  its counters in order with prefixes that end at every place of a block, and on x86-64 the four
  states of AVX2 against `keccak`'s permutation
* AES-128, AES-192 and AES-256 on every backend of the processor against the `aes` crate and
  FIPS 197: the kernels of the tree and of the leaves (of eight keys and of three), streams of
  every length up to 40 blocks and longer, the schedules of several keys in step, and the counter
  wrapping around
* the transposition against its definition, from several starts, with rows shorter than a group
  of 256 positions and longer, of 128 rows, and of 192 and 256 bit by bit, and on x86-64 compiled
  with AVX2 against without, the stream of the PRG, the batched `ZKHash` against its definition,
  the interpolation, and the three evaluators agreeing on a small system
* the evaluators of `prove` and `verify` against the public ones, on a small system, on the
  SHAKE256 permutation of degree 16, and on a statement that mixes the values of a gadget's kernel
  with its own in every combination of form, degree and order, for both of the prover's
  evaluators, at every level, with the portable products and with the processor's at λ = 128 and
  the plain products of the larger fields at 192 and 256, the plain check finding whether a
  statement runs a gadget, and finding a failure in the top limb of the larger fields
* two proofs of the same statement differ

## Not tested

* Your own statements. Constraints that miss a condition accept false witnesses, so test yours
  with false witnesses too: `prove` must refuse each of them.
