# What is tested

CI runs the tests on x86-64 and arm64 Linux, macOS and Windows, with the default features, with
`constant-time` and without default features. It runs them again with the portable code
(`--cfg voleith_portable`) and on 32-bit x86. The checks of constant time and wiping are described
in [side-channels.md](side-channels.md).

## Known answers of FAEST

`tests/faest_vectors.rs` reproduces the test vectors of faest-rs at λ = 128, byte for byte, for
both profiles:

* products in GF(2¹²⁸) and the embedding of GF(2⁸)
* `LeafHash`, the leaf commitment, `VOLEHash` and `ZKHash`
* the commitment, opening and reconstruction of the vector commitment: every key, seed and leaf
  commitment
* `VOLECommit` and `VOLEReconstruct`: `u`, `V`, the corrections and `Q`

A unit test checks the random oracles against the known answers of faest-rs. Where the vectors
come from: `tests/data/faest/README.md`.

## Proofs

`tests/proofs.rs` checks that honest proofs verify, at degrees 2, 3, 5, 8 and 16 under both
profiles, and for a statement of products in GF(2⁸) that uses coefficients from the challenge.
It also checks that the verifier rejects:

* false statements, proved by a prover that skips its own check (`proof::prove_unchecked`)
* a proof with any of its fields changed, or with any single bit flipped, under both profiles (an
  ignored test that CI runs)
* a proof checked with another context, another statement or another profile
* a proof of the wrong length, a challenge that was not ground, and a malformed opening

## Fuzzing

`fuzz/` has cargo-fuzz targets for `verify`: arbitrary bytes cut or padded to the length of a
proof, and valid proofs with changes that the fuzzer chooses. Every changed proof must be refused
without a panic, and every unchanged one accepted. CI runs each target for a minute.

## Gadgets

`tests/gadgets.rs` proves a SHAKE256 preimage under both layouts, checked against RustCrypto's
SHAKE256, the UOV equation on a signature made by quadric-uov, and the whole UOV verification,
P(s) = SHAKE256(msg ‖ salt), over one witness. For each, a forged proof is rejected. Unit tests
check the plain rounds against RustCrypto's Keccak-f[1600], χ⁻¹ against χ, and one block against
SHAKE256.

## Pinned proofs

`tests/pinned_proofs.rs` records the length and SHA-256 of 20 proofs made from a deterministic
random number generator, covering every kind of statement above under both profiles. They were
recorded with 0.1.0, so a release that keeps them makes the same proofs. CI checks them with the
instructions of each runner and with the portable code.

## Unit tests

* the field laws, and the embedding of GF(2⁸) as a ring homomorphism, on every pair
* each instruction set that the processor has against the portable code: products, the four
  products of one call, VPCLMULQDQ where present, the absorption of `ZKHash`, the chains of
  `VOLEHash` against Horner's rule one block at a time on rows of 0 to 400 bytes (up to three
  batches of eight blocks, full or not) and longer, and `LeafHash` of 0 to 17 leaves in one call
  and of each leaf alone. PCLMULQDQ is also run as x86-64 code under Rosetta 2 on Apple silicon.
* SHAKE128 of several inputs at once against RustCrypto's, on one to nine inputs of every length
  up to 400 bytes and longer, the grinding of `chall3` trying its counters in order with prefixes
  that end at every place of a block, and on x86-64 the four states of AVX2 against `keccak`'s
  permutation
* AES on every backend of the processor against the `aes` crate and FIPS 197: the kernels of the
  tree and of the leaves, streams of every length up to 40 blocks and longer, and the counter
  wrapping around
* the transposition against its definition, from several starts, with rows shorter than a group
  of 256 positions and longer, and on x86-64 compiled with AVX2 against without, the stream of the
  PRG, the batched `ZKHash` against its definition, the
  interpolation, and the three evaluators agreeing on a small system
* the evaluators of `prove` and `verify` against the public ones, on a small system, on the
  SHAKE256 permutation of degree 16, and on a statement that mixes the values of a gadget's kernel
  with its own in every combination of form, degree and order, for both of the prover's
  evaluators, with the portable products and with the processor's, and the plain check finding
  whether a statement runs a gadget
* two proofs of the same statement differ

## Not tested

* The FAEST signature end to end. The AES statement of FAEST is not implemented here, so the NIST
  known answers of FAEST are not reproduced.
* Your own statements. Constraints that miss a condition accept false witnesses, so test yours
  with false witnesses too: `prove` must refuse each of them.
