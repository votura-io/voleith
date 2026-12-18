# How voleith works

voleith is the VOLE-in-the-head proof system of FAEST, version 2 of its specification with the
parameters and changes of version 3 below, with the AES statement of FAEST replaced by constraints
that you write. This page outlines the parts. The
[API documentation](https://docs.rs/voleith) describes each module in full.

## The proof system

A proof has three steps:

1. The prover commits to the witness through vector oblivious linear evaluation (VOLE), which it
   simulates "in its head" from a vector commitment to random seeds.
2. It proves that the committed bits satisfy every constraint, with one random linear combination
   of all of them.
3. It opens every leaf of each vector commitment but one, chosen by a last challenge. This gives
   the verifier its side of the VOLE, with which it checks the combination.

The Fiat–Shamir transform derives the challenges from hashes of what came before, so a proof is a
single message. voleith differs from FAEST version 2 in four ways, which
[the specification](specification.md) lists byte for byte:

* **Your statement instead of AES.** Constraints may have any degree d ≥ 2, and are masked with
  d − 1 VOLE masks. The length of a proof follows from the profile, the number of witness bits
  and the degree (`Shape::proof_bytes`), as that of a FAEST signature follows from its parameters.
* **A context string.** It is hashed into the Fiat–Shamir transform, so a proof made for one
  context does not verify in another.
* **Two hardening changes of FAEST version 3** (§1.1 of its specification). `iv = H4(iv_pre ‖ µ)`
  instead of `H4(iv_pre)`, against a multi-target attack on the leaf commitments. And `iv_pre`
  is hashed into `chall1`, against malleability through collisions of the 128-bit IV.
* **The VOLE parameters of FAEST version 3** (Table 3.2 of its specification), since 0.5.0 in the
  default profiles, whose vector commitment keys every leaf's LeafHash with one key. FAEST v2's
  parameters stay in `Profile::SMALL_V2` and `Profile::FAST_V2`.

The security level is a type, a parameter of the profile and of `prove` and `verify`: `L128`, `L192`
and `L256`, λ = 128, 192 and 256, the last two since 0.3.1. `Profile::<L>::SMALL` and
`Profile::<L>::FAST` have the VOLE parameters of FAEST-λs and FAEST-λf, version 3, since 0.5.0,
whose vector commitment keys every leaf's LeafHash with one key, and `Profile::<L>::SMALL_V2` and
`Profile::<L>::FAST_V2` those of version 2, the defaults before, for proofs made with them. A
statement's `prepare` and `constraints` take the level as a parameter and work in its field
(`L::Field`: `Gf128`, `Gf192` or `Gf256`), so that a statement written once proves at every level.
The code is in the module `proof`, generic over the level, and the levels in `level`: what changes
with λ, the sizes, the field, AES-λ, the XOF of the oracles and the hashes, is the level's.

## Building blocks from FAEST

These are ported from [faest-rs](https://github.com/ait-crypto/faest-rs) 0.3.0, with sizes chosen
at run time, and reproduce its test vectors byte for byte:

| module | what it holds |
|---|---|
| `prg` | the PRG: AES-λ in counter mode, with an IV and a tweak |
| `bavc` | the batch all-but-one vector commitment, its leaf commitments and its opening |
| `vole` | VOLE correlations from the vector commitment (`ConvertToVOLE`) |
| `uhash` | the universal hashes `VOLEHash`, `ZKHash` and `LeafHash` |
| `oracle` | the random oracles H0 to H4, over SHAKE128 at λ = 128 and SHAKE256 at 192 and 256 |
| `field` | GF(2¹²⁸), GF(2¹⁹²) and GF(2²⁵⁶), and the embedding of GF(2⁸) into them |
| `profile` | the parameters, and the decoding of the last challenge into the leaves left closed |

Since 0.3.0 these modules but `field` and `profile` are hidden from the API: the tests, the
benchmarks and the side-channel probes use them, and they may change in any version.

`faest` adds what FAEST v3 changes on them, for its signatures: one key of LeafHash for every leaf,
the masks committed through the Chinese remainder theorem with the tables of its reference
implementation (`faest::crt`, hidden), the VOLE check of four outputs and the hash H5. Its
signatures reuse the passes of the prover and the evaluation of the verifier over the constraints,
with the statement of the AES gadget ([FAEST v3 and FAEST-EM v3 signatures](faest.md)).
`faest::em` signs with FAEST-EM: the statement of the Rijndael gadget, and leaves that commit with
the PRG alone (`bavc::Plain`). The signing and the verification of both are compiled once, in the
library: the public functions, generic over the level, call functions that are not.

## Constraint systems

A statement implements `Statement`: the number of its witness bits, its degree, the encoding of
its public inputs, and its constraints. The constraints are written once, generically over an
evaluator (`Eval`), and run three times:

* The plain check evaluates the constraints on the witness itself. The prover runs it first and
  refuses a witness that breaks a constraint, before it commits to anything.
* The prover evaluates the constraints at the d points 1, …, d, four at a time, and interpolates
  the coefficients of the combined constraint polynomial. This costs d evaluations instead of
  products of polynomials.
* The verifier evaluates them at X = Δ, its key of the VOLE.

Values carry their degree. In the homogeneous form of QuickSilver, a sum of values of different
degrees multiplies the lower one by a power of X. At a point x ≠ 0, a value of degree e is
xᵉ times the plain value of the constraint at yᵢ = wᵢ + vᵢ·x⁻¹, its dehomogenized form. The
evaluators of `prove` and `verify` use both forms:

* The gadgets' loops (the SHAKE256 permutation and the UOV equation) hold dehomogenized values.
  Sums, NOT and lifts need no product, so Keccak's χ makes one product per bit instead of two,
  but reading a committed bit costs a product.
* A statement's own code holds homogeneous values, which read committed bits for free. Where it
  multiplies the bits that it reads, as in a chain of products, this is the cheaper form.

A gadget converts the values that it receives, and the values that it returns stay
dehomogenized, with a flag in their degree. An operation that meets both forms converts one
operand, with one product at most. The hash of the constraints is linear, so it is multiplied by
x⁻ᵈ when a gadget starts and by xᵈ when it ends. Testing the flag costs a few percent of the
prover's work on a statement's own products, so the plain check also finds whether the statement
runs a gadget, and the prover evaluates a statement without gadgets homogeneous throughout,
without the tests. The evaluators `CheckEval`, `ProverEval` and `VerifierEval`, hidden from the
API, give the same results the homogeneous way, at any point, for the tests.

A statement that needs randomness after the commitment, for instance coefficients that combine
many constraints into one, derives it from the challenge `chall2` in `Statement::prepare`
(`Challenge::coefficients`).

## Gadgets

* **SHAKE256** (`gadgets::keccak`): one block of SHAKE256, so inputs of at most 135 bytes, with
  committed intermediate states of the permutation. `Layout::DEGREE_2` commits all 23 states, with
  constraints of degree 2. `Layout::DEGREE_16` commits 4: four segments of four forward rounds
  that meet one inverse round, then four final rounds, without the inverse of θ. Its proofs are
  about 3.8 times smaller. The segmented constraints follow PoMFRIT (ePrint 2026/109) and its
  description in [vole-mole](https://github.com/cloudflareresearch/vole-mole), see `NOTICE`.
* **UOV** (`gadgets::uov`): the verification equation of UOV as one constraint, its m equations
  combined with coefficients from `chall2`. With the SHAKE256 gadget, one proof shows
  P(s) = SHAKE256(msg ‖ salt) for a secret message, salt and signature.
* **AES** (`gadgets::aes`): AES-128, AES-192 and AES-256 over one or two blocks, the one-way
  function of FAEST v3, with its constraints of degree 7 (Section 7 of its specification). The
  witness holds the key, the words of the key schedule that SubWord makes and every second state
  after ShiftRows, and each pair of rounds meets in the middle: the inputs of the S-boxes of the
  second round, computed forward through an S-box of degree 7 in the conjugates of its input, equal
  those computed backward from the committed state. Its constraints run as one kernel.
* **Rijndael** (`gadgets::em`): FAEST-EM's one-way function, Rijndael_x(k) ⊕ k with blocks and keys
  of 128, 192 or 256 bits, the key `x` public and the plaintext `k` secret. The same meeting of
  rounds as AES, on states of 4, 6 or 8 columns, with the round keys as public constants. It shares
  the AES gadget's S-box and MixColumns, and runs as one kernel for the three sizes.

## Instruction sets

Products in GF(2¹²⁸) use PMULL on AArch64 and PCLMULQDQ on x86-64, with VPCLMULQDQ for four
products at once where the processor has it. Other processors get a portable carry-less
multiplication built from integer products. Products in GF(2¹⁹²) and GF(2²⁵⁶) use the same
instructions on 64-bit limbs held in vector registers, on the backend that a proof chooses once,
with the passes over the constraints compiled with the instructions as for GF(2¹²⁸): the
schoolbook's carry-less products of 64 bits with PMULL (9 and 16), Karatsuba's with PCLMULQDQ (6
and 9), whose throughput is lower, then the reduction by carry-less products of the high limbs with
the modulus's low terms. Four products at once, the absorption of `ZKHash`, each sum reduced
once, and `VOLEHash` over the rows of a proof have kernels of their own there, and FAEST's
`VOLEHash` runs four of its five chains through the kernel of four. The portable products of these fields stay Karatsuba's over the limbs, reduced
by shifts. AES uses `AESE` and `AESMC`
on AArch64 and AES-NI on x86-64, with VAES for the expansion of the leaves at λ = 128, and the
`aes` crate elsewhere.

voleith detects these instructions at run time, unless the target guarantees them, as Apple's
targets do, and chooses them once per proof. Each pass over the constraints runs inside a function
compiled with the instructions, and so do voleith's own loops, where the products inline: the
gadgets' loops (the SHAKE256 permutation and the UOV equation), the prover's four points per
operation, a batch of `ZKHash`, a row of `VOLEHash`, and `LeafHash` of all the leaves of an
instance. A statement's `constraints` is a function of its own, compiled without the
instructions, so each of its products is a direct call, unless it is marked `#[inline(always)]`:
it is then compiled into the pass, with its products inline. Building with the instructions
enabled, for instance with `-C target-cpu=native`, lets them inline everywhere. Where they are
detected at run time, a product outside these functions checks for them and calls them, and the
portable product is a call everywhere but in the passes over the constraints and in the build
with `--cfg voleith_portable`, which CI's assembly checker reads: inlined at every
product, it multiplied the code that the compiler optimizes, and CI's build of the tests took 1,044
s on four cores of an AMD EPYC, against 349 s with the call, built at the same time on other cores,
while proofs with the portable products took 0.99 to 1.01 times as long with it.

`VOLEHash` absorbs eight blocks of a row at a time in both of its hashes, the one in the field of
the level over the blocks and the GF(2⁶⁴) one over their words, with the powers of the keys made
once per proof. Each batch accumulates its products unreduced and reduces once, so a block's
products do not wait on the previous block's. One block at a time, the latency of the products
bound it. With VPCLMULQDQ at λ = 128 a batch takes sixteen blocks, two to a register, and a
block's product by its power of the key takes Karatsuba's three carry-less products of 64 bits:
on an AMD EPYC (Zen 3), 129 rows of 4,674 bytes took 0.79 times the time of eight blocks by the
schoolbook's four. At 192 and 256 the batches run in vector registers on PMULL and PCLMULQDQ
(`field::large::vole_hash_v`), and with the portable products one block at a time
(`uhash::wide`). `LeafHash` at 192 and 256 takes one leaf at a time.

The rows of the VOLE correlations become one field element per bit position in groups of 256
positions: four blocks of 64 × 64 bits, each transposed by six rounds of exchanges between rows,
the four blocks side by side in vector registers, with AVX2 on x86-64 where the processor has it.
At 192 and 256, the same exchanges over three or four parts of 64 rows, each part a limb of 64 bits
of the elements, also with AVX2 on x86-64 where the processor has it (`vole::transpose_group_wide`).
Built without it for x86-64's baseline, that kernel ran on general registers alone, its rows going
through the stack, in about twice the time on an AMD EPYC.

SHAKE128 and SHAKE256, the hashes of the random oracles, run several inputs in step where the
processor allows it, the rate of each a parameter (168 and 136 bytes): four states in the registers
of AVX2 on x86-64, two with the SHA3 instructions of AArch64 (`keccak`'s own permutation of two
states), one at a time elsewhere (`voleith::backends` names the choice). H1 hashes the leaf
commitments of up to four instances with the same number of leaves at once, and the prover grinds
`chall3` over as many counters at once, trying them in order, so that it finds the same counter as
one at a time. H1 absorbs the commitments of the four instances in step as their leaves are
committed, a few at a time, so that no buffer holds the commitments of all the leaves.

The vector commitment expands eight nodes of its tree at a time and commits four leaves at a time,
making their key schedules as their rounds run. It keeps no node but the leaves: the tree expands
level by level down to subtrees of 256 positions, each of which expands on its own into the keys of
its leaves, written in one buffer in the order of the instances, where each key becomes its leaf's
seed as the leaf is committed. Every node expands once. The opening expands again, from the root,
the paths of the hidden leaves, at most `2τ + T_open` nodes, and the verifier rebuilds the leaves'
seeds in the same way from the revealed nodes. The expansion of the leaves makes eight key
schedules at a time and runs eight blocks of a stream at a time (sixteen with VAES). This keeps the
AES units busy instead of waiting on one key's chain of rounds. AES-192 and AES-256 make their
schedules in vector registers, AES-256's two round keys at a time and AES-192's six words at a time,
then run the blocks of two keys at a time for the nodes and leaves and eight blocks of a stream at a
time for the expansion (`aes::wide`).

Two configuration flags help testing:

* `--cfg voleith_portable` selects the portable products and the `aes` crate everywhere, and on
  x86-64 the transposition and SHAKE without AVX2.
* With `--cfg aes_backend="soft"` as well, the `aes` crate uses its software AES.

## Memory

A proof and a verification take their large buffers, from the seeds of the leaves of the vector
commitment to the vectors of values of the evaluators, from buffers that the process keeps, at
most 32 of each kind, and give them back when they are done. After the first proof, the next ones
allocate little of their own, and their time does not depend on what the allocator does with
megabytes freed and asked for again (`docs/performance.md`). Buffers of secrets are wiped as they
go back (`docs/side-channels.md`), and `release_buffers` frees them all, wiped.

With the feature `low-memory` nothing is kept: a proof frees each buffer when it is done with it.
The prover evaluates the constraints at one point per pass, the vector commitment hands each
leaf's seed to `ConvertToVOLE` as it is made where the instances' stacks of partial sums take less
than the seeds (on one thread), and the rows of V, and the verifier's of Q, become their columns
in their own buffer, where that takes less memory than a buffer of the columns
(`vole::transpose_in_place`, `vole::in_place`). Once the VOLE check has hashed the rows, the bytes
of each row after its whole cells of 32 bytes, the 256 positions of a group, go aside, in a
buffer of one cell a row, and the whole cells close up, one row after the other. The cells are then
permuted in place, so that the cells of each group lie one after the other, and each group is
transposed into its 256 field elements, which take its place, the last one from the bytes put
aside. The permutation follows its cycles, which depend on the numbers of rows and cells only.
Besides the rows, this needs the bytes put aside, a buffer of a group's elements and a bit a
cell, and the rows of the smallest statements, whose columns fill one group, keep a buffer of
their own. The transposition then runs after the hashes of the rows rather than beside them.
FAEST's lifted rows, which the tags of its witness come from, are transposed the same way.
