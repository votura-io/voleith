# Masking

The feature `masked` adds a FAEST and FAEST-EM signing that withstands power analysis: the secret
key and everything the signing derives from it in `N` Boolean shares. It is off by default, it
leaves the default build's code as it was, and it is hidden from the documentation. It stays
internal until it has been measured on a board, a ChipWhisperer with a Cortex-M4, which the
simulation of this page does not replace.

## Status

| What | Where it stands |
|---|---|
| The masked signing, FAEST and FAEST-EM, the twelve sets | done, the same signatures as the plain signing, tested on 64-bit and 32-bit hosts |
| Fault checks, shuffling, a fresh $`\rho`$ | done, described below |
| A whole signature as Cortex-M4 code | run in an emulator: 3.5 billion instructions, 95 kB of heap and 22 kB of stack at FAEST-128f with two shares, 0.98 MB of flash |
| The simulation of the compiled code on a Cortex-M4 | 36 probes, 324 tests, none above the limit |
| Measurements on a board (TVLA on traces, the order `N`, glitches) | to do, January 2027 |

## The API

```rust
use voleith::faest;

let (sk, pk) = faest::keygen::<voleith::L128, _>(&mut rng);
// the key in two shares, kept on the device in place of `sk`
let mut masked = faest::MaskedSecretKey::<voleith::L128, 2>::mask(&sk, &mut rng);
let sig = faest::sign_masked(&faest::ParameterSet::FAST, &mut masked, b"message", &mut rng)?;
faest::verify(&faest::ParameterSet::FAST, &pk, b"message", &sig)?;
```

`faest::em::MaskedSecretKey` and `faest::em::sign_masked` are FAEST-EM's. `N` is the number of
shares, 2 or more: two aim at security at the first order in the probing model, three at the second.
The gadgets are checked at those orders by the tests, and the steps between them keep the shares
apart, but the composition of the whole signing is argued, not proven. Each signature refreshes the
key's shares first, draws $`\rho`$ from the generator as `faest::sign` does, then the random words
of the masking, and verifies the signature before it returns it. For the same state of the generator
the signature is byte for byte that of `faest::sign` (the tests run all twelve sets with two shares
and four of them with three). There is no deterministic variant: the masked signing always draws a
fresh $`\rho`$.

The masked signing is a separate opt-in. It never replaces `faest::sign`, whose code and speed the
feature leaves alone.

## What runs on shares

What is secret runs on shares. Each step either is linear in its secret inputs, and then runs the
plain code on each share in turn, or has a masked implementation of its own.

| Step | How |
|---|---|
| H3 of the key, $`\mu`$ and $`\rho`$ | masked SHAKE, $`r`$ in shares, `iv_pre` public |
| The tree of the vector commitment | masked AES in counter mode under each node's key |
| The leaves, their commitments | masked AES, LeafHash share by share, the commitment unmasked |
| ConvertToVOLE | share by share, each leaf's expansion added to every row of its instance |
| The masks' residues, their CRT lift, the quotient by `M_tree` | share by share, the top bits from the masked PRG of $`r`$ |
| The gate labels | share by share, H5 of each by the masked SHAKE |
| The masks' tags, the lifted tags | share by share |
| VOLEHash | share by share, $`\tilde u`$ and $`\tilde v`$ unmasked |
| The witness | masked bitsliced AES or Rijndael |
| QuickSilver | products by the product of Ishai, Sahai and Wagner over vectors, one factor refreshed |
| ZKHash, the interpolation | share by share |
| The opening | the hidden paths expanded again from the root, the revealed nodes unmasked |

The primitives: products in $`\mathrm{GF}(2^\lambda)`$ by the multiplication of Ishai, Sahai and
Wagner (CRYPTO 2003), Keccak-f\[1600\] with χ's ANDs by side-channel-toolkit's gadget, AES and
Rijndael bitsliced on words of 32 bits with the S-box circuit of Boyar, Peralta and Calik (32 ANDs).
In QuickSilver, the factors of a product are often conjugates of one byte, $`x`$ and $`x^2`$ for
instance, whose shares are linear in each other. A product of a sharing by itself leaks at the first
order in the probing model (the test `a_square_by_the_product_needs_a_refresh` finds it for
$`x \cdot x`$), and by its square in the same way: a cross product $`a_0 a_1^2`$ with
$`a_1 = a_0 + x`$ is $`a_0^3 + x^2 a_0`$, whose distribution depends on $`x`$ (counted in
$`\mathrm{GF}(2^4)`$ and $`\mathrm{GF}(2^8)`$: three to one on the nonzero values for $`x = 0`$,
one to one for every other $`x`$). So every product refreshes one factor first. The test
`a_product_by_the_square_needs_a_refresh` runs $`x \cdot x^2`$ on all its randomness: without the
refresh a value depends on $`x`$ with two shares in $`\mathrm{GF}(2^4)`$, with it no value does, and
no pair of values with three shares in $`\mathrm{GF}(2^2)`$. The constraints that the witness is
made of bits need no product at all: in characteristic 2, $`m (m + x) = m^2 + x m`$ is linear in
$`m`$.

## What is unmasked, and why

The signing unmasks a value only when the signature makes it public, and it unmasks it by adding its
shares into one buffer, one share per call. Every partial sum over fewer than all the shares is
independent of the secrets. The values:

* `iv_pre`, the corrections $`c_i`$ and `c_mult`, $`\tilde u`$, $`d = w \oplus u`$, the coefficients
  $`\tilde a`$, the leaves' commitments and the revealed nodes: in the signature, or for the
  commitments of the revealed leaves, computed by the verifier from it.
* $`\tilde v`$, which the signature does not carry but which the verifier computes from it: it
  hashes $`\tilde q + \Delta \tilde u`$ in its place (`faest::sign`'s `verify_body`), which is
  $`\tilde v`$ in characteristic 2. Once the signature is out, $`\tilde v`$ is public. Unmasked
  earlier, it only shortens the masked part of the signing.
* The challenges and the grinding, hashes of the above.

The CRT masks of FAEST v3, as the code computes them: the masks $`\bar u_m`$ come from residues of
the $`u_i`$, lifted by the public matrix `W_crt`, plus the product of public `M_tree` with top bits
from the PRG of $`r`$. Their tags $`\bar v_m`$ come from residues of the rows of $`V`$ and the bits
of H5 of the gate labels, through the public `W_tree` and `W_gate`. Each gate's correction `c_mult`
is a bit of H5 of the label $`L_0`$, one of $`L_1 = L_0 \oplus u_{[0, \lambda)}`$, and the parity of
the public row $`f_e`$ with the bits of $`\bar u_m`$: a linear form, not a product (the design's
table called it a product, wrongly). Everything in them is linear in the shares except the PRG and
H5, which are masked. That the values the signature reveals say nothing about the key is FAEST's
zero knowledge, a property of the scheme, not of this code.

A limit: values are unmasked as the signing computes them, before the verification at the end. A run
whose signature fails that verification, because of a fault, has handled them in the clear anyway.
An attacker who both faults a run and reads its trace could see them. Attacks that combine faults
and power are outside what this page claims.

## Fault checks

Masking leaves most fault attacks intact: a fault on public data, or one that adds a known error,
acts on masked code as on plain code (Abdelmonem and Raddum, ePrint 2026/3064, pp. 29 to 30). The
masked signing checks:

* Every counter block of the PRG before it is encrypted: its counter recomputed, the rest that of
  the first block, and the two blocks encrypted together different. A skipped counter step makes a
  node's two children equal, which gives the key with a valid signature (Jendral and Dubrova, TCHES
  2026(1), pp. 236 and 243), so that the verification of the signature cannot see it.
* The blocks of every node's expansion pairwise distinct, on their shares: nine ANDs of a pair, one
  bit unmasked at the end, 1 unless a fault struck. This catches equal children from any cause.
* The grinding, twice: it must stop at the same counter and challenge. With a repeated $`\rho`$, a
  fault that skips an admissible counter would open one commitment at two challenges.
* The signature, verified before it is returned, which stops the attacks that need an invalid
  signature released (Abdelmonem and Raddum, pp. 28 to 29).

A failed check returns `Error::FaultDetected` and no signature. The decisions depend on public data
or on one bit that is constant unless a fault struck. What the checks do not cover: two precise
faults, one of them on the check, faults that skip randomness and so weaken the masking without
changing the result, a generator that repeats (its health is the platform's), and the combined
attacks above.

## Shuffling

The leaves come in windows of 16 consecutive positions, and the leaves of a window are committed and
expanded in a random order. The gates' H5 run in windows of 16 in a random order too. The orders are
drawn by side-channel-toolkit's `shuffle::Permutation`, masked. Each leaf's expansion is added to
every row of its instance through a mask of its index's bit, so that the work and the addresses of
the rows do not depend on the index within the instance. The addresses still depend on the instance.
Shuffling adds noise to masking. It does not replace it, and how much it is worth, and where, the
board decides.

## Memory

The commitment is streamed: the tree is walked from the root so that the leaves come in the order of
their positions, each leaf is committed and expanded as it comes, and the opening expands the hidden
paths again from the root. A path of the tree, a window of 16 leaves, the rows of $`V`$ and the
$`u_i`$ in shares are kept, not the tree. The secret buffers go as soon as they are used,
QuickSilver builds its constraints in chunks, and its AES key schedule keeps the last $`N_k`$ words.

The peak heap of one signature (`tests/peak_heap.rs`, x86-64, bytes):

| Set | plain | two shares | three shares |
|---|---|---|---|
| FAEST-128f, `low-memory` | 83,646 | 96,294 | 141,718 |
| FAEST-EM-128f, `low-memory` | 52,548 | 71,166 | 104,558 |
| FAEST-192f, `low-memory` | 136,370 | 185,326 | |
| FAEST-256f, `low-memory` | 224,492 | 287,088 | |

The tree being streamed, the small sets need about what the fast ones do: within 1 kB at λ = 128,
within 7 kB at 192 and 256. A board needs `low-memory` as well as `masked`. In the default build,
whose verifier keeps its buffers, the verification at the end sets the peak: 232,220 bytes for
FAEST-128f with two shares (348,894 for the plain signing), 553,676 for FAEST-128s. The first
version, which kept the tree, took 583,404 bytes for FAEST-128f with two shares in the default
build.

## A whole signature on a Cortex-M4

`embedded/sign` builds the masked signing for the Cortex-M4 (`thumbv7em-none-eabihf`, with
`masked` and `low-memory`) and runs it in the Unicorn emulator's Cortex-M4 (QEMU's CPU as a
library): a key from a seeded generator, the key masked, a signature, its verification. The image's
heap is a first-fit list over a static arena that counts its peak, the runner counts the
instructions of each translated block by the lengths of its Thumb instructions, measures the stack
by a pattern filled before the run, and checks the signature byte for byte against the same
signature made on the host and verifies it there. CI runs FAEST-128f and FAEST-EM-128f with two
shares. The run on 2026-12-19 (seed 1):

| Set | Instructions | Against the plain signing | Stack | Heap while signing |
|---|---|---|---|---|
| FAEST-128f, two shares | 3,497,918,085 | 6.95x | 22,000 | 94,488 |
| FAEST-128f, three shares | 5,512,211,265 | 10.95x | 23,496 | 139,544 |
| FAEST-EM-128f, two shares | 2,576,781,693 | 6.22x | 22,504 | 70,576 |
| FAEST-EM-128f, three shares | 4,094,357,923 | 9.89x | 23,920 | 103,984 |
| FAEST-128s, two shares | 27,830,279,530 | | 22,000 | 93,768 |
| FAEST-EM-128s, two shares | 19,720,799,100 | | 22,504 | 70,096 |
| FAEST-128f, plain | 503,229,428 | 1 | 16,128 | 67,640 |
| FAEST-EM-128f, plain | 414,053,285 | 1 | 16,128 | 52,552 |

The deep separation below adds 0.4 to 0.6% to each count. Every signature was the host's. The
emulator executes the instructions, it does not time them: at 168 MHz and one instruction a cycle a
FAEST-128f signature with two shares takes 20.8 seconds, and a board takes longer, loads, stores and
branches taking more than a cycle.

Flash, one configuration in the image (signing only, with the verification before release): 975,881
bytes for FAEST-128f with two shares, 997,289 with three, 982,893 and 1,004,329 for FAEST-EM-128f,
of which 408 kB are read-only data. A part with 1 MB of flash holds one configuration. The signing
links the verifier of its own level only, where the plain `verify` links all three: 0.86 MB less.
The read-only data still holds the CRT tables of every level, which the sets look up by their
identifier at run time: a lookup by level at compile time would save some 300 kB, a change of the
plain code left for now.

RAM: the heap's peak and the stack add up to 117 kB for FAEST-128f with two shares, 93 kB for
FAEST-EM-128f, 128 kB for FAEST-EM-128f with three shares and 163 kB for FAEST-128f with three,
whose heap alone needs 140 kB of contiguous memory.

## The simulation

`embedded/leakage` runs the compiled code for the Cortex-M4 (`thumbv7em-none-eabihf`) in
side-channel-toolkit's simulation (`leakage`): TVLA of a fixed secret against random ones, with
fresh shares and random words in every run, in the models of the values, of the transitions in
registers and memory, and of the buses. With two shares it tests the first order, with three the
first order and each pair of shares. The probes: the product in $`\mathrm{GF}(2^{128})`$, the S-box,
a row of χ, Keccak-f\[1600\], the one-way functions of FAEST-128 and FAEST-EM-128 with their
witnesses, the AES in counter mode, the check of a node's children, a leaf's commitment and its
expansion into the small VOLE, the product of vectors that QuickSilver runs, QuickSilver's S-box
constraints on a byte, H3 of the key, H5 of a gate label, the VOLE check's hashes, the gate labels
and the transposition into tags of the build with `low-memory`, and the refresh of a key's shares.
A test fails above $`|t| = 7`$, and the plain calibration must exceed 10. CI runs it at 1,000 runs a
class, all but QuickSilver's S-box with three shares, a million instructions a run.

At 1,000 runs a class, seed 6, all 324 tests pass. The largest masked $`|t|`$ is 5.80
(QuickSilver's S-box with three shares, bus model, shares 0 and 1), where the plain calibration
exceeds 143. What the simulation found on the way, each fixed:

* Two shares of a value through one register in a row, when the code computed one share after the
  other of each word. Now every linear step runs a call per share, with a separation between calls
  that clears the registers, overwrites the stack below the stack pointer and puts zeros on the
  buses (on 32-bit Arm).
* The next share's call storing over the previous share's values in the same stack slots, which the
  transition model counts. The separation's wipe of the stack, 616 bytes. Then the same in the VOLE
  check (|t| 86): its share calls go 2,328 bytes deep into the plain code, below the wipe. The
  calls that go deep, into the VOLE check, ZKHash, the interpolation, the residues, the lifted tags
  (3,440 bytes, through the transposition's buffers) and LeafHash, now take a separation that wipes
  4,160 bytes, and `embedded/sign/stackcheck.py` checks the image: the deepest path of direct
  calls of each share's call against the wipe of its separation. CI runs the check.
* Copies of shares side by side: memcpy of words with their shares interleaved, and a bitsliced AES
  state returned by value, which the compiler copied with the two shares of each word in a row (|t|
  11.4 on the bus). Shares are kept apart and the state goes out through a reference.
* The probes' own glue, which copied the input shares in one loop: it leaked in the probes, not in
  the signing. The probes now hand their shares to the library, which splits them one share per
  call. And a secret of one byte, whose two shares the harness lays out in one word, which the bus
  model sees whole (|t| 8.8): the signing keeps each share in a buffer of its own, and the probe
  now gives each share a word.
* A public value, a leaf's commitment, which differs between a fixed key and random ones. A test of
  fixed against random finds every value that depends on the key, public or not: the leaf's probe
  measures the commitment in shares, before the signing unmasks it.
* One test at $`|t|`$ 6.44 at 1,000 runs that fell to 4.22 when the same draws went on to 5,000: a
  fluctuation of those draws.

These are the simulation's models, not a measurement of a board. A board adds glitches, coupling
between neighbouring wires and noise that the models do not have, and it decides the order `N`.

## Cost

The time of a signature, the median of rounds alternated with the plain signing (milliseconds):

| Set | Apple M4 plain | masked, 2 | masked, 3 | AMD EPYC plain | masked, 2 | masked, 3 |
|---|---|---|---|---|---|---|
| FAEST-128f | 0.64 | 85 (134x) | 192 (302x) | 1.82 | 205 (113x) | 526 (289x) |
| FAEST-EM-128f | 0.55 | 63 (114x) | 143 (260x) | 1.80 | 152 (85x) | 389 (217x) |
| FAEST-192f | 1.86 | 298 (160x) | 672 (362x) | 6.57 | 735 (112x) | 1,874 (285x) |
| FAEST-EM-192f | 1.33 | 188 (142x) | 429 (323x) | 4.69 | 460 (98x) | 1,180 (252x) |
| FAEST-256f | 2.94 | 505 (172x) | 1,154 (393x) | 11.4 | 1,255 (110x) | 3,205 (282x) |
| FAEST-EM-256f | 2.35 | 418 (178x) | 960 (408x) | 8.36 | 1,025 (123x) | 2,640 (316x) |
| FAEST-128s | | | | 6.06 | 1,801 (297x) | 4,704 (776x) |
| FAEST-EM-128s | | | | 4.51 | 1,293 (287x) | 3,400 (753x) |

Apple M4 with rustc 1.100.1, 3 rounds, AMD EPYC (Milan, a virtual machine) with rustc 1.100.0 on one
core, 5 rounds (3 for the small sets). The plain signing on these hosts uses their AES and
carry-less multiplication instructions, which a Cortex-M4 does not have, so the ratios there will be
smaller.

On the Cortex-M4, which has neither AES nor carry-less multiplication instructions, the ratio is
another: the emulated signing runs 6.95 times the plain signing's instructions at FAEST-128f with
two shares and 10.95 times with three (above). An earlier estimate here, from the probes' counts of
the parts, said $`2.3 \cdot 10^9`$ instructions: the emulator counts 3.5 billion.

## What the board will decide

* TVLA on traces, fixed against random keys, and tests that condition on what the signature
  publishes, at the first and second order.
* The leakage of a single share, its signal-to-noise ratio, against the published attacks on masked
  FAEST.
* The order `N`.
* Glitches on the tree's counters, the grinding loop and the conversion loop, with the checks above.
* Whether shuffling is worth its cost, and where.
