# Specification

This page specifies the proofs of voleith 0.3 at the security level λ = 128, the one level of this
version: the proof system, the bytes of a proof, and each place where they differ from FAEST,
version 2 of its specification, and the two changes of its version 3 that voleith adopts. It aims
to be precise enough to write a verifier that accepts the proofs that voleith accepts and rejects
the others, or a prover whose proofs voleith accepts. The code is the reference, and each section
names the functions that it describes. [How voleith works](design.md) gives the overview.

Proofs are the same byte for byte as those of 0.1.0. `tests/pinned_proofs.rs` pins the length and
the SHA-256 of 20 of them ([Known answers](#known-answers)).

## Conventions

* **Bytes and bits.** For a byte string s, |s| is its length in bytes and s[a..b) its bytes a to
  b − 1. Bit i of s is bit i mod 8 of byte ⌊i/8⌋, bit 0 being the least significant:
  bitᵢ(s) = (s[⌊i/8⌋] >> (i mod 8)) & 1. Every bit string of the protocol has a multiple of 8
  bits and is stored this way. Witness bit i is wᵢ = bitᵢ(w).
* **Operations.** ‖ is concatenation, and ⊕ the XOR of two byte strings of the same length.
  le32(n) and le64(n) are the integer n in 4 and 8 bytes, little endian. A string in quotes, such
  as "voleith-v1", stands for its ASCII bytes, without a terminator.

### Fields

| field | modulus | bytes of an element |
|---|---|---|
| GF(2¹²⁸) | x¹²⁸ + x⁷ + x² + x + 1 | 16 |
| GF(2⁶⁴) | x⁶⁴ + x⁴ + x³ + x + 1 | 8 |
| GF(2³⁸⁴) | x³⁸⁴ + x¹² + x³ + x² + 1 | 48 |
| GF(2⁸) | x⁸ + x⁴ + x³ + x + 1 | 1 |

An element is a polynomial in x over GF(2). ToField reads a byte string as one,
ToField(s) = ∑ᵢ bitᵢ(s)·xⁱ, so that the bytes are the little-endian encoding of the integer whose
bit i is the coefficient of xⁱ. ToBits is its inverse, in the bytes of the field. Addition is XOR.
An integer n taken as an element of GF(2¹²⁸) is the element of that integer: 3 is x + 1, for
instance (`field::Gf128`, `Gf128::from_le_bytes`, `Gf128::to_le_bytes`). GF(2⁶⁴) serves VOLEHash
only, and GF(2³⁸⁴) LeafHash only.

GF(2⁸) is embedded into GF(2¹²⁸) as FAEST embeds it, as a field homomorphism:
embed(b) = ∑ᵢ bitᵢ(b)·βⁱ over i < 8, with β⁰ = 1 and β¹ to β⁷ the elements of `field::ALPHA`, here
as integers in hexadecimal:

| power | element |
|---|---|
| β¹ | 0x053d8555a9979a1ca13fe8ac5560ce0d |
| β² | 0x4cf4b7439cbfbb84ec7759ca3488aee1 |
| β³ | 0x35ad604f7d51d2c6bfcf02ae363946a8 |
| β⁴ | 0x0dcb364640a222fe6b8330483c2e9849 |
| β⁵ | 0x549810e11a88dea5252b49277b1b82b4 |
| β⁶ | 0xd681a5686c0c1f75c72bf2ef2521ff22 |
| β⁷ | 0x0950311a4fb78fe07a7a8e94e136f9bc |

β¹ is a root of x⁸ + x⁴ + x³ + x + 1, and the others are its powers (a test of `field`).
sum_poly(v₀, …, v₁₂₇) = ∑ᵢ vᵢ·xⁱ combines 128 elements of GF(2¹²⁸) into one
(`Gf128::sum_poly`).

## Parameters

λ = 128 and B = 16 (`uhash::B_BITS`). A statement fixes ℓ, its number of witness bits, a multiple
of 8, and d ≥ 2, the degree of its constraints. The vector u and every row of the VOLE
correlations have

ℓ̂ = ℓ + (d − 1)λ + λ + B bits, that is ℓ̂/8 = ℓ/8 + 16d + 2 bytes (`Shape::lhat_bytes`).

Their bit positions form three parts: the positions below ℓ mask the witness, the d − 1 blocks of
λ positions from ℓ + kλ, for k = 0, …, d − 2, are the masks of QuickSilver, and the last λ + B
positions are the part x₁ that VOLEHash adds to its output.

The two profiles have the VOLE parameters of FAEST-128s and FAEST-128f, version 2 (`profile`):

| | `Profile::SMALL` | `Profile::FAST` |
|---|---|---|
| name | "faest-v2-128s" | "faest-v2-128f" |
| instances τ | 11 | 16 |
| k | 12 | 8 |
| τ₁, the instances of k bits | 0 | 8 |
| τ − τ₁, the instances of k − 1 bits | 11 | 8 |
| leaves L | 22,528 | 3,072 |
| w_grind | 7 | 8 |
| bits of chall3 that the instances cover, λ − w_grind | 121 | 120 |
| T_open | 102 | 110 |

For an instance i < τ and a leaf j of it (`Profile::depth` and the functions after it):

* depth(i) = k if i < τ₁, else k − 1. Instance i has Nᵢ = 2ᵏ leaves if i < τ₁, else 2ᵏ⁻¹, and
  L = ∑ᵢ Nᵢ.
* leaf_offset(i) = 2ᵏ·i if i < τ₁, else τ₁·2ᵏ + 2ᵏ⁻¹·(i − τ₁): the first leaf of instance i when
  the leaves are listed instance by instance.
* bit_offset(i) = k·i if i < τ₁, else τ₁·k + (k − 1)·(i − τ₁): the first bit of instance i in
  chall3, and its first row of the VOLE correlations.
* pos_in_tree(i, j) = L − 1 + τ·j + i if j < 2ᵏ⁻¹, else L − 1 + τ·2ᵏ⁻¹ + τ₁·(j − 2ᵏ⁻¹) + i: the
  node of the tree that holds the leaf. The instances interleave their leaves over the nodes
  L − 1 to 2L − 2.

**chall3.** chall3 has 16 bytes. It is ground if its bits λ − w_grind to λ − 1 are zero
(`Profile::challenge_is_ground`): byte 15 ANDed with 0xfe is zero under the small profile, and
byte 15 is zero under the fast one. Its lower bits name the leaf of each instance that the opening
leaves closed (`Profile::decode_challenge`): Δᵢ is the integer whose bit b is bit
bit_offset(i) + b of chall3, for b < depth(i). All 128 bits give Δ = ToField(chall3), and Δ[b]
stands for bit b of chall3, the coefficient of xᵇ in Δ.

## Random oracles

Every oracle is SHAKE128 (FIPS 202) of its input followed by one separator byte,
H(s) = SHAKE128(s ‖ separator), of which the first bytes are taken (`oracle`). The separators are
those of faest-rs at λ = 128 (`random_oracles::RandomOracleShake128`).

| oracle | separator | input | output |
|---|---|---|---|
| H0 | 0x00 | iv | 48τ bytes, the keys of LeafHash |
| H1 | 0x01 | the leaf commitments of an instance, or the hashes of the τ instances | 32 bytes |
| H2⁰ | 0x08 | E, the encoding of the statement | 32 bytes, µ |
| H2¹ | 0x09 | µ ‖ com ‖ c ‖ iv_pre | 88 bytes, chall1 |
| H2² | 0x0a | chall1 ‖ ũ ‖ the 128 hashes of the rows ‖ w̃ | 56 bytes, chall2 |
| H2³ | 0x0b | chall2 ‖ ã₀ ‖ … ‖ ã_{d−1} ‖ le32(ctr) | 16 bytes, chall3 |
| H3 | 0x03 | w ‖ µ ‖ ρ | 32 bytes, r ‖ iv_pre |
| H4 | 0x04 | iv_pre ‖ µ | 16 bytes, iv |

H2⁰ to H2³ are `H2^0` to `H2^3` in the code. chall1, 5λ + 64 bits, is the key of VOLEHash, and
chall2, 3λ + 64 bits, the key of ZKHash. The sections below give each input in full.

A statement may also derive field elements from chall2 (`Challenge::coefficients`). The n
elements for a label are ToField of the 16-byte pieces of

SHAKE128("voleith/challenge-coefficients" ‖ le64(|label|) ‖ label ‖ chall2 ‖ 0x20),

element i from byte 16i. The domain string has 30 bytes and no length before it, and the separator
0x20 is one that no oracle of FAEST uses (`cs::challenge_coefficients`).

## The PRG

PRG(key, iv, tweak), for a 16-byte key, a 16-byte iv and a 32-bit tweak, is AES-128 under the key
in counter mode, as faest-rs `prg::PRG128` (`prg`, `aes::counter_block`):

* the base block is iv with its last 4 bytes, the le32 encoding of some n, replaced by
  le32((n + tweak) mod 2³²),
* counter block j is the base block with its first 4 bytes, the le32 encoding of some m, replaced
  by le32((m + j) mod 2³²),
* the output is AES-128 of the counter blocks 0, 1, 2, … one after the other, cut to the length
  needed.

The protocol uses it three ways:

| use | key | tweak | bytes |
|---|---|---|---|
| node α of the tree | K[α] | α | 32 |
| leaf j of instance i | K[pos_in_tree(i, j)] | i + L − 1 | 64 |
| the expansion of a leaf of instance i | its seed sdᵢ,ⱼ | i + 2³¹ | ℓ̂/8 |

## Universal hashes

These are the universal hashes of FAEST v2 at λ = 128 (`uhash`, and the kernels of `field` that it
calls).

**VOLEHash(sd, x)**, for an 88-byte key sd and a byte string x of more than 18 bytes:

1. r₀, r₁, r₂, r₃ = ToField(sd[16j..16j + 16)) for j = 0, 1, 2, 3, and s = ToField(sd[64..80)),
   in GF(2¹²⁸). t = ToField(sd[80..88)) in GF(2⁶⁴).
2. x₀ = x[0..|x| − 18) and x₁ = x[|x| − 18..|x|).
3. x₀ is padded with zero bytes to a multiple of 16 bytes, n blocks. yⱼ = ToField of block j in
   GF(2¹²⁸) for j < n, and zⱼ = ToField of the 8 bytes from byte 8j in GF(2⁶⁴) for j < 2n.
4. h₀ = ∑ⱼ yⱼ·sⁿ⁻¹⁻ʲ in GF(2¹²⁸), and h₁ = ∑ⱼ zⱼ·t²ⁿ⁻¹⁻ʲ in GF(2⁶⁴), over every word of the
   padded x₀, those of the padding too.
5. With h₁ taken as the element of GF(2¹²⁸) of the same integer, h₂ = r₀·h₀ + r₁·h₁ and
   h₃ = r₂·h₀ + r₃·h₁.
6. The output is (ToBits(h₂) ‖ ToBits(h₃)[0..2)) ⊕ x₁: 18 bytes, λ + B bits.

**ZKHash(sd, C₀, …, Cₙ₋₁)**, for a 56-byte key sd and elements Cⱼ of GF(2¹²⁸):
r₀ = ToField(sd[0..16)), r₁ = ToField(sd[16..32)) and s = ToField(sd[32..48)) in GF(2¹²⁸), and
t = ToField(sd[48..56)), of degree below 64 but taken in GF(2¹²⁸). The hash is
r₀·∑ⱼ Cⱼ·sⁿ⁻¹⁻ʲ + r₁·∑ⱼ Cⱼ·tⁿ⁻¹⁻ʲ. FAEST's ZKHash adds a last input x₁ to this, which a proof of
voleith does not use: the masks enter through the polynomial M of QuickSilver instead
(`ZkHasher::linear`).

**LeafHash(uhash, x)**, for a 48-byte key and a 64-byte x: u = ToField(uhash) and
x₁ = ToField(x[16..64)) in GF(2³⁸⁴), x₀ = ToField(x[0..16)), and the hash is ToBits(u·x₀ + x₁),
48 bytes.

## The vector commitment

The batch all-but-one vector commitment of FAEST v2 (`bavc`): one tree of 2L − 1 nodes, whose L
leaves are interleaved over the τ instances. K[α] is the key of node α.

**BAVC.Commit(r, iv)**, for the 16-byte root seed r (`bavc::commit`):

1. K[0] = r, and for α = 0, …, L − 2, K[2α + 1] ‖ K[2α + 2] = PRG(K[α], iv, α).
2. The keys of LeafHash: uhashᵢ = H0(iv)[48i..48i + 48) for i < τ.
3. Each leaf j of each instance i: x = PRG(K[pos_in_tree(i, j)], iv, i + L − 1), 64 bytes. The
   seed of the leaf is sdᵢ,ⱼ = x[0..16), and its commitment comᵢ,ⱼ = LeafHash(uhashᵢ, x).
4. hᵢ = H1(comᵢ,₀ ‖ comᵢ,₁ ‖ …), over the Nᵢ commitments of instance i in order, 32 bytes.
5. com = H1(h₀ ‖ h₁ ‖ …), over the τ hashes in order, 32 bytes.

The prover keeps every node key and every leaf commitment for the opening.

**BAVC.Open** for the hidden leaves Δ₀, …, Δ_{τ−1} (`bavc::open`, `bavc::opening_fits`):

1. The node pos_in_tree(i, Δᵢ) of each instance and all of its ancestors are marked, the parent of
   a node α > 0 being ⌊(α − 1)/2⌋. n_h is the number of marked nodes.
2. The opening fits if n_h < 2τ + T_open. Otherwise the prover tries its next counter.
3. The nodes: for α = L − 2 down to 0, if exactly one of the children 2α + 1 and 2α + 2 is
   marked, the key of the other one. The marked nodes form a tree with τ leaves, so τ − 1 of them
   have two marked children and n_h − 2τ + 1 have one: an opening that fits reveals
   n_h − 2τ + 1 ≤ T_open nodes.
4. The commitments: com_{i,Δᵢ} for i = 0, …, τ − 1.

The opening is encoded as the τ commitments, 48 bytes each, then the nodes, 16 bytes each, then
zero bytes up to T_open nodes: 16·(3τ + T_open) bytes (`Profile::decommitment_bytes`).

**BAVC.Reconstruct**, from the τ commitments and the T_open nodes of a proof
(`bavc::reconstruct`):

1. The hidden leaves pos_in_tree(i, Δᵢ) are marked.
2. For α = L − 2 down to 0, α is marked if one of its children is. If exactly one is, the next
   node of the list is the key of the other child. If the list has no next node, the opening is
   malformed.
3. If a node after those taken has a byte that is not zero, the opening is malformed.
4. For α = 0, …, L − 2 in order, if α is not marked, K[2α + 1] ‖ K[2α + 2] = PRG(K[α], iv, α).
5. Each leaf j ≠ Δᵢ of each instance i gives sdᵢ,ⱼ and comᵢ,ⱼ as in BAVC.Commit, and
   com_{i,Δᵢ} is the commitment of instance i in the proof.
6. hᵢ and com as in BAVC.Commit.

## VOLE correlations

`ConvertToVOLE` of FAEST v2, §5.2 (`vole::commit`, `vole::reconstruct`).

**VOLECommit(r, iv, ℓ̂)**:

1. (com, the node keys and leaf commitments, the seeds sdᵢ,ⱼ) = BAVC.Commit(r, iv).
2. Each leaf seed is expanded: rᵢ,ⱼ = PRG(sdᵢ,ⱼ, iv, i + 2³¹), ℓ̂/8 bytes.
3. For each instance i, uᵢ = ⊕ rᵢ,ⱼ over its Nᵢ leaves, and for b < depth(i), row
   bit_offset(i) + b of V is ⊕ rᵢ,ⱼ over the leaves j whose bit b is 1. V has λ = 128 rows of
   ℓ̂/8 bytes, V[0] to V[127], and its last w_grind rows are zero.
4. u = u₀, and the corrections are cᵢ = uᵢ ⊕ u₀ for i = 1, …, τ − 1, sent as
   c = c₁ ‖ … ‖ c_{τ−1}, (τ − 1)·ℓ̂/8 bytes.

**VOLEReconstruct**, from chall3, the opening, c and iv:

1. com and the seeds sdᵢ,ⱼ, j ≠ Δᵢ, from BAVC.Reconstruct, or a malformed opening.
2. For each instance i and b < depth(i), row bit_offset(i) + b of Q is ⊕ rᵢ,ⱼ over the leaves
   j ≠ Δᵢ for which bit b of j ⊕ Δᵢ is 1, with cᵢ added if i ≥ 1 and bit b of Δᵢ is 1. The last
   w_grind rows of Q are zero.

For a ground chall3, Q[b] = V[b] ⊕ Δ[b]·u for every row b, where Δ[b]·u is u if Δ[b] = 1 and
zero bytes otherwise (`tests/faest_vectors.rs` checks it row by row).

**Columns.** The transposition turns the 128 rows into one element per bit position p
(`vole::transpose`): v(p) is the sum over b < 128 of bitₚ(V[b])·xᵇ, and q(p) the same from Q.
Then q(p) = v(p) + bitₚ(u)·Δ, the VOLE correlation of position p. The protocol uses the positions
p < ℓ + (d − 1)λ.

## Constraints

A statement (`cs::Statement`) gives ℓ (`witness_bits`), d (`degree`), the encoding of the
relation and its public inputs (`write_public`, which must determine the constraints), `prepare`,
which computes from chall2 what the constraints need, and `constraints`, a program that emits the
constraints through an evaluator (`cs::Eval`). The prover and the verifier run the same program.

**Values.** A value is a pair (a, e) of an element of GF(2¹²⁸) and a degree. At a point X, with
the values bᵢ of the witness bits, the operations of `Eval` give these values, each lower degree
lifted by a power of X so that every term is homogeneous:

| operation | value | degree |
|---|---|---|
| `bit(i)` | bᵢ | 1 |
| `byte(a)`, bits a to a + 7 | ∑ₘ βᵐ·bₐ₊ₘ over m < 8 | 1 |
| `constant(γ)` | γ | 0 |
| `constant_bit(γ)` | the lowest bit of γ, as 0 or 1 | 0 |
| `add((a, e), (a′, f))` | a·Xᵐ⁻ᵉ + a′·Xᵐ⁻ᶠ, with m = max(e, f) | m |
| `mul((a, e), (a′, f))` | a·a′ | e + f |
| `scale((a, e), γ)` | γ·a | e |
| `not((a, e))` | a + Xᵉ | e |
| `lift((a, e), g)`, g ≥ e | a·Xᵍ⁻ᵉ | g |

`constrain_zero((a, e))`, which needs e ≤ d, appends the constraint value a·Xᵈ⁻ᵉ: every
constraint is lifted to the degree d. The methods hidden from the API, which the gadgets use, are
in this form a plain call of the gadget's code (`run_kernel`), the value as it is
(`kernel_input`), and lift(constant(γ), g) (`lifted_constant`). The evaluators of `prove` and
`verify` hold the values of the gadgets in a dehomogenized form, for speed, with the same results
(the notes in `cs` above `LanesWith`). `take_vals` and `give_vals` only manage vectors of values.
What the gadgets (`gadgets::keccak`, `gadgets::uov`) constrain is in their code, not on this page.

Three evaluations run the program:

| evaluation | X | bᵢ | `prepare` of |
|---|---|---|---|
| the plain check of the prover | 1 | wᵢ | 56 zero bytes |
| the prover | a variable | wᵢ·X + v(i) | chall2 |
| the verifier | Δ | q(i) + w̃ᵢ·Δ | chall2 |

w̃ = w ⊕ u[0..ℓ/8) is the masked witness of the proof. Since q(i) = v(i) + bitᵢ(u)·Δ and
w̃ᵢ = wᵢ ⊕ bitᵢ(u), the verifier's bᵢ is the prover's at X = Δ.

**The constraint hash.** For the constraint values C₀, …, Cₙ₋₁ in the order emitted, the hash is
Z = ZKHash(chall2, C₀, …, Cₙ₋₁). For the prover every Cⱼ is a polynomial in X of degree at most
d, whose coefficient of Xᵈ is fⱼ(w), the value that constraint j takes at X = 1 with bᵢ = wᵢ. So
Z(X) is the sum of Aₖ·Xᵏ for k = 0, …, d, and its coefficient of Xᵈ is r₀·∑ⱼ fⱼ(w)·sⁿ⁻¹⁻ʲ +
r₁·∑ⱼ fⱼ(w)·tⁿ⁻¹⁻ʲ, zero for a witness that satisfies every constraint.

## The statement hash µ

`proof::hash_mu`. µ = H2⁰(E), 32 bytes, where E is six items, each after its length in le64:

| item | length | bytes |
|---|---|---|
| the tag | 10 | "voleith-v1" |
| the profile | 13 | "faest-v2-128s" or "faest-v2-128f" |
| ℓ | 8 | le64(ℓ) |
| d | 8 | le64(d) |
| the statement | any | public, what `write_public` writes |
| the context | any | ctx, the context of `prove` and `verify` |

So E = le64(10) ‖ "voleith-v1" ‖ le64(13) ‖ name ‖ le64(8) ‖ le64(ℓ) ‖ le64(8) ‖ le64(d) ‖
le64(|public|) ‖ public ‖ le64(|ctx|) ‖ ctx, 87 + |public| + |ctx| bytes. The lengths make the
encoding injective.

## Proving

`proof::prove` (`prove_inner` at λ = 128). The inputs are the profile, the statement, the witness
w of ℓ/8 bytes, the context ctx, and ρ, 32 bytes that the caller's random number generator gives
in one request before anything is hashed. The same ρ gives the same proof, with the feature
`parallel` or without it.

0. **Checks.** d ≥ 2 and ℓ a multiple of 8, else `UnsupportedStatement`. |w| = ℓ/8, else
   `WitnessLength`. The plain check: every constraint must be zero, else
   `WitnessDoesNotSatisfy` with the index of the first that is not. Without the feature `parallel`
   the plain check runs before anything is committed, and with it beside the commitment, which is
   then dropped.
1. **µ and the seeds.** µ = H2⁰(E). r ‖ iv_pre = H3(w ‖ µ ‖ ρ): the root seed r is its first 16
   bytes and iv_pre the other 16. iv = H4(iv_pre ‖ µ).
2. **The VOLE commitment.** VOLECommit(r, iv, ℓ̂) gives com, the node keys and leaf commitments,
   u, the rows of V and c.
3. **The VOLE check.** chall1 = H2¹(µ ‖ com ‖ c ‖ iv_pre). ũ = VOLEHash(chall1, u).
   w̃ = w ⊕ u[0..ℓ/8). chall2 = H2²(chall1 ‖ ũ ‖ VOLEHash(chall1, V[0]) ‖ … ‖
   VOLEHash(chall1, V[127]) ‖ w̃), with the hashes of all 128 rows, the zero rows too. The
   statement's `prepare` runs on chall2.
4. **QuickSilver.** With bᵢ = wᵢ·X + v(i), the constraint hash is Z(X), the sum of Aₖ·Xᵏ for
   k < d, its coefficient of Xᵈ being zero for a witness that satisfies every constraint. For
   k = 0, …, d − 2 the masks are
   * u*ₖ = ToField(u[ℓ/8 + 16k..ℓ/8 + 16k + 16)), the λ bits of u from position ℓ + kλ,
   * v*ₖ = sum_poly(v(ℓ + kλ), v(ℓ + kλ + 1), …, v(ℓ + kλ + 127)),

   and M(X) is the sum of (u*ₖ·X + v*ₖ)·Xᵏ over the same k. Its coefficients are M₀ = v*₀,
   Mₖ = u*ₖ₋₁ + v*ₖ for 0 < k < d − 1, and M_{d−1} = u*_{d−2}. The prover's coefficients are
   ãₖ = Aₖ + Mₖ for k = 0, …, d − 1.
5. **chall3 and the opening.** The prover grinds chall3 ([Grinding](#grinding)), and opens the
   vector commitment with BAVC.Open for the hidden leaves Δᵢ of chall3.

The proof is c ‖ ũ ‖ w̃ ‖ ToBits(ã₁) ‖ … ‖ ToBits(ã_{d−1}) ‖ the encoded opening ‖ chall3 ‖
iv_pre ‖ le32(ctr). ã₀ is not sent.

The code finds A₀ to A_{d−1} by evaluating Z at the d points X = 1, …, d, the integers as
elements, and interpolating (`proof::ProverPasses`, `proof::interpolate`). For a witness that
satisfies every constraint, Z has degree at most d − 1, so these coefficients are those of Z.

## Grinding

`sponge::grind`, `Profile::challenge_is_ground`, `bavc::opening_fits`. The counter ctr is an
integer of 32 bits. For ctr = 0, 1, 2, … in this order:

1. chall3 = H2³(chall2 ‖ ToBits(ã₀) ‖ … ‖ ToBits(ã_{d−1}) ‖ le32(ctr)), 16 bytes.
2. chall3 must be ground.
3. The opening for the hidden leaves Δᵢ of chall3 must fit: n_h < 2τ + T_open (BAVC.Open).

The prover takes the first counter that passes both checks. If none of the 2³² counters does,
`prove` fails with `GrindingFailed`, which the code notes has never been observed. The code hashes
several counters at once but tries them in order, so it finds the least admissible counter, as
one at a time would.

## The proof format

`Shape::proof_bytes`, `Parts::split`. A proof is these fields, one after the other, with no
header:

| field | content | bytes |
|---|---|---|
| c | the corrections c₁ ‖ … ‖ c_{τ−1} | (τ − 1)·ℓ̂/8 |
| ũ | VOLEHash(chall1, u) | 18 |
| w̃ | w ⊕ u[0..ℓ/8), `d` in the code and in FAEST | ℓ/8 |
| ã | ToBits(ã₁) ‖ … ‖ ToBits(ã_{d−1}) | 16·(d − 1) |
| coms | com_{i,Δᵢ} for i = 0, …, τ − 1 | 48τ |
| nodes | the nodes of BAVC.Open in order, then zero bytes | 16·T_open |
| chall3 | | 16 |
| iv_pre | | 16 |
| ctr | le32(ctr) | 4 |

Its length is τ·(ℓ/8 + 16d + 50) + 16·T_open + 36 bytes, which depends only on the profile, ℓ
and d: 11ℓ/8 + 176d + 2,218 under the small profile and 2ℓ + 256d + 2,596 under the fast one.

For ℓ = 32 and d = 2, the statement of products of degree 2 in the tests:

| field | small: offset | small: bytes | fast: offset | fast: bytes |
|---|---|---|---|---|
| c | 0 | 380 | 0 | 570 |
| ũ | 380 | 18 | 570 | 18 |
| w̃ | 398 | 4 | 588 | 4 |
| ã | 402 | 16 | 592 | 16 |
| coms | 418 | 528 | 608 | 768 |
| nodes | 946 | 1,632 | 1,376 | 1,760 |
| chall3 | 2,578 | 16 | 3,136 | 16 |
| iv_pre | 2,594 | 16 | 3,152 | 16 |
| ctr | 2,610 | 4 | 3,168 | 4 |
| total | | 2,614 | | 3,172 |

Other statements of the tests, whose lengths `tests/pinned_proofs.rs` pins:

| statement | ℓ | d | small | fast |
|---|---|---|---|---|
| products of degree 16 | 128 | 16 | 5,210 | 6,948 |
| SHAKE256 preimage, degree 2 | 37,120 | 2 | 53,610 | 77,348 |
| SHAKE256 preimage, degree 16 | 6,720 | 16 | 14,274 | 20,132 |

## Verification

`proof::verify` (`verify_128`). The inputs are the profile, the statement, the context ctx and the
proof. The verifier runs these steps in order, and each check that fails ends it with the error
named:

1. d ≥ 2 and ℓ a multiple of 8, else `UnsupportedStatement`.
2. The proof has the length of `Shape::proof_bytes`, else `ProofLength`.
3. The proof is split into its fields ([The proof format](#the-proof-format)).
4. chall3 is ground, else `ChallengeNotGround`.
5. µ = H2⁰(E) for the statement, the profile and ctx, iv = H4(iv_pre ‖ µ), and the hidden leaves
   Δᵢ of chall3.
6. BAVC.Reconstruct from the fields coms and nodes. If the opening needs more nodes than T_open,
   or a node after those that it needs has a byte that is not zero, `MalformedOpening`.
   VOLEReconstruct then gives com and the rows Q[0] to Q[127].
7. Δ = ToField(chall3). The columns q(p) for p < ℓ + (d − 1)λ, and bᵢ = q(i) + w̃ᵢ·Δ for i < ℓ.
8. chall1 = H2¹(µ ‖ com ‖ c ‖ iv_pre). For each row b, Q̃[b] = VOLEHash(chall1, Q[b]) ⊕ Δ[b]·ũ.
   chall2 = H2²(chall1 ‖ ũ ‖ Q̃[0] ‖ … ‖ Q̃[127] ‖ w̃). The statement's `prepare` runs on chall2.
9. The constraint hash Z(Δ) at X = Δ with these bᵢ, and for k = 0, …, d − 2
   q*ₖ = sum_poly(q(ℓ + kλ), …, q(ℓ + kλ + 127)), from the columns without w̃. ãₖ, for k ≥ 1,
   is ToField of the k-th 16 bytes of the field ã. Then ã₀ = Z(Δ) + S₁ + S₂, with S₁ the sum of
   q*ₖ·Δᵏ over k = 0, …, d − 2 and S₂ the sum of ãₖ·Δᵏ over k = 1, …, d − 1.
10. chall3′ = H2³(chall2 ‖ ToBits(ã₀) ‖ ã ‖ ctr), with the fields ã and ctr as the proof has
    them. The proof is accepted if chall3′ = chall3, else `Rejected`.

For an honest proof, q*ₖ = v*ₖ + u*ₖ·Δ, so S₁ is M(Δ), and ã₀ is the prover's. The VOLE check
and the check of the constraints compare nothing on their own: both reach the comparison of step
10, through chall2 and through ã₀. A proof checked under another context or another statement is
rejected there (`tests/proofs.rs`).

## Differences from FAEST

voleith runs the protocol of FAEST version 2 (§6 of its specification, faest-rs `faest`) with
these changes (the documentation of `proof`, and [How voleith works](design.md)):

1. **A statement in place of the AES one-way function.** The witness has ℓ bits, any multiple of
   8, the statement's code emits the constraints, and its public encoding enters µ. voleith
   implements none of FAEST's AES constraints, so the known answers of FAEST signatures are not
   reproduced ([What is tested](testing.md)).
2. **Constraints of any degree d ≥ 2.** d − 1 masks of λ bits follow the witness in u, so
   ℓ̂ = ℓ + (d − 1)λ + λ + B. The mask polynomial M has d − 1 terms, the proof carries the d − 1
   coefficients ã₁ to ã_{d−1}, and H2³ hashes all d. The length of a proof follows from the
   profile, ℓ and d (`Shape::proof_bytes`). `tests/faest_vectors.rs` reproduces the VOLE vectors
   of faest-rs with rows of 210 bytes, which its comment gives as ℓ̂ = ℓ + 3λ + B of FAEST-128 v2
   with ℓ = 1280, a figure that this page takes from that comment and does not check.
3. **The statement hash µ** hashes the tag "voleith-v1", the profile's name, ℓ, d, the statement's
   public encoding and a context string, each after its length
   ([The statement hash µ](#the-statement-hash-µ)). A proof made under one context is rejected
   under another (`tests/proofs.rs`).
4. **iv = H4(iv_pre ‖ µ)** instead of H4(iv_pre), the first of the two changes of FAEST version 3
   (§1.1 of its specification), against a multi-target attack on the leaf commitments.
5. **chall1 = H2¹(µ ‖ com ‖ c ‖ iv_pre)**: iv_pre is hashed into chall1, the second change of FAEST
   version 3, against malleability through collisions of the 128-bit IV.
6. **Coefficients from chall2.** A statement may derive field elements from chall2 with
   `Challenge::coefficients`, SHAKE128 with the separator 0x20, which no oracle of FAEST uses.

The building blocks are FAEST v2's, and `tests/faest_vectors.rs` reproduces the test vectors of
faest-rs for them byte for byte at λ = 128 under both profiles: the fields and the embedding of
GF(2⁸), the PRG and the leaf commitments, LeafHash, VOLEHash and ZKHash, the commitment, opening
and reconstruction of the vector commitment, and VOLECommit and VOLEReconstruct. The separators
of the oracles, the parameters of the profiles, the decoding of chall3 and its grinding check are
those of faest-rs (`random_oracles::RandomOracleShake128`, `Tau128Small`, `Tau128Fast`, `WGRIND`,
`decode_all_chall_3`, `check_challenge_3`). voleith finds the coefficients Aₖ by evaluating the
constraints at d points and interpolating ([How voleith works](design.md)), which gives the same
coefficients.

## Known answers

* `tests/faest_vectors.rs`: the test vectors of faest-rs, its version 0.3.0 at the commit
  `0109819d2115e87fd57a34c80dccaa6a7a5a9996`, as `tests/data/faest/README.md` lists them.
* The unit test of `oracle`: H0 and H1 against the known answers of faest-rs.
* `tests/pinned_proofs.rs`: the length and the SHA-256 of 20 proofs, of the statements of
  `tests/common/mod.rs` under both profiles, with the context "pinned". The 32 bytes of ρ are the
  first 32 bytes of the generator of the tests for the label "prove " followed by the name of the
  case, such as "prove products, degree 2, faest-v2-128s". That generator is
  SHAKE128("voleith/tests/rng" ‖ le64(|label|) ‖ label), and it also makes the witnesses. This
  case has 2,614 bytes and the SHA-256
  085c5c82ca207f47d776be3a3ef71e3b4be2bde21cff3540669c19d6aa83857e.

## What this page leaves open

* The verifier does not check that ctr is the least admissible counter, which an honest prover
  sends. It accepts any counter for which every step above passes.
* A constraint of degree above d: the plain check of `prove` panics on it, and `verify` checks
  the degree only in debug builds. A statement must not emit one, and this page does not specify
  what verifying with such a statement gives.
* The prover and the verifier must get the same values from `prepare` for the same chall2:
  `Statement::prepare` must be a function of the statement and chall2 alone, as its documentation
  states. voleith cannot check it.
* Beyond the six changes listed in [Differences from FAEST](#differences-from-faest), the code
  does not compare its transcript with FAEST field by field, such as the input of H3
  (w ‖ µ ‖ ρ, with 32 bytes of ρ) or the order of the fields of a proof, and neither does this
  page.
