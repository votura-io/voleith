# Specification

This page specifies the proofs of voleith 0.5 at its security levels λ = 128, 192 and 256 (`L128`,
and `L192` and `L256` since 0.3.1): the proof system, the bytes of a proof, and each place where
they differ from FAEST, version 2 of its specification, and the changes of its version 3 that
voleith adopts: the IV and chall1, and since 0.5.0 the VOLE parameters and the keys of LeafHash of
its default profiles. The levels run the same steps over their own fields and with their own sizes,
which each section gives in terms of λ, with the values at λ = 128 where they help. It aims
to be precise enough to write a verifier that accepts the proofs that voleith accepts and rejects
the others, or a prover whose proofs voleith accepts. The code is the reference, and each section
names the functions that it describes. [How voleith works](design.md) gives the overview.

Proofs under FAEST v2's profiles (`Profile::SMALL_V2`, `Profile::FAST_V2`) are at λ = 128 the same
byte for byte as those of 0.1.0 under its profiles, and proofs under FAEST v3's, the defaults since
0.5.0, the same as those of 0.4.1 under `Profile::SMALL_V3` and `Profile::FAST_V3`.
`tests/pinned_proofs.rs` pins the length and the SHA-256 of 20 of them at each level under each
version's profiles ([Known answers](#known-answers)).

## Conventions

* **Bytes and bits.** For a byte string s, |s| is its length in bytes and s[a..b) its bytes a to
  b − 1. Bit i of s is bit i mod 8 of byte ⌊i/8⌋, bit 0 being the least significant:
  bitᵢ(s) = (s[⌊i/8⌋] >> (i mod 8)) & 1. Every bit string of the protocol has a multiple of 8
  bits and is stored this way. Witness bit i is wᵢ = bitᵢ(w).
* **Operations.** ‖ is concatenation, and ⊕ the XOR of two byte strings of the same length.
  le32(n) and le64(n) are the integer n in 4 and 8 bytes, little endian. A string in quotes, such
  as "voleith-v1", stands for its ASCII bytes, without a terminator.

### Fields

| field | modulus | bytes of an element | use |
|---|---|---|---|
| GF(2¹²⁸) | x¹²⁸ + x⁷ + x² + x + 1 | 16 | the field of λ = 128 |
| GF(2¹⁹²) | x¹⁹² + x⁷ + x² + x + 1 | 24 | the field of λ = 192 |
| GF(2²⁵⁶) | x²⁵⁶ + x¹⁰ + x⁵ + x² + 1 | 32 | the field of λ = 256 |
| GF(2⁶⁴) | x⁶⁴ + x⁴ + x³ + x + 1 | 8 | VOLEHash |
| GF(2³⁸⁴) | x³⁸⁴ + x¹² + x³ + x² + 1 | 48 | LeafHash at λ = 128 |
| GF(2⁵⁷⁶) | x⁵⁷⁶ + x¹³ + x⁴ + x³ + 1 | 72 | LeafHash at λ = 192 |
| GF(2⁷⁶⁸) | x⁷⁶⁸ + x¹⁹ + x¹⁷ + x⁴ + 1 | 96 | LeafHash at λ = 256 |
| GF(2⁸) | x⁸ + x⁴ + x³ + x + 1 | 1 | the field of UOV, embedded |

GF(2^λ) is the field of the level, and GF(2^{3λ}) that of its LeafHash. An element is a polynomial
in x over GF(2). ToField reads a byte string as one, ToField(s) = ∑ᵢ bitᵢ(s)·xⁱ, so that the bytes
are the little-endian encoding of the integer whose bit i is the coefficient of xⁱ. ToBits is its
inverse, in the bytes of the field. Addition is XOR. An integer n taken as an element of GF(2^λ) is
the element of that integer: 3 is x + 1, for instance (`field::Gf128`, `Gf192` and `Gf256`, their
`from_le_bytes` and `to_le_bytes`).

GF(2⁸) is embedded into GF(2^λ) as FAEST embeds it, as a field homomorphism:
embed(b) = ∑ᵢ bitᵢ(b)·βⁱ over i < 8, with β⁰ = 1 and β¹ to β⁷ these elements (`Field::ALPHA`), as
integers in hexadecimal. At λ = 128:

| power | element |
|---|---|
| β¹ | 0x053d8555a9979a1ca13fe8ac5560ce0d |
| β² | 0x4cf4b7439cbfbb84ec7759ca3488aee1 |
| β³ | 0x35ad604f7d51d2c6bfcf02ae363946a8 |
| β⁴ | 0x0dcb364640a222fe6b8330483c2e9849 |
| β⁵ | 0x549810e11a88dea5252b49277b1b82b4 |
| β⁶ | 0xd681a5686c0c1f75c72bf2ef2521ff22 |
| β⁷ | 0x0950311a4fb78fe07a7a8e94e136f9bc |

At λ = 192:

| power | element |
|---|---|
| β¹ | 0x310bc8140e6b3662e665d76c966ebdeaccc8a3d56f389763 |
| β² | 0xda933726d491db347bf61f19d5633f26b233619e7cf450bb |
| β³ | 0x0c3b0d703c754ef68232e37706328d199c6d2c13f5398a0d |
| β⁴ | 0x45ec519c94bc12517a5542ab0058d22edd20747cbd2bf75d |
| β⁵ | 0xd67d146a4ba6704508168cb767debe84d8d50ce28ace2bf8 |
| β⁶ | 0x29a6bd5f696cea43f3eaf7ae5fd72048970f9c76eed5e1ba |
| β⁷ | 0xc77c56540f87c4b06019fd623906e9d3f5945dc265068571 |

At λ = 256:

| power | element |
|---|---|
| β¹ | 0x04c9a8cf20c95833df229845f8f1e16abed68d38a0474e67969788420bdefee7 |
| β² | 0x064e4d699c5b4af1d14a0d376c00b0ea2ba5c48d2c42072fa95af52ad52289c1 |
| β³ | 0x6195e3db7011f68dfb96573fad3fac101771831e533b0f5755dab3833f809d1d |
| β⁴ | 0x56c24fd64f7688382a0778b6489ea03f752758911a30e3f6de010519b01bcdd5 |
| β⁵ | 0x22270b6d71574ffc2fbe09947d49a9811bc4dbd440f1848298c2f529e98a30b6 |
| β⁶ | 0xc03d372fd1fa29f3f001253ff2991f7eaced66c666f1afbc9e75afb9de44670b |
| β⁷ | 0x133eea09d26b7bb82f652b2af4e815455237c4d625b86f0dba43b698b332e88b |

At each level β¹ is a root of x⁸ + x⁴ + x³ + x + 1 and the others are its powers, so that the
embedding is a homomorphism (the tests of `field`): of the eight roots in GF(2^λ), the one whose
embedding gives faest-rs's vectors, found with SageMath, which also gives the constants of
λ = 128.
sum_poly(v₀, …, v_{λ−1}) = ∑ᵢ vᵢ·xⁱ combines λ elements of GF(2^λ) into one (`Field::sum_poly`).

## Parameters

λ is 128, 192 or 256, the level's `Level::LAMBDA`, and B = 16 (`uhash::B_BITS`). A statement fixes
ℓ, its number of witness bits, a multiple of 8, and d ≥ 2, the degree of its constraints. The
vector u and every row of the VOLE correlations have

ℓ̂ = ℓ + (d − 1)λ + λ + B bits, that is ℓ̂/8 = ℓ/8 + (λ/8)·d + 2 bytes (`Shape::lhat_bytes`): 16d,
24d or 32d bytes besides the witness and the 2.

Their bit positions form three parts: the positions below ℓ mask the witness, the d − 1 blocks of
λ positions from ℓ + kλ, for k = 0, …, d − 2, are the masks of QuickSilver, and the last λ + B
positions are the part x₁ that VOLEHash adds to its output.

The two profiles of each level have the VOLE parameters of FAEST-λs and FAEST-λf, version 3 (Table
3.2 of its specification, `profile`, `Profile::SMALL` and `Profile::FAST`, since 0.5.0), whose
vector commitment keys the leaves of every instance with the same key of LeafHash ([The vector
commitment](#the-vector-commitment)):

| | 128s | 128f | 192s | 192f | 256s | 256f |
|---|---|---|---|---|---|---|
| name | "faest-v3-128s" | "faest-v3-128f" | "faest-v3-192s" | "faest-v3-192f" | "faest-v3-256s" | "faest-v3-256f" |
| instances τ | 11 | 17 | 16 | 24 | 22 | 33 |
| k | 12 | 8 | 12 | 8 | 12 | 8 |
| τ₁, the instances of k bits | 0 | 1 | 4 | 16 | 8 | 17 |
| τ − τ₁, the instances of k − 1 bits | 11 | 16 | 12 | 8 | 14 | 16 |
| leaves L | 22,528 | 2,304 | 40,960 | 5,120 | 61,440 | 6,400 |
| w_grind | 7 | 8 | 12 | 8 | 6 | 8 |
| bits of chall3 that the instances cover, λ − w_grind | 121 | 120 | 180 | 184 | 250 | 248 |
| T_open | 102 | 108 | 162 | 163 | 225 | 229 |

Each level keeps the profiles of FAEST v2, the defaults before 0.5.0 (`Profile::SMALL_V2` and
`Profile::FAST_V2`), so that the proofs made with them still verify. Their vector commitment keys
the leaves of each instance with a key of their own. Their parameters are those of version 3 but
where this table gives others:

| | 128s | 128f | 192s | 192f | 256s | 256f |
|---|---|---|---|---|---|---|
| name | "faest-v2-128s" | "faest-v2-128f" | "faest-v2-192s" | "faest-v2-192f" | "faest-v2-256s" | "faest-v2-256f" |
| instances τ | 11 | 16 | 16 | 24 | 22 | 32 |
| τ₁, the instances of k bits | 0 | 8 | 4 | 16 | 8 | 24 |
| τ − τ₁, the instances of k − 1 bits | 11 | 8 | 12 | 8 | 14 | 8 |
| leaves L | 22,528 | 3,072 | 40,960 | 5,120 | 61,440 | 7,168 |
| T_open | 102 | 110 | 162 | 163 | 245 | 246 |

The profile's name enters the hash of the statement ([The statement hash µ](#the-statement-hash-µ)),
so that a proof made under one profile does not verify under another, even where their parameters
agree.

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

**chall3.** chall3 has λ/8 bytes. It is ground if its bits λ − w_grind to λ − 1 are zero
(`Profile::challenge_is_ground`): at λ = 128, byte 15 ANDed with 0xfe is zero under the small
profile, and byte 15 is zero under the fast one. Its lower bits name the leaf of each instance that
the opening leaves closed (`Profile::decode_challenge`): Δᵢ is the integer whose bit b is bit
bit_offset(i) + b of chall3, for b < depth(i). All λ bits give Δ = ToField(chall3) in GF(2^λ), and
Δ[b] stands for bit b of chall3, the coefficient of xᵇ in Δ.

## Random oracles

Every oracle is an extendable-output function of FIPS 202 of its input followed by one separator
byte, H(s) = XOF(s ‖ separator), of which the first bytes are taken (`oracle`): SHAKE128 at
λ = 128 and SHAKE256 at 192 and 256 (`Level::Xof`). The separators are those of faest-rs at every
level (`random_oracles::RandomOracleShake128` and `RandomOracleShake256`).

| oracle | separator | input | output | at λ = 128, 192, 256 |
|---|---|---|---|---|
| H0 | 0x00 | iv | (3λ/8)·τ bytes, the keys of LeafHash | 48τ, 72τ, 96τ |
| H1 | 0x01 | the leaf commitments of an instance, or the hashes of the τ instances | 2λ/8 bytes | 32, 48, 64 |
| H2⁰ | 0x08 | E, the encoding of the statement | 2λ/8 bytes, µ | 32, 48, 64 |
| H2¹ | 0x09 | µ ‖ com ‖ c ‖ iv_pre | 5λ/8 + 8 bytes, chall1 | 88, 128, 168 |
| H2² | 0x0a | chall1 ‖ ũ ‖ the λ hashes of the rows ‖ w̃ | 3λ/8 + 8 bytes, chall2 | 56, 80, 104 |
| H2³ | 0x0b | chall2 ‖ ã₀ ‖ … ‖ ã_{d−1} ‖ le32(ctr) | λ/8 bytes, chall3 | 16, 24, 32 |
| H3 | 0x03 | w ‖ µ ‖ ρ | λ/8 + 16 bytes, r ‖ iv_pre | 32, 40, 48 |
| H4 | 0x04 | iv_pre ‖ µ | 16 bytes, iv | 16 at every level |

H2⁰ to H2³ are `H2^0` to `H2^3` in the code. chall1, 5λ + 64 bits, is the key of VOLEHash, and
chall2, 3λ + 64 bits, the key of ZKHash. The sections below give each input in full.

A statement may also derive field elements from chall2 (`Challenge::coefficients`). The n
elements for a label are ToField of the (λ/8)-byte pieces of

XOF("voleith/challenge-coefficients" ‖ le64(|label|) ‖ label ‖ chall2 ‖ 0x20),

element i from byte (λ/8)·i, with the level's XOF (SHAKE128 at λ = 128, SHAKE256 at 192 and 256).
The domain string has 30 bytes and no length before it, and the separator 0x20 is one that no
oracle of FAEST uses (`cs::challenge_coefficients`).

## The PRG

PRG(key, iv, tweak), for a (λ/8)-byte key, a 16-byte iv and a 32-bit tweak, is AES-λ under the
key in counter mode (AES-128, AES-192 or AES-256), as faest-rs `prg::PRG128`, `PRG192` and
`PRG256` (`prg`, `aes`, `aes::wide`, `aes::counter_block`):

* the base block is iv with its last 4 bytes, the le32 encoding of some n, replaced by
  le32((n + tweak) mod 2³²),
* counter block j is the base block with its first 4 bytes, the le32 encoding of some m, replaced
  by le32((m + j) mod 2³²),
* the output is AES-λ of the counter blocks 0, 1, 2, … one after the other, 16 bytes each, cut to
  the length needed.

The protocol uses it three ways:

| use | key | tweak | bytes | at λ = 128, 192, 256 |
|---|---|---|---|---|
| node α of the tree | K[α] | α | 2λ/8 | 32, 48, 64 |
| leaf j of instance i | K[pos_in_tree(i, j)] | i + L − 1 | 4λ/8 | 64, 96, 128 |
| the expansion of a leaf of instance i | its seed sdᵢ,ⱼ | i + 2³¹ | ℓ̂/8 | |

## Universal hashes

These are the universal hashes of FAEST v2 at each level (`uhash`, `uhash::wide`, and the kernels
of `field` that they call). With n′ = λ/8, the bytes of an element of GF(2^λ):

**VOLEHash(sd, x)**, for a key sd of 5n′ + 8 bytes and a byte string x of more than n′ + 2 bytes:

1. r₀, r₁, r₂, r₃ = ToField(sd[n′j..n′j + n′)) for j = 0, 1, 2, 3, and s = ToField(sd[4n′..5n′)),
   in GF(2^λ). t = ToField(sd[5n′..5n′ + 8)) in GF(2⁶⁴).
2. x₀ = x[0..|x| − n′ − 2) and x₁ = x[|x| − n′ − 2..|x|).
3. x₀ is padded with zero bytes to a multiple of n′ bytes, n blocks. yⱼ = ToField of block j in
   GF(2^λ) for j < n, and zⱼ = ToField of the 8 bytes from byte 8j in GF(2⁶⁴) for
   j < m = n·n′/8.
4. h₀ = ∑ⱼ yⱼ·sⁿ⁻¹⁻ʲ in GF(2^λ), and h₁ = ∑ⱼ zⱼ·tᵐ⁻¹⁻ʲ in GF(2⁶⁴), over every word of the padded
   x₀, those of the padding too.
5. With h₁ taken as the element of GF(2^λ) of the same integer, h₂ = r₀·h₀ + r₁·h₁ and
   h₃ = r₂·h₀ + r₃·h₁.
6. The output is (ToBits(h₂) ‖ ToBits(h₃)[0..2)) ⊕ x₁: n′ + 2 bytes, λ + B bits (18, 26 or 34).

**ZKHash(sd, C₀, …, Cₙ₋₁)**, for a key sd of 3n′ + 8 bytes and elements Cⱼ of GF(2^λ):
r₀ = ToField(sd[0..n′)), r₁ = ToField(sd[n′..2n′)) and s = ToField(sd[2n′..3n′)) in GF(2^λ), and
t = ToField(sd[3n′..3n′ + 8)), of degree below 64 but taken in GF(2^λ). The hash is
r₀·∑ⱼ Cⱼ·sⁿ⁻¹⁻ʲ + r₁·∑ⱼ Cⱼ·tⁿ⁻¹⁻ʲ. FAEST's ZKHash adds a last input x₁ to this, which a proof of
voleith does not use: the masks enter through the polynomial M of QuickSilver instead
(`ZkHasher::linear`).

**LeafHash(uhash, x)**, for a key of 3n′ bytes and an x of 4n′ bytes: u = ToField(uhash) and
x₁ = ToField(x[n′..4n′)) in GF(2^{3λ}), x₀ = ToField(x[0..n′)), and the hash is
ToBits(u·x₀ + x₁), 3n′ bytes: 48, 72 or 96.

## The vector commitment

The batch all-but-one vector commitment of FAEST v2 (`bavc`): one tree of 2L − 1 nodes, whose L
leaves are interleaved over the τ instances. K[α] is the key of node α.

**BAVC.Commit(r, iv)**, for the root seed r of λ/8 bytes (`bavc::commit`):

1. K[0] = r, and for α = 0, …, L − 2, K[2α + 1] ‖ K[2α + 2] = PRG(K[α], iv, α), each key λ/8
   bytes.
2. The keys of LeafHash: under FAEST v3's profiles, the defaults, every instance takes the same,
   uhashᵢ = H0(iv)[0..3λ/8), as FAEST v3 does. Under FAEST v2's, uhashᵢ =
   H0(iv)[(3λ/8)·i..(3λ/8)·(i + 1)) for i < τ.
3. Each leaf j of each instance i: x = PRG(K[pos_in_tree(i, j)], iv, i + L − 1), 4λ/8 bytes. The
   seed of the leaf is sdᵢ,ⱼ = x[0..λ/8), and its commitment comᵢ,ⱼ = LeafHash(uhashᵢ, x), 3λ/8
   bytes.
4. hᵢ = H1(comᵢ,₀ ‖ comᵢ,₁ ‖ …), over the Nᵢ commitments of instance i in order, 2λ/8 bytes.
5. com = H1(h₀ ‖ h₁ ‖ …), over the τ hashes in order, 2λ/8 bytes.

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

The opening is encoded as the τ commitments, 3λ/8 bytes each, then the nodes, λ/8 bytes each, then
zero bytes up to T_open nodes: (λ/8)·(3τ + T_open) bytes (`Profile::decommitment_bytes`).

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
   bit_offset(i) + b of V is ⊕ rᵢ,ⱼ over the leaves j whose bit b is 1. V has λ rows of ℓ̂/8
   bytes, V[0] to V[λ − 1], and its last w_grind rows are zero.
4. u = u₀, and the corrections are cᵢ = uᵢ ⊕ u₀ for i = 1, …, τ − 1, sent as
   c = c₁ ‖ … ‖ c_{τ−1}, (τ − 1)·ℓ̂/8 bytes.

**VOLEReconstruct**, from chall3, the opening, c and iv:

1. com and the seeds sdᵢ,ⱼ, j ≠ Δᵢ, from BAVC.Reconstruct, or a malformed opening.
2. For each instance i and b < depth(i), row bit_offset(i) + b of Q is ⊕ rᵢ,ⱼ over the leaves
   j ≠ Δᵢ for which bit b of j ⊕ Δᵢ is 1, with cᵢ added if i ≥ 1 and bit b of Δᵢ is 1. The last
   w_grind rows of Q are zero.

For a ground chall3, Q[b] = V[b] ⊕ Δ[b]·u for every row b, where Δ[b]·u is u if Δ[b] = 1 and
zero bytes otherwise (`tests/faest_vectors.rs` checks it row by row).

**Columns.** The transposition turns the λ rows into one element of GF(2^λ) per bit position p
(`Level::transpose`): v(p) is the sum over b < λ of bitₚ(V[b])·xᵇ, and q(p) the same from Q.
Then q(p) = v(p) + bitₚ(u)·Δ, the VOLE correlation of position p. The protocol uses the positions
p < ℓ + (d − 1)λ.

## Constraints

A statement (`cs::Statement`) gives ℓ (`witness_bits`), d (`degree`), the encoding of the
relation and its public inputs (`write_public`, which must determine the constraints), `prepare`,
which computes from chall2 what the constraints need, and `constraints`, a program that emits the
constraints through an evaluator (`cs::Eval`). The prover and the verifier run the same program.

**Values.** A value is a pair (a, e) of an element of GF(2^λ) and a degree. At a point X, with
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
| the plain check of the prover | 1 | wᵢ | 3λ/8 + 8 zero bytes |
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

`proof::hash_mu`. µ = H2⁰(E), 2λ/8 bytes, where E is six items, each after its length in le64:

| item | length | bytes |
|---|---|---|
| the tag | 10 | "voleith-v1" |
| the profile | 13 | its name, such as "faest-v3-128s" ([Parameters](#parameters)) |
| ℓ | 8 | le64(ℓ) |
| d | 8 | le64(d) |
| the statement | any | public, what `write_public` writes |
| the context | any | ctx, the context of `prove` and `verify` |

So E = le64(10) ‖ "voleith-v1" ‖ le64(13) ‖ name ‖ le64(8) ‖ le64(ℓ) ‖ le64(8) ‖ le64(d) ‖
le64(|public|) ‖ public ‖ le64(|ctx|) ‖ ctx, 87 + |public| + |ctx| bytes. The lengths make the
encoding injective.

## Proving

`proof::prove` (`prove_inner`). The inputs are the profile, the statement, the witness
w of ℓ/8 bytes, the context ctx, and ρ, 32 bytes that the caller's random number generator gives
in one request before anything is hashed. The same ρ gives the same proof, with the feature
`parallel` or without it.

0. **Checks.** d ≥ 2 and ℓ a multiple of 8, else `UnsupportedStatement`. |w| = ℓ/8, else
   `WitnessLength`. The plain check: every constraint must be zero, else
   `WitnessDoesNotSatisfy` with the index of the first that is not. Without the feature `parallel`
   the plain check runs before anything is committed, and with it beside the commitment, which is
   then dropped.
1. **µ and the seeds.** µ = H2⁰(E). r ‖ iv_pre = H3(w ‖ µ ‖ ρ): the root seed r is its first λ/8
   bytes and iv_pre the other 16. iv = H4(iv_pre ‖ µ).
2. **The VOLE commitment.** VOLECommit(r, iv, ℓ̂) gives com, the node keys and leaf commitments,
   u, the rows of V and c.
3. **The VOLE check.** chall1 = H2¹(µ ‖ com ‖ c ‖ iv_pre). ũ = VOLEHash(chall1, u).
   w̃ = w ⊕ u[0..ℓ/8). chall2 = H2²(chall1 ‖ ũ ‖ VOLEHash(chall1, V[0]) ‖ … ‖
   VOLEHash(chall1, V[λ − 1]) ‖ w̃), with the hashes of all λ rows, the zero rows too. The
   statement's `prepare` runs on chall2.
4. **QuickSilver.** With bᵢ = wᵢ·X + v(i), the constraint hash is Z(X), the sum of Aₖ·Xᵏ for
   k < d, its coefficient of Xᵈ being zero for a witness that satisfies every constraint. For
   k = 0, …, d − 2 the masks are
   * u*ₖ = ToField(u[ℓ/8 + (λ/8)·k..ℓ/8 + (λ/8)·(k + 1))), the λ bits of u from position
     ℓ + kλ,
   * v*ₖ = sum_poly(v(ℓ + kλ), v(ℓ + kλ + 1), …, v(ℓ + kλ + λ − 1)),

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

1. chall3 = H2³(chall2 ‖ ToBits(ã₀) ‖ … ‖ ToBits(ã_{d−1}) ‖ le32(ctr)), λ/8 bytes.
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
| ũ | VOLEHash(chall1, u) | λ/8 + 2 |
| w̃ | w ⊕ u[0..ℓ/8), `d` in the code and in FAEST | ℓ/8 |
| ã | ToBits(ã₁) ‖ … ‖ ToBits(ã_{d−1}) | (λ/8)·(d − 1) |
| coms | com_{i,Δᵢ} for i = 0, …, τ − 1 | (3λ/8)·τ |
| nodes | the nodes of BAVC.Open in order, then zero bytes | (λ/8)·T_open |
| chall3 | | λ/8 |
| iv_pre | | 16 |
| ctr | le32(ctr) | 4 |

Its length is τ·(ℓ/8 + (λ/8)·d + 2 + 3λ/8) + (λ/8)·(T_open + 1) + 20 bytes, which depends only on
the profile, ℓ and d:

| profile | bytes |
|---|---|
| 128s | 11ℓ/8 + 176d + 2,218 |
| 128f | 17ℓ/8 + 272d + 2,614 |
| 192s | 2ℓ + 384d + 5,116 |
| 192f | 3ℓ + 576d + 5,732 |
| 256s | 11ℓ/4 + 704d + 9,408 |
| 256f | 33ℓ/8 + 1,056d + 10,614 |
| 128f v2 | 2ℓ + 256d + 2,596 |
| 256s v2 | 11ℓ/4 + 704d + 10,048 |
| 256f v2 | 4ℓ + 1,024d + 11,060 |

FAEST v2's other profiles, 128s, 192s and 192f, have the lengths of version 3's.

For ℓ = 32 and d = 2, the statement of products of degree 2 in the tests, at λ = 128:

| field | small: offset | small: bytes | fast: offset | fast: bytes |
|---|---|---|---|---|
| c | 0 | 380 | 0 | 608 |
| ũ | 380 | 18 | 608 | 18 |
| w̃ | 398 | 4 | 626 | 4 |
| ã | 402 | 16 | 630 | 16 |
| coms | 418 | 528 | 646 | 816 |
| nodes | 946 | 1,632 | 1,462 | 1,728 |
| chall3 | 2,578 | 16 | 3,190 | 16 |
| iv_pre | 2,594 | 16 | 3,206 | 16 |
| ctr | 2,610 | 4 | 3,222 | 4 |
| total | | 2,614 | | 3,226 |

Other statements of the tests, whose lengths `tests/pinned_proofs.rs` pins, which the formula
above gives:

| statement | ℓ | d | 128s | 128f | 192s | 192f | 256s | 256f |
|---|---|---|---|---|---|---|---|---|
| products of degree 2 | 32 | 2 | 2,614 | 3,226 | 5,948 | 6,980 | 10,904 | 12,858 |
| products of degree 16 | 128 | 16 | 5,210 | 7,238 | 11,516 | 15,332 | 21,024 | 28,038 |
| SHAKE256 preimage, degree 2 | 37,120 | 2 | 53,610 | 82,038 | 80,124 | 118,244 | 112,896 | 165,846 |
| SHAKE256 preimage, degree 16 | 6,720 | 16 | 14,274 | 21,246 | 24,700 | 35,108 | 39,152 | 55,230 |

Under FAEST v2's profiles a proof has the same length at 128s, 192s and 192f, ℓ/8 + 16d + 18
bytes fewer at 128f (one instance fewer, two more nodes), 640 bytes more at 256s (twenty more
nodes), and ℓ/8 + 32d − 446 bytes fewer at 256f (one instance fewer, seventeen more nodes): 378
bytes more for the products of degree 2, and fewer for the other three.

## Verification

`proof::verify` (`verify_body`). The inputs are the profile, the statement, the context ctx and the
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
   VOLEReconstruct then gives com and the rows Q[0] to Q[λ − 1].
7. Δ = ToField(chall3). The columns q(p) for p < ℓ + (d − 1)λ, and bᵢ = q(i) + w̃ᵢ·Δ for i < ℓ.
8. chall1 = H2¹(µ ‖ com ‖ c ‖ iv_pre). For each row b, Q̃[b] = VOLEHash(chall1, Q[b]) ⊕ Δ[b]·ũ.
   chall2 = H2²(chall1 ‖ ũ ‖ Q̃[0] ‖ … ‖ Q̃[λ − 1] ‖ w̃). The statement's `prepare` runs on chall2.
9. The constraint hash Z(Δ) at X = Δ with these bᵢ, and for k = 0, …, d − 2
   q*ₖ = sum_poly(q(ℓ + kλ), …, q(ℓ + kλ + λ − 1)), from the columns without w̃. ãₖ, for k ≥ 1,
   is ToField of the k-th λ/8 bytes of the field ã. Then ã₀ = Z(Δ) + S₁ + S₂, with S₁ the sum of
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
   8, the statement's code emits the constraints, and its public encoding enters µ. FAEST's own
   signatures, version 3, are `voleith::faest`, and FAEST-EM's `voleith::faest::em`, which follow
   its specification to the byte and reproduce its known answers ([FAEST v3 and FAEST-EM v3
   signatures](faest.md)): this page is about voleith's proofs.
2. **Constraints of any degree d ≥ 2.** d − 1 masks of λ bits follow the witness in u, so
   ℓ̂ = ℓ + (d − 1)λ + λ + B. The mask polynomial M has d − 1 terms, the proof carries the d − 1
   coefficients ã₁ to ã_{d−1}, and H2³ hashes all d. The length of a proof follows from the
   profile, ℓ and d (`Shape::proof_bytes`). `tests/faest_vectors.rs` reproduces the VOLE vectors
   of faest-rs with rows of 210, 386 and 486 bytes at λ = 128, 192 and 256, ℓ̂ = ℓ + 3λ + B with
   ℓ of 160, 312 and 388 bytes, the witnesses of FAEST v2 at those levels by the comment of
   faest-rs's test, a figure that this page takes from that comment and does not check.
3. **The statement hash µ** hashes the tag "voleith-v1", the profile's name, ℓ, d, the statement's
   public encoding and a context string, each after its length
   ([The statement hash µ](#the-statement-hash-µ)). A proof made under one context is rejected
   under another (`tests/proofs.rs`).
4. **iv = H4(iv_pre ‖ µ)** instead of H4(iv_pre), the first of the two changes of FAEST version 3
   (§1.1 of its specification), against a multi-target attack on the leaf commitments.
5. **chall1 = H2¹(µ ‖ com ‖ c ‖ iv_pre)**: iv_pre is hashed into chall1, the second change of FAEST
   version 3, against malleability through collisions of the 128-bit IV.
6. **Coefficients from chall2.** A statement may derive field elements from chall2 with
   `Challenge::coefficients`, the level's XOF with the separator 0x20, which no oracle of FAEST
   uses.
7. **FAEST v3's VOLE parameters.** Since 0.5.0 the default profiles, `Profile::SMALL` and
   `Profile::FAST`, have the parameters of FAEST-λs and FAEST-λf version 3 (Table 3.2 of its
   specification) and key every leaf's LeafHash with the same key, H0(iv)[0..3λ/8), as FAEST v3
   does ([Parameters](#parameters)). FAEST v2's profiles stay, as `Profile::SMALL_V2` and
   `Profile::FAST_V2`.

The building blocks are FAEST v2's, and `tests/faest_vectors.rs` reproduces the test vectors of
faest-rs for them byte for byte at every level under both profiles of FAEST v2: the fields and the
embedding of GF(2⁸), the PRG and the leaf commitments, LeafHash, VOLEHash and ZKHash, the
commitment, opening and reconstruction of the vector commitment, and VOLECommit and VOLEReconstruct.
The separators of the oracles, the parameters of FAEST v2's profiles, the decoding of chall3 and its
grinding check are those of faest-rs (`random_oracles::RandomOracleShake128` and
`RandomOracleShake256`, `Tau128Small` to `Tau256Fast`, `WGRIND`, `decode_all_chall_3`,
`check_challenge_3`), and the parameters of FAEST v3's profiles those of Table 3.2 of its
specification. voleith finds the coefficients Aₖ by evaluating the constraints at d points and
interpolating ([How voleith works](design.md)), which gives the same coefficients.

## Known answers

* `tests/faest_vectors.rs`: the test vectors of faest-rs, its version 0.3.0 at the commit
  `0109819d2115e87fd57a34c80dccaa6a7a5a9996`, as `tests/data/faest/README.md` lists them.
* The unit tests of `oracle`: H0 and H1 against the known answers of faest-rs over SHAKE128, and
  H1 over SHAKE256.
* `tests/pinned_proofs.rs`: the length and the SHA-256 of 20 proofs at each level under the profiles
  of FAEST v3 and 20 under those of FAEST v2, of the statements of `tests/common/mod.rs`, with the
  context "pinned" and the UOV parameters of the level (uov-Ip at λ = 128, uov-III at 192, uov-V at
  256). The 32 bytes of ρ are the first 32 bytes of the generator of the tests for the label
  "prove " followed by the name of the case, such as "prove products, degree 2, faest-v3-128s". That
  generator is SHAKE128("voleith/tests/rng" ‖ le64(|label|) ‖ label), and it also makes the
  witnesses. This case has 2,614 bytes and the SHA-256
  989ede3ee8c70eb1641c962d133e4e16182edd419c047a4d11c33616915d43e9, and under FAEST v2's profile,
  "faest-v2-128s", 085c5c82ca207f47d776be3a3ef71e3b4be2bde21cff3540669c19d6aa83857e.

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
