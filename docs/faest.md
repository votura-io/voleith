# FAEST v3 signatures

voleith signs and verifies with FAEST version 3, the post-quantum signature scheme of the third
round of NIST's call for additional signatures ("FAEST v3: Algorithm Specifications", version
3.0), at its six parameter sets FAEST-128s, 128f, 192s, 192f, 256s and 256f. Its keys and
signatures are those of the specification and of its reference implementation byte for byte: the
known answers of the submission are reproduced ([Known answers](#known-answers)). FAEST-EM, the six
sets of the specification on the Even-Mansour construction, are not implemented yet.

## Usage

```rust
use voleith::faest::{self, ParameterSet};
use voleith::L128;
use rand::rngs::SysRng;
use voleith::rand_core::UnwrapErr;

let mut rng = UnwrapErr(SysRng);
let (sk, pk) = faest::keygen::<L128, _>(&mut rng);
let set = ParameterSet::<L128>::FAST; // FAEST-128f
let signature = faest::sign(&set, &sk, b"message", &mut rng)?;
faest::verify(&set, &pk, b"message", &signature)?;
```

* **Keys.** A `SecretKey<L>` is FAEST's encoding `x ‖ k`: the input `x` of the one-way function
  (16 bytes) and the AES key `k` (λ/8 bytes). A `PublicKey<L>` is `x ‖ y`, with `y` the output of
  the one-way function (16 bytes at λ = 128, 32 at 192 and 256). `from_bytes` and `as_bytes`
  convert them. A key pair of a level serves both parameter sets of the level. `SecretKey` wipes
  itself when it is dropped, with the feature `zeroize`.
* **Randomness.** `keygen` asks its generator for λ/8 bytes for `k`, again while bits 0 and 1 of
  `k` are both set, then 16 bytes for `x`. `sign` asks for λ/8 bytes of randomness ρ. These are the
  requests of the reference implementation, so a generator that answers them as NIST's DRBG does
  gives its known answers. `sign_with_randomness` takes ρ instead, of any length, and an empty ρ
  gives FAEST's deterministic signatures.
* **Errors.** `verify` returns `Error::ProofLength`, `Error::ChallengeNotGround`,
  `Error::MalformedOpening` or `Error::Rejected`. `sign` returns `Error::GrindingFailed` if no
  counter of 32 bits gives an admissible challenge, which was never observed.
  `SecretKey::from_bytes` returns `Error::KeyLength`, or `Error::InvalidKey` for an AES key whose
  bits 0 and 1 are both set, which FAEST's key generation never makes.

## The parameter sets

The parameters of Table 3.2 of the specification:

| set | τ | `w_grind` | `T_open` | witness bits ℓ | AND gates `n_mult` | signature | public key | secret key |
|---|---|---|---|---|---|---|---|---|
| FAEST-128s | 11 | 7 | 102 | 960 | 312 | 4,066 B | 32 B | 32 B |
| FAEST-128f | 17 | 8 | 108 | 960 | 312 | 5,170 B | 32 B | 32 B |
| FAEST-192s | 16 | 12 | 162 | 1,728 | 504 | 9,410 B | 48 B | 40 B |
| FAEST-192f | 24 | 8 | 163 | 1,728 | 504 | 11,738 B | 48 B | 40 B |
| FAEST-256s | 22 | 6 | 225 | 2,208 | 696 | 16,626 B | 48 B | 48 B |
| FAEST-256f | 33 | 8 | 229 | 2,208 | 704 | 20,856 B | 48 B | 48 B |

The one-way function is AES-128 over one block at λ = 128, and AES-192 or AES-256 over two
blocks at 192 and 256, the second of input `x ⊕ 1`.

## How a signature is made

A signature follows Fig. 8.2 of the specification. Most of its parts are voleith's own, those of
its proofs:

* the PRG, the vector commitment and its opening, `ConvertToVOLE`, `ZKHash`, the random oracles
  and the grinding of `chall3`
* the passes of the prover over the constraints at d points and their interpolation, and the
  evaluation of the verifier at Δ ([How voleith works](design.md))

FAEST v3 differs from the version 2 building blocks of voleith's proofs in four places, which
`voleith::faest` adds:

* **One key of LeafHash for every leaf**, H0(iv), where voleith's proofs take one per instance
  from the output of H0 as faest-rs does for FAEST version 2. The profiles of FAEST v3 select it,
  so voleith's proofs are unchanged.
* **Masks committed through the Chinese remainder theorem** (§6 of the specification,
  `src/faest/vole.rs`). The ten masks of λ bits that hide the VOLE check and the QuickSilver
  proof are no longer built bit by bit, at a cost of (τ − 1)λ bits each, but from their residues
  modulo the moduli of the small VOLE instances and from `n_mult` AND gates, one correction bit
  each. The gates come from the tables `F`, `G`, `W_tree`, `W_gate` and `W_crt` of the reference
  implementation (`NOTICE`), which a test checks against the identity of Appendix B.6 on every
  basis pair of every set. The rows of the witness's VOLE are lifted by `W_crt`, so that
  Q = V + u·Δ holds with Δ = W_crt·Δ′.
* **A VOLE check of four outputs** over the tags of the witness and the masks (§4.2.3), and the
  hash H5 of the gate labels.
* **The constraints of degree 7** of the AES gadget, after a check that each witness bit is a bit
  and the constraint w₀·w₁ = 0 of FAEST's key space, all lifted to degree 7: 1,121, 1,985 and 2,537
  constraints at the three levels (Table 3.3).

## The AES gadget

`gadgets::aes` holds the constraints of Section 7 of the specification, for voleith's own
statements too: `Layout::AES128`, `AES192` and `AES256`, `owf` and `write_witness` for the one-way
function and its witness in the clear, and `constrain_owf` for the constraints. The witness is the
key, each word of the expanded key that SubWord makes, and the state after ShiftRows of every even
round but the last two, per block. The key schedule gives two constraints of degree 2 per S-box,
and each pair of rounds one constraint of degree 7 per byte: the inputs of the S-boxes of the
second round, computed forward from the state before the first, where the S-box is a polynomial of
degree 7 in the conjugates of its input, equal those computed backward from the committed state.
A statement that uses the gadget must have degree 7 at least. In voleith's own proofs the witness
needs no check that it is bits, and the gadget leaves out FAEST's key space constraint, so every
AES key proves (`tests/gadgets.rs`).

## Known answers

`tests/faest.rs` reproduces the known answers of the NIST submission (`KAT/faest_*/
PQCsignKAT_faest_*.rsp`). NIST's AES-256 CTR DRBG (`rng.c`), seeded with the bytes 0 to 47, gives
the seed and the message of each count as `PQCgenKAT_sign.c` draws them, and a DRBG seeded with a
count's seed answers key generation and signing. `tests/data/faest-v3` holds, for each set and
count, the public key, the secret key and the SHA-256 of the signature, taken from the `.rsp`
files.

* The keys of all 100 counts at every level must equal the known ones.
* The signatures of the first 4 counts of each set, and of all 100 with `VOLEITH_FAEST_KAT=all`,
  must hash to the known SHA-256 and verify.

All 600 signatures were reproduced on an Apple M4 and on an AMD EPYC (Zen 3) on 2026-12-11.

`tests/faest.rs` also checks that a signature is refused with another message, another public
key or another length, with a byte changed in each of its parts, with every 7th bit of a FAEST-128f
signature flipped alone, and with padding in its opening that is not zero, and that the same
randomness gives the same signature. `fuzz/` has a target that changes valid signatures of the six
sets.

## Side channels and wiping

Key generation and signing run in time independent of the secret key, as voleith's proofs do
([Side channels and wiping](side-channels.md)). Their own code on secrets is the AES of the
gadget in the clear, for the public key and the witness, written without tables and with every
bound a constant, and the kernels of the masks: linear forms over bits, small products and
reductions of polynomials over GF(2), and H5 over labels made from the VOLE. Key generation reveals
whether it discards a draw of `k`, and makes `x` and the public key public, as the reference
implementation does.

* Memcheck (`tests/ctgrind.rs`) runs key generation, signing and verification with each of the
  six sets. Its first run, on an AMD EPYC on 2026-12-11, found a branch on the bits of a secret
  residue in the commitment of the masks, at the three levels and with the products of the
  processor or without: LLVM had made the mask `0 - bit` of `crt::reduce_small` a `bt` and a `jb`
  on x86-64. The kernels of the masks now select a word on a secret bit through
  side-channel-toolkit's `ct::Mask`, which ends in assembly, and Memcheck reports nothing.
* The assembly checker reads the AES of the gadget, AES-128 over one block and AES-256 over two,
  and the kernels of the masks. Its probe of the masks had missed that branch: it gave the degree
  of the modulus as a constant, and LLVM unrolled the loop without a branch, while the commitment
  takes it from the parameters. The probe now takes the degree and the counts in registers, as
  public values, and flags the old `reduce_small` on x86-64 Linux.
* The timing screen tests the same three targets, the counts of the masks hidden from the
  compiler for the same reason.
* A signature frees nothing with data in it, and keeps no buffer with data in it but the leaf
  commitments of the vector commitment, as a proof does (`tests/wipe.rs`). `sign` overwrites
  24 KiB of stack below its frame at λ = 128 and 40 KiB at 192 and 256 when it returns, at least
  1.8 times what a signature used on 2026-12-11: 13,000, 16,424 and 22,648 bytes at the three
  levels on x86-64 Linux (an AMD EPYC), 10,904, 16,056 and 20,488 on AArch64 macOS (an Apple M4).
  The 16 KiB of `prove` would have left a margin of 1.26 at λ = 128 on x86-64. With the feature
  `parallel` a signature runs as one task on a thread of the pool, as a proof does, and that thread
  overwrites the same bytes of its own stack after it.

## Performance

See [Performance](performance.md#faest-v3-signatures).

## Limits

* FAEST-EM is not implemented yet.
* The AES of the gadget in the clear computes the S-box from products in GF(2⁸), without tables.
  On an Apple M4 in use (load average 7), a call of `owf`, with the wipe of its stack, took 11.2 µs
  with AES-128, 23.0 µs with AES-192 and 27.5 µs with AES-256 over their two blocks (2026-12-11,
  the median of 31 runs of 2,000 calls), and a signature runs the AES twice, for the public key and
  the witness.
* No third party has reviewed this code ([SECURITY.md](../SECURITY.md)).
