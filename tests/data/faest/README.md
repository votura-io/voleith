# Test vectors of faest-rs

Copied unchanged from the repository of faest-rs (https://github.com/ait-crypto/faest-rs),
`tests/data/`, at commit `0109819d2115e87fd57a34c80dccaa6a7a5a9996` (2026-11-13), the FAEST v2
code of the crate's version 0.3.0. faest-rs is licensed under the Apache License 2.0 or the MIT
license. `SHA256SUMS` lists the files as copied.

| file | what it checks | used by |
|---|---|---|
| `LargeFieldMul.json` | products in GF(2^128) (entries with `lambda = 128`) | `tests/faest_vectors.rs` |
| `LargeFieldByteCombineBits.json` | the embedding of GF(2^8) | `tests/faest_vectors.rs` |
| `leafhash_128.json` | `LeafHash` at λ = 128 | `tests/faest_vectors.rs` |
| `leaf_com.json` | the leaf commitment (PRG and `LeafHash`) | `tests/faest_vectors.rs` |
| `volehash_128.json`, `zkhash_128.json` | `VOLEHash` and `ZKHash` at λ = 128 | `tests/faest_vectors.rs` |
| `bavc.json` | commitment, opening and reconstruction of the vector commitment (FAEST-128s/f) | `tests/faest_vectors.rs` |
| `vole.json` | `VOLECommit` and `VOLEReconstruct` (FAEST-128s/f, the AES witness length) | `tests/faest_vectors.rs` |

Entries for λ = 192 and 256 are present in some files and ignored.
