# Test vectors of faest-rs

Copied unchanged from the repository of faest-rs (https://github.com/ait-crypto/faest-rs),
`tests/data/`, at commit `0109819d2115e87fd57a34c80dccaa6a7a5a9996` (2026-11-13), the FAEST v2
code of the crate's version 0.3.0. faest-rs is licensed under the Apache License 2.0 or the MIT
license. `SHA256SUMS` lists the files as copied.

| file | what it checks | used by |
|---|---|---|
| `LargeFieldMul.json` | products in GF(2^128), GF(2^192) and GF(2^256) | `tests/faest_vectors.rs` |
| `LargeFieldByteCombineBits.json` | the embedding of GF(2^8) at each level | `tests/faest_vectors.rs` |
| `leafhash_128.json`, `leafhash_192.json`, `leafhash_256.json` | `LeafHash` at each level | `tests/faest_vectors.rs` |
| `leaf_com.json` | the leaf commitment (PRG and `LeafHash`) | `tests/faest_vectors.rs` |
| `volehash_*.json`, `zkhash_*.json` | `VOLEHash` and `ZKHash` at λ = 128, 192 and 256 | `tests/faest_vectors.rs` |
| `bavc.json` | commitment, opening and reconstruction of the vector commitment (FAEST-128s/f) | `tests/faest_vectors.rs` |
| `vole.json` | `VOLECommit` and `VOLEReconstruct` (FAEST-128s/f, the AES witness length) | `tests/faest_vectors.rs` |

The files of the hashes at λ = 192 and 256 (`leafhash_192.json`, `leafhash_256.json`,
`volehash_192.json`, `volehash_256.json`, `zkhash_192.json`, `zkhash_256.json`) were copied from the
same commit on 2026-12-10, for voleith 0.3.1. The entries for λ = 192 and 256 of `bavc.json`,
`leaf_com.json` and `vole.json` wait for the vector commitment at those levels.
