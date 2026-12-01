# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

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
