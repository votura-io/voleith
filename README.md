# voleith

[![crates.io](https://img.shields.io/crates/v/voleith.svg)](https://crates.io/crates/voleith)
[![docs.rs](https://docs.rs/voleith/badge.svg)](https://docs.rs/voleith)
[![CI](https://github.com/votura-io/voleith/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/voleith/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

**Zero-knowledge proofs that you know secret bits satisfying polynomial constraints, built on the
VOLE-in-the-head techniques of FAEST.**

voleith proves that you know a secret bit string, the witness, that satisfies a system of
polynomial constraints, and reveals nothing else about it. You write the constraints, of any
degree. Proofs are non-interactive and rest on symmetric primitives only, AES and SHAKE, as in
[FAEST](https://faest.info), the post-quantum signature scheme whose building blocks voleith
reuses, with the parameters of version 3 of its specification, at its three security levels, 128,
192 and 256 bits.

Gadgets come with it: one block of SHAKE256, the verification equation of the UOV signature
scheme ([quadric-uov](https://crates.io/crates/quadric-uov)), and the one-way functions of FAEST and
FAEST-EM, AES and Rijndael. The first two together prove that you hold a valid UOV signature on a
message that you keep secret.

voleith also signs: FAEST version 3 itself, the NIST round 3 submission, and its variant FAEST-EM,
each at its six parameter sets, with the keys and signatures of their known answers reproduced byte
for byte (`voleith::faest`, `voleith::faest::em`).

Version 0.5, not audited. Since 0.5.0 the default profiles have the parameters of FAEST v3, and
proofs under FAEST v2's, `Profile::SMALL_V2` and `Profile::FAST_V2`, are at the 128-bit level the
same byte for byte as those of 0.1.0.

## Usage

```toml
[dependencies]
voleith = "0.5"
rand = "0.10" # for the operating system's random generator in the example
```

A statement says how many secret bits it has, the degree of its constraints, how its public
inputs are encoded, and what the constraints are. You write the constraints once, over an
evaluator, and the same code serves the prover and the verifier at every security level:

```rust
use rand::rngs::SysRng;
use voleith::{
    Challenge, Eval, L128, Level, Profile, Statement, prove, rand_core::UnwrapErr, verify,
};

/// "I know a byte whose bits satisfy x0 * x1 = x2."
struct AndGate;

impl Statement for AndGate {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        8
    }

    fn degree(&self) -> usize {
        2
    }

    // Binds the proof to this relation and its public inputs (there are none here)
    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"example: x0 * x1 = x2");
    }

    // Nothing to derive from the challenge
    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    // Written once, for every level: `e` evaluates over the level's field
    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        // x0 * x1 + x2 is zero exactly when x0 * x1 = x2 (addition is XOR)
        let product = e.mul(e.bit(0), e.bit(1));
        let difference = e.add(product, e.bit(2));
        e.constrain_zero(difference);
    }
}

fn main() -> Result<(), voleith::Error> {
    let mut rng = UnwrapErr(SysRng); // the operating system's generator, which panics if it fails
    let witness = [0b0000_0111]; // x0 = x1 = x2 = 1

    let profile = Profile::<L128>::FAST; // λ = 128, the fast parameters of FAEST

    let proof = prove(&profile, &AndGate, &witness, b"my context", &mut rng)?;
    verify(&profile, &AndGate, b"my context", &proof)?;

    // A witness that breaks a constraint is refused before anything is committed
    assert!(prove(&profile, &AndGate, &[0b0000_0011], b"my context", &mut rng).is_err());
    println!("proof of {} bytes verified", proof.len());
    Ok(())
}
```

`prove` takes a random generator, a `CryptoRng` of `rand_core` 0.10 (re-exported as
`voleith::rand_core`), such as `rand::rng()` or the operating system's generator above, and a
context string: the proof verifies only with the same context.
[`examples/timing.rs`](examples/timing.rs) proves knowledge of a SHAKE256 preimage with the gadget.

A FAEST v3 signature:

```rust
use rand::rngs::SysRng;
use voleith::{L128, faest::{self, ParameterSet}, rand_core::UnwrapErr};

fn main() -> Result<(), voleith::Error> {
    let mut rng = UnwrapErr(SysRng);
    let (sk, pk) = faest::keygen::<L128, _>(&mut rng); // FAEST's encodings: sk.as_bytes()
    let set = ParameterSet::<L128>::FAST; // FAEST-128f, signatures of 5,170 bytes
    let signature = faest::sign(&set, &sk, b"message", &mut rng)?;
    faest::verify(&set, &pk, b"message", &signature)
}
```

The keys of a level serve both of its sets. FAEST-EM works the same way in `faest::em`, with
shorter signatures. [docs/faest.md](docs/faest.md) has the parameter sets, the known answers and
how it is built.

## Proof size and speed

The security level is a parameter of the profile: `L128`, `L192` or `L256`, with the VOLE
parameters of FAEST-λs and FAEST-λf version 3 in its two profiles, `Profile::<L>::SMALL` for
shorter proofs and `Profile::<L>::FAST` for faster ones. Those of version 2, the defaults before
0.5.0, stay as `Profile::<L>::SMALL_V2` and `Profile::<L>::FAST_V2`, so that proofs made with them
still verify. A statement proves at every level as it is. At the 128-bit level, measured on an
Apple M4 with one thread, the median of 16 rounds of voleith 0.5.0's code (small / fast):

| statement | proof | prove | verify |
|---|---|---|---|
| SHAKE256 preimage, degree 16 | 14.3 / 21.2 kB | 5.38 / 2.48 ms | 3.31 / 0.572 ms |
| UOV signature on a secret message, degree 16 | 15.7 / 23.4 kB | 6.31 / 3.17 ms | 3.93 / 1.01 ms |
| SHAKE256 preimage, degree 2 | 53.6 / 82.0 kB | 10.7 / 2.05 ms | 10.0 / 1.56 ms |

Against FAEST v2's profiles, the defaults before, the fast profile's proofs are 5.5 to 6.1 % larger
and, on the same code, take 0.88 to 0.98 times the time to prove and 0.84 to 0.92 to verify, with
2,304 leaves rather than 3,072, and the small profile has the same parameters and sizes.
At the 192- and 256-bit levels, proofs are 1.4 to 1.8 and 2.0 to 2.9 times larger, and on the M4
take 1.8 to 2.7 and 2.6 to 4.9 times as long to prove.

With the feature `parallel` and 4 threads, `prove` proves the first two in 2.59 / 1.29 ms and
3.11 / 1.76 ms on the desktop in use, whose runs vary by about 10 %. A proof keeps its large
buffers for the next one, a few MB, which `voleith::release_buffers()` frees, unless the feature
`low-memory` is on.

At degree 16 the SHAKE256 gadget commits 4 intermediate states of the permutation, at degree 2
all 23 of them, so degree 16 gives proofs about 3.8 times smaller. Results on an AMD EPYC server,
the building blocks and the method are in [docs/performance.md](docs/performance.md).

## Features

| feature | default | what it does |
|---|---|---|
| `std` | on | The standard library: detects the instructions that voleith and quadric-uov use at run time, keeps a proof's buffers for the next one, and prints the phases of a proof when `VOLEITH_TRACE` is set. |
| `zeroize` | on | Wipes the secrets of a proof when they are dropped, and the stack after a proof. |
| `low-memory` | off | Frees a proof's buffers when it is done with them rather than keeping them, evaluates the constraints at one point per pass rather than four, in more passes, streams the seeds of the vector commitment's leaves into the VOLE rather than holding them all, where that takes less memory, and transposes the rows of the VOLE into their columns in the same buffer where that takes less memory. The proofs are the same. |
| `constant-time` | off | Sets Arm's DIT (data-independent timing) around a proof, and turns on the timing measures of quadric-uov that cost time. voleith's own constant-time code needs no feature. |
| `ctgrind` | off | Valgrind's client requests, for the constant-time test `tests/ctgrind.rs`. |
| `parallel` | off | Proves and verifies on rayon's threads while the calling thread waits: the VOLE commitment, the VOLE check, the transposition and the prover's passes over the constraints run as tasks, beside the statement's own work. Each task wipes the stack it used, and with `constant-time` the threads keep DIT set. The proofs are the same. |

`std`, `zeroize` and `constant-time` are passed on to quadric-uov. Without `std` the crate is
`no_std` and needs `alloc`: it uses the instructions that the target enables at compile time, for
example with `-C target-feature=+aes,+pclmulqdq`, and keeps no buffers. It builds for targets
without an operating system, such as `thumbv7em-none-eabihf` and `riscv32imac-unknown-none-elf`.

## Platforms

| | x86-64 | AArch64 | other processors |
|---|---|---|---|
| products in GF(2¹²⁸) | PCLMULQDQ, and VPCLMULQDQ for four at once | PMULL | portable carry-less multiplication |
| products in GF(2¹⁹²) and GF(2²⁵⁶) | PCLMULQDQ | PMULL | portable carry-less multiplication |
| AES-128 | AES-NI, and VAES for the leaves | `AESE` and `AESMC` | the `aes` crate |
| AES-192 and AES-256 | AES-NI | `AESE` and `AESMC` | the `aes` crate |

With the feature `std` the instructions are detected at run time, unless the target guarantees
them, as Apple's targets do. `voleith::backends()` names the code in use, and `--cfg voleith_portable`
selects the portable code everywhere. With the same randomness, every backend gives the same
proof. voleith runs on the calling thread, or with the feature `parallel` on rayon's threads.

## Security

* **Constant time.** The prover is written so that no branch and no memory address depends on the
  witness, and the key generation and signing of FAEST and FAEST-EM so that none depends on the
  secret key. Valgrind's Memcheck checks this over whole proofs in CI, on x86-64, arm64 and 32-bit
  x86 Linux. An assembly checker reads the machine code of the kernels that handle secrets, and a
  timing test (dudect) screens them on an AMD EPYC and an Apple M4. Verification handles public
  data only.
* **Power.** Constant time does not cover the power that the prover draws, which follows the
  witness, nor the time of a processor whose clock follows its power (Hertzbleed). voleith is not
  masked. `prove` and `sign` draw fresh randomness for every call, so that proving or signing again
  does not repeat the computation that such an attack averages.
* **Wiping.** With `zeroize`, the secrets of a proof are wiped when they are dropped or kept for
  the next proof, and `prove` overwrites 24 KiB of stack when it returns (32 KiB at the 192- and
  256-bit levels). Signing with FAEST or FAEST-EM overwrites 24 KiB too (40 KiB), and their secret
  keys wipe themselves.
* **Your part.** Wipe the witness that you pass in. In a statement, give back with
  `Eval::give_vals` every vector of values that you take from the evaluator or get from a gadget,
  so that the evaluator reuses it: such a vector, a `Vals`, wipes itself if you drop it, but a
  vector that your code builds itself goes back to the allocator with secret values in it.
* **Not audited.** No third party has reviewed this code. Please report vulnerabilities
  privately, as [SECURITY.md](SECURITY.md) describes.

How each of these is checked, the results and the limits are in
[docs/side-channels.md](docs/side-channels.md).

## Documentation

* [API documentation](https://docs.rs/voleith) on docs.rs
* [How it works](docs/design.md): the proof system, constraint systems, gadgets and instruction
  sets
* [Specification](docs/specification.md): the proof system and the bytes of a proof, and where
  they differ from FAEST
* [What is tested](docs/testing.md), and what is not
* [Side channels and wiping](docs/side-channels.md)
* [Performance](docs/performance.md)
* [FAEST and FAEST-EM v3 signatures](docs/faest.md)
* [Changelog](CHANGELOG.md)

## Minimum supported Rust version

Rust 1.95.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version 2.0](LICENSE). The building
blocks of FAEST are ported from [faest-rs](https://github.com/ait-crypto/faest-rs) (Apache-2.0 or
MIT), and the CRT tables of FAEST v3 and FAEST-EM v3 come from their reference implementation
(MIT), see
[NOTICE](NOTICE).
