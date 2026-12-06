# Performance

All numbers are for voleith 0.1.4 with one thread. Times are given as small / fast, for
`Profile::SMALL` and `Profile::FAST`.

## Proof sizes

The size of a proof depends only on the profile, the number of witness bits and the degree, and
`Shape::proof_bytes` gives it before proving.

| statement | witness bits | small | fast |
|---|---|---|---|
| SHAKE256 preimage, degree 2 | 37,120 | 53,610 B | 77,348 B |
| SHAKE256 preimage, degree 16 | 6,720 | 14,274 B | 20,132 B |
| UOV signature (uov-Ip) on a secret message, degree 16 | 7,736 | 15,671 B | 22,164 B |

## Proofs

**Apple M4**, macOS 27.2.1, rustc 1.100.1, the default build, with the desktop in use (load
average about 5), 2026-12-06, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 13.3 / 3.59 ms | 11.7 / 2.94 ms |
| SHAKE256 preimage, degree 16 | 6.95 / 3.02 ms | 3.93 / 0.93 ms |
| UOV signature on a secret message, degree 16 | 7.58 / 3.78 ms | 4.60 / 1.44 ms |

**AMD EPYC** (Milan, Zen 3), one core of a shared virtual machine under heavy load (load average
about 75), rustc 1.100.0, the default build, 2026-12-06, the median of 24 runs. On an idle machine
these would be lower.

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 28.7 / 7.78 ms | 22.2 / 6.17 ms |
| SHAKE256 preimage, degree 16 | 17.6 / 7.03 ms | 8.73 / 2.14 ms |
| UOV signature on a secret message, degree 16 | 18.4 / 8.74 ms | 10.2 / 3.36 ms |

## Building blocks

From the same runs, the medians of the building blocks (small / fast where a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 7.05 / 1.05 ms | 14.8 / 1.90 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.92 / 1.03 ms | 13.2 / 1.88 ms |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.97 ms | 4.71 ms |
| the same: the verifier at Δ | 175 µs | 526 µs |
| the same: the plain check of the witness | 171 µs | 484 µs |
| 1024 independent products in GF(2¹²⁸) | 0.96 µs | 6.7 µs |
| 1024 dependent products (latency) | 8.3 µs | 10.6 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 167 ns | 301 ns |

The products on the M4 are those of PMULL, which inline there. On the EPYC they are calls of the
backend that `field` detects at run time, which the passes of `prove` and `verify` avoid
(`docs/design.md`). These benchmarks call the building blocks directly, outside `prove`, so they
do not include the DIT setting that the feature `constant-time` puts around a proof.

## Building for your processor

Where the target does not guarantee the instructions, as on x86-64 and on AArch64 Linux, voleith
detects them at run time, and a statement's own code reaches each product through a call. Building
with them enabled lets those products inline:

```sh
RUSTFLAGS='-C target-cpu=native' cargo build --release
```

On the same EPYC, proving then takes 3 % to 11 % less time and verifying 8 % to 14 % less (three
runs), in the code outside the constraint passes: the passes run on the processor's instructions
in either build. A binary built this way runs only on processors with those instructions.

## How the numbers were measured

The proofs were timed by a harness that calls the public API on the statements of
`tests/common`. Each of the 24 runs had an environment of a different size. This moves where the
stack lands, which can change a proof's time: on an Apple M4, a proof of degree 2 built as for
Linux AArch64 took up to 1.5 times as long at some placements, with 0.1.2 and 0.1.3 alike. The
median over many placements is a fairer figure than any single run.

The [changelog](../CHANGELOG.md) compares each release with the one before it.

## Measuring it yourself

* `cargo bench --bench voleith` runs the benchmarks of the building blocks (criterion).
* `cargo run --release --example timing` times proofs of a SHAKE256 preimage under both layouts
  and both profiles.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
