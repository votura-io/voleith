# Performance

All numbers are for voleith 0.1.3 with one thread. Times are given as small / fast, for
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
average about 3), 2026-12-05, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 13.2 / 3.79 ms | 11.3 / 2.91 ms |
| SHAKE256 preimage, degree 16 | 7.42 / 3.52 ms | 3.81 / 0.94 ms |
| UOV signature on a secret message, degree 16 | 8.00 / 4.25 ms | 4.48 / 1.42 ms |

**AMD EPYC** (Milan, Zen 3), one core of a shared virtual machine under heavy load (load average
about 76), rustc 1.100.0, the default build, 2026-12-05, the median of 24 runs. On an idle machine
these would be lower.

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 30.9 / 10.0 ms | 22.9 / 6.87 ms |
| SHAKE256 preimage, degree 16 | 26.3 / 15.7 ms | 9.31 / 2.74 ms |
| UOV signature on a secret message, degree 16 | 27.7 / 17.9 ms | 10.8 / 4.00 ms |

## Building blocks

On the same EPYC, same conditions:

| operation | small | fast |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 14.8 ms | 1.90 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 13.1 ms | 1.88 ms |

The expansion of one leaf by `prg::Prg`, a new AES key and 2857 bytes, takes 301 ns.

On the same M4, the mean of criterion's means over three runs of `cargo bench --bench voleith`,
which agree within 6 %:

| benchmark | time |
|---|---|
| 1024 independent products in GF(2¹²⁸), PMULL | 0.976 µs (0.95 ns each) |
| 1024 dependent products (latency) | 7.94 µs |
| 1024 products, portable | 18.8 µs |
| the transposition of 22,856 columns | 330 µs |
| the constraints of one SHAKE256 permutation at degree 16: prover at 4 points / verifier at 1 | 619 / 208 µs |

These benchmarks call the building blocks directly, outside `prove`, so they do not include the
DIT setting that the feature `constant-time` puts around a proof.

## Building for your processor

Where the target does not guarantee the instructions, as on x86-64 and on AArch64 Linux, voleith
detects them at run time, and a statement's own code reaches each product through a call. Building
with them enabled lets those products inline:

```sh
RUSTFLAGS='-C target-cpu=native' cargo build --release
```

On the same EPYC, proving and verifying then take 9 % to 15 % less time (three runs). A binary
built this way runs only on processors with those instructions.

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
