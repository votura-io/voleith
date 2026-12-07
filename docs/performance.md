# Performance

All numbers are for voleith 0.2.0 with one thread, measured on its code before the move to
quadric-uov 0.2.0 and `rand_core` 0.10, which change no code that a proof runs. Times are given as
small / fast, for `Profile::SMALL` and `Profile::FAST`.

## Proof sizes

The size of a proof depends only on the profile, the number of witness bits and the degree, and
`Shape::proof_bytes` gives it before proving.

| statement | witness bits | small | fast |
|---|---|---|---|
| SHAKE256 preimage, degree 2 | 37,120 | 53,610 B | 77,348 B |
| SHAKE256 preimage, degree 16 | 6,720 | 14,274 B | 20,132 B |
| UOV signature (uov-Ip) on a secret message, degree 16 | 7,736 | 15,671 B | 22,164 B |

## Proofs

**Apple M4**, macOS 27.2.1, rustc 1.100.1, the default build, with the desktop in use and other
work running (load average 4 to 11), 2026-12-07, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 13.0 / 3.46 ms | 11.3 / 2.89 ms |
| SHAKE256 preimage, degree 16 | 6.82 / 2.97 ms | 3.82 / 0.91 ms |
| UOV signature on a secret message, degree 16 | 7.41 / 3.69 ms | 4.45 / 1.41 ms |

**AMD EPYC** (Milan, Zen 3), one core of a shared virtual machine under heavy load (load average
about 76), rustc 1.100.0, the default build, 2026-12-07, the median of 24 runs. On an idle machine
these would be lower.

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 28.7 / 7.81 ms | 22.2 / 6.19 ms |
| SHAKE256 preimage, degree 16 | 17.5 / 7.03 ms | 8.79 / 2.16 ms |
| UOV signature on a secret message, degree 16 | 18.3 / 8.69 ms | 10.2 / 3.39 ms |

## Statements with their own products

Statements that multiply committed bits and bytes in their own code, outside the gadgets, under
`Profile::FAST`, the median of 16 runs, on the same machines and days:

| statement | witness bits | Apple M4, prove / verify | AMD EPYC, prove / verify |
|---|---|---|---|
| products of degree 16: 1,024 groups of 16 bits with their product, and a product of degree 2 | 18,432 | 2.24 / 1.58 ms | 5.79 / 3.27 ms |
| products in GF(2⁸): 2,048 products of committed bytes, combined and each on its own, degree 2 | 49,152 | 3.79 / 3.57 ms | 9.42 / 8.35 ms |

Where the instructions of the products are detected at run time, as on x86-64 and on AArch64
Linux, each product of a statement's own code is a call. Marking the statement's `constraints`
`#[inline(always)]` compiles it into the passes, which run with the instructions, so that its
products inline:

```rust
impl Statement for MyStatement {
    // …
    #[inline(always)]
    fn constraints<E: Eval>(&self, prepared: &Self::Prepared, e: &mut E) {
        // …
    }
}
```

On the EPYC the two statements then prove in 5.22 and 8.78 ms, 1.11 and 1.07 times as fast. Built
as for Linux AArch64 on the M4, the first proves in 2.21 against 2.35 ms. In the M4's own build,
where the products inline already, it changes nothing.

## Building blocks

From the same runs, the medians of the building blocks (small / fast where a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 6.93 / 1.04 ms | 14.6 / 1.90 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.79 / 1.01 ms | 13.2 / 1.88 ms |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.96 ms | 4.72 ms |
| the same: the verifier at Δ | 175 µs | 547 µs |
| the same: the plain check of the witness | 170 µs | 479 µs |
| 1024 independent products in GF(2¹²⁸) | 1.0 µs | 6.7 µs |
| 1024 dependent products (latency) | 8.25 µs | 10.6 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 167 ns | 301 ns |

The products on the M4 are those of PMULL, which inline there. On the EPYC they are calls of the
backend that `field` detects at run time, which the passes of `prove` and `verify` avoid
(`docs/design.md`). These benchmarks call the building blocks directly, outside `prove`, so they
do not include the DIT setting that the feature `constant-time` puts around a proof.

## Building for your processor

Where the target does not guarantee the instructions, as on x86-64 and on AArch64 Linux, voleith
detects them at run time. Building with them enabled lets every product inline, a statement's own
included:

```sh
RUSTFLAGS='-C target-cpu=native' cargo build --release
```

On the same EPYC, proving the statements of the first tables then takes 2 % to 12 % less time and
verifying 8 % to 14 % less, and the products of degree 16 above prove in 4.91 ms, 15 % less. A
binary built this way runs only on processors with those instructions.

## How the numbers were measured

The proofs were timed by a harness that calls the public API on the statements of
`tests/common`, and on two like its `Products` and `ByteProducts` for the statements with their
own products. Each run had an environment of a different size. This moves where the stack lands,
which can change a proof's time: on an Apple M4, a proof of degree 2 built as for
Linux AArch64 took up to 1.5 times as long at some placements, with 0.1.2 and 0.1.3 alike. The
median over many placements is a fairer figure than any single run.

The [changelog](../CHANGELOG.md) compares each release with the one before it.

## Measuring it yourself

* `cargo bench --bench voleith` runs the benchmarks of the building blocks (criterion), among them
  the passes of statements with their own products (`own-products/*`).
* `cargo run --release --example timing` times proofs of a SHAKE256 preimage under both layouts
  and both profiles.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
