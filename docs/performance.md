# Performance

All numbers are for voleith 0.2.1 with one thread. Times are given as small / fast, for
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

**Apple M4**, macOS 27.2.1, rustc 1.100.1, the default build, with the desktop in use (load average
2 to 4), 2026-12-08, the median of 24 runs:

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 11.3 / 2.55 ms | 10.1 / 2.02 ms |
| SHAKE256 preimage, degree 16 | 5.82 / 2.69 ms | 3.27 / 0.68 ms |
| UOV signature on a secret message, degree 16 | 6.49 / 3.37 ms | 3.90 / 1.15 ms |

**AMD EPYC** (Milan, Zen 3), one core of a shared virtual machine under heavy load (load average
about 105), rustc 1.100.0, the default build, 2026-12-08, the median of 24 runs. On an idle machine
these would be lower.

| statement | prove | verify |
|---|---|---|
| SHAKE256 preimage, degree 2 | 24.6 / 5.93 ms | 20.0 / 4.35 ms |
| SHAKE256 preimage, degree 16 | 14.7 / 6.82 ms | 7.14 / 1.65 ms |
| UOV signature on a secret message, degree 16 | 16.7 / 8.65 ms | 8.63 / 2.92 ms |

The transposition changed after these runs (see the building blocks): its last form takes up to
2 % off these times on the EPYC (24 alternated runs).

## Statements with their own products

Statements that multiply committed bits and bytes in their own code, outside the gadgets, under
`Profile::FAST`, the median of 16 runs, on the same machines and days:

| statement | witness bits | Apple M4, prove / verify | AMD EPYC, prove / verify |
|---|---|---|---|
| products of degree 16: 1,024 groups of 16 bits with their product, and a product of degree 2 | 18,432 | 1.75 / 1.16 ms | 4.87 / 2.53 ms |
| products in GF(2⁸): 2,048 products of committed bytes, combined and each on its own, degree 2 | 49,152 | 2.79 / 2.61 ms | 7.31 / 6.12 ms |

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

On the EPYC the two statements then prove in 4.24 and 6.70 ms, 1.15 and 1.09 times as fast. Built
as for Linux AArch64 on the M4, the first proves in 1.67 against 1.80 ms. In the M4's own build,
where the products inline already, it changes nothing.

## Building blocks

From the same runs, the medians of the building blocks (small / fast where a profile applies):

| operation | Apple M4 | AMD EPYC |
|---|---|---|
| `VOLECommit`, rows of 2857 bytes | 6.53 / 0.98 ms | 13.8 / 1.78 ms |
| `VOLEReconstruct`, rows of 2857 bytes | 6.38 / 0.95 ms | 12.3 / 1.76 ms |
| H1 of the leaf commitments of a small commitment: 11 instances of 2048 | 470 µs | 931 µs |
| `VOLEHash` of the 129 rows of a VOLE check, rows of 1098 / 4674 bytes | 10.7 / 45.0 µs | 54.5 / 214 µs |
| the transposition of the rows into 8,640 / 37,376 field elements | 18.9 / 77.6 µs | 33.0 / 164 µs |
| the constraints of a SHAKE256 preimage at degree 16: the prover at its 16 points | 1.95 ms | 5.11 ms |
| the same: the verifier at Δ | 173 µs | 590 µs |
| the same: the plain check of the witness | 166 µs | 519 µs |
| 1024 independent products in GF(2¹²⁸) | 1.0 µs | 7.2 µs |
| 1024 dependent products (latency) | 7.5 µs | 11.3 µs |
| the expansion of one leaf by `prg::Prg`: a new AES key and 2857 bytes | 167 ns | 330 ns |

The row of the transposition comes from later runs of the same harness, 12 on the M4 and 24 on
the EPYC, after its last change.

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

On the same EPYC, proving the statements of the first tables then takes 0 % to 11 % less time and
verifying 8 % to 14 % less, and the products of degree 16 above prove in 3.99 ms, 18 % less. A
binary built this way runs only on processors with those instructions.

## How the numbers were measured

The proofs were timed by a harness that calls the public API on the statements of
`tests/common`, and on two like its `Products` and `ByteProducts` for the statements with their
own products. Each run had an environment of a different size. This moves where the stack lands,
which can change a proof's time: on an Apple M4, a proof of degree 2 built as for
Linux AArch64 took up to 1.5 times as long at some placements, with 0.1.2 and 0.1.3 alike. The
median over many placements is a fairer figure than any single run. Where the functions land counts
too: on the M4, two builds of the statements with their own products, a commit apart, took 5 % more
time in one than in the other, until every function was aligned to 64 bytes, when they took the
same.

The [changelog](../CHANGELOG.md) compares each release with the one before it.

## Measuring it yourself

* `cargo bench --bench voleith` runs the benchmarks of the building blocks (criterion), among them
  the passes of statements with their own products (`own-products/*`).
* `cargo run --release --example timing` times proofs of a SHAKE256 preimage under both layouts
  and both profiles.
* `VOLEITH_TRACE=1` prints the time of each phase of `prove` and `verify` to standard error.
