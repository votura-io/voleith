//! Functions for side-channel-toolkit's assembly checker, built as a `cdylib`: the kernels that the
//! prover applies to secrets, which must have no finding (`voleith_probe_`), and functions of this
//! crate that are documented for public values only, which must each have one (`voleith_leaky_`),
//! so that a run shows that the checker sees what it looks for. Each takes public pointers and
//! reads its secrets through them, as the checker assumes.
//!
//! ```text
//! cargo install side-channel-toolkit --features asmcheck --bin ct-asmcheck
//! cargo build --release --example asmcheck_probes
//! ct-asmcheck target/release/examples/libasmcheck_probes.so \
//!     --clean voleith_probe_ --leaky voleith_leaky_
//! ```
//!
//! On x86-64 and Linux's AArch64, build with the instructions enabled
//! (`RUSTFLAGS='-C target-feature=+pclmulqdq,+aes'`, or `+aes`), so that the checker reads the
//! products and AES themselves rather than the run-time detection, whose cached result it would
//! take for a secret. With `RUSTFLAGS='--cfg voleith_portable'` the products are the portable ones.
//! On macOS the library is `libasmcheck_probes.dylib`: Memcheck cannot check Apple builds, this
//! can.
//!
//! Not probed: `ZKHash` (`uhash::ZkHasher`), whose state of 528 bytes the compiler moves with
//! `memcpy`, a call that the checker does not follow, after which it takes the whole stack for
//! secret, and the PRG (`prg::Prg`), whose reads go through the `aes` crate's state in memory, which
//! the checker takes for secret: on x86-64 it also chooses between AES-NI and VAES at run time.
//! Memcheck checks both in every proof of `tests/ctgrind.rs`.

// The probes are exported by their symbol names, which say what each checks.
#![allow(missing_docs, unreachable_pub, unsafe_code)]

use side_channel_toolkit::ct::Mask;
#[cfg(not(voleith_portable))]
use voleith::uhash::VoleHasher;
use voleith::{
    Gf128,
    cs::{L4, fold_failure, x_if_bit},
    field::Gf64,
    gadgets::keccak::{State, chi_inverse, round},
    uhash::leaf_hash,
};

/// A product in GF(2¹²⁸), as the build dispatches it (PMULL, PCLMULQDQ or portable).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf128_mul(a: &Gf128, b: &Gf128, out: &mut Gf128) {
    *out = *a * *b;
}

/// The portable product in GF(2¹²⁸), integer multiplications in place of carry-less ones.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf128_mul_portable(a: &Gf128, b: &Gf128, out: &mut Gf128) {
    *out = a.mul_portable(*b);
}

/// A product in GF(2⁶⁴), the second hash of `VOLEHash`.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf64_mul(a: &Gf64, b: &Gf64, out: &mut Gf64) {
    *out = *a * *b;
}

/// A committed bit's term `w_i·X` at four points: the mask of the witness bit.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_x_if_bit(x: &L4, byte: &u8, out: &mut L4) {
    *out = x_if_bit(*x, *byte, 5);
}

/// The plain check over eight constraint values: the constraints before the first that is not
/// zero, found without a branch on the values.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_fold_failure(values: &[u128; 8], out: &mut usize) {
    let (mut failed, mut leading) = (Mask::FALSE, 0);
    for &v in values {
        (failed, leading) = fold_failure(failed, leading, v);
    }
    *out = leading;
}

/// `LeafHash` of a leaf's expansion, whose first 16 bytes are the leaf's seed. The hash leaves as
/// three words, which a copy of its 48 bytes into `out` would have made a call of `memcpy`, which
/// the checker does not follow (on x86-64 Linux).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_leaf_hash(uhash: &[u8; 48], x: &[u8; 64], out: &mut [u128; 3]) {
    let h = leaf_hash(uhash, x);
    for (o, word) in out.iter_mut().zip(h.as_chunks::<16>().0) {
        *o = u128::from_le_bytes(*word);
    }
}

/// `VOLEHash` of a row as long as that of a proof with 8,616 committed bits, for `u` a secret.
/// Not with the portable products: their loop reuses a stack slot for a secret and for a pointer,
/// which the checker merges into a secret pointer (Memcheck checks that build).
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_vole_hash(h: &VoleHasher, x: &[u8; 1100], out: &mut [u8; 18]) {
    *out = h.hash(x);
}

/// A round of Keccak-f\[1600\] on a secret state, as in the witness of the SHAKE256 gadget.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_keccak_round(s: &State, out: &mut State) {
    *out = round(s, 5);
}

/// χ⁻¹ on a secret state.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_chi_inverse(s: &State, out: &mut State) {
    *out = chi_inverse(s);
}

/// The embedding of GF(2⁸) by its table, for public bytes only: a load at a secret address.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_leaky_embed(b: &u8, out: &mut Gf128) {
    *out = Gf128::embed(*b);
}

/// A power by square and multiply, for public exponents only: a branch on each bit of the
/// exponent and on its length.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_leaky_pow(a: &Gf128, e: &u128, out: &mut Gf128) {
    *out = a.pow(*e);
}
