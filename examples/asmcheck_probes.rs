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
//! (`RUSTFLAGS='-C target-feature=+pclmulqdq,+aes,+ssse3,+avx2,+vaes'`, or `+aes`), so that the
//! checker reads the products and AES themselves rather than the run-time detection, whose cached
//! result it would take for a secret. With `RUSTFLAGS='--cfg voleith_portable'` the products are the portable ones.
//! On macOS the library is `libasmcheck_probes.dylib`: Memcheck cannot check Apple builds, this
//! can.
//!
//! On x86-64 the AES of the PRG is read as it runs on a processor with VAES, the instructions
//! enabled with `+aes,+ssse3,+avx2,+vaes`: the stream of a processor without VAES (AES-NI alone) is
//! the one that Memcheck checks, since Valgrind does not offer VAES. With `--cfg voleith_portable`
//! the AES probes are left out: the PRG then runs the `aes` crate's software AES, whose calls the
//! checker does not follow, and which the portable jobs of Memcheck check.
//!
//! `ZKHash` is read through its absorption (`field::zk_absorb`): a `uhash::ZkHasher` keeps its
//! state in memory, which the checker takes for secret, and the branches on its count with it.
//!
//! The levels λ = 192 and 256 have their own probes (`_192`, `_256`): their fields' products, one
//! and four in a call, the masks and sums of their elements at four points, the absorption of `ZKHash`, `VOLEHash`,
//! `LeafHash`, the transposition of their rows, and AES-192 and AES-256 (the schedules of eight
//! keys in step with the blocks of nodes and leaves, and a leaf's expansion).
//!
//! The in-place permutation of the cells of `V` (`vole::permute_cells`, feature `low-memory`) has
//! no probe: it branches on its marks of the cells moved, public, which it loads from memory, and
//! the checker takes what a function loads from memory, but from its own stack, for a secret.
//! Memcheck checks it (`tests/ctgrind.rs` with `low-memory`).
//!
//! FAEST v3's signatures add the plain AES of the AES gadget (its key schedule and encryption, on
//! a secret key, without tables: key generation and the witness run it) and the kernels of the
//! CRT-based masks on a secret mask (the linear forms of the tables, the residues modulo a tree
//! modulus and the product of a mask's upper bits by `M_tree`). FAEST-EM's add the plain
//! Rijndael of its gadget with 4, 6 and 8 columns, on a secret plaintext: the checker takes the
//! public key $`x`$ for secret too, which its schedule allows.

// The probes are exported by their symbol names, which say what each checks.
#![allow(missing_docs, unreachable_pub, unsafe_code)]

use side_channel_toolkit::ct::Mask;
use voleith::{
    Field, Gf128, Gf192, Gf256,
    cs::{L4, byte_term, fold_failure, x_if_bit},
    field::Gf64,
    gadgets::keccak::{State, chi_inverse, round},
    uhash::wide::{VoleHasher as WideVoleHasher, leaf_hash192, leaf_hash256},
    vole::{transpose_group, transpose_group_wide},
};
#[cfg(not(voleith_portable))]
use voleith::{
    L192, L256, Level,
    field::{Products, WithProducts},
    prg::{stream_192, stream_256},
};
#[cfg(not(voleith_portable))]
use voleith::{
    field::{mul4_batched, zk_absorb},
    prg::{leaf_blocks, node_blocks, stream},
    uhash::{VoleHasher, leaf_hash, leaf_hashes},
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

/// Four products in GF(2¹²⁸) in one call (`field::mul4_batched`), the prover's operation at four
/// points where the instructions are detected at run time: VPCLMULQDQ on x86-64 when the build
/// enables it. Not with the portable products: on Linux arm64 the compiler keeps the output
/// pointer in a stack slot that a secret shares, which the checker merges into a secret address
/// for the stores of the result (CI, 2026-12-05). The portable product has its own probe, and
/// Memcheck checks that build.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_mul4(a: &[Gf128; 4], b: &[Gf128; 4], out: &mut [Gf128; 4]) {
    *out = mul4_batched(a, b);
}

/// `ZKHash`'s absorption of eight secret values (`field::zk_absorb`): the products accumulated
/// unreduced, then reduced once per key. Not with the portable products, whose loop reloads the
/// slices of powers from the stack after a call, which the checker then takes for secret pointers
/// (Memcheck checks that build).
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_zk_absorb(
    h: &[Gf128; 2],
    xs: &[Gf128; 8],
    pows: &[[Gf128; 9]; 2],
    out: &mut [Gf128; 2],
) {
    *out = zk_absorb(*h, xs, [&pows[0], &pows[1]]);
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

/// A committed bit's term in the evaluators of `prove`, which hold $`w_i + v_i x^{-1}`$: the
/// witness bit as a field element, the mask at one lane, added to the scaled tags of four points.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_bit_term(tags: &L4, byte: &u8, out: &mut L4) {
    let bit = x_if_bit(Gf128::ONE, *byte, 5).0;
    let [a, b, c, d] = tags.0;
    *out = L4([
        Gf128(a.0 ^ bit),
        Gf128(b.0 ^ bit),
        Gf128(c.0 ^ bit),
        Gf128(d.0 ^ bit),
    ]);
}

/// A committed byte's term at four points (`cs::byte_term`), as the passes of `prove` make it for
/// a statement's code: each of its eight witness bits masked onto a constant of the points, and
/// the eight summed. The byte straddles two bytes of the witness.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_byte_term(c: &[L4; 8], w: &[u8; 2], out: &mut L4) {
    *out = byte_term(c, w, 3);
}

/// A committed byte's term at one point: the embedded witness byte of the plain check and of the
/// kernels of `prove`.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_byte_term_one(c: &[Gf128; 8], w: &[u8; 2], out: &mut Gf128) {
    *out = byte_term(c, w, 3);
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
/// the checker does not follow (on x86-64 Linux). Not with the portable products, for the reason
/// of `voleith_probe_mul4`.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_leaf_hash(uhash: &[u8; 48], x: &[u8; 64], out: &mut [u128; 3]) {
    let h = leaf_hash(uhash, x);
    for (o, word) in out.iter_mut().zip(h.as_chunks::<16>().0) {
        *o = u128::from_le_bytes(*word);
    }
}

/// `LeafHash` of the leaves of an instance in one call (`uhash::leaf_hashes`), as a commitment
/// hashes each instance's: `n` leaves, each its first 16 bytes at `x0s` and its other 48 at
/// `coms`, which become its hash. Not with the portable products, for the reason of
/// `voleith_probe_mul4`.
///
/// # Safety
/// `x0s` and `coms` point to `n` leaves each, which do not overlap.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn voleith_probe_leaf_hashes(
    uhash: &[u8; 48],
    x0s: *const [u8; 16],
    coms: *mut [u8; 48],
    n: usize,
) {
    // SAFETY: the caller's promise.
    let (x0s, coms) = unsafe {
        (
            core::slice::from_raw_parts(x0s, n),
            core::slice::from_raw_parts_mut(coms, n),
        )
    };
    leaf_hashes(uhash, x0s, coms);
}

/// `VOLEHash` of a row as long as that of a proof with 8,616 committed bits, for `u` a secret.
/// Not with the portable products: their loop reuses a stack slot for a secret and for a pointer,
/// which the checker merges into a secret pointer (Memcheck checks that build).
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_vole_hash(h: &VoleHasher, x: &[u8; 1100], out: &mut [u8; 18]) {
    *out = h.hash(x);
}

/// The transposition of 128 secret rows of 32 bytes into the field elements of their 256 bit
/// positions (`vole::transpose_group`), as the prover transposes the rows of V: with AVX2 on
/// x86-64 when the build enables it.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_transpose(
    rows: &[u8; 4096],
    scratch: &mut [[u64; 4]; 64],
    out: &mut [Gf128; 256],
) {
    transpose_group(rows, 32, 0, scratch, out);
}

/// Keccak-f\[1600\] on four secret states with AVX2 (`oracle::f1600_x4`), as H1 hashes the leaf
/// commitments of four instances at once: on x86-64, with AVX2 enabled. Elsewhere the states go to
/// keccak's permutation, a call into another crate, which the checker does not follow.
#[cfg(all(target_arch = "x86_64", not(voleith_portable)))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_keccak_x4(s: &mut [[u64; 4]; 25]) {
    voleith::oracle::f1600_x4(s);
}

/// The children of eight nodes of the seed tree (`prg::node_blocks`): AES-128 of two counter blocks
/// under each secret key, the keys' schedules made as the rounds run. The 256 bytes leave folded
/// into one word, since a copy of them would be a call of `memcpy`.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_node_blocks(keys: &[[u8; 16]; 8], iv: &[u8; 16], out: &mut u128) {
    let blocks = node_blocks(keys, iv, &[7, 8, 9, 10, 11, 12, 13, 14]);
    *out = blocks
        .as_flattened()
        .iter()
        .fold(0, |acc, b| acc ^ u128::from_le_bytes(*b));
}

/// The four blocks of four leaves (`prg::leaf_blocks`), their seeds and what their commitments
/// hash.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_leaf_blocks(keys: &[[u8; 16]; 4], iv: &[u8; 16], out: &mut u128) {
    let blocks = leaf_blocks(keys, iv, 5);
    *out = blocks
        .as_flattened()
        .iter()
        .fold(0, |acc, b| acc ^ u128::from_le_bytes(*b));
}

/// A leaf's expansion (`prg::stream`): the schedule of a secret key, then 2857 bytes of its
/// stream, the last block cut. `prg::Prg` runs the same, but the checker takes its state in memory
/// for secret, and the branches on it with it.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_prg_stream(sd: &[u8; 16], iv: &[u8; 16], out: &mut [u8; 2857]) {
    stream(sd, iv, 0x8000_0001, out);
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

/// A product in GF(2¹⁹²), as the build dispatches it (PMULL, PCLMULQDQ or portable).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf192_mul(a: &Gf192, b: &Gf192, out: &mut Gf192) {
    *out = *a * *b;
}

/// The portable product in GF(2¹⁹²).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf192_mul_portable(a: &Gf192, b: &Gf192, out: &mut Gf192) {
    *out = a.mul_portable(*b);
}

/// A product in GF(2²⁵⁶), as the build dispatches it.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf256_mul(a: &Gf256, b: &Gf256, out: &mut Gf256) {
    *out = *a * *b;
}

/// The portable product in GF(2²⁵⁶).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf256_mul_portable(a: &Gf256, b: &Gf256, out: &mut Gf256) {
    *out = a.mul_portable(*b);
}

/// Four products of secret factors in one call, as the prover's passes make them at four points:
/// with the products that a proof uses (`Field::with_products`), in GF(2¹⁹²) and GF(2²⁵⁶), whose
/// kernels make them in step in vector registers. Not with the portable products, which make them
/// one after another (`voleith_probe_gf192_mul_portable`).
#[cfg(not(voleith_portable))]
fn mul4_with_products<F: Field>(a: &[F; 4], b: &[F; 4]) -> [F; 4] {
    struct Four<'a, F>(&'a [F; 4], &'a [F; 4]);
    impl<F: Field> WithProducts<F> for Four<'_, F> {
        type Output = [F; 4];
        #[inline(always)]
        fn run<P: Products<F>>(self, p: P) -> [F; 4] {
            p.mul4(self.0, self.1)
        }
    }
    F::with_products(Four(a, b))
}

/// [`mul4_with_products`] in GF(2¹⁹²).
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf192_mul4(a: &[Gf192; 4], b: &[Gf192; 4], out: &mut [Gf192; 4]) {
    *out = mul4_with_products(a, b);
}

/// [`mul4_with_products`] in GF(2²⁵⁶).
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_gf256_mul4(a: &[Gf256; 4], b: &[Gf256; 4], out: &mut [Gf256; 4]) {
    *out = mul4_with_products(a, b);
}

/// A committed bit's term `w_i·X` at four points of GF(2²⁵⁶): the mask over the four limbs of
/// each element.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_x_if_bit_256(x: &L4<Gf256>, byte: &u8, out: &mut L4<Gf256>) {
    *out = x_if_bit(*x, *byte, 5);
}

/// A committed byte's term at four points of GF(2¹⁹²) (`cs::byte_term`).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_byte_term_192(
    c: &[L4<Gf192>; 8],
    w: &[u8; 2],
    out: &mut L4<Gf192>,
) {
    *out = byte_term(c, w, 3);
}

/// The plain check over eight constraint values of GF(2²⁵⁶): their limbs folded into one word
/// each (`Field::or_limbs`), then as in GF(2¹²⁸).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_fold_failure_256(values: &[Gf256; 8], out: &mut usize) {
    let (mut failed, mut leading) = (Mask::FALSE, 0);
    for &v in values {
        (failed, leading) = fold_failure(failed, leading, v.or_limbs());
    }
    *out = leading;
}

/// `ZKHash`'s absorption of eight secret values of GF(2¹⁹²) with the products that the passes of
/// a proof use (`Field::with_products`), each sum reduced once. Not with the portable products,
/// for the reason of `voleith_probe_zk_absorb`: the product is then a call, after which the loop
/// reloads the slices of powers and their lengths from stack slots that the checker takes for
/// secret (Apple M4, 2026-12-10). Memcheck checks that build.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_zk_absorb_192(
    h: &[Gf192; 2],
    xs: &[Gf192; 8],
    s: &[Gf192; 9],
    t: &[Gf192; 9],
    out: &mut [Gf192; 2],
) {
    struct Absorb<'a> {
        h: [Gf192; 2],
        xs: &'a [Gf192],
        pows: [&'a [Gf192]; 2],
    }
    impl WithProducts<Gf192> for Absorb<'_> {
        type Output = [Gf192; 2];
        #[inline(always)]
        fn run<P: Products<Gf192>>(self, p: P) -> [Gf192; 2] {
            p.zk_absorb(self.h, self.xs, self.pows)
        }
    }
    *out = <Gf192 as Field>::with_products(Absorb {
        h: *h,
        xs,
        pows: [s, t],
    });
}

/// `VOLEHash` over GF(2²⁵⁶) of a row of a proof with 8,616 committed bits, for `u` a secret.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_vole_hash_256(
    h: &WideVoleHasher<Gf256>,
    x: &[u8; 1100],
    out: &mut [u8; 34],
) {
    h.hash_into(x, out);
}

/// `LeafHash` at λ = 192 of a leaf's expansion, whose first 24 bytes are the leaf's seed: the hash
/// leaves as nine words, for the reason of `voleith_probe_leaf_hash`.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_leaf_hash_192(uhash: &[u8; 72], x: &[u8; 96], out: &mut [u64; 9]) {
    let h = leaf_hash192(uhash, x);
    for (o, word) in out.iter_mut().zip(h.as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*word);
    }
}

/// `LeafHash` at λ = 256.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_leaf_hash_256(
    uhash: &[u8; 96],
    x: &[u8; 128],
    out: &mut [u64; 12],
) {
    let h = leaf_hash256(uhash, x);
    for (o, word) in out.iter_mut().zip(h.as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*word);
    }
}

/// The transposition of 192 secret rows of 32 bytes into the elements of GF(2¹⁹²) of their 256 bit
/// positions, three limbs each (`vole::transpose_group_wide`).
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_transpose_192(
    rows: &[u8; 6144],
    scratch: &mut [[u64; 4]; 64],
    out: &mut [[u64; 3]; 256],
) {
    transpose_group_wide::<3>(rows, 32, 0, scratch, out);
}

/// The transposition of 256 secret rows, four limbs each.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_transpose_256(
    rows: &[u8; 8192],
    scratch: &mut [[u64; 4]; 64],
    out: &mut [[u64; 4]; 256],
) {
    transpose_group_wide::<4>(rows, 32, 0, scratch, out);
}

/// The children of eight nodes of the seed tree at λ = 192: AES-192 of three counter blocks under
/// each secret key, the eight schedules made in step. The bytes leave folded into one word, since
/// a copy of them would be a call of `memcpy`.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_node_blocks_192(
    keys: &[[u8; 24]; 8],
    iv: &[u8; 16],
    out: &mut u128,
) {
    let children = <L192 as Level>::node_children::<8>(keys, iv, &[7, 8, 9, 10, 11, 12, 13, 14]);
    *out = children
        .as_flattened()
        .as_flattened()
        .as_chunks::<16>()
        .0
        .iter()
        .fold(0, |acc, b| acc ^ u128::from_le_bytes(*b));
}

/// The eight blocks of each of eight leaves at λ = 256 (AES-256), their seeds and what their
/// commitments hash.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_leaf_blocks_256(
    keys: &[[u8; 32]; 8],
    iv: &[u8; 16],
    out: &mut u128,
) {
    let leaves = <L256 as Level>::leaf_bits::<8>(keys, iv, 5);
    *out = leaves
        .as_flattened()
        .iter()
        .fold(0, |acc, b| acc ^ u128::from_le_bytes(*b));
}

/// A leaf's expansion at λ = 192 (`prg::stream_192`): the schedule of a secret key of AES-192,
/// then 2857 bytes of its stream, the last block cut, as `voleith_probe_prg_stream` at 128.
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_prg_stream_192(sd: &[u8; 24], iv: &[u8; 16], out: &mut [u8; 2857]) {
    stream_192(sd, iv, 0x8000_0001, out);
}

/// A leaf's expansion at λ = 256 (`prg::stream_256`).
#[cfg(not(voleith_portable))]
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_prg_stream_256(sd: &[u8; 32], iv: &[u8; 16], out: &mut [u8; 2857]) {
    stream_256(sd, iv, 0x8000_0001, out);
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

/// The plain AES of the AES gadget, AES-128 over one block under a secret key.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_aes128_owf(key: &[u8; 16], x: &[u8; 16], out: &mut [u8; 16]) {
    voleith::gadgets::aes::owf_kernel::<4>(key, x, out);
}

/// AES-256 over two blocks under a secret key.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_aes256_owf(key: &[u8; 32], x: &[u8; 16], out: &mut [u8; 32]) {
    voleith::gadgets::aes::owf_kernel::<8>(key, x, out);
}

/// The plain Rijndael of FAEST-EM's gadget with 4 columns, AES-128 under the key `x`, of the
/// secret plaintext `key`, plus `key`.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_em128_owf(key: &[u8; 16], x: &[u8; 16], out: &mut [u8; 16]) {
    voleith::gadgets::em::owf_kernel::<4, 16>(key, x, out);
}

/// Rijndael with 6 columns, blocks and keys of 192 bits.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_em192_owf(key: &[u8; 24], x: &[u8; 24], out: &mut [u8; 24]) {
    voleith::gadgets::em::owf_kernel::<6, 24>(key, x, out);
}

/// Rijndael with 8 columns, blocks and keys of 256 bits, whose ShiftRows shifts rows 2 and 3 by 3
/// and 4 places.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_em256_owf(key: &[u8; 32], x: &[u8; 32], out: &mut [u8; 32]) {
    voleith::gadgets::em::owf_kernel::<8, 32>(key, x, out);
}

/// The kernels of FAEST's CRT-based masks on secrets in `input`: the linear forms of a matrix
/// (its 32 words, 16 rows over 128 bits) at a mask (words 34 and 35), the product of `bits` upper
/// bits (word 36) by `M_tree` (words 32 and 33), and the residue of `2 degree` bits (word 37)
/// modulo a tree modulus `modulus` of degree `degree`. The modulus, the degree and the count of
/// bits are public and arrive in registers, as in the commitment, where they come from the
/// parameters: with them constant, as this probe had them, LLVM unrolled the loops and kept them
/// free of branches, while the commitment's `reduce_small` had a branch on a secret bit (`bt` and
/// `jb`) on x86-64 that only Memcheck saw.
#[unsafe(no_mangle)]
pub extern "C" fn voleith_probe_faest_crt(
    input: &[u64; 38],
    out: &mut [u64; 5],
    modulus: u64,
    degree: usize,
    bits: usize,
) {
    use voleith::faest::crt;
    let (rows, m_tree, mask) = (&input[..32], &input[32..34], &input[34..36]);
    let (degree, bits) = (degree.min(16), bits.min(63));
    let forms: [u64; 1] = crt::mat_vec(rows, 2, 16, mask);
    let product: [u64; 3] = crt::poly_mul_small(input[36], bits, m_tree);
    out[0] = forms[0];
    out[1] = crt::reduce_small(input[37], modulus, degree);
    out[2..].copy_from_slice(&product);
}
