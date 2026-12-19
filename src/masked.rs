//! Masked primitives, for a FAEST signing that withstands power analysis (feature `masked`).
//! Hidden: not part of the API, which comes with the masked signing.
//!
//! A secret in `N` Boolean shares is `N` values whose sum, their XOR, is the secret, any `N - 1` of
//! them uniformly random: an attacker who sees `N - 1` values that the code computes learns
//! nothing about the secret, which is security in the probing model at order `N - 1`. Operations
//! that are linear act on each share alone. A product takes fresh randomness, from a generator of
//! 64-bit words as side-channel-toolkit's `mask` takes it.
//!
//! * [`gf`]: elements of $`\mathrm{GF}(2^\lambda)`$ in shares, and their product by the
//!   multiplication of Ishai, Sahai and Wagner (CRYPTO 2003).
//! * [`keccak`]: Keccak-f\[1600\] on a state in shares, its lanes as words of 32 bits, and SHAKE128
//!   and SHAKE256 over masked and public input.
//! * [`aes`]: AES and Rijndael bitsliced on a state in shares, the one-way functions of FAEST and
//!   FAEST-EM with their witnesses in shares.
//!
//! Words of 32 bits in Boolean shares are side-channel-toolkit's `mask::Boolean<u32, N>`, whose AND
//! is the multiplication of Ishai, Sahai and Wagner over bits, in assembly with two and three
//! shares on 32-bit Arm, the Cortex-M4 of the boards that measure power.
//!
//! The shares of a word lie side by side, `[u32; N]`, where side-channel-toolkit's AND reads and
//! writes them in place. Everything linear runs one share at a time (`per_share`): a function call
//! for each share, and between two calls a separation, which on 32-bit Arm clears every general
//! register that it may and puts a zero word on the memory bus and on the operand buses. So no
//! register and no bus holds a share of a value and then another share of the same value, which the
//! simulation of the compiled code on a Cortex-M4 found in a first version that computed share after
//! share of each word (side-channel-toolkit's `leakage`, the transition and bus models). Within one
//! call, values of one share only meet values of the same share, whose XOR is that share of their
//! sum.
//!
//! Every operation on a share passes its result through an optimization barrier, so that the
//! compiler computes the values as written and cannot reorder a sum so that it combines two shares
//! of a secret.

use side_channel_toolkit::mask::Boolean;

/// The AND of two words in shares into `out`, by side-channel-toolkit's gadget, which reads and
/// writes the shares where they are: in assembly with two and three shares on 32-bit Arm.
#[inline(always)]
pub(crate) fn and_words<const N: usize>(
    a: &[u32; N],
    b: &[u32; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [u32; N],
) {
    Boolean::from_shares_ref(a).and_into(
        Boolean::from_shares_ref(b),
        rng,
        Boolean::from_shares_mut(out),
    );
}

/// Runs `f` on each share `s` in turn, from 0 to `N - 1`, each in a call of its own, with a
/// [`separate`] after each. `f` must touch share `s` of its maskings only, and public values, and
/// its call must keep within [`SEPARATION_STACK`] bytes of stack: deeper calls take
/// [`per_share_deep`].
#[inline(always)]
pub(crate) fn per_share<const N: usize>(mut f: impl FnMut(usize)) {
    separate();
    for s in 0..N {
        pass(&mut f, s);
        separate();
    }
}

/// One share's call of [`per_share`]: never inlined, so that its registers are its own.
#[inline(never)]
fn pass<F: FnMut(usize)>(f: &mut F, s: usize) {
    f(s);
}

/// [`per_share`] for a call that goes deeper than [`SEPARATION_STACK`] bytes of stack, into the
/// plain code of the crate (the VOLE check, ZKHash, the interpolation, the lifted tags, the
/// residues, LeafHash): the separations wipe [`DEEP_SEPARATION_STACK`] bytes below the stack
/// pointer, so that the next share's call does not store over the values that this one left
/// there. The simulation found the VOLE check's share calls doing so, 2,328 bytes deep.
#[inline(always)]
pub(crate) fn per_share_deep<const N: usize>(mut f: impl FnMut(usize)) {
    separate_deep();
    for s in 0..N {
        pass_deep(&mut f, s);
        separate_deep();
    }
}

/// One share's call of [`per_share_deep`]: never inlined, and named apart from [`pass`], so that
/// the check of the stack's depth (`embedded/sign/stackcheck.py`) holds it to the deeper limit.
#[inline(never)]
fn pass_deep<F: FnMut(usize)>(f: &mut F, s: usize) {
    f(s);
}

/// Runs `f` in a call of its own, then a [`separate`]: for work that touches shares of different
/// indices of different secrets, as a product of Ishai, Sahai and Wagner does, and never two shares
/// of one secret. What runs before it must end with a separation, as [`per_share`] and `isolated`
/// do.
#[inline(always)]
pub(crate) fn isolated(f: impl FnOnce()) {
    once(f);
    separate();
}

/// The call of [`isolated`]: never inlined.
#[inline(never)]
fn once<F: FnOnce()>(f: F) {
    f();
}

/// A separation between work on different shares: on 32-bit Arm a zero word loaded over the
/// memory bus, every general register that inline assembly may change cleared (all but `r6`, `r7`,
/// `sp` and `pc`, which the calls restore), the [`SEPARATION_STACK`] bytes below the stack pointer
/// overwritten with zeros, where the call on the share before kept its values, and zeros on the
/// operand buses. Elsewhere nothing.
///
/// Without the wipe of the stack, the call on the next share stored its values in the same slots,
/// over those of the share before: the simulation's transition model, which counts the bits that a
/// store flips in memory, found the sum of two shares of a value there.
#[inline(always)]
pub(crate) fn separate() {
    barrier::separate();
}

/// The bytes of stack that [`separate`] wipes: fourteen stores of eleven registers. The deepest
/// call of [`per_share`] or [`isolated`] in the masked signing uses 524 bytes (on 2026-12-19,
/// LeafHash's, before it moved to [`per_share_deep`], then 508, the AES's rounds, by their pushes
/// and stack adjustments along their direct calls, `embedded/sign/stackcheck.py`).
#[cfg_attr(any(miri, not(target_arch = "arm")), allow(dead_code))]
pub(crate) const SEPARATION_STACK: usize = 616;

/// The bytes of stack that [`separate_deep`] wipes: thirteen rounds of eight stores of ten
/// registers. The deepest call of [`per_share_deep`] in the masked signing uses 3,440 bytes (the
/// lifted tags, through the transposition's buffers).
#[cfg_attr(any(miri, not(target_arch = "arm")), allow(dead_code))]
pub(crate) const DEEP_SEPARATION_STACK: usize = 4160;

/// [`separate`], wiping [`DEEP_SEPARATION_STACK`] bytes of stack, for [`per_share_deep`].
#[inline(always)]
pub(crate) fn separate_deep() {
    barrier::separate_deep();
}

pub mod aes;
pub mod gf;
pub mod keccak;
#[cfg(test)]
mod probing;
pub(crate) mod vole;

/// Entry points of the simulation's probes (`embedded/leakage/probes`) into parts of the masked
/// signing that are not public otherwise, at FAEST-128f's parameters. Not an API. Each takes its
/// shares one after the other as the probe receives them and gives its result the same way,
/// converting one share per call as the signing does: a probe that copied the shares itself, in
/// one loop, would put word `k` of two shares through one register in a row, which the simulation
/// finds in the probe rather than in the code it measures.
#[doc(hidden)]
pub mod probes {
    use super::{Fault, gf::Vector, per_share, per_share_deep};
    use crate::{
        Gf128, L128,
        bavc::{self, Hashed},
        keep::Buf,
        level::Bytes,
        profile::Profile,
        vole::{LevelRows, Rows},
    };
    use alloc::vec::Vec;

    /// The `N` shares of `len` bytes each in `bytes`, each in a vector of its own.
    fn split<const N: usize>(bytes: &[u8], len: usize) -> [Vec<u8>; N] {
        let mut out: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
        per_share::<N>(|s| out[s] = bytes[len * s..len * (s + 1)].to_vec());
        out
    }

    /// The check of the tree's nodes on a stream of 32 bytes in shares, and its unmasked result.
    pub fn check_distinct<const N: usize>(stream: &[u8], rng: &mut impl FnMut() -> u64) -> bool {
        let s = split::<N>(stream, 32);
        let mut check = super::vole::Check::<N>::new();
        check.distinct(&s, rng);
        check.passed()
    }

    /// The leaf of instance 0 of FAEST-128f whose key is `key` (`N` shares of 16 bytes), its
    /// commitment in shares before the signing unmasks it (being public, it differs between a
    /// fixed key and random ones, which a test of fixed against random would find): share by
    /// share into `out`, the seed (16 bytes) then the commitment (48 bytes).
    ///
    /// # Errors
    /// [`Fault`] from the check of the counters.
    pub fn leaf128<const N: usize>(
        key: &[u8],
        iv: &[u8; 16],
        rng: &mut impl FnMut() -> u64,
        out: &mut [u8],
    ) -> Result<(), Fault> {
        let profile = Profile::<L128>::FAST;
        let ukey = bavc::uhash_keys::<L128>(&profile, iv)[0];
        let k: [&[u8]; N] = core::array::from_fn(|s| &key[16 * s..16 * (s + 1)]);
        let mut seed = [[0u8; 16]; N];
        let mut com = [<L128 as crate::level::Level>::LeafCom::ZERO; N];
        Hashed::leaf_shares::<L128, N>(&profile, iv, &ukey, 0, &k, &mut seed, &mut com, rng)?;
        per_share::<N>(|s| {
            out[64 * s..64 * s + 16].copy_from_slice(&seed[s]);
            out[64 * s + 16..64 * (s + 1)].copy_from_slice(com[s].as_bytes());
            seed[s] = [0; 16];
        });
        Ok(())
    }

    /// Leaf `j` of instance 0 of FAEST-128f whose seed is `seed` (`N` shares of 16 bytes),
    /// expanded into `lhat` bytes: share by share into `out`, $`u_0`$ then the instance's rows.
    ///
    /// # Errors
    /// [`Fault`] from the check of the counters.
    pub fn expand128<const N: usize>(
        seed: &[u8],
        iv: &[u8; 16],
        j: usize,
        lhat: usize,
        rng: &mut impl FnMut() -> u64,
        out: &mut [u8],
    ) -> Result<(), Fault> {
        let profile = Profile::<L128>::FAST;
        let depth = profile.depth(0);
        let mut sd = [[0u8; 16]; N];
        per_share::<N>(|s| sd[s].copy_from_slice(&seed[16 * s..16 * (s + 1)]));
        let mut rows: [LevelRows<L128>; N] = core::array::from_fn(|_| Rows::zero(lhat, 128, true));
        let mut us: [Buf<u8>; N] =
            core::array::from_fn(|_| Buf::zeroed(profile.tau() * lhat, true));
        super::vole::expand_leaf::<L128, N>(
            &profile, &sd, iv, 0, j, lhat, &mut rows, &mut us, rng,
        )?;
        let per = lhat * (1 + depth);
        per_share::<N>(|s| {
            sd[s] = [0; 16];
            let o = &mut out[s * per..(s + 1) * per];
            o[..lhat].copy_from_slice(&us[s][..lhat]);
            for d in 0..depth {
                o[lhat * (1 + d)..lhat * (2 + d)].copy_from_slice(rows[s].row(d));
            }
        });
        Ok(())
    }

    /// The elementwise product of two vectors of two elements in shares (`a` and `b`: each share
    /// four words, an element its low then its high word), `b` refreshed first, as QuickSilver's
    /// products run, into `out` the same way.
    pub fn vector_mul<const N: usize>(
        a: &[u64],
        b: &[u64],
        rng: &mut impl FnMut() -> u64,
        out: &mut [u64],
    ) {
        let element = |w: &[u64], s: usize, k: usize| {
            Gf128(u128::from(w[4 * s + 2 * k]) | (u128::from(w[4 * s + 2 * k + 1]) << 64))
        };
        let va = Vector::<Gf128, N>::from_fn(2, |s, k| element(a, s, k));
        let vb = Vector::<Gf128, N>::from_fn(2, |s, k| element(b, s, k));
        let z = va.mul_refreshed(&vb, rng);
        per_share::<N>(|s| {
            for (k, v) in z.s[s].iter().enumerate() {
                // the halves of the element, cut on purpose
                out[4 * s + 2 * k] = v.0 as u64;
                out[4 * s + 2 * k + 1] = (v.0 >> 64) as u64;
            }
        });
    }

    /// `H5(iv, e, label)` at λ = 128 of a label in shares (`N` shares of 16 bytes), in shares
    /// into `out`.
    pub fn h5_128<const N: usize>(
        label: &[u8],
        iv: &[u8; 16],
        e: u32,
        rng: &mut impl FnMut() -> u64,
        out: &mut [u64; N],
    ) {
        let mut l = [[0u8; 32]; N];
        per_share::<N>(|s| l[s][..16].copy_from_slice(&label[16 * s..16 * (s + 1)]));
        crate::faest::masked::h5::<L128, N>(iv, e, &l, 16, rng, out);
        per_share::<N>(|s| l[s] = [0; 32]);
    }

    /// QuickSilver's S-box constraints, forward and backward, on one byte at the point 3: the
    /// byte's shares in `w` (`N` shares of 4 bytes, the byte the first of each, so that no word
    /// holds two shares, as none does in the signing), its eight bits' tags in `tags` (`N` shares
    /// of 128 bytes), the two results' shares into `out` (32 bytes a share, forward then
    /// backward).
    pub fn sbox_constraints<const N: usize>(
        w: &[u8],
        tags: &[u8],
        rng: &mut impl FnMut() -> u64,
        out: &mut [u8],
    ) {
        use crate::field::Field;
        // each share's byte in a word of its own, as the signing keeps each share's witness in a
        // buffer of its own
        let mut wb = [[0u8; 4]; N];
        let mut t: [Vec<Gf128>; N] = core::array::from_fn(|_| Vec::new());
        per_share::<N>(|s| {
            wb[s][0] = w[4 * s];
            t[s] = (0..8)
                .map(|k| Gf128::from_le_slice(&tags[128 * s + 16 * k..128 * s + 16 * (k + 1)]))
                .collect();
        });
        let (mut f, mut b) = ([Gf128::ZERO; N], [Gf128::ZERO; N]);
        crate::faest::masked::quicksilver::probe_sbox::<Gf128, N>(
            core::array::from_fn(|s| &t[s][..]),
            core::array::from_fn(|s| &wb[s][..]),
            3,
            rng,
            &mut f,
            &mut b,
        );
        per_share::<N>(|s| {
            f[s].write_le(&mut out[32 * s..32 * s + 16]);
            b[s].write_le(&mut out[32 * s + 16..32 * (s + 1)]);
            f[s] = Gf128::ZERO;
            b[s] = Gf128::ZERO;
        });
    }

    /// H3 of a key (`N` shares of 16 bytes) and the public $`\mu \| \rho`$ (48 bytes) at
    /// λ = 128, as the signing runs it: `r`'s shares into `out` (16 bytes a share). The signing
    /// then squeezes `iv_pre` in the clear, left out here: public, it differs between a fixed key
    /// and random ones, which a test of fixed against random would find.
    pub fn h3_128<const N: usize>(
        key: &[u8],
        public: &[u8],
        rng: &mut impl FnMut() -> u64,
        out: &mut [u8],
    ) {
        let k: [&[u8]; N] = core::array::from_fn(|s| &key[16 * s..16 * (s + 1)]);
        let (mut r, sponge) =
            crate::faest::masked::sign::h3::<L128, N>(&k, &public[..32], &public[32..48], rng);
        drop(sponge);
        per_share::<N>(|s| {
            out[16 * s..16 * (s + 1)].copy_from_slice(&r[s]);
            zeroize::Zeroize::zeroize(&mut r[s]);
        });
    }

    /// The bytes of a share of the VOLE check's secrets in [`vole_check_128`]: $`u`$'s 16 bits,
    /// the 10 masks $`\bar u`$, their 10 tags $`\bar v`$ and the 16 bits' tags.
    pub const VOLE_CHECK_SHARE: usize = 2 + 16 * (10 + 10 + 16);

    /// The VOLE check's hashes share by share at λ = 128 for 16 witness bits (the loop of the
    /// signing's 960 or more, shorter), as the signing runs them: the secrets in `secret` (`N` shares of [`VOLE_CHECK_SHARE`] bytes), `chall1` public
    /// (136 bytes), the shares of $`\tilde u`$ then $`\tilde v`$ into `out` (128 bytes a share).
    pub fn vole_check_128<const N: usize>(secret: &[u8], chall1: &[u8], out: &mut [u8]) {
        use crate::field::Field;
        const PER: usize = VOLE_CHECK_SHARE;
        let elements = |b: &[u8], from: usize, n: usize| -> Vec<Gf128> {
            (0..n)
                .map(|k| Gf128::from_le_slice(&b[from + 16 * k..from + 16 * (k + 1)]))
                .collect()
        };
        let mut u = [[0u8; 2]; N];
        let mut ub: [Vec<Gf128>; N] = core::array::from_fn(|_| Vec::new());
        let mut vb: [Vec<Gf128>; N] = core::array::from_fn(|_| Vec::new());
        let mut tg: [Vec<Gf128>; N] = core::array::from_fn(|_| Vec::new());
        per_share::<N>(|s| {
            let b = &secret[PER * s..PER * (s + 1)];
            u[s].copy_from_slice(&b[..2]);
            ub[s] = elements(b, 2, 10);
            vb[s] = elements(b, 2 + 160, 10);
            tg[s] = elements(b, 2 + 320, 16);
        });
        let (mut ut, mut vt) = ([[Gf128::ZERO; 4]; N], [[Gf128::ZERO; 4]; N]);
        crate::faest::masked::sign::vole_check_shares::<Gf128, N>(
            chall1,
            16,
            core::array::from_fn(|s| &u[s][..]),
            core::array::from_fn(|s| &ub[s][..]),
            core::array::from_fn(|s| &vb[s][..]),
            core::array::from_fn(|s| &tg[s][..]),
            &mut ut,
            &mut vt,
        );
        per_share::<N>(|s| {
            for i in 0..4 {
                ut[s][i].write_le(&mut out[128 * s + 16 * i..128 * s + 16 * (i + 1)]);
                vt[s][i].write_le(&mut out[128 * s + 64 + 16 * i..128 * s + 64 + 16 * (i + 1)]);
            }
            ut[s] = [Gf128::ZERO; 4];
            vt[s] = [Gf128::ZERO; 4];
        });
    }

    /// The labels of gates 0 to 3 of FAEST-128f from rows of $`V`$ in shares (`N` shares of 128
    /// rows of 16 bytes), as the build with `low-memory` makes them, into `out` (64 bytes a share).
    #[cfg(feature = "low-memory")]
    pub fn gate_labels_128<const N: usize>(rows: &[u8], out: &mut [u8]) {
        let r: [&[u8]; N] = core::array::from_fn(|s| &rows[2048 * s..2048 * (s + 1)]);
        let mut chunks = out.chunks_mut(64);
        let o: [&mut [u8]; N] = core::array::from_fn(|_| chunks.next().expect("a share's labels"));
        crate::faest::masked::probe_gate_labels::<N>(r, o);
    }

    /// The transposition of 128 rows of 40 bytes in shares (`N` shares of 5,120 bytes) into the
    /// 320 tags of their columns, share by share, as the lifted tags are made: in place with
    /// `low-memory`, the board's build (one cell of 32 bytes and 8 bytes put aside), else into a
    /// buffer of its own. The tags' shares into `out` (5,120 bytes a share).
    pub fn transpose_128<const N: usize>(rows: &[u8], out: &mut [u8]) {
        use crate::{field::Field, level::Level};
        per_share_deep::<N>(|s| {
            let mut r = Rows::<Gf128>::zero(40, 128, true);
            for j in 0..128 {
                r.row_mut(j)
                    .copy_from_slice(&rows[5120 * s + 40 * j..5120 * s + 40 * (j + 1)]);
            }
            #[cfg(feature = "low-memory")]
            let t = <L128 as Level>::transpose_in_place(true, r, 320);
            #[cfg(not(feature = "low-memory"))]
            let t = <L128 as Level>::transpose(true, &r, 0, 320);
            for (k, e) in t.iter().enumerate() {
                e.write_le(&mut out[5120 * s + 16 * k..5120 * s + 16 * (k + 1)]);
            }
        });
    }

    /// The refresh of a masked key's shares before each signature (`N` shares of 16 bytes), into
    /// `out`.
    pub fn refresh<const N: usize>(key: &[u8], rng: &mut impl FnMut() -> u64, out: &mut [u8]) {
        let mut shares = split::<N>(key, 16);
        crate::faest::masked::api::refresh(&mut shares, rng);
        per_share::<N>(|s| {
            out[16 * s..16 * (s + 1)].copy_from_slice(&shares[s]);
            zeroize::Zeroize::zeroize(&mut shares[s]);
        });
    }
}

/// A fault that a check of the masked code found: what it was computing is not released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

#[cfg(test)]
std::thread_local! {
    /// Faults that the tests inject, in the thread that sets them: `1` skips the write of the
    /// counter of the second block of a pair in `aes::Ctr::stream`, `2` makes the second block of
    /// a node's expansion in the tree equal to its first after the stream, `0` none.
    pub(crate) static INJECT: core::cell::Cell<u8> = const { core::cell::Cell::new(0) };
}

/// The operations of the masked circuits (the rows of Keccak's χ, the S-box of AES) on the masking
/// of a word, for the tests: the circuits written over it compute what the code of the crate
/// computes, on side-channel-toolkit's maskings and on a type that records every value, for the
/// check of the probing model.
#[cfg(test)]
pub(crate) trait Gates: Sized {
    /// The XOR, share by share.
    fn xor(&self, other: &Self) -> Self;

    /// The complement, of one share.
    fn not(&self) -> Self;

    /// The AND, with fresh randomness.
    fn and(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self;
}

#[cfg(test)]
impl<const N: usize> Gates for Boolean<u32, N> {
    #[inline(always)]
    fn xor(&self, other: &Self) -> Self {
        Boolean::xor(self, other)
    }

    #[inline(always)]
    fn not(&self) -> Self {
        Boolean::not(self)
    }

    #[inline(always)]
    fn and(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        Boolean::and(self, other, rng)
    }
}

/// Optimization barriers: a value that the compiler cannot see through, in the register that
/// holds it, with no instruction emitted. And the separation between shares.
#[allow(unsafe_code)]
mod barrier {
    /// The zero word that a separation loads.
    #[cfg(all(not(miri), target_arch = "arm"))]
    static ZERO: u32 = 0;

    /// [`super::separate`] on 32-bit Arm.
    #[cfg(all(not(miri), target_arch = "arm"))]
    #[inline(always)]
    pub(crate) fn separate() {
        const _: () = assert!(super::SEPARATION_STACK == 14 * 44);
        // SAFETY: the block reads the static zero word through a valid pointer, then writes zero
        // to the registers that it declares as outputs (late: the pointer may lie in one of them,
        // read first) and to the 616 bytes of stack below the stack pointer, which hold nothing
        // live: without `nostack` an asm block may use the stack below the stack pointer. It moves
        // neither the stack pointer nor anything else, and sets the flags, which it does not
        // declare preserved.
        unsafe {
            core::arch::asm!(
                "ldr r1, [{zero}]",
                "movs r0, #0",
                "movs r1, #0",
                "movs r2, #0",
                "movs r3, #0",
                "movs r4, #0",
                "movs r5, #0",
                "mov r8, r0",
                "mov r9, r0",
                "mov r10, r0",
                "mov r11, r0",
                "mov r12, r0",
                "subw lr, sp, #616",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11, r12}}",
                "movs r0, #0",
                "mov lr, r0",
                "cmp r0, r0",
                zero = in(reg) core::ptr::addr_of!(ZERO),
                lateout("r0") _,
                lateout("r1") _,
                lateout("r2") _,
                lateout("r3") _,
                lateout("r4") _,
                lateout("r5") _,
                lateout("r8") _,
                lateout("r9") _,
                lateout("r10") _,
                lateout("r11") _,
                lateout("r12") _,
                lateout("lr") _,
            );
        }
    }

    /// [`super::separate_deep`] on 32-bit Arm: as [`separate`], but the stack below the stack
    /// pointer wiped to [`super::DEEP_SEPARATION_STACK`] bytes by a loop of eight stores of ten
    /// zero registers, `r12` counting the rounds, a public count.
    #[cfg(all(not(miri), target_arch = "arm"))]
    #[inline(always)]
    pub(crate) fn separate_deep() {
        const _: () = assert!(super::DEEP_SEPARATION_STACK == 13 * 8 * 40);
        // SAFETY: as in `separate`: the block reads the static zero word, writes zero to the
        // registers it declares as outputs, and writes the stack below the stack pointer, which
        // holds nothing live, to 4,160 bytes. It moves neither the stack pointer nor anything else.
        unsafe {
            core::arch::asm!(
                "ldr r1, [{zero}]",
                "movs r0, #0",
                "movs r1, #0",
                "movs r2, #0",
                "movs r3, #0",
                "movs r4, #0",
                "movs r5, #0",
                "mov r8, r0",
                "mov r9, r0",
                "mov r10, r0",
                "mov r11, r0",
                "movs r12, #13",
                "sub lr, sp, #4160",
                "2:",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "stm lr!, {{r0, r1, r2, r3, r4, r5, r8, r9, r10, r11}}",
                "subs r12, r12, #1",
                "bne 2b",
                "movs r0, #0",
                "mov lr, r0",
                "mov r12, r0",
                "cmp r0, r0",
                zero = in(reg) core::ptr::addr_of!(ZERO),
                lateout("r0") _,
                lateout("r1") _,
                lateout("r2") _,
                lateout("r3") _,
                lateout("r4") _,
                lateout("r5") _,
                lateout("r8") _,
                lateout("r9") _,
                lateout("r10") _,
                lateout("r11") _,
                lateout("r12") _,
                lateout("lr") _,
            );
        }
    }

    /// Elsewhere: nothing.
    #[cfg(any(miri, not(target_arch = "arm")))]
    #[inline(always)]
    pub(crate) fn separate() {}

    /// Elsewhere: nothing.
    #[cfg(any(miri, not(target_arch = "arm")))]
    #[inline(always)]
    pub(crate) fn separate_deep() {}

    /// `x`, opaque to the compiler, in one register.
    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x",
        )
    ))]
    #[inline(always)]
    pub(crate) fn u64(mut x: u64) -> u64 {
        // SAFETY: the block holds no instruction, only a comment that names the register, and
        // leaves the register, memory, the stack and the flags as they were.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }

    /// `x`, opaque to the compiler, in two registers of 32 bits.
    #[cfg(all(
        not(miri),
        any(target_arch = "x86", target_arch = "arm", target_arch = "riscv32")
    ))]
    #[inline(always)]
    pub(crate) fn u64(x: u64) -> u64 {
        // the halves of the word, cut on purpose
        let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
        // SAFETY: as above, for both registers.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(reg) lo,
                inout(reg) hi,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }

    /// Elsewhere, and under Miri, which sees through it: `black_box`, which may go through memory.
    #[cfg(any(
        miri,
        not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv32",
        ))
    ))]
    #[inline(always)]
    pub(crate) fn u64(x: u64) -> u64 {
        core::hint::black_box(x)
    }
}

/// A generator of 64-bit words for the tests: SplitMix64, not for secrets.
#[cfg(test)]
pub(crate) fn test_rng(seed: u64) -> impl FnMut() -> u64 {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}
