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
//! Every operation on a share passes its result through an optimization barrier, so that the
//! compiler computes the values as written and cannot reorder a sum so that it combines two shares
//! of a secret. What the compiled code does with the shares in registers and on buses is a
//! question for the simulation of side-channel-toolkit's `leakage`, not for this module.

use side_channel_toolkit::mask::Boolean;

pub mod aes;
pub mod gf;
pub mod keccak;
#[cfg(test)]
mod probing;

/// The operations of the masked circuits (the rows of Keccak's χ, the S-box of AES) on the masking
/// of a word: written once over this trait, the circuits run on side-channel-toolkit's maskings,
/// and in the tests on a type that records every value, for the check of the probing model.
pub(crate) trait Gates: Sized {
    /// The XOR, share by share.
    fn xor(&self, other: &Self) -> Self;

    /// The complement, of one share.
    fn not(&self) -> Self;

    /// The AND, with fresh randomness.
    fn and(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self;
}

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
/// holds it, with no instruction emitted.
#[allow(unsafe_code)]
mod barrier {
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
