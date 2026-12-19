//! Zero-knowledge proofs that you know secret bits satisfying polynomial constraints, built on the
//! VOLE-in-the-head proof system of FAEST.
//!
//! You describe what you prove by implementing [`Statement`]: how many secret bits there are, the
//! degree of the constraints, the public inputs, and the constraints themselves. The constraints
//! are written once, over an evaluator ([`Eval`]) that serves both the prover and the verifier,
//! and over every security level ([`Level`]). [`prove`] makes a proof from a witness, and
//! [`verify`] checks it. Proofs rest on AES and SHAKE only, and the statement and profile fix
//! their length ([`Shape::proof_bytes`]).
//!
//! * The security level is a parameter of the profile: [`L128`], [`L192`] or [`L256`],
//!   $`\lambda = 128`$, $`192`$ or $`256`$. [`Profile::SMALL`] gives shorter proofs and
//!   [`Profile::FAST`] faster ones, with the parameters of FAEST-λs and FAEST-λf v3 since 0.5.0,
//!   and [`Profile::SMALL_V2`] and [`Profile::FAST_V2`] those of FAEST v2, the defaults before.
//!   A statement proves at every level as it is.
//! * [`gadgets`] constrain one block of SHAKE256, the verification equation of UOV, and the one-way
//!   functions of FAEST and FAEST-EM, AES and Rijndael.
//! * [`faest`] signs and verifies with FAEST v3, the NIST round 3 submission, at its six parameter
//!   sets, and [`faest::em`] with FAEST-EM v3 at its six, their known answers reproduced byte for
//!   byte.
//! * The prover keeps the witness out of its branches and memory addresses, and wipes its secrets
//!   when they are dropped (feature `zeroize`).
//! * With the feature `parallel`, proofs and verifications run on rayon's threads.
//! * A proof keeps its large buffers for the next one, a few MB, wiped where they held secrets:
//!   [`release_buffers`] frees them. With the feature `low-memory` it frees them when it is done
//!   with them, evaluates the constraints at one point per pass rather than four, streams the seeds
//!   of its vector commitment into the VOLE and transposes the rows of the VOLE into their columns
//!   in the same buffer, each where that takes less memory.
//! * Without the default feature `std` the crate is `no_std` and needs `alloc`: it then uses the
//!   instructions that the target enables at compile time rather than detecting them at run time.
//!
//! Version 0.3, not audited. The design, a specification of the proofs, the tests, the
//! side-channel checks and the measurements are described in the
//! [`docs/` folder](https://github.com/votura-io/voleith/tree/main/docs) of the repository.
//!
//! # Example
//!
//! A proof that the prover knows a byte whose bits satisfy `x0 * x1 = x2`, the example of the
//! README:
//!
//! ```
//! use rand::rngs::SysRng;
//! use voleith::{
//!     Challenge, Eval, L128, Level, Profile, Statement, prove, rand_core::UnwrapErr, verify,
//! };
//!
//! /// "I know a byte whose bits satisfy x0 * x1 = x2."
//! struct AndGate;
//!
//! impl Statement for AndGate {
//!     type Prepared<L: Level> = ();
//!
//!     fn witness_bits(&self) -> usize {
//!         8
//!     }
//!
//!     fn degree(&self) -> usize {
//!         2
//!     }
//!
//!     // Binds the proof to this relation and its public inputs (there are none here)
//!     fn write_public(&self, out: &mut Vec<u8>) {
//!         out.extend_from_slice(b"example: x0 * x1 = x2");
//!     }
//!
//!     // Nothing to derive from the challenge
//!     fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}
//!
//!     // Written once, for every level: `e` evaluates over the level's field
//!     fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
//!         // x0 * x1 + x2 is zero exactly when x0 * x1 = x2 (addition is XOR)
//!         let product = e.mul(e.bit(0), e.bit(1));
//!         let difference = e.add(product, e.bit(2));
//!         e.constrain_zero(difference);
//!     }
//! }
//!
//! fn main() -> Result<(), voleith::Error> {
//!     let mut rng = UnwrapErr(SysRng); // the operating system's generator, which panics if it fails
//!     let witness = [0b0000_0111]; // x0 = x1 = x2 = 1
//!
//!     let profile = Profile::<L128>::FAST; // λ = 128, the fast parameters of FAEST
//!
//!     let proof = prove(&profile, &AndGate, &witness, b"my context", &mut rng)?;
//!     verify(&profile, &AndGate, b"my context", &proof)?;
//!
//!     // A witness that breaks a constraint is refused before anything is committed
//!     assert!(prove(&profile, &AndGate, &[0b0000_0011], b"my context", &mut rng).is_err());
//!     println!("proof of {} bytes verified", proof.len());
//!     Ok(())
//! }
//! ```

#![no_std]

extern crate alloc;
// the standard library: the run-time detection of instructions, the kept buffers, the trace, the
// threads of `parallel`, and the unit tests
#[cfg(any(feature = "std", test))]
extern crate std;

use alloc::vec::Vec;

/// Whether the processor has the x86-64 feature `$f`: detected at run time with the feature `std`
/// (the standard library caches the detection), otherwise only if the target enables it at
/// compile time, as in quadric-uov.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
macro_rules! has_x86_feature {
    ($f:tt) => {{
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!($f)
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = $f)
        }
    }};
}

/// Whether the processor has the AArch64 feature `$f`, as `has_x86_feature!` for x86-64.
#[cfg(target_arch = "aarch64")]
macro_rules! has_aarch64_feature {
    ($f:tt) => {{
        #[cfg(feature = "std")]
        {
            std::arch::is_aarch64_feature_detected!($f)
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = $f)
        }
    }};
}

mod aes;
#[doc(hidden)]
pub mod bavc;
pub mod cs;
pub mod faest;
pub mod field;
pub mod gadgets;
#[doc(hidden)]
pub mod keep;
pub mod level;
#[cfg(feature = "masked")]
#[doc(hidden)]
pub mod masked;
#[doc(hidden)]
pub mod oracle;
mod par;
#[doc(hidden)]
pub mod prg;
pub mod profile;
pub mod proof;
mod sponge;
#[doc(hidden)]
pub mod uhash;
#[doc(hidden)]
pub mod vole;

pub use crate::{
    cs::{Challenge, Eval, Lanes, PublicStream, Statement, Val, Vals},
    field::{Field, Gf128, Gf192, Gf256},
    keep::release_buffers,
    level::{L128, L192, L256, Level},
    profile::Profile,
    proof::{Error, Shape, prove, verify},
};

/// Wipes `v`, public values too, with the feature `zeroize`, so that a proof hands no block back
/// to the allocator with data in it (`tests/wipe.rs`).
#[inline]
pub(crate) fn wipe_public<T: Copy>(v: &mut Vec<T>) {
    if cfg!(feature = "zeroize") {
        side_channel_toolkit::wipe::wipe_vec(v);
    }
}

/// The traits that voleith alone implements ([`Level`], [`Field`], [`Eval`], [`Lanes`]), sealed
/// so that a minor version can add to them.
pub(crate) mod sealed {
    /// Implemented by voleith's own types only.
    pub trait Sealed {}

    /// Values whose memory is plain bytes, so that a slice of them can be read and written as its
    /// bytes ([`bytes_of`], [`bytes_of_mut`]): the field elements, which hold the rows of a VOLE
    /// before their transposition into those elements in the same buffer (`vole`).
    ///
    /// # Safety
    /// The type is `repr(transparent)` over `u128` or an array of `u64`: no padding, and every
    /// pattern of its bytes is a value.
    #[allow(unsafe_code)]
    pub unsafe trait Plain: Copy + Send + Sync + 'static {}

    /// The bytes of `v`'s values, one after the other, in the order of memory.
    #[cfg(feature = "low-memory")]
    #[allow(unsafe_code)]
    #[inline(always)]
    pub(crate) fn bytes_of<T: Plain>(v: &[T]) -> &[u8] {
        // SAFETY: `T` is plain bytes (`Plain`): every byte of `v` is initialized, and `u8` needs no
        // alignment. The length is that of `v` in bytes, and the borrow is `v`'s.
        unsafe { core::slice::from_raw_parts(v.as_ptr().cast::<u8>(), core::mem::size_of_val(v)) }
    }

    /// [`bytes_of`], to be written.
    #[cfg(feature = "low-memory")]
    #[allow(unsafe_code)]
    #[inline(always)]
    pub(crate) fn bytes_of_mut<T: Plain>(v: &mut [T]) -> &mut [u8] {
        let len = core::mem::size_of_val(v);
        // SAFETY: as in `bytes_of`, and every pattern of bytes written is a value of `T` (`Plain`).
        // The borrow is `v`'s, exclusive.
        unsafe { core::slice::from_raw_parts_mut(v.as_mut_ptr().cast::<u8>(), len) }
    }
}

/// The code that this build runs on this processor, chosen once when a proof first needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Backends {
    /// The products in $`\mathrm{GF}(2^{128})`$: `"pmull"`, `"pclmulqdq"`, `"vpclmulqdq"`
    /// (PCLMULQDQ, and VPCLMULQDQ for four products at once) or `"portable"`.
    pub products: &'static str,
    /// Keccak-f\[1600\] of several states at once, for SHAKE of several inputs: `"avx2"` (four
    /// states on x86-64), `"sha3"` (two with the SHA3 instructions of AArch64) or `"keccak"` (one
    /// at a time).
    pub keccak: &'static str,
    /// AES: `"armv8"`, `"aes-ni"`, `"vaes"` (AES-NI, and VAES for the streams of the leaves) or
    /// `"aes crate"`.
    pub aes: &'static str,
}

/// The code that this build runs on this processor ([`Backends`]).
pub fn backends() -> Backends {
    Backends {
        products: field::backend(),
        keccak: oracle::backend(),
        aes: prg::backend(),
    }
}
/// `rand_core` 0.10, whose `CryptoRng` [`prove`] takes, re-exported so that callers can name its
/// traits and wrappers without depending on it.
pub use rand_core;
