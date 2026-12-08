//! Zero-knowledge proofs that you know secret bits satisfying polynomial constraints, built on the
//! VOLE-in-the-head proof system of FAEST.
//!
//! You describe what you prove by implementing [`Statement`]: how many secret bits there are, the
//! degree of the constraints, the public inputs, and the constraints themselves. The constraints
//! are written once over an evaluator ([`Eval`]) that serves both the prover and the verifier.
//! [`prove`] makes a proof from a witness, and [`verify`] checks it. Proofs rest on AES-128 and
//! SHAKE only, and the statement and profile fix their length ([`Shape::proof_bytes`]).
//!
//! * [`Profile::SMALL`] gives shorter proofs and [`Profile::FAST`] faster ones, with the
//!   parameters of FAEST-128s and FAEST-128f.
//! * [`gadgets`] constrain one block of SHAKE256 and the verification equation of UOV.
//! * The prover keeps the witness out of its branches and memory addresses, and wipes its secrets
//!   when they are dropped (feature `zeroize`).
//! * With the feature `parallel`, proofs run on rayon's threads, and `prove_parallel` runs the
//!   passes of the constraints as tasks too, for a statement that threads can share.
//!
//! Version 0.2, not audited. The design, the tests, the side-channel checks and the measurements
//! are described in the [`docs/` folder](https://github.com/votura-io/voleith/tree/main/docs) of
//! the repository.
//!
//! # Example
//!
//! A proof that the prover knows a byte whose bits satisfy `x0 * x1 = x2`, the example of the
//! README:
//!
//! ```
//! use rand::rngs::SysRng;
//! use voleith::{Eval, Profile, Statement, prove, rand_core::UnwrapErr, verify};
//!
//! /// "I know a byte whose bits satisfy x0 * x1 = x2."
//! struct AndGate;
//!
//! impl Statement for AndGate {
//!     type Prepared = ();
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
//!     fn prepare(&self, _chall2: &[u8; 56]) {}
//!
//!     fn constraints<E: Eval>(&self, _: &(), e: &mut E) {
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
//!     let proof = prove(&Profile::FAST, &AndGate, &witness, b"my context", &mut rng)?;
//!     verify(&Profile::FAST, &AndGate, b"my context", &proof)?;
//!
//!     // A witness that breaks a constraint is refused before anything is committed
//!     assert!(prove(&Profile::FAST, &AndGate, &[0b0000_0011], b"my context", &mut rng).is_err());
//!     println!("proof of {} bytes verified", proof.len());
//!     Ok(())
//! }
//! ```

mod aes;
pub mod bavc;
pub mod cs;
pub mod field;
pub mod gadgets;
pub mod oracle;
mod par;
pub mod prg;
pub mod profile;
pub mod proof;
mod sponge;
pub mod uhash;
pub mod vole;

#[cfg(feature = "parallel")]
pub use crate::proof::prove_parallel;
pub use crate::{
    cs::{Eval, Lanes, Statement, Val},
    field::Gf128,
    profile::Profile,
    proof::{Error, Shape, prove, verify},
};
/// `rand_core` 0.10, whose `CryptoRng` [`prove`] takes, re-exported so that callers can name its
/// traits and wrappers without depending on it.
pub use rand_core;
