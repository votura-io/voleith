//! VOLE-in-the-head zero-knowledge proofs of polynomial constraints over committed bits.
//!
//! The proof system is FAEST's (version 2 of its specification) with the AES statement
//! replaced by an arbitrary constraint system ([`Statement`]), constraints of any degree
//! $`d \ge 2`$, a context string bound into the Fiat–Shamir transform, and two hardening changes
//! of FAEST version 3 ([`proof`]). The building blocks (the PRG, the batch all-but-one vector
//! commitment, `ConvertToVOLE`, `VOLEHash`, `ZKHash`, the decoding and grinding of the last
//! challenge) are ported from faest-rs and reproduce its test vectors byte for byte
//! (`tests/faest_vectors.rs`). Two parameter profiles at $`\lambda = 128`$: [`Profile::SMALL`]
//! and [`Profile::FAST`], the VOLE parameters of FAEST-128s and FAEST-128f. The [`gadgets`]
//! constrain one block of SHAKE256 and the verification equation of UOV.
//!
//! Version 0.1, not audited.
//!
//! # Example
//!
//! A proof that the prover knows a byte whose bits satisfy `x0 * x1 = x2`, the example of the
//! README:
//!
//! ```
//! use voleith::{Eval, Profile, Statement, prove, verify};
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
//!     let mut rng = rand::rngs::OsRng;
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
pub mod prg;
pub mod profile;
pub mod proof;
pub mod uhash;
pub mod vole;

pub use crate::{
    cs::{Eval, Lanes, Statement, Val},
    field::Gf128,
    profile::Profile,
    proof::{Error, Shape, prove, verify},
};
