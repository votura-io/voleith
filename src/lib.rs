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
