//! Gadgets: constraint systems for one block of SHAKE256, for the verification equation of UOV,
//! which together prove knowledge of a UOV signature on a hash of committed values, and for the
//! one-way functions of FAEST and FAEST-EM.
//!
//! * [`keccak`]: Keccak-f\[1600\] and one block of SHAKE256, with committed intermediate states
//!   under a [`keccak::Layout`] of degree 2 or 16.
//! * [`uov`]: the UOV verification equation as one constraint.
//! * [`aes`]: AES-128, AES-192 and AES-256 over one or two blocks, the constraints of degree 7 of
//!   FAEST v3, which [`crate::faest`] proves.
//! * [`em`]: Rijndael with blocks of 128, 192 and 256 bits in the Even-Mansour construction, the
//!   constraints of degree 7 of FAEST-EM v3, which [`crate::faest::em`] proves.

pub mod aes;
pub mod em;
pub mod keccak;
pub mod uov;
