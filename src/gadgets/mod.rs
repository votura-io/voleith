//! Gadgets: constraint systems for one block of SHAKE256 and for the verification equation of
//! UOV, which together prove knowledge of a UOV signature on a hash of committed values.
//!
//! * [`keccak`]: Keccak-f\[1600\] and one block of SHAKE256, with committed intermediate states
//!   under a [`keccak::Layout`] of degree 2 or 16.
//! * [`uov`]: the UOV verification equation as one constraint.

pub mod keccak;
pub mod uov;
