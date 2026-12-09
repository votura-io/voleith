//! The security levels of FAEST, a parameter of the types of a proof: $`\lambda`$, the field
//! $`\mathrm{GF}(2^\lambda)`$ in which the constraints are evaluated, and the parameters of FAEST
//! at that level.
//!
//! This version has $`\lambda = 128`$ ([`L128`]). [`Level`] is sealed, so that a later version
//! can add $`\lambda = 192`$ and $`256`$ without a change to the types that take a level, and a
//! statement, whose constraints are written over every level ([`Statement`]), proves at a new
//! level as it is.

use core::{fmt::Debug, hash::Hash};

use rand_core::CryptoRng;

use crate::{
    cs::{Challenge, Statement},
    field::{Field, Gf128},
    profile::{Params, Profile},
    proof::Error,
    sealed::Sealed,
};

/// A security level: $`\lambda`$, the field $`\mathrm{GF}(2^\lambda)`$ of the VOLE correlations
/// and of the constraints, and the parameters of FAEST at that level ([`Profile::SMALL`],
/// [`Profile::FAST`]). Sealed: voleith implements it for its levels only.
pub trait Level:
    Sealed + Copy + Debug + Default + PartialEq + Eq + Hash + Send + Sync + 'static
{
    /// $`\lambda`$, the security parameter, in bits.
    const LAMBDA: usize;

    /// $`\mathrm{GF}(2^\lambda)`$, the field of the constraints.
    type Field: Field;

    /// The bytes of the challenge `chall2` ([`Challenge`]). Hidden: not part of the API.
    #[doc(hidden)]
    type ChallengeBytes: Copy + Debug + PartialEq + Eq + Send + Sync + AsRef<[u8]> + 'static;

    /// The parameters of the small profile, then the fast one. Hidden: not part of the API.
    #[doc(hidden)]
    const PROFILES: [Params; 2];

    /// The challenge of `bytes`, if they have its length. Hidden: not part of the API.
    #[doc(hidden)]
    fn challenge_bytes(bytes: &[u8]) -> Option<Self::ChallengeBytes>;

    /// [`Challenge::coefficients`]. Hidden: not part of the API.
    #[doc(hidden)]
    fn coefficients(chall2: &Challenge<Self>, label: &[u8], n: usize) -> Vec<Self::Field>;

    /// [`prove`](crate::prove) at this level. Hidden: not part of the API.
    #[doc(hidden)]
    fn prove<S: Statement, R: CryptoRng + ?Sized>(
        profile: &Profile<Self>,
        statement: &S,
        witness: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error>;

    /// [`verify`](crate::verify) at this level. Hidden: not part of the API.
    #[doc(hidden)]
    fn verify<S: Statement>(
        profile: &Profile<Self>,
        statement: &S,
        ctx: &[u8],
        proof: &[u8],
    ) -> Result<(), Error>;
}

/// $`\lambda = 128`$: $`\mathrm{GF}(2^{128})`$ ([`Gf128`]), AES-128 and SHAKE128, with the
/// parameters of FAEST-128s and FAEST-128f.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct L128;

impl Sealed for L128 {}

impl Level for L128 {
    const LAMBDA: usize = 128;
    type Field = Gf128;
    type ChallengeBytes = [u8; crate::uhash::ZK_HASH_SEED_BYTES];
    const PROFILES: [Params; 2] = [Params::FAEST_128S, Params::FAEST_128F];

    #[inline]
    fn challenge_bytes(bytes: &[u8]) -> Option<Self::ChallengeBytes> {
        bytes.try_into().ok()
    }

    fn coefficients(chall2: &Challenge<Self>, label: &[u8], n: usize) -> Vec<Gf128> {
        crate::cs::challenge_coefficients(chall2.bytes(), label, n)
    }

    #[inline]
    fn prove<S: Statement, R: CryptoRng + ?Sized>(
        profile: &Profile<Self>,
        statement: &S,
        witness: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        crate::proof::prove_128(profile, statement, witness, ctx, rng)
    }

    #[inline]
    fn verify<S: Statement>(
        profile: &Profile<Self>,
        statement: &S,
        ctx: &[u8],
        proof: &[u8],
    ) -> Result<(), Error> {
        crate::proof::verify_128(profile, statement, ctx, proof)
    }
}
