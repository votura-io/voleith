//! The masked signing's API (feature `masked`): FAEST's and FAEST-EM's secret keys in `N` Boolean
//! shares, and their signatures. Hidden: not part of the documented API until the masked signing
//! has been measured on a board.
//!
//! A masked key keeps its public key beside its shares. Each signature first refreshes the shares,
//! so that no two signatures handle the same shares, then draws $`\rho`$ ($`\lambda / 8`$ bytes) and
//! the random words of the masking from the caller's generator, and verifies the signature before
//! it returns it. For the same generator state the signature is that of the plain
//! `faest::sign` (or `faest::em::sign`), which draws $`\rho`$ the same way.

use super::{
    super::{ParameterSet, PublicKey, SecretKey, em},
    sign::sign as masked_sign,
};
use crate::{
    bavc::{Hashed, Plain},
    level::Level,
    masked::{gf::MaskField, isolated, per_share},
    proof::Error,
};
use alloc::{vec, vec::Vec};
use core::marker::PhantomData;
use rand_core::CryptoRng;

/// A key in shares and its public key's input and output.
struct Inner<const N: usize> {
    input: Vec<u8>,
    output: Vec<u8>,
    shares: [Vec<u8>; N],
}

impl<const N: usize> Inner<N> {
    /// `key` in `N` fresh shares: `N - 1` random strings and the key plus all of them. The key in
    /// the clear is read here once.
    fn mask(key: &[u8], input: &[u8], output: &[u8], rng: &mut impl FnMut() -> u64) -> Self {
        const { assert!(N >= 2, "a masking needs at least two shares") };
        let mut shares: [Vec<u8>; N] = core::array::from_fn(|_| vec![0u8; key.len()]);
        for share in shares.iter_mut().skip(1) {
            fill(share, rng);
        }
        let (first, rest) = shares.split_at_mut(1);
        first[0].copy_from_slice(key);
        for share in rest.iter() {
            for (a, b) in first[0].iter_mut().zip(share) {
                *a ^= b;
            }
        }
        Self {
            input: input.to_vec(),
            output: output.to_vec(),
            shares,
        }
    }

    /// New shares of the key: a random string added to both shares of each pair, each addition in
    /// a call of its own.
    fn refresh(&mut self, rng: &mut impl FnMut() -> u64) {
        refresh(&mut self.shares, rng);
    }

    fn shares(&self) -> [&[u8]; N] {
        core::array::from_fn(|s| &self.shares[s][..])
    }
}

impl<const N: usize> Drop for Inner<N> {
    fn drop(&mut self) {
        let shares = &mut self.shares;
        per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut shares[s]));
    }
}

/// New shares of the same bytes: a random string added to both shares of each pair, each addition
/// in a call of its own.
pub(crate) fn refresh<const N: usize>(shares: &mut [Vec<u8>; N], rng: &mut impl FnMut() -> u64) {
    let len = shares[0].len();
    for i in 0..N {
        for j in i + 1..N {
            let mut r = vec![0u8; len];
            fill(&mut r, rng);
            isolated(|| shares[i].iter_mut().zip(&r).for_each(|(a, b)| *a ^= b));
            isolated(|| shares[j].iter_mut().zip(&r).for_each(|(a, b)| *a ^= b));
            zeroize::Zeroize::zeroize(&mut r);
        }
    }
}

/// `out` filled with random bytes, eight of each word.
fn fill(out: &mut [u8], rng: &mut impl FnMut() -> u64) {
    for chunk in out.chunks_mut(8) {
        let w = rng().to_le_bytes();
        chunk.copy_from_slice(&w[..chunk.len()]);
    }
}

/// A FAEST secret key in `N` Boolean shares, with its public key: what a device keeps to sign
/// with [`sign_masked`]. Its shares are wiped when it is dropped.
pub struct MaskedSecretKey<L: Level, const N: usize> {
    inner: Inner<N>,
    level: PhantomData<L>,
}

impl<L: Level, const N: usize> MaskedSecretKey<L, N> {
    /// `sk` in `N` fresh shares, from the random words of `rng`.
    pub fn mask<R: CryptoRng + ?Sized>(sk: &SecretKey<L>, rng: &mut R) -> Self {
        let pk = sk.public_key();
        let (input, output) = pk.as_bytes().split_at(16);
        Self {
            inner: Inner::mask(sk.key(), input, output, &mut || rng.next_u64()),
            level: PhantomData,
        }
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey<L> {
        let bytes: Vec<u8> = self
            .inner
            .input
            .iter()
            .chain(&self.inner.output)
            .copied()
            .collect();
        PublicKey::from_bytes(&bytes).expect("a public key")
    }
}

/// A FAEST signature of `msg` with the set `set` by the masked key `sk` (`FAEST.Sign`), the same
/// as `faest::sign` gives for the same state of `rng`: the key's shares refreshed first, then
/// $`\rho`$ drawn, then the masking's random words, the signature verified before it is returned.
///
/// # Errors
/// [`Error::GrindingFailed`] as `faest::sign`, [`Error::FaultDetected`] if the signature fails its
/// verification.
pub fn sign_masked<L: Level, R: CryptoRng + ?Sized, const N: usize>(
    set: &ParameterSet<L>,
    sk: &mut MaskedSecretKey<L, N>,
    msg: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error>
where
    L::Field: MaskField,
{
    let lb = L::LAMBDA / 8;
    let mut rho = [0u8; 32];
    rng.fill_bytes(&mut rho[..lb]);
    let mut words = || rng.next_u64();
    sk.inner.refresh(&mut words);
    let inner = &sk.inner;
    let sig = masked_sign::<L, Hashed, N>(
        set,
        &inner.shares(),
        &inner.input,
        &inner.output,
        msg,
        &rho[..lb],
        true,
        &mut words,
    );
    zeroize::Zeroize::zeroize(&mut rho);
    sig
}

/// A FAEST-EM secret key in `N` Boolean shares, with its public key: what a device keeps to sign
/// with [`em_sign_masked`]. Its shares are wiped when it is dropped.
pub struct EmMaskedSecretKey<L: Level, const N: usize> {
    inner: Inner<N>,
    level: PhantomData<L>,
}

impl<L: Level, const N: usize> EmMaskedSecretKey<L, N> {
    /// `sk` in `N` fresh shares, from the random words of `rng`.
    pub fn mask<R: CryptoRng + ?Sized>(sk: &em::SecretKey<L>, rng: &mut R) -> Self {
        let lb = L::LAMBDA / 8;
        let pk = sk.public_key();
        let (input, output) = pk.as_bytes().split_at(lb);
        Self {
            inner: Inner::mask(&sk.as_bytes()[lb..], input, output, &mut || rng.next_u64()),
            level: PhantomData,
        }
    }

    /// The public key.
    pub fn public_key(&self) -> em::PublicKey<L> {
        let bytes: Vec<u8> = self
            .inner
            .input
            .iter()
            .chain(&self.inner.output)
            .copied()
            .collect();
        em::PublicKey::from_bytes(&bytes).expect("a public key")
    }
}

/// A FAEST-EM signature of `msg` with the set `set` by the masked key `sk`, as [`sign_masked`]:
/// the same as `faest::em::sign` gives for the same state of `rng`.
///
/// # Errors
/// As [`sign_masked`].
pub fn em_sign_masked<L: Level, R: CryptoRng + ?Sized, const N: usize>(
    set: &em::ParameterSet<L>,
    sk: &mut EmMaskedSecretKey<L, N>,
    msg: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error>
where
    L::Field: MaskField,
{
    let lb = L::LAMBDA / 8;
    let mut rho = [0u8; 32];
    rng.fill_bytes(&mut rho[..lb]);
    let mut words = || rng.next_u64();
    sk.inner.refresh(&mut words);
    let inner = &sk.inner;
    let sig = masked_sign::<L, Plain, N>(
        &set.inner(),
        &inner.shares(),
        &inner.input,
        &inner.output,
        msg,
        &rho[..lb],
        true,
        &mut words,
    );
    zeroize::Zeroize::zeroize(&mut rho);
    sig
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        faest,
        level::{L128, L192, L256},
    };
    use rand::{SeedableRng, rngs::StdRng};

    fn faest_alike<L: Level, const N: usize>(set: &ParameterSet<L>)
    where
        L::Field: MaskField,
    {
        let mut rng = StdRng::seed_from_u64(5);
        let (sk, pk) = faest::keygen::<L, _>(&mut rng);
        let mut masked = MaskedSecretKey::<L, N>::mask(&sk, &mut rng);
        assert_eq!(masked.public_key().as_bytes(), pk.as_bytes());
        let msg = b"masked FAEST";
        for round in 0..2u64 {
            let before = masked.inner.shares[1].clone();
            let sig =
                sign_masked(set, &mut masked, msg, &mut StdRng::seed_from_u64(round)).unwrap();
            let plain = faest::sign(set, &sk, msg, &mut StdRng::seed_from_u64(round)).unwrap();
            assert_eq!(sig, plain, "{}", set.name());
            faest::verify(set, &pk, msg, &sig).unwrap();
            assert_ne!(masked.inner.shares[1], before, "refreshed shares");
        }
    }

    fn em_alike<L: Level, const N: usize>(set: &em::ParameterSet<L>)
    where
        L::Field: MaskField,
    {
        let mut rng = StdRng::seed_from_u64(6);
        let (sk, pk) = em::keygen::<L, _>(&mut rng);
        let mut masked = EmMaskedSecretKey::<L, N>::mask(&sk, &mut rng);
        assert_eq!(masked.public_key().as_bytes(), pk.as_bytes());
        let msg = b"masked FAEST-EM";
        let sig = em_sign_masked(set, &mut masked, msg, &mut StdRng::seed_from_u64(9)).unwrap();
        let plain = em::sign(set, &sk, msg, &mut StdRng::seed_from_u64(9)).unwrap();
        assert_eq!(sig, plain, "{}", set.name());
        em::verify(set, &pk, msg, &sig).unwrap();
    }

    #[test]
    fn the_api_signs_as_the_plain_signing() {
        faest_alike::<L128, 2>(&ParameterSet::<L128>::FAST);
        faest_alike::<L192, 3>(&ParameterSet::<L192>::FAST);
        faest_alike::<L256, 2>(&ParameterSet::<L256>::FAST);
        em_alike::<L128, 3>(&em::ParameterSet::<L128>::FAST);
        em_alike::<L192, 2>(&em::ParameterSet::<L192>::FAST);
        em_alike::<L256, 2>(&em::ParameterSet::<L256>::FAST);
    }
}
