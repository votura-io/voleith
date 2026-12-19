//! `FAEST.Sign` (Fig. 8.2) on a secret key in shares, for FAEST and FAEST-EM: the same signature
//! as the plain signing for the same key, message and $`\rho`$, byte for byte.
//!
//! What is secret runs on shares: H3 of the key (the masked SHAKE), the VOLE commitment
//! ([`super::commit`]), the witness (the masked AES or Rijndael) and QuickSilver
//! ([`super::quicksilver`]). What the signature or the verifier makes public is unmasked as it is
//! made: `iv_pre`, the corrections, the hashes $`\tilde u`$ and $`\tilde v`$ of the VOLE check
//! (the verifier computes $`\tilde v = \tilde q - \tilde u \Delta`$ from the signature), the masked
//! witness $`d`$, $`\tilde a`$, and the opened nodes of the tree. The challenges and the grinding
//! are public. The finished signature is verified with the plain verifier before it is returned:
//! a signature that a fault made false is not released ([`Error::FaultDetected`]).

use super::{
    super::{D_ZK, Owf as Function, ParameterSet, hashes::vole_hash, sign as plain},
    commit, quicksilver,
};
use crate::{
    bavc,
    field::Field,
    level::{Bytes, Level},
    masked::{
        aes as maes,
        gf::MaskField,
        keccak::Shake,
        per_share, per_share_deep,
        vole::{self as mvole, MaskedLeaves},
    },
    oracle::Oracle,
    proof::Error,
    uhash::ZkHashKey,
};
use alloc::{vec, vec::Vec};

/// $`\lambda / 8`$ of the largest level.
const MAX_LB: usize = 32;

/// Bytes in shares, wiped share by share when they go.
struct Wiped<const N: usize>([Vec<u8>; N]);

impl<const N: usize> Drop for Wiped<N> {
    fn drop(&mut self) {
        let shares = &mut self.0;
        per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut shares[s]));
    }
}

/// A signature of `msg` with the set `set` by the key in shares `key` (share `s` in `key[s]`), of
/// the public key `input ‖ output`, with the randomness `rho`; `rng` gives the random words of the
/// masking, and with `shuffle` the leaves and the gates run in windows of a random order. The
/// same signature as the plain signing of the key for the same `rho`.
///
/// Fault checks: the counter blocks of every PRG call and the children of every node of the tree
/// (`crate::masked::vole`), the grinding run twice to the same counter, and the signature verified
/// before it is returned.
///
/// # Errors
/// [`Error::GrindingFailed`] as the plain signing, [`Error::FaultDetected`] if a check fails.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign<L: Level, K: MaskedLeaves<L>, const N: usize>(
    set: &ParameterSet<L>,
    key: &[&[u8]; N],
    input: &[u8],
    output: &[u8],
    msg: &[u8],
    rho: &[u8],
    shuffle: bool,
    rng: &mut impl FnMut() -> u64,
) -> Result<Vec<u8>, Error>
where
    L::Field: MaskField,
{
    let lb = L::LAMBDA / 8;
    let profile = set.profile();
    let ell = set.ell();
    let layout = plain::Layout::of(set);
    let function = set.set().owf;
    let pk: Vec<u8> = input.iter().chain(output).copied().collect();
    let mu = plain::hash_mu::<L>(&pk, msg);
    // (r, iv_pre) = H3(k || mu || rho): r in shares, iv_pre public
    let (r, mut h3) = h3::<L, N>(key, mu.as_bytes(), rho, rng);
    let r = Wiped(r);
    let mut iv_pre = [0u8; 16];
    h3.squeeze_public(&mut iv_pre, rng);
    drop(h3);
    let iv = plain::hash_iv::<L>(&iv_pre, &mu);
    let rr: [&[u8]; N] = core::array::from_fn(|s| &r.0[s][..]);
    let vc = commit::<L, K, N>(set, &rr, &iv, shuffle, rng).map_err(|_| Error::FaultDetected)?;
    let mut chall1 = vec![0u8; 8 * lb + 8];
    plain::hash_chall1::<L>(&mu, &vc.com, &vc.c, &vc.c_mult, &iv_pre, &mut chall1);
    // the secret parts let go as soon as they are used, so that the peak of memory stays low
    let super::Commitment {
        c,
        c_mult,
        u,
        tags: vtags,
        u_bar,
        v_bar,
        ..
    } = vc;
    // the VOLE check, share by share, then u~ and v~ unmasked, being public
    let zero = <L::Field as Field>::ZERO;
    let (mut u_shares, mut v_shares) = ([[zero; 4]; N], [[zero; 4]; N]);
    vole_check_shares::<L::Field, N>(
        &chall1,
        ell,
        core::array::from_fn(|s| &u[s][..]),
        core::array::from_fn(|s| &u_bar[s][..]),
        core::array::from_fn(|s| &v_bar[s][..]),
        core::array::from_fn(|s| &vtags[s][..]),
        &mut u_shares,
        &mut v_shares,
    );
    let (mut u_tilde, mut v_tilde) = ([zero; 4], [zero; 4]);
    per_share::<N>(|s| {
        for (a, b) in u_tilde.iter_mut().zip(&u_shares[s]) {
            *a += *b;
        }
        for (a, b) in v_tilde.iter_mut().zip(&v_shares[s]) {
            *a += *b;
        }
        u_shares[s] = [zero; 4];
        v_shares[s] = [zero; 4];
    });
    let mut u_tilde_bytes = [0u8; 4 * MAX_LB];
    let mut v_tilde_bytes = [0u8; 4 * MAX_LB];
    plain::write_elements(&u_tilde, &mut u_tilde_bytes);
    plain::write_elements(&v_tilde, &mut v_tilde_bytes);
    // the witness in shares, and d = w + u, public
    let (mut w, mut y) = match &function {
        Function::Aes(l) => maes::aes(l, key, input.try_into().expect("a block"), rng),
        Function::Em(l) => maes::em(l, key, input, rng),
    };
    per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut y[s]));
    let mut d = vec![0u8; ell / 8];
    per_share::<N>(|s| {
        for ((x, a), b) in d.iter_mut().zip(&w[s]).zip(u[s].iter()) {
            *x ^= a ^ b;
        }
    });
    drop(u);
    let chall2 = plain::hash_chall2::<L>(
        &chall1,
        &u_tilde_bytes[..4 * lb],
        &v_tilde_bytes[..4 * lb],
        &d,
    );
    // QuickSilver, masked by the masks, a~ public
    let zk = ZkHashKey::<L::Field>::new(chall2.as_bytes());
    let tags: [&[L::Field]; N] = core::array::from_fn(|s| &vtags[s][..ell]);
    let ws: [&[u8]; N] = core::array::from_fn(|s| &w[s][..]);
    let mut a = quicksilver::combined_coefficients::<L::Field, N>(
        &function, input, output, tags, ws, &zk, rng,
    );
    per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut w[s]));
    drop((w, vtags));
    let mut a_tilde = [zero; D_ZK];
    per_share::<N>(|s| {
        for (j, at) in a_tilde.iter_mut().enumerate() {
            let mask = match j {
                0 => v_bar[s][0],
                j if j == D_ZK - 1 => u_bar[s][D_ZK - 2],
                j => u_bar[s][j - 1] + v_bar[s][j],
            };
            *at += a[s][j] + mask;
        }
        zeroize::Zeroize::zeroize(&mut a[s]);
    });
    drop((u_bar, v_bar));
    let mut a_bytes = [0u8; D_ZK * MAX_LB];
    plain::write_elements(&a_tilde, &mut a_bytes);
    // chall3 by grinding, public: the last w_grind bits zero and an opening within T_open nodes
    let grind = |i_delta: &mut Vec<usize>| {
        L::grind(
            &[chall2.as_bytes(), &a_bytes[..D_ZK * lb]],
            Oracle::H2_3 as u8,
            |ctr, h| {
                let mut chall3 = [0u8; MAX_LB];
                chall3[..lb].copy_from_slice(h);
                if !profile.challenge_is_ground(&chall3[..lb]) {
                    return None;
                }
                profile.decode_challenge_into(&chall3[..lb], i_delta);
                bavc::opening_fits(&profile, i_delta).then_some((ctr, chall3))
            },
        )
    };
    let mut i_delta = Vec::with_capacity(profile.tau());
    let Some((ctr, chall3)) = grind(&mut i_delta) else {
        return Err(Error::GrindingFailed);
    };
    // a fault check: the grinding again, which must stop at the same counter, so that a fault that
    // skipped an admissible counter (which with a repeated rho opens one tree twice) shows
    let mut again = Vec::with_capacity(profile.tau());
    if grind(&mut again) != Some((ctr, chall3)) || again != i_delta {
        return Err(Error::FaultDetected);
    }
    // the opening from the root again: the hidden leaves' commitments, and the revealed nodes in
    // the order of the encoding, unmasked
    let opened = mvole::open::<L, K, N>(&profile, &rr, &iv, &i_delta, rng)
        .map_err(|_| Error::FaultDetected)?;
    drop(r);
    // the signature
    let mut sig = Vec::with_capacity(set.signature_bytes());
    sig.extend_from_slice(&c);
    sig.extend_from_slice(&c_mult);
    sig.extend_from_slice(&u_tilde_bytes[..layout.u_tilde]);
    sig.extend_from_slice(&d);
    sig.extend_from_slice(&a_bytes[lb..D_ZK * lb]);
    for com in &opened.coms {
        sig.extend_from_slice(com.as_bytes());
    }
    for node in &opened.nodes {
        sig.extend_from_slice(node.as_bytes());
    }
    sig.resize(sig.len() + (layout.nodes - opened.nodes.len() * lb), 0);
    sig.extend_from_slice(&chall3[..lb]);
    sig.extend_from_slice(&iv_pre);
    sig.extend_from_slice(&ctr.to_le_bytes());
    debug_assert_eq!(sig.len(), set.signature_bytes());
    // verify before release
    if plain::verify_level::<L, K>(set.id(), &pk, msg, &sig).is_err() {
        return Err(Error::FaultDetected);
    }
    Ok(sig)
}

/// `H3(key || mu || rho)` of the key in shares (share `s` in `key[s]`): `r` ($`\lambda / 8`$
/// bytes) in shares, and the sponge, from which `iv_pre` is squeezed next, public.
pub(crate) fn h3<L: Level, const N: usize>(
    key: &[&[u8]; N],
    mu: &[u8],
    rho: &[u8],
    rng: &mut impl FnMut() -> u64,
) -> ([Vec<u8>; N], Shake<N>) {
    let mut sponge = if L::LAMBDA == 128 {
        Shake::<N>::shake128()
    } else {
        Shake::<N>::shake256()
    };
    sponge.absorb_masked(key, rng);
    sponge.absorb_public(mu, rng);
    sponge.absorb_public(rho, rng);
    sponge.absorb_public(&[Oracle::H3 as u8], rng);
    let r = sponge.squeeze_masked(L::LAMBDA / 8, rng);
    (r, sponge)
}

/// The hashes of the VOLE check share by share: VOLEHash under `chall1` of the first `ell` bits
/// of $`u`$ and the masks $`\bar u`$ into `u_tilde[s]`, of the tags and the masks' tags $`\bar v`$
/// into `v_tilde[s]`, for each share `s`. The hashes are linear: their shares add up to $`\tilde
/// u`$ and $`\tilde v`$, which the signing then unmasks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn vole_check_shares<F: Field, const N: usize>(
    chall1: &[u8],
    ell: usize,
    u: [&[u8]; N],
    u_bar: [&[F]; N],
    v_bar: [&[F]; N],
    tags: [&[F]; N],
    u_tilde: &mut [[F; 4]; N],
    v_tilde: &mut [[F; 4]; N],
) {
    per_share_deep::<N>(|s| {
        let u_bits = (0..ell).map(|j| F::from_bit((u[s][j / 8] >> (j % 8)) & 1));
        let x1: [F; 4] = core::array::from_fn(|i| u_bar[s][D_ZK - 1 + i]);
        u_tilde[s] = vole_hash(
            chall1,
            u_bits.chain(u_bar[s][..D_ZK - 1].iter().copied()),
            &x1,
        );
        let x1: [F; 4] = core::array::from_fn(|i| v_bar[s][D_ZK - 1 + i]);
        let t = tags[s][..ell].iter().copied();
        v_tilde[s] = vole_hash(chall1, t.chain(v_bar[s][..D_ZK - 1].iter().copied()), &x1);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bavc::{Hashed, Plain},
        faest::Id,
        level::{L128, L192, L256},
        masked::test_rng,
    };

    /// The masked signature against the plain one for the same key, message and rho.
    fn alike<L: Level, K: MaskedLeaves<L>, const N: usize>(set: &ParameterSet<L>)
    where
        L::Field: MaskField,
    {
        let mut rng = test_rng(90 + N as u64);
        let function = set.set().owf;
        let lb = L::LAMBDA / 8;
        // a key in FAEST's key space: bits 0 and 1 not both set
        let mut key: Vec<u8> = (0..lb).map(|_| rng() as u8).collect();
        key[0] &= !2;
        let input: Vec<u8> = (0..function.input_bytes()).map(|_| rng() as u8).collect();
        let mut output = vec![0u8; function.output_bytes()];
        function.eval(&key, &input, &mut output);
        let msg = b"a message to sign, masked";
        let rho: Vec<u8> = (0..lb).map(|_| rng() as u8).collect();
        let expect = plain::sign_id(set.id(), &key, &input, msg, &rho).expect("a signature");
        let mut shares: [Vec<u8>; N] =
            core::array::from_fn(|_| (0..lb).map(|_| rng() as u8).collect());
        for k in 0..lb {
            shares[0][k] = key[k] ^ shares[1..].iter().fold(0, |acc, s| acc ^ s[k]);
        }
        let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..]);
        let sig = sign::<L, K, N>(set, &refs, &input, &output, msg, &rho, true, &mut rng)
            .expect("a signature");
        assert_eq!(sig, expect, "{}", set.name());
    }

    #[test]
    fn the_masked_signature_is_the_plain_one() {
        alike::<L128, Hashed, 2>(&ParameterSet::<L128>::FAST);
        alike::<L128, Hashed, 3>(&ParameterSet::<L128>::FAST);
        alike::<L192, Hashed, 2>(&ParameterSet::<L192>::FAST);
        alike::<L256, Hashed, 2>(&ParameterSet::<L256>::FAST);
        alike::<L128, Plain, 2>(&ParameterSet::<L128>::of(Id::EmF128));
        alike::<L192, Plain, 3>(&ParameterSet::<L192>::of(Id::EmF192));
        alike::<L256, Plain, 2>(&ParameterSet::<L256>::of(Id::EmF256));
    }

    /// The small sets: many more leaves, some seconds.
    #[test]
    #[ignore = "seconds: run with --ignored"]
    fn the_masked_signature_of_the_small_sets() {
        alike::<L128, Hashed, 2>(&ParameterSet::<L128>::SMALL);
        alike::<L192, Hashed, 2>(&ParameterSet::<L192>::SMALL);
        alike::<L256, Hashed, 2>(&ParameterSet::<L256>::SMALL);
        alike::<L128, Plain, 2>(&ParameterSet::<L128>::of(Id::EmS128));
        alike::<L192, Plain, 2>(&ParameterSet::<L192>::of(Id::EmS192));
        alike::<L256, Plain, 2>(&ParameterSet::<L256>::of(Id::EmS256));
    }
}
