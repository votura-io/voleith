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
    masked::{aes as maes, gf::MaskField, keccak::Shake, per_share, vole::MaskedLeaves},
    oracle::Oracle,
    proof::Error,
    uhash::ZkHashKey,
};
use alloc::{vec, vec::Vec};

/// $`\lambda / 8`$ of the largest level.
const MAX_LB: usize = 32;

/// A signature of `msg` with the set `set` by the key in shares `key` (share `s` in `key[s]`), of
/// the public key `input ‖ output`, with the randomness `rho`; `rng` gives the random words of the
/// masking. The same signature as the plain signing of the key for the same `rho`.
///
/// # Errors
/// [`Error::GrindingFailed`] as the plain signing, [`Error::FaultDetected`] if the signature fails
/// its verification.
pub(crate) fn sign<L: Level, K: MaskedLeaves<L>, const N: usize>(
    set: &ParameterSet<L>,
    key: &[&[u8]; N],
    input: &[u8],
    output: &[u8],
    msg: &[u8],
    rho: &[u8],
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
    let mut h3 = if L::LAMBDA == 128 {
        Shake::<N>::shake128()
    } else {
        Shake::<N>::shake256()
    };
    h3.absorb_masked(key, rng);
    h3.absorb_public(mu.as_bytes(), rng);
    h3.absorb_public(rho, rng);
    h3.absorb_public(&[Oracle::H3 as u8], rng);
    let mut r = h3.squeeze_masked(lb, rng);
    let mut iv_pre = [0u8; 16];
    h3.squeeze_public(&mut iv_pre, rng);
    drop(h3);
    let iv = plain::hash_iv::<L>(&iv_pre, &mu);
    let rr: [&[u8]; N] = core::array::from_fn(|s| &r[s][..]);
    let vc = commit::<L, K, N>(set, &rr, &iv, rng);
    per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut r[s]));
    let mut chall1 = vec![0u8; 8 * lb + 8];
    plain::hash_chall1::<L>(&mu, &vc.vc.com, &vc.c, &vc.c_mult, &iv_pre, &mut chall1);
    // the VOLE check, share by share: u~ and v~, public, unmasked as their shares come
    let zero = <L::Field as Field>::ZERO;
    let (mut u_tilde, mut v_tilde) = ([zero; 4], [zero; 4]);
    per_share::<N>(|s| {
        let u_bits =
            (0..ell).map(|j| <L::Field as Field>::from_bit((vc.u[s][j / 8] >> (j % 8)) & 1));
        let x1: [L::Field; 4] = core::array::from_fn(|i| vc.u_bar[s][D_ZK - 1 + i]);
        let h = vole_hash(
            &chall1,
            u_bits.chain(vc.u_bar[s][..D_ZK - 1].iter().copied()),
            &x1,
        );
        for (a, b) in u_tilde.iter_mut().zip(h) {
            *a += b;
        }
        let x1: [L::Field; 4] = core::array::from_fn(|i| vc.v_bar[s][D_ZK - 1 + i]);
        let tags = vc.tags[s][..ell].iter().copied();
        let h = vole_hash(
            &chall1,
            tags.chain(vc.v_bar[s][..D_ZK - 1].iter().copied()),
            &x1,
        );
        for (a, b) in v_tilde.iter_mut().zip(h) {
            *a += b;
        }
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
        for ((x, a), b) in d.iter_mut().zip(&w[s]).zip(vc.u[s].iter()) {
            *x ^= a ^ b;
        }
    });
    let chall2 = plain::hash_chall2::<L>(
        &chall1,
        &u_tilde_bytes[..4 * lb],
        &v_tilde_bytes[..4 * lb],
        &d,
    );
    // QuickSilver, masked by the masks, a~ public
    let zk = ZkHashKey::<L::Field>::new(chall2.as_bytes());
    let tags: [&[L::Field]; N] = core::array::from_fn(|s| &vc.tags[s][..ell]);
    let ws: [&[u8]; N] = core::array::from_fn(|s| &w[s][..]);
    let mut a = quicksilver::combined_coefficients::<L::Field, N>(
        &function, input, output, tags, ws, &zk, rng,
    );
    per_share::<N>(|s| zeroize::Zeroize::zeroize(&mut w[s]));
    let mut a_tilde = [zero; D_ZK];
    per_share::<N>(|s| {
        for (j, at) in a_tilde.iter_mut().enumerate() {
            let mask = match j {
                0 => vc.v_bar[s][0],
                j if j == D_ZK - 1 => vc.u_bar[s][D_ZK - 2],
                j => vc.u_bar[s][j - 1] + vc.v_bar[s][j],
            };
            *at += a[s][j] + mask;
        }
        zeroize::Zeroize::zeroize(&mut a[s]);
    });
    let mut a_bytes = [0u8; D_ZK * MAX_LB];
    plain::write_elements(&a_tilde, &mut a_bytes);
    // chall3 by grinding, public: the last w_grind bits zero and an opening within T_open nodes
    let mut i_delta = Vec::with_capacity(profile.tau());
    let found = L::grind(
        &[chall2.as_bytes(), &a_bytes[..D_ZK * lb]],
        Oracle::H2_3 as u8,
        |ctr, h| {
            let mut chall3 = [0u8; MAX_LB];
            chall3[..lb].copy_from_slice(h);
            if !profile.challenge_is_ground(&chall3[..lb]) {
                return None;
            }
            profile.decode_challenge_into(&chall3[..lb], &mut i_delta);
            bavc::opening_fits(&profile, &i_delta).then_some((ctr, chall3))
        },
    );
    let Some((ctr, chall3)) = found else {
        return Err(Error::GrindingFailed);
    };
    // the opening: the hidden leaves' commitments, and the revealed nodes of the tree in the order
    // of the encoding, unmasked
    let marked = bavc::hidden_paths(&profile, &i_delta);
    let l = profile.leaves();
    let mut revealed: Vec<usize> = Vec::new();
    for &p in marked.iter().filter(|&&p| p < l - 1) {
        for child in [2 * p + 1, 2 * p + 2] {
            if marked.binary_search(&child).is_err() {
                revealed.push(child);
            }
        }
    }
    revealed.sort_unstable_by_key(|&p| core::cmp::Reverse(p));
    let nodes: Vec<L::Seed> = revealed
        .iter()
        .map(|&p| {
            let mut x = L::Seed::ZERO;
            per_share::<N>(|s| {
                for (a, b) in x
                    .as_bytes_mut()
                    .iter_mut()
                    .zip(vc.vc.nodes[s][p].as_bytes())
                {
                    *a ^= b;
                }
            });
            x
        })
        .collect();
    // the signature
    let mut sig = Vec::with_capacity(set.signature_bytes());
    sig.extend_from_slice(&vc.c);
    sig.extend_from_slice(&vc.c_mult);
    sig.extend_from_slice(&u_tilde_bytes[..layout.u_tilde]);
    sig.extend_from_slice(&d);
    sig.extend_from_slice(&a_bytes[lb..D_ZK * lb]);
    for (i, &dl) in i_delta.iter().enumerate() {
        sig.extend_from_slice(vc.vc.coms[profile.leaf_offset(i) + dl].as_bytes());
    }
    for node in &nodes {
        sig.extend_from_slice(node.as_bytes());
    }
    sig.resize(sig.len() + (layout.nodes - nodes.len() * lb), 0);
    sig.extend_from_slice(&chall3[..lb]);
    sig.extend_from_slice(&iv_pre);
    sig.extend_from_slice(&ctr.to_le_bytes());
    debug_assert_eq!(sig.len(), set.signature_bytes());
    // verify before release
    if plain::verify_id(set.id(), &pk, msg, &sig).is_err() {
        return Err(Error::FaultDetected);
    }
    Ok(sig)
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
        let sig =
            sign::<L, K, N>(set, &refs, &input, &output, msg, &rho, &mut rng).expect("a signature");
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
