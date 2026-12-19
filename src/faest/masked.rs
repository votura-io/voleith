//! FAEST and FAEST-EM signing on a secret key in `N` Boolean shares (feature `masked`):
//! `VOLECommit` of FAEST v3 (Fig. 6.2) on a root seed in shares here, the signing in `sign`, the
//! API in `api`.
//!
//! The vector commitment and `ConvertToVOLE` run on seeds in shares, streamed
//! (`crate::masked::vole`), and give the rows of $`V`$ and the $`u_i`$ in shares, each share laid
//! out as the plain code lays out the whole. What comes after them and is linear in them runs the
//! plain code of `super::vole` on each share: $`u`$, the residues and the CRT lift of the masks,
//! their quotient by `M_tree`, the gate labels, the masks' tags and the lifted tags. The rest is
//! not linear: the PRG of the masks' upper bits (the masked AES in counter mode) and `H5` of the
//! gate labels (the masked SHAKE), the gates in windows of 16 in a random order with shuffling.
//! The corrections $`c_i`$ and `c_mult`, public, are unmasked as their shares come.

pub(crate) mod api;
pub(crate) mod quicksilver;
pub(crate) mod sign;

pub use api::{EmMaskedSecretKey, MaskedSecretKey, em_sign_masked, sign_masked};

use super::{
    N_MASK, ParameterSet,
    crt::{self, Bits},
    vole as fvole,
};
use crate::{
    field::Field,
    keep::Buf,
    level::Level,
    masked::{
        Fault,
        aes::Ctr,
        keccak::Shake,
        per_share, per_share_deep,
        vole::{self as mvole, MaskedLeaves},
    },
    oracle::Oracle,
    prg::{self, Iv},
};
use alloc::{vec, vec::Vec};
use side_channel_toolkit::{shuffle::Permutation, wipe::SecretVec};

/// The prover's commitment on a root in shares: the vector commitment's `com` and the
/// corrections, public, and in shares the witness's VOLE and the masks. The opening expands the
/// tree again from the root (`crate::masked::vole::open`).
pub(crate) struct Commitment<L: Level, const N: usize> {
    /// The vector commitment `h`, public.
    pub(crate) com: L::Com,
    /// The corrections $`c_1, \dots, c_{\tau-1}`$, $`\ell`$ bits each, public.
    pub(crate) c: Vec<u8>,
    /// The gate corrections, public.
    pub(crate) c_mult: Vec<u8>,
    /// $`u`$ in shares.
    pub(crate) u: [SecretVec<u8>; N],
    /// The tags of the witness bits in shares.
    pub(crate) tags: [Buf<L::Field>; N],
    /// The masks $`\bar u_m`$ in shares.
    pub(crate) u_bar: [SecretVec<L::Field>; N],
    /// Their tags $`\bar v_m`$ in shares.
    pub(crate) v_bar: [SecretVec<L::Field>; N],
}

/// `H5(iv, e, label)` of a label in shares (`label[s][..lb]`), in shares into `out`, each share in
/// a word of its own: the level's XOF over $`\mathit{iv} \Vert e \Vert \mathit{label}`$ and the
/// separator, its first two bytes, the low [`N_MASK`] bits.
pub(crate) fn h5<L: Level, const N: usize>(
    iv: &Iv,
    e: u32,
    label: &[[u8; 32]; N],
    lb: usize,
    rng: &mut impl FnMut() -> u64,
    out: &mut [u64; N],
) {
    let mut sponge = if L::LAMBDA == 128 {
        Shake::<N>::shake128()
    } else {
        Shake::<N>::shake256()
    };
    let mut prefix = [0u8; 20];
    prefix[..16].copy_from_slice(iv);
    prefix[16..].copy_from_slice(&e.to_le_bytes());
    sponge.absorb_public(&prefix, rng);
    let refs: [&[u8]; N] = core::array::from_fn(|s| &label[s][..lb]);
    sponge.absorb_masked(&refs, rng);
    sponge.absorb_public(&[Oracle::H5 as u8], rng);
    let mut h = sponge.squeeze_masked(2, rng);
    per_share::<N>(|s| {
        out[s] = u64::from(u16::from_le_bytes([h[s][0], h[s][1]])) & ((1 << N_MASK) - 1);
        zeroize::Zeroize::zeroize(&mut h[s]);
    });
}

/// `FAEST.VOLECommit(r, iv, l_hat)` (Fig. 6.2) on the root `r` in shares (share `s` in `r[s]`),
/// with the leaves `K` of FAEST or FAEST-EM: once unmasked, what `super::vole::commit` gives.
pub(crate) fn commit<L: Level, K: MaskedLeaves<L>, const N: usize>(
    set: &ParameterSet<L>,
    r: &[&[u8]; N],
    iv: &Iv,
    shuffle: bool,
    rng: &mut impl FnMut() -> u64,
) -> Result<Commitment<L, N>, Fault> {
    let profile = set.profile();
    let tables = set.set().tables;
    let (ell, tau) = (set.ell(), profile.tau());
    let (lb, lambda_bytes) = (ell / 8, L::LAMBDA / 8);
    let lhat_bytes = set.lhat().div_ceil(8);
    let w_grind = profile.w_grind();
    let mvole::Vole { com, rows, mut us } =
        mvole::commit::<L, K, N>(&profile, r, iv, lhat_bytes, shuffle, rng)?;
    // u, and the corrections, public, unmasked as their shares come
    let mut u: [SecretVec<u8>; N] = core::array::from_fn(|_| SecretVec::from_vec(vec![0u8; lb]));
    let mut c = vec![0u8; (tau - 1) * lb];
    per_share::<N>(|s| {
        u[s].copy_from_slice(&us[s][..lb]);
        for i in 1..tau {
            let ui = &us[s][i * lhat_bytes..i * lhat_bytes + lb];
            for ((dst, a), b) in c[(i - 1) * lb..i * lb].iter_mut().zip(ui).zip(&us[s][..lb]) {
                *dst ^= a ^ b;
            }
        }
    });
    // the masks: residues from the mask positions of the u_i, upper bits from the PRG of r
    let mut hi = Ctr::new(r, rng).stream(
        &prg::first_block(iv, fvole::MASK_TWEAK),
        (N_MASK * w_grind).div_ceil(8),
        rng,
    )?;
    let mut u_bar_bits = [[[0u64; crt::LAMBDA_WORDS]; N_MASK]; N];
    per_share_deep::<N>(|s| {
        for (m, ub) in u_bar_bits[s].iter_mut().enumerate() {
            let lm = ell + m * set.d0();
            let mut low = [0u64; crt::LAMBDA_WORDS];
            let mut at = 0;
            for i in 0..tau {
                let d = profile.depth(i);
                let ui = &us[s][i * lhat_bytes..(i + 1) * lhat_bytes];
                crt::put_bits(&mut low, at, fvole::byte_bits(ui, lm, d), d);
                at += d;
            }
            let lifted: Bits = crt::mat_vec(tables.w_crt, tables.w_crt_words, L::LAMBDA, &low);
            let top = fvole::byte_bits(&hi[s], m * w_grind, w_grind);
            let quotient: [u64; crt::LAMBDA_WORDS + 1] =
                crt::poly_mul_small(top, w_grind, tables.m_tree);
            for (k, b) in ub.iter_mut().enumerate() {
                *b = lifted[k] ^ quotient[k];
            }
            zeroize::Zeroize::zeroize(&mut low);
        }
        zeroize::Zeroize::zeroize(&mut hi[s]);
        zeroize::Zeroize::zeroize(&mut us[s][..]);
    });
    // the gates: H5 of the labels L0 and L1 = L0 + u of each, in shares, and the corrections,
    // public, unmasked as their shares come
    let row_bytes = set.c_mult_row_bytes();
    let mut c_mult = vec![0u8; N_MASK * row_bytes];
    let mut gate_v = [[[0u64; crt::GATE_WORDS]; N_MASK]; N];
    #[cfg(not(feature = "low-memory"))]
    let all: [Buf<u8>; N] = {
        let mut all: [Option<Buf<u8>>; N] = core::array::from_fn(|_| None);
        per_share_deep::<N>(|s| all[s] = Some(fvole::gate_labels(set, &rows[s], true)));
        all.map(|a| a.expect("the labels of a share"))
    };
    let mut labels = [[[0u8; 32]; N]; 2];
    let mut hashes = [[0u64; N]; 2];
    let mut order = Permutation::<{ mvole::WINDOW }>::identity();
    let gates = (0..tables.n_mult.div_ceil(mvole::WINDOW))
        .flat_map(|w| (0..mvole::WINDOW).map(move |k| (w, k)));
    for (w, k) in gates {
        if k == 0 && shuffle {
            Permutation::random_into(rng, &mut order);
        }
        let e = w * mvole::WINDOW + order.get(k);
        if e >= tables.n_mult {
            continue;
        }
        let [l0, l1] = &mut labels;
        per_share_deep::<N>(|s| {
            #[cfg(not(feature = "low-memory"))]
            l0[s][..lambda_bytes]
                .copy_from_slice(&all[s][e * lambda_bytes..(e + 1) * lambda_bytes]);
            #[cfg(feature = "low-memory")]
            fvole::gate_label(set, &rows[s], e, &mut l0[s][..lambda_bytes]);
            for ((o, z), x) in l1[s][..lambda_bytes]
                .iter_mut()
                .zip(&l0[s][..lambda_bytes])
                .zip(u[s].iter())
            {
                *o = z ^ x;
            }
        });
        let [h0, h1] = &mut hashes;
        h5::<L, N>(iv, e as u32, l0, lambda_bytes, rng, h0);
        h5::<L, N>(iv, e as u32, l1, lambda_bytes, rng, h1);
        let f = &tables.f[e * tables.f_words..(e + 1) * tables.f_words];
        for m in 0..N_MASK {
            let mut corr = 0u64;
            per_share::<N>(|s| {
                let v = (h0[s] >> m) & 1;
                corr ^= v ^ ((h1[s] >> m) & 1) ^ crt::parity(f, &u_bar_bits[s][m]);
                crt::set_bit(&mut gate_v[s][m], e, v);
            });
            c_mult[m * row_bytes + e / 8] |= (corr as u8) << (e % 8);
        }
    }
    per_share::<N>(|s| {
        zeroize::Zeroize::zeroize(&mut labels[0][s]);
        zeroize::Zeroize::zeroize(&mut labels[1][s]);
        hashes[0][s] = 0;
        hashes[1][s] = 0;
    });
    // the masks and their tags, share by share
    let mut u_bar: [SecretVec<L::Field>; N] =
        core::array::from_fn(|_| SecretVec::from_vec(vec![<L::Field as Field>::ZERO; N_MASK]));
    let mut v_bar: [SecretVec<L::Field>; N] =
        core::array::from_fn(|_| SecretVec::from_vec(vec![<L::Field as Field>::ZERO; N_MASK]));
    per_share_deep::<N>(|s| {
        for m in 0..N_MASK {
            u_bar[s][m] = fvole::field_of(&u_bar_bits[s][m]);
            let mut rt = fvole::residues(set, &rows[s], m);
            let tree: Bits = crt::mat_vec(tables.w_tree, tables.w_tree_words, L::LAMBDA, &rt);
            let gate: Bits =
                crt::mat_vec(tables.w_gate, tables.w_gate_words, L::LAMBDA, &gate_v[s][m]);
            let mut sum: Bits = core::array::from_fn(|k| tree[k] ^ gate[k]);
            v_bar[s][m] = fvole::field_of(&sum);
            zeroize::Zeroize::zeroize(&mut rt);
            zeroize::Zeroize::zeroize(&mut sum);
        }
        zeroize::Zeroize::zeroize(&mut u_bar_bits[s]);
        zeroize::Zeroize::zeroize(&mut gate_v[s]);
    });
    // the lifted tags, each share's rows let go once its tags are made, which keeps one share's
    // rows fewer at the peak
    let mut rows = rows.map(Some);
    let mut tags: [Option<Buf<L::Field>>; N] = core::array::from_fn(|_| None);
    per_share_deep::<N>(|s| {
        tags[s] = rows[s]
            .take()
            .map(|rows| fvole::lifted_tags(set, &rows, true));
    });
    Ok(Commitment {
        com,
        c,
        c_mult,
        u,
        tags: tags.map(|t| t.expect("the tags of a share")),
        u_bar,
        v_bar,
    })
}

/// The labels of gates 0 to 3 of FAEST-128f from the rows of $`V`$ in shares, as the low-memory
/// build computes them, one share per call: for the simulation's probes (`crate::masked::probes`).
/// `rows[s]` holds share `s` of the first $`\lambda`$ bytes of 128 rows, `out[s]` gets share `s`
/// of the four labels.
#[cfg(feature = "low-memory")]
pub(crate) fn probe_gate_labels<const N: usize>(rows: [&[u8]; N], out: [&mut [u8]; N]) {
    use crate::{level::L128, vole::Rows};
    let set = ParameterSet::<L128>::FAST;
    let mut out = out;
    per_share_deep::<N>(|s| {
        let mut r = Rows::<crate::Gf128>::zero(16, 128, true);
        for j in 0..128 {
            r.row_mut(j).copy_from_slice(&rows[s][16 * j..16 * (j + 1)]);
        }
        for e in 0..4 {
            fvole::gate_label(&set, &r, e, &mut out[s][16 * e..16 * (e + 1)]);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bavc::{Hashed, Plain},
        level::{Bytes, L128, L192, L256},
        masked::test_rng,
        proof::Trace,
    };

    fn unmask_bytes<const N: usize>(s: &[SecretVec<u8>; N]) -> Vec<u8> {
        (0..s[0].len())
            .map(|k| s.iter().fold(0, |acc, x| acc ^ x[k]))
            .collect()
    }

    fn unmask_field<F: Field, const N: usize>(s: &[&[F]; N]) -> Vec<F> {
        (0..s[0].len())
            .map(|k| s.iter().fold(F::ZERO, |acc, x| acc + x[k]))
            .collect()
    }

    /// The masked commitment against the plain one, on the same root and IV.
    fn alike<L: Level, K: MaskedLeaves<L>, const N: usize>(set: &ParameterSet<L>) {
        let mut rng = test_rng(70 + N as u64);
        let mut r = L::Seed::ZERO;
        for b in r.as_bytes_mut() {
            *b = rng() as u8;
        }
        let iv: Iv = core::array::from_fn(|_| rng() as u8);
        let mut trace = Trace::new("masked test");
        let plain = fvole::commit::<L, K>(set, &r, &iv, &mut trace);
        let mut shares = vec![[0u8; 32]; N];
        let lb = L::LAMBDA / 8;
        for share in shares.iter_mut().skip(1) {
            for b in &mut share[..lb] {
                *b = rng() as u8;
            }
        }
        for k in 0..lb {
            shares[0][k] = r.as_bytes()[k] ^ shares[1..].iter().fold(0, |acc, s| acc ^ s[k]);
        }
        let refs: [&[u8]; N] = core::array::from_fn(|s| &shares[s][..lb]);
        let masked = commit::<L, K, N>(set, &refs, &iv, true, &mut rng).expect("no fault");
        assert!(masked.com == plain.com, "com");
        assert_eq!(masked.c[..], plain.c[..], "c");
        assert_eq!(masked.c_mult, plain.c_mult, "c_mult");
        assert_eq!(unmask_bytes(&masked.u)[..], plain.u[..], "u");
        let tags: [&[L::Field]; N] = core::array::from_fn(|s| &masked.tags[s][..]);
        assert!(unmask_field(&tags)[..] == plain.tags[..], "tags");
        let u_bar: [&[L::Field]; N] = core::array::from_fn(|s| &masked.u_bar[s][..]);
        assert!(unmask_field(&u_bar)[..] == plain.u_bar[..], "u_bar");
        let v_bar: [&[L::Field]; N] = core::array::from_fn(|s| &masked.v_bar[s][..]);
        assert!(unmask_field(&v_bar)[..] == plain.v_bar[..], "v_bar");
    }

    #[test]
    fn the_vole_commitment_unmasks_to_the_plain_one() {
        alike::<L128, Hashed, 2>(&ParameterSet::<L128>::FAST);
        alike::<L128, Hashed, 3>(&ParameterSet::<L128>::FAST);
        alike::<L192, Hashed, 2>(&ParameterSet::<L192>::FAST);
        alike::<L256, Hashed, 2>(&ParameterSet::<L256>::FAST);
    }

    #[test]
    fn the_em_vole_commitment_unmasks_to_the_plain_one() {
        alike::<L128, Plain, 2>(&ParameterSet::<L128>::of(super::super::Id::EmF128));
        alike::<L256, Plain, 2>(&ParameterSet::<L256>::of(super::super::Id::EmF256));
    }
}
