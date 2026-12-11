//! `FAEST.Sign` and `FAEST.Verify` (specification, Fig. 8.2 and 8.3).

use rand_core::CryptoRng;
use side_channel_toolkit::wipe::{Secret, SecretVec};

use super::{D_ZK, N_MASK, ParameterSet, PublicKey, SecretKey, hashes::vole_hash, owf::Owf, vole};
use crate::{
    bavc,
    field::Field,
    gadgets::aes,
    keep::Buf,
    level::{Bytes, Level, Wiped},
    oracle::{Oracle, XofHasher},
    par,
    proof::{self, Error},
    uhash::ZkHashKey,
};

/// $`\lambda / 8`$ of the largest level.
const MAX_LB: usize = 32;

/// The bytes of the parts of a signature, in order.
struct Layout {
    c: usize,
    c_mult: usize,
    u_tilde: usize,
    d: usize,
    a_tilde: usize,
    coms: usize,
    nodes: usize,
}

impl Layout {
    fn of<L: Level>(set: &ParameterSet<L>) -> Self {
        let p = set.profile();
        let lb = L::LAMBDA / 8;
        let ell_bytes = set.ell() / 8;
        Self {
            c: (p.tau() - 1) * ell_bytes,
            c_mult: N_MASK * set.c_mult_row_bytes(),
            u_tilde: 4 * lb,
            d: ell_bytes,
            a_tilde: (D_ZK - 1) * lb,
            coms: 3 * p.tau() * lb,
            nodes: p.t_open() * lb,
        }
    }
}

/// The parts of a signature.
struct Parts<'a> {
    c: &'a [u8],
    c_mult: &'a [u8],
    u_tilde: &'a [u8],
    d: &'a [u8],
    a_tilde: &'a [u8],
    coms: &'a [u8],
    nodes: &'a [u8],
    chall3: &'a [u8],
    iv_pre: &'a [u8],
    ctr: &'a [u8],
}

impl<'a> Parts<'a> {
    /// The parts of `sig`, which has the length of a signature of `set`.
    fn split<L: Level>(set: &ParameterSet<L>, sig: &'a [u8]) -> Self {
        let l = Layout::of(set);
        let lb = L::LAMBDA / 8;
        let (c, rest) = sig.split_at(l.c);
        let (c_mult, rest) = rest.split_at(l.c_mult);
        let (u_tilde, rest) = rest.split_at(l.u_tilde);
        let (d, rest) = rest.split_at(l.d);
        let (a_tilde, rest) = rest.split_at(l.a_tilde);
        let (coms, rest) = rest.split_at(l.coms);
        let (nodes, rest) = rest.split_at(l.nodes);
        let (chall3, rest) = rest.split_at(lb);
        let (iv_pre, ctr) = rest.split_at(16);
        Self {
            c,
            c_mult,
            u_tilde,
            d,
            a_tilde,
            coms,
            nodes,
            chall3,
            iv_pre,
            ctr,
        }
    }
}

/// $`\mu = H_2^0(\mathit{pk} \Vert \mathit{msg}; 2\lambda)`$.
fn hash_mu<L: Level>(pk: &PublicKey<L>, msg: &[u8]) -> L::Com {
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_0);
    h.update(pk.as_bytes());
    h.update(msg);
    let mut mu = L::Com::ZERO;
    h.finish().read(mu.as_bytes_mut());
    mu
}

/// $`iv = H_4(iv_{pre} \Vert \mu)`$.
fn hash_iv<L: Level>(iv_pre: &[u8], mu: &L::Com) -> [u8; 16] {
    let mut h = XofHasher::<L::Xof>::new(Oracle::H4);
    h.update(iv_pre);
    h.update(mu.as_bytes());
    h.finish_array::<16>()
}

/// $`\mathit{chall}_1 = H_2^1(\mu \Vert \mathit{com} \Vert c \Vert c_{mult} \Vert iv_{pre};
/// 8\lambda + 64)`$ into `out`.
fn hash_chall1<L: Level>(
    mu: &L::Com,
    com: &L::Com,
    c: &[u8],
    c_mult: &[u8],
    iv_pre: &[u8],
    out: &mut [u8],
) {
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_1);
    h.update(mu.as_bytes());
    h.update(com.as_bytes());
    h.update(c);
    h.update(c_mult);
    h.update(iv_pre);
    h.finish().read(out);
}

/// $`\mathit{chall}_2 = H_2^2(\mathit{chall}_1 \Vert \tilde u \Vert \tilde V \Vert d;
/// 3\lambda + 64)`$.
fn hash_chall2<L: Level>(
    chall1: &[u8],
    u_tilde: &[u8],
    v_tilde: &[u8],
    d: &[u8],
) -> L::ChallengeBytes {
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_2);
    h.update(chall1);
    h.update(u_tilde);
    h.update(v_tilde);
    h.update(d);
    let mut chall2 = L::ChallengeBytes::ZERO;
    h.finish().read(chall2.as_bytes_mut());
    chall2
}

/// The four field elements of `v` as bytes into `out`.
fn write_elements<F: Field>(v: &[F], out: &mut [u8]) {
    for (x, o) in v.iter().zip(out.chunks_exact_mut(F::BYTES)) {
        x.write_le(o);
    }
}

/// A signature of `msg` under `sk` with the parameter set `set` (FAEST.Sign): `rng` gives the
/// randomness $`\rho`$, $`\lambda / 8`$ bytes in one request, as FAEST's reference implementation
/// asks for it. In time independent of the secret key.
///
/// # Errors
/// [`Error::GrindingFailed`] if no counter of 32 bits gives an admissible challenge (never
/// observed).
pub fn sign<L: Level, R: CryptoRng + ?Sized>(
    set: &ParameterSet<L>,
    sk: &SecretKey<L>,
    msg: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let mut rho = Secret::new([0u8; MAX_LB]);
    rng.fill_bytes(&mut rho.as_mut()[..L::LAMBDA / 8]);
    sign_with_randomness(set, sk, msg, &rho.as_ref()[..L::LAMBDA / 8])
}

/// [`sign`] with the randomness `rho`, of any length: the same `rho` gives the same signature, and
/// an empty one FAEST's deterministic signatures.
///
/// # Errors
/// As [`sign`].
pub fn sign_with_randomness<L: Level>(
    set: &ParameterSet<L>,
    sk: &SecretKey<L>,
    msg: &[u8],
    rho: &[u8],
) -> Result<Vec<u8>, Error> {
    // with the feature `parallel`, one task of the pool, as a proof is (`par::whole`): the parts of
    // the signature enter the pool from one of its threads rather than from this one each time,
    // which would take a slot of the pool's queue of injected jobs per part, and the stack that the
    // signature used is overwritten on the thread that ran it
    par::whole(par::Data::secret::<L>(), || {
        let sig = sign_body(set, sk, msg, rho);
        wipe_stack_of::<L>();
        sig
    })
}

/// The bytes of stack that [`sign_with_randomness`] overwrites below its frame after a signature at
/// $`\lambda = 128`$, where its frames and the AES gadget's values may hold secrets: 1.89 times
/// what a signature used on the machines of `docs/faest.md` (13,000 bytes on x86-64 Linux, 10,904
/// on AArch64 macOS), more than the 16 KiB of `prove`, which would have left 1.26 times
/// (`examples/stack_depth.rs`).
pub(crate) const SIGN_STACK_WIPE: usize = 24 * 1024;

/// At 192 and 256: at least 1.8 times what a signature uses there (22,648 bytes at 256 on x86-64
/// Linux).
pub(crate) const WIDE_SIGN_STACK_WIPE: usize = 40 * 1024;

/// Overwrites the stack below this frame after a signature at the level `L`.
#[inline(always)]
fn wipe_stack_of<L: Level>() {
    if L::LAMBDA == 128 {
        side_channel_toolkit::wipe::wipe_stack_after::<SIGN_STACK_WIPE>();
    } else {
        side_channel_toolkit::wipe::wipe_stack_after::<WIDE_SIGN_STACK_WIPE>();
    }
}

#[inline(never)]
fn sign_body<L: Level>(
    set: &ParameterSet<L>,
    sk: &SecretKey<L>,
    msg: &[u8],
    rho: &[u8],
) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let lb = L::LAMBDA / 8;
    let profile = set.profile();
    let ell = set.ell();
    let layout = Layout::of(set);
    let mut trace = proof::Trace::new("faest sign");
    // the public key, public, from the secret key
    let mut pk = sk.public_key();
    side_channel_toolkit::ctgrind::public(&mut pk.bytes[..]);
    let mu = hash_mu(&pk, msg);
    // (r, iv_pre) = H3(k || mu || rho), iv = H4(iv_pre || mu)
    let mut h3 = XofHasher::<L::Xof>::new(Oracle::H3);
    h3.update(sk.key());
    h3.update(mu.as_bytes());
    h3.update(rho);
    let mut seeds = h3.finish();
    let mut r = Wiped(L::Seed::ZERO);
    seeds.read(r.0.as_bytes_mut());
    let mut iv_pre = [0u8; 16];
    seeds.read(&mut iv_pre);
    let iv = hash_iv::<L>(&iv_pre, &mu);
    let mut vc = vole::commit(set, &r.0, &iv, &mut trace);
    drop(r);
    let mut chall1 = [0u8; 8 * MAX_LB + 8];
    let chall1 = &mut chall1[..8 * lb + 8];
    hash_chall1::<L>(&mu, &vc.com, &vc.c, &vc.c_mult, &iv_pre, chall1);
    // a Fiat–Shamir challenge, public (`ctgrind`)
    side_channel_toolkit::ctgrind::public(chall1);
    // the VOLE check: u and the first d_zk - 1 masks, then the last four masks
    let u_bits = (0..ell).map(|j| <L::Field as Field>::from_bit((vc.u[j / 8] >> (j % 8)) & 1));
    let x1: [L::Field; 4] = core::array::from_fn(|i| vc.u_bar[D_ZK - 1 + i]);
    let u_tilde = vole_hash(
        chall1,
        u_bits.chain(vc.u_bar[..D_ZK - 1].iter().copied()),
        &x1,
    );
    let x1: [L::Field; 4] = core::array::from_fn(|i| vc.v_bar[D_ZK - 1 + i]);
    let v_tilde = vole_hash(
        chall1,
        vc.tags[..ell]
            .iter()
            .copied()
            .chain(vc.v_bar[..D_ZK - 1].iter().copied()),
        &x1,
    );
    let mut u_tilde_bytes = [0u8; 4 * MAX_LB];
    let mut v_tilde_bytes = Secret::new([0u8; 4 * MAX_LB]);
    write_elements(&u_tilde, &mut u_tilde_bytes);
    write_elements(&v_tilde, &mut v_tilde_bytes.as_mut()[..]);
    trace.phase("chall1, VOLE check");
    // the witness, masked
    let mut w = SecretVec::from_vec(vec![0u8; ell / 8]);
    aes::write_witness(&set.set().layout, sk.key(), sk.input(), &mut w, 0);
    let mut d: Vec<u8> = w.iter().zip(vc.u.iter()).map(|(a, b)| a ^ b).collect();
    let mut chall2 = hash_chall2::<L>(
        chall1,
        &u_tilde_bytes[..4 * lb],
        &v_tilde_bytes.as_ref()[..4 * lb],
        &d,
    );
    side_channel_toolkit::ctgrind::public(chall2.as_bytes_mut());
    trace.phase("witness, chall2");
    // QuickSilver of degree d_zk, masked by the first d_zk - 1 masks
    let statement = Owf {
        layout: set.set().layout,
        input: pk.input(),
        output: pk.output(),
    };
    // the AES gadget runs a kernel, which chooses the prover's evaluator
    debug_assert_eq!(
        proof::check_witness::<L, _>(&statement, &(), &w),
        (None, true),
        "the witness satisfies the constraints"
    );
    let key = ZkHashKey::<L::Field>::new(chall2.as_bytes());
    let a = proof::combined_coefficients::<L, _>(&statement, &(), &vc.tags[..ell], &w, &key, true);
    drop(w);
    let mut a_tilde = [<L::Field as Field>::ZERO; D_ZK];
    for (j, at) in a_tilde.iter_mut().enumerate() {
        let mask = match j {
            0 => vc.v_bar[0],
            j if j == D_ZK - 1 => vc.u_bar[D_ZK - 2],
            j => vc.u_bar[j - 1] + vc.v_bar[j],
        };
        *at = a[j] + mask;
    }
    drop(a);
    trace.phase("constraints at d points, masks");
    let mut a_bytes = [0u8; D_ZK * MAX_LB];
    write_elements(&a_tilde, &mut a_bytes);
    // chall3 by grinding: the last w_grind bits zero and an opening within T_open nodes
    let mut marked = Buf::zeroed(2 * profile.leaves() - 1, true);
    let mut i_delta = Vec::with_capacity(profile.tau());
    let found = L::grind(
        &[chall2.as_bytes(), &a_bytes[..D_ZK * lb]],
        Oracle::H2_3 as u8,
        |ctr, h| {
            let mut chall3 = [0u8; MAX_LB];
            chall3[..lb].copy_from_slice(h);
            side_channel_toolkit::ctgrind::public(&mut chall3);
            if !profile.challenge_is_ground(&chall3[..lb]) {
                return None;
            }
            profile.decode_challenge_into(&chall3[..lb], &mut i_delta);
            if !bavc::opening_fits(&profile, &mut marked, &i_delta) {
                return None;
            }
            let opening = bavc::open(&profile, &vc.decom, &i_delta).expect("the opening fits");
            Some((ctr, chall3, opening))
        },
    );
    drop(marked);
    crate::wipe_public(&mut i_delta);
    let Some((ctr, chall3, mut opening)) = found else {
        crate::wipe_public(&mut d);
        crate::wipe_public(&mut vc.c_mult);
        return Err(Error::GrindingFailed);
    };
    // the signature
    let mut sig = Vec::with_capacity(set.signature_bytes());
    sig.extend_from_slice(&vc.c);
    sig.extend_from_slice(&vc.c_mult);
    sig.extend_from_slice(&u_tilde_bytes[..layout.u_tilde]);
    sig.extend_from_slice(&d);
    sig.extend_from_slice(&a_bytes[lb..D_ZK * lb]);
    for com in &opening.coms {
        sig.extend_from_slice(com.as_bytes());
    }
    for node in &opening.nodes {
        sig.extend_from_slice(node.as_bytes());
    }
    sig.resize(sig.len() + (layout.nodes - opening.nodes.len() * lb), 0);
    sig.extend_from_slice(&chall3[..lb]);
    sig.extend_from_slice(&iv_pre);
    sig.extend_from_slice(&ctr.to_le_bytes());
    debug_assert_eq!(sig.len(), set.signature_bytes());
    // the public buffers, wiped as every buffer of a signature, so that it frees none with data
    crate::wipe_public(&mut opening.coms);
    crate::wipe_public(&mut opening.nodes);
    crate::wipe_public(&mut d);
    crate::wipe_public(&mut vc.c_mult);
    trace.phase("grinding, opening");
    trace.done();
    Ok(sig)
}

/// Verifies `sig` on `msg` under `pk` with the parameter set `set` (FAEST.Verify).
///
/// # Errors
/// [`Error::ProofLength`], [`Error::ChallengeNotGround`], [`Error::MalformedOpening`],
/// [`Error::Rejected`].
pub fn verify<L: Level>(
    set: &ParameterSet<L>,
    pk: &PublicKey<L>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    // with the feature `parallel`, one task of the pool, as a verification is (`par::whole`)
    par::whole(par::Data::Public, || verify_body(set, pk, msg, sig))
}

/// The work of [`verify`].
fn verify_body<L: Level>(
    set: &ParameterSet<L>,
    pk: &PublicKey<L>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    if sig.len() != set.signature_bytes() {
        return Err(Error::ProofLength {
            expected: set.signature_bytes(),
            actual: sig.len(),
        });
    }
    let lb = L::LAMBDA / 8;
    let profile = set.profile();
    let ell = set.ell();
    let parts = Parts::split(set, sig);
    if !profile.challenge_is_ground(parts.chall3) {
        return Err(Error::ChallengeNotGround);
    }
    let mu = hash_mu(pk, msg);
    let iv = hash_iv::<L>(parts.iv_pre, &mu);
    let coms: Vec<L::LeafCom> = parts
        .coms
        .chunks_exact(3 * lb)
        .map(L::LeafCom::from_slice)
        .collect();
    let nodes: Vec<L::Seed> = parts
        .nodes
        .chunks_exact(lb)
        .map(L::Seed::from_slice)
        .collect();
    let rec = vole::reconstruct(set, parts.chall3, &coms, &nodes, parts.c, parts.c_mult, &iv)
        .ok_or(Error::MalformedOpening)?;
    let mut chall1 = [0u8; 8 * MAX_LB + 8];
    let chall1 = &mut chall1[..8 * lb + 8];
    hash_chall1::<L>(&mu, &rec.com, parts.c, parts.c_mult, parts.iv_pre, chall1);
    let delta = rec.delta;
    let x1: [L::Field; 4] = core::array::from_fn(|i| rec.q_bar[D_ZK - 1 + i]);
    let q_tilde = vole_hash(
        chall1,
        rec.keys[..ell]
            .iter()
            .copied()
            .chain(rec.q_bar[..D_ZK - 1].iter().copied()),
        &x1,
    );
    let mut d_bytes = [0u8; 4 * MAX_LB];
    for (i, (q, o)) in q_tilde.iter().zip(d_bytes.chunks_exact_mut(lb)).enumerate() {
        let u = <L::Field as Field>::from_le_slice(&parts.u_tilde[i * lb..(i + 1) * lb]);
        (*q + delta * u).write_le(o);
    }
    let chall2 = hash_chall2::<L>(chall1, parts.u_tilde, &d_bytes[..4 * lb], parts.d);
    // the keys of the witness bits, Q[j] + d[j] Delta
    let mut keys = rec.keys;
    keys.truncate(ell);
    for (j, k) in keys.iter_mut().enumerate() {
        if (parts.d[j / 8] >> (j % 8)) & 1 == 1 {
            *k += delta;
        }
    }
    let statement = Owf {
        layout: set.set().layout,
        input: pk.input(),
        output: pk.output(),
    };
    let key = ZkHashKey::<L::Field>::new(chall2.as_bytes());
    let hash = proof::constraint_hash::<L, _>(&statement, &(), &keys, delta, &key);
    // q* = sum of q_bar_j Delta^j over the first d_zk - 1 masks
    let mut q_star = <L::Field as Field>::ZERO;
    let mut pow = <L::Field as Field>::ONE;
    for q in &rec.q_bar[..D_ZK - 1] {
        q_star += *q * pow;
        pow *= delta;
    }
    // a_tilde_0 = ZKHash(b || q*) - sum_{j >= 1} a_tilde_j Delta^j
    let mut a0 = hash + q_star;
    let mut pow = delta;
    for chunk in parts.a_tilde.chunks_exact(lb) {
        a0 += <L::Field as Field>::from_le_slice(chunk) * pow;
        pow *= delta;
    }
    let mut a_bytes = [0u8; D_ZK * MAX_LB];
    a0.write_le(&mut a_bytes[..lb]);
    a_bytes[lb..D_ZK * lb].copy_from_slice(parts.a_tilde);
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_3);
    h.update(chall2.as_bytes());
    h.update(&a_bytes[..D_ZK * lb]);
    h.update(parts.ctr);
    let mut chall3 = [0u8; MAX_LB];
    h.finish().read(&mut chall3[..lb]);
    if chall3[..lb] == *parts.chall3 {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}
