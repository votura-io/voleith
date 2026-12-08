//! Non-interactive proofs: the protocol of FAEST v2 (specification §6, faest-rs `faest`) with
//! the statement in place of the AES one-way function, constraints of any degree $`d \ge 2`$, and
//! two changes of FAEST v3 (§1.1 of its specification):
//!
//! * `iv = H4(iv_pre ‖ µ)` instead of `H4(iv_pre)`, against a multi-target attack on the leaf
//!   commitments,
//! * and `chall1 = H2^1(µ ‖ com ‖ c ‖ iv_pre)` hashes `iv_pre`, against malleability through
//!   collisions of the 128-bit IV.
//!
//! # The protocol
//!
//! With $`\ell`$ witness bits and degree $`d`$, $`\hat\ell = \ell + (d - 1)\lambda + \lambda + B`$:
//!
//! 1. `µ = H2^0(statement ‖ context)`, `(r, iv_pre) = H3(w ‖ µ ‖ ρ)` for fresh randomness
//!    $`\rho`$, and `iv = H4(iv_pre ‖ µ)`.
//! 2. $`\mathrm{VOLECommit}(r, \mathit{iv}, \hat\ell)`$: `com`, the corrections $`c`$, $`u`$
//!    and $`V`$.
//! 3. `chall1 = H2^1(µ ‖ com ‖ c ‖ iv_pre)`, `ũ = VOLEHash(chall1, u)`,
//!    $`d = w \oplus u[0..\ell)`$ and `chall2 = H2^2(chall1 ‖ ũ ‖ VOLEHash(chall1, V_b)_b ‖ d)`.
//! 4. QuickSilver ([`crate::cs`]): the constraints combined with `ZKHash(chall2, ·)` give
//!    $`\sum_{k<d} A_k X^k`$, masked by $`M(X) = \sum_{k<d-1} (u^*_k X + v^*_k) X^k`$ from the
//!    $`d - 1`$ masks $`u^*_k = \mathrm{ToField}(u[\ell + k\lambda..\ell + (k+1)\lambda))`$:
//!    $`\tilde a_k = A_k + M_k`$.
//! 5. `chall3 = H2^3(chall2 ‖ ã_0 ‖ … ‖ ã_{d−1} ‖ ctr)` for the least counter whose last
//!    `w_grind` bits are zero and whose opening fits in `T_open` nodes, and
//!    $`\Delta = \mathrm{ToField}(\mathit{chall}_3)`$.
//!
//! The proof is `(c, ũ, d, ã_1, …, ã_{d−1}, decom, chall3, iv_pre, ctr)`. The verifier
//! reconstructs $`Q`$ from `chall3`, recomputes `chall1` and `chall2` (with
//! $`\mathrm{VOLEHash}(Q_b) \oplus \Delta_b \tilde u`$ for $`V_b`$), evaluates the constraints at
//! $`\Delta`$ and recovers
//!
//! ```math
//! \tilde a_0 = \mathrm{ZKHash}(\dots) + \sum_k \Delta^k q^*_k
//!   - \sum_{k \ge 1} \tilde a_k \Delta^k,
//! ```
//!
//! and accepts iff the hash of the transcript is `chall3`.

use rand_core::CryptoRng;
use side_channel_toolkit::wipe::Secret;

use crate::{
    bavc::{self, LeafCommitment, Seed},
    cs::{
        CheckPass, Eval, Kernel, L4, Lanes, ProverPass, Statement, VerifierEval, VerifierPass,
        batch_inverse,
    },
    field::{self, Gf128, Products, WithProducts},
    oracle::{Hasher, Oracle},
    profile::{LAMBDA, LAMBDA_BYTES, Profile},
    uhash::{
        B_BITS, VOLE_HASH_BYTES, VOLE_HASH_SEED_BYTES, VoleHasher, ZK_HASH_SEED_BYTES, ZkHashKey,
    },
    vole,
};

/// Phase timings on standard error when the environment variable `VOLEITH_TRACE` is set (a
/// probe for the report, off by default, and then a check of one cached flag per phase). The
/// clock is read only when the probe is on: on targets without one, such as
/// wasm32-unknown-unknown, reading it panics.
struct Trace {
    /// The start of the proof or verification and of the current phase, when on.
    clock: Option<(std::time::Instant, std::time::Instant)>,
    what: &'static str,
}

impl Trace {
    fn new(what: &'static str) -> Self {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let on = *ON.get_or_init(|| std::env::var_os("VOLEITH_TRACE").is_some());
        Self {
            clock: on.then(|| {
                let now = std::time::Instant::now();
                (now, now)
            }),
            what,
        }
    }

    fn phase(&mut self, name: &str) {
        if let Some((_, last)) = &mut self.clock {
            let now = std::time::Instant::now();
            eprintln!("[voleith {}] {name}: {:?}", self.what, now - *last);
            *last = now;
        }
    }

    fn done(&self) {
        if let Some((start, _)) = self.clock {
            eprintln!("[voleith {}] total: {:?}", self.what, start.elapsed());
        }
    }
}

/// The errors of proving and verifying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The witness does not have `witness_bits / 8` bytes.
    WitnessLength {
        /// The number of bytes the statement needs.
        expected: usize,
        /// The number of bytes received.
        actual: usize,
    },
    /// The witness violates a constraint (the index of the first one).
    WitnessDoesNotSatisfy(usize),
    /// A statement with a degree below 2 or a witness length that is not a multiple of 8.
    UnsupportedStatement,
    /// The proof does not have the length of its statement and profile.
    ProofLength {
        /// The length of a proof.
        expected: usize,
        /// The length received.
        actual: usize,
    },
    /// The last `w_grind` bits of `chall3` are not zero.
    ChallengeNotGround,
    /// The opening of the vector commitment is malformed (missing nodes, non-zero padding).
    MalformedOpening,
    /// The transcript does not hash to `chall3`.
    Rejected,
    /// No counter of 32 bits gives an admissible challenge (never observed).
    GrindingFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// The sizes of the proofs of a statement shape under a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    profile: Profile,
    witness_bits: usize,
    degree: usize,
}

impl Shape {
    /// The shape of `witness_bits` committed bits and constraints of degree `degree`.
    ///
    /// # Errors
    /// [`Error::UnsupportedStatement`] if `degree < 2` or `witness_bits` is not a multiple of 8.
    pub fn new(profile: Profile, witness_bits: usize, degree: usize) -> Result<Self, Error> {
        if degree < 2 || !witness_bits.is_multiple_of(8) {
            return Err(Error::UnsupportedStatement);
        }
        Ok(Self {
            profile,
            witness_bits,
            degree,
        })
    }

    /// $`\hat\ell = \ell + (d - 1)\lambda + \lambda + B`$ in bytes.
    pub fn lhat_bytes(&self) -> usize {
        (self.witness_bits + (self.degree - 1) * LAMBDA + LAMBDA + B_BITS) / 8
    }

    /// The bytes of a proof.
    pub fn proof_bytes(&self) -> usize {
        let p = &self.profile;
        (p.tau() - 1) * self.lhat_bytes()
            + VOLE_HASH_BYTES
            + self.witness_bits / 8
            + (self.degree - 1) * LAMBDA_BYTES
            + p.decommitment_bytes()
            + LAMBDA_BYTES
            + 16
            + 4
    }
}

/// The parts of an encoded proof.
struct Parts<'a> {
    c: &'a [u8],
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
    fn split(shape: &Shape, proof: &'a [u8]) -> Self {
        let p = &shape.profile;
        let (c, rest) = proof.split_at((p.tau() - 1) * shape.lhat_bytes());
        let (u_tilde, rest) = rest.split_at(VOLE_HASH_BYTES);
        let (d, rest) = rest.split_at(shape.witness_bits / 8);
        let (a_tilde, rest) = rest.split_at((shape.degree - 1) * LAMBDA_BYTES);
        let (coms, rest) = rest.split_at(p.tau() * 3 * LAMBDA_BYTES);
        let (nodes, rest) = rest.split_at(p.t_open() * LAMBDA_BYTES);
        let (chall3, rest) = rest.split_at(LAMBDA_BYTES);
        let (iv_pre, ctr) = rest.split_at(16);
        Self {
            c,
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

/// `µ = H2^0(…)`: the domain, the profile, the shape, the statement and the context, each with
/// its length, so that the encoding is injective.
fn hash_mu<S: Statement>(shape: &Shape, statement: &S, ctx: &[u8]) -> [u8; 2 * LAMBDA_BYTES] {
    let mut public = Vec::new();
    statement.write_public(&mut public);
    let mut h = Hasher::new(Oracle::H2_0);
    for item in [
        b"voleith-v1".as_slice(),
        shape.profile.name().as_bytes(),
        &(shape.witness_bits as u64).to_le_bytes(),
        &(shape.degree as u64).to_le_bytes(),
        &public,
        ctx,
    ] {
        h.update(&(item.len() as u64).to_le_bytes());
        h.update(item);
    }
    h.finish_array()
}

/// The masks $`(u^*_k)`$ or $`(v^*_k)`$ of the $`d - 1`$ blocks of $`\lambda`$ positions after
/// the witness.
fn mask_elements(columns: &[Gf128], witness_bits: usize, degree: usize) -> Vec<Gf128> {
    (0..degree - 1)
        .map(|k| {
            Gf128::sum_poly(&columns[witness_bits + k * LAMBDA..witness_bits + (k + 1) * LAMBDA])
        })
        .collect()
}

/// The plain check of [`prove`]: the index of the first constraint that `witness` violates, if
/// any. Public for the tests of wiping and for benchmarks, not part of the API.
#[doc(hidden)]
pub fn plain_check<S: Statement>(
    statement: &S,
    prepared: &S::Prepared,
    witness: &[u8],
) -> Option<usize> {
    plain_check_and_kernels(statement, prepared, witness).0
}

/// Whether the plain check of [`prove`] runs a kernel, as voleith's gadgets do, which chooses the
/// evaluator of the prover's passes ([`prover_hashes`]). Public for the tests of wiping and for
/// benchmarks, not part of the API.
#[doc(hidden)]
pub fn runs_kernels<S: Statement>(statement: &S, prepared: &S::Prepared, witness: &[u8]) -> bool {
    plain_check_and_kernels(statement, prepared, witness).1
}

fn plain_check_and_kernels<S: Statement>(
    statement: &S,
    prepared: &S::Prepared,
    witness: &[u8],
) -> (Option<usize>, bool) {
    field::with_products(PlainCheck {
        statement,
        prepared,
        witness,
        degree: statement.degree(),
    })
}

/// The prover's hashes of the constraints at the points $`1, \dots, d`$, for the tags `tags` of
/// the witness bits: the passes of [`prove`], for a statement that runs kernels or not
/// ([`runs_kernels`]). Public for the tests of wiping and for benchmarks, not part of the API.
#[doc(hidden)]
pub fn prover_hashes<S: Statement>(
    statement: &S,
    prepared: &S::Prepared,
    tags: &[Gf128],
    witness: &[u8],
    key: &ZkHashKey,
    kernels: bool,
) -> Secret<Vec<Gf128>> {
    field::with_products(ProverPasses {
        statement,
        prepared,
        tags,
        witness,
        degree: statement.degree(),
        key,
        kernels,
    })
}

/// The verifier's hash of the constraints at `delta` for the keys `keys` of the witness bits:
/// the pass of [`verify`]. Public for benchmarks, not part of the API.
#[doc(hidden)]
pub fn verifier_hash<S: Statement>(
    statement: &S,
    prepared: &S::Prepared,
    keys: &[Gf128],
    delta: Gf128,
    key: &ZkHashKey,
) -> Gf128 {
    field::with_products(VerifierPasses {
        statement,
        prepared,
        keys,
        delta,
        degree: statement.degree(),
        key,
    })
}

/// A statement's constraints as one kernel, which a pass of [`prove`] or [`verify`] runs compiled
/// with the instructions of its products where these are detected at run time
/// (`Products::run_kernel`, not `Eval::run_kernel`, which would run them in a kernel's form): a
/// statement whose `constraints` is `#[inline(always)]` then has its products inline. Others call
/// them.
struct Constraints<'a, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared,
}

impl<S: Statement, L: Lanes> Kernel<L> for Constraints<'_, S> {
    type Output = ();
    #[inline(always)]
    fn run<E: Eval<L = L>>(self, e: &mut E) {
        self.statement.constraints(self.prepared, e);
    }
}

/// The plain check of `witness` ([`CheckPass`]): the index of the first constraint that it
/// violates, if any, and whether a kernel ran.
struct PlainCheck<'a, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared,
    witness: &'a [u8],
    degree: usize,
}

impl<'a, S: Statement> PlainCheck<'a, S> {
    fn constraints(&self) -> Constraints<'a, S> {
        Constraints {
            statement: self.statement,
            prepared: self.prepared,
        }
    }
}

impl<S: Statement> WithProducts for PlainCheck<'_, S> {
    type Output = (Option<usize>, bool);
    fn run<P: Products>(self, p: P) -> (Option<usize>, bool) {
        let mut check = CheckPass::new(self.witness, self.degree as u32, p);
        p.run_kernel(self.constraints(), &mut check);
        (check.first_failure(), check.ran_kernels())
    }
}

/// The prover's hashes of the constraints at the points $`1, \dots, d`$ ([`ProverPass`]): four
/// points per pass, the remainder one per pass. With the values of kernels dehomogenized where the
/// statement runs kernels, else homogeneous only.
struct ProverPasses<'a, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared,
    tags: &'a [Gf128],
    witness: &'a [u8],
    degree: usize,
    key: &'a ZkHashKey,
    kernels: bool,
}

impl<'a, S: Statement> ProverPasses<'a, S> {
    fn constraints(&self) -> Constraints<'a, S> {
        Constraints {
            statement: self.statement,
            prepared: self.prepared,
        }
    }
}

impl<S: Statement> WithProducts for ProverPasses<'_, S> {
    type Output = Secret<Vec<Gf128>>;
    fn run<P: Products>(self, p: P) -> Secret<Vec<Gf128>> {
        if self.kernels {
            self.passes::<P, true>(p)
        } else {
            self.passes::<P, false>(p)
        }
    }
}

impl<S: Statement> ProverPasses<'_, S> {
    fn passes<P: Products, const FORMS: bool>(&self, p: P) -> Secret<Vec<Gf128>> {
        let d = self.degree;
        // the points and their inverses, with one inversion
        let mut points: Vec<Gf128> = (1..=d as u128).map(Gf128).collect();
        let mut inverses = batch_inverse(&points, p);
        let mut z = Secret::new(Vec::with_capacity(d));
        let full = d / 4;
        for pass in 0..full {
            let x = L4(core::array::from_fn(|i| points[4 * pass + i]));
            let x_inv = L4(core::array::from_fn(|i| inverses[4 * pass + i]));
            let mut eval = ProverPass::<_, _, FORMS>::with_inverses(
                self.tags,
                self.witness,
                x,
                x_inv,
                d as u32,
                self.key.start(),
                p,
            );
            p.run_kernel(self.constraints(), &mut eval);
            z.extend_from_slice(&eval.hashes());
        }
        for point in 4 * full..d {
            let mut eval = ProverPass::<_, _, FORMS>::with_inverses(
                self.tags,
                self.witness,
                points[point],
                inverses[point],
                d as u32,
                self.key.start(),
                p,
            );
            p.run_kernel(self.constraints(), &mut eval);
            z.extend_from_slice(&eval.hashes());
        }
        // public values, wiped so that nothing the prover allocated goes back with data in it
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut points);
            side_channel_toolkit::wipe::wipe_vec(&mut inverses);
        }
        z
    }
}

/// The verifier's hash of the constraints at $`\Delta`$ ([`VerifierPass`], or [`VerifierEval`]
/// where $`\Delta = 0`$).
struct VerifierPasses<'a, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared,
    keys: &'a [Gf128],
    delta: Gf128,
    degree: usize,
    key: &'a ZkHashKey,
}

impl<S: Statement> WithProducts for VerifierPasses<'_, S> {
    type Output = Gf128;
    fn run<P: Products>(self, p: P) -> Gf128 {
        let d = self.degree as u32;
        match VerifierPass::new(self.keys, self.delta, d, self.key.start(), p) {
            Some(mut eval) => {
                p.run_kernel(
                    Constraints {
                        statement: self.statement,
                        prepared: self.prepared,
                    },
                    &mut eval,
                );
                eval.hash()
            }
            None => {
                let mut eval = VerifierEval::new(self.keys, self.delta, d, self.key.start());
                self.statement.constraints(self.prepared, &mut eval);
                eval.hash()
            }
        }
    }
}

/// The coefficients $`A_0, \dots, A_{n-1}`$ of the polynomial of degree at most $`n - 1`$ through
/// the $`n`$ points $`(x_j, z_j) = (j + 1, z_j)`$, $`j = 0, \dots, n - 1`$, the prover's points
/// (Lagrange interpolation).
fn interpolate(z: &[Gf128]) -> Vec<Gf128> {
    let n = z.len();
    let xs: Vec<Gf128> = (1..=n as u128).map(Gf128).collect();
    let mut coeffs = vec![Gf128::ZERO; n];
    for j in 0..n {
        // the numerator Π_{m ≠ j} (X − x_m) as coefficients, and the denominator
        let mut basis = vec![Gf128::ONE];
        let mut denom = Gf128::ONE;
        for m in 0..n {
            if m == j {
                continue;
            }
            let mut next = vec![Gf128::ZERO; basis.len() + 1];
            for (k, &b) in basis.iter().enumerate() {
                next[k + 1] += b;
                next[k] += b * xs[m];
            }
            basis = next;
            denom *= xs[j] + xs[m];
        }
        let factor = z[j] * denom.inv();
        for (c, b) in coeffs.iter_mut().zip(&basis) {
            *c += *b * factor;
        }
    }
    coeffs
}

/// Proves `statement` for `witness` (its bits, least significant first) under the context
/// `ctx`, with the VOLE parameters of `profile`. `rng` gives 32 bytes of fresh randomness $`\rho`$
/// in one request: a [`CryptoRng`] of `rand_core` 0.10 (re-exported as `voleith::rand_core`), such
/// as `rand::rng()`, or the operating system's generator in `rand_core::UnwrapErr`. The same 32
/// bytes give the same proof.
///
/// # Errors
/// [`Error::WitnessLength`], [`Error::UnsupportedStatement`],
/// [`Error::WitnessDoesNotSatisfy`] (checked before anything is committed),
/// [`Error::GrindingFailed`].
pub fn prove<S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let proof = prove_inner(profile, statement, witness, ctx, rng, true);
    side_channel_toolkit::wipe::wipe_stack_after::<PROVER_STACK_WIPE>();
    proof
}

/// The bytes of stack that [`prove`] overwrites after the proof: the round keys that the AES
/// kernels of the tree and of the leaves made as they went, and the other copies of secrets that
/// the prover's frames held (`side_channel_toolkit::wipe::wipe_stack`). 1.8 times what a proof of
/// the statements of the tests uses in an optimized build: at most 8,920 bytes on x86-64 Linux
/// (rustc 1.100.0) and 8,432 on AArch64 macOS (rustc 1.100.1), measured on 2026-12-08 for 0.2.1 by
/// `examples/stack_depth.rs`, which also checks that no byte with data is left in the wiped area
/// after a proof. The code of a statement's constraints runs inside the proof and counts toward it.
/// A larger wipe would only cost stack, which a thread that proves then needs.
const PROVER_STACK_WIPE: usize = 16 * 1024;

/// [`prove`] without the checks of the witness: a cheating prover, for the tests that a proof of
/// a false statement is rejected. Never use it otherwise.
#[doc(hidden)]
pub fn prove_unchecked<S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let proof = prove_inner(profile, statement, witness, ctx, rng, false);
    side_channel_toolkit::wipe::wipe_stack_after::<PROVER_STACK_WIPE>();
    proof
}

#[inline(never)]
fn prove_inner<S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
    check: bool,
) -> Result<Vec<u8>, Error> {
    // the whole proof runs on the witness: with DIT set where the processor has it
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let shape = Shape::new(*profile, statement.witness_bits(), statement.degree())?;
    let (ell, d) = (shape.witness_bits, shape.degree);
    if witness.len() != ell / 8 {
        return Err(Error::WitnessLength {
            expected: ell / 8,
            actual: witness.len(),
        });
    }
    let mut trace = Trace::new("prove");
    // the plain evaluation: refuse a witness that violates a constraint. It also finds whether the
    // statement runs kernels, which chooses the evaluator of the prover's passes (without the
    // check, the one that serves every statement).
    let mut kernels = true;
    if check {
        let zero_chall = [0u8; ZK_HASH_SEED_BYTES];
        let prepared = statement.prepare(&zero_chall);
        let (failure, ran) = field::with_products(PlainCheck {
            statement,
            prepared: &prepared,
            witness,
            degree: d,
        });
        if let Some(index) = failure {
            return Err(Error::WitnessDoesNotSatisfy(index));
        }
        kernels = ran;
    }
    let lhat = shape.lhat_bytes();
    let mut proof = vec![0u8; shape.proof_bytes()];
    trace.phase("witness check");

    // 1. µ, the root seed and the IV
    let mu = hash_mu(&shape, statement, ctx);
    let mut rho = Secret::new([0u8; 32]);
    rng.fill_bytes(rho.as_mut());
    let mut h3 = Hasher::new(Oracle::H3);
    h3.update(witness);
    h3.update(&mu);
    h3.update(rho.as_ref());
    let mut seeds = Secret::new([0u8; 32]);
    h3.finish().read(seeds.as_mut());
    let r: Secret<Seed> = Secret::new(seeds[..16].try_into().expect("16 bytes"));
    let iv_pre: [u8; 16] = seeds[16..].try_into().expect("16 bytes");
    let iv = {
        let mut h4 = Hasher::new(Oracle::H4);
        h4.update(&iv_pre);
        h4.update(&mu);
        h4.finish_array::<16>()
    };

    // 2. the VOLE commitment
    trace.phase("µ, seeds");
    let vc = vole::commit(profile, &r, &iv, lhat);
    trace.phase("VOLE commitment (tree, leaves, expansion)");
    let n_c = (profile.tau() - 1) * lhat;
    proof[..n_c].copy_from_slice(&vc.c);

    // 3. chall1, the VOLE check, the masked witness, chall2
    let chall1 = {
        let mut h = Hasher::new(Oracle::H2_1);
        h.update(&mu);
        h.update(&vc.com);
        h.update(&vc.c);
        h.update(&iv_pre);
        // a Fiat–Shamir challenge, public, although it hashes commitments to secrets (`ctgrind`)
        side_channel_toolkit::ctgrind::declassify(h.finish_array::<VOLE_HASH_SEED_BYTES>())
    };
    let vole_hasher = VoleHasher::new(&chall1);
    let u_tilde = vole_hasher.hash(&vc.u);
    let mut d_masked = Secret::new(vec![0u8; ell / 8]);
    for ((m, w), u) in d_masked.iter_mut().zip(witness).zip(vc.u.iter()) {
        *m = w ^ u;
    }
    let chall2 = {
        let mut h = Hasher::new(Oracle::H2_2);
        h.update(&chall1);
        h.update(&u_tilde);
        for b in 0..LAMBDA {
            h.update(&vole_hasher.hash(vc.v.row(b)));
        }
        h.update(&d_masked);
        side_channel_toolkit::ctgrind::declassify(h.finish_array::<ZK_HASH_SEED_BYTES>())
    };

    // 4. QuickSilver: the constraints at the points 0, …, d, interpolated, then masked
    trace.phase("VOLE check, chall2");
    // the secret values from here on (the tags, the masks, the unmasked coefficients) are wiped
    // on drop
    let columns = Secret::new(vole::transpose(&vc.v, 0, ell + (d - 1) * LAMBDA));
    trace.phase("transpose");
    let u_cols: Secret<Vec<Gf128>> = Secret::new(
        (0..d - 1)
            .map(|k| {
                let start = (ell + k * LAMBDA) / 8;
                Gf128::from_slice(&vc.u[start..start + LAMBDA_BYTES])
            })
            .collect(),
    );
    let v_masks = Secret::new(mask_elements(&columns, ell, d));
    let prepared = statement.prepare(&chall2);
    trace.phase("prepare");
    let key = ZkHashKey::new(&chall2);
    // The combined polynomial has degree at most d − 1: its X^d coefficient is the combination
    // of the constraints' values, which the plain check found zero one by one (a cheating
    // prover that skips the check sends a polynomial that the verifier's check at Δ refuses).
    // So d points suffice, the points 1, …, d (none zero, `cs::ProverPass`): four per pass, the
    // remainder one per pass.
    let z = field::with_products(ProverPasses {
        statement,
        prepared: &prepared,
        tags: &columns[..ell],
        witness,
        degree: d,
        key: &key,
        kernels,
    });
    debug_assert_eq!(z.len(), d);
    trace.phase("constraints at d points");
    let a = Secret::new(interpolate(&z));
    let mut a_tilde = vec![Gf128::ZERO; d];
    for (k, at) in a_tilde.iter_mut().enumerate() {
        let mask = if k == 0 {
            v_masks[0]
        } else if k == d - 1 {
            u_cols[d - 2]
        } else {
            u_cols[k - 1] + v_masks[k]
        };
        *at = a[k] + mask;
    }

    // the fields of the proof known so far
    let off_u = n_c;
    let off_d = off_u + VOLE_HASH_BYTES;
    let off_a = off_d + ell / 8;
    let off_coms = off_a + (d - 1) * LAMBDA_BYTES;
    let off_nodes = off_coms + profile.tau() * 3 * LAMBDA_BYTES;
    let off_chall3 = off_nodes + profile.t_open() * LAMBDA_BYTES;
    let off_iv = off_chall3 + LAMBDA_BYTES;
    let off_ctr = off_iv + 16;
    proof[off_u..off_d].copy_from_slice(&u_tilde);
    proof[off_d..off_a].copy_from_slice(&d_masked);
    for (k, at) in a_tilde[1..].iter().enumerate() {
        proof[off_a + 16 * k..off_a + 16 * (k + 1)].copy_from_slice(&at.to_le_bytes());
    }
    proof[off_iv..off_ctr].copy_from_slice(&iv_pre);

    // 5. chall3 by grinding, and the opening: H2^3(chall2, ã, ctr) for the counters from 0 up,
    // several hashed at once and tried in order, until the last w_grind bits are zero and the
    // opening keeps within T_open nodes
    trace.phase("interpolation, masks");
    let a_bytes: Vec<u8> = a_tilde.iter().flat_map(|at| at.to_le_bytes()).collect();
    let mut marked = vec![false; 2 * profile.leaves() - 1];
    let found = crate::sponge::grind(&[&chall2, &a_bytes], Oracle::H2_3 as u8, |ctr, h| {
        // a Fiat–Shamir challenge, public (`ctgrind`)
        let chall3 = side_channel_toolkit::ctgrind::declassify(h);
        if !profile.challenge_is_ground(&chall3) {
            return None;
        }
        let i_delta = profile.decode_challenge(&chall3);
        if !bavc::opening_fits(profile, &mut marked, &i_delta) {
            return None;
        }
        let opening = bavc::open(profile, &vc.decom, &i_delta).expect("the opening fits");
        Some((ctr, chall3, opening))
    });
    let Some((ctr, chall3, opening)) = found else {
        return Err(Error::GrindingFailed);
    };
    for (i, com) in opening.coms.iter().enumerate() {
        proof[off_coms + 48 * i..off_coms + 48 * (i + 1)].copy_from_slice(&com[..]);
    }
    for (i, node) in opening.nodes.iter().enumerate() {
        proof[off_nodes + 16 * i..off_nodes + 16 * (i + 1)].copy_from_slice(&node[..]);
    }
    proof[off_chall3..off_iv].copy_from_slice(&chall3);
    proof[off_ctr..].copy_from_slice(&ctr.to_le_bytes());
    trace.phase("grinding, opening");
    trace.done();
    Ok(proof)
}

/// Verifies `proof` for `statement` under the context `ctx` and `profile`.
///
/// # Errors
/// [`Error::UnsupportedStatement`], [`Error::ProofLength`], [`Error::ChallengeNotGround`],
/// [`Error::MalformedOpening`], [`Error::Rejected`].
pub fn verify<S: Statement>(
    profile: &Profile,
    statement: &S,
    ctx: &[u8],
    proof: &[u8],
) -> Result<(), Error> {
    let shape = Shape::new(*profile, statement.witness_bits(), statement.degree())?;
    let (ell, d) = (shape.witness_bits, shape.degree);
    if proof.len() != shape.proof_bytes() {
        return Err(Error::ProofLength {
            expected: shape.proof_bytes(),
            actual: proof.len(),
        });
    }
    let lhat = shape.lhat_bytes();
    let parts = Parts::split(&shape, proof);
    let mut trace = Trace::new("verify");
    let chall3: [u8; LAMBDA_BYTES] = parts.chall3.try_into().expect("16 bytes");
    if !profile.challenge_is_ground(&chall3) {
        return Err(Error::ChallengeNotGround);
    }
    let mu = hash_mu(&shape, statement, ctx);
    let iv = {
        let mut h4 = Hasher::new(Oracle::H4);
        h4.update(parts.iv_pre);
        h4.update(&mu);
        h4.finish_array::<16>()
    };
    let i_delta = profile.decode_challenge(&chall3);
    let coms: Vec<LeafCommitment> = parts.coms.as_chunks::<48>().0.to_vec();
    let nodes: Vec<Seed> = parts.nodes.as_chunks::<16>().0.to_vec();
    let (com, q) = vole::reconstruct(profile, &i_delta, &coms, &nodes, parts.c, &iv, lhat)
        .ok_or(Error::MalformedOpening)?;
    trace.phase("VOLE reconstruction (tree, leaves, expansion)");

    let chall1 = {
        let mut h = Hasher::new(Oracle::H2_1);
        h.update(&mu);
        h.update(&com);
        h.update(parts.c);
        h.update(parts.iv_pre);
        h.finish_array::<VOLE_HASH_SEED_BYTES>()
    };
    let vole_hasher = VoleHasher::new(&chall1);
    let chall2 = {
        let mut h = Hasher::new(Oracle::H2_2);
        h.update(&chall1);
        h.update(parts.u_tilde);
        for b in 0..LAMBDA {
            let mut q_tilde = vole_hasher.hash(q.row(b));
            if (chall3[b / 8] >> (b % 8)) & 1 == 1 {
                for (x, u) in q_tilde.iter_mut().zip(parts.u_tilde) {
                    *x ^= u;
                }
            }
            h.update(&q_tilde);
        }
        h.update(parts.d);
        h.finish_array::<ZK_HASH_SEED_BYTES>()
    };

    trace.phase("VOLE check, chall2");
    let delta = Gf128::from_le_bytes(chall3);
    let mut columns = vole::transpose(&q, 0, ell + (d - 1) * LAMBDA);
    for (i, col) in columns.iter_mut().enumerate().take(ell) {
        if (parts.d[i / 8] >> (i % 8)) & 1 == 1 {
            *col += delta;
        }
    }
    let q_masks = mask_elements(&columns, ell, d);
    let prepared = statement.prepare(&chall2);
    let key = ZkHashKey::new(&chall2);
    trace.phase("transpose, prepare");
    let mut a0 = field::with_products(VerifierPasses {
        statement,
        prepared: &prepared,
        keys: &columns[..ell],
        delta,
        degree: d,
        key: &key,
    });
    trace.phase("constraints at Δ");
    let mut power = Gf128::ONE;
    for q_k in &q_masks {
        a0 += *q_k * power;
        power *= delta;
    }
    let mut power = delta;
    for chunk in parts.a_tilde.as_chunks::<16>().0 {
        a0 += Gf128::from_le_bytes(*chunk) * power;
        power *= delta;
    }
    let mut h = Hasher::new(Oracle::H2_3);
    h.update(&chall2);
    h.update(&a0.to_le_bytes());
    h.update(parts.a_tilde);
    h.update(parts.ctr);
    let expected = h.finish_array::<LAMBDA_BYTES>();
    trace.done();
    if expected == chall3 {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The values at the prover's points 1, …, n give back the n coefficients.
    #[test]
    fn interpolation_recovers_the_coefficients() {
        let coeffs: Vec<Gf128> = (0..9u128).map(|i| Gf128(i * 0x9e37_79b9 + 1)).collect();
        let z: Vec<Gf128> = (1..=coeffs.len() as u128)
            .map(|x| {
                let x = Gf128(x);
                coeffs.iter().rev().fold(Gf128::ZERO, |acc, &c| acc * x + c)
            })
            .collect();
        assert_eq!(interpolate(&z), coeffs);
    }
}
