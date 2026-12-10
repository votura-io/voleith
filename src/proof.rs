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
        Challenge, CheckPass, Eval, Kernel, L4, Lanes, ProverPass, Statement, VerifierEval,
        VerifierPass, batch_inverse,
    },
    field::{self, Gf128, Products, WithProducts},
    keep::{Buf, Encoding},
    level::{L128, Level},
    oracle::{Hasher, Oracle},
    par,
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

/// The errors of proving and verifying. A later version may add variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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

/// The sizes of the proofs of a statement shape under a profile of the level `L`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape<L: Level> {
    profile: Profile<L>,
    witness_bits: usize,
    degree: usize,
}

impl<L: Level> Shape<L> {
    /// The shape of `witness_bits` committed bits and constraints of degree `degree`.
    ///
    /// # Errors
    /// [`Error::UnsupportedStatement`] if `degree < 2` or `witness_bits` is not a multiple of 8.
    pub fn new(profile: Profile<L>, witness_bits: usize, degree: usize) -> Result<Self, Error> {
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
        (self.witness_bits + (self.degree - 1) * L::LAMBDA + L::LAMBDA + B_BITS) / 8
    }

    /// The bytes of a proof.
    pub fn proof_bytes(&self) -> usize {
        let p = &self.profile;
        // c, ũ (λ + B bits), d, ã_1 … ã_{d−1}, the opening, chall3, iv_pre (128 bits at every
        // level) and the counter
        (p.tau() - 1) * self.lhat_bytes()
            + (L::LAMBDA + B_BITS) / 8
            + self.witness_bits / 8
            + (self.degree - 1) * (L::LAMBDA / 8)
            + p.decommitment_bytes()
            + L::LAMBDA / 8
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
    fn split(shape: &Shape<L128>, proof: &'a [u8]) -> Self {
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

/// The encoding of the relation and the public inputs of `statement` ([`Statement::write_public`]).
fn public_of<S: Statement>(statement: &S) -> Encoding {
    let mut public = Encoding::new();
    statement.write_public(&mut public);
    public
}

/// `µ = H2^0(…)`: the domain, the profile, the shape, the statement's public encoding `public`
/// and the context, each with its length, so that the encoding is injective.
fn hash_mu(shape: &Shape<L128>, public: &[u8], ctx: &[u8]) -> [u8; 2 * LAMBDA_BYTES] {
    let mut h = Hasher::new(Oracle::H2_0);
    for item in [
        b"voleith-v1".as_slice(),
        shape.profile.name().as_bytes(),
        &(shape.witness_bits as u64).to_le_bytes(),
        &(shape.degree as u64).to_le_bytes(),
        public,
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
    prepared: &S::Prepared<L128>,
    witness: &[u8],
) -> Option<usize> {
    plain_check_and_kernels(statement, prepared, witness).0
}

/// Whether the plain check of [`prove`] runs a kernel, as voleith's gadgets do, which chooses the
/// evaluator of the prover's passes ([`prover_hashes`]). Public for the tests of wiping and for
/// benchmarks, not part of the API.
#[doc(hidden)]
pub fn runs_kernels<S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L128>,
    witness: &[u8],
) -> bool {
    plain_check_and_kernels(statement, prepared, witness).1
}

fn plain_check_and_kernels<S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L128>,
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
    prepared: &S::Prepared<L128>,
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
    prepared: &S::Prepared<L128>,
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
    prepared: &'a S::Prepared<L128>,
}

impl<S: Statement, L: Lanes<F = Gf128>> Kernel<L> for Constraints<'_, S> {
    type Output = ();
    #[inline(always)]
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) {
        self.statement.constraints::<L128, _>(self.prepared, e);
    }
}

/// The plain check of `witness` ([`CheckPass`]): the index of the first constraint that it
/// violates, if any, and whether a kernel ran.
struct PlainCheck<'a, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared<L128>,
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
    prepared: &'a S::Prepared<L128>,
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
    /// The points $`1, \dots, d`$ and their inverses, with one inversion.
    fn points<P: Products>(&self, p: P) -> (Vec<Gf128>, Vec<Gf128>) {
        let points: Vec<Gf128> = (1..=self.degree as u128).map(Gf128).collect();
        let inverses = batch_inverse(&points, p);
        (points, inverses)
    }

    /// The hashes at the four points from `4 pass` into `out`.
    #[inline(always)]
    fn four<P: Products, const FORMS: bool>(
        &self,
        p: P,
        (points, inverses): (&[Gf128], &[Gf128]),
        pass: usize,
        out: &mut [Gf128],
    ) {
        let x = L4(core::array::from_fn(|i| points[4 * pass + i]));
        let x_inv = L4(core::array::from_fn(|i| inverses[4 * pass + i]));
        let mut eval = ProverPass::<_, _, FORMS>::with_inverses(
            self.tags,
            self.witness,
            x,
            x_inv,
            self.degree as u32,
            self.key.start(),
            p,
        );
        p.run_kernel(self.constraints(), &mut eval);
        out.copy_from_slice(&eval.hashes());
    }

    /// The hash at the point of index `point` into `out`.
    #[inline(always)]
    fn one<P: Products, const FORMS: bool>(
        &self,
        p: P,
        (points, inverses): (&[Gf128], &[Gf128]),
        point: usize,
        out: &mut [Gf128],
    ) {
        let mut eval = ProverPass::<_, _, FORMS>::with_inverses(
            self.tags,
            self.witness,
            points[point],
            inverses[point],
            self.degree as u32,
            self.key.start(),
            p,
        );
        p.run_kernel(self.constraints(), &mut eval);
        out.copy_from_slice(&eval.hashes());
    }

    fn passes<P: Products, const FORMS: bool>(&self, p: P) -> Secret<Vec<Gf128>> {
        let d = self.degree;
        let (mut points, mut inverses) = self.points(p);
        let at = (points.as_slice(), inverses.as_slice());
        let mut z = Secret::new(vec![Gf128::ZERO; d]);
        let full = d / 4;
        let (fours, ones) = z.split_at_mut(4 * full);
        for (pass, out) in fours.chunks_mut(4).enumerate() {
            self.four::<P, FORMS>(p, at, pass, out);
        }
        for (k, out) in ones.chunks_mut(1).enumerate() {
            self.one::<P, FORMS>(p, at, 4 * full + k, out);
        }
        wipe_points(&mut points, &mut inverses);
        z
    }
}

/// The points and their inverses, public values, wiped so that nothing that the prover allocated
/// goes back with data in it.
fn wipe_points(points: &mut Vec<Gf128>, inverses: &mut Vec<Gf128>) {
    if cfg!(feature = "zeroize") {
        side_channel_toolkit::wipe::wipe_vec(points);
        side_channel_toolkit::wipe::wipe_vec(inverses);
    }
}

/// How the prover runs the passes of the constraints: one after the other on the calling thread
/// ([`InOrder`]), or as tasks ([`AsTasks`], with the feature `parallel`).
trait Passes<S: Statement> {
    /// The hashes at the points $`1, \dots, d`$.
    fn run(passes: ProverPasses<'_, S>) -> Secret<Vec<Gf128>>;
}

/// The passes one after the other, on the calling thread: four points per pass, the remainder
/// one per pass.
#[cfg(not(feature = "parallel"))]
struct InOrder;

#[cfg(not(feature = "parallel"))]
impl<S: Statement> Passes<S> for InOrder {
    fn run(passes: ProverPasses<'_, S>) -> Secret<Vec<Gf128>> {
        field::with_products(passes)
    }
}

/// The passes as tasks (`par`), with the feature `parallel`.
#[cfg(feature = "parallel")]
struct AsTasks;

#[cfg(feature = "parallel")]
impl<S: Statement> Passes<S> for AsTasks {
    fn run(passes: ProverPasses<'_, S>) -> Secret<Vec<Gf128>> {
        field::with_products(TaskPasses(passes))
    }
}

/// [`ProverPasses`] with its passes as tasks.
#[cfg(feature = "parallel")]
struct TaskPasses<'a, S: Statement>(ProverPasses<'a, S>);

#[cfg(feature = "parallel")]
impl<S: Statement> WithProducts for TaskPasses<'_, S> {
    type Output = Secret<Vec<Gf128>>;
    fn run<P: Products>(self, p: P) -> Secret<Vec<Gf128>> {
        if self.0.kernels {
            self.passes::<P, true>(p)
        } else {
            self.passes::<P, false>(p)
        }
    }
}

#[cfg(feature = "parallel")]
impl<S: Statement> TaskPasses<'_, S> {
    fn passes<P: Products, const FORMS: bool>(&self, p: P) -> Secret<Vec<Gf128>> {
        let passes = &self.0;
        let d = passes.degree;
        let (mut points, mut inverses) = passes.points(p);
        let at = (points.as_slice(), inverses.as_slice());
        let mut z = Secret::new(vec![Gf128::ZERO; d]);
        let full = d / 4;
        let (fours, ones) = z.split_at_mut(4 * full);
        crate::par::join(
            crate::par::Data::Secret,
            || {
                crate::par::for_each_chunk(crate::par::Data::Secret, fours, 4, |pass, out| {
                    passes.four::<P, FORMS>(p, at, pass, out);
                });
            },
            || {
                crate::par::for_each_chunk(crate::par::Data::Secret, ones, 1, |k, out| {
                    passes.one::<P, FORMS>(p, at, 4 * full + k, out);
                });
            },
        );
        wipe_points(&mut points, &mut inverses);
        z
    }
}

/// The verifier's hash of the constraints at $`\Delta`$ ([`VerifierPass`], or [`VerifierEval`]
/// where $`\Delta = 0`$).
struct VerifierPasses<'a, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared<L128>,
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
    // the points x_m = m + 1
    let x = |m: usize| Gf128(m as u128 + 1);
    let mut coeffs = vec![Gf128::ZERO; n];
    // the numerator of each basis polynomial, built in place in one buffer: public, as it depends
    // on the points only, and wiped after
    let mut basis = Vec::with_capacity(n);
    for (j, &zj) in z.iter().enumerate() {
        // the numerator Π_{m ≠ j} (X − x_m) as coefficients, and the denominator
        basis.clear();
        basis.push(Gf128::ONE);
        let mut denom = Gf128::ONE;
        for m in (0..n).filter(|&m| m != j) {
            // times X + x_m: coefficient k becomes b_{k−1} + b_k x_m, from the top down
            basis.push(Gf128::ZERO);
            for k in (1..basis.len()).rev() {
                basis[k] = basis[k - 1] + basis[k] * x(m);
            }
            basis[0] *= x(m);
            denom *= x(j) + x(m);
        }
        let factor = zj * denom.inv();
        for (c, b) in coeffs.iter_mut().zip(&basis) {
            *c += *b * factor;
        }
    }
    crate::wipe_public(&mut basis);
    coeffs
}

/// Proves `statement` for `witness` (its bits, least significant first) under the context
/// `ctx`, with the VOLE parameters of `profile`. `rng` gives 32 bytes of fresh randomness $`\rho`$
/// in one request, before anything else: a [`CryptoRng`] of `rand_core` 0.10 (re-exported as
/// `voleith::rand_core`), such as `rand::rng()`, or the operating system's generator in
/// `rand_core::UnwrapErr`. The same 32 bytes give the same proof.
///
/// With the feature `parallel`, the proof runs as a task on rayon's threads while the calling
/// thread waits, and its parts as tasks within it: the VOLE commitment, the VOLE check, the
/// transposition and the passes of the constraints, beside the statement's own work. Each task
/// wipes the stack it used, and with `constant-time` they run on side-channel-toolkit's pool,
/// whose threads keep DIT set, otherwise in the caller's pool. The proof is the same.
///
/// # Errors
/// [`Error::WitnessLength`], [`Error::UnsupportedStatement`],
/// [`Error::WitnessDoesNotSatisfy`] (checked before anything is committed, without the feature
/// `parallel`, and with it while the commitment is made, which is then dropped),
/// [`Error::GrindingFailed`].
pub fn prove<L: Level, S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile<L>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    L::prove(profile, statement, witness, ctx, rng)
}

/// How [`prove`] runs the passes of the constraints: as tasks with the feature `parallel`.
#[cfg(feature = "parallel")]
type ProverPassesRun = AsTasks;
/// How [`prove`] runs the passes of the constraints: in order on the calling thread.
#[cfg(not(feature = "parallel"))]
type ProverPassesRun = InOrder;

/// [`prove`] at $`\lambda = 128`$ ([`Level::prove`]).
pub(crate) fn prove_128<S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile<L128>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let proof = prove_inner::<S, R, ProverPassesRun>(profile, statement, witness, ctx, rng, true);
    side_channel_toolkit::wipe::wipe_stack_after::<PROVER_STACK_WIPE>();
    proof
}

/// The bytes of stack that [`prove`] overwrites after the proof: the round keys that the AES
/// kernels of the tree and of the leaves made as they went, and the other copies of secrets that
/// the prover's frames held (`side_channel_toolkit::wipe::wipe_stack`). 1.6 times what a proof of
/// the statements of the tests uses in an optimized build: at most 10,152 bytes on x86-64 Linux,
/// 8,776 on AArch64 Linux and 8,328 on AArch64 macOS, measured on 2026-12-09 for 0.3.0 by
/// `examples/stack_depth.rs` in CI, which also checks that no byte with data is left in the wiped
/// area after a proof. The code of a statement's constraints runs inside the proof and counts
/// toward it. A larger wipe would only cost stack, which a thread that proves then needs. With the
/// feature `parallel` the proof runs as a task on a thread of the pool, and each task, a proof or a
/// part of one, overwrites as many bytes after it (`par`): the calling thread then uses at most
/// 3,960 bytes (an Apple M4).
pub(crate) const PROVER_STACK_WIPE: usize = 16 * 1024;

/// [`prove`] without the checks of the witness: a cheating prover, for the tests that a proof of
/// a false statement is rejected. Never use it otherwise.
#[doc(hidden)]
pub fn prove_unchecked<S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile<L128>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let proof = prove_inner::<S, R, ProverPassesRun>(profile, statement, witness, ctx, rng, false);
    side_channel_toolkit::wipe::wipe_stack_after::<PROVER_STACK_WIPE>();
    proof
}

#[inline(never)]
fn prove_inner<S: Statement, R: CryptoRng + ?Sized, T: Passes<S>>(
    profile: &Profile<L128>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
    check: bool,
) -> Result<Vec<u8>, Error> {
    let shape = Shape::new(*profile, statement.witness_bits(), statement.degree())?;
    let ell = shape.witness_bits;
    if witness.len() != ell / 8 {
        return Err(Error::WitnessLength {
            expected: ell / 8,
            actual: witness.len(),
        });
    }
    // the randomness from the caller's generator, on the calling thread, then the proof, which
    // with the feature `parallel` runs as one task of the pool, so that each of its parts enters
    // the pool from a thread of the pool (`par::whole`)
    let mut rho = Secret::new([0u8; 32]);
    rng.fill_bytes(rho.as_mut());
    par::whole(par::Data::Secret, || {
        prove_body::<S, T>(profile, statement, witness, ctx, &shape, &rho, check)
    })
}

/// The proof of [`prove_inner`] once its checks have passed and `rho` is drawn.
#[inline(never)]
fn prove_body<S: Statement, T: Passes<S>>(
    profile: &Profile<L128>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    shape: &Shape<L128>,
    rho: &Secret<[u8; 32]>,
    check: bool,
) -> Result<Vec<u8>, Error> {
    // the whole proof runs on the witness: with DIT set where the processor has it
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let (ell, d) = (shape.witness_bits, shape.degree);
    let mut trace = Trace::new("prove");
    let lhat = shape.lhat_bytes();
    let mut proof = vec![0u8; shape.proof_bytes()];
    let public = public_of(statement);

    // 1. µ, the root seed and the IV, and 2. the VOLE commitment, as a task beside the plain
    // evaluation, which refuses a witness that violates a constraint. It also finds whether the
    // statement runs kernels, which chooses the evaluator of the prover's passes (without the
    // check, the one that serves every statement). Without the feature `parallel`, the check comes
    // first, and a witness that violates a constraint commits nothing.
    let mut committed = None;
    let mut commit = || {
        let mu = hash_mu(shape, &public, ctx);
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
        committed = Some((mu, iv_pre, vole::commit(profile, &r, &iv, lhat)));
    };
    let plain = || {
        if !check {
            return Ok(true);
        }
        let zero_chall = [0u8; ZK_HASH_SEED_BYTES];
        let prepared = statement.prepare(&Challenge::new(zero_chall));
        match field::with_products(PlainCheck {
            statement,
            prepared: &prepared,
            witness,
            degree: d,
        }) {
            (Some(index), _) => Err(Error::WitnessDoesNotSatisfy(index)),
            (None, ran) => Ok(ran),
        }
    };
    let kernels = if par::PARALLEL {
        par::beside(par::Data::Secret, commit, plain)
    } else {
        plain().inspect(|_| commit())
    }?;
    let (mu, iv_pre, vc) = committed.expect("the commitment");
    trace.phase("witness check, µ, seeds, VOLE commitment (tree, leaves, expansion)");
    let n_c = (profile.tau() - 1) * lhat;
    proof[..n_c].copy_from_slice(&vc.c);

    // 3. chall1, the VOLE check, the masked witness, chall2 and the statement's preparation, with
    // the transposition beside them, as a task
    // the secret values from here on (the tags, the masks, the unmasked coefficients) are wiped on
    // drop
    // in a buffer that the process keeps, wiped when it goes back
    let mut columns = None;
    let (u_tilde, d_masked, chall2, prepared) = par::beside(
        par::Data::Secret,
        || columns = Some(vole::transpose(&vc.v, 0, ell + (d - 1) * LAMBDA)),
        || {
            let chall1 = {
                let mut h = Hasher::new(Oracle::H2_1);
                h.update(&mu);
                h.update(&vc.com);
                h.update(&vc.c);
                h.update(&iv_pre);
                // a Fiat–Shamir challenge, public, although it hashes commitments to secrets
                // (`ctgrind`)
                side_channel_toolkit::ctgrind::declassify(h.finish_array::<VOLE_HASH_SEED_BYTES>())
            };
            let mut d_masked = Secret::new(vec![0u8; ell / 8]);
            for ((m, w), u) in d_masked.iter_mut().zip(witness).zip(vc.u.iter()) {
                *m = w ^ u;
            }
            let (u_tilde, chall2) = prover_chall2(&chall1, &vc.v, &vc.u, &d_masked);
            let prepared = statement.prepare(&Challenge::new(chall2));
            (u_tilde, d_masked, chall2, prepared)
        },
    );
    trace.phase("VOLE check, chall2, prepare, transpose");
    let columns = columns.expect("the columns");

    // 4. QuickSilver: the constraints at the points 1, …, d, interpolated, then masked
    let u_cols: Secret<Vec<Gf128>> = Secret::new(
        (0..d - 1)
            .map(|k| {
                let start = (ell + k * LAMBDA) / 8;
                Gf128::from_slice(&vc.u[start..start + LAMBDA_BYTES])
            })
            .collect(),
    );
    let v_masks = Secret::new(mask_elements(&columns, ell, d));
    let key = ZkHashKey::new(&chall2);
    // The combined polynomial has degree at most d − 1: its X^d coefficient is the combination
    // of the constraints' values, which the plain check found zero one by one (a cheating
    // prover that skips the check sends a polynomial that the verifier's check at Δ refuses).
    // So d points suffice, the points 1, …, d (none zero, `cs::ProverPass`): four per pass, the
    // remainder one per pass.
    let z = T::run(ProverPasses {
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
    let mut a_bytes = Vec::with_capacity(d * LAMBDA_BYTES);
    for at in &a_tilde {
        a_bytes.extend_from_slice(&at.to_le_bytes());
    }
    // public buffers, reused across the counters and wiped after, as every buffer of a proof (the
    // marks in a buffer that the process keeps, wiped when it goes back)
    let mut marked = Buf::zeroed(2 * profile.leaves() - 1, true);
    let mut i_delta = Vec::with_capacity(profile.tau());
    let found = crate::sponge::grind::<{ crate::sponge::RATE_128 }, 16, _>(
        &[&chall2, &a_bytes],
        Oracle::H2_3 as u8,
        |ctr, h| {
            // a Fiat–Shamir challenge, public (`ctgrind`)
            let chall3 = side_channel_toolkit::ctgrind::declassify(h);
            if !profile.challenge_is_ground(&chall3) {
                return None;
            }
            profile.decode_challenge_into(&chall3, &mut i_delta);
            if !bavc::opening_fits(profile, &mut marked, &i_delta) {
                return None;
            }
            let opening = bavc::open(profile, &vc.decom, &i_delta).expect("the opening fits");
            Some((ctr, chall3, opening))
        },
    );
    crate::wipe_public(&mut a_tilde);
    crate::wipe_public(&mut a_bytes);
    drop(marked);
    crate::wipe_public(&mut i_delta);
    let Some((ctr, chall3, mut opening)) = found else {
        return Err(Error::GrindingFailed);
    };
    for (i, com) in opening.coms.iter().enumerate() {
        proof[off_coms + 48 * i..off_coms + 48 * (i + 1)].copy_from_slice(&com[..]);
    }
    for (i, node) in opening.nodes.iter().enumerate() {
        proof[off_nodes + 16 * i..off_nodes + 16 * (i + 1)].copy_from_slice(&node[..]);
    }
    crate::wipe_public(&mut opening.coms);
    crate::wipe_public(&mut opening.nodes);
    proof[off_chall3..off_iv].copy_from_slice(&chall3);
    proof[off_ctr..].copy_from_slice(&ctr.to_le_bytes());
    trace.phase("grinding, opening");
    trace.done();
    Ok(proof)
}

/// The rows that a task of the VOLE check hashes with the feature `parallel` (`par`), some 13 µs on
/// an AMD EPYC (Zen 3) with rows of 4,674 bytes.
const ROWS_PER_TASK: usize = 16;

/// `VOLEHash(chall1, ·)` of the $`\lambda`$ rows of `rows` and, after them, of `u` if given, into
/// `out`, in tasks of [`ROWS_PER_TASK`].
fn vole_hashes(
    kind: par::Data,
    chall1: &[u8; VOLE_HASH_SEED_BYTES],
    rows: &vole::Rows,
    u: Option<&[u8]>,
    out: &mut [[u8; VOLE_HASH_BYTES]],
) {
    let hasher = VoleHasher::new(chall1);
    par::for_each_chunk(kind, out, ROWS_PER_TASK, |t, hashes| {
        for (k, h) in hashes.iter_mut().enumerate() {
            let b = ROWS_PER_TASK * t + k;
            *h = hasher.hash(match u {
                Some(u) if b == LAMBDA => u,
                _ => rows.row(b),
            });
        }
    });
}

/// The prover's `ũ = VOLEHash(chall1, u)` and
/// `chall2 = H2^2(chall1 ‖ ũ ‖ VOLEHash(chall1, V_b)_b ‖ d)`. Not inlined, so that the 2.3 KiB of
/// the hashes lie beside the frames of the passes rather than above them.
#[inline(never)]
fn prover_chall2(
    chall1: &[u8; VOLE_HASH_SEED_BYTES],
    v: &vole::Rows,
    u: &[u8],
    d: &[u8],
) -> ([u8; VOLE_HASH_BYTES], [u8; ZK_HASH_SEED_BYTES]) {
    let mut hashes = [[0u8; VOLE_HASH_BYTES]; LAMBDA + 1];
    vole_hashes(par::Data::Secret, chall1, v, Some(u), &mut hashes);
    let u_tilde = hashes[LAMBDA];
    let mut h = Hasher::new(Oracle::H2_2);
    h.update(chall1);
    h.update(&u_tilde);
    for row in &hashes[..LAMBDA] {
        h.update(row);
    }
    h.update(d);
    // a Fiat–Shamir challenge, public (`ctgrind`)
    let chall2 = side_channel_toolkit::ctgrind::declassify(h.finish_array::<ZK_HASH_SEED_BYTES>());
    (u_tilde, chall2)
}

/// The verifier's `chall2`, from the rows of $`Q`$:
/// $`\mathrm{VOLEHash}(Q_b) \oplus \Delta_b \tilde u`$ for $`V_b`$, with the bits $`\Delta_b`$
/// of `chall3`. Not inlined, as [`prover_chall2`].
#[inline(never)]
fn verifier_chall2(
    chall1: &[u8; VOLE_HASH_SEED_BYTES],
    q: &vole::Rows,
    u_tilde: &[u8],
    chall3: &[u8; LAMBDA_BYTES],
    d: &[u8],
) -> [u8; ZK_HASH_SEED_BYTES] {
    let mut hashes = [[0u8; VOLE_HASH_BYTES]; LAMBDA];
    vole_hashes(par::Data::Public, chall1, q, None, &mut hashes);
    let mut h = Hasher::new(Oracle::H2_2);
    h.update(chall1);
    h.update(u_tilde);
    for (b, q_tilde) in hashes.iter_mut().enumerate() {
        if (chall3[b / 8] >> (b % 8)) & 1 == 1 {
            for (x, u) in q_tilde.iter_mut().zip(u_tilde) {
                *x ^= u;
            }
        }
        h.update(q_tilde);
    }
    h.update(d);
    h.finish_array::<ZK_HASH_SEED_BYTES>()
}

/// Verifies `proof` for `statement` under the context `ctx` and `profile`. With the feature
/// `parallel`, the VOLE reconstruction, the VOLE check and the transposition run as tasks, as in
/// [`prove`].
///
/// # Errors
/// [`Error::UnsupportedStatement`], [`Error::ProofLength`], [`Error::ChallengeNotGround`],
/// [`Error::MalformedOpening`], [`Error::Rejected`].
pub fn verify<L: Level, S: Statement>(
    profile: &Profile<L>,
    statement: &S,
    ctx: &[u8],
    proof: &[u8],
) -> Result<(), Error> {
    L::verify(profile, statement, ctx, proof)
}

/// [`verify`] at $`\lambda = 128`$ ([`Level::verify`]): with the feature `parallel`, as one task of
/// the pool, so that each of its parts enters the pool from a thread of the pool (`par::whole`).
pub(crate) fn verify_128<S: Statement>(
    profile: &Profile<L128>,
    statement: &S,
    ctx: &[u8],
    proof: &[u8],
) -> Result<(), Error> {
    par::whole(par::Data::Public, || {
        verify_body(profile, statement, ctx, proof)
    })
}

/// The verification of [`verify_128`].
#[inline(never)]
fn verify_body<S: Statement>(
    profile: &Profile<L128>,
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
    let mu = hash_mu(&shape, &public_of(statement), ctx);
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

    // chall1, the VOLE check, chall2 and the statement's preparation, with the transposition
    // beside them, as a task: Δ added to the columns of the bits of the masked witness that are
    // one
    let delta = Gf128::from_le_bytes(chall3);
    let mut columns = None;
    let (chall2, prepared) = par::beside(
        par::Data::Public,
        || {
            let mut c = vole::transpose_as(par::Data::Public, &q, 0, ell + (d - 1) * LAMBDA);
            for (i, col) in c.iter_mut().enumerate().take(ell) {
                if (parts.d[i / 8] >> (i % 8)) & 1 == 1 {
                    *col += delta;
                }
            }
            columns = Some(c);
        },
        || {
            let chall1 = {
                let mut h = Hasher::new(Oracle::H2_1);
                h.update(&mu);
                h.update(&com);
                h.update(parts.c);
                h.update(parts.iv_pre);
                h.finish_array::<VOLE_HASH_SEED_BYTES>()
            };
            let chall2 = verifier_chall2(&chall1, &q, parts.u_tilde, &chall3, parts.d);
            let prepared = statement.prepare(&Challenge::new(chall2));
            (chall2, prepared)
        },
    );
    let columns = columns.expect("the columns");
    let q_masks = mask_elements(&columns, ell, d);
    let key = ZkHashKey::new(&chall2);
    trace.phase("VOLE check, chall2, prepare, transpose");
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
