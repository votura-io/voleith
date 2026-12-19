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

use alloc::{vec, vec::Vec};
use rand_core::CryptoRng;
use side_channel_toolkit::wipe::{Secret, SecretVec};

use crate::{
    bavc,
    cs::{
        Challenge, CheckPass, Eval, Kernel, L4, Lanes, ProverPass, PublicStream, Statement,
        VerifierEval, VerifierPass, batch_inverse,
    },
    field::{Field, Gf128, Products, WithProducts},
    keep::{Buf, Encoding},
    level::{Bytes, L128, Level, Wiped},
    oracle::{Oracle, Xof, XofHasher},
    par,
    profile::Profile,
    uhash::{B_BITS, VoleHash, ZkHashKey},
    vole,
};

/// $`\lambda/8`$ of the largest level: the buffers of values of $`\lambda`$ bits have this many
/// bytes, of which a level uses its own.
const MAX_LAMBDA_BYTES: usize = 32;

/// The bytes of `chall1` at the largest level.
const MAX_CHALL1_BYTES: usize = 5 * MAX_LAMBDA_BYTES + 8;

/// The bytes of `chall1` at the level `L`: $`5\lambda + 64`$ bits, the seed of `VOLEHash`.
const fn chall1_bytes<L: Level>() -> usize {
    5 * L::LAMBDA / 8 + 8
}

/// The bytes of a `VOLEHash` output at the level `L`: $`\lambda + B`$ bits.
const fn vole_hash_bytes<L: Level>() -> usize {
    (L::LAMBDA + B_BITS) / 8
}

/// Phase timings on standard error when the environment variable `VOLEITH_TRACE` is set, with
/// the feature `std` (a probe for the report, off by default, and then a check of one cached flag
/// per phase). The clock is read only when the probe is on: on targets without one, such as
/// wasm32-unknown-unknown, reading it panics. Without `std` it does nothing.
pub(crate) struct Trace {
    /// The start of the proof or verification and of the current phase, when on.
    #[cfg(feature = "std")]
    clock: Option<(std::time::Instant, std::time::Instant)>,
    #[cfg(feature = "std")]
    what: &'static str,
}

impl Trace {
    #[cfg_attr(not(feature = "std"), allow(unused_variables))]
    pub(crate) fn new(what: &'static str) -> Self {
        #[cfg(feature = "std")]
        {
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
        #[cfg(not(feature = "std"))]
        Self {}
    }

    #[cfg_attr(not(feature = "std"), allow(unused_variables, clippy::unused_self))]
    pub(crate) fn phase(&mut self, name: &str) {
        #[cfg(feature = "std")]
        if let Some((_, last)) = &mut self.clock {
            let now = std::time::Instant::now();
            std::eprintln!("[voleith {}] {name}: {:?}", self.what, now - *last);
            *last = now;
        }
    }

    #[cfg_attr(not(feature = "std"), allow(clippy::unused_self))]
    pub(crate) fn done(&self) {
        #[cfg(feature = "std")]
        if let Some((start, _)) = self.clock {
            std::eprintln!("[voleith {}] total: {:?}", self.what, start.elapsed());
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
    /// A key does not have the length of its level ([`crate::faest`]).
    KeyLength {
        /// The length of a key.
        expected: usize,
        /// The length received.
        actual: usize,
    },
    /// A FAEST secret key whose AES key has bits 0 and 1 both set, outside FAEST's key space
    /// ([`crate::faest::SecretKey::from_bytes`]).
    InvalidKey,
    /// A signature failed its own verification before it was released, from a fault, injected or
    /// not: the masked signing (feature `masked`) checks each signature before it gives it.
    #[cfg(feature = "masked")]
    FaultDetected,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for Error {}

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
    fn split<L: Level>(shape: &Shape<L>, proof: &'a [u8]) -> Self {
        let p = &shape.profile;
        let lb = L::LAMBDA / 8;
        let (c, rest) = proof.split_at((p.tau() - 1) * shape.lhat_bytes());
        let (u_tilde, rest) = rest.split_at(vole_hash_bytes::<L>());
        let (d, rest) = rest.split_at(shape.witness_bits / 8);
        let (a_tilde, rest) = rest.split_at((shape.degree - 1) * lb);
        let (coms, rest) = rest.split_at(p.tau() * 3 * lb);
        let (nodes, rest) = rest.split_at(p.t_open() * lb);
        let (chall3, rest) = rest.split_at(lb);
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

/// `µ = H2^0(…)`, $`2\lambda`$ bits: the domain, the profile, the shape, the statement's public
/// encoding and the context, each with its length, so that the encoding is injective. The encoding
/// is hashed as the statement streams it, if it gives its length ([`Statement::public_len`]),
/// else from the vector that [`Statement::write_public`] fills.
fn hash_mu<L: Level, S: Statement>(shape: &Shape<L>, statement: &S, ctx: &[u8]) -> L::Com {
    fn item<X: Xof>(h: &mut XofHasher<X>, bytes: &[u8]) {
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    }
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_0);
    item(&mut h, b"voleith-v1");
    item(&mut h, shape.profile.name().as_bytes());
    item(&mut h, &(shape.witness_bits as u64).to_le_bytes());
    item(&mut h, &(shape.degree as u64).to_le_bytes());
    match statement.public_len() {
        Some(len) => {
            h.update(&(len as u64).to_le_bytes());
            let mut streamed = 0;
            statement.stream_public(&mut PublicStream::new(&mut |piece| {
                streamed += piece.len();
                h.update(piece);
            }));
            assert_eq!(
                streamed, len,
                "the statement streamed another number of bytes than its public_len"
            );
        }
        None => item(&mut h, &public_of(statement)),
    }
    item(&mut h, ctx);
    let mut mu = L::Com::ZERO;
    h.finish().read(mu.as_bytes_mut());
    mu
}

/// The masks $`(u^*_k)`$ or $`(v^*_k)`$ of the $`d - 1`$ blocks of $`\lambda`$ positions after
/// the witness.
fn mask_elements<L: Level>(
    columns: &[L::Field],
    witness_bits: usize,
    degree: usize,
) -> Vec<L::Field> {
    let lambda = L::LAMBDA;
    (0..degree - 1)
        .map(|k| {
            <L::Field as Field>::sum_poly(
                &columns[witness_bits + k * lambda..witness_bits + (k + 1) * lambda],
            )
        })
        .collect()
}

/// The plain check of [`prove`] at $`\lambda = 128`$: the index of the first constraint that
/// `witness` violates, if any. Public for the tests of wiping and for benchmarks, not part of the
/// API.
#[doc(hidden)]
pub fn plain_check<S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L128>,
    witness: &[u8],
) -> Option<usize> {
    plain_check_and_kernels::<L128, S>(statement, prepared, witness).0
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
    plain_check_and_kernels::<L128, S>(statement, prepared, witness).1
}

fn plain_check_and_kernels<L: Level, S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L>,
    witness: &[u8],
) -> (Option<usize>, bool) {
    <L::Field as Field>::with_products(PlainCheck::<L, S> {
        statement,
        prepared,
        witness,
        degree: statement.degree(),
    })
}

/// The prover's hashes of the constraints at the points $`1, \dots, d`$ at $`\lambda = 128`$, for
/// the tags `tags` of the witness bits: the passes of [`prove`], for a statement that runs kernels
/// or not ([`runs_kernels`]). Public for the tests of wiping and for benchmarks, not part of the
/// API.
#[doc(hidden)]
pub fn prover_hashes<S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L128>,
    tags: &[Gf128],
    witness: &[u8],
    key: &ZkHashKey,
    kernels: bool,
) -> SecretVec<Gf128> {
    Gf128::with_products(ProverPasses::<L128, S> {
        statement,
        prepared,
        tags,
        witness,
        degree: statement.degree(),
        key,
        kernels,
    })
}

/// The verifier's hash of the constraints at `delta` at $`\lambda = 128`$, for the keys `keys` of
/// the witness bits: the pass of [`verify`]. Public for benchmarks, not part of the API.
#[doc(hidden)]
pub fn verifier_hash<S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L128>,
    keys: &[Gf128],
    delta: Gf128,
    key: &ZkHashKey,
) -> Gf128 {
    Gf128::with_products(VerifierPasses::<L128, S> {
        statement,
        prepared,
        keys,
        delta,
        degree: statement.degree(),
        key,
    })
}

/// The coefficients $`A_0, \dots, A_{d-1}`$ of the constraints of `statement` combined with
/// `ZKHash` under `key`, for the tags `tags` of the bits of `witness`: the passes of [`prove`] at
/// the points $`1, \dots, d`$ and their interpolation, for FAEST's signatures
/// ([`crate::faest`]).
pub(crate) fn combined_coefficients<L: Level, S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L>,
    tags: &[L::Field],
    witness: &[u8],
    key: &ZkHashKey<L::Field>,
    kernels: bool,
) -> SecretVec<L::Field> {
    let z = ProverPassesRun::run(ProverPasses::<L, S> {
        statement,
        prepared,
        tags,
        witness,
        degree: statement.degree(),
        key,
        kernels,
    });
    SecretVec::from_vec(interpolate(&z))
}

/// The verifier's `ZKHash` of the constraints of `statement` at `delta` without its mask, for the
/// keys `keys` of the witness bits: the pass of [`verify`], for FAEST's signatures.
pub(crate) fn constraint_hash<L: Level, S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L>,
    keys: &[L::Field],
    delta: L::Field,
    key: &ZkHashKey<L::Field>,
) -> L::Field {
    <L::Field as Field>::with_products(VerifierPasses::<L, S> {
        statement,
        prepared,
        keys,
        delta,
        degree: statement.degree(),
        key,
    })
}

/// The plain check of `witness`: the index of the first constraint that it violates, if any, and
/// whether a kernel ran, for FAEST's signatures.
pub(crate) fn check_witness<L: Level, S: Statement>(
    statement: &S,
    prepared: &S::Prepared<L>,
    witness: &[u8],
) -> (Option<usize>, bool) {
    plain_check_and_kernels::<L, S>(statement, prepared, witness)
}

/// A statement's constraints at the level `Lv` as one kernel, which a pass of [`prove`] or
/// [`verify`] runs compiled with the instructions of its products where these are detected at run
/// time (`Products::run_kernel`, not `Eval::run_kernel`, which would run them in a kernel's form):
/// a statement whose `constraints` is `#[inline(always)]` then has its products inline. Others
/// call them.
struct Constraints<'a, Lv: Level, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared<Lv>,
}

impl<Lv: Level, S: Statement, L: Lanes<F = Lv::Field>> Kernel<L> for Constraints<'_, Lv, S> {
    type Output = ();
    #[inline(always)]
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) {
        self.statement.constraints::<Lv, _>(self.prepared, e);
    }
}

/// The plain check of `witness` ([`CheckPass`]): the index of the first constraint that it
/// violates, if any, and whether a kernel ran.
struct PlainCheck<'a, Lv: Level, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared<Lv>,
    witness: &'a [u8],
    degree: usize,
}

impl<'a, Lv: Level, S: Statement> PlainCheck<'a, Lv, S> {
    fn constraints(&self) -> Constraints<'a, Lv, S> {
        Constraints {
            statement: self.statement,
            prepared: self.prepared,
        }
    }
}

impl<Lv: Level, S: Statement> WithProducts<Lv::Field> for PlainCheck<'_, Lv, S> {
    type Output = (Option<usize>, bool);
    fn run<P: Products<Lv::Field>>(self, p: P) -> (Option<usize>, bool) {
        let mut check = CheckPass::<Lv::Field, P>::new(self.witness, self.degree as u32, p);
        p.run_kernel(self.constraints(), &mut check);
        (check.first_failure(), check.ran_kernels())
    }
}

/// The prover's hashes of the constraints at the points $`1, \dots, d`$ ([`ProverPass`]): four
/// points per pass, the remainder one per pass ([`fours`]). With the values of kernels
/// dehomogenized where the statement runs kernels, else homogeneous only.
struct ProverPasses<'a, Lv: Level, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared<Lv>,
    tags: &'a [Lv::Field],
    witness: &'a [u8],
    degree: usize,
    key: &'a ZkHashKey<Lv::Field>,
    kernels: bool,
}

impl<'a, Lv: Level, S: Statement> ProverPasses<'a, Lv, S> {
    fn constraints(&self) -> Constraints<'a, Lv, S> {
        Constraints {
            statement: self.statement,
            prepared: self.prepared,
        }
    }
}

impl<Lv: Level, S: Statement> WithProducts<Lv::Field> for ProverPasses<'_, Lv, S> {
    type Output = SecretVec<Lv::Field>;
    fn run<P: Products<Lv::Field>>(self, p: P) -> SecretVec<Lv::Field> {
        if self.kernels {
            self.passes::<P, true>(p)
        } else {
            self.passes::<P, false>(p)
        }
    }
}

impl<Lv: Level, S: Statement> ProverPasses<'_, Lv, S> {
    /// The points $`1, \dots, d`$ and their inverses, with one inversion.
    fn points<P: Products<Lv::Field>>(&self, p: P) -> (Vec<Lv::Field>, Vec<Lv::Field>) {
        let points: Vec<Lv::Field> = (1..=self.degree as u64)
            .map(<Lv::Field as Field>::from_u64)
            .collect();
        let inverses = batch_inverse::<Lv::Field, P>(&points, p);
        (points, inverses)
    }

    /// The hashes at the four points from `4 pass` into `out`.
    #[inline(always)]
    fn four<P: Products<Lv::Field>, const FORMS: bool>(
        &self,
        p: P,
        (points, inverses): (&[Lv::Field], &[Lv::Field]),
        pass: usize,
        out: &mut [Lv::Field],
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
    fn one<P: Products<Lv::Field>, const FORMS: bool>(
        &self,
        p: P,
        (points, inverses): (&[Lv::Field], &[Lv::Field]),
        point: usize,
        out: &mut [Lv::Field],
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

    fn passes<P: Products<Lv::Field>, const FORMS: bool>(&self, p: P) -> SecretVec<Lv::Field> {
        let d = self.degree;
        let (mut points, mut inverses) = self.points(p);
        let at = (points.as_slice(), inverses.as_slice());
        let mut z = SecretVec::from_vec(vec![<Lv::Field as Field>::ZERO; d]);
        let full = fours(d);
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

/// The passes of four points among the $`d`$ points of the prover: as many as fit, each holding the
/// values of four points at once, or none with the feature `low-memory`, whose passes take one
/// point each, a quarter of the values, in more passes.
const fn fours(d: usize) -> usize {
    if cfg!(feature = "low-memory") {
        0
    } else {
        d / 4
    }
}

/// The points and their inverses, public values, wiped so that nothing that the prover allocated
/// goes back with data in it.
fn wipe_points<F: Field>(points: &mut Vec<F>, inverses: &mut Vec<F>) {
    if cfg!(feature = "zeroize") {
        side_channel_toolkit::wipe::wipe_vec(points);
        side_channel_toolkit::wipe::wipe_vec(inverses);
    }
}

/// How the prover runs the passes of the constraints: one after the other on the calling thread
/// ([`InOrder`]), or as tasks ([`AsTasks`], with the feature `parallel`).
trait Passes<Lv: Level, S: Statement> {
    /// The hashes at the points $`1, \dots, d`$.
    fn run(passes: ProverPasses<'_, Lv, S>) -> SecretVec<Lv::Field>;
}

/// The passes one after the other, on the calling thread: four points per pass, the remainder
/// one per pass ([`fours`]).
#[cfg(not(feature = "parallel"))]
struct InOrder;

#[cfg(not(feature = "parallel"))]
impl<Lv: Level, S: Statement> Passes<Lv, S> for InOrder {
    fn run(passes: ProverPasses<'_, Lv, S>) -> SecretVec<Lv::Field> {
        <Lv::Field as Field>::with_products(passes)
    }
}

/// The passes as tasks (`par`), with the feature `parallel`.
#[cfg(feature = "parallel")]
struct AsTasks;

#[cfg(feature = "parallel")]
impl<Lv: Level, S: Statement> Passes<Lv, S> for AsTasks {
    fn run(passes: ProverPasses<'_, Lv, S>) -> SecretVec<Lv::Field> {
        <Lv::Field as Field>::with_products(TaskPasses(passes))
    }
}

/// [`ProverPasses`] with its passes as tasks.
#[cfg(feature = "parallel")]
struct TaskPasses<'a, Lv: Level, S: Statement>(ProverPasses<'a, Lv, S>);

#[cfg(feature = "parallel")]
impl<Lv: Level, S: Statement> WithProducts<Lv::Field> for TaskPasses<'_, Lv, S> {
    type Output = SecretVec<Lv::Field>;
    fn run<P: Products<Lv::Field>>(self, p: P) -> SecretVec<Lv::Field> {
        if self.0.kernels {
            self.passes::<P, true>(p)
        } else {
            self.passes::<P, false>(p)
        }
    }
}

#[cfg(feature = "parallel")]
impl<Lv: Level, S: Statement> TaskPasses<'_, Lv, S> {
    fn passes<P: Products<Lv::Field>, const FORMS: bool>(&self, p: P) -> SecretVec<Lv::Field> {
        let passes = &self.0;
        let d = passes.degree;
        let (mut points, mut inverses) = passes.points(p);
        let at = (points.as_slice(), inverses.as_slice());
        let mut z = SecretVec::from_vec(vec![<Lv::Field as Field>::ZERO; d]);
        let full = fours(d);
        let (fours, ones) = z.split_at_mut(4 * full);
        crate::par::join(
            crate::par::Data::secret::<Lv>(),
            || {
                crate::par::for_each_chunk(
                    crate::par::Data::secret::<Lv>(),
                    fours,
                    4,
                    |pass, out| {
                        passes.four::<P, FORMS>(p, at, pass, out);
                    },
                );
            },
            || {
                crate::par::for_each_chunk(crate::par::Data::secret::<Lv>(), ones, 1, |k, out| {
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
struct VerifierPasses<'a, Lv: Level, S: Statement> {
    statement: &'a S,
    prepared: &'a S::Prepared<Lv>,
    keys: &'a [Lv::Field],
    delta: Lv::Field,
    degree: usize,
    key: &'a ZkHashKey<Lv::Field>,
}

impl<Lv: Level, S: Statement> WithProducts<Lv::Field> for VerifierPasses<'_, Lv, S> {
    type Output = Lv::Field;
    fn run<P: Products<Lv::Field>>(self, p: P) -> Lv::Field {
        let d = self.degree as u32;
        match VerifierPass::<Lv::Field, P>::new(self.keys, self.delta, d, self.key.start(), p) {
            Some(mut eval) => {
                p.run_kernel(
                    Constraints::<Lv, S> {
                        statement: self.statement,
                        prepared: self.prepared,
                    },
                    &mut eval,
                );
                eval.hash()
            }
            None => {
                let mut eval =
                    VerifierEval::<Lv::Field>::new(self.keys, self.delta, d, self.key.start());
                self.statement
                    .constraints::<Lv, _>(self.prepared, &mut eval);
                eval.hash()
            }
        }
    }
}

/// The coefficients $`A_0, \dots, A_{n-1}`$ of the polynomial of degree at most $`n - 1`$ through
/// the $`n`$ points $`(x_j, z_j) = (j + 1, z_j)`$, $`j = 0, \dots, n - 1`$, the prover's points
/// (Lagrange interpolation).
pub(crate) fn interpolate<F: Field>(z: &[F]) -> Vec<F> {
    let n = z.len();
    // the points x_m = m + 1
    let x = |m: usize| F::from_u64(m as u64 + 1);
    let mut coeffs = vec![F::ZERO; n];
    // the numerator of each basis polynomial, built in place in one buffer: public, as it depends
    // on the points only, and wiped after
    let mut basis = Vec::with_capacity(n);
    for (j, &zj) in z.iter().enumerate() {
        // the numerator Π_{m ≠ j} (X − x_m) as coefficients, and the denominator
        basis.clear();
        basis.push(F::ONE);
        let mut denom = F::ONE;
        for m in (0..n).filter(|&m| m != j) {
            // times X + x_m: coefficient k becomes b_{k−1} + b_k x_m, from the top down
            basis.push(F::ZERO);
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
/// `ctx`, with the VOLE parameters of `profile`, at its level. `rng` gives 32 bytes of fresh
/// randomness $`\rho`$ in one request, before anything else: a [`CryptoRng`] of `rand_core` 0.10
/// (re-exported as `voleith::rand_core`), such as `rand::rng()`, or the operating system's
/// generator in `rand_core::UnwrapErr`. The same 32 bytes give the same proof.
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
    let proof =
        prove_inner::<L, S, R, ProverPassesRun>(profile, statement, witness, ctx, rng, true);
    wipe_stack_of::<L>();
    proof
}

/// How [`prove`] runs the passes of the constraints: as tasks with the feature `parallel`.
#[cfg(feature = "parallel")]
type ProverPassesRun = AsTasks;
/// How [`prove`] runs the passes of the constraints: in order on the calling thread.
#[cfg(not(feature = "parallel"))]
type ProverPassesRun = InOrder;

/// The bytes of stack that [`prove`] overwrites after a proof at $`\lambda = 128`$: the round keys
/// that the AES kernels of the tree and of the leaves made as they went, and the other copies of
/// secrets that the prover's frames held (`side_channel_toolkit::wipe::wipe_stack`). A proof of the
/// statements of the tests used at most 14,664 bytes on x86-64 Linux (an AMD EPYC, Rust 1.100.0)
/// and 10,416 on AArch64 macOS (an Apple M4, Rust 1.100.1), measured on 2026-12-14 by
/// `examples/stack_depth.rs`, which in CI also checks that each depth stays below four fifths of
/// its wipe and that no byte with data is left in the wiped area after a proof: at least 1.67 times
/// less. It was 16 KiB until then, but the frames of a proof at 128 grew with the changes of
/// 2026-12-13, by 2,992 bytes on the EPYC (0.3.3: 11,672) and 2,200 on the M4 (8,216), which left
/// 16 KiB 1.11 times as large. The code of a statement's constraints runs inside the proof and
/// counts toward it. A larger wipe only costs stack, which a thread that proves then needs, and
/// time in each task of the feature `parallel`. With that feature the proof runs as a task on a
/// thread of the pool, and each task, a proof or a part of one, overwrites as many bytes after it
/// (`par`): the calling thread then uses at most 3,960 bytes (an Apple M4, 0.3.0).
pub(crate) const PROVER_STACK_WIPE: usize = 24 * 1024;

/// [`PROVER_STACK_WIPE`] at $`\lambda = 192`$ and $`256`$, whose elements and AES states are wider:
/// a proof of the statements of the tests used at most 15,272 and 17,352 bytes on x86-64 Linux and
/// 14,952 and 17,784 on AArch64 macOS, measured as above: at least 1.84 times less.
pub(crate) const WIDE_STACK_WIPE: usize = 32 * 1024;

/// The stack wipe after a proof at the level `L`.
#[inline(always)]
pub(crate) fn wipe_stack_of<L: Level>() {
    if L::LAMBDA == 128 {
        side_channel_toolkit::wipe::wipe_stack_after::<PROVER_STACK_WIPE>();
    } else {
        side_channel_toolkit::wipe::wipe_stack_after::<WIDE_STACK_WIPE>();
    }
}

/// [`prove`] without the checks of the witness: a cheating prover, for the tests that a proof of
/// a false statement is rejected. Never use it otherwise.
#[doc(hidden)]
pub fn prove_unchecked<L: Level, S: Statement, R: CryptoRng + ?Sized>(
    profile: &Profile<L>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let proof =
        prove_inner::<L, S, R, ProverPassesRun>(profile, statement, witness, ctx, rng, false);
    wipe_stack_of::<L>();
    proof
}

#[inline(never)]
fn prove_inner<L: Level, S: Statement, R: CryptoRng + ?Sized, T: Passes<L, S>>(
    profile: &Profile<L>,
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
    par::whole(par::Data::secret::<L>(), || {
        prove_body::<L, S, T>(profile, statement, witness, ctx, &shape, &rho, check)
    })
}

/// The proof of [`prove_inner`] once its checks have passed and `rho` is drawn.
#[inline(never)]
fn prove_body<L: Level, S: Statement, T: Passes<L, S>>(
    profile: &Profile<L>,
    statement: &S,
    witness: &[u8],
    ctx: &[u8],
    shape: &Shape<L>,
    rho: &Secret<[u8; 32]>,
    check: bool,
) -> Result<Vec<u8>, Error> {
    // the whole proof runs on the witness: with DIT set where the processor has it
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let (ell, d) = (shape.witness_bits, shape.degree);
    let lb = L::LAMBDA / 8;
    let hb = vole_hash_bytes::<L>();
    let mut trace = Trace::new("prove");
    let lhat = shape.lhat_bytes();
    let n_columns = ell + (d - 1) * L::LAMBDA;
    let mut proof = vec![0u8; shape.proof_bytes()];

    // 1. µ, the root seed and the IV, and 2. the VOLE commitment, as a task beside the plain
    // evaluation, which refuses a witness that violates a constraint. It also finds whether the
    // statement runs kernels, which chooses the evaluator of the prover's passes (without the
    // check, the one that serves every statement). Without the feature `parallel`, the check comes
    // first, and a witness that violates a constraint commits nothing.
    let mut committed = None;
    let mut commit = || {
        let mu = hash_mu(shape, statement, ctx);
        let mut h3 = XofHasher::<L::Xof>::new(Oracle::H3);
        h3.update(witness);
        h3.update(mu.as_bytes());
        h3.update(rho.as_ref());
        // the root seed r, λ bits, then iv_pre, 128 bits
        let mut seeds = h3.finish();
        let mut r = Wiped(L::Seed::ZERO);
        seeds.read(r.0.as_bytes_mut());
        let mut iv_pre = [0u8; 16];
        seeds.read(&mut iv_pre);
        let iv = {
            let mut h4 = XofHasher::<L::Xof>::new(Oracle::H4);
            h4.update(&iv_pre);
            h4.update(mu.as_bytes());
            h4.finish_array::<16>()
        };
        committed = Some((mu, iv_pre, vole::commit(profile, &r.0, &iv, lhat)));
    };
    let plain = || {
        if !check {
            return Ok(true);
        }
        let prepared = statement.prepare(&Challenge::<L>::of(L::ChallengeBytes::ZERO));
        match plain_check_and_kernels::<L, S>(statement, &prepared, witness) {
            (Some(index), _) => Err(Error::WitnessDoesNotSatisfy(index)),
            (None, ran) => Ok(ran),
        }
    };
    let kernels = if par::PARALLEL {
        par::beside(par::Data::secret::<L>(), commit, plain)
    } else {
        plain().inspect(|_| commit())
    }?;
    let (mu, iv_pre, vc) = committed.expect("the commitment");
    trace.phase("witness check, µ, seeds, VOLE commitment (tree, leaves, expansion)");
    let n_c = (profile.tau() - 1) * lhat;
    proof[..n_c].copy_from_slice(&vc.c);

    // 3. chall1, the VOLE check, the masked witness, chall2 and the statement's preparation, with
    // the transposition beside them, as a task, or after them in V's own buffer with the feature
    // low-memory where that needs less memory (`vole::in_place`)
    // the secret values from here on (the tags, the masks, the unmasked coefficients) are wiped on
    // drop
    // in a buffer that the process keeps, wiped when it goes back
    let check = || {
        let mut chall1 = [0u8; MAX_CHALL1_BYTES];
        let chall1 = &mut chall1[..chall1_bytes::<L>()];
        let mut h = XofHasher::<L::Xof>::new(Oracle::H2_1);
        h.update(mu.as_bytes());
        h.update(vc.com.as_bytes());
        h.update(&vc.c);
        h.update(&iv_pre);
        h.finish().read(chall1);
        // a Fiat–Shamir challenge, public, although it hashes commitments to secrets
        // (`ctgrind`)
        side_channel_toolkit::ctgrind::public(chall1);
        let mut d_masked = Secret::new(vec![0u8; ell / 8]);
        for ((m, w), u) in d_masked.iter_mut().zip(witness).zip(vc.u.iter()) {
            *m = w ^ u;
        }
        let (u_tilde, chall2) = prover_chall2::<L>(chall1, &vc.v, &vc.u, &d_masked);
        let prepared = statement.prepare(&Challenge::<L>::of(chall2));
        (u_tilde, d_masked, chall2, prepared)
    };
    let ((u_tilde, d_masked, chall2, prepared), columns) = match () {
        // V becomes its columns in its own buffer where that needs less memory
        // (`vole::in_place`): the hashes of the rows first, then nothing reads V but its
        // transposition
        #[cfg(feature = "low-memory")]
        () if vole::in_place::<L::Field>(lhat, L::LAMBDA, n_columns) => {
            let out = check();
            (out, L::transpose_in_place(true, vc.v, n_columns))
        }
        () => {
            let mut columns = None;
            let out = par::beside(
                par::Data::secret::<L>(),
                || columns = Some(L::transpose(true, &vc.v, 0, n_columns)),
                check,
            );
            (out, columns.expect("the columns"))
        }
    };
    trace.phase("VOLE check, chall2, prepare, transpose");

    // 4. QuickSilver: the constraints at the points 1, …, d, interpolated, then masked
    let u_cols = SecretVec::from_vec(
        (0..d - 1)
            .map(|k| {
                let start = (ell + k * L::LAMBDA) / 8;
                <L::Field as Field>::from_le_slice(&vc.u[start..start + lb])
            })
            .collect(),
    );
    let v_masks = SecretVec::from_vec(mask_elements::<L>(&columns, ell, d));
    let key = ZkHashKey::<L::Field>::new(chall2.as_bytes());
    // The combined polynomial has degree at most d − 1: its X^d coefficient is the combination
    // of the constraints' values, which the plain check found zero one by one (a cheating
    // prover that skips the check sends a polynomial that the verifier's check at Δ refuses).
    // So d points suffice, the points 1, …, d (none zero, `cs::ProverPass`): four per pass, the
    // remainder one per pass.
    let z = T::run(ProverPasses::<L, S> {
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
    let a = SecretVec::from_vec(interpolate(&z));
    let mut a_tilde = vec![<L::Field as Field>::ZERO; d];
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
    let off_d = off_u + hb;
    let off_a = off_d + ell / 8;
    let off_coms = off_a + (d - 1) * lb;
    let off_nodes = off_coms + profile.tau() * 3 * lb;
    let off_chall3 = off_nodes + profile.t_open() * lb;
    let off_iv = off_chall3 + lb;
    let off_ctr = off_iv + 16;
    proof[off_u..off_d].copy_from_slice(&u_tilde[..hb]);
    proof[off_d..off_a].copy_from_slice(&d_masked);
    for (k, at) in a_tilde[1..].iter().enumerate() {
        at.write_le(&mut proof[off_a + lb * k..off_a + lb * (k + 1)]);
    }
    proof[off_iv..off_ctr].copy_from_slice(&iv_pre);

    // 5. chall3 by grinding, and the opening: H2^3(chall2, ã, ctr) for the counters from 0 up,
    // several hashed at once and tried in order, until the last w_grind bits are zero and the
    // opening keeps within T_open nodes
    trace.phase("interpolation, masks");
    let mut a_bytes = vec![0u8; d * lb];
    for (at, out) in a_tilde.iter().zip(a_bytes.chunks_exact_mut(lb)) {
        at.write_le(out);
    }
    // public buffers, reused across the counters and wiped after, as every buffer of a proof
    let mut i_delta = Vec::with_capacity(profile.tau());
    let found = L::grind(
        &[chall2.as_bytes(), &a_bytes],
        Oracle::H2_3 as u8,
        |ctr, h| {
            let mut chall3 = [0u8; MAX_LAMBDA_BYTES];
            chall3[..lb].copy_from_slice(h);
            // a Fiat–Shamir challenge, public (`ctgrind`)
            side_channel_toolkit::ctgrind::public(&mut chall3);
            if !profile.challenge_is_ground(&chall3[..lb]) {
                return None;
            }
            profile.decode_challenge_into(&chall3[..lb], &mut i_delta);
            if !bavc::opening_fits(profile, &i_delta) {
                return None;
            }
            let opening = bavc::open(profile, &vc.decom, &i_delta).expect("the opening fits");
            Some((ctr, chall3, opening))
        },
    );
    crate::wipe_public(&mut a_tilde);
    crate::wipe_public(&mut a_bytes);
    crate::wipe_public(&mut i_delta);
    let Some((ctr, chall3, mut opening)) = found else {
        return Err(Error::GrindingFailed);
    };
    for (i, com) in opening.coms.iter().enumerate() {
        proof[off_coms + 3 * lb * i..off_coms + 3 * lb * (i + 1)].copy_from_slice(com.as_bytes());
    }
    for (i, node) in opening.nodes.iter().enumerate() {
        proof[off_nodes + lb * i..off_nodes + lb * (i + 1)].copy_from_slice(node.as_bytes());
    }
    crate::wipe_public(&mut opening.coms);
    crate::wipe_public(&mut opening.nodes);
    proof[off_chall3..off_iv].copy_from_slice(&chall3[..lb]);
    proof[off_ctr..].copy_from_slice(&ctr.to_le_bytes());
    trace.phase("grinding, opening");
    trace.done();
    Ok(proof)
}

/// The rows that a task of the VOLE check hashes with the feature `parallel` (`par`), some 13 µs on
/// an AMD EPYC (Zen 3) with rows of 4,674 bytes.
const ROWS_PER_TASK: usize = 16;

/// `VOLEHash(chall1, ·)` of the $`\lambda`$ rows of `rows` and, after them, of `u` if given, into
/// `out`, one output of [`vole_hash_bytes`] after the other, in tasks of [`ROWS_PER_TASK`].
fn vole_hashes<L: Level>(
    kind: par::Data,
    chall1: &[u8],
    rows: &vole::Rows<L::Field>,
    u: Option<&[u8]>,
    out: &mut [u8],
) {
    let hb = vole_hash_bytes::<L>();
    let hasher = L::VoleHasher::new(chall1);
    par::for_each_chunk(kind, out, ROWS_PER_TASK * hb, |t, hashes| {
        for (k, h) in hashes.chunks_exact_mut(hb).enumerate() {
            let b = ROWS_PER_TASK * t + k;
            hasher.hash_into(
                match u {
                    Some(u) if b == L::LAMBDA => u,
                    _ => rows.row(b),
                },
                h,
            );
        }
    });
}

/// The prover's `ũ = VOLEHash(chall1, u)` (in the first bytes of an array as long as the largest
/// level's) and `chall2 = H2^2(chall1 ‖ ũ ‖ VOLEHash(chall1, V_b)_b ‖ d)`. Not inlined, so that
/// its frame lies beside those of the passes rather than above them.
#[inline(never)]
fn prover_chall2<L: Level>(
    chall1: &[u8],
    v: &vole::Rows<L::Field>,
    u: &[u8],
    d: &[u8],
) -> ([u8; MAX_LAMBDA_BYTES + B_BITS / 8], L::ChallengeBytes) {
    let hb = vole_hash_bytes::<L>();
    // the hashes of the rows of V, then ũ: secret, in a buffer that the process keeps, wiped when
    // it goes back
    let mut hashes = Buf::<u8>::zeroed((L::LAMBDA + 1) * hb, true);
    vole_hashes::<L>(par::Data::secret::<L>(), chall1, v, Some(u), &mut hashes);
    let mut u_tilde = [0u8; MAX_LAMBDA_BYTES + B_BITS / 8];
    u_tilde[..hb].copy_from_slice(&hashes[L::LAMBDA * hb..]);
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_2);
    h.update(chall1);
    h.update(&u_tilde[..hb]);
    // the rows' hashes one after the other, as absorbed row by row
    h.update(&hashes[..L::LAMBDA * hb]);
    h.update(d);
    let mut chall2 = L::ChallengeBytes::ZERO;
    h.finish().read(chall2.as_bytes_mut());
    // a Fiat–Shamir challenge, public (`ctgrind`)
    side_channel_toolkit::ctgrind::public(chall2.as_bytes_mut());
    (u_tilde, chall2)
}

/// The verifier's `chall2`, from the rows of $`Q`$:
/// $`\mathrm{VOLEHash}(Q_b) \oplus \Delta_b \tilde u`$ for $`V_b`$, with the bits $`\Delta_b`$
/// of `chall3`. Not inlined, as [`prover_chall2`].
#[inline(never)]
fn verifier_chall2<L: Level>(
    chall1: &[u8],
    q: &vole::Rows<L::Field>,
    u_tilde: &[u8],
    chall3: &[u8],
    d: &[u8],
) -> L::ChallengeBytes {
    let hb = vole_hash_bytes::<L>();
    // public, in a buffer that the process keeps
    let mut hashes = Buf::<u8>::zeroed(L::LAMBDA * hb, false);
    vole_hashes::<L>(par::Data::Public, chall1, q, None, &mut hashes);
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_2);
    h.update(chall1);
    h.update(u_tilde);
    for (b, q_tilde) in hashes.chunks_exact_mut(hb).enumerate() {
        if (chall3[b / 8] >> (b % 8)) & 1 == 1 {
            for (x, u) in q_tilde.iter_mut().zip(u_tilde) {
                *x ^= u;
            }
        }
        h.update(q_tilde);
    }
    h.update(d);
    let mut chall2 = L::ChallengeBytes::ZERO;
    h.finish().read(chall2.as_bytes_mut());
    chall2
}

/// Verifies `proof` for `statement` under the context `ctx` and `profile`, at its level. With the
/// feature `parallel`, the VOLE reconstruction, the VOLE check and the transposition run as tasks,
/// as in [`prove`], and the verification as one task of the pool, so that each of its parts
/// enters the pool from a thread of the pool (`par::whole`).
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
    par::whole(par::Data::Public, || {
        verify_body(profile, statement, ctx, proof)
    })
}

/// The verification of [`verify`].
#[inline(never)]
fn verify_body<L: Level, S: Statement>(
    profile: &Profile<L>,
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
    let lb = L::LAMBDA / 8;
    let lhat = shape.lhat_bytes();
    let parts = Parts::split(&shape, proof);
    let mut trace = Trace::new("verify");
    let chall3 = parts.chall3;
    if !profile.challenge_is_ground(chall3) {
        return Err(Error::ChallengeNotGround);
    }
    let mu = hash_mu(&shape, statement, ctx);
    let iv = {
        let mut h4 = XofHasher::<L::Xof>::new(Oracle::H4);
        h4.update(parts.iv_pre);
        h4.update(mu.as_bytes());
        h4.finish_array::<16>()
    };
    let i_delta = profile.decode_challenge(chall3);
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
    let n_columns = ell + (d - 1) * L::LAMBDA;
    let (com, q) = vole::reconstruct(profile, &i_delta, &coms, &nodes, parts.c, &iv, lhat)
        .ok_or(Error::MalformedOpening)?;
    trace.phase("VOLE reconstruction (tree, leaves, expansion)");

    // chall1, the VOLE check, chall2 and the statement's preparation, with the transposition
    // beside them, as a task: Δ added to the columns of the bits of the masked witness that are
    // one
    let delta = <L::Field as Field>::from_le_slice(chall3);
    let add_delta = |mut c: Buf<L::Field>| {
        for (i, col) in c.iter_mut().enumerate().take(ell) {
            if (parts.d[i / 8] >> (i % 8)) & 1 == 1 {
                *col += delta;
            }
        }
        c
    };
    let check = || {
        let mut chall1 = [0u8; MAX_CHALL1_BYTES];
        let chall1 = &mut chall1[..chall1_bytes::<L>()];
        let mut h = XofHasher::<L::Xof>::new(Oracle::H2_1);
        h.update(mu.as_bytes());
        h.update(com.as_bytes());
        h.update(parts.c);
        h.update(parts.iv_pre);
        h.finish().read(chall1);
        let chall2 = verifier_chall2::<L>(chall1, &q, parts.u_tilde, chall3, parts.d);
        let prepared = statement.prepare(&Challenge::<L>::of(chall2));
        (chall2, prepared)
    };
    let ((chall2, prepared), columns) = match () {
        // Q becomes its columns in its own buffer where that needs less memory, after the hashes
        // of its rows, as the prover's V
        #[cfg(feature = "low-memory")]
        () if vole::in_place::<L::Field>(lhat, L::LAMBDA, n_columns) => {
            let out = check();
            (out, add_delta(L::transpose_in_place(false, q, n_columns)))
        }
        () => {
            let mut columns = None;
            let out = par::beside(
                par::Data::Public,
                || columns = Some(add_delta(L::transpose(false, &q, 0, n_columns))),
                check,
            );
            (out, columns.expect("the columns"))
        }
    };
    let q_masks = mask_elements::<L>(&columns, ell, d);
    let key = ZkHashKey::<L::Field>::new(chall2.as_bytes());
    trace.phase("VOLE check, chall2, prepare, transpose");
    let mut a0 = <L::Field as Field>::with_products(VerifierPasses::<L, S> {
        statement,
        prepared: &prepared,
        keys: &columns[..ell],
        delta,
        degree: d,
        key: &key,
    });
    trace.phase("constraints at Δ");
    let mut power = <L::Field as Field>::ONE;
    for q_k in &q_masks {
        a0 += *q_k * power;
        power *= delta;
    }
    let mut power = delta;
    for chunk in parts.a_tilde.chunks_exact(lb) {
        a0 += <L::Field as Field>::from_le_slice(chunk) * power;
        power *= delta;
    }
    let mut a0_bytes = [0u8; MAX_LAMBDA_BYTES];
    a0.write_le(&mut a0_bytes);
    let mut h = XofHasher::<L::Xof>::new(Oracle::H2_3);
    h.update(chall2.as_bytes());
    h.update(&a0_bytes[..lb]);
    h.update(parts.a_tilde);
    h.update(parts.ctr);
    let mut expected = [0u8; MAX_LAMBDA_BYTES];
    h.finish().read(&mut expected[..lb]);
    trace.done();
    if expected[..lb] == *chall3 {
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
