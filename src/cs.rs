//! Constraint systems over committed bits, and their evaluation by the prover and the verifier.
//!
//! # The QuickSilver check, by evaluation
//!
//! A committed bit $`w_i`$ is a VOLE correlation $`q_i = v_i + w_i \Delta`$: to the prover the
//! polynomial $`p_i(X) = w_i X + v_i`$, to the verifier its value at $`X = \Delta`$. A constraint
//! of degree $`e`$ is a polynomial $`f`$ in the bits, written so that every term is *homogeneous*
//! in $`X`$: a term of degree $`e' < e`$ is multiplied by $`X^{e - e'}`$ (constants have degree
//! 0). Then $`C(X) = f(p(X), X)`$ has degree $`e`$ and leading coefficient $`f(w)`$, which is
//! zero for a true constraint. Lifting every constraint to the degree $`d`$ of the statement and
//! combining them with `ZKHash` gives one polynomial $`\sum_k A_k X^k`$ with $`A_d = 0`$. The
//! prover sends its other coefficients masked, and the verifier, who can evaluate it at
//! $`\Delta`$ only, checks them there (`crate::proof`).
//!
//! A statement writes its constraints ONCE, generically over an [`Eval`], with values of type
//! [`Val`]: an evaluation of a homogeneous polynomial together with its degree, so that
//! [`Eval::add`] lifts the lower degree. Three evaluators run the same code:
//!
//! * the verifier at $`X = \Delta`$ with $`q_i`$ ([`VerifierEval`]),
//! * the prover at the $`d`$ points $`x_j = j`$, $`j < d`$, with $`v_i + w_i x_j`$
//!   ([`ProverEval`], four points per pass), followed by interpolation of the polynomial of
//!   degree at most $`d - 1`$ (its $`X^d`$ coefficient is zero for a satisfying witness):
//!   evaluating is cheaper than multiplying polynomials above degree 4, and both sides share the
//!   code of the constraints,
//! * and a plain check at $`X = 1`$ with $`w_i`$, which gives every constraint's leading
//!   coefficient $`f(w)`$ ([`CheckEval`]): the prover refuses a witness that does not satisfy the
//!   statement.
//!
//! Embedded $`\mathrm{GF}(2^8)`$ values (the field of UOV) are linear in their bits, so they are
//! [`Val`]s of degree 1 ([`Eval::byte`]).

use side_channel_toolkit::{ct::Mask, wipe::Secret};

use crate::{
    field::{Gf128, Products},
    uhash::{ZK_HASH_SEED_BYTES, ZkHasher},
};

/// A field element per evaluation point.
pub trait Lanes: Copy + Default + Send + Sync + 'static {
    /// The number of points.
    const N: usize;
    /// The same element at every point.
    fn splat(x: Gf128) -> Self;
    /// Lane-wise sum.
    fn add(self, rhs: Self) -> Self;
    /// Lane-wise product.
    fn mul(self, rhs: Self) -> Self;
    /// Every lane times `c`.
    fn scale(self, c: Gf128) -> Self;
    /// Lane `i`.
    fn get(&self, i: usize) -> Gf128;
    /// Every lane ANDed with `mask` (all ones or zero), so that a value can be kept or dropped
    /// without a branch.
    fn masked(self, mask: u128) -> Self;
}

impl Lanes for Gf128 {
    const N: usize = 1;
    #[inline(always)]
    fn splat(x: Gf128) -> Self {
        x
    }
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        self + rhs
    }
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        self * rhs
    }
    #[inline(always)]
    fn scale(self, c: Gf128) -> Self {
        self * c
    }
    #[inline(always)]
    fn get(&self, _i: usize) -> Gf128 {
        *self
    }
    #[inline(always)]
    fn masked(self, mask: u128) -> Self {
        Gf128(self.0 & mask)
    }
}

/// Four evaluation points: four independent multiplications per operation, in one call where
/// the instructions are detected at run time (`field::mul4`), which the processor overlaps.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct L4(pub [Gf128; 4]);

impl Lanes for L4 {
    const N: usize = 4;
    #[inline(always)]
    fn splat(x: Gf128) -> Self {
        Self([x; 4])
    }
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(crate::field::mul4(&self.0, &rhs.0))
    }
    #[inline(always)]
    fn scale(self, c: Gf128) -> Self {
        Self(crate::field::mul4(&self.0, &[c; 4]))
    }
    #[inline(always)]
    fn get(&self, i: usize) -> Gf128 {
        self.0[i]
    }
    #[inline(always)]
    fn masked(self, mask: u128) -> Self {
        Self(core::array::from_fn(|i| Gf128(self.0[i].0 & mask)))
    }
}

/// A value of a constraint system: the evaluation `v` of a homogeneous polynomial of degree
/// `deg` in the committed bits and $`X`$.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Val<L> {
    v: L,
    deg: u32,
}

impl<L: Lanes> Val<L> {
    /// The degree.
    #[inline(always)]
    pub fn degree(&self) -> u32 {
        self.deg
    }
}

/// $`a + b`$, the lower degree lifted by the power of $`X`$ that matches.
#[inline(always)]
fn add_homogeneous<L: Lanes>(x_pows: &[L], a: Val<L>, b: Val<L>) -> Val<L> {
    if a.deg == b.deg {
        Val {
            v: a.v.add(b.v),
            deg: a.deg,
        }
    } else if a.deg < b.deg {
        Val {
            v: a.v.mul(x_pows[(b.deg - a.deg) as usize]).add(b.v),
            deg: b.deg,
        }
    } else {
        Val {
            v: b.v.mul(x_pows[(a.deg - b.deg) as usize]).add(a.v),
            deg: a.deg,
        }
    }
}

/// The evaluation of a constraint system: what a statement's constraints are written against.
pub trait Eval {
    /// The field elements of the evaluation points.
    type L: Lanes;

    /// Committed bit `i` of the witness (degree 1).
    fn bit(&self, i: usize) -> Val<Self::L>;

    /// The degree of the statement, the most a constraint may have.
    fn degree(&self) -> u32;

    /// The powers $`X^0, \dots, X^d`$ of the evaluation points.
    fn x_powers(&self) -> &[Self::L];

    /// Records the constraint $`a = 0`$ (of degree at most [`Self::degree`]).
    fn constrain_zero(&mut self, a: Val<Self::L>);

    /// An empty vector with room for `n` values, which an evaluator may take from a pool of the
    /// vectors given back to it ([`Eval::give_vals`]). By default, a new vector.
    ///
    /// The prover's values are secret: they are evaluations of the witness. Its evaluators wipe
    /// the vectors given back, [`ProverEval`] when the evaluation ends, from a pool in which it
    /// reuses them, and [`CheckEval`] as each comes back. Give back with [`Eval::give_vals`] every
    /// vector taken here, and every
    /// vector that a gadget returns, such as the output bits of
    /// [`constrain_permutation`](crate::gadgets::keccak::constrain_permutation), once done with it.
    /// A vector dropped instead goes back to the allocator with the values still in it.
    #[inline]
    fn take_vals(&self, n: usize) -> Vec<Val<Self::L>> {
        Vec::with_capacity(n)
    }

    /// Gives a vector of values back ([`Eval::take_vals`]). By default, drops it.
    #[inline]
    fn give_vals(&self, v: Vec<Val<Self::L>>) {
        drop(v);
    }

    /// The public constant `c` (degree 0).
    #[inline(always)]
    fn constant(&self, c: Gf128) -> Val<Self::L> {
        Val {
            v: Self::L::splat(c),
            deg: 0,
        }
    }

    /// The public bit `b` (degree 0).
    #[inline(always)]
    fn constant_bit(&self, b: u8) -> Val<Self::L> {
        self.constant(Gf128::from_bit(b))
    }

    /// $`a + b`$ (homogeneous).
    #[inline(always)]
    fn add(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
        add_homogeneous(self.x_powers(), a, b)
    }

    /// $`a \cdot b`$.
    #[inline(always)]
    fn mul(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
        Val {
            v: a.v.mul(b.v),
            deg: a.deg + b.deg,
        }
    }

    /// $`c \cdot a`$ for a public `c`.
    #[inline(always)]
    fn scale(&self, a: Val<Self::L>, c: Gf128) -> Val<Self::L> {
        Val {
            v: a.v.scale(c),
            deg: a.deg,
        }
    }

    /// $`a + 1`$ for a bit `a` of degree at least 1 (NOT): adds $`X^{\deg(a)}`$, without a
    /// multiplication.
    #[inline(always)]
    fn not(&self, a: Val<Self::L>) -> Val<Self::L> {
        Val {
            v: a.v.add(self.x_powers()[a.deg as usize]),
            deg: a.deg,
        }
    }

    /// Lifts `a` to degree $`\mathit{deg} \ge \deg(a)`$.
    #[inline(always)]
    fn lift(&self, a: Val<Self::L>, deg: u32) -> Val<Self::L> {
        debug_assert!(deg >= a.deg);
        if deg == a.deg {
            a
        } else {
            Val {
                v: a.v.mul(self.x_powers()[(deg - a.deg) as usize]),
                deg,
            }
        }
    }

    /// Runs `k` with this evaluator. The evaluators of `prove` and `verify` run it compiled with
    /// the instructions of their products where these are detected at run time, so that the
    /// products of the gadgets' loops inline. By default, a plain call. Hidden: for voleith's
    /// gadgets, not part of the API.
    #[doc(hidden)]
    #[inline(always)]
    fn run_kernel<K: Kernel<Self>>(&mut self, k: K) -> K::Output
    where
        Self: Sized,
    {
        k.run(self)
    }

    /// The embedded $`\mathrm{GF}(2^8)`$ element of the committed bits
    /// $`\mathit{start}, \dots, \mathit{start} + 7`$, least significant first:
    /// $`\sum_b \beta^b \mathrm{bit}(\mathit{start} + b)`$ (degree 1).
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<Self::L> {
        let mut acc = self.bit(start);
        for b in 1..8 {
            let term = self.scale(self.bit(start + b), crate::field::ALPHA[b - 1]);
            acc = Val {
                v: acc.v.add(term.v),
                deg: 1,
            };
        }
        acc
    }
}

/// Code that [`Eval::run_kernel`] runs: the loops of voleith's gadgets. Its `run` must be
/// `#[inline(always)]`, and so must what it calls, without closures in its loops, for the code to
/// take the instructions of the function that it is inlined into. Hidden: not part of the API.
#[doc(hidden)]
pub trait Kernel<E: Eval> {
    /// What the code gives.
    type Output;
    /// Runs the code with `e`.
    fn run(self, e: &mut E) -> Self::Output;
}

/// `x` where bit `bit` of `byte` is 1, else zero, without a branch or an address that depends on
/// the byte (`ct::Mask` of side-channel-toolkit): the prover's value of a committed bit is its tag
/// plus this ([`ProverEval`]). Public for the assembly checker (`examples/asmcheck_probes.rs`), not
/// part of the API.
#[doc(hidden)]
#[inline(always)]
pub fn x_if_bit<L: Lanes>(x: L, byte: u8, bit: usize) -> L {
    x.masked(Mask::lsb(byte >> bit).select(u128::MAX, 0))
}

/// One more constraint of the value `value` for the plain check ([`CheckEval`]): whether some
/// constraint so far is not zero, and how many came before the first that is not, without a branch
/// on the values. Public for the assembly checker (`examples/asmcheck_probes.rs`), not part of the
/// API.
#[doc(hidden)]
#[inline(always)]
pub fn fold_failure(failed: Mask, leading: usize, value: u128) -> (Mask, usize) {
    let failed = failed | Mask::nonzero(value);
    (failed, leading + (!failed).select(1usize, 0))
}

/// A statement: a constraint system over a committed witness of `witness_bits` bits, with
/// constraints of degree at most `degree`.
pub trait Statement {
    /// What the constraints need from the challenge `chall2` (for instance random coefficients
    /// that combine many constraints into one), computed once per proof or verification.
    type Prepared;

    /// The number of committed bits, a multiple of 8.
    fn witness_bits(&self) -> usize;

    /// The degree $`d \ge 2`$ of the constraints.
    fn degree(&self) -> usize;

    /// The encoding of the relation and its public inputs, hashed into $`\mu`$, so that a proof
    /// is bound to its statement. It must determine the constraints.
    fn write_public(&self, out: &mut Vec<u8>);

    /// What the constraints need from `chall2`, which the prover receives after it has committed
    /// to the witness.
    fn prepare(&self, chall2: &[u8; ZK_HASH_SEED_BYTES]) -> Self::Prepared;

    /// Emits the constraints. The vectors of values that it takes from `e` or receives from the
    /// gadgets go back to `e` ([`Eval::take_vals`]), so that the prover wipes them.
    fn constraints<E: Eval>(&self, prepared: &Self::Prepared, e: &mut E);
}

/// `n` uniform field elements derived from `chall2` under `label`: SHAKE128 of a domain string,
/// the label, `chall2` and the separator byte `0x20`, which no oracle of FAEST uses.
pub fn challenge_coefficients(
    chall2: &[u8; ZK_HASH_SEED_BYTES],
    label: &[u8],
    n: usize,
) -> Vec<Gf128> {
    use shake::{
        Shake128,
        digest::{ExtendableOutput, Update, XofReader},
    };
    let mut h = Shake128::default();
    h.update(b"voleith/challenge-coefficients");
    h.update(&(label.len() as u64).to_le_bytes());
    h.update(label);
    h.update(chall2);
    h.update(&[0x20]);
    let mut reader = h.finalize_xof();
    (0..n)
        .map(|_| {
            let mut b = [0u8; 16];
            reader.read(&mut b);
            Gf128::from_le_bytes(b)
        })
        .collect()
}

/// The powers $`x^0, \dots, x^d`$.
fn powers<L: Lanes>(x: L, d: u32) -> Vec<L> {
    let mut p = Vec::with_capacity(d as usize + 1);
    p.push(L::splat(Gf128::ONE));
    for k in 1..=d as usize {
        let next = p[k - 1].mul(x);
        p.push(next);
    }
    p
}

/// The verifier's evaluation: $`X = \Delta`$, bit `i` is $`q_i`$ (with the witness correction
/// applied).
pub struct VerifierEval<'a> {
    q: &'a [Gf128],
    degree: u32,
    x_pows: Vec<Gf128>,
    hasher: ZkHasher,
}

impl<'a> VerifierEval<'a> {
    /// The evaluation at `delta` of the keys `q`.
    pub fn new(q: &'a [Gf128], delta: Gf128, degree: u32, hasher: ZkHasher) -> Self {
        Self {
            q,
            degree,
            x_pows: powers(delta, degree),
            hasher,
        }
    }

    /// The hash of the constraints so far (its linear part).
    pub fn hash(&self) -> Gf128 {
        self.hasher.linear()
    }
}

impl Eval for VerifierEval<'_> {
    type L = Gf128;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<Gf128> {
        Val {
            v: self.q[i],
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[Gf128] {
        &self.x_pows
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<Gf128>) {
        debug_assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        let lifted = self.lift(a, self.degree);
        self.hasher.update(lifted.v);
    }
}

/// The vectors that a [`Pool`] keeps. The gadgets hold at most eight at a time.
const POOL_SLOTS: usize = 16;

/// The vectors of values that the prover's evaluator hands out and takes back
/// ([`Eval::take_vals`]): evaluations of the witness, reused while the evaluation runs and wiped,
/// spare capacity included, when it ends (with the feature `zeroize`). The slots are part of the
/// evaluator, not a list on the heap, so that nothing the pool allocates goes back to the
/// allocator with data in it. A vector given back to a full pool is wiped at once.
struct Pool<L: Lanes>(core::cell::RefCell<[Option<Vec<Val<L>>>; POOL_SLOTS]>);

impl<L: Lanes> Pool<L> {
    fn new() -> Self {
        Self(core::cell::RefCell::new(core::array::from_fn(|_| None)))
    }

    /// The smallest vector of the pool that holds `n` values, else a new one.
    fn take(&self, n: usize) -> Vec<Val<L>> {
        let mut slots = self.0.borrow_mut();
        let best = slots
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                let capacity = slot.as_ref()?.capacity();
                (capacity >= n).then_some((i, capacity))
            })
            .min_by_key(|&(_, capacity)| capacity)
            .map(|(i, _)| i);
        match best {
            Some(i) => slots[i].take().expect("a vector"),
            None => Vec::with_capacity(n),
        }
    }

    fn give(&self, mut v: Vec<Val<L>>) {
        v.clear();
        match self.0.borrow_mut().iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(v),
            None => {
                if cfg!(feature = "zeroize") {
                    side_channel_toolkit::wipe::wipe_vec(&mut v);
                }
            }
        }
    }
}

impl<L: Lanes> Drop for Pool<L> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            for v in self.0.get_mut().iter_mut().flatten() {
                side_channel_toolkit::wipe::wipe_vec(v);
            }
        }
    }
}

/// The prover's evaluation at the points of `x` (one per lane): bit `i` is $`v_i + w_i x`$.
pub struct ProverEval<'a, L: Lanes> {
    v: &'a [Gf128],
    w: &'a [u8],
    x: L,
    degree: u32,
    x_pows: Vec<L>,
    hashers: Vec<ZkHasher>,
    /// The vectors of values given back, reused and wiped on drop ([`Eval::take_vals`]).
    pool: Pool<L>,
}

impl<'a, L: Lanes> ProverEval<'a, L> {
    /// The evaluation at `x` of the tags `v` of the witness `w` (bits, least significant first).
    pub fn new(v: &'a [Gf128], w: &'a [u8], x: L, degree: u32, hasher: ZkHasher) -> Self {
        Self {
            v,
            w,
            x,
            degree,
            x_pows: powers(x, degree),
            hashers: vec![hasher; L::N],
            pool: Pool::new(),
        }
    }

    /// The hashes of the constraints at each point (their linear parts): evaluations of the
    /// constraints on the witness, in a buffer wiped on drop.
    pub fn hashes(&self) -> Secret<Vec<Gf128>> {
        Secret::new(self.hashers.iter().map(ZkHasher::linear).collect())
    }
}

impl<L: Lanes> Drop for ProverEval<'_, L> {
    /// Wipes the hashers, which have absorbed evaluations of the constraints on the witness, with
    /// the powers of the points beside them, so that nothing that the evaluation allocated goes
    /// back to the allocator with data in it. The pool wipes itself.
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut self.hashers);
            side_channel_toolkit::wipe::wipe_vec(&mut self.x_pows);
        }
    }
}

impl<L: Lanes> Eval for ProverEval<'_, L> {
    type L = L;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<L> {
        // v_i + w_i·X, without a branch on the witness bit
        Val {
            v: L::splat(self.v[i]).add(x_if_bit(self.x, self.w[i / 8], i % 8)),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[L] {
        &self.x_pows
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<L>) {
        debug_assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        let lifted = self.lift(a, self.degree);
        for (lane, h) in self.hashers.iter_mut().enumerate() {
            h.update(lifted.v.get(lane));
        }
    }

    /// The smallest vector of the pool that holds `n` values, else a new one.
    fn take_vals(&self, n: usize) -> Vec<Val<L>> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vec<Val<L>>) {
        self.pool.give(v);
    }
}

/// The plain evaluation on the witness: $`X = 1`$ and bit `i` is $`w_i`$, so that every value is
/// the leading coefficient of its polynomial and a constraint is its value $`f(w)`$. Counts the
/// constraints and finds the first that is not zero without a branch on their values: every
/// constraint is evaluated, whether an earlier one failed or not, so that the time of the check
/// does not depend on where a false witness fails.
///
/// Its values are the witness's bits and what the constraints compute from them: it wipes every
/// vector of values given back to it ([`Eval::take_vals`]). It keeps no pool, which would make it
/// lose `Sync`, so each vector is wiped when it comes back.
pub struct CheckEval<'a> {
    w: &'a [u8],
    degree: u32,
    ones: Vec<Gf128>,
    count: usize,
    /// Whether a constraint is not zero.
    failed: Mask,
    /// The constraints before the first that is not zero.
    leading: usize,
}

impl<'a> CheckEval<'a> {
    /// The plain evaluation of the witness `w`.
    pub fn new(w: &'a [u8], degree: u32) -> Self {
        Self {
            w,
            degree,
            ones: vec![Gf128::ONE; degree as usize + 1],
            count: 0,
            failed: Mask::FALSE,
            leading: 0,
        }
    }

    /// The number of constraints.
    pub fn count(&self) -> usize {
        self.count
    }

    /// The index of the first constraint that the witness violates, if any.
    pub fn first_failure(&self) -> Option<usize> {
        // whether the witness is false is the one public outcome of the check (`declassify` marks
        // it public for `ctgrind` too)
        self.failed.declassify().then_some(self.leading)
    }
}

impl Eval for CheckEval<'_> {
    type L = Gf128;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<Gf128> {
        Val {
            v: Gf128::from_bit((self.w[i / 8] >> (i % 8)) & 1),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[Gf128] {
        &self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<Gf128>) {
        assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        // the constraints before the first failure are those counted while `failed` is false
        (self.failed, self.leading) = fold_failure(self.failed, self.leading, a.v.0);
        self.count += 1;
    }

    /// Wipes the vector, values of the witness, before it goes back to the allocator.
    fn give_vals(&self, mut v: Vec<Val<Gf128>>) {
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut v);
        }
    }

    /// $`a + b`$: at $`X = 1`$ a lift multiplies by one, so none is made.
    #[inline(always)]
    fn add(&self, a: Val<Gf128>, b: Val<Gf128>) -> Val<Gf128> {
        Val {
            v: a.v + b.v,
            deg: a.deg.max(b.deg),
        }
    }

    /// $`a + 1`$.
    #[inline(always)]
    fn not(&self, a: Val<Gf128>) -> Val<Gf128> {
        Val {
            v: a.v + Gf128::ONE,
            deg: a.deg,
        }
    }

    /// `a` as it is, with the degree `deg`.
    #[inline(always)]
    fn lift(&self, a: Val<Gf128>, deg: u32) -> Val<Gf128> {
        debug_assert!(deg >= a.deg);
        Val { v: a.v, deg }
    }
}

impl Drop for CheckEval<'_> {
    /// Wipes where the first violated constraint is, and the constants, so that nothing that the
    /// check allocated goes back to the allocator with data in it.
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(&mut self.leading);
            side_channel_toolkit::wipe::wipe_vec(&mut self.ones);
        }
    }
}

// The evaluators of `prove` and `verify`: those above, with the products of a backend chosen once
// per proof (`field::with_products`), and dehomogenized.
//
// At a point $`x \ne 0`$, a homogeneous polynomial $`C`$ of degree $`e`$ in the committed bits and
// $`X`$ has $`C(p(x), x) = x^e f(p(x)/x)`$, where $`f`$ is $`C`$ at $`X = 1`$. So these evaluators
// hold $`f(y)`$ for $`y_i = p_i(x)/x = w_i + v_i x^{-1}`$ instead of $`C(p(x), x)`$: a sum of
// values of different degrees, a NOT ($`+X^e`$ becomes $`+1`$) and a lift need no power of $`x`$,
// which saves the second product of every bit of Keccak's $`\chi`$. A constraint lifted to the
// degree $`d`$ of the statement is $`x^d`$ times its held value, and `ZKHash` is linear, so the
// hash of the held values is multiplied by $`x^d`$ once, at the end. The prover's points are
// $`1, \dots, d`$, and the verifier's $`\Delta`$ is zero with probability $`2^{-128}`$ only, where
// `VerifierEval` serves.

/// The products of a [`Lanes`] type with the backend `P`, and sums with a constant that make no
/// copies of it in memory: a splat of four lanes on every NOT made LLVM call `memset_pattern16` on
/// macOS, which cost the prover's pass more than the products that dehomogenizing saved.
pub(crate) trait LanesWith: Lanes {
    /// The lanes whose values are `f(0), f(1), …`.
    fn from_lanes(f: impl Fn(usize) -> Gf128) -> Self;
    /// Lane-wise product.
    fn mul_with<P: Products>(self, rhs: Self, p: P) -> Self;
    /// Every lane times `c`.
    fn scale_with<P: Products>(self, c: Gf128, p: P) -> Self;
    /// Every lane plus the field element `c`.
    fn plus(self, c: u128) -> Self;
}

impl LanesWith for Gf128 {
    #[inline(always)]
    fn from_lanes(f: impl Fn(usize) -> Gf128) -> Self {
        f(0)
    }
    #[inline(always)]
    fn mul_with<P: Products>(self, rhs: Self, p: P) -> Self {
        p.mul(self, rhs)
    }
    #[inline(always)]
    fn scale_with<P: Products>(self, c: Gf128, p: P) -> Self {
        p.mul(self, c)
    }
    #[inline(always)]
    fn plus(self, c: u128) -> Self {
        Gf128(self.0 ^ c)
    }
}

impl LanesWith for L4 {
    #[inline(always)]
    fn from_lanes(f: impl Fn(usize) -> Gf128) -> Self {
        Self(core::array::from_fn(f))
    }
    #[inline(always)]
    fn mul_with<P: Products>(self, rhs: Self, p: P) -> Self {
        Self(p.mul4(&self.0, &rhs.0))
    }
    #[inline(always)]
    fn scale_with<P: Products>(self, c: Gf128, p: P) -> Self {
        Self(p.scale4(&self.0, c))
    }
    #[inline(always)]
    fn plus(self, c: u128) -> Self {
        let [a, b, e, f] = self.0;
        Self([
            Gf128(a.0 ^ c),
            Gf128(b.0 ^ c),
            Gf128(e.0 ^ c),
            Gf128(f.0 ^ c),
        ])
    }
}

/// The operations of a dehomogenized evaluation with the products `self.p` (above).
macro_rules! dehomogenized {
    () => {
        #[inline(always)]
        fn add(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
            Val {
                v: a.v.add(b.v),
                deg: a.deg.max(b.deg),
            }
        }

        #[inline(always)]
        fn mul(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
            Val {
                v: a.v.mul_with(b.v, self.p),
                deg: a.deg + b.deg,
            }
        }

        #[inline(always)]
        fn scale(&self, a: Val<Self::L>, c: Gf128) -> Val<Self::L> {
            Val {
                v: a.v.scale_with(c, self.p),
                deg: a.deg,
            }
        }

        #[inline(always)]
        fn not(&self, a: Val<Self::L>) -> Val<Self::L> {
            Val {
                v: a.v.plus(1),
                deg: a.deg,
            }
        }

        #[inline(always)]
        fn lift(&self, a: Val<Self::L>, deg: u32) -> Val<Self::L> {
            debug_assert!(deg >= a.deg);
            Val { v: a.v, deg }
        }

        /// `k` compiled with the instructions of the products `self.p`
        /// ([`Products::run_kernel`]).
        #[inline(always)]
        fn run_kernel<K: Kernel<Self>>(&mut self, k: K) -> K::Output
        where
            Self: Sized,
        {
            let p = self.p;
            p.run_kernel(k, self)
        }
    };
}

/// [`CheckEval`] with the products `p`.
pub(crate) struct CheckPass<'a, P: Products> {
    w: &'a [u8],
    degree: u32,
    ones: Vec<Gf128>,
    count: usize,
    failed: Mask,
    leading: usize,
    p: P,
}

impl<'a, P: Products> CheckPass<'a, P> {
    /// The plain evaluation of the witness `w`.
    pub(crate) fn new(w: &'a [u8], degree: u32, p: P) -> Self {
        Self {
            w,
            degree,
            ones: vec![Gf128::ONE; degree as usize + 1],
            count: 0,
            failed: Mask::FALSE,
            leading: 0,
            p,
        }
    }

    /// The index of the first constraint that the witness violates, if any.
    pub(crate) fn first_failure(&self) -> Option<usize> {
        self.failed.declassify().then_some(self.leading)
    }
}

impl<P: Products> Eval for CheckPass<'_, P> {
    type L = Gf128;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<Gf128> {
        Val {
            v: Gf128::from_bit((self.w[i / 8] >> (i % 8)) & 1),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[Gf128] {
        &self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<Gf128>) {
        assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        (self.failed, self.leading) = fold_failure(self.failed, self.leading, a.v.0);
        self.count += 1;
    }

    fn give_vals(&self, mut v: Vec<Val<Gf128>>) {
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut v);
        }
    }

    dehomogenized!();
}

impl<P: Products> Drop for CheckPass<'_, P> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(&mut self.leading);
            side_channel_toolkit::wipe::wipe_vec(&mut self.ones);
        }
    }
}

/// The prover's evaluation at the points of `x` (one per lane, none of them zero), dehomogenized,
/// with the products `p`: [`ProverEval`] with $`v_i + w_i x`$ divided by $`x`$.
pub(crate) struct ProverPass<'a, L: LanesWith, P: Products> {
    v: &'a [Gf128],
    w: &'a [u8],
    x_inv: L,
    x_d: L,
    degree: u32,
    ones: Vec<L>,
    hashers: Vec<ZkHasher>,
    pool: Pool<L>,
    p: P,
}

impl<'a, L: LanesWith, P: Products> ProverPass<'a, L, P> {
    /// The evaluation at `x` of the tags `v` of the witness `w`.
    ///
    /// # Panics
    /// If a point is zero.
    #[cfg(test)]
    pub(crate) fn new(
        v: &'a [Gf128],
        w: &'a [u8],
        x: L,
        degree: u32,
        hasher: ZkHasher,
        p: P,
    ) -> Self {
        let x_inv = L::from_lanes(|i| x.get(i).inv());
        Self::with_inverses(v, w, x, x_inv, degree, hasher, p)
    }

    /// The evaluation with the inverses `x_inv` of the points given, which `prove` computes for all
    /// of its points with one inversion ([`batch_inverse`]).
    ///
    /// # Panics
    /// If a point is zero, or a lane of `x_inv` is not the inverse of the point.
    pub(crate) fn with_inverses(
        v: &'a [Gf128],
        w: &'a [u8],
        x: L,
        x_inv: L,
        degree: u32,
        hasher: ZkHasher,
        p: P,
    ) -> Self {
        assert!(
            (0..L::N)
                .all(|i| x.get(i) != Gf128::ZERO && p.mul(x.get(i), x_inv.get(i)) == Gf128::ONE),
            "a point of the prover is zero, or an inverse is not its inverse"
        );
        let x_d = L::from_lanes(|i| (0..degree).fold(Gf128::ONE, |acc, _| p.mul(acc, x.get(i))));
        Self {
            v,
            w,
            x_inv,
            x_d,
            degree,
            ones: vec![L::splat(Gf128::ONE); degree as usize + 1],
            hashers: vec![hasher; L::N],
            pool: Pool::new(),
            p,
        }
    }

    /// The hashes of the constraints at each point (their linear parts), the held hashes times
    /// $`x^d`$, in a buffer wiped on drop.
    pub(crate) fn hashes(&self) -> Secret<Vec<Gf128>> {
        Secret::new(
            self.hashers
                .iter()
                .enumerate()
                .map(|(lane, h)| self.p.mul(h.linear_with(self.p), self.x_d.get(lane)))
                .collect(),
        )
    }
}

impl<L: LanesWith, P: Products> Drop for ProverPass<'_, L, P> {
    /// Wipes the hashers, which have absorbed evaluations of the constraints on the witness, with
    /// the constants beside them, so that nothing that the evaluation allocated goes back to the
    /// allocator with data in it (`tests/wipe.rs`). The pool wipes itself.
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut self.hashers);
            side_channel_toolkit::wipe::wipe_vec(&mut self.ones);
        }
    }
}

impl<L: LanesWith, P: Products> Eval for ProverPass<'_, L, P> {
    type L = L;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<L> {
        // w_i + v_i·x⁻¹, without a branch on the witness bit
        let bit = x_if_bit(Gf128::ONE, self.w[i / 8], i % 8);
        Val {
            v: self.x_inv.scale_with(self.v[i], self.p).plus(bit.0),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[L] {
        &self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<L>) {
        debug_assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        for (lane, h) in self.hashers.iter_mut().enumerate() {
            h.update_with(a.v.get(lane), self.p);
        }
    }

    fn take_vals(&self, n: usize) -> Vec<Val<L>> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vec<Val<L>>) {
        self.pool.give(v);
    }

    dehomogenized!();
}

/// The inverses of the nonzero elements `xs` with one inversion and $`3(n - 1)`$ products
/// (Montgomery's trick): an inversion costs about 250 products.
pub(crate) fn batch_inverse<P: Products>(xs: &[Gf128], p: P) -> Vec<Gf128> {
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = Gf128::ONE;
    for &x in xs {
        acc = p.mul(acc, x);
        prefix.push(acc);
    }
    let mut inv = acc.inv();
    let mut out = vec![Gf128::ZERO; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = if i == 0 {
            inv
        } else {
            p.mul(inv, prefix[i - 1])
        };
        inv = p.mul(inv, xs[i]);
    }
    // public values, wiped so that nothing the prover allocated goes back with data in it
    if cfg!(feature = "zeroize") {
        side_channel_toolkit::wipe::wipe_vec(&mut prefix);
    }
    out
}

/// The verifier's evaluation at $`\Delta \ne 0`$, dehomogenized, with the products `p`:
/// [`VerifierEval`] with bit `i` $`q_i \Delta^{-1}`$.
pub(crate) struct VerifierPass<'a, P: Products> {
    q: &'a [Gf128],
    delta_inv: Gf128,
    delta_d: Gf128,
    degree: u32,
    ones: Vec<Gf128>,
    hasher: ZkHasher,
    p: P,
}

impl<'a, P: Products> VerifierPass<'a, P> {
    /// The evaluation at `delta` of the keys `q`, or `None` if `delta` is zero.
    pub(crate) fn new(
        q: &'a [Gf128],
        delta: Gf128,
        degree: u32,
        hasher: ZkHasher,
        p: P,
    ) -> Option<Self> {
        (delta != Gf128::ZERO).then(|| Self {
            q,
            delta_inv: delta.inv(),
            delta_d: (0..degree).fold(Gf128::ONE, |acc, _| p.mul(acc, delta)),
            degree,
            ones: vec![Gf128::ONE; degree as usize + 1],
            hasher,
            p,
        })
    }

    /// The hash of the constraints so far (its linear part): the held hash times $`\Delta^d`$.
    pub(crate) fn hash(&self) -> Gf128 {
        self.p.mul(self.hasher.linear_with(self.p), self.delta_d)
    }
}

impl<P: Products> Eval for VerifierPass<'_, P> {
    type L = Gf128;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<Gf128> {
        Val {
            v: self.p.mul(self.q[i], self.delta_inv),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[Gf128] {
        &self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<Gf128>) {
        debug_assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        self.hasher.update_with(a.v, self.p);
    }

    dehomogenized!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uhash::ZkHashKey;

    /// The first violated constraint, found without a branch: none, the first, a later one, the
    /// first of several, and values whose only bit is the top one.
    #[test]
    fn check_finds_the_first_violated_constraint() {
        let cases: [(&[u128], Option<usize>); 6] = [
            (&[], None),
            (&[0, 0, 0], None),
            (&[5, 0, 0], Some(0)),
            (&[0, 0, 7, 0], Some(2)),
            (&[0, 1, 0, 1 << 127, 3], Some(1)),
            (&[0, 0, 0, 0, 1 << 127], Some(4)),
        ];
        for (values, expected) in cases {
            let mut check = CheckEval::new(&[], 1);
            for &v in values {
                check.constrain_zero(Val {
                    v: Gf128(v),
                    deg: 1,
                });
            }
            assert_eq!(check.first_failure(), expected, "{values:?}");
            assert_eq!(check.count(), values.len());
        }
    }

    /// One constraint of each kind on three bits, evaluated by the three evaluators: the
    /// verifier's value at Δ equals the prover's polynomial (interpolated from its points) at Δ,
    /// and the leading coefficient is the plain value.
    #[test]
    fn evaluators_agree_on_a_small_system() {
        // w = (1, 0, 1); f = w0 w2 + (w1 + 1) + w0 w1 w2 X^0 … mixed degrees
        let w = [0b101u8];
        let v = [Gf128(11), Gf128(22), Gf128(33)];
        let delta = Gf128(0x1234_5678);
        let q: Vec<Gf128> = v
            .iter()
            .enumerate()
            .map(|(i, &vi)| if (w[0] >> i) & 1 == 1 { vi + delta } else { vi })
            .collect();
        let sd = [7u8; ZK_HASH_SEED_BYTES];
        let key = ZkHashKey::new(&sd);
        fn system<E: Eval>(e: &mut E) {
            let (a, b, c) = (e.bit(0), e.bit(1), e.bit(2));
            // a·c + not(b) + 1 = 1 + 1 + 1 ≠ 0 at w … build a true one instead:
            // a·c − a = 0 for a = c = 1
            let ac = e.mul(a, c);
            let t = e.add(ac, a);
            e.constrain_zero(t);
            // a·b·c + b = 0 (b = 0)
            let abc = e.mul(e.mul(a, b), c);
            let t = e.add(abc, b);
            e.constrain_zero(t);
            // not(b) + a = 0  ((0 + 1) + 1)
            let t = e.add(e.not(b), a);
            e.constrain_zero(t);
        }
        let d = 3;
        let mut check = CheckEval::new(&w, d);
        system(&mut check);
        assert_eq!(check.count(), 3);
        assert_eq!(check.first_failure(), None);

        let mut ver = VerifierEval::new(&q, delta, d, key.start());
        system(&mut ver);
        // the prover at x = 0, 1, 2, 3
        let x = L4([Gf128(0), Gf128(1), Gf128(2), Gf128(3)]);
        let mut pro = ProverEval::new(&v, &w, x, d, key.start());
        system(&mut pro);
        let z = pro.hashes();
        // Lagrange interpolation at Δ
        let xs = [Gf128(0), Gf128(1), Gf128(2), Gf128(3)];
        let mut at_delta = Gf128::ZERO;
        for j in 0..4 {
            let mut l = Gf128::ONE;
            for m in 0..4 {
                if m != j {
                    l *= (delta + xs[m]) * (xs[j] + xs[m]).inv();
                }
            }
            at_delta += z[j] * l;
        }
        assert_eq!(at_delta, ver.hash());
    }

    /// The SHAKE256 preimage statement of degree 16 on the committed bits from 0.
    struct Permutation16;

    impl Statement for Permutation16 {
        type Prepared = ();
        fn witness_bits(&self) -> usize {
            320 + crate::gadgets::keccak::Layout::DEGREE_16.committed_bits()
        }
        fn degree(&self) -> usize {
            16
        }
        fn write_public(&self, _: &mut Vec<u8>) {}
        fn prepare(&self, _: &[u8; ZK_HASH_SEED_BYTES]) {}
        fn constraints<E: Eval>(&self, _: &(), e: &mut E) {
            use crate::gadgets::keccak::{Byte, Layout, constrain_permutation, shake256_input};
            let input: [Byte; 40] = core::array::from_fn(|i| Byte::Witness(8 * i));
            let state = shake256_input(e, &input);
            let out = constrain_permutation(e, &Layout::DEGREE_16, state, 320, 256);
            for (i, v) in out.iter().enumerate() {
                let c = e.add(*v, e.constant_bit((i % 3 == 0) as u8));
                e.constrain_zero(c);
            }
            e.give_vals(out);
        }
    }

    /// The small system of `evaluators_agree_on_a_small_system`, with a constant and a scaling.
    struct Small;

    impl Statement for Small {
        type Prepared = ();
        fn witness_bits(&self) -> usize {
            16
        }
        fn degree(&self) -> usize {
            5
        }
        fn write_public(&self, _: &mut Vec<u8>) {}
        fn prepare(&self, _: &[u8; ZK_HASH_SEED_BYTES]) {}
        fn constraints<E: Eval>(&self, _: &(), e: &mut E) {
            let (a, b, c) = (e.bit(0), e.bit(1), e.bit(2));
            let ac = e.mul(a, c);
            let t = e.add(ac, a);
            e.constrain_zero(t);
            let abc = e.mul(e.mul(a, b), c);
            let t = e.add(abc, e.scale(b, Gf128(0x77)));
            e.constrain_zero(t);
            let t = e.add(e.not(b), e.constant(Gf128(5)));
            e.constrain_zero(t);
            let byte = e.byte(8);
            let t = e.mul(e.mul(byte, byte), e.lift(e.not(e.bit(3)), 2));
            e.constrain_zero(t);
        }
    }

    /// The evaluators of `prove` and `verify` (dehomogenized, with the products of a backend) give
    /// what the homogeneous ones give: the prover's hashes at four nonzero points and at one, the
    /// verifier's hash at Δ, and the plain check's verdict.
    struct Agree<'a, S: Statement<Prepared = ()>> {
        st: &'a S,
        w: &'a [u8],
        v: &'a [Gf128],
        delta: Gf128,
        key: ZkHashKey,
    }

    impl<S: Statement<Prepared = ()>> crate::field::WithProducts for Agree<'_, S> {
        type Output = ();
        fn run<P: Products>(self, p: P) {
            let d = self.st.degree() as u32;
            let x = L4([Gf128(1), Gf128(2), Gf128(7), Gf128(0x1234_5678)]);
            let mut old = ProverEval::new(self.v, self.w, x, d, self.key.start());
            self.st.constraints(&(), &mut old);
            let mut new = ProverPass::new(self.v, self.w, x, d, self.key.start(), p);
            self.st.constraints(&(), &mut new);
            assert_eq!(*old.hashes(), *new.hashes(), "four points");
            let x = Gf128(9);
            let mut old = ProverEval::new(self.v, self.w, x, d, self.key.start());
            self.st.constraints(&(), &mut old);
            let mut new = ProverPass::new(self.v, self.w, x, d, self.key.start(), p);
            self.st.constraints(&(), &mut new);
            assert_eq!(*old.hashes(), *new.hashes(), "one point");
            let mut old = VerifierEval::new(self.v, self.delta, d, self.key.start());
            self.st.constraints(&(), &mut old);
            let mut new = VerifierPass::new(self.v, self.delta, d, self.key.start(), p)
                .expect("Δ is not zero");
            self.st.constraints(&(), &mut new);
            assert_eq!(old.hash(), new.hash(), "verifier");
            assert!(VerifierPass::new(self.v, Gf128::ZERO, d, self.key.start(), p).is_none());
            let mut old = CheckEval::new(self.w, d);
            self.st.constraints(&(), &mut old);
            let mut new = CheckPass::new(self.w, d, p);
            self.st.constraints(&(), &mut new);
            assert_eq!(old.first_failure(), new.first_failure(), "plain check");
        }
    }

    #[test]
    fn dehomogenized_evaluators_agree_with_the_homogeneous_ones() {
        let key = ZkHashKey::new(&[0x5a; ZK_HASH_SEED_BYTES]);
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let small_w: Vec<u8> = (0..2).map(|_| next() as u8).collect();
        let perm_w: Vec<u8> = (0..Permutation16.witness_bits() / 8)
            .map(|_| next() as u8)
            .collect();
        let tags: Vec<Gf128> = (0..Permutation16.witness_bits())
            .map(|_| Gf128((u128::from(next()) << 64) | u128::from(next())))
            .collect();
        let delta = Gf128(0xdead_beef_0bad_cafe_1234_5678_9abc_def0);
        let small = Agree {
            st: &Small,
            w: &small_w,
            v: &tags,
            delta,
            key,
        };
        crate::field::WithProducts::run(small, crate::field::PortableProducts);
        crate::field::with_products(Agree {
            st: &Small,
            w: &small_w,
            v: &tags,
            delta,
            key,
        });
        let perm = Agree {
            st: &Permutation16,
            w: &perm_w,
            v: &tags,
            delta,
            key,
        };
        crate::field::WithProducts::run(perm, crate::field::PortableProducts);
        crate::field::with_products(Agree {
            st: &Permutation16,
            w: &perm_w,
            v: &tags,
            delta,
            key,
        });
    }
}
