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
//! * the prover at the $`d`$ points $`x_j = j`$, $`1 \le j \le d`$, with $`v_i + w_i x_j`$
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

use alloc::{vec, vec::Vec};
use side_channel_toolkit::{ct::Mask, wipe::SecretVec};

use crate::{
    field::{Field, Gf128, Products},
    level::Bytes,
    level::Level,
    sealed::Sealed,
    uhash::ZkHasher,
};

/// A field element per evaluation point: what a [`Val`] holds, one per point at which an
/// evaluator evaluates the constraints. Sealed, and its methods are hidden: a statement names it
/// (`Val<E::L>`) but does not use it.
pub trait Lanes: Sealed + Copy + Default + Send + Sync + 'static {
    /// The field of the elements.
    type F: Field;
    /// The number of points.
    #[doc(hidden)]
    const N: usize;
    /// The same element at every point.
    #[doc(hidden)]
    fn splat(x: Self::F) -> Self;
    /// Lane-wise sum.
    #[doc(hidden)]
    fn add(self, rhs: Self) -> Self;
    /// Lane-wise product.
    #[doc(hidden)]
    fn mul(self, rhs: Self) -> Self;
    /// Every lane times `c`.
    #[doc(hidden)]
    fn scale(self, c: Self::F) -> Self;
    /// Lane `i`.
    #[doc(hidden)]
    fn get(&self, i: usize) -> Self::F;
    /// Every lane ANDed with `mask` (all ones or zero), so that a value can be kept or dropped
    /// without a branch.
    #[doc(hidden)]
    fn masked(self, mask: u128) -> Self;
    /// The vectors of values of these lanes that the process keeps for the evaluators' pools
    /// (`keep`).
    #[doc(hidden)]
    fn kept() -> &'static crate::keep::Slots<Val<Self>>;
}

/// One evaluation point of any field: its elements.
impl<F: Field> Lanes for F {
    type F = F;
    const N: usize = 1;
    #[inline(always)]
    fn splat(x: F) -> Self {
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
    fn scale(self, c: F) -> Self {
        self * c
    }
    #[inline(always)]
    fn get(&self, _i: usize) -> F {
        *self
    }
    #[inline(always)]
    fn masked(self, mask: u128) -> Self {
        Field::masked(self, mask)
    }
    fn kept() -> &'static crate::keep::Slots<Val<Self>> {
        F::val_kept()
    }
}

/// Four evaluation points of the field `F`: four independent multiplications per operation, in
/// one call where the instructions are detected at run time (`field::mul4` in
/// $`\mathrm{GF}(2^{128})`$), which the processor overlaps. Hidden: not part of the API.
#[doc(hidden)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct L4<F: Field = Gf128>(pub [F; 4]);

impl<F: Field> Sealed for L4<F> {}

impl<F: Field> Lanes for L4<F> {
    type F = F;
    const N: usize = 4;
    #[inline(always)]
    fn splat(x: F) -> Self {
        Self([x; 4])
    }
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(F::mul4(&self.0, &rhs.0))
    }
    #[inline(always)]
    fn scale(self, c: F) -> Self {
        Self(F::mul4(&self.0, &[c; 4]))
    }
    #[inline(always)]
    fn get(&self, i: usize) -> F {
        self.0[i]
    }
    #[inline(always)]
    fn masked(self, mask: u128) -> Self {
        Self(self.0.map(|x| Field::masked(x, mask)))
    }
    fn kept() -> &'static crate::keep::Slots<Val<Self>> {
        F::l4_kept()
    }
}

/// A value of a constraint system: the evaluation `v` of a homogeneous polynomial of degree
/// `deg` in the committed bits and $`X`$, or in the evaluators of `prove` and `verify`, for the
/// values of voleith's gadgets, its dehomogenized evaluation (the flag `DEHOM` in `deg`, the
/// notes on those evaluators below).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Val<L> {
    v: L,
    deg: u32,
}

impl<L: Lanes> Val<L> {
    /// The degree.
    #[inline(always)]
    pub fn degree(&self) -> u32 {
        self.deg & !DEHOM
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
/// Sealed: the evaluators are voleith's.
pub trait Eval: Sealed {
    /// The field of the constraints, $`\mathrm{GF}(2^\lambda)`$ of the level.
    type F: Field;
    /// The field elements of the evaluation points.
    type L: Lanes<F = Self::F>;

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
    /// The prover's values are secret: they are evaluations of the witness. A [`Vals`] wipes what
    /// it leaves behind, and the prover's evaluators reuse the vectors given back, from a pool
    /// that they wipe when the evaluation ends. Give back with [`Eval::give_vals`] every vector
    /// taken here, and every vector that a gadget returns, such as the output bits of
    /// [`constrain_permutation`](crate::gadgets::keccak::constrain_permutation), once done with
    /// it: a vector dropped instead is wiped, but not reused.
    #[inline]
    fn take_vals(&self, n: usize) -> Vals<Self::L> {
        Vals::with_capacity(n)
    }

    /// Gives a vector of values back ([`Eval::take_vals`]). By default, drops it, which wipes it.
    #[inline]
    fn give_vals(&self, v: Vals<Self::L>) {
        drop(v);
    }

    /// The public constant `c` (degree 0).
    #[inline(always)]
    fn constant(&self, c: Self::F) -> Val<Self::L> {
        Val {
            v: Self::L::splat(c),
            deg: 0,
        }
    }

    /// The public bit `b` (degree 0).
    #[inline(always)]
    fn constant_bit(&self, b: u8) -> Val<Self::L> {
        self.constant(Self::F::from_bit(b))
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
    fn scale(&self, a: Val<Self::L>, c: Self::F) -> Val<Self::L> {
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

    /// Runs `k` with this evaluator, or with an evaluator of the same points whose values have
    /// another form. The evaluators of `prove` and `verify` run it dehomogenized (the notes on
    /// them below), and compiled with the instructions of their products where these are detected
    /// at run time, so that the products of the gadgets' loops inline. By default, a plain call.
    /// Hidden: for voleith's gadgets, not part of the API.
    #[doc(hidden)]
    #[inline(always)]
    fn run_kernel<K: Kernel<Self::L>>(&mut self, k: K) -> K::Output
    where
        Self: Sized,
    {
        k.run(self)
    }

    /// A value of the caller of a kernel, in the form of this evaluator's values: the evaluator
    /// that [`Eval::run_kernel`] runs a kernel with converts it, with one product at most. By
    /// default, `v` as it is. Hidden: for voleith's gadgets, not part of the API.
    #[doc(hidden)]
    #[inline(always)]
    fn kernel_input(&self, v: Val<Self::L>) -> Val<Self::L> {
        v
    }

    /// The public constant `c` lifted to degree `deg`, for a value that a kernel takes
    /// ([`Eval::kernel_input`]). By default [`Eval::lift`] of [`Eval::constant`]. The evaluators of
    /// `prove` and `verify` make it without a product, in the form of their kernels' values.
    /// Hidden: for voleith's gadgets, not part of the API.
    #[doc(hidden)]
    #[inline(always)]
    fn lifted_constant(&self, c: Self::F, deg: u32) -> Val<Self::L> {
        self.lift(self.constant(c), deg)
    }

    /// The embedded $`\mathrm{GF}(2^8)`$ element of the committed bits
    /// $`\mathit{start}, \dots, \mathit{start} + 7`$, least significant first:
    /// $`\sum_b \beta^b \mathrm{bit}(\mathit{start} + b)`$ (degree 1).
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<Self::L> {
        let mut acc = self.bit(start);
        for b in 1..8 {
            let term = self.scale(self.bit(start + b), <Self::F as Field>::ALPHA[b - 1]);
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
/// take the instructions of the function that it is inlined into. It runs with any evaluator of
/// the lanes `L`, which may hold its values in another form than the caller's: it passes every
/// value of its caller through [`Eval::kernel_input`] before it uses it. Hidden: not part of the
/// API.
#[doc(hidden)]
pub trait Kernel<L: Lanes> {
    /// What the code gives: its values only through this, which an evaluator may convert.
    type Output: KernelOutput<L>;
    /// Runs the code with `e`.
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) -> Self::Output;
}

/// What a [`Kernel`] gives back, with the values in it, which an evaluator converts to the form of
/// its caller where that differs. Hidden: not part of the API.
#[doc(hidden)]
pub trait KernelOutput<L> {
    /// The values given back.
    fn values_mut(&mut self) -> &mut [Val<L>];
}

impl<L> KernelOutput<L> for () {
    fn values_mut(&mut self) -> &mut [Val<L>] {
        Default::default()
    }
}

impl<L: Lanes> KernelOutput<L> for Vals<L> {
    fn values_mut(&mut self) -> &mut [Val<L>] {
        self
    }
}

/// A vector of values that wipes the memory it leaves behind, with the feature `zeroize`: when it
/// grows, the allocation it moves out of, and when it is dropped, its whole allocation, spare
/// capacity included. The values of the prover are secret, evaluations of the witness: the
/// vectors that [`Eval::take_vals`] gives and that the gadgets return are of this type, so that a
/// vector dropped rather than given back ([`Eval::give_vals`]) leaves nothing behind either. It
/// derefs to a slice of values.
pub struct Vals<L: Lanes>(Vec<Val<L>>);

impl<L: Lanes> Vals<L> {
    /// An empty vector with room for `n` values.
    pub fn with_capacity(n: usize) -> Self {
        Self(Vec::with_capacity(n))
    }

    /// How many values it holds without moving.
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Makes room for `additional` more values: if the allocation is too small, moves to one of at
    /// least twice the capacity and wipes the old one.
    pub fn reserve(&mut self, additional: usize) {
        let needed = self
            .0
            .len()
            .checked_add(additional)
            .expect("capacity overflow");
        if needed > self.0.capacity() {
            self.grow(needed);
        }
    }

    #[cold]
    fn grow(&mut self, needed: usize) {
        let capacity = needed.max(2 * self.0.capacity()).max(4);
        let mut grown = Vec::with_capacity(capacity);
        grown.extend_from_slice(&self.0);
        let mut old = core::mem::replace(&mut self.0, grown);
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut old);
        }
    }

    /// Appends `v`.
    #[inline]
    pub fn push(&mut self, v: Val<L>) {
        self.reserve(1);
        self.0.push(v);
    }

    /// Appends `values`.
    pub fn extend_from_slice(&mut self, values: &[Val<L>]) {
        self.reserve(values.len());
        self.0.extend_from_slice(values);
    }

    /// Makes it `len` values long, with copies of `v` at the end, or by [`Self::truncate`].
    pub fn resize(&mut self, len: usize, v: Val<L>) {
        self.reserve(len.saturating_sub(self.0.len()));
        self.0.resize(len, v);
    }

    /// Keeps the first `len` values. The others stay in its allocation, which is wiped when it is
    /// dropped and overwritten when it is reused.
    pub fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    /// Removes every value, as [`Self::truncate`] does.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The vector, to be reused in an evaluator's pool, which wipes it in the end.
    pub(crate) fn into_vec(mut self) -> Vec<Val<L>> {
        core::mem::take(&mut self.0)
    }

    /// `v`, from an evaluator's pool.
    pub(crate) fn from_vec(v: Vec<Val<L>>) -> Self {
        Self(v)
    }
}

impl<L: Lanes> Drop for Vals<L> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut self.0);
        }
    }
}

impl<L: Lanes> core::ops::Deref for Vals<L> {
    type Target = [Val<L>];
    #[inline(always)]
    fn deref(&self) -> &[Val<L>] {
        &self.0
    }
}

impl<L: Lanes> core::ops::DerefMut for Vals<L> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [Val<L>] {
        &mut self.0
    }
}

impl<'a, L: Lanes> IntoIterator for &'a Vals<L> {
    type Item = &'a Val<L>;
    type IntoIter = core::slice::Iter<'a, Val<L>>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a, L: Lanes> IntoIterator for &'a mut Vals<L> {
    type Item = &'a mut Val<L>;
    type IntoIter = core::slice::IterMut<'a, Val<L>>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

impl<L: Lanes> Extend<Val<L>> for Vals<L> {
    fn extend<I: IntoIterator<Item = Val<L>>>(&mut self, iter: I) {
        let iter = iter.into_iter();
        self.reserve(iter.size_hint().0);
        for v in iter {
            self.push(v);
        }
    }
}

impl<L: Lanes> core::fmt::Debug for Vals<L> {
    /// The length only: the values are secret.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Vals").field("len", &self.0.len()).finish()
    }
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

/// Where a statement passes its public encoding piece by piece ([`Statement::stream_public`]).
pub struct PublicStream<'a> {
    write: &'a mut dyn FnMut(&[u8]),
}

impl<'a> PublicStream<'a> {
    /// A stream that hands each piece to `write`: for a statement's tests, which can compare what
    /// it streams with what it writes.
    pub fn new(write: &'a mut dyn FnMut(&[u8])) -> Self {
        Self { write }
    }

    /// Passes the next bytes of the encoding.
    pub fn write(&mut self, bytes: &[u8]) {
        (self.write)(bytes);
    }
}

/// A statement: a constraint system over a committed witness of `witness_bits` bits, with
/// constraints of degree at most `degree`.
///
/// Its constraints are written once over every security level: [`Statement::prepare`] and
/// [`Statement::constraints`] take the level `L` as a parameter, and work in its field
/// `L::Field` through what [`Field`] and [`Eval`] offer. A statement proves at every level that
/// voleith has, those of later versions too.
///
/// `Sync`, and its prepared values `Send` and `Sync`, so that its work and the prover's passes over
/// the constraints can run as tasks on several threads (the feature `parallel`).
pub trait Statement: Sync {
    /// What the constraints need from the challenge `chall2` at the level `L` (for instance
    /// random coefficients that combine many constraints into one), computed once per proof or
    /// verification.
    type Prepared<L: Level>: Send + Sync;

    /// The number of committed bits, a multiple of 8.
    fn witness_bits(&self) -> usize;

    /// The degree $`d \ge 2`$ of the constraints.
    fn degree(&self) -> usize;

    /// The encoding of the relation and its public inputs, hashed into $`\mu`$, so that a proof
    /// is bound to its statement. It must determine the constraints.
    fn write_public(&self, out: &mut Vec<u8>);

    /// The length in bytes of the encoding of [`write_public`](Self::write_public), for a
    /// statement that passes it piece by piece ([`stream_public`](Self::stream_public)) rather
    /// than whole: public inputs too large to hold a second time, such as a UOV public key, are
    /// then hashed as they come. `None`, the default, has [`prove`](crate::prove) and
    /// [`verify`](crate::verify) take the encoding from `write_public`.
    fn public_len(&self) -> Option<usize> {
        None
    }

    /// Passes the encoding of [`write_public`](Self::write_public) to `out` piece by piece, the
    /// same bytes in the same order, for a statement whose [`public_len`](Self::public_len) gives
    /// their number: [`prove`](crate::prove) and [`verify`](crate::verify) hash the length first,
    /// then the pieces, and panic if their sum differs from it. The default writes the encoding
    /// with `write_public` and passes it whole.
    fn stream_public(&self, out: &mut PublicStream<'_>) {
        let mut encoding = Vec::new();
        self.write_public(&mut encoding);
        out.write(&encoding);
    }

    /// What the constraints need from `chall2`, which the prover receives after it has committed
    /// to the witness. It must depend on the statement and `chall2` alone: the prover and the
    /// verifier each call it, and must get the same values.
    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Self::Prepared<L>;

    /// Emits the constraints. The vectors of values that it takes from `e` or receives from the
    /// gadgets go back to `e` ([`Eval::take_vals`]), so that the prover wipes them.
    ///
    /// `prove` and `verify` run it inside a function compiled with the instructions of their
    /// products where these are detected at run time (on x86-64, and on AArch64 but Apple's
    /// targets). A statement that multiplies values in its own code, outside voleith's gadgets,
    /// can mark its implementation `#[inline(always)]`: it is then compiled into that function,
    /// and its products inline instead of being calls. On an AMD EPYC, products of degree 16 then
    /// prove 1.11 times as fast (`docs/performance.md`).
    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, prepared: &Self::Prepared<L>, e: &mut E);
}

/// The challenge `chall2` of a proof, which the prover receives after it has committed to the
/// witness, and from which a statement derives what its constraints need
/// ([`Statement::prepare`]): $`3\lambda/8 + 8`$ bytes, 56 at $`\lambda = 128`$.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge<L: Level>(L::ChallengeBytes);

impl<L: Level> Challenge<L> {
    /// The challenge of `bytes`, if they have the length of a challenge of the level.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        (bytes.len() == L::ChallengeBytes::ZERO.as_bytes().len())
            .then(|| Self(L::ChallengeBytes::from_slice(bytes)))
    }

    /// The challenge of `bytes`.
    pub(crate) const fn of(bytes: L::ChallengeBytes) -> Self {
        Self(bytes)
    }

    /// The bytes of the challenge.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// `n` uniform field elements derived from the challenge under `label`, for instance
    /// coefficients that combine many constraints into one: the XOF of the level's oracles
    /// (SHAKE128 at $`\lambda = 128`$, SHAKE256 at $`192`$ and $`256`$) of a domain string, the
    /// label, the challenge and the separator byte `0x20`, which no oracle of FAEST uses, read
    /// $`\lambda/8`$ bytes per element.
    pub fn coefficients(&self, label: &[u8], n: usize) -> Vec<L::Field> {
        challenge_coefficients::<L>(self.as_bytes(), label, n)
    }
}

/// `n` uniform field elements of the level `L` derived from `chall2` under `label`
/// ([`Challenge::coefficients`]).
fn challenge_coefficients<L: Level>(chall2: &[u8], label: &[u8], n: usize) -> Vec<L::Field> {
    use shake::digest::{ExtendableOutput, Update, XofReader};
    let mut h = L::Xof::default();
    h.update(b"voleith/challenge-coefficients");
    h.update(&(label.len() as u64).to_le_bytes());
    h.update(label);
    h.update(chall2);
    h.update(&[0x20]);
    let mut reader = h.finalize_xof();
    let mut b = [0u8; 32];
    let b = &mut b[..<L::Field as Field>::BYTES];
    (0..n)
        .map(|_| {
            reader.read(b);
            <L::Field as Field>::from_le_slice(b)
        })
        .collect()
}

/// The powers $`x^0, \dots, x^d`$.
fn powers<L: Lanes>(x: L, d: u32) -> Vec<L> {
    let mut p = Vec::with_capacity(d as usize + 1);
    p.push(L::splat(L::F::ONE));
    for k in 1..=d as usize {
        let next = p[k - 1].mul(x);
        p.push(next);
    }
    p
}

/// The verifier's evaluation: $`X = \Delta`$, bit `i` is $`q_i`$ (with the witness correction
/// applied).
///
/// Hidden: not part of the API, for the tests and the benchmarks.
#[doc(hidden)]
pub struct VerifierEval<'a, F: Field = Gf128> {
    q: &'a [F],
    degree: u32,
    x_pows: Vec<F>,
    hasher: ZkHasher<F>,
}

impl<'a, F: Field> VerifierEval<'a, F> {
    /// The evaluation at `delta` of the keys `q`.
    pub fn new(q: &'a [F], delta: F, degree: u32, hasher: ZkHasher<F>) -> Self {
        Self {
            q,
            degree,
            x_pows: powers(delta, degree),
            hasher,
        }
    }

    /// The hash of the constraints so far (its linear part).
    pub fn hash(&self) -> F {
        self.hasher.linear()
    }
}

impl<F: Field> Sealed for VerifierEval<'_, F> {}

impl<F: Field> Eval for VerifierEval<'_, F> {
    type F = F;
    type L = F;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<F> {
        Val {
            v: self.q[i],
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[F] {
        &self.x_pows
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<F>) {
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

/// The vectors of values that an evaluator hands out and takes back ([`Eval::take_vals`]),
/// reused while the evaluation runs, and taken from and given back to the vectors that the
/// process keeps (`keep`) when the pool has none that fits, is full, or ends with the evaluation.
/// The prover's are evaluations of the witness, wiped, spare capacity included, as they go back
/// to the process (with the feature `zeroize`). The slots are part of the evaluator, not a list on
/// the heap, so that nothing the pool allocates goes back to the allocator with data in it. The
/// verifier's values are public, and its pool wipes nothing.
struct Pool<L: Lanes> {
    slots: core::cell::RefCell<[Option<Vec<Val<L>>>; POOL_SLOTS]>,
    /// Whether the values are secret, to be wiped.
    secret: bool,
}

impl<L: Lanes> Pool<L> {
    /// The pool of the prover's secret values.
    fn new() -> Self {
        Self {
            slots: core::cell::RefCell::new(core::array::from_fn(|_| None)),
            secret: true,
        }
    }

    /// The pool of the verifier's public values, which wipes nothing.
    fn public() -> Self {
        Self {
            slots: core::cell::RefCell::new(core::array::from_fn(|_| None)),
            secret: false,
        }
    }

    /// The smallest vector of the pool that holds `n` values, else one that the process keeps.
    fn take(&self, n: usize) -> Vals<L> {
        let mut slots = self.slots.borrow_mut();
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
            Some(i) => Vals::from_vec(slots[i].take().expect("a vector")),
            None => Vals::from_vec(crate::keep::take(n)),
        }
    }

    fn give(&self, v: Vals<L>) {
        let mut v = v.into_vec();
        v.clear();
        match self
            .slots
            .borrow_mut()
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            Some(slot) => *slot = Some(v),
            None => crate::keep::give(v, self.secret),
        }
    }
}

impl<L: Lanes> Drop for Pool<L> {
    fn drop(&mut self) {
        for v in self.slots.get_mut().iter_mut().filter_map(Option::take) {
            crate::keep::give(v, self.secret);
        }
    }
}

/// The prover's evaluation at the points of `x` (one per lane): bit `i` is $`v_i + w_i x`$.
///
/// Hidden: not part of the API, for the tests and the benchmarks.
#[doc(hidden)]
pub struct ProverEval<'a, L: Lanes> {
    v: &'a [L::F],
    w: &'a [u8],
    x: L,
    degree: u32,
    x_pows: Vec<L>,
    hashers: Vec<ZkHasher<L::F>>,
    /// The vectors of values given back, reused and wiped on drop ([`Eval::take_vals`]).
    pool: Pool<L>,
}

impl<'a, L: Lanes> ProverEval<'a, L> {
    /// The evaluation at `x` of the tags `v` of the witness `w` (bits, least significant first).
    pub fn new(v: &'a [L::F], w: &'a [u8], x: L, degree: u32, hasher: ZkHasher<L::F>) -> Self {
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
    pub fn hashes(&self) -> SecretVec<L::F> {
        SecretVec::from_vec(self.hashers.iter().map(ZkHasher::linear).collect())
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

impl<L: Lanes> Sealed for ProverEval<'_, L> {}

impl<L: Lanes> Eval for ProverEval<'_, L> {
    type F = L::F;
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
    fn take_vals(&self, n: usize) -> Vals<L> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vals<L>) {
        self.pool.give(v);
    }
}

/// The plain evaluation on the witness: $`X = 1`$ and bit `i` is $`w_i`$, so that every value is
/// the leading coefficient of its polynomial and a constraint is its value $`f(w)`$. Counts the
/// constraints and finds the first that is not zero without a branch on their values: every
/// constraint is evaluated, whether an earlier one failed or not, so that the time of the check
/// does not depend on where a false witness fails.
///
/// Its values are the witness's bits and what the constraints compute from them: it reuses the
/// vectors of values given back to it from a pool, which it wipes when it is dropped
/// ([`Eval::take_vals`]).
///
/// Hidden: not part of the API, for the tests and the benchmarks.
#[doc(hidden)]
pub struct CheckEval<'a, F: Field = Gf128> {
    w: &'a [u8],
    degree: u32,
    ones: Vec<F>,
    count: usize,
    /// Whether a constraint is not zero.
    failed: Mask,
    /// The constraints before the first that is not zero.
    leading: usize,
    /// The vectors of values given back, reused and wiped on drop ([`Eval::take_vals`]).
    pool: Pool<F>,
}

impl<'a, F: Field> CheckEval<'a, F> {
    /// The plain evaluation of the witness `w`.
    pub fn new(w: &'a [u8], degree: u32) -> Self {
        Self {
            w,
            degree,
            ones: vec![F::ONE; degree as usize + 1],
            count: 0,
            failed: Mask::FALSE,
            leading: 0,
            pool: Pool::new(),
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

impl<F: Field> Sealed for CheckEval<'_, F> {}

impl<F: Field> Eval for CheckEval<'_, F> {
    type F = F;
    type L = F;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<F> {
        Val {
            v: F::from_bit((self.w[i / 8] >> (i % 8)) & 1),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[F] {
        &self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<F>) {
        assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        // the constraints before the first failure are those counted while `failed` is false
        (self.failed, self.leading) = fold_failure(self.failed, self.leading, a.v.or_limbs());
        self.count += 1;
    }

    /// The smallest vector of the pool that holds `n` values, else a new one.
    fn take_vals(&self, n: usize) -> Vals<F> {
        self.pool.take(n)
    }

    /// Back to the pool, which wipes the vectors, values of the witness, when the check ends.
    fn give_vals(&self, v: Vals<F>) {
        self.pool.give(v);
    }

    /// $`a + b`$: at $`X = 1`$ a lift multiplies by one, so none is made.
    #[inline(always)]
    fn add(&self, a: Val<F>, b: Val<F>) -> Val<F> {
        Val {
            v: a.v + b.v,
            deg: a.deg.max(b.deg),
        }
    }

    /// $`a + 1`$.
    #[inline(always)]
    fn not(&self, a: Val<F>) -> Val<F> {
        Val {
            v: a.v + F::ONE,
            deg: a.deg,
        }
    }

    /// `a` as it is, with the degree `deg`.
    #[inline(always)]
    fn lift(&self, a: Val<F>, deg: u32) -> Val<F> {
        debug_assert!(deg >= a.deg);
        Val { v: a.v, deg }
    }
}

impl<F: Field> Drop for CheckEval<'_, F> {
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
// per proof (`field::with_products`), and with values of two forms.
//
// At a point $`x \ne 0`$, a homogeneous polynomial $`C`$ of degree $`e`$ in the committed bits and
// $`X`$ has $`C(p(x), x) = x^e f(p(x)/x)`$, where $`f`$ is $`C`$ at $`X = 1`$. A value holds
// either $`C(p(x), x)`$, homogeneous, as `ProverEval` holds it, or $`f(y)`$ for
// $`y_i = p_i(x)/x = w_i + v_i x^{-1}`$, dehomogenized. Dehomogenized, a sum of values of different
// degrees, a NOT ($`+X^e`$ becomes $`+1`$) and a lift need no power of $`x`$, which saves the
// second product of every bit of Keccak's $`\chi`$, but each committed bit read costs a product,
// which the homogeneous form reads for free. Statements that multiply bits that they read, without
// gadgets, were up to 23 % slower to prove dehomogenized throughout than homogeneous throughout.
//
// So a statement's code runs homogeneous (`ProverPass`, `VerifierPass`), and voleith's gadgets run
// dehomogenized in their kernels (`ProverKernel`, `VerifierKernel`, through `Eval::run_kernel`). A
// kernel converts a value of its caller (`Eval::kernel_input`), and the values that it returns stay
// dehomogenized, flagged in their degree (`DEHOM`). The statement's operations convert where the
// forms of their operands differ, one product at most, to the form of the operand of the higher
// degree, and to the homogeneous form on a tie: a constant takes the form of the other operand. A
// constraint is hashed as $`x^d f`$ for a constraint lifted to the degree $`d`$ of the statement,
// as in `ProverEval`, and in a kernel as $`f`$: `ZKHash` is linear, so its state is multiplied by
// $`x^{-d}`$ when a kernel starts and by $`x^d`$ when it ends.
//
// Testing the flag at each operation costs a statement without gadgets a few percent of the
// prover's passes (5 % for products of degree 16 on an AMD EPYC, 2.03 against 1.93 ms without the
// tests). The plain check, which `prove` runs first, finds whether the statement runs a kernel
// (`CheckPass::ran_kernels`), and the prover's passes of a statement that runs none are
// homogeneous only, without the tests (`ProverPass` without `FORMS`). Both give the same hashes,
// and the choice depends on the code of the statement, not on the witness. The verifier's pass,
// where the tests cost no measurable time, has the one evaluator. The prover's points are
// $`1, \dots, d`$, and the verifier's $`\Delta`$ is zero with probability $`2^{-128}`$ only, where
// `VerifierEval` serves.

/// The products of a [`Lanes`] type with the backend `P`, and sums with a constant that make no
/// copies of it in memory: a splat of four lanes on every NOT made LLVM call `memset_pattern16` on
/// macOS, which cost the prover's pass more than the products that dehomogenizing saved.
pub(crate) trait LanesWith: Lanes {
    /// The lanes whose values are `f(0), f(1), …`.
    fn from_lanes(f: impl Fn(usize) -> Self::F) -> Self;
    /// Lane-wise product.
    fn mul_with<P: Products<Self::F>>(self, rhs: Self, p: P) -> Self;
    /// Every lane times `c`.
    fn scale_with<P: Products<Self::F>>(self, c: Self::F, p: P) -> Self;
    /// Every lane plus the field element `c`.
    fn plus(self, c: Self::F) -> Self;
}

impl<F: Field> LanesWith for F {
    #[inline(always)]
    fn from_lanes(f: impl Fn(usize) -> F) -> Self {
        f(0)
    }
    #[inline(always)]
    fn mul_with<P: Products<F>>(self, rhs: Self, p: P) -> Self {
        p.mul(self, rhs)
    }
    #[inline(always)]
    fn scale_with<P: Products<F>>(self, c: F, p: P) -> Self {
        p.mul(self, c)
    }
    #[inline(always)]
    fn plus(self, c: F) -> Self {
        self + c
    }
}

impl<F: Field> LanesWith for L4<F> {
    #[inline(always)]
    fn from_lanes(f: impl Fn(usize) -> F) -> Self {
        Self(core::array::from_fn(f))
    }
    #[inline(always)]
    fn mul_with<P: Products<F>>(self, rhs: Self, p: P) -> Self {
        Self(p.mul4(&self.0, &rhs.0))
    }
    #[inline(always)]
    fn scale_with<P: Products<F>>(self, c: F, p: P) -> Self {
        Self(p.scale4(&self.0, c))
    }
    #[inline(always)]
    fn plus(self, c: F) -> Self {
        let [a, b, e, f] = self.0;
        Self([a + c, b + c, e + c, f + c])
    }
}

/// The powers $`x^0, \dots, x^d`$ with the products `p`.
fn powers_with<L: LanesWith, P: Products<L::F>>(x: L, d: u32, p: P) -> Vec<L> {
    let mut out = Vec::with_capacity(d as usize + 1);
    out.push(L::from_lanes(|_| L::F::ONE));
    for k in 1..=d as usize {
        let next = out[k - 1].mul_with(x, p);
        out.push(next);
    }
    out
}

/// $`\sum_b c_b w_{\mathit{start} + b}`$ over the eight witness bits from `start`, without a
/// branch or an address that depends on them: the part of the witness in the value of a committed
/// byte ([`Eval::byte`]), whose bits need no product. Public for the assembly checker
/// (`examples/asmcheck_probes.rs`), not part of the API.
#[doc(hidden)]
#[inline(always)]
pub fn byte_term<L: Lanes>(c: &[L; 8], w: &[u8], start: usize) -> L {
    let mut acc = x_if_bit(c[0], w[start / 8], start % 8);
    for (b, &cb) in c.iter().enumerate().skip(1) {
        let i = start + b;
        acc = acc.add(x_if_bit(cb, w[i / 8], i % 8));
    }
    acc
}

/// $`\sum_b \beta^b t_b`$ for the tags or keys `t` of a byte's eight bits, the seven products in
/// two calls of four.
#[inline(always)]
fn embed_tags<F: Field, P: Products<F>>(t: &[F], p: P) -> F {
    let beta = F::BETA;
    let lo = p.mul4(
        &[t[1], t[2], t[3], t[4]],
        &[beta[1], beta[2], beta[3], beta[4]],
    );
    let hi = p.mul4(
        &[t[5], t[6], t[7], F::ZERO],
        &[beta[5], beta[6], beta[7], F::ZERO],
    );
    t[0] + lo[0] + lo[1] + lo[2] + lo[3] + hi[0] + hi[1] + hi[2]
}

/// The flag in the degree of a value that marks the dehomogenized form (the notes above), so that
/// a value is as large as before and writing one stores no more: a separate flag made the passes
/// of a SHAKE256 statement at one point 7 % to 10 % slower. Degrees stay far below it, since a
/// statement of degree d needs d + 1 powers of its points.
const DEHOM: u32 = 1 << 31;

impl<L> Val<L> {
    /// Whether the value is dehomogenized.
    #[inline(always)]
    fn is_dehom(&self) -> bool {
        self.deg & DEHOM != 0
    }
}

/// Whether `a` can enter a dehomogenized operation as it is: dehomogenized, or a constant, whose
/// two forms are the same.
#[inline(always)]
fn dehomogenized<L>(a: &Val<L>) -> bool {
    a.is_dehom() || a.deg == 0
}

/// $`a + b`$ in a statement's code ([`ProverPass`], [`VerifierPass`]), with the powers
/// $`x^k`$ in `up` and $`x^{-k}`$ in `down`: as [`Eval::add`] for two homogeneous values, the
/// statement's own, with one test of the flags, and else [`outer_add_forms`].
#[inline(always)]
fn outer_add<L: LanesWith, P: Products<L::F>>(
    up: &[L],
    down: &[L],
    p: P,
    a: Val<L>,
    b: Val<L>,
) -> Val<L> {
    if (a.deg | b.deg) & DEHOM == 0 {
        return homogeneous_add(up, p, a, b);
    }
    outer_add_forms(up, down, p, a, b)
}

/// $`a + b`$ for two homogeneous values ([`Eval::add`]) with the products `p`.
#[inline(always)]
fn homogeneous_add<L: LanesWith, P: Products<L::F>>(
    up: &[L],
    p: P,
    a: Val<L>,
    b: Val<L>,
) -> Val<L> {
    if a.deg == b.deg {
        Val {
            v: a.v.add(b.v),
            deg: a.deg,
        }
    } else if a.deg < b.deg {
        Val {
            v: a.v.mul_with(up[(b.deg - a.deg) as usize], p).add(b.v),
            deg: b.deg,
        }
    } else {
        Val {
            v: b.v.mul_with(up[(a.deg - b.deg) as usize], p).add(a.v),
            deg: a.deg,
        }
    }
}

/// [`outer_add`] where an operand is dehomogenized, a value of a kernel: a plain sum for two
/// dehomogenized values, and else one product, which brings one operand to the form of the other
/// (the notes above).
#[inline(always)]
fn outer_add_forms<L: LanesWith, P: Products<L::F>>(
    up: &[L],
    down: &[L],
    p: P,
    a: Val<L>,
    b: Val<L>,
) -> Val<L> {
    let (hi, lo) = if a.degree() >= b.degree() {
        (a, b)
    } else {
        (b, a)
    };
    let (deg, lo_deg) = (hi.degree(), lo.degree());
    if lo_deg == 0 {
        // a constant takes the form of the other operand
        return if hi.is_dehom() || deg == 0 {
            Val {
                v: hi.v.add(lo.v),
                deg: hi.deg,
            }
        } else {
            Val {
                v: hi.v.add(lo.v.mul_with(up[deg as usize], p)),
                deg,
            }
        };
    }
    match (hi.is_dehom(), lo.is_dehom()) {
        (false, false) if lo_deg == deg => Val {
            v: hi.v.add(lo.v),
            deg,
        },
        (false, false) => Val {
            v: hi.v.add(lo.v.mul_with(up[(deg - lo_deg) as usize], p)),
            deg,
        },
        (true, true) => Val {
            v: hi.v.add(lo.v),
            deg: deg | DEHOM,
        },
        // the dehomogenized operand has the higher degree: the other divided by x^e
        (true, false) if lo_deg < deg => Val {
            v: hi.v.add(lo.v.mul_with(down[lo_deg as usize], p)),
            deg: deg | DEHOM,
        },
        // a tie: the dehomogenized operand times x^e
        (true, false) => Val {
            v: hi.v.mul_with(up[deg as usize], p).add(lo.v),
            deg,
        },
        // the homogeneous operand has the higher degree, or a tie: the other times x^deg
        (false, true) => Val {
            v: hi.v.add(lo.v.mul_with(up[deg as usize], p)),
            deg,
        },
    }
}

/// $`a \cdot b`$ in a statement's code, as [`outer_add`]: one product for operands of the same
/// form or a constant, two else.
#[inline(always)]
fn outer_mul<L: LanesWith, P: Products<L::F>>(
    up: &[L],
    down: &[L],
    p: P,
    a: Val<L>,
    b: Val<L>,
) -> Val<L> {
    if (a.deg | b.deg) & DEHOM == 0 {
        return Val {
            v: a.v.mul_with(b.v, p),
            deg: a.deg + b.deg,
        };
    }
    outer_mul_forms(up, down, p, a, b)
}

/// [`outer_mul`] where an operand is dehomogenized.
#[inline(always)]
fn outer_mul_forms<L: LanesWith, P: Products<L::F>>(
    up: &[L],
    down: &[L],
    p: P,
    a: Val<L>,
    b: Val<L>,
) -> Val<L> {
    let (da, db) = (a.degree(), b.degree());
    let deg = da + db;
    let (a_dehom, b_dehom) = (a.is_dehom() && da > 0, b.is_dehom() && db > 0);
    if a_dehom == b_dehom || da == 0 || db == 0 {
        return Val {
            v: a.v.mul_with(b.v, p),
            deg: if a_dehom || b_dehom { deg | DEHOM } else { deg },
        };
    }
    // one of each form, both of degree at least 1
    let (h, d) = if a_dehom { (b, a) } else { (a, b) };
    let (hd, dd) = (h.degree(), d.degree());
    if dd > hd {
        Val {
            v: d.v.mul_with(h.v.mul_with(down[hd as usize], p), p),
            deg: deg | DEHOM,
        }
    } else {
        Val {
            v: h.v.mul_with(d.v.mul_with(up[dd as usize], p), p),
            deg,
        }
    }
}

/// The value of the constraint $`a = 0`$ lifted to degree `d`, as a statement's code hashes it:
/// $`x^d f`$ ([`ProverPass`], [`VerifierPass`]).
#[inline(always)]
fn outer_constraint<L: LanesWith, P: Products<L::F>>(up: &[L], p: P, d: u32, a: Val<L>) -> L {
    if a.is_dehom() {
        a.v.mul_with(up[d as usize], p)
    } else {
        homogeneous_constraint(up, p, d, a)
    }
}

/// The homogeneous value `a` lifted to degree `d`.
#[inline(always)]
fn homogeneous_constraint<L: LanesWith, P: Products<L::F>>(up: &[L], p: P, d: u32, a: Val<L>) -> L {
    if a.deg == d {
        a.v
    } else {
        a.v.mul_with(up[(d - a.deg) as usize], p)
    }
}

/// The operations of a statement's code in a pass of `prove` or `verify`: homogeneous, with the
/// powers `self.x_pows` and `self.x_inv_pows` and the products `self.p`, and with the values of
/// kernels in their form where `$forms` ([`outer_add`]). Without it, homogeneous only, with no test
/// of the flag (the prover's passes of a statement without kernels, [`ProverPass`]).
macro_rules! outer_operations {
    ($forms:expr) => {
        #[inline(always)]
        fn add(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
            if $forms {
                outer_add(&self.x_pows, &self.x_inv_pows, self.p, a, b)
            } else {
                homogeneous_add(&self.x_pows, self.p, a, b)
            }
        }

        #[inline(always)]
        fn mul(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
            if $forms {
                outer_mul(&self.x_pows, &self.x_inv_pows, self.p, a, b)
            } else {
                Val {
                    v: a.v.mul_with(b.v, self.p),
                    deg: a.deg + b.deg,
                }
            }
        }

        #[inline(always)]
        fn scale(&self, a: Val<Self::L>, c: Self::F) -> Val<Self::L> {
            Val {
                v: a.v.scale_with(c, self.p),
                deg: a.deg,
            }
        }

        #[inline(always)]
        fn not(&self, a: Val<Self::L>) -> Val<Self::L> {
            let v = if $forms && a.is_dehom() {
                a.v.plus(<Self::F as Field>::ONE)
            } else {
                a.v.add(self.x_pows[a.deg as usize])
            };
            Val { v, deg: a.deg }
        }

        #[inline(always)]
        fn lift(&self, a: Val<Self::L>, deg: u32) -> Val<Self::L> {
            debug_assert!(deg >= a.degree());
            if $forms && a.is_dehom() {
                Val {
                    v: a.v,
                    deg: deg | DEHOM,
                }
            } else if deg == a.deg {
                a
            } else {
                Val {
                    v: a.v.mul_with(self.x_pows[(deg - a.deg) as usize], self.p),
                    deg,
                }
            }
        }

        /// The constant dehomogenized, without a product: for a kernel ([`Eval::kernel_input`]).
        /// Homogeneous only, [`Eval::lift`] of [`Eval::constant`].
        #[inline(always)]
        fn lifted_constant(&self, c: Self::F, deg: u32) -> Val<Self::L> {
            if $forms {
                Val {
                    v: Self::L::splat(c),
                    deg: if deg > 0 { deg | DEHOM } else { 0 },
                }
            } else {
                self.lift(self.constant(c), deg)
            }
        }
    };
}

/// The operations of a kernel in a pass of `prove` or `verify`: dehomogenized, with the inverse
/// powers `self.x_inv_pows` and the products `self.p`. A sum keeps the larger degree with its flag.
macro_rules! kernel_operations {
    () => {
        #[inline(always)]
        fn add(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
            debug_assert!(
                dehomogenized(&a) && dehomogenized(&b),
                "a value of the caller"
            );
            Val {
                v: a.v.add(b.v),
                deg: a.deg.max(b.deg),
            }
        }

        #[inline(always)]
        fn mul(&self, a: Val<Self::L>, b: Val<Self::L>) -> Val<Self::L> {
            debug_assert!(
                dehomogenized(&a) && dehomogenized(&b),
                "a value of the caller"
            );
            Val {
                v: a.v.mul_with(b.v, self.p),
                deg: (a.degree() + b.degree()) | DEHOM,
            }
        }

        #[inline(always)]
        fn scale(&self, a: Val<Self::L>, c: Self::F) -> Val<Self::L> {
            debug_assert!(dehomogenized(&a), "a value of the caller");
            Val {
                v: a.v.scale_with(c, self.p),
                deg: a.deg,
            }
        }

        #[inline(always)]
        fn not(&self, a: Val<Self::L>) -> Val<Self::L> {
            debug_assert!(dehomogenized(&a), "a value of the caller");
            Val {
                v: a.v.plus(<Self::F as Field>::ONE),
                deg: a.deg,
            }
        }

        #[inline(always)]
        fn lift(&self, a: Val<Self::L>, deg: u32) -> Val<Self::L> {
            debug_assert!(deg >= a.degree());
            debug_assert!(dehomogenized(&a), "a value of the caller");
            Val {
                v: a.v,
                deg: deg | DEHOM,
            }
        }

        /// `v` dehomogenized: divided by $`x^e`$ where it is homogeneous of degree $`e \ge 1`$.
        #[inline(always)]
        fn kernel_input(&self, v: Val<Self::L>) -> Val<Self::L> {
            if dehomogenized(&v) {
                v
            } else {
                Val {
                    v: v.v.mul_with(self.x_inv_pows[v.deg as usize], self.p),
                    deg: v.deg | DEHOM,
                }
            }
        }

        #[inline(always)]
        fn lifted_constant(&self, c: Self::F, deg: u32) -> Val<Self::L> {
            Val {
                v: Self::L::splat(c),
                deg: deg | DEHOM,
            }
        }

        /// `k` with this evaluator, compiled with the instructions of the products
        /// ([`Products::run_kernel`]).
        #[inline(always)]
        fn run_kernel<K: Kernel<Self::L>>(&mut self, k: K) -> K::Output
        where
            Self: Sized,
        {
            let p = self.p;
            p.run_kernel(k, self)
        }
    };
}

/// [`CheckEval`] with the products `p`: at $`X = 1`$ both forms of a value are the same, so this
/// evaluator has one.
pub(crate) struct CheckPass<'a, F: Field, P: Products<F>> {
    w: &'a [u8],
    degree: u32,
    ones: Vec<F>,
    count: usize,
    failed: Mask,
    leading: usize,
    /// Whether a kernel ran ([`Eval::run_kernel`]).
    kernels: bool,
    p: P,
    /// The vectors of values given back, reused and wiped on drop ([`Eval::take_vals`]).
    pool: Pool<F>,
}

impl<'a, F: Field, P: Products<F>> CheckPass<'a, F, P> {
    /// The plain evaluation of the witness `w`.
    pub(crate) fn new(w: &'a [u8], degree: u32, p: P) -> Self {
        Self {
            w,
            degree,
            ones: vec![F::ONE; degree as usize + 1],
            count: 0,
            failed: Mask::FALSE,
            leading: 0,
            kernels: false,
            p,
            pool: Pool::new(),
        }
    }

    /// The index of the first constraint that the witness violates, if any.
    pub(crate) fn first_failure(&self) -> Option<usize> {
        self.failed.declassify().then_some(self.leading)
    }

    /// Whether the constraints ran a kernel, as voleith's gadgets do: the prover's passes then
    /// hold the values of kernels dehomogenized ([`ProverPass`]). It depends on the code of the
    /// statement, not on the witness.
    pub(crate) fn ran_kernels(&self) -> bool {
        self.kernels
    }
}

impl<F: Field, P: Products<F>> Sealed for CheckPass<'_, F, P> {}

impl<F: Field, P: Products<F>> Eval for CheckPass<'_, F, P> {
    type F = F;
    type L = F;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<F> {
        Val {
            v: F::from_bit((self.w[i / 8] >> (i % 8)) & 1),
            deg: 1,
        }
    }

    /// The embedded byte, without a product.
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<F> {
        Val {
            v: byte_term(&F::BETA, self.w, start),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[F] {
        &self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<F>) {
        assert!(
            a.deg <= self.degree,
            "a constraint of degree {} > {}",
            a.deg,
            self.degree
        );
        (self.failed, self.leading) = fold_failure(self.failed, self.leading, a.v.or_limbs());
        self.count += 1;
    }

    fn take_vals(&self, n: usize) -> Vals<F> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vals<F>) {
        self.pool.give(v);
    }

    #[inline(always)]
    fn add(&self, a: Val<F>, b: Val<F>) -> Val<F> {
        Val {
            v: a.v + b.v,
            deg: a.deg.max(b.deg),
        }
    }

    #[inline(always)]
    fn mul(&self, a: Val<F>, b: Val<F>) -> Val<F> {
        Val {
            v: self.p.mul(a.v, b.v),
            deg: a.deg + b.deg,
        }
    }

    #[inline(always)]
    fn scale(&self, a: Val<F>, c: F) -> Val<F> {
        Val {
            v: self.p.mul(a.v, c),
            deg: a.deg,
        }
    }

    #[inline(always)]
    fn not(&self, a: Val<F>) -> Val<F> {
        Val {
            v: a.v + F::ONE,
            deg: a.deg,
        }
    }

    #[inline(always)]
    fn lift(&self, a: Val<F>, deg: u32) -> Val<F> {
        debug_assert!(deg >= a.deg);
        Val { v: a.v, deg }
    }

    /// `k` compiled with the instructions of the products `self.p` ([`Products::run_kernel`]).
    #[inline(always)]
    fn run_kernel<K: Kernel<F>>(&mut self, k: K) -> K::Output {
        self.kernels = true;
        let p = self.p;
        p.run_kernel(k, self)
    }
}

impl<F: Field, P: Products<F>> Drop for CheckPass<'_, F, P> {
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            zeroize::Zeroize::zeroize(&mut self.leading);
            side_channel_toolkit::wipe::wipe_vec(&mut self.ones);
        }
    }
}

/// The prover's evaluation at the points of `x` (one per lane, none of them zero), with the
/// products `p`, for a statement's code: [`ProverEval`] with the values of kernels dehomogenized
/// ([`ProverKernel`], the notes above). Without `FORMS`, the statement's values are homogeneous
/// only, with no test of the flag of their form: for a statement whose plain check runs no kernel
/// (the notes above).
pub(crate) struct ProverPass<'a, L: LanesWith, P: Products<L::F>, const FORMS: bool> {
    v: &'a [L::F],
    w: &'a [u8],
    x: L,
    x_inv: L,
    /// $`x^0, \dots, x^d`$.
    x_pows: Vec<L>,
    /// $`x^0, \dots, x^{-d}`$.
    x_inv_pows: Vec<L>,
    /// $`\beta^b x`$ for the bits of a committed byte ([`Eval::byte`]).
    beta_x: [L; 8],
    degree: u32,
    ones: Vec<L>,
    hashers: Vec<ZkHasher<L::F>>,
    pool: Pool<L>,
    p: P,
}

impl<'a, L: LanesWith, P: Products<L::F>, const FORMS: bool> ProverPass<'a, L, P, FORMS> {
    /// The evaluation at `x` of the tags `v` of the witness `w`.
    ///
    /// # Panics
    /// If a point is zero.
    #[cfg(test)]
    pub(crate) fn new(
        v: &'a [L::F],
        w: &'a [u8],
        x: L,
        degree: u32,
        hasher: ZkHasher<L::F>,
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
        v: &'a [L::F],
        w: &'a [u8],
        x: L,
        x_inv: L,
        degree: u32,
        hasher: ZkHasher<L::F>,
        p: P,
    ) -> Self {
        assert!(
            (0..L::N).all(|i| x.get(i) != L::F::ZERO && p.mul(x.get(i), x_inv.get(i)) == L::F::ONE),
            "a point of the prover is zero, or an inverse is not its inverse"
        );
        Self {
            v,
            w,
            x,
            x_inv,
            x_pows: powers_with(x, degree, p),
            x_inv_pows: powers_with(x_inv, degree, p),
            beta_x: core::array::from_fn(|b| x.scale_with(L::F::BETA[b], p)),
            degree,
            ones: vec![L::splat(L::F::ONE); degree as usize + 1],
            hashers: vec![hasher; L::N],
            pool: Pool::new(),
            p,
        }
    }

    /// The hashes of the constraints at each point (their linear parts), in a buffer wiped on
    /// drop.
    pub(crate) fn hashes(&self) -> SecretVec<L::F> {
        SecretVec::from_vec(self.hashers.iter().map(|h| h.linear_with(self.p)).collect())
    }
}

impl<L: LanesWith, P: Products<L::F>, const FORMS: bool> Drop for ProverPass<'_, L, P, FORMS> {
    /// Wipes the hashers, which have absorbed evaluations of the constraints on the witness, with
    /// the powers and constants beside them, so that nothing that the evaluation allocated goes
    /// back to the allocator with data in it (`tests/wipe.rs`). The pool wipes itself.
    fn drop(&mut self) {
        if cfg!(feature = "zeroize") {
            side_channel_toolkit::wipe::wipe_vec(&mut self.hashers);
            side_channel_toolkit::wipe::wipe_vec(&mut self.x_pows);
            side_channel_toolkit::wipe::wipe_vec(&mut self.x_inv_pows);
            side_channel_toolkit::wipe::wipe_vec(&mut self.ones);
        }
    }
}

impl<L: LanesWith, P: Products<L::F>, const FORMS: bool> Sealed for ProverPass<'_, L, P, FORMS> {}

impl<L: LanesWith, P: Products<L::F>, const FORMS: bool> Eval for ProverPass<'_, L, P, FORMS> {
    type F = L::F;
    type L = L;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<L> {
        // v_i + w_i·x, without a branch on the witness bit
        Val {
            v: x_if_bit(self.x, self.w[i / 8], i % 8).plus(self.v[i]),
            deg: 1,
        }
    }

    /// $`\sum_b \beta^b v_b + x \sum_b \beta^b w_b`$: the witness part without a product, from
    /// the $`\beta^b x`$ of the pass.
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<L> {
        Val {
            v: byte_term(&self.beta_x, self.w, start)
                .plus(embed_tags(&self.v[start..start + 8], self.p)),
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
            a.degree() <= self.degree,
            "a constraint of degree {} > {}",
            a.degree(),
            self.degree
        );
        let v = if FORMS {
            outer_constraint(&self.x_pows, self.p, self.degree, a)
        } else {
            homogeneous_constraint(&self.x_pows, self.p, self.degree, a)
        };
        for (lane, h) in self.hashers.iter_mut().enumerate() {
            h.update_with(v.get(lane), self.p);
        }
    }

    fn take_vals(&self, n: usize) -> Vals<L> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vals<L>) {
        self.pool.give(v);
    }

    /// `k` with [`ProverKernel`], the hashes at its scale meanwhile. Without `FORMS`, the values that
    /// it gives back are then made homogeneous, one product each, so that the kernel's code is
    /// compiled once for both.
    #[inline(always)]
    fn run_kernel<K: Kernel<L>>(&mut self, k: K) -> K::Output {
        let (p, d) = (self.p, self.degree as usize);
        for (lane, h) in self.hashers.iter_mut().enumerate() {
            h.scale_with(self.x_inv_pows[d].get(lane), p);
        }
        let mut kernel = ProverKernel {
            v: self.v,
            w: self.w,
            x_inv: self.x_inv,
            x_inv_pows: &self.x_inv_pows,
            ones: &self.ones,
            degree: self.degree,
            hashers: &mut self.hashers,
            pool: &self.pool,
            p,
        };
        let mut out = p.run_kernel(k, &mut kernel);
        for (lane, h) in self.hashers.iter_mut().enumerate() {
            h.scale_with(self.x_pows[d].get(lane), p);
        }
        if !FORMS {
            for v in out.values_mut() {
                if v.is_dehom() {
                    let e = v.degree();
                    *v = Val {
                        v: v.v.mul_with(self.x_pows[e as usize], p),
                        deg: e,
                    };
                }
            }
        }
        out
    }

    outer_operations!(FORMS);
}

/// [`ProverPass`] for a kernel: dehomogenized, bit `i` is $`w_i + v_i x^{-1}`$. It holds copies of
/// what its loops read, rather than a reference to the pass.
pub(crate) struct ProverKernel<'s, L: LanesWith, P: Products<L::F>> {
    v: &'s [L::F],
    w: &'s [u8],
    x_inv: L,
    x_inv_pows: &'s [L],
    ones: &'s [L],
    degree: u32,
    hashers: &'s mut [ZkHasher<L::F>],
    pool: &'s Pool<L>,
    p: P,
}

impl<L: LanesWith, P: Products<L::F>> Sealed for ProverKernel<'_, L, P> {}

impl<L: LanesWith, P: Products<L::F>> Eval for ProverKernel<'_, L, P> {
    type F = L::F;
    type L = L;

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<L> {
        // w_i + v_i·x⁻¹, without a branch on the witness bit
        let bit = x_if_bit(L::F::ONE, self.w[i / 8], i % 8);
        Val {
            v: self.x_inv.scale_with(self.v[i], self.p).plus(bit),
            deg: 1 | DEHOM,
        }
    }

    /// $`\sum_b \beta^b w_b + x^{-1} \sum_b \beta^b v_b`$: one product at each point.
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<L> {
        let tags = embed_tags(&self.v[start..start + 8], self.p);
        Val {
            v: self
                .x_inv
                .scale_with(tags, self.p)
                .plus(byte_term(&L::F::BETA, self.w, start)),
            deg: 1 | DEHOM,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[L] {
        self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<L>) {
        debug_assert!(
            a.degree() <= self.degree,
            "a constraint of degree {} > {}",
            a.degree(),
            self.degree
        );
        debug_assert!(dehomogenized(&a), "a value of the caller");
        for (lane, h) in self.hashers.iter_mut().enumerate() {
            h.update_with(a.v.get(lane), self.p);
        }
    }

    fn take_vals(&self, n: usize) -> Vals<L> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vals<L>) {
        self.pool.give(v);
    }

    kernel_operations!();
}

/// The inverses of the nonzero elements `xs` with one inversion and $`3(n - 1)`$ products
/// (Montgomery's trick): an inversion costs about 250 products.
pub(crate) fn batch_inverse<F: Field, P: Products<F>>(xs: &[F], p: P) -> Vec<F> {
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = F::ONE;
    for &x in xs {
        acc = p.mul(acc, x);
        prefix.push(acc);
    }
    let mut inv = acc.inv();
    let mut out = vec![F::ZERO; xs.len()];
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

/// The verifier's evaluation at $`\Delta \ne 0`$ with the products `p`, for a statement's code:
/// [`VerifierEval`] with the values of kernels dehomogenized ([`VerifierKernel`]).
pub(crate) struct VerifierPass<'a, F: Field, P: Products<F>> {
    q: &'a [F],
    delta_inv: F,
    /// $`\Delta^0, \dots, \Delta^d`$.
    x_pows: Vec<F>,
    /// $`\Delta^0, \dots, \Delta^{-d}`$.
    x_inv_pows: Vec<F>,
    degree: u32,
    ones: Vec<F>,
    hasher: ZkHasher<F>,
    p: P,
    /// The vectors of values given back, reused ([`Eval::take_vals`]): public values, which the
    /// pool spares an allocation each, and does not wipe.
    pool: Pool<F>,
}

impl<'a, F: Field, P: Products<F>> VerifierPass<'a, F, P> {
    /// The evaluation at `delta` of the keys `q`, or `None` if `delta` is zero.
    pub(crate) fn new(
        q: &'a [F],
        delta: F,
        degree: u32,
        hasher: ZkHasher<F>,
        p: P,
    ) -> Option<Self> {
        (delta != F::ZERO).then(|| {
            let delta_inv = delta.inv();
            Self {
                q,
                delta_inv,
                x_pows: powers_with(delta, degree, p),
                x_inv_pows: powers_with(delta_inv, degree, p),
                degree,
                ones: vec![F::ONE; degree as usize + 1],
                hasher,
                p,
                pool: Pool::public(),
            }
        })
    }

    /// The hash of the constraints so far (its linear part).
    pub(crate) fn hash(&self) -> F {
        self.hasher.linear_with(self.p)
    }
}

impl<F: Field, P: Products<F>> Sealed for VerifierPass<'_, F, P> {}

impl<F: Field, P: Products<F>> Eval for VerifierPass<'_, F, P> {
    type F = F;
    type L = F;

    fn take_vals(&self, n: usize) -> Vals<F> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vals<F>) {
        self.pool.give(v);
    }

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<F> {
        Val {
            v: self.q[i],
            deg: 1,
        }
    }

    /// $`\sum_b \beta^b q_b`$.
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<F> {
        Val {
            v: embed_tags(&self.q[start..start + 8], self.p),
            deg: 1,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[F] {
        &self.x_pows
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<F>) {
        debug_assert!(
            a.degree() <= self.degree,
            "a constraint of degree {} > {}",
            a.degree(),
            self.degree
        );
        let v = outer_constraint(&self.x_pows, self.p, self.degree, a);
        self.hasher.update_with(v, self.p);
    }

    /// `k` with [`VerifierKernel`], the hash at its scale meanwhile.
    #[inline(always)]
    fn run_kernel<K: Kernel<F>>(&mut self, k: K) -> K::Output {
        let (p, d) = (self.p, self.degree as usize);
        self.hasher.scale_with(self.x_inv_pows[d], p);
        let mut kernel = VerifierKernel {
            q: self.q,
            delta_inv: self.delta_inv,
            x_inv_pows: &self.x_inv_pows,
            ones: &self.ones,
            degree: self.degree,
            hasher: &mut self.hasher,
            p,
            pool: &self.pool,
        };
        let out = p.run_kernel(k, &mut kernel);
        self.hasher.scale_with(self.x_pows[d], p);
        out
    }

    outer_operations!(true);
}

/// [`VerifierPass`] for a kernel: dehomogenized, bit `i` is $`q_i \Delta^{-1}`$, with copies of
/// what its loops read, as [`ProverKernel`].
pub(crate) struct VerifierKernel<'s, F: Field, P: Products<F>> {
    q: &'s [F],
    delta_inv: F,
    x_inv_pows: &'s [F],
    ones: &'s [F],
    degree: u32,
    hasher: &'s mut ZkHasher<F>,
    p: P,
    pool: &'s Pool<F>,
}

impl<F: Field, P: Products<F>> Sealed for VerifierKernel<'_, F, P> {}

impl<F: Field, P: Products<F>> Eval for VerifierKernel<'_, F, P> {
    type F = F;
    type L = F;

    fn take_vals(&self, n: usize) -> Vals<F> {
        self.pool.take(n)
    }

    fn give_vals(&self, v: Vals<F>) {
        self.pool.give(v);
    }

    #[inline(always)]
    fn bit(&self, i: usize) -> Val<F> {
        Val {
            v: self.p.mul(self.q[i], self.delta_inv),
            deg: 1 | DEHOM,
        }
    }

    /// $`\Delta^{-1} \sum_b \beta^b q_b`$.
    #[inline(always)]
    fn byte(&self, start: usize) -> Val<F> {
        Val {
            v: self.p.mul(
                embed_tags(&self.q[start..start + 8], self.p),
                self.delta_inv,
            ),
            deg: 1 | DEHOM,
        }
    }

    fn degree(&self) -> u32 {
        self.degree
    }

    #[inline(always)]
    fn x_powers(&self) -> &[F] {
        self.ones
    }

    #[inline(always)]
    fn constrain_zero(&mut self, a: Val<F>) {
        debug_assert!(
            a.degree() <= self.degree,
            "a constraint of degree {} > {}",
            a.degree(),
            self.degree
        );
        debug_assert!(dehomogenized(&a), "a value of the caller");
        self.hasher.update_with(a.v, self.p);
    }

    kernel_operations!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::level::L128;
    use crate::uhash::{ZK_HASH_SEED_BYTES, ZkHashKey};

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
            let mut check = CheckEval::<Gf128>::new(&[], 1);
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

    /// The same in the larger fields, with values whose only bit is in their top limb.
    #[test]
    fn check_finds_a_failure_in_the_top_limb() {
        fn at<F: Field>() {
            let mut top = vec![0u8; F::BYTES];
            *top.last_mut().expect("a byte") = 0x80;
            let top = F::from_le_slice(&top);
            for (values, expected) in [
                (vec![F::ZERO, F::ZERO], None),
                (vec![F::ZERO, top, F::ZERO], Some(1)),
                (vec![F::ZERO, F::ZERO, top], Some(2)),
            ] {
                let mut check = CheckEval::<F>::new(&[], 1);
                for &v in &values {
                    check.constrain_zero(Val { v, deg: 1 });
                }
                assert_eq!(check.first_failure(), expected);
            }
        }
        at::<Gf128>();
        at::<crate::field::Gf192>();
        at::<crate::field::Gf256>();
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
        let key = ZkHashKey::<Gf128>::new(&sd);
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
        let mut check = CheckEval::<Gf128>::new(&w, d);
        system(&mut check);
        assert_eq!(check.count(), 3);
        assert_eq!(check.first_failure(), None);

        let mut ver = VerifierEval::<Gf128>::new(&q, delta, d, key.start());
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
        type Prepared<L: Level> = ();
        fn witness_bits(&self) -> usize {
            320 + crate::gadgets::keccak::Layout::DEGREE_16.committed_bits()
        }
        fn degree(&self) -> usize {
            16
        }
        fn write_public(&self, _: &mut Vec<u8>) {}
        fn prepare<L: Level>(&self, _: &Challenge<L>) {}
        fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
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
        type Prepared<L: Level> = ();
        fn witness_bits(&self) -> usize {
            16
        }
        fn degree(&self) -> usize {
            5
        }
        fn write_public(&self, _: &mut Vec<u8>) {}
        fn prepare<L: Level>(&self, _: &Challenge<L>) {}
        fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
            let (a, b, c) = (e.bit(0), e.bit(1), e.bit(2));
            let ac = e.mul(a, c);
            let t = e.add(ac, a);
            e.constrain_zero(t);
            let abc = e.mul(e.mul(a, b), c);
            let t = e.add(abc, e.scale(b, Field::embed(0x77)));
            e.constrain_zero(t);
            let t = e.add(e.not(b), e.constant(Field::embed(5)));
            e.constrain_zero(t);
            let byte = e.byte(8);
            let t = e.mul(e.mul(byte, byte), e.lift(e.not(e.bit(3)), 2));
            e.constrain_zero(t);
        }
    }

    /// A kernel that takes three values of its caller and makes values of degrees 0 to 4 from them
    /// and from committed bits and a byte, with a constraint of its own. In the evaluators of
    /// `prove` and `verify` it runs dehomogenized.
    struct Mix<'a, L> {
        inputs: &'a [Val<L>],
    }

    impl<L: Lanes> Kernel<L> for Mix<'_, L> {
        type Output = Vals<L>;
        fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) -> Vals<L> {
            let inputs: Vec<Val<L>> = self.inputs.iter().map(|&v| e.kernel_input(v)).collect();
            let (a, b) = (e.bit(4), e.byte(8));
            let mut out = e.take_vals(8);
            out.push(e.constant(Field::embed(3)));
            out.push(a);
            out.push(e.add(b, e.not(a)));
            out.push(e.mul(e.not(a), inputs[0]));
            out.push(e.lift(e.add(inputs[1], e.bit(5)), 3));
            out.push(e.mul(e.mul(a, b), e.lifted_constant(Field::embed(6), 2)));
            out.push(e.add(inputs[2], e.constant(Field::embed(7))));
            e.constrain_zero(e.add(e.mul(a, inputs[1]), b));
            out
        }
    }

    /// The values of a kernel with a statement's own in every combination of forms, degrees and
    /// order, and passed to a second kernel.
    struct Mixed;

    impl Statement for Mixed {
        type Prepared<L: Level> = ();
        fn witness_bits(&self) -> usize {
            24
        }
        fn degree(&self) -> usize {
            9
        }
        fn write_public(&self, _: &mut Vec<u8>) {}
        fn prepare<L: Level>(&self, _: &Challenge<L>) {}
        fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
            let (a, b, c) = (e.bit(0), e.bit(1), e.bit(2));
            let ab = e.mul(a, b);
            let c3 = e.lift(c, 3);
            let out = e.run_kernel(Mix {
                inputs: &[a, ab, c3],
            });
            // the degrees, whatever the form of the values
            let degrees: Vec<u32> = out.iter().map(Val::degree).collect();
            assert_eq!(degrees, [0, 1, 1, 2, 3, 4, 3]);
            let own = [
                e.constant(Field::embed(11)),
                a,
                e.not(b),
                ab,
                c3,
                e.byte(16),
                e.lift(e.constant(Field::embed(13)), 2),
                e.lifted_constant(Field::embed(17), 2),
            ];
            for &o in &out {
                for &h in &own {
                    e.constrain_zero(e.add(o, h));
                    e.constrain_zero(e.add(h, o));
                    e.constrain_zero(e.mul(o, h));
                    e.constrain_zero(e.mul(h, o));
                }
                e.constrain_zero(e.not(o));
                e.constrain_zero(e.scale(o, Field::embed(0x55)));
                e.constrain_zero(e.lift(o, 9));
                e.constrain_zero(e.add(e.lift(o, 5), ab));
            }
            e.constrain_zero(e.add(out[1], out[4]));
            e.constrain_zero(e.mul(out[3], out[5]));
            let again = e.run_kernel(Mix {
                inputs: &[out[1], out[3], out[4]],
            });
            for &o in &again {
                e.constrain_zero(e.add(o, c));
            }
            e.give_vals(again);
            e.give_vals(out);
        }
    }

    /// The evaluators of `prove` and `verify` (a statement's code homogeneous, kernels
    /// dehomogenized, with the products of a backend) give what the homogeneous ones give: the
    /// prover's hashes at four nonzero points and at one, the verifier's hash at Δ, and the plain
    /// check's verdict. At the level `L`, in its field.
    struct Agree<'a, S: Statement, L: Level> {
        st: &'a S,
        w: &'a [u8],
        v: &'a [L::Field],
        delta: L::Field,
        key: ZkHashKey<L::Field>,
    }

    impl<S: Statement, L: Level> crate::field::WithProducts<L::Field> for Agree<'_, S, L> {
        type Output = ();
        fn run<P: Products<L::Field>>(self, p: P) {
            let zero = vec![0; crate::uhash::wide::zk_hash_seed_bytes::<L::Field>()];
            let prepared = self
                .st
                .prepare(&Challenge::<L>::from_slice(&zero).expect("a challenge"));
            let d = self.st.degree() as u32;
            let f = <L::Field as Field>::from_u64;
            let x = L4([f(1), f(2), Field::embed(7), f(0x1234_5678)]);
            let mut old = ProverEval::new(self.v, self.w, x, d, self.key.start());
            self.st.constraints::<L, _>(&prepared, &mut old);
            let mut new = ProverPass::<_, _, true>::new(self.v, self.w, x, d, self.key.start(), p);
            self.st.constraints::<L, _>(&prepared, &mut new);
            assert_eq!(*old.hashes(), *new.hashes(), "four points");
            let mut plain =
                ProverPass::<_, _, false>::new(self.v, self.w, x, d, self.key.start(), p);
            self.st.constraints::<L, _>(&prepared, &mut plain);
            assert_eq!(
                *old.hashes(),
                *plain.hashes(),
                "four points, homogeneous only"
            );
            let x = f(9);
            let mut old = ProverEval::new(self.v, self.w, x, d, self.key.start());
            self.st.constraints::<L, _>(&prepared, &mut old);
            let mut new = ProverPass::<_, _, true>::new(self.v, self.w, x, d, self.key.start(), p);
            self.st.constraints::<L, _>(&prepared, &mut new);
            assert_eq!(*old.hashes(), *new.hashes(), "one point");
            let mut plain =
                ProverPass::<_, _, false>::new(self.v, self.w, x, d, self.key.start(), p);
            self.st.constraints::<L, _>(&prepared, &mut plain);
            assert_eq!(
                *old.hashes(),
                *plain.hashes(),
                "one point, homogeneous only"
            );
            let mut old = VerifierEval::new(self.v, self.delta, d, self.key.start());
            self.st.constraints::<L, _>(&prepared, &mut old);
            let mut new = VerifierPass::new(self.v, self.delta, d, self.key.start(), p)
                .expect("Δ is not zero");
            self.st.constraints::<L, _>(&prepared, &mut new);
            assert_eq!(old.hash(), new.hash(), "verifier");
            assert!(
                VerifierPass::new(self.v, <L::Field as Field>::ZERO, d, self.key.start(), p)
                    .is_none()
            );
            let mut old = CheckEval::<L::Field>::new(self.w, d);
            self.st.constraints::<L, _>(&prepared, &mut old);
            let mut new = CheckPass::new(self.w, d, p);
            self.st.constraints::<L, _>(&prepared, &mut new);
            assert_eq!(old.first_failure(), new.first_failure(), "plain check");
        }
    }

    /// The plain check finds whether a statement runs kernels.
    #[test]
    fn the_plain_check_finds_kernels() {
        struct Finds;
        impl crate::field::WithProducts for Finds {
            type Output = ();
            fn run<P: Products>(self, p: P) {
                let w = [0x5au8; 3];
                let mut check = CheckPass::new(&w, Small.degree() as u32, p);
                Small.constraints::<L128, _>(&(), &mut check);
                assert!(!check.ran_kernels(), "a statement without gadgets");
                let mut check = CheckPass::new(&w, Mixed.degree() as u32, p);
                Mixed.constraints::<L128, _>(&(), &mut check);
                assert!(check.ran_kernels(), "a statement with kernels");
            }
        }
        crate::field::WithProducts::run(Finds, crate::field::PortableProducts);
        crate::field::with_products(Finds);
    }

    /// The inputs of [`Agree`] at the level `L`: the witnesses of the three statements (small,
    /// permutation, mixed), the tags and Δ.
    struct Inputs<L: Level>(Vec<u8>, Vec<u8>, Vec<u8>, Vec<L::Field>, L::Field);

    /// [`Inputs`] from a fixed seed.
    fn inputs<L: Level>() -> Inputs<L> {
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
        let bytes = <L::Field as Field>::BYTES;
        let mut element = || {
            let b: Vec<u8> = (0..bytes).map(|_| next() as u8).collect();
            <L::Field as Field>::from_le_slice(&b)
        };
        let tags: Vec<L::Field> = (0..Permutation16.witness_bits())
            .map(|_| element())
            .collect();
        let delta = element();
        let mixed_w: Vec<u8> = (0..3).map(|_| next() as u8).collect();
        Inputs(small_w, perm_w, mixed_w, tags, delta)
    }

    #[test]
    fn dehomogenized_evaluators_agree_with_the_homogeneous_ones() {
        use crate::field::{PlainProducts, PortableProducts, WithProducts, with_products};
        let key = ZkHashKey::<Gf128>::new(&[0x5a; ZK_HASH_SEED_BYTES]);
        let Inputs(small_w, perm_w, mixed_w, tags, delta) = inputs::<L128>();
        for products in 0..2 {
            let small = Agree::<_, L128> {
                st: &Small,
                w: &small_w,
                v: &tags,
                delta,
                key,
            };
            let perm = Agree::<_, L128> {
                st: &Permutation16,
                w: &perm_w,
                v: &tags,
                delta,
                key,
            };
            let mixed = Agree::<_, L128> {
                st: &Mixed,
                w: &mixed_w,
                v: &tags,
                delta,
                key,
            };
            if products == 0 {
                small.run(PortableProducts);
                perm.run(PortableProducts);
                mixed.run(PortableProducts);
            } else {
                with_products(small);
                with_products(perm);
                with_products(mixed);
            }
        }
        // with the plain products, and with those of this processor that `prove` and `verify` use
        fn wide<L: Level>() {
            let seed = vec![0x5a; crate::uhash::wide::zk_hash_seed_bytes::<L::Field>()];
            let key = ZkHashKey::<L::Field>::new(&seed);
            let Inputs(small_w, perm_w, mixed_w, tags, delta) = inputs::<L>();
            for detected in [false, true] {
                let small = Agree::<_, L> {
                    st: &Small,
                    w: &small_w,
                    v: &tags,
                    delta,
                    key,
                };
                let perm = Agree::<_, L> {
                    st: &Permutation16,
                    w: &perm_w,
                    v: &tags,
                    delta,
                    key,
                };
                let mixed = Agree::<_, L> {
                    st: &Mixed,
                    w: &mixed_w,
                    v: &tags,
                    delta,
                    key,
                };
                if detected {
                    <L::Field as Field>::with_products(small);
                    <L::Field as Field>::with_products(perm);
                    <L::Field as Field>::with_products(mixed);
                } else {
                    small.run(PlainProducts);
                    perm.run(PlainProducts);
                    mixed.run(PlainProducts);
                }
            }
        }
        wide::<crate::level::L192>();
        wide::<crate::level::L256>();
    }
}
