//! Statements, witnesses and a deterministic random number generator shared by the tests that pin
//! proofs, check the wiping of the evaluators and run the constant-time check.
//!
//! Every statement gives back to the evaluator the vectors that it takes and that the gadgets
//! return ([`Eval::give_vals`]), and builds its inputs without allocating, so that what a prover's
//! evaluation frees is the evaluator's alone.

// Each test uses a part of this module, a private module of each test.
#![allow(dead_code, unreachable_pub)]

use shake::{
    Shake128, Shake128Reader, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use uov::{Params, PublicKey, Signature};
use voleith::{
    Challenge, Eval, Field, Level, PublicStream, Statement,
    gadgets::{
        keccak::{Byte, Layout, constrain_permutation, shake256_block, shake256_input},
        uov::{combine, constrain, embed_bits},
    },
};

/// A deterministic random number generator: SHAKE128 of a label. Its output depends on the label
/// alone, not on the algorithms of `rand`, so that pinned outputs stay valid across its versions.
pub struct ShakeRng(Shake128Reader);

impl ShakeRng {
    /// The generator of `label`.
    pub fn new(label: &str) -> Self {
        let mut h = Shake128::default();
        h.update(b"voleith/tests/rng");
        h.update(&(label.len() as u64).to_le_bytes());
        h.update(label.as_bytes());
        Self(h.finalize_xof())
    }

    /// The next `N` bytes.
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.0.read(&mut out);
        out
    }
}

impl rand_core::TryRng for ShakeRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes(self.bytes()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes(self.bytes()))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for ShakeRng {}

/// Public values that a statement prepares, wiped when they are dropped: a statement's own
/// allocations are its own, and these statements leave nothing in what they free, so that
/// `tests/wipe.rs` can ask the same of a whole proof.
pub struct Wiped<T: Copy>(pub Vec<T>);

impl<T: Copy> Drop for Wiped<T> {
    fn drop(&mut self) {
        side_channel_toolkit::wipe::wipe_vec(&mut self.0);
    }
}

impl<T: Copy> core::ops::Deref for Wiped<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

/// The first `n` bytes of SHAKE256 of `input`.
pub fn shake256(input: &[u8], n: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(input);
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

/// `groups` products of `degree` bits: witness group `g` is `x_{g,1}, …, x_{g,d}, y_g, z_g`, and
/// the constraints `Π_j x_{g,j} + y_g = 0`, `(x_{g,1} + 1) · x_{g,2} + z_g = 0` and
/// `x_{g,1} + x_{g,1} + 0 = 0` (a public bit). The witness is padded to bytes.
pub struct Products {
    /// The degree of the products.
    pub degree: usize,
    /// The number of groups.
    pub groups: usize,
}

impl Products {
    fn group_bits(&self) -> usize {
        self.degree + 2
    }

    /// A satisfying witness, its free bits from `rng`.
    pub fn witness(&self, rng: &mut ShakeRng) -> Vec<u8> {
        let mut bits = vec![0u8; self.witness_bits()];
        for g in 0..self.groups {
            let base = g * self.group_bits();
            let mut product = 1u8;
            for j in 0..self.degree {
                let b = rng.bytes::<1>()[0] & 1;
                bits[base + j] = b;
                product &= b;
            }
            bits[base + self.degree] = product;
            bits[base + self.degree + 1] = (bits[base] ^ 1) & bits[base + 1];
        }
        let mut out = vec![0u8; bits.len() / 8];
        for (i, &b) in bits.iter().enumerate() {
            out[i / 8] |= b << (i % 8);
        }
        out
    }
}

impl Statement for Products {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        (self.groups * self.group_bits()).div_ceil(8) * 8
    }

    fn degree(&self) -> usize {
        self.degree
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.reserve(13 + 16);
        out.extend_from_slice(b"test/products");
        out.extend_from_slice(&(self.degree as u64).to_le_bytes());
        out.extend_from_slice(&(self.groups as u64).to_le_bytes());
    }

    fn prepare<L: Level>(&self, _chall2: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        for g in 0..self.groups {
            let base = g * self.group_bits();
            let mut product = e.bit(base);
            for j in 1..self.degree {
                product = e.mul(product, e.bit(base + j));
            }
            let c = e.add(product, e.bit(base + self.degree));
            e.constrain_zero(c);
            let t = e.mul(e.not(e.bit(base)), e.bit(base + 1));
            let c = e.add(t, e.bit(base + self.degree + 1));
            e.constrain_zero(c);
            let zero = e.constant_bit(0);
            let c = e.add(e.add(e.bit(base), e.bit(base)), zero);
            e.constrain_zero(c);
        }
    }
}

/// `n` triples of committed bytes `(a, b, c)` with `c = a·b` in GF(2⁸): their products combined
/// with challenge coefficients into one constraint, and each on its own.
pub struct ByteProducts {
    /// The number of triples.
    pub n: usize,
}

impl ByteProducts {
    /// A satisfying witness, its factors from `rng`.
    pub fn witness(&self, rng: &mut ShakeRng) -> Vec<u8> {
        (0..self.n)
            .flat_map(|_| {
                let [a, b] = rng.bytes::<2>();
                [a, b, uov::field::mul(a, b)]
            })
            .collect()
    }
}

impl Statement for ByteProducts {
    type Prepared<L: Level> = Wiped<L::Field>;

    fn witness_bits(&self) -> usize {
        24 * self.n
    }

    fn degree(&self) -> usize {
        2
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.reserve(18 + 8);
        out.extend_from_slice(b"test/byte-products");
        out.extend_from_slice(&(self.n as u64).to_le_bytes());
    }

    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Wiped<L::Field> {
        Wiped(chall2.coefficients(b"test/byte-products", self.n))
    }

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, gamma: &Wiped<L::Field>, e: &mut E) {
        let mut acc = e.constant(L::Field::ZERO);
        for (i, &g) in gamma.iter().enumerate() {
            let (a, b, c) = (e.byte(24 * i), e.byte(24 * i + 8), e.byte(24 * i + 16));
            let t = e.add(e.mul(a, b), c);
            acc = e.add(acc, e.scale(t, g));
        }
        e.constrain_zero(acc);
        for i in 0..self.n {
            let (a, b, c) = (e.byte(24 * i), e.byte(24 * i + 8), e.byte(24 * i + 16));
            let t = e.add(e.mul(a, b), c);
            e.constrain_zero(t);
        }
    }
}

/// The bytes of a SHAKE256 preimage.
pub const X_BYTES: usize = 40;

/// Knowledge of a 40-byte `x` with `SHAKE256(x)[..32] = y`.
pub struct Preimage {
    /// The layout of the committed states.
    pub layout: Layout,
    /// The image.
    pub y: [u8; 32],
}

impl Preimage {
    /// The statement of `x` and its witness.
    pub fn new(layout: Layout, x: &[u8; X_BYTES]) -> (Self, Vec<u8>) {
        let y = shake256(x, 32).try_into().expect("32 bytes");
        let st = Self { layout, y };
        let mut w = vec![0u8; st.witness_bits() / 8];
        w[..X_BYTES].copy_from_slice(x);
        layout.write_witness(&shake256_block(x), &mut w, 8 * X_BYTES);
        (st, w)
    }
}

impl Statement for Preimage {
    type Prepared<L: Level> = ();

    fn witness_bits(&self) -> usize {
        8 * X_BYTES + self.layout.committed_bits()
    }

    fn degree(&self) -> usize {
        self.layout.degree()
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.reserve(22 + 1 + self.y.len());
        out.extend_from_slice(b"test/shake256-preimage");
        out.push(self.layout.degree() as u8);
        out.extend_from_slice(&self.y);
    }

    fn prepare<L: Level>(&self, _c: &Challenge<L>) {}

    fn constraints<L: Level, E: Eval<F = L::Field>>(&self, _: &(), e: &mut E) {
        let input: [Byte; X_BYTES] = core::array::from_fn(|i| Byte::Witness(8 * i));
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.layout, state, 8 * X_BYTES, 256);
        for (i, v) in out.iter().enumerate() {
            let bit = e.constant_bit((self.y[i / 8] >> (i % 8)) & 1);
            let c = e.add(*v, bit);
            e.constrain_zero(c);
        }
        e.give_vals(out);
    }
}

/// A UOV key pair's public key, a message and its signature, from fixed seeds.
pub struct UovFixture {
    /// The expanded public key.
    pub pk: PublicKey,
    /// The signed message.
    pub msg: [u8; 32],
    /// The signature.
    pub sig: Signature,
}

impl UovFixture {
    /// The fixture of `label` under uov-Ip.
    pub fn new(label: &str) -> Self {
        Self::with_params(label, &Params::IP)
    }

    /// The fixture of `label` under the parameters `params`.
    pub fn with_params(label: &str, params: &Params) -> Self {
        let mut rng = ShakeRng::new(label);
        let pair = uov::keygen_from_seed(params, &rng.bytes::<32>());
        let msg = rng.bytes::<32>();
        let sig = pair
            .secret
            .sign_with_salt(&msg, &rng.bytes::<16>())
            .expect("a signature");
        Self {
            pk: pair.public.expand(),
            msg,
            sig,
        }
    }
}

/// Knowledge of `s` with `P(s) = t` for a public target `t`: the UOV equation alone, degree 2.
pub struct UovEquation<'a> {
    /// The public key.
    pub pk: &'a PublicKey,
    /// The target.
    pub t: Vec<u8>,
    /// The encoding of the key, made once.
    pk_bytes: Vec<u8>,
}

impl<'a> UovEquation<'a> {
    /// The statement of the fixture's signature and its witness, `s`.
    pub fn new(f: &'a UovFixture) -> (Self, Vec<u8>) {
        let t = uov::target(f.pk.params(), &f.msg, f.sig.salt());
        let pk_bytes = f.pk.to_bytes();
        (
            Self {
                pk: &f.pk,
                t,
                pk_bytes,
            },
            f.sig.s().to_vec(),
        )
    }
}

impl Statement for UovEquation<'_> {
    type Prepared<L: Level> = (Wiped<L::Field>, Wiped<L::Field>);

    fn witness_bits(&self) -> usize {
        8 * self.pk.params().n()
    }

    fn degree(&self) -> usize {
        2
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.reserve(17 + self.pk_bytes.len() + self.t.len());
        self.stream_public(&mut PublicStream::new(&mut |piece| {
            out.extend_from_slice(piece)
        }));
    }

    // the key hashed where it is, rather than copied into the encoding
    fn public_len(&self) -> Option<usize> {
        Some(17 + self.pk_bytes.len() + self.t.len())
    }

    fn stream_public(&self, out: &mut PublicStream<'_>) {
        out.write(b"test/uov-preimage");
        out.write(&self.pk_bytes);
        out.write(&self.t);
    }

    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Self::Prepared<L> {
        let gamma = chall2.coefficients(b"test/uov", self.pk.params().m());
        let combined = combine(self.pk, &gamma);
        (Wiped(gamma), Wiped(combined))
    }

    fn constraints<L: Level, E: Eval<F = L::Field>>(
        &self,
        (gamma, combined): &Self::Prepared<L>,
        e: &mut E,
    ) {
        let mut target = e.take_vals(self.t.len());
        target.extend(self.t.iter().map(|&b| e.constant(L::Field::embed(b))));
        constrain(e, self.pk.params().n(), combined, 0, gamma, &target);
        e.give_vals(target);
    }
}

/// The UOV verification circuit: knowledge of `(msg, salt, s)` with
/// `P(s) = SHAKE256(msg ‖ salt)[..m]`, `msg` of 32 bytes. The target is internal to the proof.
pub struct UovCircuit<'a> {
    /// The public key.
    pub pk: &'a PublicKey,
    /// The layout of the committed states of SHAKE256.
    pub layout: Layout,
    /// The encoding of the key, made once.
    pk_bytes: Vec<u8>,
}

impl<'a> UovCircuit<'a> {
    const MSG: usize = 0;
    const SALT: usize = 8 * 32;
    const S: usize = 8 * 48;

    fn states(&self) -> usize {
        Self::S + 8 * self.pk.params().n()
    }

    /// The statement under `layout` and its witness for the fixture's signature.
    pub fn new(f: &'a UovFixture, layout: Layout) -> (Self, Vec<u8>) {
        let st = Self {
            pk: &f.pk,
            layout,
            pk_bytes: f.pk.to_bytes(),
        };
        let mut w = vec![0u8; st.witness_bits() / 8];
        let n = f.pk.params().n();
        w[..32].copy_from_slice(&f.msg);
        w[32..48].copy_from_slice(f.sig.salt());
        w[48..48 + n].copy_from_slice(f.sig.s());
        let mut input = [0u8; 48];
        input[..32].copy_from_slice(&f.msg);
        input[32..].copy_from_slice(f.sig.salt());
        layout.write_witness(&shake256_block(&input), &mut w, st.states());
        (st, w)
    }
}

impl Statement for UovCircuit<'_> {
    type Prepared<L: Level> = (Wiped<L::Field>, Wiped<L::Field>);

    fn witness_bits(&self) -> usize {
        self.states() + self.layout.committed_bits()
    }

    fn degree(&self) -> usize {
        self.layout.degree()
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        out.reserve(21 + 1 + self.pk_bytes.len());
        self.stream_public(&mut PublicStream::new(&mut |piece| {
            out.extend_from_slice(piece)
        }));
    }

    // the key hashed where it is, rather than copied into the encoding
    fn public_len(&self) -> Option<usize> {
        Some(21 + 1 + self.pk_bytes.len())
    }

    fn stream_public(&self, out: &mut PublicStream<'_>) {
        out.write(b"test/uov-verification");
        out.write(&[self.layout.degree() as u8]);
        out.write(&self.pk_bytes);
    }

    fn prepare<L: Level>(&self, chall2: &Challenge<L>) -> Self::Prepared<L> {
        let gamma = chall2.coefficients(b"test/uov", self.pk.params().m());
        let combined = combine(self.pk, &gamma);
        (Wiped(gamma), Wiped(combined))
    }

    fn constraints<L: Level, E: Eval<F = L::Field>>(
        &self,
        (gamma, combined): &Self::Prepared<L>,
        e: &mut E,
    ) {
        let m = self.pk.params().m();
        let input: [Byte; 48] = core::array::from_fn(|i| {
            if i < 32 {
                Byte::Witness(Self::MSG + 8 * i)
            } else {
                Byte::Witness(Self::SALT + 8 * (i - 32))
            }
        });
        let state = shake256_input(e, &input);
        let out = constrain_permutation(e, &self.layout, state, self.states(), 8 * m);
        let mut target = e.take_vals(m);
        target.extend(
            out.as_chunks::<8>()
                .0
                .iter()
                .map(|bits| embed_bits(e, bits)),
        );
        e.give_vals(out);
        constrain(e, self.pk.params().n(), combined, Self::S, gamma, &target);
        e.give_vals(target);
    }
}
