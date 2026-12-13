//! Keccak-f\[1600\] and SHAKE256 in one block, plain and as constraints.
//!
//! # The constraints
//!
//! A round is $`R_r = \iota_r \circ \chi \circ \pi \circ \rho \circ \theta`$: one non-linear layer
//! $`\chi`$ of degree 2 between linear layers, so $`f`$ rounds have degree $`2^f`$, and
//! $`\chi^{-1}`$ (on rows of 5 bits:
//! $`a_i = b_i \oplus \neg b_{i+1} (b_{i+2} \oplus \neg b_{i+3} b_{i+4})`$) has degree 3. The
//! prover commits to some intermediate states. A *segment* $`(f, b)`$ from the previous state
//! $`s`$ (the input, or a committed state) to the next committed state $`s'`$, $`f + b`$ rounds
//! later, checks either $`R^f(s) = s'`$ ($`b = 0`$, degree $`2^f`$) or, for $`b = 1`$,
//! $`\pi \rho \theta (R^f(s)) = \chi^{-1}(\iota(s'))`$ (degree $`\max(2^f, 3)`$): the forward side
//! applies the linear layer of the round that the backward side inverts, so no inverse of
//! $`\theta`$ is needed (vole-mole's "meet just before chi"). After the last committed state,
//! `final_rounds` rounds go forward to the output bits (degree $`2^{\mathit{final\_rounds}}`$),
//! which the caller constrains or uses.
//!
//! [`Layout::DEGREE_2`] commits every state (23 states, degree 2). [`Layout::DEGREE_16`] has four
//! segments `(4, 1)` and four final rounds (4 states, degree 16), the number of states of
//! PoMFRIT's layout, which commits every sixth state and checks
//! $`\mathrm{Round}^4(\mathit{st}_i) = \mathrm{Round}^{-2}(\mathit{st}_{i+6})`$.
//!
//! Bit `i` of a state is bit `i mod 64` of lane `i / 64`, lane `x + 5y`, which is bit `i mod 8`
//! of byte `i / 8` of the sponge's byte string.

use crate::{
    cs::{Eval, Kernel, Lanes, Val, Vals},
    field::Field,
};
use alloc::vec::Vec;

/// The number of rounds of Keccak-f\[1600\].
pub const ROUNDS: usize = 24;
/// Bits of the state.
pub const STATE_BITS: usize = 1600;
/// The rate of SHAKE256 in bytes.
pub const SHAKE256_RATE: usize = 136;

/// The round constants of $`\iota`$.
pub const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The rotation offsets of $`\rho`$, by lane `x + 5y`.
pub const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// A state as 25 lanes.
pub type State = [u64; 25];

/// $`\theta`$, $`\rho`$ and $`\pi`$: the linear layer of a round.
#[inline]
pub fn linear(a: &State) -> State {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    let mut b = [0u64; 25];
    for x in 0..5 {
        let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        for y in 0..5 {
            // π: lane (x, y) goes to (y, 2x + 3y)
            let (nx, ny) = (y, (2 * x + 3 * y) % 5);
            b[nx + 5 * ny] = (a[x + 5 * y] ^ d).rotate_left(RHO[x + 5 * y]);
        }
    }
    b
}

/// $`\chi`$.
#[inline]
pub fn chi(a: &State) -> State {
    let mut b = [0u64; 25];
    for y in 0..5 {
        for x in 0..5 {
            b[x + 5 * y] = a[x + 5 * y] ^ (!a[(x + 1) % 5 + 5 * y] & a[(x + 2) % 5 + 5 * y]);
        }
    }
    b
}

/// $`\chi^{-1}`$, row by row:
/// $`a_i = b_i \oplus \neg b_{i+1} (b_{i+2} \oplus \neg b_{i+3} b_{i+4})`$.
#[inline]
pub fn chi_inverse(b: &State) -> State {
    let mut a = [0u64; 25];
    for y in 0..5 {
        let r = |x: usize| b[x % 5 + 5 * y];
        for x in 0..5 {
            a[x + 5 * y] = r(x) ^ (!r(x + 1) & (r(x + 2) ^ (!r(x + 3) & r(x + 4))));
        }
    }
    a
}

/// Round `r`.
#[inline]
pub fn round(a: &State, r: usize) -> State {
    let mut b = chi(&linear(a));
    b[0] ^= RC[r];
    b
}

/// The state of a byte string of at most 200 bytes (zero padded), little endian per lane.
pub fn state_from_bytes(bytes: &[u8]) -> State {
    let mut padded = [0u8; 200];
    padded[..bytes.len()].copy_from_slice(bytes);
    core::array::from_fn(|i| u64::from_le_bytes(padded[8 * i..8 * i + 8].try_into().expect("8")))
}

/// The 200 bytes of a state.
pub fn state_to_bytes(s: &State) -> [u8; 200] {
    let mut out = [0u8; 200];
    for (i, lane) in s.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// The first block of SHAKE256 of an input of at most 135 bytes: the input, the domain and
/// padding bits `0x1f … 0x80`, and the capacity, as the permutation's input state.
pub fn shake256_block(input: &[u8]) -> State {
    assert!(
        input.len() < SHAKE256_RATE,
        "one block holds at most 135 bytes"
    );
    // the input may be secret (the witness of a proof)
    let mut block = side_channel_toolkit::wipe::Secret::new([0u8; 200]);
    block[..input.len()].copy_from_slice(input);
    block[input.len()] ^= 0x1f;
    block[SHAKE256_RATE - 1] ^= 0x80;
    state_from_bytes(&block[..])
}

/// A layout of committed states: segments $`(f, b)`$, $`b \in \{0, 1\}`$, then `final_rounds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    segments: &'static [(u8, u8)],
    final_rounds: u8,
}

/// Twenty-three segments of one round.
const SEGMENTS_2: [(u8, u8); 23] = [(1, 0); 23];
/// Four segments of four forward rounds meeting one backward round.
const SEGMENTS_16: [(u8, u8); 4] = [(4, 1); 4];

impl Layout {
    /// Every intermediate state committed: 23 states, degree 2.
    pub const DEGREE_2: Self = Self {
        segments: &SEGMENTS_2,
        final_rounds: 1,
    };
    /// Four segments `(4, 1)` and four final rounds: 4 states, degree 16.
    pub const DEGREE_16: Self = Self {
        segments: &SEGMENTS_16,
        final_rounds: 4,
    };

    /// The segments.
    pub fn segments(&self) -> &'static [(u8, u8)] {
        self.segments
    }

    /// The rounds after the last committed state.
    pub fn final_rounds(&self) -> usize {
        self.final_rounds as usize
    }

    /// The number of committed states, each 1600 bits.
    pub fn committed_states(&self) -> usize {
        self.segments.len()
    }

    /// The bits of the committed states.
    pub fn committed_bits(&self) -> usize {
        STATE_BITS * self.committed_states()
    }

    /// The degree of the segment constraints.
    pub fn segment_degree(&self) -> usize {
        self.segments
            .iter()
            .map(|&(f, b)| (1usize << f).max(if b == 1 { 3 } else { 0 }))
            .max()
            .unwrap_or(0)
    }

    /// The degree of the output bits, $`2^{\mathit{final\_rounds}}`$.
    pub fn output_degree(&self) -> usize {
        1 << self.final_rounds
    }

    /// The largest degree of the constraints and outputs.
    pub fn degree(&self) -> usize {
        self.segment_degree().max(self.output_degree())
    }

    /// Whether the rounds add up to 24 and every backward part has one round.
    pub fn is_valid(&self) -> bool {
        let rounds: usize = self.segments.iter().map(|&(f, b)| (f + b) as usize).sum();
        rounds + self.final_rounds as usize == ROUNDS
            && self.segments.iter().all(|&(f, b)| f >= 1 && b <= 1)
    }

    /// The committed states of the permutation of `input`, in order (the witness of the
    /// constraints), and the output state.
    ///
    /// The states are as secret as `input`, and these vectors are not wiped when they are
    /// dropped: [`Layout::write_witness`] writes the states into the witness without them.
    pub fn witness(&self, input: &State) -> (Vec<State>, State) {
        let mut s = *input;
        let mut r = 0;
        let mut committed = Vec::with_capacity(self.segments.len());
        for &(f, b) in self.segments {
            for _ in 0..(f + b) {
                s = round(&s, r);
                r += 1;
            }
            committed.push(s);
        }
        for _ in 0..self.final_rounds {
            s = round(&s, r);
            r += 1;
        }
        (committed, s)
    }

    /// Writes the committed states of the permutation of `input` into `witness`, state `k` at
    /// bit `offset + 1600 k` ([`write_state`], `offset` a multiple of 8): the witness of the
    /// constraints, as [`Layout::witness`] gives it, without a copy on the heap. With the feature
    /// `zeroize`, 4 KiB of stack below the caller's frame are overwritten afterwards, where the
    /// rounds left copies of the states. `input` is the caller's to wipe.
    pub fn write_witness(&self, input: &State, witness: &mut [u8], offset: usize) {
        self.write_witness_inner(input, witness, offset);
        side_channel_toolkit::wipe::wipe_stack_after::<WITNESS_STACK_WIPE>();
    }

    #[inline(never)]
    fn write_witness_inner(&self, input: &State, witness: &mut [u8], offset: usize) {
        let mut s = *input;
        let mut r = 0;
        for (k, &(f, b)) in self.segments.iter().enumerate() {
            for _ in 0..(f + b) {
                s = round(&s, r);
                r += 1;
            }
            write_state(witness, offset + STATE_BITS * k, &s);
        }
        zeroize::Zeroize::zeroize(&mut s);
    }
}

/// The bytes of stack that [`Layout::write_witness`] overwrites after the rounds, several times
/// what it uses (`examples/stack_depth.rs`).
const WITNESS_STACK_WIPE: usize = 4 * 1024;

/// Packs the 1600 bits of a state into 200 bytes of a witness at bit offset `offset` (a
/// multiple of 8).
pub fn write_state(witness: &mut [u8], offset: usize, s: &State) {
    debug_assert!(offset.is_multiple_of(8));
    witness[offset / 8..offset / 8 + 200].copy_from_slice(&state_to_bytes(s));
}

/// For each output position of $`\rho`$ and $`\pi`$, the input lane and bit: output lane
/// $`(X, Y)`$ comes from input lane $`(x, y) = (X + 3Y \bmod 5, X)`$ ($`\pi`$ sends $`(x, y)`$ to
/// $`(y, 2x + 3y)`$), rotated by `RHO[x + 5y]`.
const fn rho_pi_sources() -> [(u16, u8); STATE_BITS] {
    let mut out = [(0u16, 0u8); STATE_BITS];
    let mut i = 0;
    while i < STATE_BITS {
        let (lane, nz) = (i / 64, i % 64);
        let (big_x, big_y) = (lane % 5, lane / 5);
        let (x, y) = ((big_x + 3 * big_y) % 5, big_x);
        let src_lane = x + 5 * y;
        let z = (nz + 64 - RHO[src_lane] as usize % 64) % 64;
        out[i] = ((64 * src_lane + z) as u16, x as u8);
        i += 1;
    }
    out
}

/// [`rho_pi_sources`], computed once.
static RHO_PI: [(u16, u8); STATE_BITS] = rho_pi_sources();

// The layers below and the body of `constrain_permutation` run inside `Eval::run_kernel`: they are
// `#[inline(always)]`, and their loops are plain loops over slices that they write by index. A
// loop through an iterator adapter and a closure runs in the adapter's own function, compiled
// without the instructions of the kernel (its products stayed calls, 14 % of the prover's pass on
// the AMD EPYC), and a loop that pushes checks the capacity at every value (20 % on the Apple M4).
// So the vectors are taken at full length once per permutation and reused, round after round.

/// A vector of `n` values from the evaluator, zero, for the layers to write by index.
#[inline(always)]
fn take_full<E: Eval>(e: &E, n: usize) -> Vals<E::L> {
    let mut v = e.take_vals(n);
    v.clear();
    v.resize(n, Val::default());
    v
}

/// $`\theta`$, $`\rho`$ and $`\pi`$ of `a` into `out` (1600 values, in output order), with `c`
/// and `d` (320 values each) for the column parities and $`\theta`$'s column effects.
#[inline(always)]
fn linear_into<E: Eval>(
    e: &E,
    a: &[Val<E::L>],
    c: &mut [Val<E::L>],
    d: &mut [Val<E::L>],
    out: &mut [Val<E::L>],
) {
    for x in 0..5 {
        for z in 0..64 {
            let mut p = a[64 * x + z];
            for y in 1..5 {
                p = e.add(p, a[64 * (x + 5 * y) + z]);
            }
            c[64 * x + z] = p;
        }
    }
    for x in 0..5 {
        for z in 0..64 {
            d[64 * x + z] = e.add(
                c[64 * ((x + 4) % 5) + z],
                c[64 * ((x + 1) % 5) + (z + 63) % 64],
            );
        }
    }
    for (slot, &(src, x)) in out.iter_mut().zip(RHO_PI.iter()) {
        let src = src as usize;
        *slot = e.add(a[src], d[64 * x as usize + src % 64]);
    }
}

/// $`\chi`$ of `a` into `out`, its first `out.len()` bits (rows are within lanes of one plane).
#[inline(always)]
fn chi_into<E: Eval>(e: &E, a: &[Val<E::L>], out: &mut [Val<E::L>]) {
    for (i, slot) in out.iter_mut().enumerate() {
        let (lane, z) = (i / 64, i % 64);
        let (x, y) = (lane % 5, lane / 5);
        let b = a[64 * ((x + 1) % 5 + 5 * y) + z];
        let c = a[64 * ((x + 2) % 5 + 5 * y) + z];
        *slot = e.add(a[i], e.mul(e.not(b), c));
    }
}

/// $`\iota`$ of round `r` on values: the set bits of `RC[r]` in lane 0 are negated.
#[inline(always)]
fn iota_vals<E: Eval>(e: &E, a: &mut [Val<E::L>], r: usize) {
    for z in 0..64 {
        if (RC[r] >> z) & 1 == 1 && z < a.len() {
            a[z] = e.not(a[z]);
        }
    }
}

/// $`\chi^{-1}`$ of `b` into `out` (1600 values).
#[inline(always)]
fn chi_inverse_into<E: Eval>(e: &E, b: &[Val<E::L>], out: &mut [Val<E::L>]) {
    for (i, slot) in out.iter_mut().enumerate() {
        let (lane, z) = (i / 64, i % 64);
        let (x, y) = (lane % 5, lane / 5);
        let row = 64 * 5 * y + z;
        let r = [
            b[row + 64 * x],
            b[row + 64 * ((x + 1) % 5)],
            b[row + 64 * ((x + 2) % 5)],
            b[row + 64 * ((x + 3) % 5)],
            b[row + 64 * ((x + 4) % 5)],
        ];
        let inner = e.add(r[2], e.mul(e.not(r[3]), r[4]));
        *slot = e.add(r[0], e.mul(e.not(r[1]), inner));
    }
}

/// The constraints of a permutation under `layout`: `input` is the input state as values (any
/// degree up to 1), and the committed states are the witness bits from `offset` on. Returns the
/// first `output_bits` bits of the output state, of degree `layout.output_degree()`.
///
/// `input` goes back to the evaluator here. The vector returned comes from the evaluator: give
/// it back with [`Eval::give_vals`] once done with it, so that the prover wipes it
/// ([`Eval::take_vals`]).
pub fn constrain_permutation<E: Eval>(
    e: &mut E,
    layout: &Layout,
    input: Vals<E::L>,
    offset: usize,
    output_bits: usize,
) -> Vals<E::L> {
    e.run_kernel(Permutation {
        layout,
        input,
        offset,
        output_bits,
    })
}

/// [`constrain_permutation`] as a kernel of the evaluator ([`Eval::run_kernel`]).
struct Permutation<'a, L: Lanes> {
    layout: &'a Layout,
    input: Vals<L>,
    offset: usize,
    output_bits: usize,
}

impl<L: Lanes> Kernel<L> for Permutation<'_, L> {
    type Output = Vals<L>;
    #[inline(always)]
    fn run<E: Eval<F = L::F, L = L>>(self, e: &mut E) -> Vals<L> {
        permutation(e, self.layout, self.input, self.offset, self.output_bits)
    }
}

/// The body of [`constrain_permutation`]: two state vectors that take turns, and the scratch of
/// the linear layer and of $`\chi^{-1}`$, every vector taken from the evaluator and given back to
/// it but the one returned ([`Eval::take_vals`]).
#[inline(always)]
fn permutation<E: Eval>(
    e: &mut E,
    layout: &Layout,
    input: Vals<E::L>,
    offset: usize,
    output_bits: usize,
) -> Vals<E::L> {
    debug_assert!(layout.is_valid());
    debug_assert_eq!(input.len(), STATE_BITS);
    let mut state = input;
    // the caller's values, in the form of the kernel's evaluator
    for v in state.iter_mut() {
        *v = e.kernel_input(*v);
    }
    let mut next = take_full(e, STATE_BITS);
    let mut lin = take_full(e, STATE_BITS);
    let mut inverse = take_full(e, STATE_BITS);
    let mut c = take_full(e, 5 * 64);
    let mut d = take_full(e, 5 * 64);
    let mut r = 0;
    for (k, &(f, b)) in layout.segments.iter().enumerate() {
        for _ in 0..f {
            linear_into(e, &state, &mut c, &mut d, &mut lin);
            chi_into(e, &lin, &mut next);
            iota_vals(e, &mut next, r);
            core::mem::swap(&mut state, &mut next);
            r += 1;
        }
        // the committed state, into `next`
        for (i, slot) in next.iter_mut().enumerate() {
            *slot = e.bit(offset + STATE_BITS * k + i);
        }
        if b == 0 {
            for (x, y) in state.iter().zip(&next) {
                let c = e.add(*x, *y);
                e.constrain_zero(c);
            }
        } else {
            // π ρ θ of round r forward meets χ⁻¹ ι_r of the committed state. The committed state
            // is copied, not read again, which would cost a product per bit and lane in the
            // evaluators of `prove` (`cs::ProverKernel`).
            linear_into(e, &state, &mut c, &mut d, &mut lin);
            state.copy_from_slice(&next);
            iota_vals(e, &mut state, r);
            chi_inverse_into(e, &state, &mut inverse);
            for (x, y) in lin.iter().zip(&inverse) {
                let c = e.add(*x, *y);
                e.constrain_zero(c);
            }
            r += 1;
        }
        // the committed state is the next start
        core::mem::swap(&mut state, &mut next);
    }
    let finals = layout.final_rounds();
    for j in 0..finals {
        let bits = if j + 1 == finals {
            output_bits
        } else {
            STATE_BITS
        };
        linear_into(e, &state, &mut c, &mut d, &mut lin);
        chi_into(e, &lin, &mut next[..bits]);
        iota_vals(e, &mut next[..bits], r);
        core::mem::swap(&mut state, &mut next);
        r += 1;
    }
    for v in [next, lin, inverse, c, d] {
        e.give_vals(v);
    }
    state.truncate(output_bits);
    state
}

/// Where a byte of a SHAKE256 input comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Byte {
    /// A public byte.
    Public(u8),
    /// The committed byte whose bits start at this witness bit.
    Witness(usize),
}

/// The input state of a one-block SHAKE256 evaluation as values: the input bytes, the padding
/// and the capacity, every value lifted to degree 1 (the constants as `Eval::lifted_constant`
/// makes them, without a product in the evaluators of `prove` and `verify`). The vector comes from
/// the evaluator: [`constrain_permutation`] gives it back.
pub fn shake256_input<E: Eval>(e: &E, input: &[Byte]) -> Vals<E::L> {
    assert!(
        input.len() < SHAKE256_RATE,
        "one block holds at most 135 bytes"
    );
    let mut padding = [0u8; 200];
    padding[input.len()] ^= 0x1f;
    padding[SHAKE256_RATE - 1] ^= 0x80;
    let mut state = e.take_vals(STATE_BITS);
    state.extend((0..STATE_BITS).map(|i| {
        let byte = i / 8;
        let bit = i % 8;
        match input.get(byte) {
            Some(Byte::Witness(start)) => e.bit(start + bit),
            Some(Byte::Public(v)) => e.lifted_constant(E::F::from_bit((v >> bit) & 1), 1),
            None => e.lifted_constant(E::F::from_bit((padding[byte] >> bit) & 1), 1),
        }
    }));
    state
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    use shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };

    use super::*;

    /// Keccak-f\[1600\] of RustCrypto's `keccak`.
    fn f1600(s: &mut State) {
        keccak::Keccak::new().with_f1600(|f| f(s));
    }

    #[test]
    fn rounds_match_the_keccak_crate() {
        let mut rng = StdRng::seed_from_u64(0x6b65_6363);
        for _ in 0..20 {
            let s: State = core::array::from_fn(|_| rng.random());
            let mut expected = s;
            f1600(&mut expected);
            let mut t = s;
            for r in 0..ROUNDS {
                t = round(&t, r);
            }
            assert_eq!(t, expected);
        }
    }

    #[test]
    fn chi_inverse_inverts_chi() {
        let mut rng = StdRng::seed_from_u64(0x6368_6969);
        for _ in 0..100 {
            let s: State = core::array::from_fn(|_| rng.random());
            assert_eq!(chi_inverse(&chi(&s)), s);
            assert_eq!(chi(&chi_inverse(&s)), s);
        }
    }

    #[test]
    fn one_block_is_shake256() {
        for len in [0usize, 1, 40, 48, 56, 135] {
            let input: Vec<u8> = (0..len as u8).map(|b| b.wrapping_mul(37)).collect();
            let mut s = shake256_block(&input);
            f1600(&mut s);
            let mut expected = [0u8; 136];
            let mut h = Shake256::default();
            h.update(&input);
            h.finalize_xof().read(&mut expected);
            assert_eq!(&state_to_bytes(&s)[..136], &expected[..], "len {len}");
        }
    }

    #[test]
    fn layouts_are_valid_and_their_witness_is_the_permutation() {
        for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
            assert!(layout.is_valid());
            let input = shake256_block(b"abc");
            let (committed, out) = layout.witness(&input);
            assert_eq!(committed.len(), layout.committed_states());
            let mut expected = input;
            f1600(&mut expected);
            assert_eq!(out, expected);
        }
        assert_eq!(Layout::DEGREE_2.degree(), 2);
        assert_eq!(Layout::DEGREE_16.degree(), 16);
        assert_eq!(Layout::DEGREE_16.committed_bits(), 6400);
    }

    /// `write_witness` writes what `witness` and `write_state` write, and nothing else.
    #[test]
    fn write_witness_writes_the_committed_states() {
        for layout in [Layout::DEGREE_2, Layout::DEGREE_16] {
            let input = shake256_block(b"the input of a permutation");
            let offset = 24;
            let bytes = offset / 8 + layout.committed_bits() / 8 + 5;
            let mut expected = vec![0x3cu8; bytes];
            let (committed, _) = layout.witness(&input);
            for (k, s) in committed.iter().enumerate() {
                write_state(&mut expected, offset + STATE_BITS * k, s);
            }
            let mut written = vec![0x3cu8; bytes];
            layout.write_witness(&input, &mut written, offset);
            assert_eq!(written, expected, "degree {}", layout.degree());
        }
    }
}
