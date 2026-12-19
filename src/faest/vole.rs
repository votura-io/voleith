//! `VOLECommit` and `VOLEReconstruct` of FAEST v3, with CRT-based masks (specification,
//! Section 6.3, Fig. 6.2 and 6.3).
//!
//! The small VOLEs of the vector commitment have $`\hat\ell = \ell + n_{mask} d_0`$ bits. Their
//! first $`\ell`$ positions commit to the witness, corrected to one $`u`$ as before. The other
//! positions form $`n_{mask}`$ blocks of $`d_0`$, one per mask $`\bar u_m \in \mathrm{GF}(2^\lambda)`$:
//! instance $`i`$ gives the residue of $`\bar u_m`$ modulo its tree modulus $`M_i`$ and shares of
//! the product of the residues of $`\bar u_m`$ and $`\Delta`$, the AND gates of the CRT tables give
//! the rest of the product, and `W_tree`, `W_gate` recombine the shares into
//! $`\bar q_m = \bar v_m + \bar u_m \Delta`$. The rows of the witness positions are lifted by
//! `W_crt`, so that $`Q[j] = V[j] + u[j] \Delta`$ with $`\Delta = W_{crt} \Delta'`$.

use alloc::{vec, vec::Vec};
use side_channel_toolkit::wipe::SecretVec;

use super::{
    N_MASK, ParameterSet,
    crt::{self, Bits},
    hashes::h5_many,
};
use crate::{
    bavc::{self, Leaves},
    field::Field,
    keep::Buf,
    level::{Bytes, Level},
    prg::{self, Iv},
    vole::{self, Rows},
};

/// The tweak of the PRG of the masks' upper bits, $`2^{31} - 1`$.
pub(super) const MASK_TWEAK: u32 = 0x7fff_ffff;

/// The prover's commitment: the vector commitment, the corrections, the witness's VOLE and the
/// masks.
pub(crate) struct Commitment<L: Level, K: Leaves<L>> {
    /// The commitment of the vector commitment.
    pub(crate) com: L::Com,
    /// What the opening needs.
    pub(crate) decom: bavc::Decommitment<L, K>,
    /// The corrections $`c_1, \dots, c_{\tau-1}`$, $`\ell`$ bits each.
    pub(crate) c: Buf<u8>,
    /// The gate corrections, $`n_{mask}`$ rows of $`\lceil n_{mult} / 8 \rceil`$ bytes.
    pub(crate) c_mult: Vec<u8>,
    /// $`u`$, $`\ell`$ bits, secret.
    pub(crate) u: SecretVec<u8>,
    /// The tags $`V[j]`$ of the witness bits, secret.
    pub(crate) tags: Buf<L::Field>,
    /// The masks $`\bar u_m`$, secret.
    pub(crate) u_bar: SecretVec<L::Field>,
    /// Their tags $`\bar v_m`$, secret.
    pub(crate) v_bar: SecretVec<L::Field>,
}

/// The verifier's reconstruction.
pub(crate) struct Reconstruction<L: Level> {
    /// The commitment of the vector commitment.
    pub(crate) com: L::Com,
    /// The keys $`Q[j]`$ of the witness bits, before the masked witness corrects them.
    pub(crate) keys: Buf<L::Field>,
    /// The keys $`\bar q_m`$ of the masks.
    pub(crate) q_bar: Vec<L::Field>,
    /// $`\Delta = W_{crt} \Delta'`$.
    pub(crate) delta: L::Field,
}

/// `PRG(sd, iv, tweak)` of the level into `out`.
fn prg_stream<L: Level>(sd: &L::Seed, iv: &Iv, tweak: u32, out: &mut [u8]) {
    let b = sd.as_bytes();
    match L::LAMBDA {
        128 => prg::stream(b.try_into().expect("16 bytes"), iv, tweak, out),
        192 => prg::stream_192(b.try_into().expect("24 bytes"), iv, tweak, out),
        _ => prg::stream_256(b.try_into().expect("32 bytes"), iv, tweak, out),
    }
}

/// Bit `i` of a byte string.
#[inline(always)]
fn byte_bit(bytes: &[u8], i: usize) -> u64 {
    u64::from((bytes[i / 8] >> (i % 8)) & 1)
}

/// The `n` bits of a byte string from bit `start` on.
#[inline]
pub(super) fn byte_bits(bytes: &[u8], start: usize, n: usize) -> u64 {
    let mut v = 0;
    for b in 0..n {
        v |= byte_bit(bytes, start + b) << b;
    }
    v
}

/// The field element of the bits `v`.
#[inline]
pub(super) fn field_of<F: Field>(v: &Bits) -> F {
    let mut b = [0u8; 32];
    crt::to_bytes(v, &mut b[..F::BYTES]);
    let x = F::from_le_slice(&b[..F::BYTES]);
    zeroize::Zeroize::zeroize(&mut b);
    x
}

/// The residues of mask `m` from the rows `rows` (the prover's $`V`$ or the verifier's $`Q`$):
/// for each instance $`i`$, $`\sum_t x^t \mathrm{row}_{\ell_m + t}`$ modulo $`M_i`$, where
/// $`\mathrm{row}_p`$ is the $`d_i`$ bits of the instance's rows at position $`p`$.
pub(super) fn residues<L: Level>(set: &ParameterSet<L>, rows: &Rows<L::Field>, m: usize) -> Bits {
    let profile = set.profile();
    let tables = set.set().tables;
    let lm = set.ell() + m * set.d0();
    let mut out = [0u64; crt::LAMBDA_WORDS];
    let mut at = 0;
    for (i, &modulus) in tables.moduli.iter().enumerate() {
        let (d, off) = (profile.depth(i), profile.bit_offset(i));
        let mut acc = 0u64;
        for t in 0..d {
            let mut row = 0u64;
            for c in 0..d {
                row |= byte_bit(rows.row(off + c), lm + t) << c;
            }
            acc ^= row << t;
        }
        crt::put_bits(&mut out, at, crt::reduce_small(acc, modulus, d), d);
        at += d;
    }
    out
}

/// The label of gate `e`: the sum of the first $`\lambda`$ positions of the rows `j` with
/// `G[e][j] = 1`, the free-XOR wire labels of the bits of $`\Delta'`$. The set bits of `G[e]`, a
/// public row of a table, are found a word at a time, and the sum stays in $`\lambda / 64`$ words,
/// which the compiler keeps in registers, until it goes to `out`. Summed in `out` itself, each of
/// the hundred or so rows of a gate loaded the bytes that the row before had just stored, and on an
/// Apple M4 the gates of a FAEST-EM-192f verification took about 120 or 193 µs by the process,
/// following the addresses at which the code was loaded (the verification 0.72 or 0.80 ms), the
/// labels 122 µs of the 193, where they took 39 in every process in 0.4.2. The labels of a build
/// with `low-memory`, which keeps no buffer for them, and the tests' reference for
/// [`gate_labels`].
#[cfg(any(test, feature = "low-memory"))]
pub(super) fn gate_label<L: Level>(
    set: &ParameterSet<L>,
    rows: &Rows<L::Field>,
    e: usize,
    out: &mut [u8],
) {
    let tables = set.set().tables;
    let g = &tables.g[e * tables.g_words..(e + 1) * tables.g_words];
    let n = set.profile().delta_bits();
    let words = L::LAMBDA / 64;
    let mut acc = [0u64; 4];
    for (k, &word) in g.iter().enumerate() {
        let base = 64 * k;
        if base >= n {
            break;
        }
        let mut w = if n - base < 64 {
            word & ((1u64 << (n - base)) - 1)
        } else {
            word
        };
        while w != 0 {
            let j = base + w.trailing_zeros() as usize;
            w &= w - 1;
            let row = &rows.row(j)[..8 * words];
            for (a, x) in acc[..words].iter_mut().zip(row.as_chunks::<8>().0) {
                *a ^= u64::from_le_bytes(*x);
            }
        }
    }
    for (o, a) in out.as_chunks_mut::<8>().0.iter_mut().zip(&acc[..words]) {
        *o = a.to_le_bytes();
    }
}

/// Adds to `out` the first `out.len()` bytes of each row `j` of `rows` whose bit `j` of `sel`, a
/// public row of a table, is set, for `j` below `n`: its product over $`\mathrm{GF}(2)`$ with the
/// rows, a row per set bit, the tests' reference for [`mul_rows`].
#[cfg(test)]
fn xor_selected<L: Level>(sel: &[u64], n: usize, rows: &Rows<L::Field>, out: &mut [u8]) {
    for (k, &word) in sel.iter().enumerate() {
        let base = 64 * k;
        if base >= n {
            break;
        }
        let mut w = if n - base < 64 {
            word & ((1u64 << (n - base)) - 1)
        } else {
            word
        };
        while w != 0 {
            let j = base + w.trailing_zeros() as usize;
            w &= w - 1;
            for (o, x) in out.iter_mut().zip(rows.row(j)) {
                *o ^= x;
            }
        }
    }
}

/// The rows that a table of [`mul_rows`] sums.
const GROUP_ROWS: usize = 6;

/// The bytes of each row that [`mul_rows`] takes at a time.
const STRIP: usize = 128;

/// Bits `start..start + k` of `row`, a public row of a table, `k` below 64.
#[inline(always)]
fn row_bits(row: &[u64], start: usize, k: usize) -> usize {
    let (w, o) = (start / 64, start % 64);
    let mut v = row[w] >> o;
    if o + k > 64 {
        v |= row[w + 1] << (64 - o);
    }
    (v & ((1u64 << k) - 1)) as usize
}

/// `dst` becomes `a ^ b` over the first `len` bytes, at most [`STRIP`]: a whole strip at a length
/// that the compiler knows.
#[inline(always)]
fn sum_strip(dst: &mut [u8], a: &[u8], b: &[u8], len: usize) {
    if len == STRIP {
        let dst: &mut [u8; STRIP] = (&mut dst[..STRIP]).try_into().expect("a strip");
        let (a, b): (&[u8; STRIP], &[u8; STRIP]) = (
            a[..STRIP].try_into().expect("a strip"),
            b[..STRIP].try_into().expect("a strip"),
        );
        for ((d, x), y) in dst.iter_mut().zip(a).zip(b) {
            *d = x ^ y;
        }
    } else {
        for ((d, x), y) in dst[..len].iter_mut().zip(a).zip(b) {
            *d = x ^ y;
        }
    }
}

/// `dst ^= src` over the first `len` bytes, at most [`STRIP`], as [`sum_strip`].
#[inline(always)]
fn add_strip(dst: &mut [u8], src: &[u8; STRIP], len: usize) {
    if len == STRIP {
        let dst: &mut [u8; STRIP] = (&mut dst[..STRIP]).try_into().expect("a strip");
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
    } else {
        for (d, s) in dst[..len].iter_mut().zip(src) {
            *d ^= s;
        }
    }
}

/// The product over $`\mathrm{GF}(2)`$ of the public matrix `mat`, $`n`$ rows of `words` words over
/// $`n`$ columns, and the first `len` bytes of the first $`n`$ rows of `rows`, added to the first
/// $`n`$ rows of `out`: row $`r`$ of `out` gets the sum of the rows $`j < n`$ whose bit $`j`$ of
/// row $`r`$ of `mat` is set. By the method of the four Russians: [`STRIP`] bytes of the rows at a
/// time, the rows in groups of [`GROUP_ROWS`], for each group a table of the $`2^6`$ sums of its
/// rows, one sum of two strips each, and for each row of `out` the sum that its bits of `mat` for
/// the group select, $`\lceil n / 6 \rceil (2^6 + n)`$ sums of strips where a row per set bit of
/// `mat` takes about $`n^2 / 2`$. What it reads and writes depends on `mat` and the sizes only,
/// never on the rows. The table, 8 KiB, lies in a kept buffer ([`Buf`]) rather than on the stack,
/// wiped when it goes back if `secret`, with the feature `zeroize` as the buffers of the rows.
fn mul_rows<L: Level>(
    mat: &[u64],
    words: usize,
    n: usize,
    rows: &Rows<L::Field>,
    len: usize,
    out: &mut Rows<L::Field>,
    secret: bool,
) {
    let mut buf = Buf::<u8>::zeroed(STRIP << GROUP_ROWS, secret);
    let table: &mut [[u8; STRIP]; 1 << GROUP_ROWS] = buf
        .as_chunks_mut::<STRIP>()
        .0
        .try_into()
        .expect("the table's strips");
    for s0 in (0..len).step_by(STRIP) {
        let width = (len - s0).min(STRIP);
        for g in (0..n).step_by(GROUP_ROWS) {
            let k = (n - g).min(GROUP_ROWS);
            // entry `s` sums the rows `g + b` of the set bits `b` of `s`: the entry without the
            // lowest bit plus the row of that bit (entry 0 stays zero)
            for s in 1..1usize << k {
                let (done, next) = table.split_at_mut(s);
                let row = &rows.row(g + s.trailing_zeros() as usize)[s0..s0 + width];
                sum_strip(&mut next[0], &done[s & (s - 1)], row, width);
            }
            for r in 0..n {
                let entry = row_bits(&mat[r * words..(r + 1) * words], g, k);
                add_strip(&mut out.row_mut(r)[s0..s0 + width], &table[entry], width);
            }
        }
    }
}

/// Every gate's label of [`gate_label`], by the method of the four Russians: the rows in groups of
/// [`GROUP_ROWS`], for each group a table of the $`2^6`$ sums of the first $`\lambda`$ positions of
/// its rows, and for each gate the sum that its bits of `G` for the group select,
/// $`\lceil n / 6 \rceil (2^6 + n_{mult})`$ sums of $`\lambda`$ bits where a row per set bit of
/// `G` takes about $`n_{mult} n / 2`$. What it reads and writes depends on `G` and the sizes only,
/// never on the rows. The labels, $`\lambda / 8`$ bytes a gate one after the other, and the table
/// lie in kept buffers ([`Buf`]), wiped when they go back if `secret`: 5, 12 and 22.5 KiB of
/// labels at the three levels and a table of 1, 1.5 or 2 KiB. A build with `low-memory` makes each
/// label in turn with [`gate_label`] instead.
#[cfg(not(feature = "low-memory"))]
pub(super) fn gate_labels<L: Level>(
    set: &ParameterSet<L>,
    rows: &Rows<L::Field>,
    secret: bool,
) -> Buf<u8> {
    match L::LAMBDA {
        128 => gate_labels_of::<L, 2>(set, rows, secret),
        192 => gate_labels_of::<L, 3>(set, rows, secret),
        _ => gate_labels_of::<L, 4>(set, rows, secret),
    }
}

/// [`gate_labels`] with labels of `W` words, $`\lambda / 64`$.
#[cfg(not(feature = "low-memory"))]
fn gate_labels_of<L: Level, const W: usize>(
    set: &ParameterSet<L>,
    rows: &Rows<L::Field>,
    secret: bool,
) -> Buf<u8> {
    let tables = set.set().tables;
    let n = set.profile().delta_bits();
    let mut labels = Buf::<u8>::zeroed(8 * W * tables.n_mult, secret);
    let mut table = Buf::<u8>::zeroed((8 * W) << GROUP_ROWS, secret);
    let entries: &mut [[u8; 8]] = table.as_chunks_mut::<8>().0;
    let gates: &mut [[[u8; 8]; W]] = labels.as_chunks_mut::<8>().0.as_chunks_mut::<W>().0;
    for g0 in (0..n).step_by(GROUP_ROWS) {
        let k = (n - g0).min(GROUP_ROWS);
        // entry `s` sums the rows `g0 + b` of the set bits `b` of `s`: the entry without the
        // lowest bit plus the row of that bit (entry 0 stays zero)
        for s in 1..1usize << k {
            let row = rows.row(g0 + s.trailing_zeros() as usize)[..8 * W]
                .as_chunks::<8>()
                .0;
            let prev = W * (s & (s - 1));
            for (i, x) in row.iter().enumerate() {
                let sum = u64::from_le_bytes(entries[prev + i]) ^ u64::from_le_bytes(*x);
                entries[W * s + i] = sum.to_le_bytes();
            }
        }
        for (e, label) in gates.iter_mut().enumerate() {
            let g = &tables.g[e * tables.g_words..(e + 1) * tables.g_words];
            let at = W * row_bits(g, g0, k);
            for (o, x) in label.iter_mut().zip(&entries[at..at + W]) {
                *o = (u64::from_le_bytes(*o) ^ u64::from_le_bytes(*x)).to_le_bytes();
            }
        }
    }
    labels
}

/// The rows of the first $`\ell`$ positions lifted by `W_crt`, then their columns as field
/// elements: the tags (or keys) of the witness bits, in the lifted rows' own buffer with the
/// feature `low-memory` where that takes less memory (`vole::in_place`).
pub(super) fn lifted_tags<L: Level>(
    set: &ParameterSet<L>,
    rows: &Rows<L::Field>,
    secret: bool,
) -> Buf<L::Field> {
    let tables = set.set().tables;
    let ell = set.ell();
    let lb = ell / 8;
    let n_delta = set.profile().delta_bits();
    let mut lifted = Rows::<L::Field>::zero(lb, L::LAMBDA, secret);
    mul_rows::<L>(
        tables.w_crt,
        tables.w_crt_words,
        n_delta,
        rows,
        lb,
        &mut lifted,
        secret,
    );
    match () {
        // in place where that needs less memory (`vole::in_place`)
        #[cfg(feature = "low-memory")]
        () if vole::in_place::<L::Field>(lb, L::LAMBDA, ell) => {
            L::transpose_in_place(secret, lifted, ell)
        }
        () => L::transpose(secret, &lifted, 0, ell),
    }
}

/// `FAEST.VOLECommit(r, iv, l_hat)` (Fig. 6.2), with the leaves `K` of FAEST or FAEST-EM.
pub(crate) fn commit<L: Level, K: Leaves<L>>(
    set: &ParameterSet<L>,
    r: &L::Seed,
    iv: &Iv,
    trace: &mut crate::proof::Trace,
) -> Commitment<L, K> {
    let profile = set.profile();
    let tables = set.set().tables;
    let (ell, tau) = (set.ell(), profile.tau());
    let (lb, lambda_bytes) = (ell / 8, L::LAMBDA / 8);
    let lhat_bytes = set.lhat().div_ceil(8);
    let w_grind = profile.w_grind();
    let (com, decom, rows, us) = vole::commit_with::<L, K>(&profile, r, iv, lhat_bytes);
    trace.phase("tree, leaves, expansion");
    // u and the corrections of the witness positions
    let u = SecretVec::from_vec(us[..lb].to_vec());
    // public, wiped when it goes back as the corrections of `prove`
    let mut c = Buf::zeroed((tau - 1) * lb, true);
    for i in 1..tau {
        let ui = &us[i * lhat_bytes..i * lhat_bytes + lb];
        for ((dst, a), b) in c[(i - 1) * lb..i * lb].iter_mut().zip(ui).zip(u.iter()) {
            *dst = a ^ b;
        }
    }
    // the masks: residues from the mask positions of the u_i, upper bits from the PRG
    let mut hi = [0u8; 16];
    prg_stream::<L>(r, iv, MASK_TWEAK, &mut hi[..(N_MASK * w_grind).div_ceil(8)]);
    let mut u_bar_bits = [[0u64; crt::LAMBDA_WORDS]; N_MASK];
    for (m, ub) in u_bar_bits.iter_mut().enumerate() {
        let lm = ell + m * set.d0();
        let mut low = [0u64; crt::LAMBDA_WORDS];
        let mut at = 0;
        for i in 0..tau {
            let d = profile.depth(i);
            let ui = &us[i * lhat_bytes..(i + 1) * lhat_bytes];
            crt::put_bits(&mut low, at, byte_bits(ui, lm, d), d);
            at += d;
        }
        let lifted: Bits = crt::mat_vec(tables.w_crt, tables.w_crt_words, L::LAMBDA, &low);
        let top = byte_bits(&hi, m * w_grind, w_grind);
        let quotient: [u64; crt::LAMBDA_WORDS + 1] =
            crt::poly_mul_small(top, w_grind, tables.m_tree);
        for (k, b) in ub.iter_mut().enumerate() {
            *b = lifted[k] ^ quotient[k];
        }
        zeroize::Zeroize::zeroize(&mut low);
    }
    zeroize::Zeroize::zeroize(&mut hi);
    drop(us);
    // the gates: the hashes of the labels of each gate and the corrections of the values
    // F[e] u_bar_m
    let row_bytes = set.c_mult_row_bytes();
    let mut c_mult = vec![0u8; N_MASK * row_bytes];
    let mut gate_v = [[0u64; crt::GATE_WORDS]; N_MASK];
    // the labels of two gates, L0 and L1 of each, hashed in one call of four inputs
    let mut labels = [[0u8; 32]; 4];
    let mut hashes = [0u16; 4];
    #[cfg(not(feature = "low-memory"))]
    let all = gate_labels(set, &rows, true);
    for first in (0..tables.n_mult).step_by(2) {
        let count = (tables.n_mult - first).min(2);
        for k in 0..count {
            let (zero, one) = labels.split_at_mut(2 * k + 1);
            #[cfg(not(feature = "low-memory"))]
            zero[2 * k][..lambda_bytes]
                .copy_from_slice(&all[(first + k) * lambda_bytes..][..lambda_bytes]);
            #[cfg(feature = "low-memory")]
            gate_label(set, &rows, first + k, &mut zero[2 * k][..lambda_bytes]);
            for ((o, z), x) in one[0].iter_mut().zip(&zero[2 * k]).zip(u.iter()) {
                *o = z ^ x;
            }
        }
        let es = [
            first as u32,
            first as u32,
            first as u32 + 1,
            first as u32 + 1,
        ];
        let refs: [&[u8]; 4] = core::array::from_fn(|k| &labels[k][..lambda_bytes]);
        h5_many::<L>(
            iv,
            &es[..2 * count],
            &refs[..2 * count],
            &mut hashes[..2 * count],
        );
        for k in 0..count {
            let e = first + k;
            let (h0, h1) = (u64::from(hashes[2 * k]), u64::from(hashes[2 * k + 1]));
            let f = &tables.f[e * tables.f_words..(e + 1) * tables.f_words];
            for m in 0..N_MASK {
                let v = (h0 >> m) & 1;
                let corr = v ^ ((h1 >> m) & 1) ^ crt::parity(f, &u_bar_bits[m]);
                c_mult[m * row_bytes + e / 8] |= (corr as u8) << (e % 8);
                crt::set_bit(&mut gate_v[m], e, v);
            }
        }
    }
    zeroize::Zeroize::zeroize(&mut labels);
    zeroize::Zeroize::zeroize(&mut hashes);
    trace.phase("masks, gates");
    // the masks and their tags
    let mut u_bar = SecretVec::from_vec(vec![<L::Field as Field>::ZERO; N_MASK]);
    let mut v_bar = SecretVec::from_vec(vec![<L::Field as Field>::ZERO; N_MASK]);
    for m in 0..N_MASK {
        u_bar[m] = field_of(&u_bar_bits[m]);
        let mut rt = residues(set, &rows, m);
        let tree: Bits = crt::mat_vec(tables.w_tree, tables.w_tree_words, L::LAMBDA, &rt);
        let gate: Bits = crt::mat_vec(tables.w_gate, tables.w_gate_words, L::LAMBDA, &gate_v[m]);
        let mut sum: Bits = core::array::from_fn(|k| tree[k] ^ gate[k]);
        v_bar[m] = field_of(&sum);
        zeroize::Zeroize::zeroize(&mut rt);
        zeroize::Zeroize::zeroize(&mut sum);
    }
    zeroize::Zeroize::zeroize(&mut u_bar_bits);
    zeroize::Zeroize::zeroize(&mut gate_v);
    trace.phase("residues, mask tags");
    let tags = lifted_tags(set, &rows, true);
    trace.phase("lifted tags");
    Commitment {
        com,
        decom,
        c,
        c_mult,
        u,
        tags,
        u_bar,
        v_bar,
    }
}

/// `FAEST.VOLEReconstruct(chall3, decom_I, c, c_mult, iv)` (Fig. 6.3): `None` for a malformed
/// opening.
pub(crate) fn reconstruct<L: Level, K: Leaves<L>>(
    set: &ParameterSet<L>,
    chall3: &[u8],
    coms: &[K::Com],
    nodes: &[L::Seed],
    c: &[u8],
    c_mult: &[u8],
    iv: &Iv,
) -> Option<Reconstruction<L>> {
    let profile = set.profile();
    let tables = set.set().tables;
    let lambda_bytes = L::LAMBDA / 8;
    let lhat_bytes = set.lhat().div_ceil(8);
    let n_delta = profile.delta_bits();
    let i_delta = profile.decode_challenge(chall3);
    let (com, rows) = vole::reconstruct_with::<L, K>(
        &profile,
        coms,
        nodes,
        &i_delta,
        iv,
        lhat_bytes,
        c,
        set.ell() / 8,
    )?;
    // Delta' is the first n_delta bits of chall3, Delta its lift
    let mut delta_prime = [0u64; crt::LAMBDA_WORDS];
    for j in 0..n_delta {
        crt::set_bit(&mut delta_prime, j, byte_bit(chall3, j));
    }
    let delta_bits: Bits = crt::mat_vec(tables.w_crt, tables.w_crt_words, L::LAMBDA, &delta_prime);
    let delta = field_of(&delta_bits);
    // the gates: gamma_e = G[e] Delta', the labels, their hashes and the corrections
    let row_bytes = set.c_mult_row_bytes();
    let mut gate_q = [[0u64; crt::GATE_WORDS]; N_MASK];
    // the labels of four gates, hashed in one call
    let mut labels = [[0u8; 32]; 4];
    let mut hashes = [0u16; 4];
    #[cfg(not(feature = "low-memory"))]
    let all = gate_labels(set, &rows, false);
    for first in (0..tables.n_mult).step_by(4) {
        let count = (tables.n_mult - first).min(4);
        for (k, label) in labels.iter_mut().enumerate().take(count) {
            #[cfg(not(feature = "low-memory"))]
            label[..lambda_bytes]
                .copy_from_slice(&all[(first + k) * lambda_bytes..][..lambda_bytes]);
            #[cfg(feature = "low-memory")]
            gate_label(set, &rows, first + k, &mut label[..lambda_bytes]);
        }
        let es: [u32; 4] = core::array::from_fn(|k| (first + k) as u32);
        let refs: [&[u8]; 4] = core::array::from_fn(|k| &labels[k][..lambda_bytes]);
        h5_many::<L>(iv, &es[..count], &refs[..count], &mut hashes[..count]);
        for (k, &h) in hashes.iter().enumerate().take(count) {
            let e = first + k;
            let g = &tables.g[e * tables.g_words..(e + 1) * tables.g_words];
            let gamma = crt::parity(g, &delta_prime);
            for (m, gq) in gate_q.iter_mut().enumerate() {
                let corr = u64::from((c_mult[m * row_bytes + e / 8] >> (e % 8)) & 1);
                crt::set_bit(gq, e, ((u64::from(h) >> m) & 1) ^ (gamma & corr));
            }
        }
    }
    let q_bar = (0..N_MASK)
        .map(|m| {
            let rt = residues(set, &rows, m);
            let tree: Bits = crt::mat_vec(tables.w_tree, tables.w_tree_words, L::LAMBDA, &rt);
            let gate: Bits =
                crt::mat_vec(tables.w_gate, tables.w_gate_words, L::LAMBDA, &gate_q[m]);
            field_of(&core::array::from_fn(|k| tree[k] ^ gate[k]))
        })
        .collect();
    let keys = lifted_tags(set, &rows, false);
    Some(Reconstruction {
        com,
        keys,
        q_bar,
        delta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bavc::{Hashed, Plain},
        faest::em,
        level::{L128, L192, L256},
    };

    /// The relations of Proposition 6.1: with the opening of a challenge, Q[j] = V[j] + u[j] Delta
    /// and q_bar_m = v_bar_m + u_bar_m Delta.
    fn relations<L: Level, K: Leaves<L>>(set: &ParameterSet<L>) {
        let r = L::Seed::from_slice(&[7u8; 32][..L::LAMBDA / 8]);
        let iv = [3u8; 16];
        let vc = commit::<L, K>(set, &r, &iv, &mut crate::proof::Trace::new("test"));
        let profile = set.profile();
        let lb = L::LAMBDA / 8;
        // a challenge whose opening fits: try counters as the prover would
        let mut chall3 = vec![0u8; lb];
        let mut opening = None;
        for ctr in 0u32..10_000 {
            for (i, b) in chall3.iter_mut().enumerate() {
                *b = (ctr.wrapping_mul(2_654_435_761).rotate_left(i as u32) >> 8) as u8 ^ (i as u8);
            }
            for bit in profile.delta_bits()..L::LAMBDA {
                chall3[bit / 8] &= !(1 << (bit % 8));
            }
            let i_delta = profile.decode_challenge(&chall3);
            if let Some(o) = bavc::open(&profile, &vc.decom, &i_delta) {
                opening = Some((o.coms, o.nodes));
                break;
            }
        }
        let (coms, nodes) = opening.expect("an opening that fits");
        let rec = reconstruct::<L, K>(set, &chall3, &coms, &nodes, &vc.c, &vc.c_mult, &iv)
            .expect("a reconstruction");
        assert_eq!(rec.com, vc.com);
        for j in 0..set.ell() {
            let u = <L::Field as Field>::from_bit((vc.u[j / 8] >> (j % 8)) & 1);
            assert_eq!(
                rec.keys[j],
                vc.tags[j] + u * rec.delta,
                "witness position {j}"
            );
        }
        for m in 0..N_MASK {
            assert_eq!(
                rec.q_bar[m],
                vc.v_bar[m] + vc.u_bar[m] * rec.delta,
                "mask {m}"
            );
        }
    }

    /// Random rows at the positions of the witness of `set`, from a fixed seed.
    fn random_rows<L: Level>(set: &ParameterSet<L>) -> Rows<L::Field> {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(0x5275_7373_6961_6e73);
        let mut rows = Rows::<L::Field>::zero(set.lhat().div_ceil(8), L::LAMBDA, true);
        for r in 0..set.profile().delta_bits() {
            for b in rows.row_mut(r) {
                *b = rng.random();
            }
        }
        rows
    }

    /// `W_crt` times `rows`, a row per set bit.
    fn lifted_per_bit<L: Level>(set: &ParameterSet<L>, rows: &Rows<L::Field>) -> Rows<L::Field> {
        let tables = set.set().tables;
        let (lb, n) = (set.ell() / 8, set.profile().delta_bits());
        let mut out = Rows::<L::Field>::zero(lb, L::LAMBDA, true);
        for r in 0..n {
            let w = &tables.w_crt[r * tables.w_crt_words..(r + 1) * tables.w_crt_words];
            xor_selected::<L>(w, n, rows, &mut out.row_mut(r)[..lb]);
        }
        out
    }

    /// The four Russians' product by `W_crt` is the sum of the rows of its set bits, at every
    /// set: groups of 6 rows that cross a word of the table and end short of 6, and rows whose
    /// last strip is shorter than 128 bytes.
    fn four_russians<L: Level>(set: &ParameterSet<L>) {
        let tables = set.set().tables;
        let (lb, n) = (set.ell() / 8, set.profile().delta_bits());
        let rows = random_rows(set);
        let want = lifted_per_bit(set, &rows);
        let mut got = Rows::<L::Field>::zero(lb, L::LAMBDA, true);
        mul_rows::<L>(
            tables.w_crt,
            tables.w_crt_words,
            n,
            &rows,
            lb,
            &mut got,
            true,
        );
        for r in 0..L::LAMBDA {
            assert_eq!(got.row(r), want.row(r), "{}, row {r}", set.name());
        }
    }

    /// The four Russians' labels of every gate are the sums of [`gate_label`], at every set.
    #[cfg(not(feature = "low-memory"))]
    fn labels_of_the_gates<L: Level>(set: &ParameterSet<L>) {
        let rows = random_rows(set);
        let lb = L::LAMBDA / 8;
        let all = gate_labels(set, &rows, true);
        let mut want = [0u8; 32];
        for e in 0..set.set().tables.n_mult {
            gate_label(set, &rows, e, &mut want[..lb]);
            assert_eq!(
                &all[e * lb..(e + 1) * lb],
                &want[..lb],
                "{}, gate {e}",
                set.name()
            );
        }
    }

    #[cfg(not(feature = "low-memory"))]
    #[test]
    fn the_four_russians_make_the_labels_of_the_gates() {
        labels_of_the_gates(&ParameterSet::<L128>::SMALL);
        labels_of_the_gates(&ParameterSet::<L128>::FAST);
        labels_of_the_gates(&ParameterSet::<L192>::SMALL);
        labels_of_the_gates(&ParameterSet::<L192>::FAST);
        labels_of_the_gates(&ParameterSet::<L256>::SMALL);
        labels_of_the_gates(&ParameterSet::<L256>::FAST);
        labels_of_the_gates(&em::ParameterSet::<L128>::SMALL.inner());
        labels_of_the_gates(&em::ParameterSet::<L128>::FAST.inner());
        labels_of_the_gates(&em::ParameterSet::<L192>::SMALL.inner());
        labels_of_the_gates(&em::ParameterSet::<L192>::FAST.inner());
        labels_of_the_gates(&em::ParameterSet::<L256>::SMALL.inner());
        labels_of_the_gates(&em::ParameterSet::<L256>::FAST.inner());
    }

    #[test]
    fn the_four_russians_sum_the_rows_of_the_set_bits() {
        four_russians(&ParameterSet::<L128>::SMALL);
        four_russians(&ParameterSet::<L128>::FAST);
        four_russians(&ParameterSet::<L192>::SMALL);
        four_russians(&ParameterSet::<L192>::FAST);
        four_russians(&ParameterSet::<L256>::SMALL);
        four_russians(&ParameterSet::<L256>::FAST);
        four_russians(&em::ParameterSet::<L128>::SMALL.inner());
        four_russians(&em::ParameterSet::<L128>::FAST.inner());
        four_russians(&em::ParameterSet::<L192>::SMALL.inner());
        four_russians(&em::ParameterSet::<L192>::FAST.inner());
        four_russians(&em::ParameterSet::<L256>::SMALL.inner());
        four_russians(&em::ParameterSet::<L256>::FAST.inner());
    }

    #[test]
    fn the_commitment_and_the_reconstruction_correlate() {
        relations::<_, Hashed>(&ParameterSet::<L128>::SMALL);
        relations::<_, Hashed>(&ParameterSet::<L128>::FAST);
        relations::<_, Hashed>(&ParameterSet::<L192>::SMALL);
        relations::<_, Hashed>(&ParameterSet::<L192>::FAST);
        relations::<_, Hashed>(&ParameterSet::<L256>::SMALL);
        relations::<_, Hashed>(&ParameterSet::<L256>::FAST);
    }

    #[test]
    fn the_commitment_and_the_reconstruction_of_faest_em_correlate() {
        relations::<_, Plain>(&em::ParameterSet::<L128>::SMALL.inner());
        relations::<_, Plain>(&em::ParameterSet::<L128>::FAST.inner());
        relations::<_, Plain>(&em::ParameterSet::<L192>::SMALL.inner());
        relations::<_, Plain>(&em::ParameterSet::<L192>::FAST.inner());
        relations::<_, Plain>(&em::ParameterSet::<L256>::SMALL.inner());
        relations::<_, Plain>(&em::ParameterSet::<L256>::FAST.inner());
    }
}
