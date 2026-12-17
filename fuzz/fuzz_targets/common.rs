//! What the fuzz targets share: a statement (products of committed bits, as `Products` of
//! `tests/common`), the cases of profile and degree, and a valid proof of each, made once with a
//! deterministic generator.

#![allow(dead_code)]

use std::sync::OnceLock;

use rand_core::{Rng, TryCryptoRng, TryRng};
use voleith::{Challenge, Eval, L128, Level, Profile, Shape, Statement, prove};

/// `groups` products of `degree` bits: group `g` is `x_1, …, x_d, y, z` with the constraints
/// `Π_j x_j + y = 0`, `(x_1 + 1) · x_2 + z = 0` and `x_1 + x_1 + 0 = 0`.
pub struct Products {
    pub degree: usize,
    pub groups: usize,
}

impl Products {
    fn group_bits(&self) -> usize {
        self.degree + 2
    }

    /// A satisfying witness, its free bits from `rng`.
    fn witness(&self, rng: &mut Deterministic) -> Vec<u8> {
        let mut bits = vec![0u8; self.witness_bits()];
        for g in 0..self.groups {
            let base = g * self.group_bits();
            let mut product = 1u8;
            for j in 0..self.degree {
                let b = (rng.next_u32() & 1) as u8;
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
        out.extend_from_slice(b"fuzz/products");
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

/// A deterministic generator (xorshift), for the proofs of the targets only.
pub struct Deterministic(u64);

impl Deterministic {
    fn step(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

impl TryRng for Deterministic {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.step() as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.step())
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let word = self.step().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Deterministic {}

/// The context string of every proof here.
pub const CTX: &[u8] = b"fuzz";

/// The eight cases: both profiles (FAEST v3's) and both of FAEST v2 (bit 2 of `selector`), at the
/// degrees 2 and 3.
pub fn case(selector: u8) -> (Profile<L128>, Products) {
    let profiles = if selector & 4 == 0 {
        Profile::<L128>::ALL
    } else {
        [Profile::SMALL_V2, Profile::FAST_V2]
    };
    let profile = profiles[usize::from(selector & 1)];
    let degree = 2 + usize::from((selector >> 1) & 1);
    (profile, Products { degree, groups: 5 })
}

/// The length of a proof of a case.
pub fn proof_len(profile: &Profile<L128>, st: &Products) -> usize {
    Shape::new(*profile, st.witness_bits(), st.degree())
        .expect("a supported statement")
        .proof_bytes()
}

/// A valid proof of each case, made once.
pub fn valid(selector: u8) -> &'static (Profile<L128>, Products, Vec<u8>) {
    static PROOFS: OnceLock<Vec<(Profile<L128>, Products, Vec<u8>)>> = OnceLock::new();
    let proofs = PROOFS.get_or_init(|| {
        (0..8u8)
            .map(|sel| {
                let (profile, st) = case(sel);
                let mut rng = Deterministic(0x9e37_79b9_7f4a_7c15 ^ u64::from(sel));
                let w = st.witness(&mut rng);
                let proof = prove(&profile, &st, &w, CTX, &mut rng).expect("a valid witness");
                (profile, st, proof)
            })
            .collect()
    });
    &proofs[usize::from(selector & 7)]
}
