//! `faest::em::verify` on a valid FAEST-EM v3 signature of the parameter set that the first byte
//! chooses (one of the six, each signed once with a deterministic generator), with the rest of the
//! input XORed in at positions that it chooses (three bytes a change: two of position, one of
//! value): a changed signature must be refused, the unchanged one accepted, and nothing may panic.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rand_core::{TryCryptoRng, TryRng};
use voleith::{
    L128, L192, L256, Level,
    faest::em::{self, ParameterSet, PublicKey},
};

/// A generator of fixed bytes, the same run after run.
struct Deterministic(u64);

impl TryRng for Deterministic {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        Ok(self.0 >> 11)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for Deterministic {}

/// The message of every signature.
const MSG: &[u8] = b"fuzz em";

/// The public key and a valid signature of `set`.
fn valid<L: Level>(set: &ParameterSet<L>) -> (PublicKey<L>, Vec<u8>) {
    let mut rng = Deterministic(L::LAMBDA as u64);
    let (sk, pk) = em::keygen::<L, _>(&mut rng);
    let sig = em::sign(set, &sk, MSG, &mut rng).expect("a signature");
    (pk, sig)
}

/// Verifies `sig` with its changes against the valid one.
fn check<L: Level>(set: &ParameterSet<L>, valid: &(PublicKey<L>, Vec<u8>), changes: &[u8]) {
    let (pk, sig) = valid;
    let mut t = sig.clone();
    for change in changes.as_chunks::<3>().0 {
        let pos = usize::from(u16::from_le_bytes([change[0], change[1]])) % t.len();
        t[pos] ^= change[2];
    }
    let result = em::verify(set, pk, MSG, &t);
    if t == *sig {
        assert!(result.is_ok(), "the valid signature refused: {result:?}");
    } else {
        assert!(result.is_err(), "a changed signature verified");
    }
}

static S128: OnceLock<(PublicKey<L128>, Vec<u8>)> = OnceLock::new();
static F128: OnceLock<(PublicKey<L128>, Vec<u8>)> = OnceLock::new();
static S192: OnceLock<(PublicKey<L192>, Vec<u8>)> = OnceLock::new();
static F192: OnceLock<(PublicKey<L192>, Vec<u8>)> = OnceLock::new();
static S256: OnceLock<(PublicKey<L256>, Vec<u8>)> = OnceLock::new();
static F256: OnceLock<(PublicKey<L256>, Vec<u8>)> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let Some((&selector, changes)) = data.split_first() else {
        return;
    };
    match selector % 6 {
        0 => {
            let set = ParameterSet::<L128>::SMALL;
            check(&set, S128.get_or_init(|| valid(&set)), changes);
        }
        1 => {
            let set = ParameterSet::<L128>::FAST;
            check(&set, F128.get_or_init(|| valid(&set)), changes);
        }
        2 => {
            let set = ParameterSet::<L192>::SMALL;
            check(&set, S192.get_or_init(|| valid(&set)), changes);
        }
        3 => {
            let set = ParameterSet::<L192>::FAST;
            check(&set, F192.get_or_init(|| valid(&set)), changes);
        }
        4 => {
            let set = ParameterSet::<L256>::SMALL;
            check(&set, S256.get_or_init(|| valid(&set)), changes);
        }
        _ => {
            let set = ParameterSet::<L256>::FAST;
            check(&set, F256.get_or_init(|| valid(&set)), changes);
        }
    }
});
