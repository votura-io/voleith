//! `verify` on a valid proof of the case that the first byte chooses, with the rest of the input
//! XORed in at positions that it chooses (three bytes a change: two of position, one of value): a
//! changed proof must be refused, the unchanged one accepted, and nothing may panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, changes)) = data.split_first() else {
        return;
    };
    let (profile, st, proof) = common::valid(selector);
    let mut t = proof.clone();
    for change in changes.as_chunks::<3>().0 {
        let pos = usize::from(u16::from_le_bytes([change[0], change[1]])) % t.len();
        t[pos] ^= change[2];
    }
    let result = voleith::verify(profile, st, common::CTX, &t);
    if t == *proof {
        assert!(result.is_ok(), "the valid proof refused: {result:?}");
    } else {
        assert!(result.is_err(), "a changed proof verified");
    }
});
