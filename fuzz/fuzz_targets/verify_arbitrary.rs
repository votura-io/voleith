//! `verify` on arbitrary bytes, cut or zero padded to the length of a proof of the case that the
//! first byte chooses, so that the decoding and the checks run: no panic, and no proof accepted.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let (profile, st) = common::case(selector);
    let mut proof = vec![0u8; common::proof_len(&profile, &st)];
    let n = rest.len().min(proof.len());
    proof[..n].copy_from_slice(&rest[..n]);
    assert!(
        voleith::verify(&profile, &st, common::CTX, &proof).is_err(),
        "arbitrary bytes verified"
    );
});
