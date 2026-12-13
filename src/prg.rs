//! The tweakable PRG of FAEST at $`\lambda = 128`$ (faest-rs `prg::PRG128`): AES-128 in counter
//! mode under the key `sd`, on the blocks of the IV with the tweak added to its last 32-bit word
//! (little endian, wrapping) and the block counter added to its first 32-bit word (little endian,
//! wrapping), as RustCrypto's `ctr::Ctr32LE`.
//!
//! AES runs on the AES instructions of the processor where it has them, AArch64's or AES-NI, with
//! VAES for long streams, and on the `aes` crate elsewhere ([`backend`]). The vector commitment and
//! the VOLE expansion call the same kernels for many keys at once ([`crate::bavc`],
//! [`crate::vole`]).

use side_channel_toolkit::wipe;

use crate::aes::{self, Backend, Block, Ciphers};

/// The bytes of a PRG key, of an IV and of a seed ($`\lambda = 128`$).
pub const SEED_BYTES: usize = 16;

/// A 128-bit IV.
pub type Iv = [u8; 16];

/// The AES that the PRG runs on this processor: `"armv8"` (`AESE` and `AESMC`), `"aes-ni"`,
/// `"vaes"` (AES-NI, and VAES for the streams of the leaves' expansions) or `"aes crate"` (the
/// `aes` crate, the choice everywhere with `--cfg voleith_portable`).
pub fn backend() -> &'static str {
    Backend::detect().name()
}

/// Nodes of the tree that [`node_blocks`] expands together, their keys' rounds interleaved.
pub(crate) const NODES: usize = 8;

/// Leaves that [`leaf_blocks`] commits together. With four blocks a leaf, four leaves at a time
/// ran faster than eight on the Apple M4 and the AMD EPYC of the benchmarks (fewer values than
/// vector registers).
pub(crate) const LEAVES: usize = 4;

/// The two blocks of `PRG(keys[n], iv, tweaks[n])` for each of [`NODES`] keys: the children of
/// nodes of the tree of the vector commitment ([`crate::bavc`]). Public for the assembly checker
/// (`examples/asmcheck_probes.rs`), and inline so that a probe calls no function of the library
/// through the GOT, which the checker does not follow (Linux).
#[doc(hidden)]
#[inline]
pub fn node_blocks(
    keys: &[[u8; SEED_BYTES]; NODES],
    iv: &Iv,
    tweaks: &[u32; NODES],
) -> [[[u8; 16]; 2]; NODES] {
    let bases = tweaks.map(|tweak| first_block(iv, tweak));
    aes::blocks(Backend::detect(), keys, &bases)
}

/// The four blocks of `PRG(keys[n], iv, tweak)` for each of [`LEAVES`] keys: the seeds of leaves of
/// one instance and what their commitments hash ([`crate::bavc`]). Public for the assembly
/// checker.
#[doc(hidden)]
#[inline]
pub fn leaf_blocks(
    keys: &[[u8; SEED_BYTES]; LEAVES],
    iv: &Iv,
    tweak: u32,
) -> [[[u8; 16]; 4]; LEAVES] {
    aes::blocks(Backend::detect(), keys, &[first_block(iv, tweak); LEAVES])
}

/// The stream of `PRG(sd, iv, tweak)` into `out`, without the buffering of [`Prg`]: the key
/// schedule and the loop of counter blocks that expand a leaf ([`crate::vole`]). Public for the
/// assembly checker, which takes the state of a [`Prg`] in memory for secret.
#[doc(hidden)]
#[inline]
pub fn stream(sd: &[u8; SEED_BYTES], iv: &Iv, tweak: u32, out: &mut [u8]) {
    aes::stream(Backend::detect(), sd, &first_block(iv, tweak), out);
}

/// [`stream`] at $`\lambda = 192`$: AES-192 under the 24-byte `sd`. Public for the assembly
/// checker.
#[doc(hidden)]
#[inline]
pub fn stream_192(sd: &[u8; 24], iv: &Iv, tweak: u32, out: &mut [u8]) {
    aes::wide::stream(Backend::detect(), sd, &first_block(iv, tweak), out);
}

/// [`stream`] at $`\lambda = 256`$: AES-256 under the 32-byte `sd`. Public for the assembly
/// checker.
#[doc(hidden)]
#[inline]
pub fn stream_256(sd: &[u8; 32], iv: &Iv, tweak: u32, out: &mut [u8]) {
    aes::wide::stream(Backend::detect(), sd, &first_block(iv, tweak), out);
}

/// The first counter block of `PRG(·, iv, tweak)`: the IV with the tweak added to its last
/// 32-bit word.
#[inline]
pub(crate) fn first_block(iv: &Iv, tweak: u32) -> Block {
    let mut block = *iv;
    let word = u32::from_le_bytes([iv[12], iv[13], iv[14], iv[15]]).wrapping_add(tweak);
    block[12..].copy_from_slice(&word.to_le_bytes());
    block
}

/// A keyed PRG with its tweaked IV, from which output is drawn in order. Its key schedule and
/// the rest of its last block are wiped when it is dropped (with the feature `zeroize`).
pub struct Prg {
    cipher: Ciphers<1>,
    block: Block,
    /// The blocks drawn.
    next: u32,
    buffer: [u8; 16],
    used: usize,
}

impl Prg {
    /// `PRG(sd, iv, tweak)`.
    #[inline]
    pub fn new(sd: &[u8; SEED_BYTES], iv: &Iv, tweak: u32) -> Self {
        Self {
            cipher: Ciphers::new(Backend::detect(), &[*sd]),
            block: first_block(iv, tweak),
            next: 0,
            buffer: [0; 16],
            used: 16,
        }
    }

    /// Fills `out` with the next bytes of the stream.
    pub fn read(&mut self, out: &mut [u8]) {
        let mut out = out;
        // what is left of the last block
        if self.used < 16 {
            let take = (16 - self.used).min(out.len());
            out[..take].copy_from_slice(&self.buffer[self.used..self.used + take]);
            self.used += take;
            out = &mut out[take..];
        }
        let whole = out.len() - out.len() % 16;
        let (blocks, tail) = out.split_at_mut(whole);
        if !blocks.is_empty() {
            self.cipher
                .ctr(0, &aes::counter_block(&self.block, self.next), blocks);
            self.next = self.next.wrapping_add((whole / 16) as u32);
        }
        if !tail.is_empty() {
            self.cipher.ctr(
                0,
                &aes::counter_block(&self.block, self.next),
                &mut self.buffer,
            );
            self.next = self.next.wrapping_add(1);
            tail.copy_from_slice(&self.buffer[..tail.len()]);
            self.used = tail.len();
        }
    }

    /// The next 16 bytes of the stream.
    #[inline]
    pub fn read_block(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        self.read(&mut out);
        out
    }
}

impl Drop for Prg {
    fn drop(&mut self) {
        if wipe::ENABLED {
            wipe::wipe(&mut self.buffer);
        }
    }
}

#[cfg(test)]
mod tests {
    use ::aes::{
        Aes128,
        cipher::{Array, BlockCipherEncrypt, KeyInit},
    };
    use alloc::{vec, vec::Vec};

    use super::*;

    /// The stream is AES of the counter blocks, across reads of every alignment.
    #[test]
    fn stream_is_aes_ctr32le_with_the_tweak() {
        let sd: [u8; 16] = core::array::from_fn(|i| (3 * i) as u8);
        let iv: Iv = core::array::from_fn(|i| (0xf0 + i) as u8);
        let tweak = 0x8000_0005u32;
        let cipher = Aes128::new(&Array::from(sd));
        let mut expected = Vec::new();
        let base_word = u32::from_le_bytes(iv[12..16].try_into().unwrap()).wrapping_add(tweak);
        let c0 = u32::from_le_bytes(iv[0..4].try_into().unwrap());
        for j in 0..10u32 {
            let mut block = iv;
            block[0..4].copy_from_slice(&c0.wrapping_add(j).to_le_bytes());
            block[12..16].copy_from_slice(&base_word.to_le_bytes());
            let mut b = Array::from(block);
            cipher.encrypt_block(&mut b);
            expected.extend_from_slice(&b);
        }
        for split in [0usize, 1, 15, 16, 17, 31, 33, 100] {
            let mut prg = Prg::new(&sd, &iv, tweak);
            let mut a = vec![0u8; split];
            let mut b = vec![0u8; 160 - split];
            prg.read(&mut a);
            prg.read(&mut b);
            a.extend_from_slice(&b);
            assert_eq!(a, expected, "split {split}");
        }
        // three reads, the middle one inside a block
        let mut prg = Prg::new(&sd, &iv, tweak);
        let mut parts = vec![0u8; 160];
        prg.read(&mut parts[..3]);
        prg.read(&mut parts[3..9]);
        prg.read(&mut parts[9..]);
        assert_eq!(parts, expected);
    }
}
