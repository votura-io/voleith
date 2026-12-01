//! The tweakable PRG of FAEST at $`\lambda = 128`$ (faest-rs `prg::PRG128`): AES-128 in counter
//! mode under the key `sd`, on the blocks of the IV with the tweak added to its last 32-bit word
//! (little endian, wrapping) and the block counter added to its first 32-bit word (little endian,
//! wrapping), as RustCrypto's `ctr::Ctr32LE`.

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16},
};

/// The bytes of a PRG key, of an IV and of a seed ($`\lambda = 128`$).
pub const SEED_BYTES: usize = 16;

/// A 128-bit IV.
pub type Iv = [u8; 16];

/// A keyed PRG with its tweaked IV, from which output is drawn in order.
///
/// The cipher is held in `ManuallyDrop`: a build in which another crate enables the feature
/// `zeroize` of `aes` would otherwise wipe every key schedule on drop, and a proof keys tens of
/// thousands of PRGs (the nodes and leaves of the tree), which doubled the time of a
/// verification. The key schedules live on the stack and are overwritten by the next PRG, and
/// the seeds they come from are wiped by their owners ([`crate::bavc`], [`crate::vole`]).
pub struct Prg {
    cipher: core::mem::ManuallyDrop<Aes128>,
    block: [u8; 16],
    counter: u32,
    buffer: [u8; 16],
    used: usize,
}

impl Prg {
    /// `PRG(sd, iv, tweak)`.
    #[inline]
    pub fn new(sd: &[u8; SEED_BYTES], iv: &Iv, tweak: u32) -> Self {
        let mut block = *iv;
        let word =
            u32::from_le_bytes(block[12..16].try_into().expect("4 bytes")).wrapping_add(tweak);
        block[12..16].copy_from_slice(&word.to_le_bytes());
        let counter = u32::from_le_bytes(block[0..4].try_into().expect("4 bytes"));
        Self {
            cipher: core::mem::ManuallyDrop::new(Aes128::new(&Array::from(*sd))),
            block,
            counter,
            buffer: [0; 16],
            used: 16,
        }
    }

    fn next_input(&mut self) -> Array<u8, U16> {
        let mut input = Array::from(self.block);
        input[0..4].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        input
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
        // whole blocks, encrypted in batches so that the AES backend pipelines them
        let (blocks, tail) = Array::<u8, U16>::slice_as_chunks_mut(out);
        for chunk in blocks.chunks_mut(64) {
            for block in chunk.iter_mut() {
                *block = self.next_input();
            }
            self.cipher.encrypt_blocks(chunk);
        }
        if !tail.is_empty() {
            let mut block = self.next_input();
            self.cipher.encrypt_block(&mut block);
            self.buffer.copy_from_slice(&block);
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

#[cfg(test)]
mod tests {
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
    }
}
