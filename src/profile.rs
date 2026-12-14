//! The parameter profiles of a level: the VOLE parameters of FAEST-λs and FAEST-λf (FAEST v2,
//! faest-rs `Tau128Small`, `Tau128Fast` and their counterparts at 192 and 256, with the grinding
//! parameter `WGRIND`), and those of FAEST v3 (Table 3.2 of its specification), whose vector
//! commitment keys every leaf's `LeafHash` with one key.
//!
//! $`\tau`$ small VOLE instances share one GGM tree: $`\tau_1`$ of them have $`k`$ bits ($`2^k`$
//! leaves) and $`\tau_0`$ have $`k - 1`$ bits. Their bits make up $`\lambda - w_{\mathrm{grind}}`$
//! bits of $`\Delta`$. The last `w_grind` bits of the challenge `chall3` must be zero, which the
//! prover reaches by grinding a counter.

use alloc::vec::Vec;
use core::marker::PhantomData;

use crate::level::Level;

/// The parameters of a profile of a level. Hidden: not part of the API.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    name: &'static str,
    tau: usize,
    k: usize,
    tau1: usize,
    t_open: usize,
    w_grind: usize,
    /// One key of LeafHash for every leaf, `H0(iv)` (FAEST v3), rather than one per instance
    /// drawn in order from its output (FAEST v2 as faest-rs implements it).
    one_uhash: bool,
}

impl Params {
    /// The VOLE parameters of FAEST-128s v2: $`\tau = 11`$ instances of 11 bits, `w_grind = 7`,
    /// `T_open = 102`, 22,528 leaves.
    pub(crate) const FAEST_128S: Self = Self {
        name: "faest-v2-128s",
        tau: 11,
        k: 12,
        tau1: 0,
        t_open: 102,
        w_grind: 7,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-128f v2: $`\tau = 16`$ instances, 8 of 8 bits and 8 of 7
    /// bits, `w_grind = 8`, `T_open = 110`, 3,072 leaves.
    pub(crate) const FAEST_128F: Self = Self {
        name: "faest-v2-128f",
        tau: 16,
        k: 8,
        tau1: 8,
        t_open: 110,
        w_grind: 8,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-192s v2: $`\tau = 16`$ instances, 4 of 12 bits and 12 of 11
    /// bits, `w_grind = 12`, `T_open = 162`, 40,960 leaves (faest-rs `Tau192Small`).
    pub(crate) const FAEST_192S: Self = Self {
        name: "faest-v2-192s",
        tau: 16,
        k: 12,
        tau1: 4,
        t_open: 162,
        w_grind: 12,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-192f v2: $`\tau = 24`$ instances, 16 of 8 bits and 8 of 7
    /// bits, `w_grind = 8`, `T_open = 163`, 5,120 leaves (faest-rs `Tau192Fast`).
    pub(crate) const FAEST_192F: Self = Self {
        name: "faest-v2-192f",
        tau: 24,
        k: 8,
        tau1: 16,
        t_open: 163,
        w_grind: 8,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-256s v2: $`\tau = 22`$ instances, 8 of 12 bits and 14 of 11
    /// bits, `w_grind = 6`, `T_open = 245`, 61,440 leaves (faest-rs `Tau256Small`).
    pub(crate) const FAEST_256S: Self = Self {
        name: "faest-v2-256s",
        tau: 22,
        k: 12,
        tau1: 8,
        t_open: 245,
        w_grind: 6,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-256f v2: $`\tau = 32`$ instances, 24 of 8 bits and 8 of 7
    /// bits, `w_grind = 8`, `T_open = 246`, 7,168 leaves (faest-rs `Tau256Fast`).
    pub(crate) const FAEST_256F: Self = Self {
        name: "faest-v2-256f",
        tau: 32,
        k: 8,
        tau1: 24,
        t_open: 246,
        w_grind: 8,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-128s v3 (Table 3.2 of its specification), those of v2.
    pub(crate) const FAEST_V3_128S: Self = Self {
        name: "faest-v3-128s",
        one_uhash: true,
        ..Self::FAEST_128S
    };

    /// The VOLE parameters of FAEST-128f v3: $`\tau = 17`$ instances, 1 of 8 bits and 16 of 7
    /// bits, `w_grind = 8`, `T_open = 108`, 2,304 leaves.
    pub(crate) const FAEST_V3_128F: Self = Self {
        name: "faest-v3-128f",
        tau: 17,
        k: 8,
        tau1: 1,
        t_open: 108,
        w_grind: 8,
        one_uhash: true,
    };

    /// The VOLE parameters of FAEST-192s v3, those of v2.
    pub(crate) const FAEST_V3_192S: Self = Self {
        name: "faest-v3-192s",
        one_uhash: true,
        ..Self::FAEST_192S
    };

    /// The VOLE parameters of FAEST-192f v3, those of v2.
    pub(crate) const FAEST_V3_192F: Self = Self {
        name: "faest-v3-192f",
        one_uhash: true,
        ..Self::FAEST_192F
    };

    /// The VOLE parameters of FAEST-256s v3: those of v2 but `T_open = 225`.
    pub(crate) const FAEST_V3_256S: Self = Self {
        name: "faest-v3-256s",
        t_open: 225,
        one_uhash: true,
        ..Self::FAEST_256S
    };

    /// The VOLE parameters of FAEST-256f v3: $`\tau = 33`$ instances, 17 of 8 bits and 16 of 7
    /// bits, `w_grind = 8`, `T_open = 229`, 6,400 leaves.
    pub(crate) const FAEST_V3_256F: Self = Self {
        name: "faest-v3-256f",
        tau: 33,
        k: 8,
        tau1: 17,
        t_open: 229,
        w_grind: 8,
        one_uhash: true,
    };

    /// The VOLE parameters of FAEST-EM-128s v3 (Table 3.1 of its specification): those of
    /// FAEST-128s but `T_open = 103`. FAEST-EM's leaves have no LeafHash, and so no key of it.
    pub(crate) const FAEST_EM_V3_128S: Self = Self {
        name: "faest-em-v3-128s",
        t_open: 103,
        one_uhash: false,
        ..Self::FAEST_128S
    };

    /// The VOLE parameters of FAEST-EM-128f v3: those of FAEST-128f v3 but `T_open = 105`.
    pub(crate) const FAEST_EM_V3_128F: Self = Self {
        name: "faest-em-v3-128f",
        t_open: 105,
        one_uhash: false,
        ..Self::FAEST_V3_128F
    };

    /// The VOLE parameters of FAEST-EM-192s v3: $`\tau = 16`$ instances, 8 of 12 bits and 8 of 11
    /// bits, `w_grind = 8`, `T_open = 162`, 49,152 leaves.
    pub(crate) const FAEST_EM_V3_192S: Self = Self {
        name: "faest-em-v3-192s",
        tau: 16,
        k: 12,
        tau1: 8,
        t_open: 162,
        w_grind: 8,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-EM-192f v3: $`\tau = 25`$ instances, 9 of 8 bits and 16 of 7
    /// bits, `w_grind = 8`, `T_open = 171`, 4,352 leaves.
    pub(crate) const FAEST_EM_V3_192F: Self = Self {
        name: "faest-em-v3-192f",
        tau: 25,
        k: 8,
        tau1: 9,
        t_open: 171,
        w_grind: 8,
        one_uhash: false,
    };

    /// The VOLE parameters of FAEST-EM-256s v3: those of FAEST-256s but `T_open = 218`.
    pub(crate) const FAEST_EM_V3_256S: Self = Self {
        name: "faest-em-v3-256s",
        t_open: 218,
        one_uhash: false,
        ..Self::FAEST_256S
    };

    /// The VOLE parameters of FAEST-EM-256f v3, those of FAEST-256f v3.
    pub(crate) const FAEST_EM_V3_256F: Self = Self {
        name: "faest-em-v3-256f",
        one_uhash: false,
        ..Self::FAEST_V3_256F
    };
}

/// The parameters of the VOLE commitment of a proof at the level `L`: [`Profile::SMALL`] for
/// shorter proofs, [`Profile::FAST`] for faster ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Profile<L: Level> {
    params: Params,
    level: PhantomData<L>,
}

impl<L: Level> Profile<L> {
    /// The small profile, the VOLE parameters of FAEST-λs v2: at $`\lambda = 128`$, $`\tau = 11`$
    /// instances of 11 bits, `w_grind = 7`, `T_open = 102`, 22,528 leaves; at $`192`$, 16
    /// instances, 4 of 12 bits and 12 of 11, `w_grind = 12`, `T_open = 162`, 40,960 leaves; at
    /// $`256`$, 22 instances, 8 of 12 bits and 14 of 11, `w_grind = 6`, `T_open = 245`, 61,440
    /// leaves.
    pub const SMALL: Self = Self {
        params: L::PROFILES[0],
        level: PhantomData,
    };

    /// The fast profile, the VOLE parameters of FAEST-λf v2: at $`\lambda = 128`$, $`\tau = 16`$
    /// instances, 8 of 8 bits and 8 of 7 bits, `w_grind = 8`, `T_open = 110`, 3,072 leaves; at
    /// $`192`$, 24 instances, 16 of 8 bits and 8 of 7, `w_grind = 8`, `T_open = 163`, 5,120
    /// leaves; at $`256`$, 32 instances, 24 of 8 bits and 8 of 7, `w_grind = 8`, `T_open = 246`,
    /// 7,168 leaves.
    pub const FAST: Self = Self {
        params: L::PROFILES[1],
        level: PhantomData,
    };

    /// Both profiles.
    pub const ALL: [Self; 2] = [Self::SMALL, Self::FAST];

    /// The small profile of FAEST v3, the VOLE parameters of FAEST-λs v3 (Table 3.2 of its
    /// specification), whose vector commitment keys every leaf's `LeafHash` with the same key,
    /// drawn from `iv`, where FAEST v2 keys each instance's leaves with a key of their own: at
    /// $`\lambda = 128`$ and $`192`$ the parameters of [`Self::SMALL`], at $`256`$ those with
    /// `T_open = 225`. Its proofs differ from those of [`Self::SMALL`], and the name of the profile
    /// (`"faest-v3-128s"`) enters the hash of the statement.
    pub const SMALL_V3: Self = Self {
        params: L::PROFILES_V3[0],
        level: PhantomData,
    };

    /// The fast profile of FAEST v3, the VOLE parameters of FAEST-λf v3, its vector commitment
    /// keyed as [`Self::SMALL_V3`]'s: at $`\lambda = 128`$, $`\tau = 17`$ instances, 1 of 8 bits
    /// and 16 of 7 bits, `w_grind = 8`, `T_open = 108`, 2,304 leaves; at $`192`$ the parameters of
    /// [`Self::FAST`]; at $`256`$, 33 instances, 17 of 8 bits and 16 of 7, `w_grind = 8`,
    /// `T_open = 229`, 6,400 leaves.
    pub const FAST_V3: Self = Self {
        params: L::PROFILES_V3[1],
        level: PhantomData,
    };

    /// The profile of `params`, which must be parameters of this level (FAEST v3's for
    /// [`crate::faest`]).
    pub(crate) const fn from_params(params: Params) -> Self {
        Self {
            params,
            level: PhantomData,
        }
    }

    /// The name of the profile, which enters the hash of the statement (`"faest-v2-128s"`,
    /// `"faest-v2-128f"`).
    pub const fn name(&self) -> &'static str {
        self.params.name
    }

    /// The number of small VOLE instances $`\tau`$.
    pub const fn tau(&self) -> usize {
        self.params.tau
    }

    /// The grinding parameter `w_grind`.
    pub const fn w_grind(&self) -> usize {
        self.params.w_grind
    }

    /// The opening threshold `T_open`.
    pub const fn t_open(&self) -> usize {
        self.params.t_open
    }

    /// Whether every leaf takes the same key of LeafHash (FAEST v3).
    pub(crate) const fn one_uhash(&self) -> bool {
        self.params.one_uhash
    }

    /// The number of instances with $`k`$ bits.
    pub const fn tau1(&self) -> usize {
        self.params.tau1
    }

    /// The larger bit length $`k`$.
    pub const fn k(&self) -> usize {
        self.params.k
    }

    /// The bit length of instance `i` (`bavc_max_node_depth`).
    #[doc(hidden)]
    pub const fn depth(&self, i: usize) -> usize {
        if i < self.params.tau1 {
            self.params.k
        } else {
            self.params.k - 1
        }
    }

    /// The number of leaves of instance `i`, $`N_i = 2^{\mathrm{depth}(i)}`$.
    #[doc(hidden)]
    pub const fn leaves_of(&self, i: usize) -> usize {
        1 << self.depth(i)
    }

    /// The number of leaves of the tree, $`L = \sum N_i`$.
    #[doc(hidden)]
    pub const fn leaves(&self) -> usize {
        self.params.tau1 * (1 << self.params.k)
            + (self.params.tau - self.params.tau1) * (1 << (self.params.k - 1))
    }

    /// The index of the first leaf of instance `i` in the order of the instances
    /// (`bavc_index_offset`).
    #[doc(hidden)]
    pub const fn leaf_offset(&self, i: usize) -> usize {
        if i < self.params.tau1 {
            (1 << self.params.k) * i
        } else {
            self.params.tau1 * (1 << self.params.k)
                + (1 << (self.params.k - 1)) * (i - self.params.tau1)
        }
    }

    /// The first bit of instance `i` in $`\Delta`$ (`tau1_offset`, `tau0_offset`).
    #[doc(hidden)]
    pub const fn bit_offset(&self, i: usize) -> usize {
        if i < self.params.tau1 {
            self.params.k * i
        } else {
            self.params.tau1 * self.params.k + (self.params.k - 1) * (i - self.params.tau1)
        }
    }

    /// The node of the tree that holds leaf `j` of instance `i` (`pos_in_tree`): the instances
    /// are interleaved over the leaves of one tree of $`2L - 1`$ nodes.
    #[doc(hidden)]
    pub const fn pos_in_tree(&self, i: usize, j: usize) -> usize {
        let half = 1 << (self.params.k - 1);
        let l = self.leaves();
        if j < half {
            l - 1 + self.params.tau * j + i
        } else {
            l - 1 + self.params.tau * half + self.params.tau1 * (j & (half - 1)) + i
        }
    }

    /// The bits of $`\Delta`$ that the instances cover, $`\lambda - w_{\mathrm{grind}}`$.
    #[doc(hidden)]
    pub const fn delta_bits(&self) -> usize {
        L::LAMBDA - self.params.w_grind
    }

    /// The bytes of the opening of the vector commitment: the commitments of the $`\tau`$ hidden
    /// leaves ($`3\lambda`$ bits each) and `T_open` nodes.
    #[doc(hidden)]
    pub const fn decommitment_bytes(&self) -> usize {
        (self.params.tau * 3 + self.params.t_open) * (L::LAMBDA / 8)
    }

    /// The indices $`\Delta_i`$ of the hidden leaves encoded in `chall3` (`decode_all_chall_3`):
    /// the `depth(i)` bits of instance `i` from bit `bit_offset(i)`, least significant first.
    #[doc(hidden)]
    pub fn decode_challenge(&self, chall3: &[u8]) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.params.tau);
        self.decode_challenge_into(chall3, &mut out);
        out
    }

    /// [`Self::decode_challenge`] into `out`, which it empties first.
    pub(crate) fn decode_challenge_into(&self, chall3: &[u8], out: &mut Vec<usize>) {
        out.clear();
        out.extend(self.decode_challenge_iter(chall3));
    }

    /// The indices of [`Self::decode_challenge`], one by one.
    fn decode_challenge_iter<'a>(&'a self, chall3: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
        (0..self.params.tau).map(|i| {
            let start = self.bit_offset(i);
            (0..self.depth(i)).fold(0usize, |acc, b| {
                let bit = start + b;
                acc | ((((chall3[bit / 8] >> (bit % 8)) & 1) as usize) << b)
            })
        })
    }

    /// Whether the last `w_grind` bits of `chall3` are zero (`check_challenge_3`).
    #[doc(hidden)]
    pub fn challenge_is_ground(&self, chall3: &[u8]) -> bool {
        (self.delta_bits()..L::LAMBDA).all(|bit| (chall3[bit / 8] >> (bit % 8)) & 1 == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::level::L128;
    use alloc::vec;

    #[test]
    fn the_instances_cover_delta_and_the_leaves() {
        for p in Profile::<L128>::ALL {
            let bits: usize = (0..p.tau()).map(|i| p.depth(i)).sum();
            assert_eq!(bits, p.delta_bits(), "{}", p.name());
            let leaves: usize = (0..p.tau()).map(|i| p.leaves_of(i)).sum();
            assert_eq!(leaves, p.leaves());
            for i in 0..p.tau() - 1 {
                assert_eq!(p.bit_offset(i) + p.depth(i), p.bit_offset(i + 1));
                assert_eq!(p.leaf_offset(i) + p.leaves_of(i), p.leaf_offset(i + 1));
            }
            let last = p.tau() - 1;
            assert_eq!(p.bit_offset(last) + p.depth(last), p.delta_bits());
            assert_eq!(p.leaf_offset(last) + p.leaves_of(last), p.leaves());
            // every leaf of every instance is a distinct leaf node of the tree
            let mut seen = vec![false; p.leaves()];
            for i in 0..p.tau() {
                for j in 0..p.leaves_of(i) {
                    let pos = p.pos_in_tree(i, j);
                    assert!(pos >= p.leaves() - 1 && pos < 2 * p.leaves() - 1);
                    assert!(!seen[pos - (p.leaves() - 1)]);
                    seen[pos - (p.leaves() - 1)] = true;
                }
            }
            assert!(seen.iter().all(|&s| s));
        }
        assert_eq!(Profile::<L128>::SMALL.leaves(), 22_528);
        assert_eq!(Profile::<L128>::FAST.leaves(), 3_072);
    }
}
