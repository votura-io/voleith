//! The parameter profiles: the VOLE parameters of FAEST-128s and FAEST-128f (FAEST v2,
//! faest-rs `Tau128Small`, `Tau128Fast` and the grinding parameter `WGRIND`).
//!
//! $`\tau`$ small VOLE instances share one GGM tree: $`\tau_1`$ of them have $`k`$ bits ($`2^k`$
//! leaves) and $`\tau_0`$ have $`k - 1`$ bits. Their bits make up $`\lambda - w_{\mathrm{grind}}`$
//! bits of $`\Delta`$. The last `w_grind` bits of the challenge `chall3` must be zero, which the
//! prover reaches by grinding a counter.

/// $`\lambda`$, the security parameter, in bits.
pub const LAMBDA: usize = 128;
/// $`\lambda`$ in bytes.
pub const LAMBDA_BYTES: usize = LAMBDA / 8;

/// The parameters of the VOLE commitment of a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Profile {
    name: &'static str,
    tau: usize,
    k: usize,
    tau1: usize,
    t_open: usize,
    w_grind: usize,
}

impl Profile {
    /// The small profile, the VOLE parameters of FAEST-128s v2: $`\tau = 11`$ instances of 11
    /// bits, `w_grind = 7`, `T_open = 102`, 22,528 leaves.
    pub const SMALL: Self = Self {
        name: "faest-v2-128s",
        tau: 11,
        k: 12,
        tau1: 0,
        t_open: 102,
        w_grind: 7,
    };

    /// The fast profile, the VOLE parameters of FAEST-128f v2: $`\tau = 16`$ instances, 8 of 8
    /// bits and 8 of 7 bits, `w_grind = 8`, `T_open = 110`, 3,072 leaves.
    pub const FAST: Self = Self {
        name: "faest-v2-128f",
        tau: 16,
        k: 8,
        tau1: 8,
        t_open: 110,
        w_grind: 8,
    };

    /// Both profiles.
    pub const ALL: [Self; 2] = [Self::SMALL, Self::FAST];

    /// The name of the profile, which enters the hash of the statement.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The number of small VOLE instances $`\tau`$.
    pub const fn tau(&self) -> usize {
        self.tau
    }

    /// The grinding parameter `w_grind`.
    pub const fn w_grind(&self) -> usize {
        self.w_grind
    }

    /// The opening threshold `T_open`.
    pub const fn t_open(&self) -> usize {
        self.t_open
    }

    /// The number of instances with $`k`$ bits.
    pub const fn tau1(&self) -> usize {
        self.tau1
    }

    /// The larger bit length $`k`$.
    pub const fn k(&self) -> usize {
        self.k
    }

    /// The bit length of instance `i` (`bavc_max_node_depth`).
    pub const fn depth(&self, i: usize) -> usize {
        if i < self.tau1 { self.k } else { self.k - 1 }
    }

    /// The number of leaves of instance `i`, $`N_i = 2^{\mathrm{depth}(i)}`$.
    pub const fn leaves_of(&self, i: usize) -> usize {
        1 << self.depth(i)
    }

    /// The number of leaves of the tree, $`L = \sum N_i`$.
    pub const fn leaves(&self) -> usize {
        self.tau1 * (1 << self.k) + (self.tau - self.tau1) * (1 << (self.k - 1))
    }

    /// The index of the first leaf of instance `i` in the order of the instances
    /// (`bavc_index_offset`).
    pub const fn leaf_offset(&self, i: usize) -> usize {
        if i < self.tau1 {
            (1 << self.k) * i
        } else {
            self.tau1 * (1 << self.k) + (1 << (self.k - 1)) * (i - self.tau1)
        }
    }

    /// The first bit of instance `i` in $`\Delta`$ (`tau1_offset`, `tau0_offset`).
    pub const fn bit_offset(&self, i: usize) -> usize {
        if i < self.tau1 {
            self.k * i
        } else {
            self.tau1 * self.k + (self.k - 1) * (i - self.tau1)
        }
    }

    /// The node of the tree that holds leaf `j` of instance `i` (`pos_in_tree`): the instances
    /// are interleaved over the leaves of one tree of $`2L - 1`$ nodes.
    pub const fn pos_in_tree(&self, i: usize, j: usize) -> usize {
        let half = 1 << (self.k - 1);
        let l = self.leaves();
        if j < half {
            l - 1 + self.tau * j + i
        } else {
            l - 1 + self.tau * half + self.tau1 * (j & (half - 1)) + i
        }
    }

    /// The bits of $`\Delta`$ that the instances cover, $`\lambda - w_{\mathrm{grind}}`$.
    pub const fn delta_bits(&self) -> usize {
        LAMBDA - self.w_grind
    }

    /// The bytes of the opening of the vector commitment: the commitments of the $`\tau`$ hidden
    /// leaves ($`3\lambda`$ bits each) and `T_open` nodes.
    pub const fn decommitment_bytes(&self) -> usize {
        self.tau * 3 * LAMBDA_BYTES + self.t_open * LAMBDA_BYTES
    }

    /// The indices $`\Delta_i`$ of the hidden leaves encoded in `chall3` (`decode_all_chall_3`):
    /// the `depth(i)` bits of instance `i` from bit `bit_offset(i)`, least significant first.
    pub fn decode_challenge(&self, chall3: &[u8; LAMBDA_BYTES]) -> Vec<usize> {
        (0..self.tau)
            .map(|i| {
                let start = self.bit_offset(i);
                (0..self.depth(i)).fold(0usize, |acc, b| {
                    let bit = start + b;
                    acc | ((((chall3[bit / 8] >> (bit % 8)) & 1) as usize) << b)
                })
            })
            .collect()
    }

    /// Whether the last `w_grind` bits of `chall3` are zero (`check_challenge_3`).
    pub fn challenge_is_ground(&self, chall3: &[u8; LAMBDA_BYTES]) -> bool {
        (self.delta_bits()..LAMBDA).all(|bit| (chall3[bit / 8] >> (bit % 8)) & 1 == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_instances_cover_delta_and_the_leaves() {
        for p in Profile::ALL {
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
        assert_eq!(Profile::SMALL.leaves(), 22_528);
        assert_eq!(Profile::FAST.leaves(), 3_072);
    }
}
