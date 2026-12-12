//! The CRT tables of the six parameter sets of FAEST v3 and of FAEST-EM-192s and 192f
//! (`tables/t*.rs`, from the reference implementation, `NOTICE`), as flat slices with their row
//! lengths. FAEST-EM-128 and FAEST-EM-256 take those of FAEST-128 and FAEST-256, whose
//! $`\tau`$ and `w_grind` they share, as the reference implementation does (`instances.c`).

#[rustfmt::skip]
mod t128f;
#[rustfmt::skip]
mod t128s;
#[rustfmt::skip]
mod t192f;
#[rustfmt::skip]
mod t192s;
#[rustfmt::skip]
mod t256f;
#[rustfmt::skip]
mod t256s;
#[rustfmt::skip]
mod tem192f;
#[rustfmt::skip]
mod tem192s;

/// The tables of a parameter set: matrices over $`\mathrm{GF}(2)`$ whose rows are the linear forms
/// of one output bit each, packed little endian in 64-bit words, `*_words` words a row.
#[derive(Debug)]
pub(crate) struct Tables {
    /// `n_mult`, the AND gates of the product of a mask and $`\Delta`$.
    pub(crate) n_mult: usize,
    /// `w_grind`, of the parameter set the tables were made for (checked by the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) w_grind: usize,
    /// `F`: `n_mult` rows over the $`\lambda`$ bits of a mask.
    pub(crate) f: &'static [u64],
    /// The words of a row of `F`.
    pub(crate) f_words: usize,
    /// `G`: `n_mult` rows over the $`n_\Delta`$ bits of $`\Delta'`$.
    pub(crate) g: &'static [u64],
    /// The words of a row of `G`.
    pub(crate) g_words: usize,
    /// `W_tree`: $`\lambda`$ rows over the $`n_\Delta`$ residue bits of the trees.
    pub(crate) w_tree: &'static [u64],
    /// The words of a row of `W_tree`.
    pub(crate) w_tree_words: usize,
    /// `W_gate`: $`\lambda`$ rows over the `n_mult` outputs of the gates.
    pub(crate) w_gate: &'static [u64],
    /// The words of a row of `W_gate`.
    pub(crate) w_gate_words: usize,
    /// `W_crt`: $`\lambda`$ rows over the $`n_\Delta`$ residue bits of the trees.
    pub(crate) w_crt: &'static [u64],
    /// The words of a row of `W_crt`.
    pub(crate) w_crt_words: usize,
    /// The tree moduli $`M_i`$ as coefficient vectors, of degree $`d_i \le 12`$.
    pub(crate) moduli: &'static [u64],
    /// $`M_{\mathrm{tree}}`$, their product, as a coefficient vector of $`n_\Delta + 1`$ bits.
    pub(crate) m_tree: &'static [u64],
}

macro_rules! tables {
    ($($name:ident => $m:ident),* $(,)?) => {
        $(
            pub(crate) static $name: Tables = Tables {
                n_mult: $m::N_MULT,
                w_grind: $m::W_GRIND,
                f: $m::F.as_flattened(),
                f_words: $m::F[0].len(),
                g: $m::G.as_flattened(),
                g_words: $m::G[0].len(),
                w_tree: $m::W_TREE.as_flattened(),
                w_tree_words: $m::W_TREE[0].len(),
                w_gate: $m::W_GATE.as_flattened(),
                w_gate_words: $m::W_GATE[0].len(),
                w_crt: $m::W_CRT.as_flattened(),
                w_crt_words: $m::W_CRT[0].len(),
                moduli: &$m::TREE_MODULI,
                m_tree: &$m::M_TREE,
            };
        )*
    };
}

tables!(
    T128S => t128s,
    T128F => t128f,
    T192S => t192s,
    T192F => t192f,
    T256S => t256s,
    T256F => t256f,
    TEM192S => tem192s,
    TEM192F => tem192f,
);
