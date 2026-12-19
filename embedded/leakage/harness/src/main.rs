//! TVLA of voleith's masked primitives (the probes of ../probes, built for a Cortex-M4) on the Thumb
//! interpreter of side-channel-toolkit's `leakage`.
//!
//! Usage: voleith-masked-harness ELF count
//!        voleith-masked-harness ELF tvla RUNS SEED THREADS [PROBE,PROBE,...]
//!        voleith-masked-harness ELF check RUNS SEED THREADS [all] [SHARD/SHARDS]
//!
//! `check` leaves out the slow probes unless `all` is given. `SHARD/SHARDS`, such as `1/3`, runs the
//! tests whose place in the list of all is `SHARD` modulo `SHARDS`: each keeps its place, which
//! seeds its draws, so that the shards together give the results of one run, in parallel.
//!
//! `check` runs every test of every probe and fails if an instruction of a masked probe or of the
//! masked calibration reaches |t| 7 in any model and test, or if the plain calibration does not
//! pass |t| 10 in every model: the simulation must see a leak where there is one. 7 rather than
//! the usual 4.5: the probes run up to a million instructions, in three models and up to 21 tests,
//! 53 million values of t in CI's check (74 million with the slow probe), of which chance puts one
//! above 6 about once in 9 runs and above 7 about once in 7,300, as far as the values are
//! independent, which those of nearby instructions are not. The leaks that the simulation found in the first version of the masked
//! primitives reached |t| 35 to 277 at 5,000 runs a class, about 15 to 120 at 1,000.
//!
//! Every run of both classes draws fresh shares of its secrets and fresh random words, as masking
//! must. Public inputs are fixed, the same in every run.
//!
//! First order: the fixed class keeps one secret (drawn once from the seed and the probe's name),
//! the random class draws a new one each run. With three shares, also the test of each pair of
//! shares of each secret input, as side-channel-toolkit's tests/leakage.rs (`pairs_of_three_shares`):
//! in the fixed class shares i and j of the input combine to a constant and the third is random, so
//! that the secret is uniform in both classes, and an instruction whose power depends on that pair
//! shows. Such an instruction loses the second order: with one more that depends on the third
//! share, an attack of the second order gets the secret.
//!
//! Output, one line per probe, model and test: the instructions of a run, the largest |t| and
//! where, the count of instructions above 4.5 and 6, and the functions with the most of them.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use side_channel_toolkit::leakage::{Arg, Model, Program, tvla};

/// SplitMix64.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64, name: &str, stream: u64) -> Self {
        let mut h = seed ^ stream.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for b in name.bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        Rng(h)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend_from_slice(&self.next().to_le_bytes());
        }
        v.truncate(n);
        v
    }
}

/// How the shares of a secret input lie in its argument.
#[derive(Clone, Copy)]
enum Layout {
    /// Share after share, each the whole input.
    ShareMajor,
    /// Word after word of 4 bytes, the shares of a word side by side.
    Interleaved,
}

/// The parts of a probe's arguments, in order.
#[derive(Clone, Copy)]
enum Part {
    /// Secret input `k`, of `len` bytes, in shares.
    Secret(usize, usize),
    /// A public input of `len` bytes, the same in every run.
    Public(usize),
    /// `n` random words of 64 bits.
    Words(usize),
    /// An output of `len` bytes.
    Output(usize),
}

struct Probe {
    name: &'static str,
    shares: usize,
    layout: Layout,
    parts: Vec<Part>,
    /// The calibration, whose runs the tests need more of.
    calib: bool,
    /// Too long for CI's check: `check` runs it only when asked (`all`).
    slow: bool,
}

impl Probe {
    fn secrets(&self) -> Vec<usize> {
        self.parts
            .iter()
            .filter_map(|p| {
                if let Part::Secret(_, len) = p {
                    Some(*len)
                } else {
                    None
                }
            })
            .collect()
    }
}

fn probes() -> Vec<Probe> {
    use Layout::*;
    use Part::*;
    let p = |name, shares, layout, parts: Vec<Part>| Probe {
        name,
        shares,
        layout,
        parts,
        calib: false,
        slow: false,
    };
    let mut v = vec![
        Probe {
            name: "calib_mask_and_u32_2",
            shares: 2,
            layout: ShareMajor,
            parts: vec![Secret(0, 4), Secret(1, 4), Words(1), Output(8)],
            calib: true,
            slow: false,
        },
        Probe {
            name: "calib_mask_and_u32_3",
            shares: 3,
            layout: ShareMajor,
            parts: vec![Secret(0, 4), Secret(1, 4), Words(3), Output(12)],
            calib: true,
            slow: false,
        },
        Probe {
            name: "calib_plain_and_u32",
            shares: 1,
            layout: ShareMajor,
            parts: vec![Secret(0, 4), Secret(1, 4), Output(4)],
            calib: true,
            slow: false,
        },
    ];
    v.extend([
        p(
            "m_gf128_mul_2",
            2,
            ShareMajor,
            vec![Secret(0, 16), Secret(1, 16), Words(2), Output(32)],
        ),
        p(
            "m_gf128_mul_3",
            3,
            ShareMajor,
            vec![Secret(0, 16), Secret(1, 16), Words(6), Output(48)],
        ),
        p(
            "m_sbox_2",
            2,
            Interleaved,
            vec![Secret(0, 32), Words(32), Output(64)],
        ),
        p(
            "m_sbox_3",
            3,
            Interleaved,
            vec![Secret(0, 32), Words(96), Output(96)],
        ),
        p(
            "m_chi_2",
            2,
            Interleaved,
            vec![Secret(0, 20), Words(5), Output(40)],
        ),
        p(
            "m_chi_3",
            3,
            Interleaved,
            vec![Secret(0, 20), Words(15), Output(60)],
        ),
        p(
            "m_keccak_2",
            2,
            ShareMajor,
            vec![Secret(0, 200), Words(1200), Output(400)],
        ),
        p(
            "m_keccak_3",
            3,
            ShareMajor,
            vec![Secret(0, 200), Words(3600), Output(600)],
        ),
        p(
            "m_aes128_2",
            2,
            ShareMajor,
            vec![Secret(0, 16), Public(16), Words(640), Output(272)],
        ),
        p(
            "m_aes128_3",
            3,
            ShareMajor,
            vec![Secret(0, 16), Public(16), Words(1920), Output(408)],
        ),
        p(
            "m_em128_2",
            2,
            ShareMajor,
            vec![Secret(0, 16), Public(16), Words(320), Output(192)],
        ),
        p(
            "m_em128_3",
            3,
            ShareMajor,
            vec![Secret(0, 16), Public(16), Words(960), Output(288)],
        ),
    ]);
    // the pieces of the masked signing at FAEST-128f's parameters
    for (n, w) in [(2usize, 1usize), (3, 3)] {
        let name =
            |base: &str| -> &'static str { Box::leak(format!("{base}_{n}").into_boxed_str()) };
        v.extend([
            p(
                name("m_ctr128"),
                n,
                ShareMajor,
                vec![Secret(0, 16), Public(16), Words(700 * w), Output(32 * n)],
            ),
            p(
                name("m_check"),
                n,
                ShareMajor,
                vec![Secret(0, 32), Words(16 * w), Output(1)],
            ),
            p(
                name("m_leaf128"),
                n,
                ShareMajor,
                vec![Secret(0, 16), Public(16), Words(1000 * w), Output(64 * n)],
            ),
            p(
                name("m_expand"),
                n,
                ShareMajor,
                vec![Secret(0, 16), Public(17), Words(700 * w), Output(288 * n)],
            ),
            p(
                name("m_vecmul"),
                n,
                ShareMajor,
                vec![Secret(0, 32), Secret(1, 32), Words(16 * w), Output(32 * n)],
            ),
            p(
                name("m_h5"),
                n,
                ShareMajor,
                vec![Secret(0, 16), Public(20), Words(1300 * w), Output(8 * n)],
            ),
            p(
                name("m_refresh"),
                n,
                ShareMajor,
                vec![Secret(0, 16), Words(4 * (n - 1)), Output(16 * n)],
            ),
            p(
                name("m_qsbox"),
                n,
                ShareMajor,
                vec![Secret(0, 4), Secret(1, 128), Words(100 * w), Output(32 * n)],
            ),
            p(
                name("m_h3"),
                n,
                ShareMajor,
                vec![Secret(0, 16), Public(48), Words(1300 * w), Output(16 * n)],
            ),
            p(
                name("m_volecheck"),
                n,
                ShareMajor,
                vec![Secret(0, 578), Public(136), Output(128 * n)],
            ),
            p(
                name("m_gatelabel"),
                n,
                ShareMajor,
                vec![Secret(0, 2048), Output(64 * n)],
            ),
            p(
                name("m_transpose"),
                n,
                ShareMajor,
                vec![Secret(0, 5120), Output(5120 * n)],
            ),
        ]);
    }
    // QuickSilver's S-box with three shares: about a million instructions a run, 21 tests
    for probe in v.iter_mut().filter(|p| p.name == "m_qsbox_3") {
        probe.slow = true;
    }
    v
}

/// `n` shares of `secret`, the first `n - 1` random; with `pair = Some((i, j, c))`, shares of a
/// random secret whose shares `i` and `j` combine to `c` byte by byte.
fn share(
    secret: &[u8],
    n: usize,
    pair: Option<(usize, usize, &[u8])>,
    rng: &mut Rng,
) -> Vec<Vec<u8>> {
    let mut s: Vec<Vec<u8>> = (0..n).map(|_| rng.bytes(secret.len())).collect();
    match pair {
        Some((i, j, c)) => {
            for k in 0..secret.len() {
                s[j][k] = c[k] ^ s[i][k];
            }
        }
        None => {
            for k in 0..secret.len() {
                s[0][k] = secret[k] ^ s[1..].iter().fold(0, |acc, x| acc ^ x[k]);
            }
        }
    }
    s
}

/// The argument of a secret input from its shares.
fn lay(shares: &[Vec<u8>], layout: Layout) -> Vec<u8> {
    match layout {
        Layout::ShareMajor => shares.concat(),
        Layout::Interleaved => {
            let len = shares[0].len();
            let mut out = Vec::with_capacity(len * shares.len());
            for w in (0..len).step_by(4) {
                for s in shares {
                    out.extend_from_slice(&s[w..w + 4]);
                }
            }
            out
        }
    }
}

/// The arguments of a run: the secrets (or, with `pair = Some((k, i, j, c))`, a random secret for
/// input `k` whose shares `i` and `j` combine to `c`), fresh shares and words from `rng`.
fn arguments(
    p: &Probe,
    secrets: &[Vec<u8>],
    pair: Option<(usize, usize, usize, &[u8])>,
    public: &[Vec<u8>],
    rng: &mut Rng,
) -> Vec<Arg> {
    let mut pub_at = 0;
    p.parts
        .iter()
        .map(|part| match *part {
            Part::Secret(k, _) => {
                let paired = pair.and_then(|(pk, i, j, c)| (pk == k).then_some((i, j, c)));
                Arg::Bytes(lay(&share(&secrets[k], p.shares, paired, rng), p.layout))
            }
            Part::Public(_) => {
                pub_at += 1;
                Arg::Bytes(public[pub_at - 1].clone())
            }
            Part::Words(n) => Arg::Bytes(rng.bytes(8 * n)),
            Part::Output(len) => Arg::Bytes(vec![0; len]),
        })
        .collect()
}

/// The function that holds each address, from the program's symbols.
struct Symbols(Vec<(u32, String)>);

impl Symbols {
    fn new(program: &Program) -> Self {
        let mut v: Vec<(u32, String)> = program
            .functions()
            .map(|(name, a)| (a & !1, format!("{:#}", rustc_demangle::demangle(name))))
            .collect();
        v.sort();
        Symbols(v)
    }

    fn of(&self, address: u32) -> (&str, u32) {
        let a = address & !1;
        match self.0.partition_point(|(start, _)| *start <= a) {
            0 => ("?", a),
            i => (&self.0[i - 1].1, a - self.0[i - 1].0),
        }
    }
}

fn model_name(m: Model) -> &'static str {
    match m {
        Model::Value => "value",
        Model::Transition => "transition",
        Model::Bus => "bus",
        _ => "other",
    }
}

/// A test: first order, or the pair `(input, i, j)` of a probe with three shares.
#[derive(Clone, Copy)]
enum Test {
    First,
    Pair(usize, usize, usize),
}

/// The |t| that a masked probe must stay below in `check`.
const CHECK_MASKED: f64 = 7.0;

/// The |t| that the plain calibration must pass in `check`.
const CHECK_PLAIN: f64 = 10.0;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let elf = std::fs::read(&args[1]).expect("the probes' ELF");
    let mut program = Program::load(&elf).expect("a program the interpreter runs");
    program.set_step_limit(50_000_000);
    let symbols = Symbols::new(&program);
    let all = probes();
    match args[2].as_str() {
        "count" => {
            let mut r = Rng::new(1, "count", 0);
            for p in &all {
                let secrets: Vec<Vec<u8>> = p.secrets().iter().map(|&n| r.bytes(n)).collect();
                let public: Vec<Vec<u8>> = p
                    .parts
                    .iter()
                    .filter_map(|x| {
                        if let Part::Public(n) = x {
                            Some(r.bytes(*n))
                        } else {
                            None
                        }
                    })
                    .collect();
                let a = arguments(p, &secrets, None, &public, &mut r);
                match program.call(p.name, &a) {
                    Ok(run) => println!("{:<22} {:>9} instructions", p.name, run.steps.len()),
                    Err(e) => println!("{:<22} error: {e}", p.name),
                }
            }
        }
        command @ ("tvla" | "check") => {
            let check = command == "check";
            let runs: usize = args[3].parse().unwrap();
            let seed: u64 = args[4].parse().unwrap();
            let threads: usize = args[5].parse().unwrap();
            let only: Option<Vec<String>> = if check {
                None
            } else {
                args.get(6)
                    .map(|s| s.split(',').map(str::to_string).collect())
            };
            // `check` leaves out the slow probes unless an argument is `all`, and runs a shard of
            // the tests with an argument `SHARD/SHARDS`
            let extra = if check {
                &args[6.min(args.len())..]
            } else {
                &[][..]
            };
            let with_slow = !check || extra.iter().any(|a| a == "all");
            let (shard, shards) = extra
                .iter()
                .find_map(|a| {
                    let (k, n) = a.split_once('/')?;
                    Some((k.parse::<usize>().ok()?, n.parse::<usize>().ok()?))
                })
                .unwrap_or((0, 1));
            assert!(shard < shards, "a shard below the number of shards");
            let mut tasks = Vec::new();
            for p in &all {
                if only
                    .as_ref()
                    .is_some_and(|o| !o.iter().any(|n| n == p.name))
                    || (p.slow && !with_slow)
                {
                    continue;
                }
                let mut tests = vec![Test::First];
                if p.shares == 3 {
                    for input in 0..p.secrets().len() {
                        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                            tests.push(Test::Pair(input, i, j));
                        }
                    }
                }
                for m in [Model::Value, Model::Transition, Model::Bus] {
                    for &t in &tests {
                        tasks.push((tasks.len(), p, m, t));
                    }
                }
            }
            tasks.retain(|&(place, ..)| place % shards == shard);
            println!(
                "# side-channel-toolkit 0.2.5 leakage, ISA {:?}, runs {runs} per class (10 times for the calibration), seed {seed}, fresh shares and words every run",
                program.isa()
            );
            let next = AtomicUsize::new(0);
            let out = Mutex::new(BTreeMap::new());
            std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| {
                        while let Some(&(i, p, m, test)) =
                            tasks.get(next.fetch_add(1, Ordering::Relaxed))
                        {
                            let n = if p.calib { 10 * runs } else { runs };
                            let lens = p.secrets();
                            let fixed: Vec<Vec<u8>> = lens
                                .iter()
                                .enumerate()
                                .map(|(k, &len)| Rng::new(seed, p.name, 10 + k as u64).bytes(len))
                                .collect();
                            let mut pubs = Rng::new(seed, p.name, 2);
                            let public: Vec<Vec<u8>> = p
                                .parts
                                .iter()
                                .filter_map(|x| if let Part::Public(n) = x { Some(pubs.bytes(*n)) } else { None })
                                .collect();
                            let mut fresh_fixed = Rng::new(seed, p.name, 3 + 100 * i as u64);
                            let mut fresh_random = Rng::new(seed, p.name, 4 + 100 * i as u64);
                            let mut secrets_random = Rng::new(seed, p.name, 5 + 100 * i as u64);
                            let mut secrets_pair = Rng::new(seed, p.name, 6 + 100 * i as u64);
                            let label = match test {
                                Test::First => String::from("first order"),
                                Test::Pair(k, a, b) => format!("input {k} shares {a} and {b}"),
                            };
                            let started = std::time::Instant::now();
                            let constant: Vec<Vec<u8>> = lens
                                .iter()
                                .map(|&len| Rng::new(seed, p.name, 50).bytes(len))
                                .collect();
                            let plain = p.name.starts_with("calib_plain");
                            let (line, ok) = match tvla(
                                &program,
                                p.name,
                                || match test {
                                    Test::First => arguments(p, &fixed, None, &public, &mut fresh_fixed),
                                    Test::Pair(k, a, b) => {
                                        let s: Vec<Vec<u8>> = lens.iter().map(|&len| secrets_pair.bytes(len)).collect();
                                        arguments(p, &s, Some((k, a, b, &constant[k])), &public, &mut fresh_fixed)
                                    }
                                },
                                || {
                                    let s: Vec<Vec<u8>> = lens.iter().map(|&len| secrets_random.bytes(len)).collect();
                                    arguments(p, &s, None, &public, &mut fresh_random)
                                },
                                n,
                                m,
                            ) {
                                Err(e) => (format!("{:<22} {:<10} {label:<24} error: {e}", p.name, model_name(m)), false),
                                Ok(a) => {
                                    let (largest, at) = a.largest();
                                    let (f, off) = symbols.of(at);
                                    let mut per: BTreeMap<&str, (usize, f64)> = BTreeMap::new();
                                    let (mut above45, mut above6) = (0usize, 0usize);
                                    for (t, &ad) in a.t.iter().zip(&a.addresses) {
                                        if t.abs() > 4.5 {
                                            above45 += 1;
                                        }
                                        if t.abs() > 6.0 {
                                            above6 += 1;
                                            let e = per.entry(symbols.of(ad).0).or_insert((0, 0.0));
                                            e.0 += 1;
                                            e.1 = e.1.max(t.abs());
                                        }
                                    }
                                    let mut per: Vec<_> = per.into_iter().collect();
                                    per.sort_by_key(|x| core::cmp::Reverse(x.1.0));
                                    let top: Vec<String> = per
                                        .iter()
                                        .take(4)
                                        .map(|(f, (c, t))| format!("{f} {c} max {t:.1}"))
                                        .collect();
                                    let ok = if plain { largest > CHECK_PLAIN } else { largest < CHECK_MASKED };
                                    (format!(
                                        "{:<22} {:<10} {label:<24} runs {n} instructions {} largest |t| {largest:.2} at {f}+{off:#x}, above 4.5: {above45}, above 6: {above6} [{}] {:.1} s{}",
                                        p.name,
                                        model_name(m),
                                        a.addresses.len(),
                                        top.join("; "),
                                        started.elapsed().as_secs_f64(),
                                        if ok { "" } else { "  FAILS" }
                                    ), ok)
                                }
                            };
                            eprintln!("{line}");
                            out.lock().unwrap().insert(i, (line, ok));
                        }
                    });
                }
            });
            let out = out.into_inner().unwrap();
            for (line, _) in out.values() {
                println!("{line}");
            }
            if check {
                let failed = out.values().filter(|(_, ok)| !ok).count();
                println!(
                    "# check: {} tests, {failed} failed (masked below |t| {CHECK_MASKED}, plain above {CHECK_PLAIN}), shard {shard} of {shards}",
                    out.len()
                );
                if failed > 0 {
                    std::process::exit(1);
                }
            }
        }
        other => panic!("unknown command {other}"),
    }
}
