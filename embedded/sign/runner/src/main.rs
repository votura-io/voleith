//! Runs ../firmware's image in Unicorn's Cortex-M4 (QEMU's CPU, as a library): a whole masked
//! signature a run, its instructions counted, the stack's depth measured, the heap's peaks read
//! from the image, and the signature checked byte for byte against the same signature made on the
//! host and verified on the host.
//!
//! ```text
//! voleith-sign-runner <image> <run 0..=5 | all> [seed]
//! ```

use object::{Object, ObjectSegment, ObjectSymbol};
use std::{cell::RefCell, collections::HashMap, rc::Rc, time::Instant};
use unicorn_engine::{Arch, ArmCpuModel, Mode, Prot, RegisterARM, Unicorn};
use voleith::{
    L128,
    faest::{self, em},
    rand_core,
};

/// The image's code (link.x).
const FLASH: u64 = 0;
const FLASH_SIZE: u64 = 4 << 20;
/// The image's RAM (link.x), then the stack, then the arguments.
const RAM: u64 = 0x2000_0000;
const RAM_SIZE: u64 = 4 << 20;
/// The stack: `STACK_SIZE` bytes below `STACK_TOP`, filled with `FILL` before the run.
const STACK_TOP: u64 = 0x2014_0000;
const STACK_SIZE: u64 = 256 * 1024;
const FILL: u32 = 0xA5A5_A5A5;
/// The signature (`OUT_BYTES`), then the statistics (8 words).
const IO: u64 = 0x2020_0000;
const OUT_BYTES: usize = 8192;
/// Where the call returns: mapped, never executed, the end of the emulation.
const RETURN: u64 = 0x0800_0000;

/// The message the image signs.
const MSG: &[u8] = b"a masked signature on a Cortex-M4";

/// The runs of the image (its `sign_entry`).
const RUNS: [&str; 8] = [
    "FAEST-128f, 2 shares",
    "FAEST-128f, 3 shares",
    "FAEST-EM-128f, 2 shares",
    "FAEST-EM-128f, 3 shares",
    "FAEST-128s, 2 shares",
    "FAEST-EM-128s, 2 shares",
    "FAEST-128f, plain",
    "FAEST-EM-128f, plain",
];

/// SplitMix64, as the image's: the same draws give the same key and the same rho.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for SplitMix {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let w = self.next().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SplitMix {}

/// The signature of run `which` on the host, and whether a signature verifies there.
fn host(which: u32, seed: u32, sig: &[u8]) -> (Vec<u8>, bool) {
    let mut rng = SplitMix(u64::from(seed));
    fn faest_run<const N: usize>(
        set: &faest::ParameterSet<L128>,
        rng: &mut SplitMix,
        sig: &[u8],
    ) -> (Vec<u8>, bool) {
        let (sk, pk) = faest::keygen::<L128, _>(rng);
        let mut masked = faest::MaskedSecretKey::<L128, N>::mask(&sk, rng);
        let ours = faest::sign_masked(set, &mut masked, MSG, rng).expect("a signature");
        (ours, faest::verify(set, &pk, MSG, sig).is_ok())
    }
    fn em_run<const N: usize>(
        set: &em::ParameterSet<L128>,
        rng: &mut SplitMix,
        sig: &[u8],
    ) -> (Vec<u8>, bool) {
        let (sk, pk) = em::keygen::<L128, _>(rng);
        let mut masked = em::MaskedSecretKey::<L128, N>::mask(&sk, rng);
        let ours = em::sign_masked(set, &mut masked, MSG, rng).expect("a signature");
        (ours, em::verify(set, &pk, MSG, sig).is_ok())
    }
    match which {
        0 => faest_run::<2>(&faest::ParameterSet::<L128>::FAST, &mut rng, sig),
        1 => faest_run::<3>(&faest::ParameterSet::<L128>::FAST, &mut rng, sig),
        2 => em_run::<2>(&em::ParameterSet::<L128>::FAST, &mut rng, sig),
        3 => em_run::<3>(&em::ParameterSet::<L128>::FAST, &mut rng, sig),
        4 => faest_run::<2>(&faest::ParameterSet::<L128>::SMALL, &mut rng, sig),
        5 => em_run::<2>(&em::ParameterSet::<L128>::SMALL, &mut rng, sig),
        6 => {
            let set = faest::ParameterSet::<L128>::FAST;
            let (sk, pk) = faest::keygen::<L128, _>(&mut rng);
            let ours = faest::sign(&set, &sk, MSG, &mut rng).expect("a signature");
            (ours, faest::verify(&set, &pk, MSG, sig).is_ok())
        }
        _ => {
            let set = em::ParameterSet::<L128>::FAST;
            let (sk, pk) = em::keygen::<L128, _>(&mut rng);
            let ours = em::sign(&set, &sk, MSG, &mut rng).expect("a signature");
            (ours, em::verify(&set, &pk, MSG, sig).is_ok())
        }
    }
}

/// The instructions of the Thumb code in `bytes`: 32 bits when the first halfword's top five
/// bits are 0b11101, 0b11110 or 0b11111, else 16.
fn thumb_instructions(bytes: &[u8]) -> u64 {
    let (mut at, mut n) = (0, 0);
    while at + 1 < bytes.len() {
        let hw = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        at += if hw >> 11 >= 0b11101 { 4 } else { 2 };
        n += 1;
    }
    n
}

/// What a run gave.
struct Outcome {
    status: u32,
    panicked: bool,
    instructions: u64,
    stack: u64,
    stats: [u32; 8],
    sig: Vec<u8>,
    seconds: f64,
}

fn run(elf: &[u8], which: u32, seed: u32) -> Outcome {
    let file = object::File::parse(elf).expect("an ELF image");
    let symbol = |name: &str| {
        file.symbols()
            .find(|s| s.name() == Ok(name))
            .map(|s| s.address() & !1)
            .unwrap_or_else(|| panic!("the symbol {name}"))
    };
    let (entry, panicked_at) = (symbol("sign_entry"), symbol("sign_panicked"));
    let mut uc = Unicorn::new(Arch::ARM, Mode::THUMB | Mode::MCLASS).expect("an ARM emulator");
    uc.ctl_set_cpu_model(ArmCpuModel::CORTEX_M4 as i32)
        .expect("a Cortex-M4");
    uc.mem_map(FLASH, FLASH_SIZE, Prot::ALL).expect("flash");
    uc.mem_map(RAM, RAM_SIZE, Prot::ALL).expect("RAM");
    uc.mem_map(RETURN, 0x1000, Prot::ALL)
        .expect("the return page");
    for segment in file.segments() {
        let data = segment.data().expect("a segment's bytes");
        if !data.is_empty() {
            uc.mem_write(segment.address(), data)
                .expect("the segment loaded");
        }
    }
    let fill: Vec<u8> = (0..STACK_SIZE / 4)
        .flat_map(|_| FILL.to_le_bytes())
        .collect();
    uc.mem_write(STACK_TOP - STACK_SIZE, &fill)
        .expect("the stack filled");
    for (reg, value) in [
        (RegisterARM::R0, u64::from(which)),
        (RegisterARM::R1, u64::from(seed)),
        (RegisterARM::R2, IO),
        (RegisterARM::R3, IO + OUT_BYTES as u64),
        (RegisterARM::SP, STACK_TOP),
        (RegisterARM::LR, RETURN | 1),
    ] {
        uc.reg_write(reg, value).expect("a register");
    }
    let count = Rc::new(RefCell::new((0u64, HashMap::<(u64, u32), u64>::new())));
    let counter = Rc::clone(&count);
    uc.add_block_hook(1, 0, move |uc, address, size| {
        let mut c = counter.borrow_mut();
        let n = match c.1.get(&(address, size)) {
            Some(&n) => n,
            None => {
                let bytes = uc
                    .mem_read_as_vec(address, size as usize)
                    .expect("a block's code");
                let n = thumb_instructions(&bytes);
                c.1.insert((address, size), n);
                n
            }
        };
        c.0 += n;
    })
    .expect("the block hook");
    let panicked = Rc::new(RefCell::new(false));
    let flag = Rc::clone(&panicked);
    uc.add_code_hook(panicked_at, panicked_at, move |uc, _, _| {
        *flag.borrow_mut() = true;
        uc.emu_stop().expect("a stop");
    })
    .expect("the panic hook");
    let started = Instant::now();
    let result = uc.emu_start(entry | 1, RETURN, 0, 0);
    let seconds = started.elapsed().as_secs_f64();
    if let Err(e) = result {
        let pc = uc.reg_read(RegisterARM::PC).unwrap_or(0);
        panic!("the emulation stopped: {e:?} at {pc:#x}");
    }
    let status = uc.reg_read(RegisterARM::R0).expect("r0") as u32;
    let stack_bytes = uc
        .mem_read_as_vec(STACK_TOP - STACK_SIZE, STACK_SIZE as usize)
        .expect("the stack");
    let deepest = stack_bytes
        .chunks_exact(4)
        .position(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) != FILL)
        .map_or(0, |i| STACK_SIZE - 4 * i as u64);
    let mut stats = [0u32; 8];
    let raw = uc
        .mem_read_as_vec(IO + OUT_BYTES as u64, 32)
        .expect("the statistics");
    for (s, w) in stats.iter_mut().zip(raw.chunks_exact(4)) {
        *s = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    }
    let sig = uc
        .mem_read_as_vec(IO, stats[5] as usize)
        .expect("the signature");
    let instructions = count.borrow().0;
    Outcome {
        status,
        panicked: *panicked.borrow(),
        instructions,
        stack: deepest,
        stats,
        sig,
        seconds,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let elf = std::fs::read(&args[1]).expect("the image");
    let which: Vec<u32> = match args.get(2).map(String::as_str) {
        Some("all") | None => (0..RUNS.len() as u32).collect(),
        Some(w) => vec![w.parse().expect("a run")],
    };
    let seed: u32 = args.get(3).map_or(1, |s| s.parse().expect("a seed"));
    let file = object::File::parse(&*elf).expect("an ELF image");
    let text: u64 = file
        .sections()
        .filter(|s| matches!(object::ObjectSection::name(s), Ok(".text" | ".rodata")))
        .map(|s| object::ObjectSection::size(&s))
        .sum();
    println!("# the image: {text} bytes of code and read-only data, seed {seed}");
    let mut failed = 0;
    for w in which {
        let name = RUNS[w as usize];
        let o = run(&elf, w, seed);
        let (ours, verified) = host(w, seed, &o.sig);
        let same = o.sig == ours;
        let ok = o.status == 0 && !o.panicked && o.stats[6] == 1 && same && verified;
        if !ok {
            failed += 1;
        }
        println!(
            "{name:<24} {:>14} instructions  stack {:>6} bytes  heap: key {:>7} sign {:>7} verify {:>7} arena top {:>7} left {:>5}  signature {:>5} bytes, {} on the host, {}  {:.1} s{}",
            o.instructions,
            o.stack,
            o.stats[0],
            o.stats[1],
            o.stats[2],
            o.stats[3],
            o.stats[4],
            o.stats[5],
            if same { "the same" } else { "DIFFERENT" },
            if verified { "verified" } else { "NOT VERIFIED" },
            o.seconds,
            if o.panicked {
                "  PANICKED".to_string()
            } else if o.status != 0 {
                format!("  status {}", o.status)
            } else {
                String::new()
            },
        );
    }
    assert_eq!(failed, 0, "runs failed");
}
