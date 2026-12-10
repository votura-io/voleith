//! The threads of a proof (the feature `parallel`), and the same calls in order on the calling
//! thread without it.
//!
//! The tasks run on the threads of rayon: with the feature `constant-time` on side-channel-toolkit's
//! pool, whose threads keep DIT set as the calling thread does during a proof, and otherwise in the
//! pool of the caller (rayon's global pool, or the one that the caller runs in). Every task of the
//! prover runs below a frame that overwrites the stack it used when it is done, so that no thread
//! keeps the copies of secrets that its frames held, as [`crate::proof::prove`] does on the calling
//! thread. The verifier's tasks, on public data, do not ([`Data`]). A task writes its results in
//! place rather than returning them, so that no secret passes through rayon's own frames.
//!
//! A whole proof or verification runs as one task of the pool ([`whole`]), while the calling
//! thread waits, so that each of its parts enters the pool from a thread of the pool rather than
//! wake one from outside. The statement's own work (the plain check, the preparation) runs as a
//! task too, beside one of the proof's own ([`beside`]): a statement is `Sync`, and its prepared
//! values `Send` and `Sync`. The tasks are rayon's jobs on the stack, and a thread outside the
//! pool waits on the latch that rayon keeps for it, so that the tasks of a proof allocate nothing
//! (`tests/wipe.rs`).

/// The bytes of stack that a task overwrites when it is done: those that a proof overwrites
/// (`proof::PROVER_STACK_WIPE`), as a task is a part of a proof.
#[cfg(feature = "parallel")]
const TASK_STACK_WIPE: usize = crate::proof::PROVER_STACK_WIPE;

/// The same at $`\lambda = 192`$ and $`256`$ (`proof::WIDE_STACK_WIPE`).
#[cfg(feature = "parallel")]
const WIDE_TASK_STACK_WIPE: usize = crate::proof::WIDE_STACK_WIPE;

/// Whether a task works on secrets, the prover's, or on public data only, the verifier's: only the
/// first overwrite the stack they used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Data {
    /// The prover's data, derived from the witness or its randomness, at $`\lambda = 128`$.
    Secret,
    /// The prover's data at $`\lambda = 192`$ and $`256`$, whose frames go deeper: their tasks
    /// overwrite more stack.
    SecretWide,
    /// The verifier's data, all public.
    Public,
}

impl Data {
    /// The prover's data at the level `L`.
    #[inline(always)]
    pub(crate) fn secret<L: crate::Level>() -> Self {
        if L::LAMBDA == 128 {
            Self::Secret
        } else {
            Self::SecretWide
        }
    }

    /// Whether the data is the prover's.
    #[inline(always)]
    pub(crate) fn is_secret(self) -> bool {
        self != Self::Public
    }
}

/// Runs `f` below a frame that wipes the stack it used if `data` is secret, on whichever thread
/// runs it.
#[cfg(feature = "parallel")]
#[inline(always)]
fn task<R>(data: Data, f: impl FnOnce() -> R) -> R {
    let r = below(f);
    match data {
        Data::Secret => side_channel_toolkit::wipe::wipe_stack_after::<TASK_STACK_WIPE>(),
        Data::SecretWide => side_channel_toolkit::wipe::wipe_stack_after::<WIDE_TASK_STACK_WIPE>(),
        Data::Public => {}
    }
    r
}

/// `f()` in a frame of its own, below the frame of [`task`] that wipes it.
#[cfg(feature = "parallel")]
#[inline(never)]
fn below<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// Runs `f` in the pool of the proof: side-channel-toolkit's with `constant-time`, otherwise the
/// caller's.
#[cfg(feature = "parallel")]
#[inline]
fn install<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    #[cfg(feature = "constant-time")]
    {
        side_channel_toolkit::dit::pool().install(f)
    }
    #[cfg(not(feature = "constant-time"))]
    {
        f()
    }
}

/// `f(i, chunk)` for the chunks of `chunk` items of `data` (the last one shorter), each chunk a
/// task.
#[inline]
pub(crate) fn for_each_chunk<T: Send>(
    kind: Data,
    data: &mut [T],
    chunk: usize,
    f: impl Fn(usize, &mut [T]) + Sync,
) {
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        install(|| {
            data.par_chunks_mut(chunk)
                .enumerate()
                .with_max_len(1)
                .for_each(|(i, c)| task(kind, || f(i, c)));
        });
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        for (i, c) in data.chunks_mut(chunk).enumerate() {
            f(i, c);
        }
    }
}

/// `a()` and `b()`, each a task, at once.
#[inline]
pub(crate) fn join(kind: Data, a: impl FnOnce() + Send, b: impl FnOnce() + Send) {
    #[cfg(feature = "parallel")]
    install(|| {
        rayon::join(|| task(kind, a), || task(kind, b));
    });
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        a();
        b();
    }
}

/// `f(i, a_i, b_i)` for the chunks `a_i` of `ca` items of `a` and `b_i` of `cb` items of `b`, as
/// many as the shorter has, each pair a task.
#[inline]
pub(crate) fn for_each_chunk2<A: Send, B: Send>(
    kind: Data,
    a: &mut [A],
    ca: usize,
    b: &mut [B],
    cb: usize,
    f: impl Fn(usize, &mut [A], &mut [B]) + Sync,
) {
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        install(|| {
            a.par_chunks_mut(ca)
                .zip(b.par_chunks_mut(cb))
                .enumerate()
                .with_max_len(1)
                .for_each(|(i, (x, y))| task(kind, || f(i, x, y)));
        });
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        for (i, (x, y)) in a.chunks_mut(ca).zip(b.chunks_mut(cb)).enumerate() {
            f(i, x, y);
        }
    }
}

/// [`for_each_chunk2`] with a scratch value made by `init`: once for all the chunks without the
/// feature `parallel`, once per task with it.
#[inline]
pub(crate) fn for_each_chunk2_init<A: Send, B: Send, T>(
    kind: Data,
    a: &mut [A],
    ca: usize,
    b: &mut [B],
    cb: usize,
    init: impl Fn() -> T + Sync,
    f: impl Fn(&mut T, usize, &mut [A], &mut [B]) + Sync,
) {
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        install(|| {
            a.par_chunks_mut(ca)
                .zip(b.par_chunks_mut(cb))
                .enumerate()
                .with_max_len(1)
                .for_each(|(i, (x, y))| task(kind, || f(&mut init(), i, x, y)));
        });
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        let mut scratch = init();
        for (i, (x, y)) in a.chunks_mut(ca).zip(b.chunks_mut(cb)).enumerate() {
            f(&mut scratch, i, x, y);
        }
    }
}

/// [`for_each_chunk2`] over three slices.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn for_each_chunk3<A: Send, B: Send, C: Send>(
    kind: Data,
    a: &mut [A],
    ca: usize,
    b: &mut [B],
    cb: usize,
    c: &mut [C],
    cc: usize,
    f: impl Fn(usize, &mut [A], &mut [B], &mut [C]) + Sync,
) {
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        install(|| {
            a.par_chunks_mut(ca)
                .zip(b.par_chunks_mut(cb))
                .zip(c.par_chunks_mut(cc))
                .enumerate()
                .with_max_len(1)
                .for_each(|(i, ((x, y), z))| task(kind, || f(i, x, y, z)));
        });
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        let chunks = a.chunks_mut(ca).zip(b.chunks_mut(cb)).zip(c.chunks_mut(cc));
        for (i, ((x, y), z)) in chunks.enumerate() {
            f(i, x, y, z);
        }
    }
}

/// `here()`, the statement's work, and `work()`, the proof's own, as two tasks of the proof's pool
/// at once (`rayon::join`, whose jobs live on the stack). Both are done when it returns. Without
/// the feature `parallel`, `here()` and then `work()`.
#[inline]
pub(crate) fn beside<R: Send>(
    kind: Data,
    work: impl FnOnce() + Send,
    here: impl FnOnce() -> R + Send,
) -> R {
    #[cfg(feature = "parallel")]
    {
        install(|| rayon::join(|| task(kind, here), || task(kind, work)).0)
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        let r = here();
        work();
        r
    }
}

/// `f()` as one task of the proof's pool, which waits for it: a whole proof or verification, so
/// that each of its parts enters the pool from a thread of the pool, rather than wake a thread of
/// it from outside each time. From a thread outside the pool, rayon runs it on one of its own and
/// the calling thread waits on the latch that rayon keeps for it. Without the feature `parallel`,
/// `f()`.
#[inline]
pub(crate) fn whole<R: Send>(kind: Data, f: impl FnOnce() -> R + Send) -> R {
    #[cfg(all(feature = "parallel", feature = "constant-time"))]
    {
        side_channel_toolkit::dit::pool().install(|| task(kind, f))
    }
    #[cfg(all(feature = "parallel", not(feature = "constant-time")))]
    {
        // a join with nothing beside it: in the caller's pool, the global one from outside
        rayon::join(|| task(kind, f), || ()).0
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = kind;
        f()
    }
}

/// Whether the tasks of [`beside`] and the others run at once: the feature `parallel`.
pub(crate) const PARALLEL: bool = cfg!(feature = "parallel");
