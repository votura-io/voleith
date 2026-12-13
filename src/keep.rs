//! The large buffers of proofs and verifications, kept for the next ones: a proof takes its
//! buffers here rather than from the allocator, and gives them back when it is done with them.
//!
//! glibc's allocator gives the top of its heap back to the system when a free leaves enough room
//! there, and the next proof then faults the pages in again, one by one: on an AMD EPYC (Zen 3),
//! proofs under the small profile took 1.09 to 1.12 times as long as they did when the heap stayed
//! (`docs/performance.md`). Whether a proof's frees leave that room depends on which small blocks
//! happen to sit near the top of the heap. Kept buffers make a proof's time independent of that,
//! on any allocator: after the first proof, the next ones fault none of them in. What the
//! statement's own code allocates is up to the allocator still.
//!
//! The buffers are kept for the whole process, at most `SLOTS` of each kind, the smallest given
//! up for a larger one: about what one proof and one verification hold at their peak, a few MiB
//! under the small profile. [`release_buffers`] frees them.
//!
//! A buffer of secrets is wiped, its whole allocation, before it is kept (with the feature
//! `zeroize`), and every buffer is zeroed when it is taken again. What leaves the slots for the
//! allocator is wiped first, public values too, so that nothing freed holds data
//! (`tests/wipe.rs`). Hidden: not part of the API, but for [`release_buffers`].
//!
//! Buffers are kept with the feature `std`, whose lock guards the slots, and without the feature
//! `low-memory`. Otherwise a buffer is freed, wiped, when it goes back, and taken from the
//! allocator each time.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use crate::{
    cs::{L4, Lanes, Val},
    field::{Field, Gf128},
};

/// The vectors kept of each kind: more than a proof and a verification hold at once, with the
/// feature `parallel` too (its four passes hold six vectors of values each).
#[cfg(all(feature = "std", not(feature = "low-memory")))]
const SLOTS: usize = 32;

/// The kept vectors of one kind, empty, with their allocations.
#[cfg(all(feature = "std", not(feature = "low-memory")))]
pub struct Slots<T: 'static>(std::sync::Mutex<[Option<Vec<T>>; SLOTS]>);

/// No vectors kept: without `std` or with `low-memory`.
#[cfg(not(all(feature = "std", not(feature = "low-memory"))))]
pub struct Slots<T: 'static>(core::marker::PhantomData<fn() -> T>);

impl<T> Slots<T> {
    pub(crate) const fn new() -> Self {
        #[cfg(all(feature = "std", not(feature = "low-memory")))]
        {
            Self(std::sync::Mutex::new([const { None }; SLOTS]))
        }
        #[cfg(not(all(feature = "std", not(feature = "low-memory"))))]
        {
            Self(core::marker::PhantomData)
        }
    }

    /// `f` of the slots, under their lock: no slots when nothing is kept.
    fn with<R>(&self, f: impl FnOnce(&mut [Option<Vec<T>>]) -> R) -> R {
        #[cfg(all(feature = "std", not(feature = "low-memory")))]
        {
            // the slots hold vectors, whole after any panic
            f(&mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner))
        }
        #[cfg(not(all(feature = "std", not(feature = "low-memory"))))]
        {
            f(&mut [])
        }
    }
}

/// The kinds of values whose vectors are kept: plain values.
pub trait Kept: Copy + Send + 'static {
    /// The slots of the kind.
    fn slots() -> &'static Slots<Self>;
    /// The value of zero bytes.
    fn zero() -> Self;
}

macro_rules! kept {
    ($($t:ty => $slots:ident, $zero:expr);* $(;)?) => {
        $(
            static $slots: Slots<$t> = Slots::new();

            impl Kept for $t {
                fn slots() -> &'static Slots<Self> {
                    &$slots
                }

                #[inline(always)]
                fn zero() -> Self {
                    $zero
                }
            }
        )*
    };
}

kept!(
    u8 => BYTES, 0;
    bool => FLAGS, false;
    [u8; 16] => BLOCKS, [0; 16];
    [u8; 48] => COMMITMENTS, [0; 48];
    [u8; 24] => SEEDS_192, [0; 24];
    [u8; 32] => SEEDS_256, [0; 32];
    [u8; 72] => COMMITMENTS_192, [0; 72];
    [u8; 96] => COMMITMENTS_256, [0; 96];
    [u8; 64] => HASHES_256, [0; 64];
);

impl<F: Field> Kept for F {
    fn slots() -> &'static Slots<Self> {
        F::kept()
    }

    #[inline(always)]
    fn zero() -> Self {
        F::ZERO
    }
}

impl<L: Lanes> Kept for Val<L> {
    fn slots() -> &'static Slots<Self> {
        L::kept()
    }

    #[inline(always)]
    fn zero() -> Self {
        Self::default()
    }
}

/// An empty vector with room for `n` values: the smallest kept one that has it, else a new one.
pub(crate) fn take<T: Kept>(n: usize) -> Vec<T> {
    if n == 0 {
        return Vec::new();
    }
    take_kept(T::slots(), n).unwrap_or_else(|| Vec::with_capacity(n))
}

/// The smallest vector of `slots` with room for `n` values, if one has it.
fn take_kept<T>(slots: &'static Slots<T>, n: usize) -> Option<Vec<T>> {
    slots.with(|slots| {
        let best = slots
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                let capacity = slot.as_ref()?.capacity();
                (capacity >= n).then_some((i, capacity))
            })
            .min_by_key(|&(_, capacity)| capacity)
            .map(|(i, _)| i);
        best.and_then(|i| slots[i].take())
    })
}

/// Keeps `v` for a later [`take`], emptied, its whole allocation wiped first if `wipe` (with the
/// feature `zeroize`): in a free slot, else in place of the smallest kept vector if `v` is larger.
/// The vector that is not kept is freed, wiped.
pub(crate) fn give<T: Kept>(v: Vec<T>, wipe: bool) {
    give_to(T::slots(), v, wipe);
}

/// [`give`] to `slots`.
fn give_to<T: Copy>(slots: &'static Slots<T>, mut v: Vec<T>, wipe: bool) {
    if v.capacity() == 0 {
        return;
    }
    if wipe && cfg!(feature = "zeroize") {
        side_channel_toolkit::wipe::wipe_vec(&mut v);
    } else {
        v.clear();
    }
    let left = slots.with(|slots| {
        if let Some(free) = slots.iter_mut().find(|slot| slot.is_none()) {
            *free = Some(v);
            None
        } else {
            // with no slots, `v` goes to the allocator
            let smallest = slots
                .iter()
                .enumerate()
                .map(|(i, slot)| (i, slot.as_ref().map_or(0, Vec::capacity)))
                .min_by_key(|&(_, capacity)| capacity);
            match smallest {
                Some((i, smallest)) if v.capacity() > smallest => slots[i].replace(v),
                _ => Some(v),
            }
        }
    });
    // outside the lock: what goes to the allocator is wiped first
    if let Some(mut v) = left {
        crate::wipe_public(&mut v);
    }
}

/// `n` zero values in a kept vector (`take`), which goes back to the slots of its kind when it is
/// dropped (`give`), wiped first if it was made to be. It derefs to a slice of its values.
pub struct Buf<T: Kept> {
    v: Vec<T>,
    wipe: bool,
}

impl<T: Kept> Buf<T> {
    /// `n` zero values, wiped when they go back if `wipe`: secrets, or public values that a proof
    /// wipes as cheaply.
    pub(crate) fn zeroed(n: usize, wipe: bool) -> Self {
        let mut v = take(n);
        v.resize(n, T::zero());
        Self { v, wipe }
    }

    /// Keeps the first `n` values.
    pub(crate) fn truncate(&mut self, n: usize) {
        self.v.truncate(n);
    }
}

impl<T: Kept> Drop for Buf<T> {
    fn drop(&mut self) {
        give(core::mem::take(&mut self.v), self.wipe);
    }
}

impl<T: Kept> core::ops::Deref for Buf<T> {
    type Target = [T];
    #[inline(always)]
    fn deref(&self) -> &[T] {
        &self.v
    }
}

impl<T: Kept> core::ops::DerefMut for Buf<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.v
    }
}

impl<T: Kept> core::fmt::Debug for Buf<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Buf({} values)", self.v.len())
    }
}

/// The statements' public encodings, which `prove` and `verify` hash (`Statement::write_public`),
/// in slots of their own, so that they do not take the buffers of bytes that their lengths fit.
static ENCODINGS: Slots<u8> = Slots::new();

/// The length of the last encoding, which the next one is likely to have.
static LAST_ENCODING: AtomicUsize = AtomicUsize::new(0);

/// A vector for a statement's public encoding, empty: a kept one with room for the last encoding,
/// so that a statement that writes the same encoding again allocates nothing, else a new one, which
/// the statement's code allocates as it writes. The encoding is public, and not wiped when it goes
/// back.
pub(crate) struct Encoding(Vec<u8>);

impl Encoding {
    pub(crate) fn new() -> Self {
        Self(take_kept(&ENCODINGS, LAST_ENCODING.load(Relaxed).max(1)).unwrap_or_default())
    }
}

impl Drop for Encoding {
    fn drop(&mut self) {
        LAST_ENCODING.store(self.0.len(), Relaxed);
        give_to(&ENCODINGS, core::mem::take(&mut self.0), false);
    }
}

impl core::ops::Deref for Encoding {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl core::ops::DerefMut for Encoding {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

/// Frees the kept vectors of one kind, wiped.
fn release<T: Kept>() {
    release_from(T::slots());
}

/// [`release`] of `slots`.
fn release_from<T: Copy>(slots: &'static Slots<T>) {
    let kept: Vec<Vec<T>> = slots.with(|slots| slots.iter_mut().filter_map(Option::take).collect());
    for mut v in kept {
        crate::wipe_public(&mut v);
    }
}

/// Frees the buffers that proofs and verifications keep for the next ones, wiped first with the
/// feature `zeroize`.
///
/// A proof or a verification takes its large buffers (the node keys and the leaves of the vector
/// commitment, the rows of the VOLE, the columns of the witness tags and the values of the
/// constraints) from buffers that the process keeps, and gives them back when it is done, so that
/// the next one need not ask the allocator for them again: on glibc, whose allocator gives the top
/// of its heap back to the system, that saved up to a tenth of a proof's time
/// (`docs/performance.md`). The buffers kept are about what one proof and one verification hold at
/// their peak, a few MiB under the small profile, the secrets among them wiped. This function
/// frees them, for a program that has finished proving: the next proof allocates them again.
///
/// Buffers are kept with the feature `std` and without the feature `low-memory`. Otherwise each
/// buffer is freed, wiped, as soon as a proof is done with it, and this function does nothing.
pub fn release_buffers() {
    release::<u8>();
    release::<bool>();
    release::<[u8; 16]>();
    release::<[u8; 48]>();
    release::<[u8; 24]>();
    release::<[u8; 32]>();
    release::<[u8; 72]>();
    release::<[u8; 96]>();
    release::<[u8; 64]>();
    release::<Gf128>();
    release::<crate::field::Gf192>();
    release::<crate::field::Gf256>();
    release::<Val<Gf128>>();
    release::<Val<L4>>();
    release::<Val<crate::field::Gf192>>();
    release::<Val<L4<crate::field::Gf192>>>();
    release::<Val<crate::field::Gf256>>();
    release::<Val<L4<crate::field::Gf256>>>();
    release_from(&ENCODINGS);
}

/// Calls `f` with the kind, the address and the length in bytes of the allocation of each kept
/// vector, its spare capacity, for the test of wiping, which reads the bytes there. The slots stay
/// locked meanwhile, one kind after the other. Hidden: not part of the API.
#[doc(hidden)]
pub fn inspect(mut f: impl FnMut(&'static str, *const u8, usize)) {
    fn of<T: Kept>(name: &'static str, f: &mut impl FnMut(&'static str, *const u8, usize)) {
        of_slots(T::slots(), name, f);
    }
    fn of_slots<T>(
        slots: &'static Slots<T>,
        name: &'static str,
        f: &mut impl FnMut(&'static str, *const u8, usize),
    ) {
        slots.with(|slots| {
            for v in slots.iter().flatten() {
                f(
                    name,
                    v.as_ptr().cast::<u8>(),
                    v.capacity() * core::mem::size_of::<T>(),
                );
            }
        });
    }
    of::<u8>("u8", &mut f);
    of::<bool>("bool", &mut f);
    of::<[u8; 16]>("[u8; 16]", &mut f);
    of::<[u8; 48]>("[u8; 48]", &mut f);
    of::<[u8; 24]>("[u8; 24]", &mut f);
    of::<[u8; 32]>("[u8; 32]", &mut f);
    of::<[u8; 72]>("[u8; 72]", &mut f);
    of::<[u8; 96]>("[u8; 96]", &mut f);
    of::<[u8; 64]>("[u8; 64]", &mut f);
    of::<Gf128>("Gf128", &mut f);
    of::<crate::field::Gf192>("Gf192", &mut f);
    of::<crate::field::Gf256>("Gf256", &mut f);
    of::<Val<Gf128>>("Val<Gf128>", &mut f);
    of::<Val<L4>>("Val<L4>", &mut f);
    of::<Val<crate::field::Gf192>>("Val<Gf192>", &mut f);
    of::<Val<L4<crate::field::Gf192>>>("Val<L4<Gf192>>", &mut f);
    of::<Val<crate::field::Gf256>>("Val<Gf256>", &mut f);
    of::<Val<L4<crate::field::Gf256>>>("Val<L4<Gf256>>", &mut f);
    of_slots(&ENCODINGS, "encoding", &mut f);
}
