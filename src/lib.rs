//! A library to help grow the stack when it runs out of space.
//!
//! This is an implementation of manually instrumented segmented stacks where points in a program's
//! control flow are annotated with "maybe grow the stack here". Each point of annotation indicates
//! how far away from the end of the stack it's allowed to be, plus the amount of stack to allocate
//! if it does reach the end.
//!
//! Once a program has reached the end of its stack, a temporary stack on the heap is allocated and
//! is switched to for the duration of a closure.
//!
//! For a set of lower-level primitives, consider the `psm` crate.
//!
//! # Examples
//!
//! ```
//! // Grow the stack if we are within the "red zone" of 32K, and if we allocate
//! // a new stack allocate 1MB of stack space.
//! //
//! // If we're already in bounds, just run the provided closure on current stack.
//! stacker::maybe_grow(32 * 1024, 1024 * 1024, || {
//!     // guaranteed to have at least 32K of stack
//! });
//! ```

#![allow(improper_ctypes)]

#[macro_use]
extern crate cfg_if;
extern crate libc;
#[cfg(windows)]
extern crate windows_sys;
#[macro_use]
extern crate psm;

mod backends;

#[cfg(not(all(windows, not(miri))))]
use std::cell::Cell;

/// Grows the call stack if necessary.
///
/// This function is intended to be called at manually instrumented points in a program where
/// recursion is known to happen quite a bit. This function will check to see if we're within
/// `red_zone` bytes of the end of the stack, and if so it will allocate a new stack of at least
/// `stack_size` bytes.
///
/// The closure `f` is guaranteed to run on a stack with at least `red_zone` bytes, and it will be
/// run on the current stack if there's space available.
#[inline(always)]
pub fn maybe_grow<R, F: FnOnce() -> R>(red_zone: usize, stack_size: usize, callback: F) -> R {
    // if we can't guess the remaining stack (unsupported on some platforms) we immediately grow
    // the stack and then cache the new stack size (which we do know now because we allocated it.
    let enough_space = match remaining_stack() {
        Some(remaining) => remaining >= red_zone,
        None => false,
    };
    if enough_space {
        callback()
    } else {
        grow(stack_size, callback)
    }
}

/// Always creates a new stack for the passed closure to run on.
/// The closure will still be on the same thread as the caller of `grow`.
/// This will allocate a new stack with at least `stack_size` bytes.
pub fn grow<R, F: FnOnce() -> R>(stack_size: usize, callback: F) -> R {
    // To avoid monomorphizing `_grow()` and everything it calls,
    // we convert the generic callback to a dynamic one.
    let mut opt_callback = Some(callback);
    let mut ret = None;
    let ret_ref = &mut ret;

    // This wrapper around `callback` achieves two things:
    // * It converts the `impl FnOnce` to a `dyn FnMut`.
    //   `dyn` because we want it to not be generic, and
    //   `FnMut` because we can't pass a `dyn FnOnce` around without boxing it.
    // * It eliminates the generic return value, by writing it to the stack of this function.
    //   Otherwise the closure would have to return an unsized value, which isn't possible.
    let dyn_callback: &mut dyn FnMut() = &mut || {
        let taken_callback = opt_callback.take().unwrap();
        *ret_ref = Some(taken_callback());
    };

    _grow(stack_size, dyn_callback);
    ret.unwrap()
}

/// Queries the amount of remaining stack as interpreted by this library.
///
/// This function will return the amount of stack space left which will be used
/// to determine whether a stack switch should be made or not.
pub fn remaining_stack() -> Option<usize> {
    #[cfg(all(windows, not(miri)))]
    {
        backends::windows::remaining_stack()
    }
    #[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
    {
        let sp = current_stack_ptr();
        get_active_stack_at(sp).map(|stack| sp - stack.low)
    }
    #[cfg(not(all(any(windows, all(target_os = "linux", target_env = "gnu")), not(miri))))]
    {
        let current_ptr = current_stack_ptr();
        get_stack_limit().map(|limit| current_ptr.saturating_sub(limit))
    }
}

psm_stack_information!(
    yes {
        fn current_stack_ptr() -> usize {
            psm::stack_pointer() as usize
        }
    }
    no {
        #[inline(always)]
        fn current_stack_ptr() -> usize {
            unsafe {
                let mut x = std::mem::MaybeUninit::<u8>::uninit();
                // Unlikely to be ever exercised. As a fallback we execute a volatile read to a
                // local (to hopefully defeat the optimisations that would make this local a static
                // global) and take its address. This way we get a very approximate address of the
                // current frame.
                x.as_mut_ptr().write_volatile(42);
                x.as_ptr() as usize
            }
        }
    }
);

/// Identifies the current stack and its ancestry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackOrigin {
    /// The current stack pointer is in the thread's native stack.
    Native,
    /// A stack allocated by stacker and descended from the native stack.
    ///
    /// On Windows, the range includes reserved pages that become usable through
    /// normal stack growth.
    Grown {
        /// Inclusive lower address of the usable stack range.
        low: usize,
        /// Exclusive upper address of the usable stack range.
        high: usize,
    },
    /// The stack pointer is outside the known bounds, the ancestry is unknown,
    /// or classification is unavailable.
    Unknown,
}

cfg_if! {
    if #[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))] {
        #[derive(Clone, Copy)]
        enum Origin {
            Native { mapped_low: usize },
            Grown,
            Unknown,
        }

        #[derive(Clone, Copy)]
        struct ActiveStack {
            // For the native stack, this is the pthread capacity bound.
            low: usize,
            high: usize,
            origin: Origin,
        }

        thread_local! {
            static ACTIVE_STACK: Cell<Option<ActiveStack>> = const { Cell::new(None) };
        }

        #[inline(always)]
        fn get_active_stack_at(sp: usize) -> Option<ActiveStack> {
            let stack = get_active_stack().or_else(init_native_stack)?;
            if !(stack.low..stack.high).contains(&sp) {
                return None;
            }
            match stack.origin {
                Origin::Native { mapped_low } if sp < mapped_low => refresh_native_stack(stack, sp),
                _ => Some(stack),
            }
        }

        #[cold]
        #[inline(never)]
        fn init_native_stack() -> Option<ActiveStack> {
            let (low, high, mapped_low) = backends::guess_os_stack_bounds()?;
            let stack = ActiveStack { low, high, origin: Origin::Native { mapped_low } };
            set_active_stack(Some(stack));
            Some(stack)
        }

        #[cold]
        fn refresh_native_stack(mut stack: ActiveStack, sp: usize) -> Option<ActiveStack> {
            // The anchored VMA must cover both the sampled pointer and the entire cached range.
            let mapped_low = backends::mapped_stack_low(stack.low, stack.high)?;
            if mapped_low > sp {
                return None;
            }
            stack.origin = Origin::Native { mapped_low };
            set_active_stack(Some(stack));
            Some(stack)
        }

        #[inline(always)]
        fn get_active_stack() -> Option<ActiveStack> {
            ACTIVE_STACK.with(Cell::get)
        }

        #[allow(unused)]
        fn set_active_stack(stack: Option<ActiveStack>) {
            ACTIVE_STACK.with(|active| active.set(stack));
        }
    } else if #[cfg(any(not(windows), miri))] {
        thread_local! {
            static STACK_LIMIT: Cell<Option<usize>> = Cell::new(unsafe {
                backends::guess_os_stack_limit()
            })
        }

        #[inline(always)]
        fn get_stack_limit() -> Option<usize> {
            STACK_LIMIT.with(|s| s.get())
        }

        #[inline(always)]
        #[allow(unused)]
        fn set_stack_limit(l: Option<usize>) {
            STACK_LIMIT.with(|s| s.set(l))
        }
    }
}

/// Classifies the current stack on glibc Linux and Windows.
///
/// Returns [`StackOrigin::Unknown`] under Miri, on other platforms, or when
/// the current stack or its ancestry cannot be identified.
pub fn stack_origin() -> StackOrigin {
    #[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
    {
        let sp = current_stack_ptr();
        match get_active_stack_at(sp) {
            Some(ActiveStack { low, high, origin }) => match origin {
                Origin::Native { .. } => StackOrigin::Native,
                Origin::Grown => StackOrigin::Grown { low, high },
                Origin::Unknown => StackOrigin::Unknown,
            },
            _ => StackOrigin::Unknown,
        }
    }
    #[cfg(all(windows, not(miri)))]
    {
        backends::windows::stack_origin()
    }
    #[cfg(not(all(any(windows, all(target_os = "linux", target_env = "gnu")), not(miri))))]
    {
        StackOrigin::Unknown
    }
}

psm_stack_manipulation! {
    yes {
        #[cfg(not(any(target_arch = "wasm32",target_os = "hermit", target_os = "motor")))]
        #[path = "mmap_stack_restore_guard.rs"]
        mod stack_restore_guard;

        #[cfg(any(target_arch = "wasm32",target_os = "hermit", target_os = "motor"))]
        #[path = "alloc_stack_restore_guard.rs"]
        mod stack_restore_guard;

        use stack_restore_guard::StackRestoreGuard;

        fn _grow(requested_stack_size: usize, callback: &mut dyn FnMut()) {
            #[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
            let origin = match stack_origin() {
                StackOrigin::Native | StackOrigin::Grown { .. } => Origin::Grown,
                StackOrigin::Unknown => Origin::Unknown,
            };
            unsafe {
                // We use a guard pattern to ensure we deallocate the allocated stack when we leave
                // this function and also try to uphold various safety invariants required by `psm`
                // (such as not unwinding from the callback we pass to it).
                // `StackRestoreGuard` allocates a memory area with suitable size and alignment.
                // It also sets up stack guards if supported on target.
                let guard = StackRestoreGuard::new(requested_stack_size);
                let (stack_base, allocated_stack_size) = guard.stack_area();
                debug_assert!(allocated_stack_size >= requested_stack_size);
                #[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
                set_active_stack(Some(ActiveStack {
                    low: stack_base as usize,
                    high: stack_base as usize + allocated_stack_size,
                    origin,
                }));
                #[cfg(not(all(target_os = "linux", target_env = "gnu", not(miri))))]
                set_stack_limit(Some(stack_base as usize));
                let panic = psm::on_stack(stack_base, allocated_stack_size, move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback)).err()
                });
                drop(guard);
                if let Some(p) = panic {
                    std::panic::resume_unwind(p);
                }
            }
        }
    }

    no {
        #[cfg(not(all(windows, not(miri))))]
        fn _grow(stack_size: usize, callback: &mut dyn FnMut()) {
            let _ = stack_size;
            callback();
        }
        #[cfg(all(windows, not(miri)))]
        use backends::windows::_grow;
    }
}

#[cfg(all(test, target_os = "linux", target_env = "gnu", not(miri)))]
mod tests {
    use super::*;

    #[test]
    fn active_stack_bounds_are_half_open() {
        let previous = ACTIVE_STACK.with(|active| {
            active.replace(Some(ActiveStack {
                low: 100,
                high: 200,
                origin: Origin::Unknown,
            }))
        });
        let remaining = |sp| get_active_stack_at(sp).map(|stack| sp - stack.low);
        let results = [
            remaining(99),
            remaining(100),
            remaining(199),
            remaining(200),
        ];
        let above_high = remaining_stack();
        set_active_stack(Some(ActiveStack {
            low: usize::MAX - 1,
            high: usize::MAX,
            origin: Origin::Unknown,
        }));
        let below_low = remaining_stack();
        set_active_stack(previous);

        assert_eq!(results, [None, Some(0), Some(99), None]);
        assert_eq!(above_high, None);
        assert_eq!(below_low, None);
    }

    #[test]
    fn unverified_native_gap_preserves_cached_mapping() {
        let stack = ActiveStack {
            low: 0x1000,
            high: 0x5000,
            origin: Origin::Native { mapped_low: 0x4000 },
        };
        let previous = ACTIVE_STACK.with(|active| active.replace(Some(stack)));
        let remaining = |sp| get_active_stack_at(sp).map(|stack| sp - stack.low);
        let results = [remaining(0x2000), remaining(0x4000), remaining(0x5000)];
        let cached = ACTIVE_STACK.with(|active| active.replace(previous));

        assert_eq!(results, [None, Some(0x3000), None]);
        assert!(matches!(
            cached.unwrap().origin,
            Origin::Native { mapped_low: 0x4000 }
        ));
    }

    psm_stack_manipulation! {
        yes {
            #[test]
            fn unknown_descendant_has_remaining_stack() {
                let previous = ACTIVE_STACK.with(|active| {
                    active.replace(Some(ActiveStack {
                        low: 0,
                        high: 1,
                        origin: Origin::Unknown,
                    }))
                });
                let (origin, remaining) = grow(256 * 1024, || (stack_origin(), remaining_stack()));
                set_active_stack(previous);

                assert_eq!(origin, StackOrigin::Unknown);
                assert!(remaining.unwrap() > 0);
            }
        }
        no {}
    }
}
