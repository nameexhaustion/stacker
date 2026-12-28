use crate::{current_stack_ptr, StackOrigin};
use libc::c_void;
use std::cell::Cell;
use std::io;
use std::ptr;
use windows_sys::core::BOOL;
use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};
use windows_sys::Win32::System::Threading::{
    ConvertFiberToThread, ConvertThreadToFiber, CreateFiber, DeleteFiber, IsThreadAFiber,
    SetThreadStackGuarantee, SwitchToFiber,
};

// Make sure the libstacker.a (implemented in C) is linked.
// See https://github.com/rust-lang/rust/issues/65610
#[link(name = "stacker")]
extern "C" {
    fn __stacker_get_current_fiber() -> *mut c_void;
    fn __stacker_is_on_thread_stack(sp: *const c_void) -> BOOL;
}

#[derive(Clone, Copy)]
struct StackBounds {
    low: usize,
    high: usize,
}

impl StackBounds {
    fn contains(self, sp: usize) -> bool {
        (self.low..self.high).contains(&sp)
    }
}

#[derive(Clone, Copy)]
struct ActiveFiber {
    handle: *mut c_void,
    bounds: StackBounds,
    known_ancestry: bool,
}

thread_local! {
    static NATIVE_BOUNDS: Cell<Option<StackBounds>> = const { Cell::new(None) };
    static ACTIVE_FIBER: Cell<Option<ActiveFiber>> = const { Cell::new(None) };
}

fn current_fiber() -> Option<*mut c_void> {
    unsafe {
        if IsThreadAFiber() == 0 {
            None
        } else {
            Some(__stacker_get_current_fiber())
        }
    }
}

fn matching_fiber(handle: *mut c_void, sp: usize) -> Option<ActiveFiber> {
    ACTIVE_FIBER
        .with(Cell::get)
        .filter(|fiber| fiber.handle == handle && fiber.bounds.contains(sp))
}

fn on_thread_stack(sp: usize) -> bool {
    unsafe { __stacker_is_on_thread_stack(sp as *const c_void) != 0 }
}

fn classify_stack(fiber: Option<*mut c_void>, sp: usize) -> StackOrigin {
    match fiber {
        Some(handle) => match matching_fiber(handle, sp) {
            Some(ActiveFiber {
                bounds: StackBounds { low, high },
                known_ancestry: true,
                ..
            }) => StackOrigin::Grown { low, high },
            _ => StackOrigin::Unknown,
        },
        None if on_thread_stack(sp) => StackOrigin::Native,
        None => StackOrigin::Unknown,
    }
}

pub(crate) fn stack_origin() -> StackOrigin {
    classify_stack(current_fiber(), current_stack_ptr())
}

pub(crate) fn remaining_stack() -> Option<usize> {
    let sp = current_stack_ptr();
    let bounds = if let Some(handle) = current_fiber() {
        match matching_fiber(handle, sp) {
            Some(fiber) => fiber.bounds,
            // A foreign fiber can be destroyed and its handle reused.
            None if on_thread_stack(sp) => query_stack_bounds(sp)?,
            None => return None,
        }
    } else {
        if !on_thread_stack(sp) {
            return None;
        }
        NATIVE_BOUNDS.with(|cache| {
            if let Some(bounds) = cache.get().filter(|bounds| bounds.contains(sp)) {
                return Some(bounds);
            }
            let bounds = query_stack_bounds(sp);
            cache.set(bounds);
            bounds
        })?
    };
    Some(sp.saturating_sub(bounds.low))
}

struct FiberInfo<F> {
    callback: std::mem::MaybeUninit<F>,
    panic: Option<Box<dyn std::any::Any + Send + 'static>>,
    parent_fiber: *mut c_void,
    known_ancestry: bool,
}

unsafe extern "system" fn fiber_proc<F: FnOnce()>(data: *mut c_void) {
    // This function is the entry point to our inner fiber, and as argument we get an
    // instance of `FiberInfo`. We will set-up the "runtime" for the callback and execute
    // it.
    let data = &mut *(data as *mut FiberInfo<F>);
    let active_fiber = query_stack_bounds(current_stack_ptr()).map(|bounds| ActiveFiber {
        handle: __stacker_get_current_fiber(),
        bounds,
        known_ancestry: data.known_ancestry,
    });
    let old_active_fiber = ACTIVE_FIBER.with(|active| active.replace(active_fiber));
    let callback = data.callback.as_ptr();
    data.panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback.read())).err();

    // Restore the previous fiber record.
    ACTIVE_FIBER.with(|active| active.set(old_active_fiber));
    SwitchToFiber(data.parent_fiber);
}

pub fn _grow(stack_size: usize, callback: &mut dyn FnMut()) {
    // Fibers (or stackful coroutines) is the only official way to create new stacks on the
    // same thread on Windows. So in order to extend the stack we create fiber and switch
    // to it so we can use it's stack. After running `callback` within our fiber, we switch
    // back to the current stack and destroy the fiber and its associated stack.
    let parent_fiber = current_fiber();
    let known_ancestry = classify_stack(parent_fiber, current_stack_ptr()) != StackOrigin::Unknown;
    unsafe {
        let mut data = FiberInfo {
            callback: std::mem::MaybeUninit::new(callback),
            panic: None,
            known_ancestry,
            // Convert a native thread so SwitchToFiber can restore its stack.
            parent_fiber: parent_fiber.unwrap_or_else(|| ConvertThreadToFiber(ptr::null_mut())),
        };

        if data.parent_fiber.is_null() {
            panic!(
                "unable to convert thread to fiber: {}",
                io::Error::last_os_error()
            );
        }

        let fiber = CreateFiber(
            stack_size,
            Some(fiber_proc::<&mut dyn FnMut()>),
            &mut data as *mut FiberInfo<&mut dyn FnMut()> as *mut _,
        );
        let allocation_error = if fiber.is_null() {
            Some(io::Error::last_os_error())
        } else {
            // Run the callback on the new fiber and delete it after switching back.
            SwitchToFiber(fiber);
            DeleteFiber(fiber);
            None
        };

        if parent_fiber.is_none() && ConvertFiberToThread() == 0 {
            panic!(
                "unable to convert back to thread: {}",
                io::Error::last_os_error()
            );
        }

        if let Some(error) = allocation_error {
            panic!("unable to allocate fiber: {}", error);
        }

        if let Some(p) = data.panic {
            std::panic::resume_unwind(p);
        }
    }
}

#[inline(always)]
fn get_thread_stack_guarantee() -> Option<usize> {
    let min_guarantee = if cfg!(target_pointer_width = "32") {
        0x1000
    } else {
        0x2000
    };
    let mut stack_guarantee = 0;
    unsafe {
        // Read the current thread stack guarantee
        // This is the stack reserved for stack overflow
        // exception handling.
        // This doesn't return the true value so we need
        // some further logic to calculate the real stack
        // guarantee. This logic is what is used on x86-32 and
        // x86-64 Windows 10. Other versions and platforms may differ
        let ret = SetThreadStackGuarantee(&mut stack_guarantee);
        if ret == 0 {
            return None;
        }
    };
    (std::cmp::max(stack_guarantee, min_guarantee) as usize).checked_add(0x1000)
}

fn query_stack_bounds(sp: usize) -> Option<StackBounds> {
    let mut memory = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::uninit();
    let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    let memory = unsafe {
        if VirtualQuery(sp as *const _, memory.as_mut_ptr(), size) != size {
            return None;
        }
        memory.assume_init()
    };

    let low = (memory.AllocationBase as usize)
        .checked_add(get_thread_stack_guarantee()?)?
        .checked_add(0x1000)?;
    let high = (memory.BaseAddress as usize).checked_add(memory.RegionSize)?;
    Some(StackBounds { low, high })
}
