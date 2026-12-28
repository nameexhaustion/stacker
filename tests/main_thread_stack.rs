#[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
psm::psm_stack_manipulation! {
    yes {
        use stacker::{maybe_grow, remaining_stack, stack_origin, StackOrigin};

        const RED_ZONE: usize = 256 * 1024;
        const SP_TOLERANCE: usize = 4096;

        fn main() {
            check_recovery_after_descriptor_exhaustion();
            assert_eq!(stack_origin(), StackOrigin::Native);
            let capacity_low = pthread_stack_low();
            let sp = psm::stack_pointer() as usize;
            let maps = std::fs::read("/proc/self/maps").unwrap();
            let mapped_low = String::from_utf8_lossy(&maps)
                .lines()
                .filter_map(|line| line.split_whitespace().next()?.split_once('-'))
                .find_map(|(low, high)| {
                    let low = usize::from_str_radix(low, 16).ok()?;
                    let high = usize::from_str_radix(high, 16).ok()?;
                    (low..high).contains(&sp).then_some(low)
                })
                .unwrap();

            let expected = check_remaining_stack(capacity_low);
            let origin = maybe_grow(RED_ZONE, 1024 * 1024, stack_origin);
            if expected > RED_ZONE + SP_TOLERANCE {
                assert_eq!(origin, StackOrigin::Native);
                println!("256 KiB red zone stayed on the initial stack");
            } else if expected < RED_ZONE - SP_TOLERANCE {
                assert!(matches!(origin, StackOrigin::Grown { .. }));
            }

            // Leave ample space for each frame and the cold mapping lookup.
            if expected > sp - mapped_low + RED_ZONE {
                descend_below(mapped_low, sp - mapped_low + RED_ZONE / 2, capacity_low);
                assert_eq!(stack_origin(), StackOrigin::Native);
                println!("native classification survived descent below the initial mapping");
            } else {
                println!("skipped native descent with limited remaining stack");
            }
        }

        fn check_recovery_after_descriptor_exhaustion() {
            let failed = unsafe {
                // A zero soft limit blocks opens without closing existing descriptors.
                let mut saved = std::mem::MaybeUninit::uninit();
                assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, saved.as_mut_ptr()), 0);
                let saved = saved.assume_init();
                let blocked = libc::rlimit { rlim_cur: 0, rlim_max: saved.rlim_max };
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &blocked), 0);
                let failed = (stack_origin(), remaining_stack());
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &saved), 0);
                failed
            };
            assert_eq!(failed, (StackOrigin::Unknown, None));
            assert!(remaining_stack().is_some());
            println!("native discovery recovered after descriptor exhaustion");
        }

        fn pthread_stack_low() -> usize {
            unsafe {
                let mut attr = std::mem::MaybeUninit::uninit();
                assert_eq!(libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()), 0);
                let mut attr = attr.assume_init();
                let mut base = std::ptr::null_mut();
                let mut size = 0;
                let result = libc::pthread_attr_getstack(&attr, &mut base, &mut size);
                assert_eq!(libc::pthread_attr_destroy(&mut attr), 0);
                assert_eq!(result, 0);
                base as usize
            }
        }

        fn check_remaining_stack(capacity_low: usize) -> usize {
            let expected = psm::stack_pointer() as usize - capacity_low;
            let actual = remaining_stack().unwrap();
            assert!(
                actual.abs_diff(expected) <= SP_TOLERANCE,
                "remaining stack {actual} differs from pthread capacity {expected}"
            );
            expected
        }

        #[inline(never)]
        fn descend_below(mapped_low: usize, budget: usize, capacity_low: usize) {
            let mut page = [0u8; 4096];
            // Keep a stack frame in optimized builds and touch it while descending.
            unsafe { std::ptr::write_volatile(&mut page, [0; 4096]) };
            if (psm::stack_pointer() as usize) < mapped_low {
                assert_eq!(stack_origin(), StackOrigin::Native);
                check_remaining_stack(capacity_low);
            } else {
                descend_below(mapped_low, budget.checked_sub(4096).unwrap(), capacity_low);
            }
            unsafe { std::ptr::read_volatile(&page[0]) };
        }
    }
    no { fn main() {} }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu", not(miri))))]
fn main() {}
