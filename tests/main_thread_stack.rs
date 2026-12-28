#[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
psm::psm_stack_manipulation! {
    yes {
        use stacker::{maybe_grow, remaining_stack, stack_origin, StackOrigin};

        const RED_ZONE: usize = 256 * 1024;

        fn main() {
            assert_eq!(stack_origin(), StackOrigin::Native);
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

            let remaining = remaining_stack().unwrap();
            let origin = maybe_grow(RED_ZONE, 1024 * 1024, stack_origin);
            if remaining > RED_ZONE + 4096 {
                assert_eq!(origin, StackOrigin::Native);
                println!("256 KiB red zone stayed on the initial stack");
            } else if remaining < RED_ZONE {
                assert!(matches!(origin, StackOrigin::Grown { .. }));
            }

            // Leave ample space for each frame and the cold mapping lookup.
            if remaining > sp - mapped_low + RED_ZONE {
                descend_below(mapped_low, sp - mapped_low + RED_ZONE / 2);
                assert_eq!(stack_origin(), StackOrigin::Native);
                println!("native classification survived descent below the initial mapping");
            } else {
                println!("skipped native descent with limited remaining stack");
            }
        }

        #[inline(never)]
        fn descend_below(mapped_low: usize, budget: usize) {
            let mut page = [0u8; 4096];
            // Keep a stack frame in optimized builds and touch it while descending.
            unsafe { std::ptr::write_volatile(&mut page, [0; 4096]) };
            if (psm::stack_pointer() as usize) < mapped_low {
                assert_eq!(stack_origin(), StackOrigin::Native);
                assert!(remaining_stack().unwrap() > 0);
            } else {
                descend_below(mapped_low, budget.checked_sub(4096).unwrap());
            }
            unsafe { std::ptr::read_volatile(&page[0]) };
        }
    }
    no { fn main() {} }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu", not(miri))))]
fn main() {}
