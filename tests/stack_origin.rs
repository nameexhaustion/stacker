#[cfg(all(any(windows, all(target_os = "linux", target_env = "gnu")), not(miri)))]
macro_rules! supported_stack_origin_tests {
    () => {
        use stacker::{grow, stack_origin, StackOrigin};

        const STACK_SIZE: usize = 256 * 1024;

        fn grown() -> StackOrigin {
            let origin = stack_origin();
            match origin {
                StackOrigin::Grown { low, high } => {
                    assert!((low..high).contains(&(psm::stack_pointer() as usize)));
                    #[cfg(target_os = "linux")]
                    {
                        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                        assert!(page_size > 0);
                        let page_size = page_size as usize;
                        let writable_size = (STACK_SIZE + page_size - 1) / page_size * page_size;
                        assert_eq!(high - low, writable_size);
                    }
                    origin
                }
                _ => panic!("expected grown stack, got {:?}", origin),
            }
        }

        #[test]
        fn native_and_nested_growth() {
            assert_eq!(stack_origin(), StackOrigin::Native);
            grow(STACK_SIZE, || {
                let outer = grown();
                grow(STACK_SIZE, || assert_ne!(grown(), outer));
                assert_eq!(grown(), outer);
            });
            assert_eq!(stack_origin(), StackOrigin::Native);
        }

        #[cfg(panic = "unwind")]
        #[test]
        fn restores_origin_after_unwind() {
            let result = std::panic::catch_unwind(|| {
                grow(STACK_SIZE, || {
                    let outer = grown();
                    let result = std::panic::catch_unwind(|| {
                        grow(STACK_SIZE, || panic!("unwind from the inner stack"));
                    });
                    assert!(result.is_err());
                    assert_eq!(grown(), outer);
                    std::panic::resume_unwind(result.unwrap_err());
                });
            });
            assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"unwind from the inner stack")
            );
            assert_eq!(stack_origin(), StackOrigin::Native);
        }
    };
}

#[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
psm::psm_stack_manipulation! {
    yes { supported_stack_origin_tests!(); }
    no {}
}

#[cfg(all(windows, not(miri)))]
mod windows {
    use std::ptr;
    use windows_sys::Win32::System::Threading::{ConvertFiberToThread, ConvertThreadToFiber};

    supported_stack_origin_tests!();

    #[cfg(all(panic = "unwind", target_pointer_width = "64"))]
    #[test]
    fn restores_native_origin_after_fiber_creation_failure() {
        let result = std::panic::catch_unwind(|| {
            grow(isize::MAX as usize, || ());
        });
        assert!(result.is_err());
        assert_eq!(stack_origin(), StackOrigin::Native);
    }

    #[test]
    fn foreign_fiber_and_descendants_are_unknown() {
        assert_eq!(stack_origin(), StackOrigin::Native);
        assert!(stacker::remaining_stack().unwrap() > 0);
        let fiber = unsafe { ConvertThreadToFiber(ptr::null_mut()) };
        assert!(!fiber.is_null());

        // Convert back even if an assertion panics.
        let result = std::panic::catch_unwind(|| {
            assert_eq!(stack_origin(), StackOrigin::Unknown);
            assert!(stacker::remaining_stack().unwrap() > 0);
            grow(STACK_SIZE, || {
                assert_eq!(stack_origin(), StackOrigin::Unknown);
                assert!(stacker::remaining_stack().unwrap() > 0);
                grow(STACK_SIZE, || {
                    assert_eq!(stack_origin(), StackOrigin::Unknown);
                    assert!(stacker::remaining_stack().unwrap() > 0);
                });
                assert_eq!(stack_origin(), StackOrigin::Unknown);
            });
            assert_eq!(stack_origin(), StackOrigin::Unknown);
        });
        assert_ne!(unsafe { ConvertFiberToThread() }, 0);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
        assert_eq!(stack_origin(), StackOrigin::Native);
    }
}

#[cfg(not(all(any(windows, all(target_os = "linux", target_env = "gnu")), not(miri))))]
#[test]
fn unsupported_stack_origin_is_unknown() {
    assert_eq!(stacker::stack_origin(), stacker::StackOrigin::Unknown);
}
