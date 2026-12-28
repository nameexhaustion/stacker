#[cfg(all(target_os = "linux", target_env = "gnu", not(miri)))]
psm::psm_stack_manipulation! {
    yes {
        use stacker::{grow, stack_origin, StackOrigin};

        const STACK_SIZE: usize = 256 * 1024;

        fn grown() -> StackOrigin {
            let origin = stack_origin();
            match origin {
                StackOrigin::Grown { low, high } => {
                    assert!((low..high).contains(&(psm::stack_pointer() as usize)));
                    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                    assert!(page_size > 0);
                    let page_size = page_size as usize;
                    let writable_size = (STACK_SIZE + page_size - 1) / page_size * page_size;
                    assert_eq!(high - low, writable_size);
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
    }

    no {}
}

#[cfg(not(all(target_os = "linux", target_env = "gnu", not(miri))))]
#[test]
fn unsupported_stack_origin_is_unknown() {
    assert_eq!(stacker::stack_origin(), stacker::StackOrigin::Unknown);
}
