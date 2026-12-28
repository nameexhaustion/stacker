#[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "illumos"))]
use libc::pthread_attr_get_np as get_attr;
#[cfg(any(
    target_os = "linux",
    target_os = "solaris",
    target_os = "netbsd",
    target_os = "haiku"
))]
use libc::pthread_getattr_np as get_attr;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub unsafe fn guess_os_stack_limit() -> Option<usize> {
    pthread_stack().map(|(low, _)| low)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn guess_os_stack_bounds() -> Option<(usize, usize, usize)> {
    let (low, size) = unsafe { pthread_stack()? };
    let high = low.checked_add(size)?;
    if low >= high {
        return None;
    }

    let mapped_low = unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::pid_t;
        if tid > 0 && tid != libc::getpid() {
            // glibc reports the fixed allocation for non-leader pthreads.
            low
        } else {
            mapped_stack_low(low, high)?
        }
    };
    Some((low, high, mapped_low))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[cold]
pub fn mapped_stack_low(low: usize, high: usize) -> Option<usize> {
    let maps = std::fs::File::open("/proc/self/maps").ok()?;
    find_stack_mapping(std::io::BufReader::new(maps), low, high)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn find_stack_mapping(mut maps: impl std::io::BufRead, low: usize, high: usize) -> Option<usize> {
    let anchor = high.checked_sub(1)?;
    if anchor < low {
        return None;
    }

    let mut line = Vec::new();
    while maps.read_until(b'\n', &mut line).ok()? != 0 {
        let mut fields = line.split(|byte| byte.is_ascii_whitespace());
        let mut bounds = fields.next()?.split(|&byte| byte == b'-');
        let start = parse_address(bounds.next()?)?;
        let end = parse_address(bounds.next()?)?;
        if start >= end || bounds.next().is_some() || start > anchor {
            return None;
        }
        if anchor < end {
            let perms = fields.find(|field| !field.is_empty())?;
            return (perms.len() == 4 && perms[1] == b'w').then_some(start.max(low));
        }
        line.clear();
    }
    None
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn parse_address(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0usize, |value, &byte| {
        let digit = (byte as char).to_digit(16)? as usize;
        value.checked_mul(16)?.checked_add(digit)
    })
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod tests {
    use super::find_stack_mapping;

    #[test]
    fn mapping_is_anchored_at_the_last_byte_of_the_pthread_range() {
        let maps =
            &b"2000-3000 rw-p 0 00:00 0 \xff\n4000-5000 rw-p 0 00:00 0\n5000-6000 r--p 0 00:00 0\n"
                [..];
        assert_eq!(find_stack_mapping(maps, 0x1000, 0x5000), Some(0x4000));
        assert_eq!(find_stack_mapping(maps, 0x4500, 0x4800), Some(0x4500));
        assert_eq!(find_stack_mapping(maps, 0x1000, 0x4000), None);
        assert_eq!(find_stack_mapping(maps, 0x1000, 0x5001), None);
        assert_eq!(find_stack_mapping(maps, 0x1000, 0x7000), None);
        assert_eq!(find_stack_mapping(maps, 0x5000, 0x5000), None);
        assert_eq!(find_stack_mapping(&b"garbage\n"[..], 0x1000, 0x5000), None);
    }
}

unsafe fn pthread_stack() -> Option<(usize, usize)> {
    let mut attr = PthreadAttr::new()?;
    (get_attr(libc::pthread_self(), &mut attr.0) == 0).then_some(())?;
    let mut stackaddr = std::ptr::null_mut();
    let mut stacksize = 0;
    (libc::pthread_attr_getstack(&attr.0, &mut stackaddr, &mut stacksize) == 0).then_some(())?;
    Some((stackaddr as usize, stacksize))
}

struct PthreadAttr(libc::pthread_attr_t);

impl Drop for PthreadAttr {
    fn drop(&mut self) {
        unsafe {
            let ret = libc::pthread_attr_destroy(&mut self.0);
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                panic!(
                    "pthread_attr_destroy failed with error code {}: {}",
                    ret, err
                );
            }
        }
    }
}

impl PthreadAttr {
    unsafe fn new() -> Option<Self> {
        let mut attr = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
        if libc::pthread_attr_init(attr.as_mut_ptr()) != 0 {
            return None;
        }
        Some(PthreadAttr(attr.assume_init()))
    }
}
