//! Dedicated Linux pages for small secrets. Large Argon2 workspaces are separate.
use std::{
    io,
    ops::{Deref, DerefMut},
    ptr::NonNull,
    sync::OnceLock,
};
use zeroize::Zeroize;

static STRICT: OnceLock<bool> = OnceLock::new();

pub fn configure(strict: bool) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // Set before accepting or prompting for secrets.
    check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) })?;
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })?;
    STRICT
        .set(strict)
        .map_err(|_| io::Error::other("Memory policy already configured"))
}

pub(crate) fn enabled() -> bool {
    STRICT.get().is_some()
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub struct SecretPage {
    address: NonNull<u8>,
    capacity: usize,
    len: usize,
}

// Only the owner can mutate the mapping. Borrowed slices follow normal Rust rules.
unsafe impl Send for SecretPage {}
unsafe impl Sync for SecretPage {}

impl SecretPage {
    pub fn new(len: usize) -> io::Result<Self> {
        let capacity = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if capacity <= 0 || len == 0 || len > capacity as usize {
            return Err(io::Error::other("Invalid secret page size"));
        }
        let capacity = capacity as usize;
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                capacity,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let page = Self {
            address: NonNull::new(address.cast()).expect("non-null anonymous mapping"),
            capacity,
            len,
        };
        for (operation, result) in [
            ("mlock", check(unsafe { libc::mlock(address, capacity) })),
            (
                "MADV_DONTDUMP",
                check(unsafe { libc::madvise(address, capacity, libc::MADV_DONTDUMP) }),
            ),
        ] {
            if let Err(error) = result {
                if STRICT.get().copied().unwrap_or(true) {
                    return Err(io::Error::other(format!("{operation}: {error}")));
                }
                eprintln!("Memory protection degraded ({operation}): {error}");
            }
        }
        Ok(page)
    }

    fn wipe(&mut self) {
        // The complete private mapping is initialized and uniquely owned.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.capacity) }.zeroize();
    }
}

impl Deref for SecretPage {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.len) }
    }
}
impl DerefMut for SecretPage {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.len) }
    }
}
impl Drop for SecretPage {
    fn drop(&mut self) {
        self.wipe();
        // munmap also releases mlock on this mapping.
        if let Err(error) =
            check(unsafe { libc::munmap(self.address.as_ptr().cast(), self.capacity) })
        {
            eprintln!("munmap failed for secret page: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_clears_owned_page() {
        let mut page = SecretPage::new(1024).unwrap();
        page.fill(9);
        page.wipe();
        assert!(page.iter().all(|&value| value == 0));
    }
}
