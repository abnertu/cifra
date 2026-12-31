//! Memory for a password or a key.

use core::fmt;
use core::ptr::NonNull;
use core::slice;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sodium::{self, KEY};
use crate::{Fault, sys};

/// Whether each lock so far succeeded.
static LOCKED: AtomicBool = AtomicBool::new(true);

/// Whether the system locked each password and each key so far against swap.
///
/// The lock fails above the limit `RLIMIT_MEMLOCK` of the process.
#[must_use]
pub fn memory_locked() -> bool {
    LOCKED.load(Ordering::Relaxed)
}

/// The bytes of a password or of a key, in memory of `sodium_malloc`.
///
/// The memory has a guard page on each side, stays out of a core dump and is locked against
/// swap where the limit of the process allows it. It is filled one time and then read-only. The
/// bytes are wiped when the value goes. Only [`Guarded::send`] gives them out of this crate.
///
/// A fork would copy the memory. Neither program forks without `exec`, so nothing sets
/// `MADV_DONTFORK`.
pub struct Guarded {
    start: NonNull<u8>,
    length: usize,
}

// SAFETY: the value owns its memory, and no thread keeps a state for it.
unsafe impl Send for Guarded {}

// SAFETY: `fill` is the only writer, and it ends before the value exists. Each later access reads.
unsafe impl Sync for Guarded {}

impl Guarded {
    /// Take `capacity` bytes, let `write` fill them and return their count, and close them.
    ///
    /// # Errors
    ///
    /// The error of `write`. `Fault::Resources` when the memory is not there, or when `write`
    /// names more bytes than the capacity.
    pub fn fill<E: From<Fault>>(
        capacity: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<Self, E> {
        sodium::init()?;
        // SAFETY: the function accepts each size, and the null pointer is handled below.
        let start = NonNull::new(unsafe { sys::sodium_malloc(capacity) }.cast::<u8>())
            .ok_or(Fault::Resources)?;
        // From here on the drop of the value frees the memory, also after an error.
        let mut guarded = Self { start, length: 0 };

        // `sodium_malloc` hides a failed lock. A second lock of the same pages counts nothing.
        // SAFETY: the region is the one that `sodium_malloc` gave.
        if unsafe { sys::sodium_mlock(start.as_ptr().cast(), capacity) } != 0 {
            LOCKED.store(false, Ordering::Relaxed);
        }

        // SAFETY: the region has `capacity` bytes, `sodium_malloc` wrote each of them, and no
        // other reference to it exists.
        let bytes = unsafe { slice::from_raw_parts_mut(start.as_ptr(), capacity) };
        let length = write(bytes)?;
        if length > capacity {
            return Err(Fault::Resources.into());
        }

        // SAFETY: the pointer is the one that `sodium_malloc` gave.
        if unsafe { sys::sodium_mprotect_readonly(start.as_ptr().cast()) } != 0 {
            return Err(Fault::Resources.into());
        }

        guarded.length = length;

        Ok(guarded)
    }

    /// The number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Whether it holds no byte.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Whether both hold the same bytes, in a time that depends only on their lengths.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        sodium::same(self.bytes(), other.bytes())
    }

    /// Write the bytes to a Unix socket, with no copy of them in this process.
    ///
    /// # Errors
    ///
    /// The error of the socket.
    pub fn send(&self, mut socket: &UnixStream) -> io::Result<()> {
        socket.write_all(self.bytes())
    }

    /// The bytes, for a call of libsodium.
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: `fill` checked that the region has `length` bytes or more. Nothing writes to
        // it after `fill`.
        unsafe { slice::from_raw_parts(self.start.as_ptr(), self.length) }
    }
}

impl Drop for Guarded {
    fn drop(&mut self) {
        // SAFETY: the pointer is the one that `sodium_malloc` gave, and this is its only free.
        // The function wipes the memory, also when it is read-only.
        unsafe { sys::sodium_free(self.start.as_ptr().cast()) }
    }
}

impl fmt::Debug for Guarded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// A `Guarded` that holds the bytes of one key.
#[derive(Debug)]
pub struct Key(Guarded);

impl Key {
    /// Make a key that `write` fills.
    pub fn fill(write: impl FnOnce(&mut [u8; KEY]) -> Result<(), Fault>) -> Result<Self, Fault> {
        Guarded::fill(KEY, |bytes| {
            write(bytes.try_into().map_err(|_| Fault::Resources)?)?;

            Ok(KEY)
        })
        .map(Self)
    }

    /// The bytes, for a call of libsodium.
    pub fn bytes(&self) -> &[u8; KEY] {
        // SAFETY: `fill` made the region with `KEY` bytes, and an array of bytes has no
        // alignment. Nothing writes to it after `fill`.
        unsafe { self.0.start.cast::<[u8; KEY]>().as_ref() }
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::hint::black_box;
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    use super::*;

    /// The fault for the child process of the test.
    const FAULT: &str = "GUARDED_MEMORY_FAULT";
    const SIGSEGV: i32 = 11;

    #[test]
    fn a_socket_gets_each_byte() {
        let password = Guarded::fill(16, |bytes| {
            bytes[..9].copy_from_slice(b"synthetic");

            Ok::<_, Fault>(9)
        })
        .unwrap();
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        password.send(&ours).unwrap();
        drop(ours);
        let mut received = Vec::new();
        theirs.read_to_end(&mut received).unwrap();

        assert_eq!(received, b"synthetic");
    }

    #[test]
    fn guarded_memory_traps() {
        let key = Key::fill(|bytes| {
            bytes.fill(1);

            Ok(())
        })
        .unwrap();
        match env::var(FAULT).as_deref() {
            // SAFETY: none. The guard must end the process here.
            Ok("write") => unsafe { key.0.start.write_volatile(2) },
            Ok("read") => {
                // SAFETY: none. The guard must end the process here.
                black_box(unsafe { key.0.start.add(KEY).read_volatile() });
            }
            _ => {
                for fault in ["write", "read"] {
                    let child = Command::new(env::current_exe().unwrap())
                        .args(["--exact", "guarded::tests::guarded_memory_traps"])
                        .env(FAULT, fault)
                        .output()
                        .unwrap();

                    assert_eq!(child.status.signal(), Some(SIGSEGV), "{fault}");
                }
            }
        }
    }
}
