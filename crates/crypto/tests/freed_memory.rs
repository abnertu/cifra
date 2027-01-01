//! No block of memory that `transport` frees holds the secret that it seals or opens.
//!
//! The test is here because the allocator needs `unsafe`, which `transport` forbids. It searches for the
//! secret alone. The session key and the private exponent have random bytes, so it cannot find them.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    reason = "a test, and an allocator has no safe form"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cifra_crypto::SecretBytes;
use cifra_transport::{Offer, Transport};

/// The secret repeats this, so each part of it with 31 bytes or more holds the mark.
const MARK: &[u8; 16] = b"synthetic-secret";

/// The number of freed blocks that held the mark.
static FOUND: AtomicUsize = AtomicUsize::new(0);

/// Whether the watcher looks. It looks only during an act of the test.
static IS_ON: AtomicBool = AtomicBool::new(false);

/// Looks at each block before the system gets it back.
///
/// It has no `realloc` of its own. The default one frees the old block with `dealloc`.
struct Watcher;

// SAFETY: Each call goes to the system allocator with the same arguments.
unsafe impl GlobalAlloc for Watcher {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller keeps the contract of `alloc`. The zeros leave no old secret in a new block.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: `place` is in the block, and nobody else uses the block now. A byte can be one that
        // the program never wrote, such as the padding of a struct. So the read is volatile.
        let read = |place| unsafe { pointer.add(place).read_volatile() };
        let is_mark = |start| {
            (start..)
                .zip(MARK)
                .all(|(place, byte)| read(place) == *byte)
        };
        let starts = (layout.size() + 1).saturating_sub(MARK.len());
        if IS_ON.load(Ordering::Relaxed) && (0..starts).any(is_mark) {
            FOUND.fetch_add(1, Ordering::Relaxed);
        }

        // SAFETY: The caller keeps the contract of `dealloc`.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static WATCHER: Watcher = Watcher;

/// The number of blocks with the mark that `act` frees.
fn freed(act: impl FnOnce()) -> usize {
    let before = FOUND.load(Ordering::Relaxed);
    IS_ON.store(true, Ordering::Relaxed);
    act();
    IS_ON.store(false, Ordering::Relaxed);

    FOUND.load(Ordering::Relaxed) - before
}

fn secret() -> Vec<u8> {
    MARK.repeat(20)
}

/// One test, because a second one in another thread would share the count.
#[test]
fn a_freed_block_holds_no_secret() {
    let growing = freed(|| {
        let mut bytes = secret();
        bytes.reserve(4096);
        black_box(SecretBytes::new(bytes));
    });
    assert_eq!(growing, 1, "the allocator does not see a Vec that grows");

    let expected = secret();
    let (offer, client_public) = Offer::make().unwrap();
    let (service, service_public) = Transport::agree(&client_public).unwrap();
    let client = offer.accept(&service_public).unwrap();

    for (name, sender, receiver) in [
        ("plain", &Transport::Plain, &Transport::Plain),
        ("encrypted", &client, &service),
    ] {
        let found = freed(|| {
            let sealed = sender.seal(&SecretBytes::new(secret())).unwrap();
            let opened = receiver.open(&sealed.parameters, sealed.value.to_vec());
            assert!(opened.unwrap().expose() == expected);
        });
        assert_eq!(found, 0, "{name}: a secret that goes over");

        for (fault, parameters) in [("parameters", &[0; 15][..]), ("padding", &[0; 16])] {
            let found = freed(|| {
                assert!(receiver.open(parameters, secret()).is_err());
            });
            assert_eq!(found, 0, "{name}: wrong {fault}");
        }
    }
}
