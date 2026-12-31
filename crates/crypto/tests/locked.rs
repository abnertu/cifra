//! The lock of a key against swap. This file has one test, so that no other one holds a key.

use std::fs;

use operculum_crypto::{MasterKey, init, memory_locked};

#[test]
fn a_key_is_locked_until_it_goes() {
    // The locked memory of this process in kB.
    let locked = || {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("VmLck:"));
        let size = line.and_then(|line| line.trim().strip_suffix(" kB"));

        size.unwrap().parse::<u64>().unwrap()
    };
    init().unwrap();
    let before = locked();
    let key = MasterKey::generate().unwrap();

    assert!(memory_locked());
    assert!(
        locked() >= before + 4,
        "{} kB, {before} kB before",
        locked()
    );
    drop(key);
    assert_eq!(locked(), before);
}
