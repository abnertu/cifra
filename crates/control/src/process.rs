//! What both programs do before they touch a password.

use rustix::io::Errno;
use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

/// Keep the memory of this process out of core dumps and away from the other programs of the
/// user.
///
/// # Errors
///
/// The error of the system. Handle no password then.
pub fn hide_memory() -> Result<(), Errno> {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)?;

    // A handler of core dumps, such as systemd-coredump, ignores the limit.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
}
