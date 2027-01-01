//! Whether the system can write the memory of this process to swap.

use std::fs;
use std::path::Path;

/// Whether the system has a swap that this process can use. `root` is the root directory.
///
/// Each answer that the system does not give counts as a yes.
pub fn is_usable(root: &Path) -> bool {
    // The first line has the names of the columns.
    let is_swap = fs::read_to_string(root.join("proc/swaps"))
        .map_or(true, |swaps| swaps.lines().nth(1).is_some());
    if !is_swap {
        return false;
    }

    let groups = fs::read_to_string(root.join("proc/self/cgroup")).unwrap_or_default();
    let Some(group) = groups.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return true;
    };

    // The limit of a parent holds for each group below it.
    let limits = root.join("sys/fs/cgroup");

    !Path::new(group).ancestors().any(|group| {
        fs::read_to_string(limits.join(group).join("memory.swap.max"))
            .is_ok_and(|limit| limit.trim_end() == "0")
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::{env, process};

    use super::*;

    const SWAPS: &str = "Filename\tType\tSize\tUsed\tPriority\n";
    const ENTRY: &str = "/swapfile file 4194300 0 -1\n";
    const GROUPS: &str = "/sys/fs/cgroup";

    /// The name of a case, the files of its system and the answer.
    type Row<'a> = (&'a str, &'a [(&'a str, &'a str)], bool);

    /// A directory with files of the system, which goes with the value.
    struct System(PathBuf);

    impl System {
        fn new(name: &str, files: &[(&str, &str)]) -> Self {
            let root = env::temp_dir().join(format!("cifra-swap-{}-{name}", process::id()));
            for (file, text) in files {
                let path = root.join(file.trim_start_matches('/'));
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }

            Self(root)
        }
    }

    impl Drop for System {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn each_state_of_the_system() {
        let active = &format!("{SWAPS}{ENTRY}");
        let group = "0::/user/app/run.scope\n";
        let own = &format!("{GROUPS}/user/app/run.scope/memory.swap.max");
        let parent = &format!("{GROUPS}/user/memory.swap.max");
        let other = &format!("{GROUPS}/user/other/memory.swap.max");
        let (swaps, groups) = ("/proc/swaps", "/proc/self/cgroup");
        let rows: [Row<'_>; 9] = [
            ("no-swap", &[(swaps, SWAPS), (groups, group)], false),
            (
                "no-limit",
                &[(swaps, active), (groups, group), (own, "max\n")],
                true,
            ),
            (
                "own-zero",
                &[(swaps, active), (groups, group), (own, "0\n")],
                false,
            ),
            (
                "zero-of-a-parent",
                &[
                    (swaps, active),
                    (groups, group),
                    (own, "max\n"),
                    (parent, "0\n"),
                ],
                false,
            ),
            (
                "zero-of-another",
                &[
                    (swaps, active),
                    (groups, group),
                    (own, "4096\n"),
                    (other, "0\n"),
                ],
                true,
            ),
            ("no-group", &[(swaps, active)], true),
            (
                "version-one",
                &[
                    (swaps, active),
                    (groups, "3:memory:/user\n"),
                    (parent, "0\n"),
                ],
                true,
            ),
            ("no-limit-file", &[(swaps, active), (groups, group)], true),
            ("no-list", &[(groups, group)], true),
        ];
        for (name, files, expected) in rows {
            let system = System::new(name, files);
            assert_eq!(is_usable(&system.0), expected, "{name}");
        }
    }
}
