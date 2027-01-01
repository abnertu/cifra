# Development

## Commands

- `just check` runs each check in the Nix sandbox. CI runs the same command.
- `just advisories` compares the dependencies with the known faults of RustSec. A workflow runs it each day.
- `just interop NAME` runs one file of `tests/interop/` against a debug build.
- `just soak ROOT` kills the daemon in a write loop below the directory `ROOT`.
- `just arch-login` runs the login subtests in an Arch Linux container.
- `just arch-lock` types passwords into the lock screen of Arch Linux in a virtual machine.
- `just lab` opens a shell for the exercises of [`docs/learn/`](learn/). `just lab --check` runs each exercise.
- `just fuzz TARGET` runs one target of `fuzz/fuzz_targets/` until a finding. `just check` runs each target for 60 seconds.
- `just docs` generates `docs/reference/` from the daemon.
- `just conformance` runs the conformance cases against Cifra, gnome-keyring and oo7, and writes [`docs/conformance.md`](conformance.md). A new difference needs an entry in `tests/interop/differences.toml`.
- `just fmt` formats each file. Run it in `nix develop`, or run `nix fmt`.

## The kill loop

`scripts/soak.py` starts a daemon, changes synthetic items with two clients, kills the daemon and compares its store with a ledger. The check `kill-loop` runs it for 60 seconds.

- Give a root on a disk for a long run. `/tmp` can be in memory.
- After a failure, the message names the seed, the round and the directory. The directory stays, and holds synthetic items only.
- A seed repeats the choices of the clients, and not the exact moment of a kill.
- A kill keeps the page cache, so this loop does not see a missing `fsync`. The tests in `crates/store/tests/faults.rs` and the check `syscall-order` see one.

Keep these rules when you change the driver:

- Build the environment of each child from nothing. An inherited one can hold the address of the login bus.
- Compare the bus with the login bus, and the owner of the name with the own daemon, before the first call.
- End with status 4 when one of them differs.

## Add a language or a tool

1. Add the tool to `sourceTools` in `flake.nix`.
2. Add its format command to the check `source-format` and to the recipe `fmt`.
3. Add its lint command to the check `source-lint`.
4. Break one file, and see `just check` fail.

## Add an exercise

1. Write the command in a `bash` block at column 1, and the expected output in a `text` block after it.
2. Put `...` where the output differs from run to run. A line with only `...` stands for any number of lines.
3. Put a program of more than a few lines into `docs/learn/examples/`. The Python checks cover that directory.
4. Run `just lab --check`. Each chapter gets a daemon of its own, and its commands share one shell.

## Toolchain

The Rust toolchain comes from the locked nixpkgs. The repository has no `rust-toolchain.toml`, because a second pin could differ from the first.

## Checks in virtual machines

The checks with a name that starts with `login` boot a NixOS machine with the package `fixture`. They need `/dev/kvm`. `nix/login.nix` has the machines, and `tests/login/` has the subtests. Each check boots one machine for the subtests that share it.

- `fixture` is also the package `default`. Never use its programs for a test on a computer that you use. They have no guard, so they reach your session and your store ([ADR 0008](adr/0008-gates-for-real-secrets.md)).
- A machine takes 1 GB of memory. Use `nix build --max-jobs 2` for these checks when little memory is free.
- `nix build --print-build-logs .#checks.x86_64-linux.login-root` runs one check, and the log names each subtest.

## The check on Arch Linux

`just arch-login` runs the subtests of `login-unlock` and `login-faults`, and the subtests `dbus` and `soak`, in a rootless podman container. It has the systemd, the PAM and the D-Bus daemon of Arch Linux, and gnome-keyring is installed.

- The container has no network, reads the Nix store of the host, and goes away at the end. The image `localhost/cifra-arch-login` stays, so only the first run downloads packages.
- A new user manager is in the place of a restart, because a container cannot start the machine again.
- `checks/arch.json` locks the image and the date of the packages. Run `python3 scripts/arch_pin.py update` in each commit that changes `flake.lock`. The workflow `Check the Arch Pin` runs each day and fails when the date is older than 60 days.

The check `power-cut` boots such a machine too, with `nix/power.nix` and `tests/power/`. It replays the log of `dm-log-writes` and stops at each flush. A failure names the file system, the number of the look and what the store had to hold.

## The long soak

Gate 3 of [ADR 0008](adr/0008-gates-for-real-secrets.md) needs `scripts/soak_live.py live`, which runs until its count is full. The package `soak` has the program and the user unit `cifra-soak.service`. It uses the package `guarded`, a bus of its own and synthetic secrets.

- All acts follow the running time of the program. A stop or a suspend adds nothing.
- The first fault ends the run for good. `fault.json` in the root then has its class and its evidence, and each later start ends at once. A new run needs a new root.
- A class other than `cifra` needs proof in the evidence.
- The loss of an acknowledged item is always a fault of Cifra. Only a write that Cifra refused on a full disk is none.
- Each comparison reads the secret, the label, the content type, the attributes and the times of each item. It comes after each start of the daemon and before the end of the run.
- At least each second kill comes after the daemon began to write a change and before its answer. The kills take turns between three steps: the file of the history, the new collection file, and its rename. The ledger holds the step, the item, and whether the change was there after the kill.
- `cifra status` may report `keys.copy: differs`, and nothing else, only on a start after a change of the password that did not end. Each other fault of a key file ends the run.
- The root of the unit is empty but for the paths in `nix/sandbox.nix` and its own directory, `~/.local/state/cifra-soak`. The bus of the session is not in it.
- The program does not start with another network interface than `lo`.
- `ExecStopPost` writes the marker when the system ended the program. After a lost power, or a stop that took too long, nothing writes one, and the run goes on.
- A heavy build beside the soak makes it slower, and no evidence is lost. On one core with six busy loops, about 30 kills aimed at a write or a password change all came after the answer. The counts `killed_writes` and `killed_changes` then stand still. Without that load, 16 of 16 kills came inside.
- Do not give the daemon a lower priority for this. It then gets no time, and the change never ends.
- `cifra-soak report --root ~/.local/state/cifra-soak` prints the counts. With `--json`, it prints the form for `scripts/gates.py`.
- Build the package from a commit. A run of changes that are not committed never counts.

The check `soak-live` runs the program with a faster clock and with faults from outside. The check `soak-unit` runs the unit in a session with gnome-keyring. It suspends the machine, fills its disk, and lets the kernel end the daemon, a command and the program for memory.

## The check of the lock screen

`nix build .#lock-control .#lock-check` types passwords into the real hyprlock in Hyprland. tty1 starts the compositor without a password, as on a desktop that begins locked. The control has no line of Cifra, so a failure there is none of Cifra.

`just arch-lock` runs the same two parts in a virtual machine with the hyprlock, Hyprland and PAM of Arch Linux. It needs podman and `/dev/kvm`, and no root.

- podman builds the image `localhost/cifra-arch-lock` from `checks/arch.json` and makes a disk from it. The test driver of NixOS starts the disk and types.
- The machine has no network. It reads the Nix store of the host for the package `fixture`.
- The disk is in `~/.cache/cifra` during the run. The image stays.

The workflow `Check the Lock Screen` runs both parts on both systems, and a run is green when all four are. Gate 4 of [ADR 0008](adr/0008-gates-for-real-secrets.md) counts its runs by hand on one commit:

1. Start 28 runs with `gh workflow run check-lock-screen.yml --ref BRANCH`. The branch must stay at one commit.
2. Never run one of them a second time. That starts the row again.
3. Run `python3 scripts/gates.py --commit COMMIT --soak REPORT`. It prints both counts, and each fault with its class.

## The long fuzz run

The workflow `Fuzz Each Target` is gate 2 of [ADR 0008](adr/0008-gates-for-real-secrets.md). Start it with `gh workflow run fuzz-each-target.yml --ref BRANCH`.

- It starts by hand only, because a run takes 225 CPU hours. For each push and pull request, the check `fuzz-smoke` in `Validate` runs each target for 60 seconds.
- Each target has three jobs with 12.5 CPU hours each. The first two give the 24 hours of the gate. The third one runs a build with AddressSanitizer.
- `scripts/fuzz_time.py` runs four processes with one corpus and a seed for each. It ends them when the kernel counted the time. It fails when a process ends by itself.
- An input with more than 30 seconds or 2 GiB of memory is a finding. Without the sanitizer, a process also has a limit of 4 GiB of addresses.
- After a failure, the artifact `finding-TARGET-RUN` has the input and the logs. Each input is synthetic.
- No run finds a wrong length in a call of libsodium, because that library has no instrumentation. AddressSanitizer did not report a buffer of `seal` that was one byte short. The check `crypto-memcheck` looks for such a fault.

## The real clients

`nix build .#client-check` runs the real clients in a machine with Hyprland and hyprlock. Each client stores a secret, the machine restarts, the clients start, and the script types the password. [The clients](clients.md) has the results.

- It is a script for recorded runs and no check. It takes about 15 minutes and 5 GB of memory.
- The lines with `RESULT` in the log have the result of each client, and the number of calls of each member. `result/` has pictures of the screen.
- It fails when a client has no secret, or calls a member that Cifra refuses.
- It clicks in no window.

## CI

The workflow `Validate` runs the flake checks and `just arch-login` for `x86_64-linux`. No runner checks `aarch64-linux`.
