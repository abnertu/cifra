# 0008: Keep real secrets out until the gates pass

Status: accepted, 2026-12-30

## Context

One person uses this code, and no independent expert reviews it. A fault shows first on the machine that holds the secrets.

## Decision

The default build refuses the bus of a login session until each gate has a recorded result:

1. Each check passes on the release commit.
2. Each fuzz target ran 24 CPU hours without a finding.
3. An instance with synthetic secrets ran for 48 hours of its own running time, on one build and without a fault. It made at least 1000 rounds of calls, 28 kills with a new daemon, 28 runs of `cifra verify` and 4 password changes. At least 14 of the kills came after the daemon began to write an item and before its answer, and at least one of them in each step of a write. At least 2 came in the same way inside a password change. At least 8 others came while a client waited at a prompt. At least 28 times, an unlock ended the wait of a client. Its memory and its descriptors stayed below their limits. A fault starts the count again.
4. The check with the real lock screen passed 28 times in a row on one commit, each time at the first attempt.
5. Two security reviews have no open defect. Two agents make them, each with a fresh context and without the plan.
6. After an import and later changes, the export passes its check against gnome-keyring, in the version of nixpkgs.
7. The threat model and the README are current.
8. A dry import of a copy of the real file reports no unknown record.

## The shorter time

The first version of this ADR asked for 4 weeks and 28 nights. On 2026-12-31, the user chose 2 days, with the same number of kills, checks and password changes. Tests with simulated dates cover 28 days of snapshots.

2 days do not show:

- A growth of memory or descriptors that is too slow for the limits.
- An update of the system, the kernel or a client while the store is in use.
- Many suspends, restarts and days with a switched-off machine.
- A fault that comes less often than about once in 2 days.
- A fault that only the build without the guard has. The soak ran the package `guarded`. The code of the two differs in three conditions: the bus of `cifrad`, the bus of `cifra export`, and the keyring files of `cifra import`. Of the checks, only those of the login, of the lock screen and of the clients use the build without the guard.
- A fault of another system state. The 28 runs of gate 4 use one commit, so they share one state of the system.

A new try is cheap now, so an occasional fault can pass at a later one. The recorded result therefore counts each restart with its cause. Two failures by Cifra stop the switch.

## The way back

Until 2027-01-01, a return to gnome-keyring was a condition of the switch. On that day, the user withdrew this condition:

- Gate 6 now asks only for the export, whose purpose is a later move to another keyring.
- No programs, scripts or steps for a return belong to Cifra.
- A secret that is stored after the switch is only in Cifra until an export. The [document for both commands](../move-passwords.md) says so.
- The import never changes the old file, and no command of Cifra deletes it.

## Consequences

- The system checks need the login bus of their machine. They use the build with the cargo feature `fixture`, which has no guard.
- Until each gate passed, the build without the guard ran only on test machines. From version 0.1.0 on, it is the package `default` and may run in a login session.
- The package `guarded` stays for the soak and the checks. `cargo build` has the guard too.
- Both reviews of gate 5 can come from one model family. A fault that this family does not see can then pass both.
- An agent review is no independent audit. The README says so.
