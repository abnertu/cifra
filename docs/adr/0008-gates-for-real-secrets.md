# 0008: Keep real secrets out until the gates pass

Status: accepted, 2026-12-30

## Context

One person uses this code, and no independent expert reviews it. A fault shows first on the machine that holds the secrets.

## Decision

The default build refuses the bus of a login session until each gate has a recorded result:

1. Each check passes on the release commit.
2. Each fuzz target ran 24 CPU hours without a finding.
3. An instance with synthetic secrets ran for 4 weeks without a fault. A fault starts the 4 weeks again.
4. The check with the real lock screen passed for 28 nights in a row.
5. Two security reviews by different model families have no open defect.
6. The way back to gnome-keyring works in a virtual machine.
7. The threat model and the README are current.
8. A dry import of a copy of the real file reports no unknown record.

## Consequences

- The system checks need the login bus of their machine. They use a separate build with the cargo feature `fixture`.
- An agent review is no independent audit. The README says so.
