# 0001: Open the keyring through pam_exec and a control socket

Status: accepted, 2026-12-30

## Context

The password of the lock screen must open the keyring. hyprlock calls only `pam_authenticate`, and it opens no PAM session.

## Options

- **`pam_exec` and a helper.** `pam_exec.so expose_authtok` starts a helper of ours. The helper sends the password to a control socket of the daemon.
- **A PAM module of our own.** The module can read the old password in `passwd`. But our code then loads into each program that authenticates.
- **A D-Bus method.** The password then crosses the bus, and the API has no such method.

## Decision

Use `pam_exec` and a helper. A fault in a PAM module can break each login of the machine, and this code has no independent review.

## Consequences

- `pam_exec` gives no old password. A change with `passwd` while the daemon is locked leaves the keyring on the old password.
- The daemon reports that state, and a repair command takes the old password. No item is lost.
