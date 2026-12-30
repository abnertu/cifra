# 0006: Use one thread and one owner of the keyring

Status: accepted, 2026-12-30

## Context

gnome-keyring 51.1 can handle the first call of a client before another thread registers that client. The daemon then aborts. zbus runs each call as a task, so two calls can also interleave on one thread.

## Decision

Run tokio on one thread. Give the keyring to one task, and send it one message for each call. Know a client by the sender name in its message, and keep no registry that a call must wait for.

## Consequences

- The changes have one order, and two writes never interleave.
- A slow change delays each later call. The key derivation must run outside the owner task.
- A panic of the owner task ends the daemon. Its unit starts it again with a locked keyring.
