# 0015: Follow the password of the login

Status: accepted, 2026-12-31

## Context

[ADR 0001](0001-unlock-path.md) sends the password of the lock screen to the daemon. `pam_exec` gives no old password. So a new password can come while the keyring is locked, while the disk is full, or with a typing error.

A store that no known password opens is lost. That is worse than an old password that works for some time.

## Decisions

### A slot goes only after another password opened the store

- A new password adds a slot.
- Only an unlock of the screen removes slots. Its password has just opened the bytes on the disk.
- An open keyring that does not know the password of the login adds it, and removes nothing. The master key is in memory, and no slot on the disk has proved the new password yet.
- A repair with the old password removes nothing. A login password that was mistyped two times then costs only a second repair.

### Keep the master key while the keyring is open

A new slot needs the master key. The open daemon gives each secret to each program of the user anyway, so the key adds little to what an attacker in its memory gets.

### Only the password of the login repairs the key files

A person can type an old password on a terminal, and it can open an old `keys.copy` beside a broken newer `keys`. A repair would then remove the only file with the new password. [ADR 0014](0014-write-back-and-history.md) forbids this for each password.

A login password was checked by PAM a moment before. So the bytes that it opens are the right ones, and the daemon writes them over a broken `keys`. It still never writes over a whole `keys.copy` that is not older.

A login password that opens no slot vouches for nothing on the disk. So an addition refuses a broken `keys`, also from `passwd` and from a repair.

### Never remove a password that came later

An unlock of the screen with the old password can wait behind the addition of `passwd`. It would then remove the new password, and nobody would hear it. So the daemon compares the arrival of the unlock with the end of the last addition. After a later addition, the unlock removes nothing.

An unlock waits in the daemon and not in the helper. A helper that asks again would lose the time of its arrival. The daemon drops a request whose helper has ended, so that old requests never delay a person.

### Take only the password of the real user

In a service such as `su`, PAM checks the password of another account. As a slot of the keyring of the caller, it would open the store to that account. So the helper compares `PAM_USER` with the real user, and sends nothing for another one.

It reads `/etc/passwd`, because a lookup through the C library needs `unsafe` code or a further crate.

### Take a stopped creation for an empty directory

A creation writes `login.collection` and then the key files. A crash between them left a directory that no later login could use. A first generation without an item holds nothing to lose.

### Say it at once

`passwd` succeeds also when the keyring does not follow. The person still knows the old password at that moment, and not weeks later after a restart. So the helper prints one line, and `status` keeps the failure.

## Consequences

- The old password opens the store until the next unlock of the screen.
- With 8 slots, a new password removes the oldest slot that did not open last.
- An unlock of the screen costs one hash for each slot until one opens. One hash takes 0.2 seconds on a desktop.
- A program of the same user can add a password of its own to an open keyring.
- A user of a directory service has no line in `/etc/passwd`, and the keyring does not follow the login. `passwd` and `status` say so.
