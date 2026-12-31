# 0011: Use key slots, and authenticate each file as a whole

Status: accepted, 2026-12-31

## Context

[ADR 0004](0004-store-format.md) chose a format of our own. A password change must be cheap. A changed file must not open, and a decayed byte must not lose each secret. [The store format](../format.md) defines the bytes.

## Decisions

### Key slots

The key file holds the master key one time for each password, as LUKS does. A new password adds or replaces a slot, and no collection changes. Each slot has its own salt and cost.

### A MAC and a checksum

An AEAD protects one part, and not the order or the number of the parts. So each file ends with a MAC under a subkey of the master key. An unkeyed checksum follows it. It finds a torn file while the store is locked.

### One reason for a closed slot

XChaCha20-Poly1305 does not bind a ciphertext to one key. A forged slot can open under two keys. Two different answers, "wrong password" and "changed file", would test two passwords with one slot. So a slot whose MAC fails gives the same answer as a wrong password. The price is that a changed key file reads as a wrong password.

### A copy of the key file, and no older generation

A single decayed byte in `keys` would lose each secret. An older generation beside it would keep a removed slot, and a password change would then help nobody. So `keys.copy` holds the same bytes as `keys`.

A reader uses the copy only when `keys` is missing or broken, and never after a wrong password. An old copy would otherwise open with the old password beside a `keys` that works.

### Two syncs of the directory

POSIX does not order two renames without a sync between them. A power loss could keep the new `keys.copy` and the old `keys`. A repair would then remove the only file with the new password. So the writer syncs the directory after each of the two renames.

### Random nonces

Each seal draws a nonce of 192 bits. A counter could repeat after a crash or with an older file.

### No guard against an older file

Version 1 accepts an older, whole file of the same store. A guard needs a place that the attacker cannot write, and a user session has none.

## Consequences

- An unlock costs one password hash for each slot until one opens.
- An attacker who can write the directory can put the store back to an older state. The [threat model](../threat-model.md) names this.
- An old copy of the key file still opens with its old password.
