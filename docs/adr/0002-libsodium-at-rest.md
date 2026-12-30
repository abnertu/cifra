# 0002: Use libsodium for each secret on the disk

Status: accepted, 2026-12-30

## Context

A silent fault in the key derivation or in the encryption weakens each stored secret. No test shows such a fault.

## Options

- **libsodium.** It holds Argon2id and XChaCha20-Poly1305 in one library. The distribution updates it.
- **RustCrypto.** It needs no C library. But the README of the `argon2` crate names no audit.

## Decision

Use libsodium for the key derivation, the encryption and the guarded memory. Link the library of the system, so that a security update reaches the daemon without a release.

## Consequences

- The crate `crypto` wraps the C interface and is the only crate with `unsafe` code.
- The password key wraps a master key. A password change then writes one small file.
