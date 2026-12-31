# 0003: Support both session algorithms with RustCrypto

Status: accepted, 2026-12-30

## Context

The API defines two session algorithms: `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7`. The second one needs a 1024-bit Diffie-Hellman exchange, HKDF, SHA-256 and AES-128 in CBC mode. libsodium has no CBC mode and no such group.

## Options

- **`plain` only.** A client such as `secret-tool` falls back to it. Each secret then crosses the bus as it is.
- **RustCrypto.** The README files of `aes` and `crypto-bigint` name an audit. Those of `hkdf`, `sha2` and `cbc` name none.
- **OpenSSL.** It adds a large C library to a daemon that reads the input of other programs.

## Decision

Support both algorithms, and use RustCrypto for the second one. The session encryption has no authentication, so it protects only against a passive capture of the bus. No secret on the disk depends on it.

## Consequences

- The [threat model](../threat-model.md) states the limit of the session encryption.
- HKDF gets the shared secret with 128 bytes, also when it starts with zero bytes. The draft does not name this form. The sources of libsecret 0.21.7, secretstorage 3.5.0 and oo7 use it. gnome-keyring 50.0 and oo7 0.7.3 accepted it in a test, and gnome-keyring refused the other form.
- A public key of 0, 1, `p - 1` or more is refused, because its shared secret is easy to guess. gnome-keyring 50.0 accepts all of these but 0.
- Each fault of a transfer gives the same error, with no detail. A client still learns that a padding is wrong, and could decrypt a captured secret by trial.
- Only the client of a session can send a secret in it, and that client has the key. So the trial gives it nothing new.
