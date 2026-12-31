# 0010: Declare the libsodium functions ourselves

Status: accepted, 2026-12-31

## Context

[ADR 0002](0002-libsodium-at-rest.md) links the libsodium of the system. Rust needs a declaration of each C function that it calls. No compiler compares such a declaration with the C header.

## Options

- **`libsodium-sys-stable`.** An author of libsodium maintains it, and it declares each function. Its build script can use the library of the system. But Cargo compiles all of its build dependencies: `cc`, `libflate`, `minisign-verify`, `pkg-config`, `tar`, `ureq`, `vcpkg` and `zip`. An HTTP client and three archive readers then join the build of a program that holds passwords.
- **Declarations of our own.** The crate `crypto` needs 24 functions. A wrong declaration is then our fault.

## Decision

Declare the functions in `crates/crypto/src/sys.rs`, with the C prototype beside each one. Link the library with `#[link(name = "sodium")]`.

A script compared the 24 declarations with those of `libsodium-sys-stable` 1.25.0. No declaration differs.

## Consequences

- The crate adds no dependency from outside the workspace.
- `init` compares each size that the code assumes with the library that runs.
- The known answers and the run under valgrind find a wrong call.
- Compare each new declaration with the same crate.
