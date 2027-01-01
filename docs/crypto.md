# Cryptography

Cifra computes no primitive of its own. One key derivation is its own loop over SHA-256, for the old keyring file. This table names the library behind each one.

| Primitive | Use | Library | Audit |
| --- | --- | --- | --- |
| Argon2id 1.3 | The key of a password | libsodium of the system | [Of libsodium](#libsodium) |
| XChaCha20-Poly1305 | The sealed master key and each sealed part of an item | libsodium of the system | [Of libsodium](#libsodium) |
| BLAKE2b | The subkeys, the authentication and the checksum of a file, the attribute hashes | libsodium of the system | [Of libsodium](#libsodium) |
| Random bytes | Keys, salts, nonces and IDs | libsodium of the system | [Of libsodium](#libsodium) |
| Padding of ISO/IEC 7816-4 | The length of a sealed part | libsodium of the system | [Of libsodium](#libsodium) |
| Diffie-Hellman, 1024 bits | The session key | `crypto-bigint` | The README names one. It says that the code "has diverged significantly" since. |
| HKDF | The session key | `hkdf` | The README names none |
| SHA-256 | The session key, the key of an old keyring file | `sha2` | The README names none |
| AES-128 | The transfer of a secret, an old keyring file | `aes` | The README names one of NCC Group |
| CBC and PKCS#7 | The transfer of a secret, an old keyring file | `cbc` | The README names none |
| MD5 | The check of an old keyring file | `md-5` | The README names none |

- [The store format](format.md) defines the use of the first five. [ADR 0003](adr/0003-transport.md) covers the session key and the transfer, which protect no secret on the disk.
- [ADR 0019](adr/0019-open-the-old-keyring-file.md) covers the old keyring file of gnome-keyring. Cifra only reads it.
- `Cargo.lock` holds the version of each Rust library. The distribution chooses the version of libsodium. The checks use the one that `flake.lock` pins.

## libsodium

Dr. Matthew Green of Cryptography Engineering assessed the versions 1.0.12 and 1.0.13. [Private Internet Access](https://www.privateinternetaccess.com/blog/libsodium-audit-results/) paid for the work and reports that it found no critical flaw. This project read that page and not the report.

The audit has two limits:

- It covers no later version.
- It does not cover the calls of this project. No independent expert has read them.

## Checks of the calls

- Unit tests compare each function with known answers. Libraries that share no code with libsodium give the same answers.
- A reader in Python uses those other libraries. It reads the files that the Rust code writes.
- A run under valgrind finds a buffer that is too short for a call.
