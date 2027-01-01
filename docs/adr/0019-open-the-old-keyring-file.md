# 0019: Open the old keyring file with its own cipher

Status: accepted, 2027-01-01

## Context

`cifra import` reads the file `login.keyring` of gnome-keyring. The [file](../gnome-keyring-file.md) has its own key derivation: SHA-256 over the password and the salt, hashed again 1000 to 4095 times. The cipher is AES-128 in CBC mode, and an MD5 checks the content.

A rule of this repository forbids an own key derivation, because a fault there shows in no test.

## Options

- **The code in Cifra.** A fault in the derivation gives a wrong MD5, so no such fault passes in silence.
- **The items over D-Bus from a running gnome-keyring.** The import would need two providers at one time. The answers do not show an unknown record, and they have the added schema.
- **The crate `oo7`.** It reads this file too. It also brings a bus client and a store format of its own, and it takes the password out of guarded memory.
- **A library of gnome-keyring.** It has none for this file. Its PKCS#11 module would be a C parser in the process that holds the password.

## Decisions

- The crate `crypto` gets one function, `open_old_keyring`. It takes the password, the salt, the number of passes and the encrypted part. It gives the content after the MD5, or nothing.
- No key leaves `crypto`. The password stays in guarded memory, and so do the key and the IV.
- SHA-256, AES, CBC and MD5 come from RustCrypto. Only the loop over the hash is new code.
- Nothing of Cifra is encrypted with this cipher, and the crate has no function that encrypts with it.
- The caller limits the number of passes, because the file names it.
- The crate `legacy` parses the file. It has no `unsafe`, opens no file and prints nothing.

## Consequences

- `md-5` is a new library. MD5 finds a wrong password here. It protects nothing.
- The old file stays as weak as it was. A guess of its password costs at most 4095 hashes, and that password also opens the new store. Remove the old files and their backups when you no longer need them.
- The fuzz target `old_keyring` gives its bytes to the two parsers without the cipher, because no random input passes the MD5.
