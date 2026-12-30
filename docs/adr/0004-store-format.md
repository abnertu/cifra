# 0004: Write a store format of our own

Status: accepted, 2026-12-30

## Context

The daemon needs a key derivation with a memory cost, an authenticated encryption and a cheap password change.

## Options

- **A format of our own.** It holds what the daemon needs. Only our tools read it.
- **The format of gnome-keyring or of libsecret.** Another provider can open the file. A password change then encrypts each item again.

## Decision

Write a format of our own. Describe its bytes in a document, and write a second reader in Python from that document alone.

## Consequences

- The export through the Secret Service API replaces file compatibility. It must work before a real secret enters.
- The daemon refuses an unknown version and never writes such a file.
