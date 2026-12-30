# 0007: Use GPL-3.0-or-later

Status: accepted, 2026-12-30

## Context

The project reads two other providers for behavior: gnome-keyring (GPL-2.0-or-later and LGPL-2.1-or-later) and oo7 (MIT).

## Decision

Use GPL-3.0-or-later. It accepts code of both projects.

## Consequences

- The code is still written new. A copy needs an entry in [THIRD-PARTY.md](../../THIRD-PARTY.md).
- A program that links these crates must accept the GPL. A client that talks over D-Bus links nothing.
