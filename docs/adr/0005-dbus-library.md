# 0005: Use zbus for D-Bus

Status: accepted, 2026-12-30

## Context

The daemon serves objects that appear and go at run time. The default collection answers at two paths.

## Options

- **zbus.** It is written in Rust, and oo7 uses it for the same API.
- **The `dbus` crate.** It adds libdbus, a C library, to a daemon that reads the input of other programs.

## Decision

Use zbus with tokio. An experiment with zbus 6.11.1 served one collection at both paths. `secret-tool` stored, read and removed an item. Four clients created 500 items in 0.2 seconds.

## Consequences

- zbus runs each call as a task of its own. [ADR 0006](0006-one-owner-task.md) gives the order of the changes.
