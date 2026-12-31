# 0012: Answer a client after the change is durable

Status: accepted, 2026-12-31

## Context

The daemon keeps the passwords of a person. A lost change is the worst fault. A client stores a password one time and then forgets it, so its success answer is a promise.

Another program can replace the files while the daemon runs. A disk can also lose a block of a file. The daemon then holds the only good copy in memory.

## Decisions

### The disk before the memory, and the memory before the answer

A change goes to a copy, then to the disk, then to the memory. The answer goes out after the sync of the directory. The owner task does this without a wait, so the changes have one order.

### `not durable` is an error, and the change stays

The last sync can fail after the rename. The new file is then in use, so the memory and the signals must agree with it. A success would claim what the system denied.

### Heal only what the disk lost

A writer with a good state in memory writes over a file that is missing or that decayed. The inode, the size and the ctime tell decay from a change by a program. A decayed block changes none of them.

Each other difference is `changed`, and the daemon writes nothing. A person put that file there, or a copy still runs.

### No answer without a key file

The daemon compares the key file before each write. A collection file without its key file opens for nobody, so its success answer would be a lie. [ADR 0014](0014-write-back-and-history.md) brings a lost key file back first.

### Lock the directory

The lock is `flock` on the directory. A tool can replace a lock file and then give a second writer the lock. The lock of a directory needs no file and no right to write. A comparison of the path with the open directory finds a replaced one.

### A model of the file system

A kill keeps the page cache, so no test with a real process sees a missing sync. The store reaches its directory only through the trait `Vfs`. A test puts a model behind it, which knows what a power loss keeps.

## Consequences

- A change costs one whole file and two syncs, and [ADR 0014](0014-write-back-and-history.md) adds the older file. The daemon answers nothing during them.
- Backup tools that touch the ctime make a later decay look like a change. The daemon then refuses, which loses nothing.
- [Durability](../durability.md) lists the steps, the states and the limits.
