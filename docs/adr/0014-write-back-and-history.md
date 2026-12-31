# 0014: Bring back a lost key file, and keep older files

Status: accepted, 2026-12-31

## Context

The disk can lose both key files while the keyring is open. The daemon then holds the last copy of the key file, and a lock drops it. No password opens the collection after that.

[ADR 0012](0012-write-path-and-answer.md) refuses a change without a key file. It gives no way back to one.

A collection had one copy. A file that decayed while the keyring was locked was lost with each secret in it.

## Decisions

### Write the bytes that opened

The daemon keeps the bytes of the key file from the unlock. It writes them to each name that the disk lost, before a change and before the keys go. They hold no opened key, and the generation stays the same.

### Lost means missing or decayed

A name is lost when it is missing. It is also lost when it held the bytes of the memory, has the stamp from that time, and no longer reads as a key file.

The first condition matters after an unlock from `keys.copy`. A broken `keys` can be newer than the copy, and the copy can open with a removed password. So the daemon never writes over that `keys`.

### Each name alone

A whole file stays, and so does a file with another stamp. A person or a program put it there. The state of one name does not stop the write to the other one. The bytes in memory can be the last key to the collection.

### Keep the generation before a change

Each change first writes the bytes of the current file to `<name>.collection.prev`. The checksum of these bytes was right a moment before.

It is a copy with a sync of its own, and no hard link. A link would give one file two names, so one bad block would take both. It would also change the ctime, which tells decay from a change by a program.

### Keep the last file of 7 days

`.prev` holds one step. A person can find a wrong change days later, after many more changes.

The first change on another UTC day keeps the file before it as a snapshot. A day counts as another one when it differs, and not only when it is later. So a clock that ran ahead once does not stop the snapshots for years.

The names carry the generation and not the date, because only the generation grows with each change.

### Recover to a new generation

`cifra recover` writes the content of an older file as the next generation. A copy of the older file would bring its number and its next item ID back. Two states would then have one number, and a client with an old path could reach another item.

The command works without the daemon and under the lock of the store. It loses no file: the current one stays as a snapshot, or as `.refused.<n>` when it is broken. A broken file gets this name by a link and not by a rename. A rename would leave no current file until the new one is there, and POSIX promises neither name after a power loss.

The command never writes over a snapshot with other content. A whole one can be the only file with that content, and a refused one is evidence. The command cannot know which file is worth more, so a person must move one away.

### A fault of the history stops no change

A person who stores a password needs that change more than an older file. The daemon reports the fault, and the next change tries again.

A heal keeps nothing. The daemon has no checked bytes of the file that the disk lost.

## Consequences

- A change writes two whole files and syncs three times. The first one of a day writes a third file.
- The first change after an unlock reads each older file.
- The directory needs room for 10 files of the size of the collection: 7 snapshots, `.prev`, the current file and a new one.
- `cifra recover` removes no snapshot, so that a wrong choice costs nothing. Its own one stays beside the 7 until the next change that writes one.
- A lost `keys.copy` beside a foreign `keys` gets the bytes of the memory. They can hold a removed password.
- A change still needs a key file that a reader would choose. Otherwise it is refused, as in ADR 0012.
- Nothing helps when both files decay while the keyring is locked.
