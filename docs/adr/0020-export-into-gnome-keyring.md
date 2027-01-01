# 0020: Export into a running gnome-keyring and delete nothing

Status: accepted, 2027-01-01

## Context

A person must be able to take the passwords out of Cifra and move to another keyring. A password that a program stored in Cifra is in no other place. The export must also work when the daemon of Cifra is broken.

The Secret Service API has no members for a move. This first export has one target, gnome-keyring, because the import reads its files and the checks can compare both. Another target needs its own rules for the points below.

Three facts of gnome-keyring 50.0 and 51.1 shape the rule:

- `CreateItem` writes two times. A stop between them leaves an item without a secret.
- `CreateItem` with `replace` overwrites an item that has the given attributes and more of them.
- A search sorts by the whole second of the last change, with the newest item first. No call sets a time.

## Options

- **Write the old file.** This needs the cipher of the old file for writing, and a second writer of a format that Cifra does not own.
- **Write over D-Bus.** gnome-keyring writes its own file. This is slower, and the times of the items are new.
- **Delete what Cifra does not have.** The target then equals the store. A secret that a program stored only in gnome-keyring would be lost.

## Decisions

`cifra export --to-service` reads the files of the store without a lock, and writes over D-Bus in an encrypted session. Before the first write, it needs each of these:

- One program owns `org.freedesktop.secrets` and `org.gnome.keyring`. Cifra does not own the second name, so an export never compares the store with itself.
- The alias `default` names the collection `login`, which the import read.
- That collection is open.

Each call goes to the unique name of that program, so a provider that takes the name later gets no secret.

Two items belong together when their attributes are equal. The comparison ignores `gkr:compat:…`. It also ignores the schema `org.freedesktop.Secret.Generic` when the item of Cifra has no schema, because gnome-keyring adds it.

For each set of equal attributes, the first row that fits decides:

| In the target | Act | Count |
| --- | --- | --- |
| An item with the same secret | The label goes over when that of Cifra is newer. | `same` |
| An item without a secret | `SetSecret`, then the label | `updated` |
| One item left on each side, that of Cifra newer | `SetSecret`, then the label | `updated` |
| One item left on each side, that of the target newer or as old | None | `newer in the target` |
| Each other item of Cifra | `CreateItem` without `replace` | `added` |
| Each other item of the target | None | `only in the target` |

- The export never calls `Delete`, and never sends `replace` as true.
- The secret goes before the label. Each change makes the item new, so a label first would make an old secret look newer than that of Cifra.
- It writes in ascending order of the last change in Cifra. Between two items that share an attribute, it waits for the next second.
- At the end, it reads the target again. A difference from what it wrote is an error.
- It prints the D-Bus name of an error, and not its text, because the text can hold a label.

## Consequences

- A stopped export can run again. It finds the items that are there.
- A stop between the secret and the label leaves the old label. The next run cannot tell it from a label that is newer in the target.
- With two items of one set in Cifra and one item in the target that is newer than the older of them, the export adds both. Its counts show `added` and `only in the target`, and not `newer in the target`. Each secret is then in the target, and a search gives the newest item of Cifra first.
- An item that was deleted in Cifra comes back. The count `only in the target` shows it.
- The times and the content type do not come back.
- Most items share a schema, so the export takes about one second for each item that it writes.
- The program `cifra` now links the D-Bus library. That library does not overwrite its buffers ([Threat model](../threat-model.md)).
