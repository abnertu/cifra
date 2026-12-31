# 0018: Send a signal for each item after an unlock

Status: accepted, 2027-01-01

## Context

A locked item answers an empty label ([ADR 0013](0013-locked-collection.md)). libsecret reads the label once and keeps it. After an unlock, Seahorse 47.0.1 still showed each item without its label.

libsecret 0.21.8.2 reads an item again only at `ItemChanged` with the path of that item (`secret-collection.c`). At a signal of the collection, or at a new list of the items, it keeps the items that it has. So no single signal does it.

## Decisions

- An unlock sends `ItemChanged` for each item of a collection that was locked or stopped. A lock and a wrong password send none.
- A collection that comes back after a repair sends `CollectionCreated` and then `CollectionChanged`. At `CollectionDeleted`, libsecret keeps the collection, and only a change makes it read the state again. Without that signal, Seahorse showed the open keyring as locked.
- A client that waits at a prompt gets its answer before these signals.
- A task of its own sends these signals. A later change, and the end of a later prompt, go past them. So `ItemChanged` can come for an item that is already deleted or locked again. A client reads the item at the signal, so this does no harm.
- The signals go out in groups of 16, with a pause of 5 milliseconds after each group.

libsecret answers each signal with a call. The bus limits the calls of a client that wait for an answer: 128 without a setting, and 50,000 in the usual `session.conf` of dbus-daemon. Without the pause, 1000 items and three clients went above 128, and each client kept about 350 empty labels.

## Consequences

Measured with a release build and 1000 items, on a bus with the limit of 128:

| libsecret clients | Last signal after the unlock | All labels in each client | Longest answer for another client |
| --- | --- | --- | --- |
| 0 | 382 ms | | 5 ms |
| 1 | 382 ms | 396 ms | 4 ms |
| 5 | 380 ms | 398 ms | 5 ms |

- Seahorse and other programs with libsecret show the labels without a new start.
