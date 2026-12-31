# 0013: Keep no key and no opened text in a locked collection

Status: accepted, 2026-12-31. [ADR 0017](0017-a-prompt-waits.md) changes what a stopped collection answers to `ReadAlias` and `Unlock`.

## Context

A client can search a locked collection and gets the paths of the items. The file shows the item IDs, the times and a salted hash of each attribute. The labels and the attributes are sealed.

The libraries read more than the draft promises. `secretstorage` reads the label of each found item, and does not handle `IsLocked` there. When an item has no `Attributes`, `secret-tool search` reads an iterator that nothing set.

## Decisions

### Locked means no key and no opened text

A lock drops the keys and the sealed parts. The daemon keeps only what the file shows without a password. A lock and a new start give the same state. Before the drop, the daemon brings back a file that the disk lost ([Durability](../durability.md#before-the-memory-goes)). A fault of that write stops no lock, because a person who locks expects the keys to be gone.

### An empty label and no attributes

A locked item answers an empty label and no attributes. An error there breaks both libraries. A secret and each change answer `IsLocked`.

### One search

Each search compares the hashes, also in an open collection. It opens nothing, and one code path serves both states.

### A stopped collection is an error

A collection whose file is refused answers a storage error for each call. An empty answer would make a browser create a new key. [Durability](../durability.md#why-a-stopped-collection-answers-an-error) names the sources.

## Consequences

- A client can keep the empty label of a locked item. An unlock sends `ItemChanged` for each item, so that libsecret reads it again ([ADR 0018](0018-a-signal-for-each-item.md)).
- Nothing authenticates the view of a locked collection. The unlock checks it.
- A file that decays while the keyring is locked cannot be healed, because the memory holds no copy.
