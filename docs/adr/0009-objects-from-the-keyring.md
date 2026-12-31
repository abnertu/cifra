# 0009: Answer for each object path from the keyring

Status: accepted, 2026-12-31

## Context

zbus answers a call for a path without a registered object with an error of its own. The API names `NoSuchObject` for that case.

zbus holds the lock of its object tree while it reads a property. The getter waits for the owner task. An owner task that registers an object waits for the same lock, and the daemon stops.

## Options

- **One registered object for each item.** `busctl tree` then lists each item. A second task must keep the tree equal to the keyring.
- **One object for each interface.** It answers for each path below its parent and asks the keyring whether the object exists.

## Decision

Register one object for each interface, as a fallback for the paths below its parent. The tree never changes after the start, and the keyring is the only record of the objects.

Decode and encode each secret in the task of its request, and not in the owner task. A fault in the session algorithms then ends one request and not the daemon.

## Consequences

- `busctl tree` shows only the parents. The properties `Collections` and `Items` list the objects.
- The introspection of a path below `collection` names the interfaces of a collection and of an item. The calls of the wrong one answer `NoSuchObject`.
- The owner task sends its changes to a second task, which emits the signals. The owner never waits for the bus.
- The wrapper that catches a panic implements the trait `Interface` of zbus, which can change in a minor release.
