# Control socket

`cifra` opens, locks and asks the daemon through the socket `$XDG_RUNTIME_DIR/cifra/control`. The directory has mode 0700 and the socket has mode 0600. A daemon with `--ephemeral` has no socket.

## Connection

1. The daemon closes the connection of another user ID.
2. The client sends one request.
3. The daemon sends one answer and closes the connection.

The daemon serves 16 connections at a time. It closes a connection that sends no whole request within 5 seconds.

`cifra` waits 10 seconds for each step, and 300 seconds for the answer to `unlock`. It then exits with 1. The daemon can still finish the request.

## Frame

A request and an answer have the same form: a head of 10 bytes and a payload. Each integer is unsigned and little-endian.

| Offset | Size | Field | Request | Answer |
| --- | --- | --- | --- | --- |
| 0 | 4 | Magic | `43 46 43 54`, which is `CFCT` | The same |
| 4 | 1 | Version | 1 | 1 |
| 5 | 1 | Kind | 1 `status`, 2 `unlock`, 3 `lock` | [The code](#codes) |
| 6 | 4 | Length of the payload | 1 to 1024 for `unlock`, otherwise 0 | 0 to 65,536 |
| 10 | Length | Payload | The password for `unlock` | Text in UTF-8, and never a secret |

The password goes from guarded memory to the socket, and from the socket to guarded memory. No other buffer of the two programs holds it.

## Codes

| Code | Meaning | Exit status of `cifra` |
| --- | --- | --- |
| 0 | Done. The payload of `status` is [the report](#report). | 0, or 6 for a report with attention |
| 1 | The password is wrong. | 5 |
| 2 | A file is refused or missing. The payload names it. | 6 |
| 3 | The data directory holds no store. | 6 |
| 4 | Another unlock runs. | 1 |
| 5 | A lock arrived after this unlock began. The keyring stays locked. | 1 |
| 6 | The system gave no memory for the password hash. | 1 |
| 7 | The request breaks a rule of this document. | 1 |
| 8 | Another fault. The payload names it. | 1 |

## Requests

- **`unlock`** computes the password hash beside the other work of the daemon. One unlock runs at a time.
- An unlock of an open keyring checks the password and changes nothing. The collection in memory can be better than a decayed file.
- **`lock`** drops the keys and answers 0, also when the keyring was locked. A file that the lock could not save shows in `status`.
- **`status`** answers while a password hash runs.

## Report

The report is text with one fact in each line, in this order. It holds no label, no attribute and no secret.

```text
daemon: running (version <v>, process <pid>)
store: <directory> | none
unlock: idle | running
memory lock: ok | failed
keys: whole (generation <g>, <n> slots) | refused (<reason>) | missing
keys.copy: same | differs | refused (<reason>) | missing
<name>.collection: locked | open | stopped (<reason>) | not served
<name>.collection.prev: whole | above the current file | refused (<reason>)
<name>.collection.snapshot.<generation>: the same states
last write: none | ok | failed (<kind>) | not durable
history: ok | failed (<kind>)
healed: no | yes
unsaved: no | yes (<kind>)
last unlock: none | ok | wrong password | refused | resources | failed
attention: <count>
```

- A collection that is locked or open also shows its generation and the number of its items. So does a whole file of the history.
- `history` tells whether the last change kept the generation before it ([Durability](durability.md#the-history)). It goes back to `ok` with the next change that does.
- `attention` counts the lines that need a person. These are:
  - A failed memory lock.
  - A key file that is refused or missing, and a `keys.copy` that is not `same`.
  - A stopped collection.
  - A file of the history that is refused, or that is above the current file. The current file is then an old one.
  - A last write that is not `none` or `ok`.
  - `history: failed`. The change itself is on the disk.
  - `healed: yes`. The daemon brought back a collection file or a key file that the disk lost.
  - `unsaved: yes`. A lock dropped changes that the disk does not have ([Durability](durability.md#before-the-memory-goes)).
- A stopped collection that an older file can bring back names `cifra recover`.
- A data directory without a store has no lines for its files.

Without a daemon, `cifra status` prints `daemon: not running` and the state of each file.
