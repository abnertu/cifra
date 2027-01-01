# Control socket

`cifra` opens, locks and asks the daemon through the socket `$XDG_RUNTIME_DIR/cifra/control`. The directory has mode 0700 and the socket has mode 0600. A daemon with `--ephemeral` has no socket.

- The daemon makes the socket itself, after it holds the store. Before that, it connects to the path. When somebody listens there, it exits with 7 and changes nothing. That can also be systemd for `cifra.socket`. The connection then starts `cifra.service`.
- With `--listen-on-stdin`, it takes a listening socket as standard input, from a unit with `StandardInput=socket`. It then [waits](#a-daemon-that-waits) in the place of an exit with 3 or 7.
- Its memory stays out of core dumps, and no other program of the user can read it.

## Connection

1. The daemon closes the connection of another user ID.
2. The client sends one request.
3. The daemon sends one answer and closes the connection.

The daemon serves 16 connections at a time. It closes a connection that sends no whole request within 5 seconds.

`cifra` waits 10 seconds for each step, and 300 seconds for the answer to a request with a password. It then exits with 8. The daemon can still finish the request. [The helper](#the-helper-for-pam) ends earlier.

## Frame

A request and an answer have the same form: a head of 10 bytes and a payload. Each integer is unsigned and little-endian.

| Offset | Size | Field | Request | Answer |
| --- | --- | --- | --- | --- |
| 0 | 4 | Magic | `43 46 43 54`, which is `CFCT` | The same |
| 4 | 1 | Version | 1 | 1 |
| 5 | 1 | Kind | [The request](#requests) | [The code](#codes) |
| 6 | 4 | Length of the payload | [As the kind says](#requests) | 0 to 65,536 |
| 10 | Length | Payload | [As the kind says](#requests) | Text in UTF-8, and never a secret |

A password goes from guarded memory to the socket, and from the socket to guarded memory. No other buffer of the two programs holds it.

## Codes

| Code | Meaning | Exit status of `cifra` |
| --- | --- | --- |
| 0 | Done. The payload of `status` is [the report](#report). | 0, or 6 for a report with attention |
| 1 | The password is wrong. | 5 |
| 2 | A file is refused or missing. The payload names it. | 6 |
| 3 | The data directory holds no store. | 6 |
| 4 | Another request with a password runs. | 1 |
| 5 | A lock arrived after this unlock began. The keyring stays locked. | 1 |
| 6 | The system gave no memory for the password hash. | 1 |
| 7 | The request breaks a rule of this document. | 1 |
| 8 | Another fault. The payload names it. | 1 |
| 9 | The password of the login opens no slot, or the key file changed. | 5 |
| 10 | The keyring is locked, so it takes no new password. | 1 |

## Requests

| Kind | Request | Payload | Sent by |
| --- | --- | --- | --- |
| 1 | `status` | None | `cifra status` |
| 2 | `unlock` | A password of 1 to 1024 bytes | `cifra unlock` |
| 3 | `lock` | None | `cifra lock` |
| 4 | `unlock-login` | The password of the login | `cifra unlock --pam` |
| 5 | `add-password` | The new password of the login | `cifra add-password --pam` |
| 6 | `repair-password` | The length of the old password in 4 bytes, the old password and that of the login | `cifra repair-password` |
| 7 | `hello` | None | [The helper](#the-helper-for-pam), before each password |

- The daemon computes a password hash beside its other work. One request with a password runs at a time.
  - An `unlock-login` waits for its turn. A lock that arrives meanwhile stops it, with the answer 5 and without a hash.
  - The daemon drops an `unlock-login` that waits when its client closes the connection. After 20 seconds, the limit of the helper, it answers 4. In both cases, it wipes the password at once.
  - Each other request with a password answers 4, and its client can ask again.
- **`unlock`** of an open keyring checks the password and changes nothing. The collection in memory can be better than a decayed file.
- **`unlock-login`** trusts the client that this is the password of the login. A program of the same user can lie. The open keyring gives it each secret anyway, but the lie can also [remove the password of the login](#when-no-known-password-opens-the-keyring).
  - An empty directory gets a store with this password. So does one with only the rest of a creation that stopped before its key file.
  - When the password opens a slot, the keyring opens. The daemon then removes each other slot and [repairs the pair](durability.md#the-passwords-of-the-key-file). A fault of this stops no unlock, and `status` shows it.
  - When no slot opens, an open keyring adds the password. A locked one answers 9.
  - It removes no slot when a new password came after its arrival. The next unlock of the screen removes the old ones.
- **`add-password`** adds a slot to an open keyring, and removes none that opened last. Without a store, the answer is 0, because nothing has to follow the login.
- **`repair-password`** opens the keyring with the old password and adds that of the login. The old one still opens the store, so a mistyped password costs nothing.
- A new password writes over no `keys` that is refused, because that file can hold the slot of a newer password. The answer names the fault of `keys` ([A refused key file](#a-refused-key-file)).
- **`lock`** drops the keys and answers 0, also when the keyring was locked. A file that the lock could not save shows in `status`.
- **`status`** answers while a password hash runs.
- **`hello`** answers 0 at once. It needs neither the keyring nor the disk.

## The helper for PAM

[PAM and the user units](pam.md) has the lines that start the helper.

`pam_exec` starts `cifra unlock --pam` in an `auth` line, and `cifra add-password --pam` in a `password` line.

1. It takes the real user and group IDs, because `passwd` starts it with the rights of root. For the real user root, it sends nothing.
2. It turns off core dumps, and starts a limit of 20 seconds for the whole program.
3. It compares `PAM_USER` with the name of the real user in `/etc/passwd`. The first line with the name decides. For another account, such as in `su`, it sends nothing and ends with 0.
4. It reads the password up to the end of its input. It never asks for one.
5. It connects to `$XDG_RUNTIME_DIR/cifra/control`, or to `/run/user/<user ID>/cifra/control` without that variable. The socket must belong to the same user.
6. It sends `hello` until a daemon answers, also across a restart of the daemon. systemd holds the socket while the daemon is down, so a connection alone proves nothing. No password then waits in the queue of the socket.
7. It sends the request, and asks again while the daemon is busy.

- `unlock --pam` prints nothing.
- `add-password --pam` prints one line when the keyring did not take the password. The line says what to do.
- Root can change the password of another user. The line then says that the keyring keeps the old one.
- For a user without a line in `/etc/passwd`, such as one of a directory service, the keyring does not follow the login. `add-password --pam` and `cifra status` say so. `cifra unlock` opens the keyring.
- Another `PAM_TYPE` gives the exit status 2.

## A daemon that waits

An exit would make systemd start the daemon again for each client that waits. So a daemon with `--listen-on-stdin` stays, and `status` has the line `waiting`:

| State | Cause | The daemon goes on |
| --- | --- | --- |
| `name-taken` | Another program owns `org.freedesktop.secrets`. The line has its name on the bus and its process. | When that program leaves the bus |
| `in use` | Another program holds the store, such as `cifra recover`. | Within 1 second after that program ends |

- It reads no file of the store.
- It refuses each request with a password at once, with the answer 2 and before the hash.
- A search, a secret and a change on the bus get the storage error at once. `Unlock` gives a prompt that waits for the keyring.
- The keyring is locked when the daemon goes on.

## When the keyring has another password

`passwd` can run while the keyring is locked, or while the daemon does not run. The next unlock of the screen then gives `last unlock: stale password`.

1. Run `cifra repair-password`.
2. Type the last password that opened the keyring.
3. Type the password of the login two times.

The next unlock of the screen removes the old password from the store.

### When no known password opens the keyring

There are two causes:

- Nobody knows the old password, such as after a reset by root.
- A program of the same user sent `unlock-login` two times to the open keyring, with a password of its own. The first request adds that password, and the second one removes each other one. An unlock of the screen adds the password of the login again only while the keyring is still open.

An older copy of `keys`, such as one from a backup, opens the present store with the password of that time. A password change keeps the master key.

1. Stop the daemon. For the units, run `systemctl --user stop cifra.socket cifra.service`.
2. Copy the whole directory of the store to another place.
3. Put the older `keys` into the directory under both names, `keys` and `keys.copy`.
4. Run `cifra verify` with the password of that time.
5. Start the daemon. For the units, run `systemctl --user start cifra.socket`.
6. When that password is not the present one of the login, run `cifra repair-password`.

The program of the second cause can still read each secret of an open keyring. Remove it first, and change the secrets at their services.

Without such a copy, the secrets stay closed. For an empty store:

1. Move the directory of the store to another place. Do not delete it.
2. Restart the daemon. For the units, run `systemctl --user restart cifra.socket`, which also makes the directory again.
3. Unlock the screen. This makes an empty store.

The old store opens again when its password comes back.

### A refused key file

A `keys` that is refused can be newer than the `keys.copy` that opened. When a new password meets one:

1. Lock and unlock the screen. When the password of the login opens `keys.copy`, this repairs `keys`.
2. If the state stays, stop the daemon and move `keys` out of the store. The moved file keeps its slots.
3. Run `cifra verify --repair` with the last password that opened the keyring.
4. Start the daemon, and run `cifra repair-password`.

## Report

The report is text with one fact in each line, in this order. It holds no label, no attribute and no secret.

```text
daemon: running (version <v>, process <pid>)
store: <directory> | none
unlock: idle | running
prompts: <count> waiting
memory lock: ok | failed
waiting: name-taken (<owner>) | in use (<reason>)
keys: whole (generation <g>, <n> slots) | refused (<reason>) | missing
keys.copy: same | differs | refused (<reason>) | missing
<name>.collection: locked | open | stopped (<reason>) | not served
<name>.collection.prev: whole | above the current file | refused (<reason>)
<name>.collection.snapshot.<generation>: the same states
<name>.collection.refused.<n>: kept by a recovery
last write: none | ok | failed (<kind>) | not durable
history: ok | failed (<kind>)
healed: no | yes
unsaved: no | yes (<kind>)
key file update: ok | failed (<kind>)
login: not followed (<reason>)
last unlock: none | ok | wrong password | stale password | no store | refused (<reason>) | resources | failed
last password change: none | ok | failed (<reason>)
attention: <count>
```

- A collection that is locked or open also shows its generation and the number of its items. So does a whole file of the history.
- `history` tells whether the last change kept the generation before it ([Durability](durability.md#the-history)). It goes back to `ok` with the next change that does.
- `prompts` counts the prompts of the clients that wait for an unlock. It is no fault.
- `waiting` is there only for [a daemon that waits](#a-daemon-that-waits). The lines of the store then follow later.
- `attention` counts the lines that need a person. These are:
  - `waiting`.
  - A failed memory lock.
  - A key file that is refused or missing, and a `keys.copy` that is not `same`.
  - A stopped collection.
  - A file of the history that is refused, or that is above the current file. The current file is then an old one.
  - A last write that is not `none` or `ok`.
  - `history: failed`. The change itself is on the disk.
  - `healed: yes`. The daemon brought back a collection file or a key file that the disk lost.
  - `unsaved: yes`. A lock dropped changes that the disk does not have ([Durability](durability.md#before-the-memory-goes)).
  - `key file update: failed`. An old password can still open the store, or `keys.copy` is not the same. The next unlock of the screen tries again.
  - `last unlock: stale password` or `refused`. The reason names the file, also one in the directory that keeps a new store out.
  - `last password change: failed`. This stays until an unlock of the screen or a repair brings the keyring in step.
- A stopped collection that an older file can bring back names `cifra recover`.
- The line `login` is there only for a user without a line in `/etc/passwd`.
- A data directory without a store has no lines for its files.

Without a daemon, `cifra status` prints `daemon: not running` and the state of each file.
