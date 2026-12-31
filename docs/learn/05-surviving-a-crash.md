# Writing a file that survives a crash

[Chapter 4](04-sealed-records.md) ended with a file that shows each change to its bytes. A reader can refuse such a file, but cannot bring its content back. This chapter shows how a program replaces a file without a moment in which a crash destroys it.

## What the system promises

A program that saves a file in the simple way opens it, cuts it to nothing and writes the new bytes. A crash after the cut leaves an empty file. The old content is gone, and the new content was never there.

Three calls do better. Each one promises less than its name suggests.

| Call | After it returns | What it does not promise |
| --- | --- | --- |
| `write` | Each program sees the new bytes. | The bytes can be in memory only. A power loss takes them. |
| `fsync` | The bytes of this file are on the disk. | The name of a new file can still be missing. |
| `rename` | The name stands for the new file, in one step. | The disk can still hold the old name. |

Two kinds of crash matter. When only the program dies, the system keeps each byte that `write` took. When the power fails, only synced bytes and names are sure.

## The recipe

1. Write each byte to a new file beside the old one.
2. Sync the new file.
3. Rename it over the old one.
4. Sync the directory.
5. Tell the client that the change is done.

A reader sees the old file or the new one at each moment, and never a mixture.

**Step 2 comes before step 3.** Without it, the disk can have the new name before the new bytes. After a power loss, the name then stands for an empty file.

**Step 4 comes before step 5.** A directory is a list of names, and it has blocks of its own. The sync of a file does not cover them. Without step 4, a power loss can bring the old file back after the client heard "done". A client that deleted its own copy then has nothing.

## A failed sync is final

A program that gets an error from `fsync` wants to try again. This is wrong. Linux can mark the bytes as clean after the error, although the disk never got them. The second `fsync` then has nothing to do and succeeds.

So Cifra drops the new file after a failed sync, and the client gets an error. The old file is still in its place.

## Copies: what a second name does not give

The recipe keeps one good file through a crash. It does not help when a block of the disk decays later, or when a person deletes the wrong item. For both, an older file must be there.

A **hard link** is a second name for one file. It costs nothing and looks like a copy. But both names stand for the same blocks. One bad block takes both.

Cifra therefore writes the old bytes a second time, to `login.collection.prev`, and syncs them. It does this before each change. The last file of each day becomes a snapshot in the same way.

A link is right for another purpose. A broken file gets the second name `login.collection.refused.1` before a recovery replaces it. Nobody needs a second copy of broken bytes. The link only keeps them when the first name goes to the new file.

## How to test a power loss

Nobody can switch the power off some thousand times in each build. The tests of Cifra use a model of the disk:

- The model stops a change before each call.
- It then builds each state that a power loss can leave. Each name has its old or its new entry. A file without a sync is empty, cut or changed.
- A reader opens the store in each state. It must find the old keyring or the new one, and the older files must be whole.

The model holds only what the documents of the system promise. A real disk is often kinder, so a test on it finds less.

A model can be wrong about the real calls. Two other tests cover that. One traces the calls of the real daemon, and one kills the daemon while it writes.

[Durability](../durability.md) has each rule, and the limits of the claim.

## Exercises

Run `just lab` first. The daemon of the lab keeps its items in memory only. So these commands end it, make a store and define four short commands for the exercises:

- `start` runs a daemon with the store, and unlocks it. A command before the daemon, such as `strace`, can go after `start`.
- `stop` kills the daemon without a warning.
- `put` stores an item with a number, and `get` prints the secret of one.

```bash
export XDG_DATA_HOME="$HOME/crash" store="$HOME/crash/cifra"
owner() {
  busctl --user call org.freedesktop.DBus / org.freedesktop.DBus \
    GetConnectionUnixProcessID s org.freedesktop.secrets 2> /dev/null | cut --delimiter=" " --fields=2
}
stop() {
  kill -KILL "$(owner)"
  while [ "$(owner)" ]; do sleep 0.1; done
}
start() {
  ("$@" cifrad > "$HOME/cifrad.log" 2>&1 &)
  until cifra status > "$HOME/status" 2>&1; do sleep 0.1; done
  printf 'synthetic\n' | cifra unlock
}
put() { printf 'secret %s' "$1" | secret-tool store --label="item $1" number "$1"; }
get() { secret-tool lookup number "$1"; }

stop
printf 'synthetic\n' | cifra init --kdf-memory 64
```

```text
created .../crash/cifra: keys (1 slot, Argon2id 64 MiB, 3 passes), login.collection
```

### 1. Which calls make a change durable?

`strace` prints the calls of the daemon for one change. Find each step of the recipe. Which step comes one time for two files, and why is that enough?

The first argument of `write` and `fsync` is the number that `openat` gave to the file. The first argument of `renameat` is that of the directory.

The daemon hides its memory from the other programs of the user. So `strace` sees a file name only when both run in a user namespace of their own, which `unshare` makes.

```bash
start unshare --user --map-current-user --keep-caps strace --follow-forks --output="$HOME/trace" --trace=openat,write,fsync,renameat
put 1
stop
sed --quiet '/O_CREAT/,$p' "$HOME/trace" | grep --extended-regexp 'O_CREAT|CFC|fsync|renameat' | sed --regexp-extended 's/^[0-9]+ +//; s/O_WRONLY[A-Z_|]*/.../; s/"[^"]*"\.\.\./.../; s/ +=/ =/'
```

```text
unlocked the keyring
openat(..., ".login.collection.history.new", ..., 0600) = ...
write(..., ..., ...) = ...
fsync(...) = 0
renameat(..., ".login.collection.history.new", ..., "login.collection.prev") = 0
openat(..., ".login.collection.new", ..., 0600) = ...
write(..., ..., ...) = ...
fsync(...) = 0
renameat(..., ".login.collection.new", ..., "login.collection") = 0
fsync(...) = 0
```

### 2. What does a kill in the middle leave?

The loop stores items until the daemon dies. `done` counts the ones that got an answer. Which items must be there after the kill? Can there be one more?

```bash
start
(sleep 1; stop) &
number=1
while put $((number + 1)) 2> "$HOME/error"; do number=$((number + 1)); done
wait
printf 'synthetic\n' | cifra verify | sed 's/ (.*//'
start
for item in $(seq "$number"); do [ "$(get "$item")" = "secret $item" ] || echo "item $item is lost"; done
stop
```

```text
unlocked the keyring
keys: ok
keys.copy: same
login.collection: ok
login.collection.prev: ok
unlocked the keyring
```

### 3. How does a broken file come back?

The commands change one byte of the current file, as a bad block does. What does the restored keyring not have? Where is the broken file now?

```bash
start
put new
stop
python docs/learn/examples/change_byte.py "$store/login.collection"
cifra status | grep "^login.collection:"
printf 'synthetic\n' | cifra recover login.collection.prev
start
get new || echo "no item new"
get 1; echo
stop
```

```text
unlocked the keyring
changed byte ..., in the secret of item 1
login.collection: refused (checksum)
recovered login.collection.prev
login.collection: ok (generation ..., ... items)
the file before it: login.collection.refused.1
unlocked the keyring
no item new
secret 1
```

### 4. What does the memory of the daemon save?

Both key files go while the keyring is open. Without them, no password opens the store. What must happen before the daemon drops the key?

```bash
start
rm "$store/keys" "$store/keys.copy"
cifra lock
ls "$store"/keys*
cifra status | grep "^healed"
printf 'synthetic\n' | cifra unlock
stop
```

```text
unlocked the keyring
locked the keyring
.../crash/cifra/keys
.../crash/cifra/keys.copy
healed: yes
unlocked the keyring
```

### 5. Is a removed item gone?

The commands remove an item, and then bring it back. What does this mean for a secret that you remove because it leaked?

```bash
start
secret-tool clear number 1
get 1 || echo "no item 1"
stop
printf 'synthetic\n' | cifra recover login.collection.prev
start
get 1; echo
stop
```

```text
unlocked the keyring
no item 1
recovered login.collection.prev
login.collection: ok (generation ..., ... items)
the file before it: login.collection.snapshot...
unlocked the keyring
secret 1
```

Run `exit` to end the lab.

Compare your answers with [the answers](answers/05-surviving-a-crash.md).
