# Durability

This document says how the daemon writes a change, and what a crash can leave. [The store format](format.md) defines the bytes. [ADR 0012](adr/0012-write-path-and-answer.md) gives the reasons.

## Words

- **Current file**: `<name>.collection`.
- **Change**: one call that alters a collection. It adds an item, replaces a part, removes an item or sets the label.
- **Acknowledge**: send the success answer of a change to its client.
- **Stamp**: the inode, the size and the ctime of a file. A decayed block changes none of them. A program that writes, cuts, renames or replaces the file changes one or more.
- **Stopped**: the daemon does not serve a collection, because a file has a fault.

## The write of one change

One task owns the keyring. It does these steps for one change, and no other call runs between them:

1. Compare the path of the data directory with the open directory. Refuse with `changed` when they differ.
2. Build the changed collection as a copy, and encode it. Read the bytes with the reader of the format.
3. Read [the files on the disk](#the-files-on-the-disk), and compare them with the state in memory.
4. Write the bytes of the current file to `<file>.prev`, and on a new day to a snapshot ([The history](#the-history)).
5. Create `.<file>.new`, write each byte and sync the file.
6. Rename it over the current file.
7. Sync the directory.
8. Put the copy in the place of the collection in memory. Send the signals. Acknowledge the change.

Each new file first gets a temporary name, its bytes and a sync. The rename to its own name comes last. A write first removes a temporary file that a crash left.

The client gets its answer after step 7. An acknowledged change is on the disk and in its directory.

### The files on the disk

Before a write, the daemon reads both key files and the current file again.

It writes the key file from its memory to each of `keys` and `keys.copy` that the disk lost. This is a heal too. A name is lost in two cases:

- It is missing.
- It held the bytes that opened, it has the stamp from that time, and it does not read as a key file any more.

The daemon looks at each name alone. It never writes over a whole key file, or over a file with another stamp. It also leaves a `keys` that was broken at the unlock, because that file can be newer than the copy in use.

After that, the key file that a reader would choose must have the bytes of the one that opened. Otherwise the change is refused with `changed`. Nobody could open the new file after a restart. When the daemon can put back no key file, the change gets the error of that write.

The current file decides between four ways:

| The current file | What the daemon does |
| --- | --- |
| It has the checksum of the last read or write. | It writes. |
| Its name is missing. | It writes. This is a **heal**. |
| It has the stamp of the last read or write. Its read fails with `EIO`, or a check of the format refuses its bytes. | It writes. This is a heal. |
| It does not open or read for another reason, such as `EACCES`, `EMFILE`, or `EIO` with another stamp. | It fails this change alone. |
| Each other case | It refuses with `changed`. |

- A heal loses nothing. The memory holds the state that each client got an answer for. `cifra status` shows `healed` until the daemon ends, because the disk lost a file or a block.
- `changed` protects what a person put there, such as a restored file or a file of a later version. A broken file with another stamp can be a copy that still runs.
- After `changed`, the daemon refuses each later change. A lock and an unlock, or a restart, read the file again. Each read still comes from the memory.

### Before the memory goes

A lock drops the memory, and the memory can hold the only good state. So the daemon compares the key files and the collection file with the memory before each lock. It does the same before it ends by `SIGTERM`, by `SIGINT` or with its bus.

- The files are those of the last read or write: the daemon writes nothing.
- [The rules above](#the-files-on-the-disk) give a heal: the daemon writes the state of the memory, and then locks. A heal of the collection also raises its generation.
- Each other case, and a write that fails: the daemon locks all the same. A file that a program put there stays.

In the last case, changes can be lost, or no password opens the collection any more. The daemon prints one line to its log. `cifra status` shows `unsaved: yes` with the kind of the fault until the daemon ends.

`SIGKILL` and a power loss skip this step. A file that was lost before them stays lost.

On a disk that hangs, a stop waits for the disk too, because one thread does all the work. Only `SIGKILL` ends the daemon then. The files stay whole, as after each kill.

### The history

`<name>.collection.prev` holds the generation that the last change replaced.

- It is a copy and no link, so one bad block does not take both files.
- Its rename needs no sync of the directory of its own. After a power loss, each of the two names has a whole file in each order of the renames.
- After a crash between the steps 4 and 6, both files have the same generation.
- A heal keeps the old `.prev`, because the lost file has no checked bytes.
- A failure in step 4 removes the temporary file and does not fail the change. `cifra status` shows `history: failed` with the kind until a change keeps its older file.
- An unlock does not read it. So a broken older file stops no unlock. `cifra status` and `cifra verify` name it.

`<name>.collection.snapshot.<generation>` is the last file of a day, also a copy.

- The first change on another UTC day writes it, before `.prev`. The day of a file is in its header, at the last change.
- 7 whole snapshots stay, those with the highest generations. A change that wrote one removes the others, after the sync of the directory. `cifra recover` removes none, so more than 7 can stay until then.
- A refused snapshot does not count. Cifra never removes it and never writes over it. `cifra status` and `cifra verify` report it.
- When something else has the name of a new snapshot, the change goes on without the snapshot. `cifra status` then shows `history: failed`.
- A snapshot can fail, or a crash can come between it and the change. The first change after an unlock or after a fault then makes it from `.prev`, and syncs the directory before it replaces `.prev`.
- On a full disk, the change removes a copy that it wrote and tries again: first the snapshot, then `.prev`. The history never takes the room of a change.
- When the write of `.prev` failed, that snapshot is the only copy of the file before the change. It then becomes `.prev` and is not removed. The generation that `.prev` had is lost, unless a snapshot has it.
- After a failed snapshot, two generations can each have only one file. When the room holds one of them, that of the old `.prev` stays, and the file before the change is lost.

A person can put an old `<name>.collection` back while the daemon is down. Then these rules hold:

- The first change after an unlock reads each older file and checks its MAC. The new generation goes above all of them, so two files with different content never share a generation. The next item ID goes above theirs too, so no new item gets the ID of another one. A file with a wrong MAC does not count.
- `.prev` can be the only file with the newest content. So the first change makes a snapshot of a `.prev` above the current file, and syncs the directory before it replaces `.prev`. The change that wrote a snapshot does not remove it.
- When something else has the name of that snapshot, `.prev` stays, and `cifra status` shows `history: failed` until a person moves the other file away.

An older file still holds an item that a change removed. The last snapshot goes after changes on 7 more days.

### Bring an older file back

`cifra recover` lists the current file and its history. `cifra recover <file>` makes the content of `.prev` or of a snapshot the newest generation. The daemon must not run.

1. Take the lock, and open each part of the older file with the password. A refused file does not come back.
2. Give the current file a second name, and sync the directory. A whole file gets the name of its snapshot, as a copy. A broken one gets the link `<file>.refused.<n>` with the lowest free number, unless one of these names has its bytes already.
3. Write the new file as [each change](#the-write-of-one-change) does.

- To undo a recovery, recover the snapshot from step 2. `.prev` stays as it was.
- A crash in each step leaves the current file or the new one in its place. The same command works again.
- A failed step before the new file ends the command. The older files are then as before.
- The new generation and the next item ID go above those of each file of the collection. For a broken file, the header counts also when the checksum fails. A client can still hold the path of an item that only this file had.
- A file of the history counts only when its MAC holds. A broken file has no such proof. Its numbers count when they leave room for 2^32 more, so that one bad header never stops the changes.
- The command warns about a broken file that does not count, and about a missing current file. Their item IDs can come again.
- The command stops when the snapshot of a whole current file would go over another file, whole or refused. It also stops when `<file>` is a directory. It names what is in the way, and changes nothing. Move that file to another place, and try again.
- A fault after the new file is in its place gives the exit status 1 and a message. `cifra recover` shows the state.
- A current file of a later version stays, and the command refuses.
- Cifra never removes a `.refused.<n>`. `status` and `verify` name it as `kept by a recovery` and do not check it.

### The passwords of the key file

The daemon keeps the key file in step with the login password. One rule comes first: **a slot goes only after another password opened the store.**

- A new password gets a slot of its own. No slot goes, unless the file has 8. Then the oldest one goes, but never the one that opened last.
- A login password that opens a slot of a locked keyring is the one to keep. The daemon removes each other slot.
- An open keyring that does not know the login password adds it. The next unlock from the disk removes the others.
- After a write, the memory holds the new key file too. A later write-back then brings no removed slot back.
- After a failed write, the password that opened last still opens the store, and the memory has the slots that a reader would find.
- An unlock removes only slots that were there when its request arrived. So it never removes a new password that came while it waited.

A login password that opens a slot also repairs the pair, because it opened the bytes in use. The daemon writes over a name that is missing, broken or an older `keys.copy`. It writes neither file in these states:

- `keys.copy` is whole and not older, or has another store ID.
- `keys.copy` or `keys` is of a later version, or the system cannot read it.
- A reader would choose another file than the one in memory.

A password from a terminal repairs nothing. It can be an old one that opens an old `keys.copy` beside a broken newer `keys`. For the same reason, a new password never goes over a refused `keys`. The daemon first brings back a `keys` that decayed since the unlock.

### The write of an import

[`cifra import`](reference/cli.md) makes a store with many items. No program may find a part of them, so the store gets its name last:

1. Refuse when the directory `cifra` has a file. Take the lock of an empty one, so that no daemon runs on it.
2. Make the directory `cifra.import` beside it, and take its lock. Remove the files of a store that a stopped import left there. Refuse when it has another file.
3. Write `login.collection`, `keys` and `keys.copy` there. Each file gets its bytes and a sync before its name, and the directory gets a sync after each name.
4. Rename `cifra.import` to `cifra`. The system replaces nothing but an empty directory.
5. Sync the directory above.

A crash before step 4 leaves no store in `cifra`, and the next import starts again. A crash after it leaves the whole store. `cifra import --verify` then compares it with the old file. When no import runs again, `cifra.import` stays. It can hold each item in sealed form, so remove it by hand.

### When a step fails

- **A failure before the rename is complete** leaves the old state in memory and on the disk. The client gets an error, and no signal goes out.
- **A failure of the last sync** is the error `not durable`. The new file is in place, so the memory takes the new state and the signals go out. The client gets the error, because a power loss can bring the old file back.
- The next change starts with a new file. The daemon never syncs a file again after a failed sync. A second sync can succeed after the system dropped the data.
- A full disk refuses each change, also a removal, because each change writes a whole file.

## Why each crash point is safe

The current name always points to a file that was synced before it got that name. So a crash leaves a whole file, with the old state or the new one.

Each change of the slots writes `keys` and then `keys.copy`. It syncs the directory after each rename. So it never leaves a `keys.copy` that is newer than `keys`.

A crash between the two leaves an older `keys.copy`, which opens only with the old password. When `keys` is also lost before the next unlock of the screen, the new password opens nothing. The old one still does, and `cifra repair-password` then adds the new one. If nobody knows the old password, the store stays closed.

## How the tests prove it

- **A model of the file system** stops each write before each call, and builds each state that a power loss can leave. A name keeps its old or its new entry on its own. A file without a sync is empty, cut or changed.
- **The same model** fails each call one time or from then on, and gives short counts.
- **A test of the service** fails the sync, and compares what the client hears.
- **The kill loop** ends the real daemon in its writes, and compares the keyring with a list of the acknowledged changes.
- **A trace of the system calls** shows that the real code syncs in this order.
- **An import** also runs on the model, with a stop before each call. Each state has no store or the whole one, and the next import works.

## Limits of the claim

The model takes three facts about the file system for granted:

1. A rename is atomic.
2. A file that was synced keeps its bytes after a power loss.
3. A sync of the directory makes each of its entries durable.

The check `power-cut` runs the daemon on ext4, btrfs and XFS in a virtual machine, and keeps each write of the disk in its order. It then stops the disk at each flush and reads the store. Each acknowledged change is there. The check cuts no power of a real disk, and a disk that lies about a flush breaks the claim. FAT, NFS and CIFS are not supported.

- **One directory.** The current file and its history are on one disk. When the disk fails as a whole, only a backup of the directory helps.
- **A short window.** A file that another program puts there between the steps 3 and 6 is written over. Only a program that ignores the lock can do this.
- **The lock.** One program holds the data directory with `flock` on the directory itself. The daemon holds it from its start to its end. `cifra init`, `change-password`, `recover` and `verify --repair` then answer `in use`.
- **Mixed versions.** A `cifra` from before this lock used the file `lock`, and does not see the daemon. Use both programs of one build.

## The states at the start

| The directory holds | The collection `login` |
| --- | --- |
| Nothing | Locked and empty. `cifra unlock` answers `no store`, and an unlock of the screen makes a store. |
| A usable key file and a whole `login.collection` | Locked |
| A usable key file, and `login.collection` refused or missing | Stopped |
| `login.collection`, a file of its history or a `.refused.<n>`, and no usable key file | Stopped |

- An unlock looks at the directory again. It opens a stopped collection whose good file came back.
- A collection whose MAC fails at the unlock is stopped too.
- The start and `cifra unlock` write nothing. The daemon makes only the empty directory.
- An unlock of the screen makes a store only in an empty directory. A `login.collection` alone counts as nothing when it is a first generation without an item, because it is the rest of a creation.

## Why a stopped collection answers an error

A client must never take a fault for an empty keyring. Chromium makes a new key after two empty searches, and its old data is then lost.

So a stopped `login` is not in `Collections`. A search, a secret and a change answer `org.freedesktop.DBus.Error.IOError` with `stopped: run cifra status`.

An error is not safe for each call. Chromium 159 takes an error of `ReadAlias` as the end of its key, and removes its cookies. So `ReadAlias` of `default`, `Label`, `Locked` and `Unlock` answer as for a locked collection. The client then waits at a prompt until the collection opens ([ADR 0017](adr/0017-a-prompt-waits.md)).

The sources of the clients show the effect:

- Chromium waits at the prompt, and makes no key (`freedesktop_secret_key_provider.cc`).
- libsecret gives the error to its caller. It creates a collection only after `NoSuchObject` and two similar errors (`secret-methods.c`).
- Git prints `lookup failed` and asks the user (`git-credential-libsecret.c`).
