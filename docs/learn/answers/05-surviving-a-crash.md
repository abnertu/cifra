# Answers: Writing a file that survives a crash

The questions are in [chapter 5](../05-surviving-a-crash.md#exercises).

## 1. Which calls make a change durable?

The daemon does the recipe two times: first for the old bytes as `login.collection.prev`, then for the new file. Each file gets its own `write`, `fsync` and `renameat`.

The sync of the directory comes one time, at the end. One sync covers each name in the directory. A power loss before it can keep the old or the new entry of both names. All four combinations are whole files, so no sync is necessary between the two renames.

## 2. What does a kill in the middle leave?

Each item with an answer must be there, because the answer comes after the sync of the directory.

There can be one more. The daemon can die after the rename and before the answer. The client then sees an error for an item that is in the file. An error of a store therefore means "not sure", and a client must look again.

This kill proves less than a power loss, because the system keeps the bytes that `write` took. Exercise 1 shows the syncs, and the model of the tests removes them.

## 3. How does a broken file come back?

The restored keyring does not have the item `new`, because `login.collection.prev` is the file before the last change. Each change before that one is there.

The broken file has the name `login.collection.refused.1`. Cifra never removes it. Its header can also hold the highest item ID, and the restored file uses no ID below that one again.

## 4. What does the memory of the daemon save?

The daemon must write both key files back before it drops the key. It keeps the sealed bytes of the key file that opened, so it needs no password for this. `healed: yes` tells that the disk lost a file. Look at the disk after such a line.

After a lock without the write, the collection would still be whole, and nobody could open it.

## 5. Is a removed item gone?

No. The item is in the older files until changes on 7 more days push the last snapshot out. A backup keeps it longer. The password opens each of these files.

So removal does not undo a leak. Change the secret at its service.
