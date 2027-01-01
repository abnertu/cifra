# Answers: Moving to another keyring

The questions are in [chapter 9](../09-moving-to-another-keyring.md#exercises).

## 1. What does the old file show without a password?

The items 1 and 2 have the same three hashes. So the two belong to one user on one server, and have one schema. The names `server` and `user` are in clear text.

The secrets and the labels are not there. The number of items and the size of the encrypted part are.

## 2. What does a guess of a value cost?

It costs one MD5, and the result is the hash in the file. The user of the items 1 and 2 is `alice`.

The hash has no salt, so one table fits each file of gnome-keyring. In a store of Cifra, the salt differs, and a guess for one store says nothing about another one.

The value of `port` is a number, and its hash has another form. Only 65,536 ports are possible, so that guess is cheap too.

## 3. Which change does a reader find?

Only the change in the encrypted part. The MD5 in that part covers it.

No check covers the open part. Cifra therefore takes the attributes from the encrypted part, where the true values are. It takes only the ID and the type of an item from the open part.

The message names two causes, because the MD5 cannot tell them apart. A wrong password also gives bytes that do not fit.

## 4. What can stop an import?

The lines `unknown records` and `items above a limit`. Cifra cannot carry such an item, and it would be wrong to leave it out. The access lists and the timeouts only get a count, because the items are whole without them.

The second import stops because a store is there. That store can have later passwords, and an import over it would lose them.

## 5. What does the old file not have?

`only in Cifra: 1` is the later password. No other keyring has it without an export.

`missing: 1` is the item with the port 443, which was deleted in Cifra. The old file still has it, because no command of Cifra writes to that file. The last line gives its ID.
