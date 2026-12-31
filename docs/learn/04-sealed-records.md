# Sealing a record: AEAD, nonces and a key hierarchy

[Chapter 3](03-password-to-key.md) ended with a master key. This chapter shows how that key protects the items in a file, and what the file still tells a thief.

## Encryption alone is not enough

[Chapter 2](02-session-encryption.md#it-does-not-detect-a-change) used AES-CBC, which hides a text and proves nothing about it. Someone can change the ciphertext, and the reader gets another text without a warning.

A file on a disk stays there for years. A bad sector can change it, and so can a person with access to the disk. A reader must notice both.

## AEAD: one step that hides and proves

An **AEAD** cipher encrypts a text and also computes a **tag** of 16 bytes over the result. Only the key can make the right tag. The reader checks the tag first, and gives out no text when it is wrong.

The name means "authenticated encryption with associated data". Operculum uses the AEAD XChaCha20-Poly1305 of libsodium. The project calls this step **sealing**.

### Associated data: a seal for one place

A tag shows that a sealed text is genuine. It does not show that the text is at the right place. Someone could copy the sealed secret of one item into another item, and its tag would still be right.

The **associated data** solves this. These bytes go into the tag, but not into the ciphertext. The reader must give the same bytes to open the text.

Operculum puts the store, the file, the item and the kind of the part into them. A part at another place then does not open.

### Nonces: never the same one twice

The cipher makes a stream of bytes from the key and combines it with the text. The same key would give the same stream each time. Two texts under one stream give away their difference, and a repeat also helps to forge a tag.

A **nonce** is a number that is used once with a key. It makes each stream different. It is not secret, and the file holds it beside the ciphertext.

A program can count its nonces. But a counter goes back when a crash or a backup brings an older file. Operculum draws 24 random bytes for each seal. That is 192 bits, so a repeat by chance is not a practical risk.

## A hierarchy of keys

| Key | Comes from | Opens |
| --- | --- | --- |
| Key-encryption key (**KEK**) | The password and the salt | One slot of `keys` |
| Master key (**MK**) | Random bytes, made with the store | Nothing by itself |
| Subkeys | The master key, a purpose and the ID of a file | The parts of one collection, or the MAC of one file |

Each key has one job. A fault in the use of one subkey then does not reach the other files. The chapter before gave the reason for the first step: a new password needs a new slot and no new master key.

## A checksum and a MAC

A tag protects one part. It says nothing about the open fields between the parts, or about a missing item. So the file ends with two more values over all bytes before them:

- The **MAC** needs a key. Without the master key, nobody can compute the right one.
- The **checksum** needs no key. Each program can compute it, and so can an attacker.

The checksum has another purpose. It finds a decayed file while the store is locked. The MAC finds an attacker, but only after the password.

## One answer for two faults

It is natural to think that a sealed text opens under one key only. For XChaCha20-Poly1305 this is wrong. An attacker who picks two keys can build one ciphertext that opens under both.

An attacker can do this with a slot of the key file and two guessed passwords. The slot opens for both, but the MAC of the file is wrong. A program that then says "the file was changed" tells the attacker that one of the two passwords is right. One forged file would test two passwords at a time.

So `operculum` gives one answer for a wrong password and for a changed key file: `refused (password)`.

## What the file still shows

The seal hides the labels, the attributes and the secrets. These facts are open:

- The label of the collection, the number of the items, their IDs and their times.
- A salted hash of each attribute. The Secret Service API lets a client search a locked collection by its attributes, and the hashes can answer that search without a key.
- The size of each sealed part. The program adds **padding** up to a multiple of 64 bytes, so the size shows only a range.

## An older file

Nothing in a file can show that a newer one existed. A person who can write the directory can put back the file of last week, and each tag and each MAC in it is right.

A guard would need a place that this person cannot write. The [threat model](../threat-model.md) names the gap.

This is also why the key file has no older version beside it. The file `keys.copy` helps against a decayed byte in `keys`. It holds the same bytes, because an older version would still open with a password that the user replaced.

## The choice in the code

[ADR 0011](../adr/0011-key-slots-and-file-authentication.md) gives the reasons, and the [store format](../format.md) defines each byte. Two rules in the code are worth a look:

- [`keys.rs`](../../crates/crypto/src/keys.rs) draws the nonce inside the function that seals. No caller can pass one, so no caller can repeat one.
- [`store_reader.py`](../../tests/interop/store_reader.py) reads the same files with other libraries. It was written from the document alone. A fault in one of the two readers shows as a difference.

## Exercises

Open a new lab with `just lab`. The exercises use a copy of the example store of this repository. Its password is `synthetic`.

### 1. What finds a decayed byte?

[`change_byte.py`](examples/change_byte.py) changes one bit in a sealed secret. Does the check need the password?

```bash
store="$XDG_DATA_HOME/operculum"
mkdir --parents --mode=700 "$store"
install --mode=600 tests/vectors/v1/{keys,login.collection} "$store"
install --mode=600 tests/vectors/v1/keys "$store/keys.copy"
python docs/learn/examples/change_byte.py "$store/login.collection"
operculum verify --no-password
```

```text
changed byte ..., in the secret of item 1
keys: whole (generation 3, 1 slot)
keys.copy: same
login.collection: refused (checksum)
```

### 2. What finds an attacker?

[`fix_checksum.py`](examples/fix_checksum.py) corrects the checksum. Which check finds the change now, and what does it need?

```bash
python docs/learn/examples/fix_checksum.py "$store/login.collection"
operculum verify --no-password
echo "--- with the password"
printf 'synthetic\n' | operculum verify
```

```text
keys: whole (generation 3, 1 slot)
keys.copy: same
login.collection: whole (generation 7, 3 items)
--- with the password
keys: ok (generation 3, 1 slot)
keys.copy: same
login.collection: refused (mac)
```

### 3. What does a thief see without the password?

The first command puts the good file back. [`show_collection.py`](examples/show_collection.py) prints all that is open. The word `synthetic` is in the labels and in a secret. Is it in the file?

```bash
install --mode=600 tests/vectors/v1/login.collection "$store"
python docs/learn/examples/show_collection.py "$store/login.collection"
grep --text --only-matching synthetic "$store/login.collection" || echo "no synthetic in the file"
```

```text
collection: login, label Login
generation: 7
item 1: created 1767225600, modified 1767225601
  attribute hash: ...
  attribute hash: ...
  sealed meta: ... bytes
  sealed secret: 80 bytes
item 2: created 1767225602, modified 1767225603
  sealed meta: ... bytes
  sealed secret: 80 bytes
item 5: created 1767225604, modified 1767225605
  attribute hash: ...
  attribute hash: ...
  sealed meta: ... bytes
  sealed secret: 208 bytes
no synthetic in the file
```

### 4. Can a thief guess an attribute?

[`guess_attribute.py`](examples/guess_attribute.py) hashes one guess and compares it with each hash. What does a guess cost, and what does a hit not give?

```bash
python docs/learn/examples/guess_attribute.py application operculum "$store/login.collection"
```

```text
item 1 has application=operculum
item 5 has application=operculum
```

### 5. Are two stores with one password alike?

The command makes two stores with the same password and compares the key files. Name the four random values that differ.

```bash
for name in one two; do
  printf 'synthetic\n' | XDG_DATA_HOME="$HOME/$name" operculum init
done
cmp "$HOME"/{one,two}/operculum/keys
```

```text
created .../one/operculum: keys (1 slot, Argon2id 256 MiB, 3 passes), login.collection
created .../two/operculum: keys (1 slot, Argon2id 256 MiB, 3 passes), login.collection
.../one/operculum/keys .../two/operculum/keys differ: byte ..., line ...
```

### 6. Why do two secrets have one size?

The secret of item 1 has 18 bytes, and item 2 has an empty secret. Why do both take 80 bytes?

```bash
python docs/learn/examples/show_collection.py "$store/login.collection" | grep --extended-regexp "^item|secret"
```

```text
item 1: created 1767225600, modified 1767225601
  sealed secret: 80 bytes
item 2: created 1767225602, modified 1767225603
  sealed secret: 80 bytes
item 5: created 1767225604, modified 1767225605
  sealed secret: 208 bytes
```

Run `exit` to end the lab.

Compare your answers with [the answers](answers/04-sealed-records.md).
