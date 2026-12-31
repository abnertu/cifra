# Store format, version 1

This document defines each byte of the store. Two readers follow it: the crate `store` in Rust, and [`tests/interop/store_reader.py`](../tests/interop/store_reader.py) in Python, which was written from this document alone.

The store is a directory with these files:

- `keys` holds the master key, sealed with each password.
- `keys.copy` holds the same bytes as `keys`.
- `<name>.collection` holds one collection. There is one such file for each collection.
- `<name>.collection.prev` and `<name>.collection.snapshot.<generation>` hold older generations of that collection, in the same format. `<generation>` is a decimal number without leading zeros. A reader checks such a file as `<name>.collection`.
- `<name>.collection.refused.<n>` holds a broken file that a recovery replaced. No reader opens it as a collection.

A reader ignores each other name, such as the file `lock` of an earlier build.

The section [Sources](#sources) names the document behind each primitive and number. The reasons for the design are in [ADR 0004](adr/0004-store-format.md) and [ADR 0011](adr/0011-key-slots-and-file-authentication.md).

## Words

- **Password**: the bytes that the user types, 1 to 1024 of them. A program uses them as they are. It trims nothing, changes no Unicode form and adds no end byte. A reader refuses a password of another length with `password`, and computes no hash for it.
- **KEK**: the key-encryption key. Argon2id makes it from a password and a salt. It opens one slot.
- **Slot**: the master key, sealed with one KEK. A key file has 1 to 8 slots.
- **MK**: the master key, 32 random bytes that are made once for a store. Its only use is to give the subkeys.
- **Part**: one sealed piece of an item. An item has two parts. The **meta** holds the label and the attributes. The **secret** holds the content type and the value.

## Notation

- Each integer in a file is unsigned and little-endian. Its size is in bytes.
- `||` joins bytes.
- A name with a dot, such as `keys.copy`, is a file name.
- A byte or a string of bytes such as `89 43` is hexadecimal. A number such as 64 is decimal. `10..1f` means the bytes 0x10 to 0x1f in order.
- **Text** is valid UTF-8 without the byte 0, so that each stored string is a valid D-Bus string. Text can be empty.
- **Ascending as byte strings** means the order of the first byte that differs, as an unsigned number. A string comes after each shorter string that it starts with.

## Primitives

libsodium computes each of these in the daemon.

| Name | Definition | libsodium call |
| --- | --- | --- |
| `PWHASH(password, salt, passes, MiB)` | Argon2id, version 1.3 (0x13), with 1 lane, no secret and no associated data. The salt has 16 bytes, the memory is MiB × 1024 KiB, and the output has 32 bytes. | `crypto_pwhash` with `crypto_pwhash_ALG_ARGON2ID13` |
| `SEAL(key, nonce, AD, plain)` | AEAD_XChaCha20_Poly1305 with a key of 32 bytes and a nonce of 24 bytes. The output is the ciphertext, which is as long as the plain text, and then the tag of 16 bytes. | `crypto_aead_xchacha20poly1305_ietf_encrypt` |
| `KDF(MK, context, ID)` | BLAKE2b with 32 bytes of output, the key MK and an empty message. The salt parameter is the ID as an integer of 8 bytes and then 8 bytes 0. The personalization is the context of 8 ASCII bytes and then 8 bytes 0. | `crypto_kdf_derive_from_key` |
| `MAC(key, message)` | BLAKE2b with 32 bytes of output and a key of 32 bytes | `crypto_generichash` |
| `H(message)` | BLAKE2b with 32 bytes of output and no key | `crypto_generichash` |
| `INDEX(salt, message)` | BLAKE2b with 32 bytes of output, and the salt of 16 bytes as its key | `crypto_generichash` |
| `PAD(plain)` | `plain`, one byte `80`, and then bytes `00` up to the next multiple of 64. A plain text whose length is a multiple of 64 gets a whole block. | `sodium_pad` with the block size 64 |

- BLAKE2b puts the length of its key and of its output into its first block. So `MAC`, `H` and `INDEX` are three different functions.
- The memory of Argon2id is in whole MiB, because Argon2 rounds it down to a multiple of 4 KiB. One number then has one KEK in each implementation.
- `crypto_pwhash` allows only 1 lane. RFC 9106 recommends 4 lanes.

To remove the padding, a reader checks all of these rules, and refuses each other form:

- The length is a multiple of 64 and is not 0.
- The last byte that is not `00` is `80`.
- That byte is in the last 64 bytes.

The first rule needs a check of its own, because `sodium_unpad` accepts another length. With these rules, one plain text has one padded form.

## Keys

```text
password -- PWHASH(salt, passes and MiB of the slot) --> KEK -- opens the slot --> MK
MK -- KDF("cfkeymac", 0)       --> the MAC key of the key file
MK -- KDF("cfcolmac", file ID) --> the MAC key of one collection file
MK -- KDF("cfcolrec", file ID) --> the part key of one collection file
```

A password change makes a new slot. The MK and each collection file stay.

The file ID is a random number of 8 bytes in the collection file. A writer refuses to create a collection with the file ID of another file, because the two would share their keys.

## Key file

The files `keys` and `keys.copy` have this layout. The size is `99 + 96 × n` bytes for `n` slots, so 195 to 867 bytes.

| Offset | Size | Field | Rule |
| --- | --- | --- | --- |
| 0 | 8 | Magic | `89 43 46 4B 0D 0A 1A 0A` |
| 8 | 2 | Version | 1 |
| 10 | 16 | Store ID | Random, made once for a store |
| 26 | 8 | Generation | 1 to 2^64 - 2. Each change raises it. |
| 34 | 1 | Slot count `n` | 1 to 8 |
| 35 | 96 × n | Slots | Their order has no meaning |
| 35 + 96n | 32 | MAC | `MAC(KDF(MK, "cfkeymac", 0), each byte before this field)` |
| 67 + 96n | 32 | Checksum | `H(each byte before this field)`, so it covers the MAC |

One slot:

| Offset | Size | Field | Rule |
| --- | --- | --- | --- |
| 0 | 4 | Passes | 3 to 10 |
| 4 | 4 | Memory in MiB | 64 to 1024 |
| 8 | 16 | Salt | Random for each slot |
| 24 | 24 | Nonce | Random for each slot |
| 48 | 48 | Sealed MK | `SEAL(KEK, nonce, slot AD, MK)` |

The slot AD has 50 bytes: `magic || version || store ID || passes || memory || salt`. Each field has its form of the file.

### Open the key file

1. Run each [check without a key](#refusals). These checks cover the cost of each slot, and no password hash runs before them.
2. Take the next slot in the order of the file. Compute its KEK, and try to open its sealed MK.
3. If it opens, compute the MAC of the file with the MK that came out. Compare it with the stored MAC in constant time.
4. If the MAC is equal, the slot is **open**. Use its MK and stop.
5. In each other case, go on with the next slot at step 2.
6. If no slot is left, refuse the file with `password`.

So `password` means a wrong password or a changed key file. A slot that opens under a MAC that fails gets no reason of its own.

### What each part of the key file stops

- **The salt** gives each slot of each store another KEK. A table of hashes that someone computed before helps for no file.
- **The limits of the passes and the memory** stop a changed file in both directions. It cannot make a guess cheaper than 64 MiB and 3 passes. It cannot make one hash take more than 1 GiB.
- **The slot AD** binds a slot to its store, its version and its cost. A slot of another store does not open.
- **The MAC** covers the header and each slot. Without the MK, nobody can remove a slot, add one or change the generation.
- **The checksum** finds a torn or decayed file with no key. It is no security check, because whoever changes a file can compute it again.

The slot AD leaves out the position and the generation. A slot must stay valid when the file is written again, and the writer has no password for it then.

**Why a failed MAC is `password`.** XChaCha20-Poly1305 does not bind a ciphertext to one key. An attacker can make a sealed slot that opens under two chosen keys. A program that tells "opened, but changed" from "wrong password" then tests two passwords with each forged slot. With one reason, a forged file tests no more than one password for each slot, as an honest file does.

**The cost of an unlock** is one password hash for each slot until one opens. A wrong password costs a hash for each slot. A person who can write the file can put in 8 slots of the highest cost and delay each unlock. That person can also delete the file.

## Collection file

The size is 64 MiB (67,108,864 bytes) or less.

| Size | Field | Rule |
| --- | --- | --- |
| 8 | Magic | `89 43 46 43 0D 0A 1A 0A` |
| 2 | Version | 1 |
| 16 | Store ID | That of the key file |
| 8 | File ID | Random, made once for the file |
| 8 | Generation | 1 to 2^64 - 2. Each write raises it. |
| 8 | Created | Seconds since 1970-01-01 00:00 UTC, any value |
| 8 | Modified | The same form |
| 16 | Index salt | Random, made once for the file |
| 8 | Next item ID | 1 to 2^64 - 2. An ID is never used again. |
| 1 | Name length | 1 to 64 |
| … | Name | Only `A-Z`, `a-z`, `0-9` and `_`. Equal to the file name without `.collection`. |
| 2 | Label length | 0 to 1024 |
| … | Label | [Text](#notation) |
| 4 | Item count | 0 to 65,536 |
| … | Items | Ascending by ID, each ID one time |
| 32 | MAC | `MAC(KDF(MK, "cfcolmac", file ID), each byte before this field)` |
| 32 | Checksum | `H(each byte before this field)` |

The items end where the MAC starts, and no byte is between them.

One item:

| Size | Field | Rule |
| --- | --- | --- |
| 8 | ID | 1 or more, above the ID before it, below the next item ID |
| 8 | Created | Seconds since 1970, any value |
| 8 | Modified | The same form |
| 2 | Hash count | 0 to 64 |
| 32 × count | Attribute hashes | Ascending as byte strings, each one time |
| 24 | Meta nonce | Random for each seal |
| 4 | Meta length `L` | 80 to 279,888, and `L - 16` is a multiple of 64 |
| L | Meta | `SEAL(part key, meta nonce, part AD with part 1, PAD(meta plain))` |
| 24 | Secret nonce | Random for each seal |
| 4 | Secret length `L` | 80 to 1,048,912, and `L - 16` is a multiple of 64 |
| L | Secret | `SEAL(part key, secret nonce, part AD with part 2, PAD(secret plain))` |

The part AD has 43 bytes: `magic || version || store ID || file ID || item ID (8) || part (1)`. The part is the byte 1 for the meta and 2 for the secret.

The **meta plain** is `label length (2) || label || attribute count (2) || attributes`.

- One attribute is `name length (2) || name || value length (2) || value`.
- The attributes are ascending by name as byte strings, each name one time.
- The label has at most 1024 bytes, a name 256 bytes and a value 4096 bytes. An item has at most 64 attributes.
- The label, each name and each value are text.

The **secret plain** is `content type length (1) || content type || value length (4) || value`.

- The content type is text of at most 255 bytes.
- The value is any bytes, at most 1,048,576 of them.

The **attribute hash** is `INDEX(index salt, name length (2) || name || value length (2) || value)`.

### Open the collection file

1. Run each [check without a key](#refusals).
2. Compute the MAC. Compare it with the stored MAC in constant time, and refuse with `mac` when it differs.
3. Open the meta of each item, remove its padding and decode its plain text. Refuse with `sealed` when the part does not open, breaks a rule of this section or has a byte left.
4. Compute the hash of each attribute and sort the hashes. Refuse with `index` unless they are the stored hashes of the item, in number and value.
5. Open the secret of an item in the same way as its meta when it is needed. A check of the whole file opens each secret.

### What each part of the collection file stops

- **The part AD** binds a part to its store, file, item and kind. A part that a fault of the code puts at another place does not open.
- **The MAC** covers each open field, and the order and the count of the items. Without the MK, nobody can remove an item, change a time or put an old part into a newer file.
- **The exact lengths and the item count** find a cut file before any key is used.
- **The padding** hides the length of a label, of the attributes and of a value within 64 bytes.
- **Random nonces of 24 bytes** need no counter, which a crash or an older file could repeat. A repeat is unlikely below 2^64 seals with one key.
- **The order rules and the rule that no byte is left** give each state one encoding, apart from the random values. Two readers cannot understand one file in two ways.
- **The name** finds a file that is renamed to stand for another collection.
- **The store ID** names a file of another store as `foreign`. Without it, the fault looks like a changed file.

A writer copies a part that did not change as it is, with its nonce. A part that changed gets a new nonce.

### What the file shows without a password

- The label of the collection, the item IDs and the times.
- The number of the attributes of each item and their hashes.
- The size of each part, to 64 bytes.

The salt of the hashes is in the file. So a list of likely attributes finds the hashes that match, and equal attributes of two items have equal hashes. Nothing authenticates this view before the unlock.

## Refusals

A reader refuses a file with one of these reasons:

| Reason | Fault |
| --- | --- |
| `length` | A symbolic link, or not a regular file. Shorter than 74 bytes. Longer than the cap: 24,579 bytes for a key file, 64 MiB for a collection file. Bytes that do not fit a count or a size. A part length that is not 16 plus a multiple of 64. |
| `unreadable` | The system refuses to open or read the file with `EACCES`, `EIO`, `EUCLEAN` or `EBADMSG`. |
| `magic` | Another magic |
| `version` | A version that is not 1 |
| `checksum` | Another checksum |
| `limit` | A count, a size, a generation or a next item ID outside its range |
| `cost` | Passes or memory of a slot outside their range |
| `order` | An item ID that is 0, that is not above the ID before it, or that is not below the next item ID. A hash that is not above the hash before it. |
| `text` | A collection name with another character. A collection label that is not text. |
| `foreign` | A store ID that is not that of the key file. A name that is not that of the file. A file `<name>.collection` whose `<name>` cannot be the name of a collection. |
| `password` | No slot is open |
| `mac` | Another MAC of a collection file |
| `sealed` | A part that does not open, has another padding, or has a plain text that breaks a rule or a limit |
| `index` | Hashes of an item that are not those of its attributes |

The **checks without a key** are all but `password`, `mac`, `sealed` and `index`. The cap of a key file is the size with 255 slots.

Four rules fix the order of the checks:

1. **The magic and the version first.** Read the first 10 bytes. Check the magic and then the version, before each size and each other field. Only these faults come before: a `<name>` that cannot be the name of a collection, `unreadable`, a symbolic link, a file that is not regular, and a file shorter than 10 bytes.
2. **No key before the checks without a key.** Compute no password hash of a key file before that file passed each of them. Compute no subkey of a collection file before that file passed each of them.
3. **The MAC before any part.** Open no part of a collection file before its MAC is equal.
4. **A missing resource is never `password`.** The password hash can fail because the system gives no memory. That is an error of its own, `resources`, and no refusal.

Each other error of the system, such as a lack of file descriptors, ends the read and is no refusal. A reader that took it for a broken `keys` could use an old copy.

A reader does the other checks in any order, with two exceptions:

- It checks that a file has 74 bytes or more before it checks the checksum.
- It checks the length and the characters of a collection name before it compares the name with the file name.

A file with several other faults gets the reason of any one of them.

A refused collection file closes only that collection. A reader can go on with each other one.

A reader compares each count and size with the bytes that are left before it uses them. It reserves no memory for a count alone.

## Limits

A reader and a writer use the same limits. A writer reads its own bytes with the reader before it writes them. It refuses a change that would pass a limit, and the collection stays as it was.

| Limit | Value |
| --- | --- |
| Password | 1 to 1024 bytes |
| Slots | 1 to 8 |
| Passes | 3 to 10, by default 3 |
| Memory | 64 to 1024 MiB, by default 256 |
| Collection file | 64 MiB |
| Collection name | 1 to 64 bytes |
| Label of a collection or an item | 1024 bytes |
| Items of a collection | 65,536 |
| Attributes of an item | 64 |
| Name, value of an attribute | 256, 4096 bytes |
| Content type | 255 bytes |
| Value of a secret | 1,048,576 bytes |
| Generation, next item ID | 1 to 2^64 - 2. A writer refuses the change that would pass it. |

## Copy of the key file

Each byte of `keys` is needed, and one decayed byte makes the checksum fail. So each write of the key file also writes `keys.copy`.

A reader chooses one of the two files:

1. If `keys` passes the checks without a key, use it.
2. If `keys` is refused with `version`, refuse the store with that reason.
3. If `keys.copy` passes the checks without a key, use it.
4. Otherwise, refuse the store with the reason of `keys`. A missing `keys` is a fault of its own, `missing`.

A reader uses one file for the whole unlock. It never tries `keys.copy` after `password`. An old copy with a removed slot would otherwise open with the old password, and the user would see nothing.

The state of the file that the reader did not use is one of these: `same`, `differs`, `missing` or `refused` with its reason. `same` means equal bytes.

A repair writes the bytes of the used file over the other one. It runs only after an unlock, because the MAC then authenticates the bytes. It keeps the generation. When both files have the same bytes, it only syncs the directory.

A new password in a full key file takes the slot of an older one. The new slot always comes last, so the place of a slot is its age.

The daemon can write the bytes of an open key file back to a name that the disk lost ([Durability](durability.md#the-files-on-the-disk)). This keeps the generation too.

No write and no repair of the key file runs in these two states:

- `keys` or `keys.copy` is refused with `version`.
- `keys` is refused with `unreadable`. The error can pass, and `keys.copy` can be older. A person who moves `keys` away gets the repair for a missing file.

One decayed byte in the version field of `keys` also stops the store. Compare the two files with `cmp`. If only that field differs, copy `keys.copy` over `keys` by hand.

## Write a file

One program at a time writes, and it replaces a whole file:

1. Lock the data directory with `flock`, in exclusive mode and without waiting. Refuse with `in use` when another program holds it. Hold the lock until the program ends.
2. Read the current file again, and compare it with the state that the change started from:
   - For a key file, this is the file that a reader chooses. Refuse with `in use` when its bytes differ.
   - For a collection file, the checksum decides. [Durability](durability.md#the-files-on-the-disk) says when a writer heals a difference, and when it refuses with `changed`.
3. Build the new bytes in memory, and read them with the reader.
4. Remove `.<file name>.new`, the rest of a crash. The lock makes this safe.
5. Create `.<file name>.new` with mode 0600, write the bytes and sync the file.
6. Rename it over the file.
7. Sync the directory.
8. For a key file, do steps 4 to 7 again with the same bytes for `keys.copy`.

- A failure before step 6 leaves the old file.
- A failure of step 7 for a collection file or for a repair is the error `not durable`. The new file is in place, and a power loss can bring the old one back.
- A failure of step 7 for `keys` ends the write before step 8. This and a failure in step 8 are the error `copy stale`. `keys` is new, and `keys.copy` can still hold a slot that the change removed. A repair ends this state. A crash between the steps 6 and 8 leaves the same state.
- The directory has mode 0700 and belongs to the user. A reader and a writer refuse a directory that gives the group or others any access, or that has another owner. That is an error of its own, and no reason of the table in [Refusals](#refusals).
- A reader takes no lock. A rename shows it the old file or the new one.

## Older files

An older, whole file of the same store is valid. Version 1 has no guard against a person who puts one back, because the guard needs a place that this person cannot write. The [threat model](threat-model.md) names this exposure.

## Change the format

- A reader of version 1 reads only version 1. It refuses each other version with `version`, whatever else the file holds. It never changes or deletes such a file.
- The format has no flag, no optional field, no reserved byte and no area for extensions. Each of those is a second way through a parser.
- A change of a layout, a primitive, a limit or a meaning gets a new version. A new default cost is no such change, because each slot holds its cost.
- A later program lists the versions that it reads. It writes the new version to a new file and keeps the old file beside it.

## Example store

The files are in [`tests/vectors/v1/`](../tests/vectors/v1/). [`tests/interop/store_vectors.py`](../tests/interop/store_vectors.py) builds them with fixed values in place of the random ones. The password is `synthetic`.

### Example key file

The file `keys` has these values and 195 bytes:

- Store ID `a0..af`, generation 3, and the MK `40..5f`.
- One slot: 3 passes, 64 MiB, salt `10..1f`, nonce `20..37`.

SHA-256: `f7f09e71f035bea359f78b4d438ca1d06b4e088c73845ee15493bc14d1dac681`

```text
0000  89 43 46 4b 0d 0a 1a 0a 01 00 a0 a1 a2 a3 a4 a5
0010  a6 a7 a8 a9 aa ab ac ad ae af 03 00 00 00 00 00
0020  00 00 01 03 00 00 00 40 00 00 00 10 11 12 13 14
0030  15 16 17 18 19 1a 1b 1c 1d 1e 1f 20 21 22 23 24
0040  25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31 32 33 34
0050  35 36 37 4a ef 65 76 bc 77 66 46 fe da 6f 80 d2
0060  35 92 df 8c 75 b9 1c e1 be 1f d8 3c c8 70 e6 19
0070  40 d4 2c 70 c5 67 e6 93 16 d5 f1 03 e2 9a 03 ed
0080  99 fd 9a 4a 21 c0 97 7c 62 db 29 aa ff 83 af 18
0090  8b 96 01 83 e5 81 2c 60 5b 98 35 5f ec 18 d3 38
00a0  06 54 1c 5c f0 9c 2e c9 ae ed 6f c5 57 d0 3b 68
00b0  52 23 6b 43 37 67 32 66 35 ea 8b 7c d2 a6 68 3e
00c0  76 1f dd
```

### Example collection file

The file `login.collection` has these values and 1145 bytes:

- The store ID and the MK of the example key file.
- File ID 0x0102030405060708, which is `08 07 06 05 04 03 02 01` in the file. Generation 7.
- Created 1767225600, modified 1767225605.
- Index salt `60..6f`, next item ID 6, name `login`, label `Login`.

It has three items:

| ID | Created | Modified | Label | Attributes | Content type | Value |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 1767225600 | 1767225601 | `synthetic one` | `application`=`cifra`, `number`=`one` | `text/plain` | `synthetic-secret-1` |
| 2 | 1767225602 | 1767225603 | `synthetisch zwei ü`, where `ü` is `c3 bc` | None | Empty | Empty |
| 5 | 1767225604 | 1767225605 | Empty | `application`=`cifra`, `xdg:schema`=`org.example.Synthetic` | `application/octet-stream` | The 100 bytes `00..63` |

- The meta nonce of the first item is 24 bytes `70`, and its secret nonce is 24 bytes `71`. The second item has `72` and `73`, and the third one `74` and `75`.
- The hash of `application`=`cifra` is `7a0f9a7f0aa3d7a43db3f966a19ffa154d061b7fadfe41c0a988bb7335f2a9bd`.

SHA-256: `4c5e8dc4152ab57f5e6309be302e5361aade14bcd7d69922acce93b1bc4faebe`

### Example with two slots

The file `two-slots/keys` belongs to the same store. It has generation 4, the same MK and 291 bytes:

- Slot 1: password `synthetic-old`, 3 passes, 64 MiB, salt `10..1f`, nonce `20..37`.
- Slot 2: password `synthetic`, 4 passes, 65 MiB, salt `c0..cf`, nonce `d0..e7`.

SHA-256: `f3dc23a5a391b69e11a89b471b5e920a1d77f2377e0357c550245ed21e11b371`

### Example with bad passwords

The file `bad-passwords/keys` belongs to the same store. It has generation 3, the same MK and 387 bytes. Its three slots have the cost, the salt and the nonce of the example, and these passwords:

- Slot 1: the empty password.
- Slot 2: 1025 bytes `n`.
- Slot 3: `synthetic`.

A reader refuses the first two with `password`, although a slot would open.

SHA-256: `b419de9de08a37d6fc9349525e994b463f1311872290c4847277269dadaa3f28`

### Refused files

The directory [`refused`](../tests/vectors/v1/refused/) holds one file for each rule. The name is `<reason>--<fault>.keys` or `<reason>--<fault>.collection`. A reader reads each `.collection` file as `login.collection` beside the example key file, and opens each part. The password is `synthetic`.

- Each file is the example with one fault. The three files with `version` and a second fault test the first order rule.
- The checksum is computed again after the change, unless the row says otherwise.
- "New MAC" means that the MAC is also computed again, with the MK of the example.
- A part that a row changes is sealed again with its key, its nonce and its AD, unless the row says otherwise.
- "Item 1", "item 2" and "item 5" mean the items of the example with those IDs.
- An offset starts at 0. Bit 0 is the bit with the value 1.
- A part that moves to another item or place takes its nonce with it.
- A text that is described only by its length is the letter `n`, repeated.
- The hashes of an item are those of its changed attributes, unless the row says otherwise.

| File | Fault | New MAC |
| --- | --- | --- |
| `length--cut.keys` | The first 60 bytes of the example | No |
| `magic--collection-magic.keys` | The magic of a collection file | No |
| `version--2.keys` | Version 2 | No |
| `version--2-other-end.keys` | Version 2, and 40 bytes `ff` in place of the MAC and the checksum | No |
| `version--2-short.keys` | The first 10 bytes of the example, with version 2 | No |
| `version--2-long.keys` | The first 10 bytes of the example, with version 2, and then bytes `ff`. It has 24,580 bytes, one above the cap. | No |
| `checksum--one-bit.keys` | Bit 0 of the byte at offset 40 changed; checksum as it was | No |
| `limit--no-slot.keys` | Slot count 0, no slot | No |
| `limit--nine-slots.keys` | Nine copies of the slot | No |
| `limit--generation-0.keys` | Generation 0 | No |
| `limit--generation-max.keys` | Generation 2^64 - 1 | No |
| `length--slot-missing.keys` | Slot count 2, one slot | No |
| `length--byte-added.keys` | One byte 0 after the slot | No |
| `cost--memory-63.keys` | 63 MiB; the slot is sealed with that cost, so it would open | Yes |
| `cost--passes-2.keys` | 2 passes; sealed with that cost | Yes |
| `cost--memory-1025.keys` | 1025 MiB; the sealed bytes of the example | No |
| `cost--passes-11.keys` | 11 passes; the sealed bytes of the example | No |
| `password--generation.keys` | Generation 4, so the slot opens and the MAC fails | No |
| `version--2.collection` | Version 2 | No |
| `checksum--one-bit.collection` | Bit 0 of the byte at offset 100 changed; checksum as it was | No |
| `length--item-missing.collection` | Item count 4 | No |
| `length--part-not-padded.collection` | Meta length of item 1 is 81, with one byte 0 after the sealed meta | No |
| `limit--name-65.collection` | A name of 65 bytes | No |
| `limit--hash-count-65.collection` | 65 hashes in item 1: 32 bytes `00`, 32 bytes `01` and so on to 32 bytes `40` | No |
| `limit--generation-0.collection` | Generation 0 | No |
| `limit--next-id-0.collection` | Next item ID 0 and no item | No |
| `limit--next-id-max.collection` | Next item ID 2^64 - 1 | No |
| `order--items.collection` | Items 2, 1, 5 | Yes |
| `order--id-above-next.collection` | Next item ID 5 | Yes |
| `order--id-0.collection` | The first item has the ID 0, and its parts are sealed with it | Yes |
| `order--id-twice.collection` | Items 1, 2, 2; the third item is a copy of the second | Yes |
| `order--hashes.collection` | The two hashes of item 1 exchanged | Yes |
| `order--hash-twice.collection` | Item 1 holds its first hash two times, and not its second hash | Yes |
| `text--name.collection` | The name `log-in` | Yes |
| `text--label.collection` | The label `Log\xffn` | Yes |
| `text--nul-in-label.collection` | The label `Log\x00n` | Yes |
| `foreign--store.collection` | Store ID `b0..bf`, parts sealed with it | Yes |
| `foreign--name.collection` | The name `other` in the file `login.collection` | Yes |
| `mac--time.collection` | Modified of item 2 raised by 1 | No |
| `mac--changed-part.collection` | Bit 0 of the first sealed byte of the meta of item 1 changed, so the part does not open either. The third order rule decides. | No |
| `sealed--part-of-another-item.collection` | The sealed secret of item 5 in item 1 | Yes |
| `sealed--parts-exchanged.collection` | Item 2 with meta and secret exchanged | Yes |
| `sealed--padding-two-blocks.collection` | The secret of item 2 padded to 128 bytes | Yes |
| `sealed--attributes-order.collection` | The attributes of item 1 in the order `number`, `application` | Yes |
| `sealed--byte-left.collection` | One byte 0 after the secret plain of item 1 | Yes |
| `sealed--nul-in-label.collection` | The label `a\x00b` in item 1 | Yes |
| `sealed--attribute-twice.collection` | Item 1 has the attributes `application`, `number`, `number`, the last two equal. It keeps its two stored hashes, so a reader that puts the attributes into a map finds no fault. | Yes |
| `sealed--label-1025.collection` | A label of 1025 bytes in item 1 | Yes |
| `sealed--name-257.collection` | The name of 257 bytes in place of the name `number` in item 1 | Yes |
| `sealed--value-4097.collection` | The value of 4097 bytes in place of `one` in item 1 | Yes |
| `sealed--attributes-65.collection` | The 65 attributes `n00` to `n64` in item 1, in place of its own, each with an empty value. The hash of `n64` is left out. | Yes |
| `sealed--content-type.collection` | The content type `\xff` in item 1 | Yes |
| `index--other-pair.collection` | Item 1 holds the hash of `number`=`two` in place of `number`=`one` | Yes |

A value of 1,048,577 bytes 0 in item 1 is refused with `sealed`. Its part length is inside the range of an item, so only the decoder finds the fault. The tests build this file when they run.

## Sources

- [Password hashing](https://doc.libsodium.org/password_hashing/default_phf) of libsodium: `crypto_pwhash`, its one lane and its presets. The default cost is the preset `MODERATE`.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106): Argon2id. Its second recommended option has 64 MiB, 3 passes and 4 lanes.
- [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03): AEAD_XChaCha20_Poly1305 and its test vector.
- [XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction) of libsodium: random nonces.
- [Key derivation](https://doc.libsodium.org/key_derivation) of libsodium: `crypto_kdf` as a call of BLAKE2b.
- [Generic hashing](https://doc.libsodium.org/hashing/generic_hashing) of libsodium and [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693): BLAKE2b.
- [Padding](https://doc.libsodium.org/padding) of libsodium: the padding of ISO/IEC 7816-4.
