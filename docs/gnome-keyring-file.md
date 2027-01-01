# The keyring file of gnome-keyring

This document defines the file that gnome-keyring writes for a keyring with a password, such as `login.keyring`. The crate `legacy` reads it. Cifra never writes one.

Each fact is from the source of gnome-keyring. The column "Source" names the function. The files of this table are equal in the versions 50.0 and 51.1:

| Short name | File |
| --- | --- |
| binary | `pkcs11/secret-store/gkm-secret-binary.c` |
| compat | `pkcs11/secret-store/gkm-secret-compat.c` |
| fields | `pkcs11/secret-store/gkm-secret-fields.c` |
| buffer | `egg/egg-buffer.c` |
| symkey | `egg/egg-symkey.c` |

[`tests/vectors/gnome-keyring/login.keyring`](../tests/vectors/gnome-keyring/login.keyring) is an example with synthetic items. gnome-keyring 50.0 wrote it, with the password `synthetic`.

## Notation

- An integer has 4 bytes and is big-endian. A time has 8 bytes, counts the seconds since 1970, and is big-endian (binary, `buffer_add_time`).
- A **string** is an integer with its length, and then its bytes. The length `FFFFFFFF` stands for no string (buffer, `egg_buffer_get_byte_array`).
- A **text** is a string that is UTF-8 without a byte 0 (binary, `buffer_get_utf8_string`).

## The file

The open part comes first:

| Field | Size | Content | Source |
| --- | --- | --- | --- |
| Magic | 16 | `GnomeKeyring`, then `0A 0D 00 0A` | binary, `KEYRING_FILE_HEADER` |
| Version | 4 | 0. Two bytes for the version, one for the cipher, one for the hash. | binary, `gkm_secret_binary_write` |
| Label | text | The label of the keyring | The same |
| Times | 2 × 8 | The writer puts the change first, and the reader takes the first one as the creation. | The same, and `gkm_secret_binary_read` |
| Flags | 4 | Bit 0: lock after idle time. Bit 1: lock after a time. | The same, `LOCK_ON_IDLE_FLAG` |
| Lock timeout | 4 | The time for the flag | The same |
| Passes | 4 | The number of hash passes. The writer takes 1000 to 4095. | The same |
| Salt | 8 | Random bytes | The same |
| Reserved | 4 × 4 | 0 | The same |
| Items | 4 | The number of items | binary, `generate_hashed_items` |
| For each item | | ID (4), type (4), and the [attributes](#attributes) with hashed values | The same |
| Size | 4 | The size of the encrypted part, a multiple of 16 | binary, `gkm_secret_binary_read` |

The encrypted part follows. After the decryption, it holds:

| Field | Size | Content | Source |
| --- | --- | --- | --- |
| MD5 | 16 | The MD5 of all bytes after it | binary, `verify_decrypted_buffer` |
| For each item | | The fields of the next table, in the order of the open part | binary, `generate_encrypted_data` |
| Padding | 0 to 15 | Bytes 0 | binary, `gkm_secret_binary_write` |

| Field of an item | Size | Content | Source |
| --- | --- | --- | --- |
| Label | text | | binary, `generate_encrypted_data` |
| Secret | string | An empty secret is no string. | binary, `buffer_add_secret` |
| Created, modified | 2 × 8 | | binary, `read_full_item_info` |
| Reserved | text | No string | The same |
| Reserved | 4 × 4 | 0 | The same |
| Attributes | | The [attributes](#attributes) with their values | The same |
| Access list | | A count. For each line: the permitted acts (4), two texts for a name and a path, a reserved text, and a reserved integer. | binary, `decode_acl` |

The items are in no order.

## Attributes

They are a count, and then a name (text), a kind (4) and a value for each one (binary, `buffer_get_attributes`):

- Kind 0 is a text.
- Kind 1 is an integer. gnome-keyring serves it as decimal text. It adds an attribute with the name `gkr:compat:uint32:`, the name of the first one, and an empty value (fields, `gkm_secret_fields_add_compat_uint32`).

## The types of an item

Only the open part has the type. gnome-keyring reads its low 16 bits, with the mask `0000FFFF` (compat, `gkm_secret_compat_format_item_type`). It writes no other bit.

| Type | Schema |
| --- | --- |
| 0 | `org.freedesktop.Secret.Generic` |
| 1 | `org.gnome.keyring.NetworkPassword` |
| 2 | `org.gnome.keyring.Note` |
| 3 | `org.gnome.keyring.ChainedKeyring` |
| 4 | `org.gnome.keyring.EncryptionKey` |
| 100 (hexadecimal) | `org.gnome.keyring.PkStorage` |

An item without the attribute `xdg:schema` gets the schema of its type when gnome-keyring reads the file (binary, `setup_item_from_info`).

## The cipher

1. Hash the password and then the salt with SHA-256.
2. Hash the result again until the number of passes is reached.
3. Take the first 16 bytes as the key, and the last 16 bytes as the IV.
4. Decrypt with AES-128 in CBC mode, without a padding of its own.

The source is symkey, `egg_symkey_generate_simple`, and binary, `decrypt_buffer`. [ADR 0019](adr/0019-open-the-old-keyring-file.md) has the reason why Cifra computes this.

The MD5 finds a wrong password and a changed encrypted part. Nothing authenticates the open part.

## What Cifra refuses

The reader of Cifra is stricter than gnome-keyring, so that an import leaves out nothing in silence.

It refuses these **unknown records**:

- A type that is not in the table, also one with a high bit. gnome-keyring ignores the high bits, so a file with one is not from its writer.
- A flag or a reserved field that is not 0, or a reserved text.
- Two items with one ID. gnome-keyring keeps the last one.
- Two attributes of an item with one name, and an attribute without a name or a value.
- An attribute whose name starts with `gkr:compat:`. gnome-keyring keeps these names for itself.
- Bytes after the encrypted part, and padding of 16 bytes or more or with a byte other than 0.

It also refuses:

- A file above 64 MiB, and a number of passes other than 1 to 1,048,576. gnome-keyring has no limit.
- A keyring without a password. This is a plain-text file with the group `[keyring]` (`gkm-secret-textual.c`).
- Another version, cipher or hash, as gnome-keyring does.
- A count or a length that passes the end of the bytes, and a text that is no text.

## What Cifra takes over

- An item without a label gets an empty one, and an item without a secret an empty one.
- An integer attribute becomes its decimal text, without the attribute `gkr:compat:uint32:`.
- An item of the types 1 to 100 without `xdg:schema` gets the schema of its type. An item of type 0 gets none. The client stored none, and its next `CreateItem` with `replace` must find the same attributes.
- The access lists and the lock timeout stay behind. gnome-keyring does not apply an access list: only the code of its two file formats reads one.
