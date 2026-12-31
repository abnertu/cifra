# From a password to a key: Argon2id and why memory matters

A store on the disk needs a key, and a person can remember only a password. This chapter shows how one becomes the other, and why that step is slow on purpose.

## A password is no key

A cipher needs a key of 32 random bytes. Nobody can try 2^256 of them.

A password is short, and people pick it from a small part of all texts. An attacker does not try each text. The attacker takes a list of known passwords and starts at the top.

So the attack on a stolen file has two steps for each entry of the list:

1. Turn the password into a key.
2. Try to open the file with that key.

The attacker has the file, so nothing counts or delays the tries. The only defense is the price of step 1.

## What one guess costs

A usual hash such as SHA-256 is made to be fast. A **password hash** is made to be slow, for the owner and for the attacker.

The two sides do not pay equally. The owner pays one time for each unlock. The attacker pays one time for each guess. A wait of 0.2 seconds is nothing for one unlock, and a long time for a list of a million passwords.

A slow hash does not save a weak password. It multiplies the time for each guess by the same number, and a password at the top of the list still falls first.

## The salt

Without more input, one password gives one key everywhere. An attacker could then hash the list one time, and compare the result with each stolen file.

The **salt** is 16 random bytes that go into the hash with the password. The file holds the salt in the open. It is not a secret. It only makes the work for one file useless for each other file.

## Why memory stops special hardware

An attacker does not use the computer of the owner. A graphics card has thousands of small cores, and a special chip can have more. If a hash needs only arithmetic, each core makes its own guesses.

**Argon2id** fills a large block of memory and reads it again in an order that depends on its content. A core without that memory cannot keep up. So the memory of the attacker sets the number of guesses at one time.

A card with 24 GiB of memory shows the effect:

| Memory for each guess | Guesses at one time |
| --- | --- |
| 8 MiB | 3072 |
| 256 MiB | 96 |

Memory costs an attacker about the same as it costs the owner. Arithmetic does not.

The `id` in the name means a mix of two forms. One reads the memory in an order that does not depend on the password, so that other programs learn nothing from the timing. The other one is stronger against special hardware. Argon2id starts with the first form and then changes to the second one.

## The three numbers

[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106#section-4) defines Argon2id. Three numbers set its cost:

- **Memory**: the size of the block.
- **Passes**: how often the hash goes over the whole block.
- **Lanes**: how many parts of the block can be filled at the same time.

The RFC recommends 2 GiB with 1 pass, or 64 MiB with 3 passes where memory is short. Both have 4 lanes. libsodium offers only 1 lane.

Operculum uses 256 MiB and 3 passes by default, which is the preset `MODERATE` of libsodium. The best of five runs on a Ryzen 7 7700 took these times:

| Memory | Passes | Time |
| --- | --- | --- |
| 64 MiB | 3 | 0.043 s |
| 128 MiB | 3 | 0.094 s |
| 256 MiB | 3 | 0.200 s |
| 1024 MiB | 10 | 3.1 s |

## The slot

The key from the password does not encrypt the secrets. It opens a **slot** in the file `keys`, and the slot holds another key. That one is random and is called the **master key**. All keys of the store come from it.

This detour makes a password change cheap. The program makes a new slot for the same master key and writes one small file. It does not touch the collections.

The slot also holds the salt and the three numbers, because the reader needs them before it has any key. So an attacker who can write the file can change them. The reader accepts only 64 to 1024 MiB and 3 to 10 passes. So no program can hand over a store whose guesses are cheap, and no changed file can block the computer.

## What stays weak

- **A weak password.** No cost helps a password from the top of the list.
- **The same master key.** A password change does not replace it. An old copy of `keys` opens with the old password, and its master key opens the collections of today.
- **Swap.** The program locks its keys in memory, but not the large block of Argon2id. The usual limit for locked memory is much smaller. The kernel can write that block to swap, and its last part gives the key. Encrypt the swap.

The [threat model](../threat-model.md) has the full list.

## The choice in the code

[ADR 0002](../adr/0002-libsodium-at-rest.md) gives the reason for libsodium, and [ADR 0011](../adr/0011-key-slots-and-file-authentication.md) that for the slots. Two rules in the code are worth a look:

- [`cost.rs`](../../crates/crypto/src/cost.rs) has the limits in the type of a cost. A cost outside them cannot exist, so no path of the code can hash with one.
- [`password.rs`](../../crates/cli/src/password.rs) reads the password one byte at a time into locked memory. The usual way to read a line keeps a copy in a buffer that nobody wipes.

## Exercises

Open a new lab with `just lab`. The store of these exercises is in the temporary home of the lab.

The commands write the password into the command line, which a real password must never be in. Without the pipe, `operculum` asks for it.

### 1. What does a new store consist of?

Which of the files can another user of the computer read?

```bash
printf 'synthetic\n' | operculum init
stat --format='%a %n' "$XDG_DATA_HOME/operculum" "$XDG_DATA_HOME"/operculum/*
```

```text
created .../operculum: keys (1 slot, Argon2id 256 MiB, 3 passes), login.collection
700 .../operculum
600 .../operculum/keys
600 .../operculum/keys.copy
600 .../operculum/lock
600 .../operculum/login.collection
```

### 2. What does a guess cost?

[`guess.py`](examples/guess.py) hashes for two seconds with each cost. How long does a list of a million passwords take with each of them on this core?

```bash
python docs/learn/examples/guess.py
```

```text
8 MiB, passes 1: ... guesses in a second
64 MiB, passes 3: ... guesses in a second
256 MiB, passes 3: ... guesses in a second
```

### 3. What does a thief of the key file know?

[`show_keys.py`](examples/show_keys.py) prints the file without a password. What must the thief still do to get the master key?

```bash
python docs/learn/examples/show_keys.py "$XDG_DATA_HOME/operculum/keys"
```

```text
store ID: ...
generation: 1
slot 1: 256 MiB, passes 3
  salt: ...
  nonce: ...
  sealed master key: ...
MAC: ...
```

### 4. What does a password change write?

The last command compares each file with its checksum from before the change. Why did `login.collection` stay the same?

```bash
sha256sum "$XDG_DATA_HOME"/operculum/{keys,keys.copy,login.collection} > "$HOME/before"
printf 'synthetic\nsynthetic-new\n' | operculum change-password
sha256sum --check "$HOME/before"
```

```text
changed the password: keys (generation 2, 1 slot)
.../operculum/keys: FAILED
.../operculum/keys.copy: FAILED
.../operculum/login.collection: OK
sha256sum: WARNING: 2 computed checksums did NOT match
```

### 5. What does the old password do now?

The message names two reasons. Why does the program not say which one it is?

```bash
printf 'synthetic\n' | operculum verify
echo "exit status $?"
```

```text
operculum: keys: refused (password): the password is wrong, or the file was changed
exit status 5
```

### 6. What if the file asks for a cheap hash?

[`set_cost.py`](examples/set_cost.py) writes 8 MiB into the slot of both key files, and corrects each checksum. The password below is the right one. Why does the reader refuse the file before it tries the password?

```bash
python docs/learn/examples/set_cost.py 8 "$XDG_DATA_HOME"/operculum/keys{,.copy}
printf 'synthetic-new\n' | operculum verify
echo "exit status $?"
```

```text
keys: refused (cost)
keys.copy: refused (cost)
login.collection: whole (generation 1, 0 items)
exit status 6
```

Run `exit` to end the lab. This deletes the store.

Compare your answers with [the answers](answers/03-password-to-key.md).
