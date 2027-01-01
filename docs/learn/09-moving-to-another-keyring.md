# Reading the gnome-keyring file, and moving to another keyring

A person who changes the keyring has one file with all passwords, and a program that no longer runs. This chapter reads the file of gnome-keyring. It then shows what a move between two keyrings needs, so that no password is lost.

## The file has two parts

[The keyring file](../gnome-keyring-file.md) names each field. The short form:

| Part | Content | Who can read it |
| --- | --- | --- |
| Open | The label, the salt, the IDs, the types, the names of the attributes and a hash of each value | Each person with the file |
| Encrypted | The labels, the secrets, the times and the values of the attributes | A person with the password |

The open part has a reason. A locked keyring must answer a search, and it has only the open part then. Cifra has the same problem, and [chapter 4](04-sealed-records.md) showed its answer.

Two differences matter:

- gnome-keyring writes the name of each attribute, and hashes only the value. Cifra hashes the name and the value together.
- The hash of gnome-keyring is an MD5 without a salt. Equal values have one hash in the files of all people. So a table that somebody made once fits each file.

## The password hash

gnome-keyring hashes the password some thousand times with SHA-256. Each hash needs a few hundred bytes of memory, so a graphics card computes many at the same time. Argon2id fills 256 MiB for one guess, as [chapter 3](03-password-to-key.md) showed.

An import cannot make the old file stronger. Both files open with one password, and a thief takes the weaker file. The old file is safe only after you remove it and its backups.

## A checksum is no proof

The encrypted part starts with the MD5 of its content. A wrong password gives other bytes, and the MD5 then does not fit. So the MD5 tells a right password from a wrong one.

The MD5 covers only the encrypted part. Nothing protects the open part, and no key goes into the MD5. The collection file of Cifra ends with a MAC over the whole file, and an attacker without the key cannot make a new one.

## Leave nothing out in silence

A reader of a foreign format meets something that it does not know. It has two choices:

- It skips the record. The import succeeds, and a password is gone. The person finds out on the day when a program asks for it.
- It stops and counts the record. The person still has the old keyring, and can report the fault.

Cifra stops. It makes the store in one step at the end, so a stopped import leaves none.

After the import, compare. `cifra import --verify` reads both files from the disk again, and compares each label, attribute, secret and time.

## Take the passwords out again

Each password that changed after the import is only in the new keyring. So a keyring that you cannot leave holds your passwords. An export answers this, and it needs three things:

1. **Independence of the daemon.** The export reads the files of the store itself. A fault of the daemon then does not lock the passwords in.
2. **A rule for two versions of one password.** The newer one stays.
3. **One provider at a time.** Each program asks for the name `org.freedesktop.secrets`. Two providers in turn give a program an old password at one time, and a new one at another time.

An export cannot know why the target has an item that Cifra lacks. A person deleted it in Cifra, or a program stored it only there. An item that comes back is a small fault, and a lost password is a large one. So the export deletes nothing and prints a count.

Today, `cifra export` accepts only gnome-keyring as its target. [Bring passwords in, and take them out](../move-passwords.md) has the commands.

## Exercises

Run `just lab` first. The exercises use the example file of this repository. Its password is `synthetic`. These commands define how to start and stop a daemon with a store:

```bash
old=tests/vectors/gnome-keyring/login.keyring
export XDG_DATA_HOME="$HOME/moving"
owner() {
  busctl --user call org.freedesktop.DBus / org.freedesktop.DBus \
    GetConnectionUnixProcessID s org.freedesktop.secrets 2> /dev/null | cut --delimiter=" " --fields=2
}
start() {
  (cifrad > "$HOME/cifrad.log" 2>&1 &)
  until cifra status > "$HOME/status" 2>&1; do sleep 0.1; done
}
stop() {
  kill "$(owner)"
  while [ "$(owner)" ]; do sleep 0.1; done
}
stop
echo "no daemon runs"
```

```text
no daemon runs
```

### 1. What does the old file show without a password?

[`show_old_keyring.py`](examples/show_old_keyring.py) prints the open part. What do you learn about the items 1 and 2?

```bash
python docs/learn/examples/show_old_keyring.py "$old"
```

```text
label: Login
passes of the password hash: 3170
item 2: type 0
  server: 34d8abbf2573c2e9c2f1305de52746b5
  user: 6384e2b2184bcbf58eccf10ca7a6563c
  xdg:schema: 15e4c3e953e7912d01f2f69ed05f70bc
...
encrypted part: 640 bytes
```

### 2. What does a guess of a value cost?

The command hashes the name of a user. Compare the result with exercise 1. How many files does one table of such hashes fit?

```bash
printf alice | md5sum
```

```text
6384e2b2184bcbf58eccf10ca7a6563c  -
```

### 3. Which change does a reader find?

The commands change one bit in two copies of the file. The first one is in the open part, in the hash of the value `alice`. The second one is in the encrypted part. Why does only one copy give an error?

```bash
change() {
  python -c 'import sys; data = bytearray(open(sys.argv[1], "rb").read()); data[int(sys.argv[2])] ^= 1; open(sys.argv[3], "wb").write(data)' "$@"
}
place=$(grep --text --byte-offset --only-matching 6384e2b2184bcbf58eccf10ca7a6563c "$old" | head -1 | cut --delimiter=: --fields=1)
change "$old" "$place" "$HOME/open.keyring"
change "$old" -1 "$HOME/encrypted.keyring"
echo "--- the open part"
printf 'synthetic\n' | cifra import --dry-run "$HOME/open.keyring" | grep "^items:"
echo "--- the encrypted part"
printf 'synthetic\n' | cifra import --dry-run "$HOME/encrypted.keyring"
```

```text
--- the open part
items: 5
--- the encrypted part
cifra: encrypted.keyring: the password is wrong, or the file was changed
```

### 4. What can stop an import?

Import the file two times. Which lines would stop the first import if they were not 0? Why does the second import stop?

```bash
printf 'synthetic\n' | cifra import --kdf-memory 64 "$old"
echo "--- again"
printf 'synthetic\n' | cifra import --kdf-memory 64 "$old"
```

```text
items: 5
types: generic 4, network 1
attributes that are numbers: 1
access lists left out: 0
lock timeouts left out: 0
unknown records: 0
items above a limit: 0
other keyring files here: 0
created .../moving/cifra, with the password of the old keyring
same: 5
different: 0
missing: 0
only in Cifra: 0
--- again
cifra: ...: the data directory holds this, so it takes no new store. ...
```

### 5. What does the old file not have?

A program stores a password after the switch, and another one goes away. Which count shows the password that is only in Cifra?

```bash
start
printf 'synthetic\n' | cifra unlock
printf 'a later secret' | secret-tool store --label="a later item" place here
secret-tool clear port 443
printf 'synthetic\n' | cifra import --verify "$old"
```

```text
unlocked the keyring
same: 4
different: 0
missing: 1
only in Cifra: 1
...
```

Run `exit` to end the lab.

Compare your answers with [the answers](answers/09-moving-to-another-keyring.md).
