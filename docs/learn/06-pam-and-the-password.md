# PAM, the lock screen and where a password lives

[Chapter 3](03-password-to-key.md) made a key from a password. A person types that password at the lock screen, and the daemon is another program. This chapter follows the password from the keyboard to the keyring.

## Who checks a password

A lock screen does not know how to check a password. It asks a library, **PAM**. An administrator then changes the check for each program in one place.

Each program that uses PAM has a **service**: a file in `/etc/pam.d/` with one line for each step. A line has three parts:

| Part | Example | Meaning |
| --- | --- | --- |
| Type | `auth` | The question. `auth` asks who this is. `password` changes a password. |
| Control | `requisite` | What the result of this step does to the whole answer. |
| Module | `pam_unix.so` | The code of the step, with its options. |

The module `pam_unix` compares the password with a hash in `/etc/shadow`. The hash cannot give the password back. So after the check, nobody but the running program has the password.

This is why the keyring must get the password at that moment. The system has no other place to take it from later.

## The control decides who gets in

Three controls matter here.

| Control | When the module fails |
| --- | --- |
| `requisite` | The answer is no, and no later line runs. |
| `required` | The answer is no, but the later lines still run. |
| `optional` | The answer does not change. |

The service of the lock screen has two lines:

```text
auth requisite pam_unix.so
auth optional  pam_exec.so expose_authtok quiet .../bin/cifra unlock --pam
```

The first line ends the check for a wrong password. The keyring therefore only gets a password that is right.

The second line starts the helper. With `optional`, a broken helper changes no answer. With `required`, a fault in a keyring would lock a person out of the computer.

The answer is one thing, and the time is another. PAM waits until the helper ends. So the helper has a limit of 20 seconds for its whole work.

## The way of the password

1. The lock screen reads the keys and gives the password to PAM.
2. `pam_unix` checks it.
3. `pam_exec` starts the helper and writes the password to its standard input.
4. The helper sends it to the daemon through a socket that only this user can open.
5. The daemon computes the key of a slot, opens the keyring and wipes the password.

An argument or a variable of the helper would be simpler than standard input. [Chapter 7](07-where-secrets-leak.md) shows who could read them.

## When the password changes

`passwd` changes the hash in `/etc/shadow`. The files of the keyring do not follow by themselves: their key slot still needs the old password.

A second line, in the service `passwd`, sends the new password to the helper. PAM gives it no old password. The daemon does not need one while the keyring is open, because it has the master key. It adds a second **slot**: the same master key, sealed under the new password.

The old slot stays for now. At this moment, nobody has proved that the new slot opens the files on the disk. The next unlock of the screen proves it, and then removes the old slot.

While the keyring is locked, the daemon has no master key and can add nothing. The login and the keyring then have two passwords. A person must repair that, with the old password.

## Exercises

Run `just lab` first. The commands use a new empty store, and they play the part of `pam_exec`: `login` sends the password of the login as the lock screen does, and `change` sends a new one as `passwd` does. No command touches the PAM of your computer.

```bash
export XDG_DATA_HOME="$HOME/login"
owner() {
  busctl --user call org.freedesktop.DBus / org.freedesktop.DBus \
    GetConnectionUnixProcessID s org.freedesktop.secrets 2> /dev/null | cut --delimiter=" " --fields=2
}
login() { printf '%s' "$1" | PAM_TYPE=auth cifra unlock --pam; }
change() { printf '%s' "$1" | PAM_TYPE=password cifra add-password --pam; }
report() { cifra status | grep --extended-regexp "^($1):"; }

kill "$(owner)"
while [ "$(owner)" ]; do sleep 0.1; done
mkdir --parents "$XDG_DATA_HOME"
(cifrad > "$HOME/cifrad.log" 2>&1 &)
until cifra status > "$HOME/status" 2>&1 || [ $? = 6 ]; do sleep 0.1; done
report store
```

```text
store: none
```

### 1. Where does the first keyring come from?

Nobody ran `cifra init`. What does the first login do? Why is this password the right one for a new store?

```bash
login synthetic-1
report "keys|login.collection"
```

```text
keys: whole (generation 1, 1 slot)
login.collection: open (generation 1, 0 items)
```

### 2. When does the old password stop working?

The commands change the password while the keyring is open, and then unlock the screen with the new one. After which command does the old password no longer open the keyring?

```bash
change synthetic-2
report keys
cifra lock
login synthetic-2
report keys
cifra lock
printf 'synthetic-1\n' | cifra unlock
```

```text
keys: whole (generation 2, 2 slots)
locked the keyring
keys: whole (generation 3, 1 slot)
locked the keyring
cifra: keys: refused (password): the password is wrong, or the file was changed
```

### 3. What does a change miss while the keyring is locked?

The keyring is locked now. Which password opens it after these commands, and which one opened it before the last command?

```bash
change synthetic-3
login synthetic-3 || echo "the helper ended with $?"
report "last unlock"
printf 'synthetic-2\nsynthetic-3\nsynthetic-3\n' | cifra repair-password
report "keys|login.collection"
```

```text
cifra: the keyring did not take the new password (the keyring is locked). ...
the helper ended with 5
last unlock: stale password. Run `cifra repair-password` ...
unlocked the keyring, and added the password of the login. ...
keys: whole (generation 4, 2 slots)
login.collection: open (generation 1, 0 items)
```

### 4. Whose password is it?

`su` checks the password of another account. `PAM_USER` holds the name of that account. What would happen without a look at it?

```bash
cifra lock
printf 'synthetic-3' | PAM_TYPE=auth PAM_USER=nobody cifra unlock --pam
echo "the helper ended with $?"
report login.collection
```

```text
locked the keyring
the helper ended with 0
login.collection: locked (generation 1, 0 items)
```

### 5. What does a person see when the daemon is gone?

The helper prints nothing for the lock screen. What does PAM do with its exit status?

```bash
kill "$(owner)"
while [ "$(owner)" ]; do sleep 0.1; done
login synthetic-3
echo "the helper ended with $?"
```

```text
the helper ended with 1
```

Run `exit` to end the lab.

Compare your answers with [the answers](answers/06-pam-and-the-password.md).
