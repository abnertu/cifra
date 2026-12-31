# Where secrets leak: memory, swap, core dumps and logs

The files of the keyring are sealed. But an open keyring has its keys in memory, and each secret passes through several programs. This chapter lists the places where a copy can stay behind, and what a program can do about each one.

## The places

| Place | Who can read it | What helps |
| --- | --- | --- |
| The arguments of a program | Each user of the computer | Never put a secret there |
| The environment of a program | Each program of the same user | Standard input or a socket |
| The memory of a program | A debugger of the same user, and root | A process that is not dumpable |
| Swap | A person with the disk | Locked memory, or an encrypted swap |
| A core dump | Each reader of the dump, often later | No core dump at all |
| A log | Each reader of the log, often for years | Never print a secret |

The last three are dangerous for a common reason: they bring memory to the disk. A secret that lived for a second in memory can then stay for years.

## The memory of a process

Linux shows each process as a directory in `/proc`. Some of its files are for everybody, such as `cmdline` with the arguments. Others are for the same user, such as `environ` and `mem`.

A process can give up the second kind. It clears its **dumpable** flag, and the kernel then gives these files to root. A debugger of the same user is refused too. `cifrad` and `cifra` do this before they read a password.

This closes one door only. A program of the same user can still ask the open keyring for each secret, as [chapter 2](02-session-encryption.md) showed.

## Swap

When memory is short, the kernel writes pages to the disk. A key in such a page survives a restart of the computer.

`mlock` keeps a page in memory. The daemon uses it for the master key and for a password. The system limits how much a user can lock, and `ulimit -l` prints the limit.

The password hash is the exception. [Chapter 3](03-password-to-key.md) made it large on purpose, so it does not fit below a usual limit. While it runs, its memory can reach swap. Only an encrypted swap helps there. The same holds for hibernation, which writes the whole memory to the disk.

## Core dumps

When a program crashes, the kernel can save its memory for a developer. For a keyring, that file holds the keys.

A program can set the size limit of a core dump to 0. That is not sufficient, because a system with `systemd-coredump` gives the dump to another program, and the kernel then ignores that limit. The dumpable flag stops both ways.

## Wiping

A program that frees memory does not empty it. The old bytes stay until somebody writes over them. So Cifra overwrites a key or a password before it frees the memory.

This works for memory that the program owns. A library makes copies of its own. The D-Bus library of the daemon keeps each message in a buffer and does not overwrite it. The [threat model](../threat-model.md#known-exposures-of-the-design) names this exposure and the others.

## Exercises

Run `just lab` first. The daemon of the lab has no store. So these commands end it and start one with a store:

```bash
export XDG_DATA_HOME="$HOME/leaks"
owner() {
  busctl --user call org.freedesktop.DBus / org.freedesktop.DBus \
    GetConnectionUnixProcessID s org.freedesktop.secrets 2> /dev/null | cut --delimiter=" " --fields=2
}
kill "$(owner)"
while [ "$(owner)" ]; do sleep 0.1; done
printf 'synthetic\n' | cifra init --kdf-memory 64
(cifrad > "$HOME/cifrad.log" 2>&1 &)
until cifra status > "$HOME/status" 2>&1; do sleep 0.1; done
```

```text
created .../leaks/cifra: keys (1 slot, Argon2id 64 MiB, 3 passes), login.collection
```

### 1. Who can read an argument and a variable?

A program gets one synthetic secret as an argument and one as a variable. `ls` prints the rights of both files. Which of the two can another user of the computer read?

```bash
env --ignore-environment PATH="$PATH" TOKEN=in-the-environment bash -c 'sleep 5; :' program in-an-argument &
program=$!
sleep 0.5
tr '\0' ' ' < "/proc/$program/cmdline"; echo
tr '\0' '\n' < "/proc/$program/environ" | grep "^TOKEN="
ls -l "/proc/$program/cmdline" "/proc/$program/environ" | cut --characters=1-10
```

```text
bash -c sleep 5; : program in-an-argument...
TOKEN=in-the-environment
-r--r--r--
-r--------
```

### 2. What does the daemon show?

The daemon runs as the same user as your shell. Which file of exercise 1 is closed now? What does the limit of 0 not stop?

```bash
tr '\0' ' ' < "/proc/$(owner)/cmdline"; echo
cat "/proc/$(owner)/environ"
grep "core file" "/proc/$(owner)/limits"
```

```text
cifrad...
cat: /proc/.../environ: Permission denied
Max core file size        0                    0                    bytes...
```

### 3. When does the daemon lock memory?

`VmLck` is the locked memory of a process. When does it grow, and why is it 0 again at the end?

```bash
locked() { grep VmLck "/proc/$(owner)/status"; }
locked
printf 'synthetic\n' | cifra unlock
locked
cifra lock
locked
```

```text
VmLck:...       0 kB
unlocked the keyring
VmLck:...      12 kB
locked the keyring
VmLck:...       0 kB
```

### 4. What stays behind after a store?

The commands store an item, and search for its secret and its label in the log and in each file of the store. Does a count of 0 prove that no copy exists?

```bash
printf 'synthetic\n' | cifra unlock
printf 'a synthetic secret' | secret-tool store --label="a synthetic label" place here
cat "$HOME/cifrad.log" "$XDG_DATA_HOME"/cifra/* | grep --text --count --extended-regexp "synthetic (secret|label)"
secret-tool lookup place here; echo
```

```text
unlocked the keyring
0
a synthetic secret
```

Run `exit` to end the lab.

Compare your answers with [the answers](answers/07-where-secrets-leak.md).
