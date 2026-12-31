# Answers: Where secrets leak

The questions are in [chapter 7](../07-where-secrets-leak.md#exercises).

## 1. Who can read an argument and a variable?

Another user can read the argument: `cmdline` has the right `r` for everybody. Tools such as `ps` print it.

The variable is only for the same user and root. But each program that you start gets a copy of your environment. So a secret there reaches programs that never need it.

A secret should come through standard input, a file with the mode 0600, or a socket.

## 2. What does the daemon show?

`environ` is closed, also for its own user. The daemon cleared its dumpable flag, so the file belongs to root. The arguments stay open, and they hold no secret.

The limit of 0 stops only a core dump that the kernel writes to a file itself. A handler such as `systemd-coredump` ignores it. The dumpable flag stops that one too.

## 3. When does the daemon lock memory?

It grows with the unlock, because the daemon then keeps the master key. The lock wipes the key and gives the pages back.

12 kB is little, because only keys and passwords are in locked memory. The memory of the password hash is many thousand times larger, and it is not locked.

## 4. What stays behind after a store?

No. It proves that the log and the files of the store hold no clear text. It says nothing about the other places:

- `secret-tool` had the secret in its memory, and the shell had it in its command.
- The D-Bus library of the daemon had the message in a buffer.
- An interactive shell writes its commands to a history file. The lab deletes its own at the end.

So a search can find a leak, and cannot prove that none exists.
