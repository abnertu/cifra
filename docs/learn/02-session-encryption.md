# What the session encryption protects, and what it cannot

A secret crosses the bus on its way to a client. The session encryption hides it on that way. This chapter shows how it works, and which readers it does not stop.

## Why a secret needs cover on the bus

A message goes from the daemon to the bus, and from the bus to the client. Each of the three processes holds it in its memory. The kernel can write such memory to swap, and a debug tool can write each message to a file.

The chapter [Transfer of Secrets](https://specifications.freedesktop.org/secret-service/latest/transfer-secrets.html) of the draft gives this goal: keep plain secrets out of memory, swap and caches. It says that the encryption is "not envisioned to withstand man in the middle attacks".

The client chooses one of two algorithms when it calls `OpenSession`:

- `plain` sends the secret as it is.
- `dh-ietf1024-sha256-aes128-cbc-pkcs7` encrypts it. The name lists its four parts.

## The four parts

### dh-ietf1024: agree on a number in public

The client and the daemon share no key at the start. A key that one of them sends over the bus is no longer secret. The **Diffie-Hellman** exchange solves this:

1. Both know a prime `p` of 1024 bits and the number `g = 2`. They are public and never change.
2. The client picks a random private number `a`. It sends the public key `g^a mod p`.
3. The daemon picks a random private number `b`. It sends the public key `g^b mod p`.
4. The client computes `(g^b)^a mod p`, and the daemon computes `(g^a)^b mod p`. Both get the same number.

With small numbers, `p = 23` and `g = 2`, the client picks `a = 6` and the daemon picks `b = 9`:

| Side | Sends | Computes |
| --- | --- | --- |
| Client | `2^6 mod 23 = 18` | `6^6 mod 23 = 12` |
| Daemon | `2^9 mod 23 = 6` | `18^9 mod 23 = 12` |

A reader of the bus sees 18 and 6. No published way gets 12 without finding `a` or `b`. With 23 this takes a moment. Nobody has published a way to do it for the prime of the draft.

A prime of 1024 bits is too short for a new design, because a large organization may be able to break it. The draft offers no other group.

### sha256: make a key from the number

The shared number has 1024 bits and a structure. A cipher needs a short key that looks random. **HKDF** with the hash SHA-256 turns the number into a key of 128 bits.

### aes128-cbc: encrypt the secret

**AES** encrypts blocks of 16 bytes with the key. The mode **CBC** mixes each block with the one before it.

The first block has no block before it. It gets 16 random bytes, the **initialization vector** (IV). Two transfers of one secret then look different. The IV is not secret, and the field `parameters` carries it.

### pkcs7: fill the last block

A secret seldom fills its last block. The **padding** adds bytes up to the end of the block, and each one holds the number of added bytes. The reader removes them. A full block gets a block of padding after it.

## What the encryption does not do

### It does not say who answered

Diffie-Hellman agrees on a key with someone. It does not say with whom. This is the missing **authentication**.

A program that controls the bus can stand between the two sides:

1. It gives the client its own public key, and the daemon a second one of its own.
2. It then shares one key with the client and another one with the daemon.
3. It decrypts each secret, encrypts it again and passes it on. Neither side sees a difference.

A reader who only listens is a **passive** attacker. A program that changes messages is an **active** one. The encryption stops the first and not the second.

### It does not detect a change

AES-CBC hides the content, but it proves nothing about it. Someone can change the ciphertext, and the receiver gets a different secret or a padding fault. An encryption that detects this is called **authenticated**. Operculum will use such a cipher for its files ([ADR 0002](../adr/0002-libsodium-at-rest.md)).

### It hides only the secret

The labels, the attributes and the paths cross the bus in the open, also in an encrypted session.

### It does not ask who may read

The daemon gives a secret to each program that can call it. The chapter [What's not included in the API](https://specifications.freedesktop.org/secret-service/latest/ch10.html) leaves access control to the service.

A check of the calling program would not help much. Programs of one user can start each other, change the files of each other and often read the memory of each other.

The lock is the real limit. A locked collection gives no secret to anyone. The [threat model](../threat-model.md) lists what the finished daemon protects.

## The choice in the code

The daemon offers both algorithms, because a client may know only one. `secret-tool` uses the encryption, and the draft recommends that each service supports `plain`. [ADR 0003](../adr/0003-transport.md) gives the reasons and the libraries.

Two rules in the code are worth a look:

- [`group.rs`](../../crates/transport/src/group.rs) refuses the public keys 0, 1 and `p - 1`. Their shared number is easy to guess.
- [`lib.rs`](../../crates/transport/src/lib.rs) gives one error for each fault of a secret, with no detail. The error still shows that the padding is wrong. This helps no attacker, because the daemon accepts a secret only from the client that opened the session. That client has the key already.

## Exercises

Open a new lab with `just lab`. `busctl capture` writes the messages of the bus to a file. It is the passive attacker of this chapter.

Each client below makes three calls and gets three answers. The daemon also asks the bus one time whether the client is still there. So the capture ends after eight messages.

### 1. What does a capture of a plain session hold?

How often does the secret show in the file?

```bash
printf synthetic-two | secret-tool store --label="Exercise" chapter two
busctl --user capture --limit-messages=8 org.freedesktop.secrets > "$HOME/plain" 2> "$HOME/log" &
until grep -qs Monitoring "$HOME/log"; do sleep 0.1; done
python docs/learn/examples/read_plain.py chapter two
wait
grep --text --only-matching synthetic-two "$HOME/plain"
```

```text
session: /org/freedesktop/secrets/session/...
parameters: b''
value: b'synthetic-two'
content_type: text/plain
synthetic-two
```

### 2. What does a capture of an encrypted session hold?

[`read_dh.py`](examples/read_dh.py) uses the second algorithm. The first `grep` looks for the secret, and the second one for the attribute. What can the attacker still learn?

```bash
busctl --user capture --limit-messages=8 org.freedesktop.secrets > "$HOME/sealed" 2> "$HOME/log2" &
until grep -qs Monitoring "$HOME/log2"; do sleep 0.1; done
python docs/learn/examples/read_dh.py chapter two "$HOME/private-key"
wait
grep --text --only-matching synthetic-two "$HOME/sealed" || echo "no secret in the capture"
grep --text --only-matching chapter "$HOME/sealed"
```

```text
on the bus: ...
decrypted: synthetic-two
no secret in the capture
chapter
```

### 3. What does the private key open?

`read_dh.py` wrote its private key to a file, which a real client never does. [`decrypt.py`](examples/decrypt.py) uses that key and the capture. Which of the printed values did the attacker have already?

```bash
python docs/learn/examples/decrypt.py "$HOME/sealed" "$HOME/private-key"
```

```text
public key of the daemon: ...
session key: ...
IV: ...
ciphertext: ...
secret: synthetic-two
```

### 4. What does the same secret look like a second time?

The command reads one secret two times and counts the different ciphertexts. Which two values make them differ?

```bash
for run in 1 2; do
  python docs/learn/examples/read_dh.py chapter two "$HOME/key-$run" | grep "on the bus"
done | sort --unique | wc --lines
```

```text
2
```

### 5. Does a program need a key at all?

[`read_all.py`](examples/read_all.py) did not store any item. It has no key and no password. Why does the daemon give it each secret?

```bash
printf synthetic-three | secret-tool store --label="Another program" chapter three
python docs/learn/examples/read_all.py
```

```text
Exercise: synthetic-two
Another program: synthetic-three
```

### 6. What stops that program?

The first command locks the collection, and the second one tries again. What does a lock change that the encryption did not?

```bash
busctl --user call org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service Lock ao 1 /org/freedesktop/secrets/collection/login
python docs/learn/examples/read_all.py 2>&1 | tail --lines=1
```

```text
aoo 1 "/org/freedesktop/secrets/collection/login" "/"
harness.RemoteError: ('org.freedesktop.Secret.Error.IsLocked', ...)
```

This build cannot unlock the collection again. Run `exit` to end the lab.

Compare your answers with [the answers](answers/02-session-encryption.md).
