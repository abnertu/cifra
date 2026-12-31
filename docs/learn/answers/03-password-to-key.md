# Answers: From a password to a key: Argon2id and why memory matters

The questions are in [chapter 3](../03-password-to-key.md#exercises).

## 1. What does a new store consist of?

None of them. The mode 700 of the directory keeps each other user out, and the mode 600 of the files does the same again.

This does not stop root or a person who has the disk. The encryption is for them.

## 2. What does a guess cost?

Divide a million by the printed number. On one core of a Ryzen 7 7700, `guess.py` gave these results:

| Cost | Guesses in a second | A million guesses |
| --- | --- | --- |
| 8 MiB, 1 pass | 367 | 45 minutes |
| 64 MiB, 3 passes | 13 | 21 hours |
| 256 MiB, 3 passes | 3 | 4 days |

libsodium is faster than the Python library of the script. With the times in the chapter, the last line takes 2.3 days. An attacker uses the fastest program, so count with that one.

Many cores divide each of these times. The memory sets how many of them can work at the same time.

## 3. What does a thief of the key file know?

The thief knows all inputs of the hash but the password: the salt, the memory and the passes. The nonce and the sealed master key are there too.

The thief must guess the password. Each guess costs one hash with 256 MiB. The tag of the sealed master key then shows whether the guess was right.

## 4. What does a password change write?

It writes the key file and its copy. The new slot holds the same master key, sealed with the key of the new password. The keys of `login.collection` come from the master key, so nothing in that file changes.

The other side of this: an old copy of `keys` with the old password still gives the master key.

## 5. What does the old password do now?

No slot opens. The reader cannot know why, because a wrong password and a changed slot look the same.

One case could be told apart: the slot opens, but the MAC of the file is wrong. The program gives the same answer there too. [Chapter 4](../04-sealed-records.md#one-answer-for-two-faults) shows what another answer would give an attacker.

## 6. What if the file asks for a cheap hash?

The numbers in the file come from whoever wrote it last. The hash is the first step with the password, so no key can prove the numbers before it. The limits are the only check at that point:

- A very high number would block the computer.
- A low number would accept a store that a faulty or hostile program made with cheap guesses.

The change of this exercise does not help the thief of an existing file. The slot was sealed with 256 MiB, so a hash with 8 MiB gives another key and does not open it.
