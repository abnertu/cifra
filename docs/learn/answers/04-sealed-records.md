# Answers: Sealing a record: AEAD, nonces and a key hierarchy

The questions are in [chapter 4](../04-sealed-records.md#exercises).

## 1. What finds a decayed byte?

The checksum finds it, and it needs no password. So a program can check a store while it is locked, and warn before the good backups are gone.

The key file is a file of its own and stays good.

## 2. What finds an attacker?

The checksum is right again, so the check without a password finds nothing. The MAC finds the change. It needs the master key, and therefore the password.

The attacker cannot correct the MAC, because the attacker does not have that key. The tag of the changed secret is wrong too. The reader stops at the MAC and opens no part.

## 3. What does a thief see without the password?

The word is not in the file. The thief sees that the collection has three items, when each one changed, how many attributes it has and about how long its parts are.

## 4. Can a thief guess an attribute?

A guess costs one fast hash, because the salt is in the file. A list of all usual names and values takes a moment.

A hit shows that an item for this program or this server exists. It gives no secret and no key. The labels stay hidden, and so does an attribute that nobody guesses.

The hash is fast on purpose, because a search of a locked collection computes it again. With a slow hash, each search would take as long as an unlock.

## 5. Are two stores with one password alike?

These four values are random in each store:

- The store ID.
- The salt of the slot.
- The nonce of the slot.
- The master key, which the file holds only in its sealed form.

The MAC and the checksum differ too, because they cover the other values. A thief of both files cannot see that they have one password.

## 6. Why do two secrets have one size?

The program seals the content type, the value and their lengths together. For item 1 that is 33 bytes, and for item 2 it is 5 bytes. The padding makes 64 bytes of both, and the tag adds 16.

Item 5 has 129 bytes, one above two blocks. So it gets three blocks, 192 bytes, and the tag.
