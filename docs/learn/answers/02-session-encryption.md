# Answers: What the session encryption protects, and what it cannot

The questions are in [chapter 2](../02-session-encryption.md#exercises).

## 1. What does a capture of a plain session hold?

It holds the secret one time, in the answer of `GetSecret`. Each copy of that message holds it too, such as a page in swap.

## 2. What does a capture of an encrypted session hold?

It holds the ciphertext and not the secret. The attacker still learns these facts:

- Which attributes the client searched, here `chapter` with the value `two`.
- Which item it read, and when.
- The approximate length of the secret, because the padding adds only 1 to 16 bytes.

## 3. What does the private key open?

The attacker had the public key of the daemon, the IV and the ciphertext. All three are in the capture. The session key is not.

The private key and the public key of the other side give the session key. So the private key is the one value that must stay secret. The daemon has a private key too, makes a new one for each session and drops it after the exchange.

## 4. What does the same secret look like a second time?

The session key and the IV differ. Each run opens a new session with new private numbers. Each transfer also gets a new IV, so two transfers in one session differ too.

## 5. Does a program need a key at all?

The program calls the daemon as each client does. The daemon encrypts for whoever opened the session, and this program chose `plain`.

The encryption protects the way between two programs. It does not decide which program may ask. The API has no such rule, and gnome-keyring, KWallet and oo7 have the same limit.

## 6. What stops that program?

A lock closes the collection for each program, so no answer holds a secret. The encryption only changes the form of an answer.

The lock works for as long as the user wants it. After an unlock, each program of the user can read each secret again. Treat a hostile program in your session as one that has your secrets.
