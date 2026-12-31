# Answers: PAM, the lock screen and where a password lives

The questions are in [chapter 6](../06-pam-and-the-password.md#exercises).

## 1. Where does the first keyring come from?

The first login makes the store. The daemon finds an empty directory, makes a random master key and seals it under the password that arrived.

The password is right because `pam_unix` accepted it one line earlier. A password from another source, such as `cifra unlock`, makes no store, because a typing error would then be the password.

## 2. When does the old password stop working?

After the login with the new one. The change adds a slot, so `keys` has 2 slots, and both passwords open the keyring. The next login proves that the new slot opens the bytes on the disk. Only then does the daemon remove the old slot.

A daemon that removes the old slot first could leave a store that no known password opens. An old password that works for some time is the smaller harm.

## 3. What does a change miss while the keyring is locked?

Before the last command, only `synthetic-2` opened the keyring. A new slot needs the master key, and a locked daemon has none. So the helper prints a line at the change, and the login with `synthetic-3` ends with 5.

After `cifra repair-password`, both passwords open it. The next login with `synthetic-3` removes the slot of `synthetic-2`.

## 4. Whose password is it?

It is the password of `nobody`. The helper runs as you, so it would send that password to your daemon. With an open keyring, the daemon would add it as a slot, and the owner of the other account could open your store.

The helper compares `PAM_USER` with your own name, sends nothing and ends with 0.

## 5. What does a person see when the daemon is gone?

Nothing. The control of the line is `optional`, so PAM ignores the 1, and the screen opens. The keyring stays closed, and `cifra status` tells why.
