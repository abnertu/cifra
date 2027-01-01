# Answers: What clients really do

The questions are in [chapter 8](../08-what-clients-do.md#exercises).

## 1. Which calls does a lookup make?

`OpenSession`, `SearchItems` and `GetSecrets` are the steps 1, 2 and 4. `Unlock` is missing, because the keyring is open and the item was in the list of the unlocked ones.

`GetAll` is no step of the chapter. libsecret reads the properties of the service first.

## 2. What does a client do at a locked keyring?

It called `Unlock`, got a prompt, and waits for the signal `Completed` of that prompt. It prints nothing, because it has no answer yet.

The unlock opens the collection and ends the wait. It can come from any place, such as the lock screen or `cifra unlock`.

## 3. Which signals tell a client to read again?

`CollectionChanged` is for the collection, and `ItemChanged` is for the item. libsecret reads a label again only at the second one. With ten items, the daemon sends ten of them.

No `Completed` is there, because no client waited.

## 4. What happens when the daemon ends?

It does not get its secret. It waits for a signal from a prompt that the new daemon does not know, so `cifra status` counts 0.

A person must end the program and start it again. The secret is still there, as the last command shows. So a keyring should not restart while a person works.
