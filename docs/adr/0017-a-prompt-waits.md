# 0017: Let a prompt wait for the unlock

Status: accepted, 2027-01-01. It replaces the part about `ReadAlias` and `Unlock` in "A stopped collection is an error" of [ADR 0013](0013-locked-collection.md).

## Context

A client that finds a locked collection calls `Unlock` and gets a prompt. The daemon has no dialog, so each prompt ended as dismissed. A run of Chromium 159 on a private bus showed the effect. Chromium took this as the end of its key and removed the row of its cookie. The cookie did not come back after the unlock.

Chromium treats each error reply the same way, except `org.freedesktop.DBus.Error.NoReply` (`freedesktop_secret_key_provider.cc`). A stopped collection answered `ReadAlias` with an error, and the row was gone too. The file of that collection can still come back with `cifra recover`.

## Decisions

### A prompt waits without a time limit

`Completed` comes at the first unlock that opens one of the objects. It holds the paths that the client sent. A time limit would dismiss the prompt, and Chromium would remove its cookies.

Only a client ends its prompt earlier: with `Dismiss`, or when it leaves the bus. A wrong password ends none.

A prompt also ends as dismissed when none of its objects exists any more, because no unlock could end it.

### No dialog

A dialog that each program can open teaches a person to type the login password into a window. The lock screen is the place for the password ([ADR 0001](0001-unlock-path.md)).

### A stopped keyring asks for an unlock too

`ReadAlias` of `default`, `Label`, `Locked` and `Unlock` answer for a stopped `login` as for a locked one. So the client waits. The same holds while another program uses the store.

A search, a secret and a change still answer the storage error. A client must not take a fault for an empty keyring.

### The owner task ends the prompts

`Prompt` looks at the lock and begins the wait in one job of the owner task ([ADR 0006](0006-one-owner-task.md)). No unlock can pass between the two steps.

### Only its client hears a prompt

Chromium and `secretstorage` listen on the path of the prompt and do not see that the daemon ended. With a counter as the name, the new daemon would give the same path to another client. A `Dismiss` of that client would then end the wait of the first one.

So the daemon sends `Completed` only to the client of the prompt. The name of a prompt begins with a random number that is new at each start.

## Consequences

- A program that starts before the unlock shows no reason for its wait. The journal gets one line for each locked period in which a program waits, and `cifra status` counts the prompts that wait.
- An unlock does not end a wait that began before a restart of the daemon. [The clients](../clients.md#when-the-daemon-ends) has the result for each one.
- NetworkManager gives up after 120 seconds.
