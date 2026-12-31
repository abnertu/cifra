# Answers: D-Bus and the objects of the Secret Service

The questions are in [chapter 1](../01-dbus-and-objects.md#exercises).

## 1. Who owns the name?

`operculumd` owns it. The column `CONNECTION` holds its unique name, such as `:1.1`. The bus sends each message for the well-known name to that connection.

## 2. Which objects exist?

`login` holds no item before and one item after. `ao` is the type of the answer, and the number after it is the length of the array.

The collection `session` is for secrets that end with the login session.

## 3. How does a client find an item?

The first array holds the unlocked items, and the second one holds the locked items. A client can thus tell "no such item" from "unlock it first".

A service that leaves locked items out makes a client believe that nothing is stored. The client can then store a second key and lose access to its old data.

## 4. Who hears about a new item?

The collection `login` sends the signal, because the item is new in it. Each program that subscribed to the signal gets it.

The signal holds only the path of the item. A program that wants the secret must open a session and ask for it.

## 5. Why does the session not exist?

Each `busctl` opens a connection of its own and closes it at its end. The session belongs to the first connection, so it ended before the second command started.

The daemon also gives this error for a session of another client that still runs. Otherwise a client could name the session of another one.

## 6. What does a client do to read a secret?

It opens a session, searches the item and asks for the secret, all on one connection.

The field `value` holds the secret as readable bytes. The field `parameters` is empty, because the algorithm `plain` has none. In chapter 2, the same field holds a random value.
