# D-Bus and the objects of the Secret Service

Git needs your password for a server. It does not know which program stores passwords on your machine. It sends a message to a well-known name on a bus, and the owner of that name answers.

This chapter explains the bus, the objects behind the name and the life of a session.

## The bus

D-Bus carries messages between programs. A daemon, here `dbus-daemon`, runs the bus. Each program opens a socket to it, and the bus forwards each message to its receiver.

A login session has one session bus for the programs of its user. The address of the bus is in the variable `DBUS_SESSION_BUS_ADDRESS`. The lab sets that variable to a private bus.

Two kinds of names exist:

- The bus gives each connection a **unique name**, such as `:1.4`. It never gives the same one to a second connection.
- A program can request a **well-known name**, such as `org.freedesktop.secrets`. One connection owns it at a time.

A client needs only the well-known name. So gnome-keyring, oo7 and Operculum can replace each other, but two of them cannot serve one bus.

## Messages

Four types of messages exist:

| Type | Sent by | Purpose |
| --- | --- | --- |
| Method call | A client | Ask an object to do something |
| Method return | The service | Give the result of one call |
| Error | The service | Give the name of a fault and a text, in place of a result |
| Signal | The service | Tell each interested program that something happened |

A call names four things:

1. The **destination**: the name of a connection, such as `org.freedesktop.secrets`.
2. The **object path**: one object in that program, such as `/org/freedesktop/secrets`. It looks like a file path, but no file is there.
3. The **interface**: a group of methods, signals and properties, such as `org.freedesktop.Secret.Service`.
4. The **member**: one method of the interface, such as `SearchItems`.

A **property** is a value of an object, such as a label. A client reads it with the method `Get` of the standard interface `org.freedesktop.DBus.Properties`.

Each value has a type, and a short **signature** names the type:

| Signature | Type |
| --- | --- |
| `s` | A string |
| `o` | An object path |
| `b` | A boolean |
| `v` | A variant, which holds a value and its signature |
| `ao` | An array of object paths |
| `a{ss}` | A dictionary from strings to strings |
| `(oayays)` | A struct of a path, two byte arrays and a string |

## The objects

The [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/) is a draft that defines these objects. Its chapter [Object Paths](https://specifications.freedesktop.org/secret-service/latest/object-paths.html) names their places:

| Object | Path below `/org/freedesktop/secrets` | Purpose |
| --- | --- | --- |
| Service | The path itself | Open sessions, search, lock and unlock |
| Collection | `/collection/login` | Hold items, as a folder does |
| Item | `/collection/login/0000000000000000` | Hold one secret, its label and its attributes |
| Session | `/session/1` | Hold the agreement on how secrets cross the bus |
| Prompt | `/prompt/1` | Ask the user for something, such as a password |

A second path of a collection is an **alias**. A client stores its items at `/aliases/default` and does not need the name of the collection.

An item has a **label** for people and **attributes** for programs. A client finds an item by its attributes, never by its label.

Attributes are not secret. The chapter [Lookup Attributes](https://specifications.freedesktop.org/secret-service/latest/lookup-attributes.html) says that a service will probably store them without encryption. Never put a password into an attribute.

## Sessions

A client cannot ask for a secret alone. It first opens a session, and each secret names the session that encodes it. [Chapter 2](02-session-encryption.md) explains the encoding.

A session belongs to one connection. When the connection closes, the session ends. The bus tells the daemon about each connection that closes.

The daemon knows a client by the unique name in its message. The bus writes that name, so a client cannot use the name of another one.

## The choice in the code

A library can register one D-Bus object for each item. `busctl tree` then lists each item. But the list of objects is a second record of the keyring, and the two records can differ.

Operculum registers one object for each interface. That object answers for each path below it, and asks the keyring whether the item exists. [ADR 0009](../adr/0009-objects-from-the-keyring.md) gives the reasons.

The price is that `busctl tree` shows only the parents. The properties `Collections` and `Items` list the objects, and exercise 2 reads them.

Read the code in this order:

- [`service.rs`](../../crates/service/src/interfaces/service.rs) holds the methods of the service.
- [`path.rs`](../../crates/service/src/path.rs) turns a path into the place of an item.
- [`clients.rs`](../../crates/service/src/clients.rs) keeps the sessions, and drops those of a client that left.
- [The reference](../reference/dbus.md) lists each member of the interfaces.

## Exercises

Open a new lab with `just lab`. `busctl` is a D-Bus client for the terminal, and `--user` selects the session bus.

### 1. Who owns the name?

Which program owns `org.freedesktop.secrets`, and what is its unique name?

```bash
name=org.freedesktop.secrets
root=/org/freedesktop/secrets
busctl --user list | grep "^$name"
```

```text
org.freedesktop.secrets ... operculumd ... :1...
```

### 2. Which objects exist?

The daemon starts with two collections. How many items does `login` hold before and after `secret-tool` stores one?

```bash
busctl --user get-property $name $root org.freedesktop.Secret.Service Collections
busctl --user get-property $name $root/collection/login org.freedesktop.Secret.Collection Items
printf synthetic-one | secret-tool store --label="Exercise one" chapter one
busctl --user get-property $name $root/collection/login org.freedesktop.Secret.Collection Items
```

```text
ao 2 "/org/freedesktop/secrets/collection/login" "/org/freedesktop/secrets/collection/session"
ao 0
ao 1 "/org/freedesktop/secrets/collection/login/..."
```

### 3. How does a client find an item?

A client knows the attribute `chapter` with the value `one`, and not the path. Why does the answer hold two arrays?

```bash
busctl --user call $name $root org.freedesktop.Secret.Service SearchItems 'a{ss}' 1 chapter one
```

```text
aoao 1 "/org/freedesktop/secrets/collection/login/..." 0
```

### 4. Who hears about a new item?

`busctl monitor` waits here for one signal. The loop waits until the monitor is ready. Which object sends the signal, and does the signal hold the secret?

```bash
busctl --user monitor --limit-messages=1 --match="member='ItemCreated'" > "$HOME/signal" 2> "$HOME/log" &
until grep -qs Monitoring "$HOME/log"; do sleep 0.1; done
printf synthetic-two | secret-tool store --label="Exercise two" chapter two
wait
cat "$HOME/signal"
```

```text
... Type=signal ...
  Sender=:1... Path=/org/freedesktop/secrets/collection/login  Interface=org.freedesktop.Secret.Collection  Member=ItemCreated
...
  MESSAGE "o" {
          OBJECT_PATH "/org/freedesktop/secrets/collection/login/...";
  };
```

### 5. Why does the session not exist?

The first command opens a session, and the second one uses its path. Each command succeeds alone. Why does the daemon refuse the second one?

```bash
item=$(busctl --user call $name $root org.freedesktop.Secret.Service SearchItems 'a{ss}' 1 chapter one | cut -d '"' -f 2)
session=$(busctl --user call $name $root org.freedesktop.Secret.Service OpenSession sv plain s "" | cut -d '"' -f 4)
echo "$session"
busctl --user call $name "$item" org.freedesktop.Secret.Item GetSecret o "$session"
```

```text
/org/freedesktop/secrets/session/...
Call failed: the session does not exist
```

### 6. What does a client do to read a secret?

[`read_plain.py`](examples/read_plain.py) makes the same calls on one connection. Read it before you run it. Which field shows that nothing encrypted the secret?

```bash
python docs/learn/examples/read_plain.py chapter one
```

```text
session: /org/freedesktop/secrets/session/...
parameters: b''
value: b'synthetic-one'
content_type: text/plain
```

Compare your answers with [the answers](answers/01-dbus-and-objects.md).
