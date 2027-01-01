# What clients really do with the Secret Service

The draft says which calls a service has. It does not say which calls a program makes, or what the program does with an answer that it did not expect. This chapter shows both, because a keyring that follows the draft can still lose the data of a client.

## Few calls do the work

A client that reads one secret needs four steps:

1. Open a session.
2. Search for the item by its attributes.
3. Unlock the item when it is in the list of the locked ones.
4. Get the secret.

Many members of the draft stay without a call. In the recorded runs of [the clients](../clients.md), no program called `SetAlias`, `CreateCollection` or `Collection.Delete` on its own. Seahorse called the last two when a person clicked for them.

So a list of the members says little about the work that a service needs. A recording of real programs says more.

## An answer that loses data

Chromium encrypts its cookies with one key, and keeps that key in the keyring. Assume that the keyring is locked when Chromium starts. What can the service answer?

| Answer | What Chromium does |
| --- | --- |
| The unlock was dismissed | It goes on without the key. It deletes the cookies that it cannot read. |
| An error | The same |
| Nothing yet | It waits, and sends the cookies after the unlock |

The first two answers follow the draft. An early version of Cifra gave them, and the cookie was gone from the database for good. Now a prompt waits without a time limit. [ADR 0017](../adr/0017-a-prompt-waits.md) has the reasons.

The rule behind it: an answer such as "no" ends the question. A client can take it for the truth and act on it. When the service does not know the answer yet, it must not give one.

## A wait has a price

| Program | What the wait does |
| --- | --- |
| An Electron program with `safeStorage` | Its window does not react |
| NetworkManager | It gives up after 120 seconds |
| pgAdmin | It gives up after 3 seconds, and asks for another password |
| A terminal command | It prints nothing, so a person does not see why |

The service cannot repair these. It can say that somebody waits. `cifra status` counts the prompts, and the journal has a line.

## A client remembers

A library asks once and keeps the answer. libsecret keeps the label of each item. The label of a locked item is empty, so after the unlock the library still has the empty one.

A signal tells the library to ask again. But which signal? libsecret reads an item again only at `ItemChanged` with the path of that item. The draft does not say this. The source of the library and a recording of the bus showed it, and [ADR 0018](../adr/0018-a-signal-for-each-item.md) has the measurement.

## A client waits for one daemon

A client waits for a signal from the program that made its prompt. When that program ends, its prompts end too. A new daemon does not know them.

A client could look for the end of the daemon, because the bus tells it. In the recorded runs, no client acted on it. Each one waited on, also after the next unlock. So a person must end the program and start it again.

## How to find such things

- Record the bus with `busctl monitor` while the real program runs.
- Start the program at a locked keyring, at a faulty one, and without a daemon.
- Look at the data of the program after the run, and not only at its output. Chromium showed no error when the cookie was lost.
- Compare the answers with other providers. [Conformance](../conformance.md) has the differences from gnome-keyring and oo7.

## Exercises

Run `just lab` first. The daemon of the lab has no store. So these commands end it and start one with a store:

```bash
export XDG_DATA_HOME="$HOME/clients"
owner() {
  busctl --user call org.freedesktop.DBus / org.freedesktop.DBus \
    GetConnectionUnixProcessID s org.freedesktop.secrets 2> /dev/null | cut --delimiter=" " --fields=2
}
start() {
  (cifrad > "$HOME/cifrad.log" 2>&1 &)
  until cifra status > "$HOME/status" 2>&1; do sleep 0.1; done
}
stop() {
  kill "$(owner)"
  while [ "$(owner)" ]; do sleep 0.1; done
}
stop
printf 'synthetic\n' | cifra init --kdf-memory 64
start
printf 'synthetic\n' | cifra unlock
printf 'a synthetic secret' | secret-tool store --label="a label" place here
```

```text
created .../clients/cifra: keys (1 slot, Argon2id 64 MiB, 3 passes), login.collection
unlocked the keyring
```

### 1. Which calls does a lookup make?

The commands record the bus during one `secret-tool lookup`. Find the four steps of the chapter. Which one is missing, and why?

```bash
busctl --user monitor --json=short org.freedesktop.secrets > "$HOME/calls" 2> /dev/null &
monitor=$!
sleep 1
secret-tool lookup place here; echo
sleep 1
kill "$monitor"
grep '"type":"method_call"' "$HOME/calls" | grep '"path":"/org/freedesktop/secrets' |
  grep --only-matching '"member":"[A-Za-z]*"'
```

```text
a synthetic secret
"member":"GetAll"
"member":"OpenSession"
"member":"SearchItems"
"member":"GetSecrets"
```

### 2. What does a client do at a locked keyring?

`secret-tool` starts while the keyring is locked. Why does it print nothing, and what makes it go on?

```bash
cifra lock
secret-tool lookup place here > "$HOME/found" &
waiting=$!
sleep 1
cifra status | grep "^prompts"
wc --bytes < "$HOME/found"
printf 'synthetic\n' | cifra unlock
wait "$waiting"
cat "$HOME/found"; echo
```

```text
locked the keyring
prompts: 1 waiting
0
unlocked the keyring
a synthetic secret
```

### 3. Which signals tell a client to read again?

The commands record the signals of one unlock. For which object is each signal? Which one does a library need to read a label again?

```bash
cifra lock
busctl --user monitor --json=short org.freedesktop.secrets > "$HOME/signals" 2> /dev/null &
monitor=$!
sleep 1
printf 'synthetic\n' | cifra unlock
sleep 1
kill "$monitor"
grep '"type":"signal"' "$HOME/signals" | grep --only-matching '"member":"[A-Za-z]*"'
```

```text
locked the keyring
unlocked the keyring
"member":"CollectionChanged"
"member":"ItemChanged"
```

### 4. What happens when the daemon ends?

A client waits, the daemon ends, and a new one starts. The new daemon then opens the keyring. Does the client get its secret? What must a person do?

```bash
cifra lock
secret-tool lookup place here > "$HOME/found" 2> /dev/null &
waiting=$!
sleep 1
stop
start
printf 'synthetic\n' | cifra unlock
sleep 1
cifra status | grep "^prompts"
kill -0 "$waiting" && echo "the client still waits"
kill "$waiting"
secret-tool lookup place here; echo
```

```text
locked the keyring
unlocked the keyring
prompts: 0 waiting
the client still waits
a synthetic secret
```

Run `exit` to end the lab.

Compare your answers with [the answers](answers/08-what-clients-do.md).
