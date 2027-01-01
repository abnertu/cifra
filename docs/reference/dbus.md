<!-- `just docs` generates this file. Do not edit it. -->

# D-Bus interfaces

The daemon serves these interfaces of the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/) under the name `org.freedesktop.secrets`. The types are [D-Bus signatures](https://dbus.freedesktop.org/doc/dbus-specification.html#type-system).

## Collection

Interface `org.freedesktop.Secret.Collection`, at each object below `/org/freedesktop/secrets/aliases` and at each object below `/org/freedesktop/secrets/collection`.

### Collection.Delete

Always answer `NotSupported`.

| Argument | Type | Direction |
| -------- | ---- | --------- |
| `prompt` | `o`  | out       |

### Collection.SearchItems

Find the items of this collection that have each of the attributes. The newest one comes first.

| Argument     | Type    | Direction |
| ------------ | ------- | --------- |
| `attributes` | `a{ss}` | in        |
| `results`    | `ao`    | out       |

### Collection.CreateItem

Store a secret. With `replace`, it takes the place of an item that has exactly the same attributes.

The properties `org.freedesktop.Secret.Item.Label` and `org.freedesktop.Secret.Item.Attributes` describe the item. The daemon ignores each other one.

| Argument     | Type       | Direction |
| ------------ | ---------- | --------- |
| `properties` | `a{sv}`    | in        |
| `secret`     | `(oayays)` | in        |
| `replace`    | `b`        | in        |
| `item`       | `o`        | out       |
| `prompt`     | `o`        | out       |

### Collection.ItemCreated

The collection has a new item.

| Argument | Type |
| -------- | ---- |
| `item`   | `o`  |

### Collection.ItemDeleted

An item was deleted.

| Argument | Type |
| -------- | ---- |
| `item`   | `o`  |

### Collection.ItemChanged

The label, the attributes or the secret of an item changed. An unlock sends it for each item, because a client can read the label again.

| Argument | Type |
| -------- | ---- |
| `item`   | `o`  |

### Collection.Created

The time of the creation, in seconds since 1970.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `t`  | read   | `const`            |

### Collection.Items

The paths of the items, the oldest first.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `ao` | read   | `false`            |

### Collection.Label

The label that a program shows.

| Type | Access    | EmitsChangedSignal |
| ---- | --------- | ------------------ |
| `s`  | readwrite | `true`             |

### Collection.Locked

Whether the collection refuses its secrets and each change.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `b`  | read   | `false`            |

### Collection.Modified

The time of the last change, in seconds since 1970.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `t`  | read   | `false`            |

## Item

Interface `org.freedesktop.Secret.Item`, at each object below `/org/freedesktop/secrets/collection`.

### Item.Delete

Delete the item. This needs no prompt, so the answer is `/`.

| Argument | Type | Direction |
| -------- | ---- | --------- |
| `prompt` | `o`  | out       |

### Item.GetSecret

Return the secret, encoded for the session.

| Argument  | Type       | Direction |
| --------- | ---------- | --------- |
| `session` | `o`        | in        |
| `secret`  | `(oayays)` | out       |

### Item.SetSecret

Replace the secret.

| Argument | Type       | Direction |
| -------- | ---------- | --------- |
| `secret` | `(oayays)` | in        |

### Item.Attributes

The names and values that find the item. They are not secret.

| Type    | Access    | EmitsChangedSignal |
| ------- | --------- | ------------------ |
| `a{ss}` | readwrite | `true`             |

### Item.Created

The time of the creation, in seconds since 1970.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `t`  | read   | `const`            |

### Item.Label

The label that a program shows.

| Type | Access    | EmitsChangedSignal |
| ---- | --------- | ------------------ |
| `s`  | readwrite | `true`             |

### Item.Locked

Whether the collection of the item is locked.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `b`  | read   | `false`            |

### Item.Modified

The time of the last change, in seconds since 1970.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `t`  | read   | `false`            |

## Prompt

Interface `org.freedesktop.Secret.Prompt`, at each object below `/org/freedesktop/secrets/prompt`.

### Prompt.Prompt

Wait for the unlock of the screen or for `cifra unlock`. The daemon shows no dialog, and the wait has no time limit. `Completed` comes at the first unlock that opens one of the objects.

| Argument    | Type | Direction |
| ----------- | ---- | --------- |
| `window_id` | `s`  | in        |

### Prompt.Dismiss

Dismiss the prompt.

### Prompt.Completed

The prompt ended, and its object is gone. The result holds the objects that are open, with the paths of `Unlock`.

| Argument    | Type |
| ----------- | ---- |
| `dismissed` | `b`  |
| `result`    | `v`  |

## Service

Interface `org.freedesktop.Secret.Service`, at `/org/freedesktop/secrets`.

### Service.OpenSession

Open a session, which encodes the secrets on the bus. It ends with its client.

The algorithm `plain` takes and returns an empty string. The algorithm `dh-ietf1024-sha256-aes128-cbc-pkcs7` takes and returns a public key as bytes.

A client can have 4096 open sessions. A further one gets `LimitsExceeded`.

| Argument    | Type | Direction |
| ----------- | ---- | --------- |
| `algorithm` | `s`  | in        |
| `input`     | `v`  | in        |
| `output`    | `v`  | out       |
| `result`    | `o`  | out       |

### Service.CreateCollection

Return the collection that has the alias, and set the given properties on it.

The daemon cannot create another collection yet, and then answers `NotSupported`.

| Argument     | Type    | Direction |
| ------------ | ------- | --------- |
| `properties` | `a{sv}` | in        |
| `alias`      | `s`     | in        |
| `collection` | `o`     | out       |
| `prompt`     | `o`     | out       |

### Service.SearchItems

Find the items of all collections that have each of the attributes. The newest one comes first.

While a file of the store has a fault, the answer is `IOError` and no empty list. A client would otherwise take the fault for a new keyring.

| Argument     | Type    | Direction |
| ------------ | ------- | --------- |
| `attributes` | `a{ss}` | in        |
| `unlocked`   | `ao`    | out       |
| `locked`     | `ao`    | out       |

### Service.Unlock

Return the objects that are open. A prompt covers the others.

The answer leaves out a path without an object. A stopped collection gives a prompt for each path below it. The prompt names each path only once. A client can have 4096 open prompts, and a further one gets `LimitsExceeded`.

| Argument   | Type | Direction |
| ---------- | ---- | --------- |
| `objects`  | `ao` | in        |
| `unlocked` | `ao` | out       |
| `prompt`   | `o`  | out       |

### Service.Lock

Lock the collections, or the collections of the items. No lock needs a prompt.

The collection `session` stays open. The answer leaves it out, and also a path without an object.

| Argument  | Type | Direction |
| --------- | ---- | --------- |
| `objects` | `ao` | in        |
| `locked`  | `ao` | out       |
| `prompt`  | `o`  | out       |

### Service.GetSecrets

Return the secrets of several items, encoded for the session.

The answer leaves out a locked item, and also a path without an item. While a file of the store has a fault, the answer is `IOError`.

| Argument  | Type           | Direction |
| --------- | -------------- | --------- |
| `items`   | `ao`           | in        |
| `session` | `o`            | in        |
| `secrets` | `a{o(oayays)}` | out       |

### Service.ReadAlias

Return the collection with the alias, or `/` when no collection has it. A collection whose file has a fault keeps its alias.

| Argument     | Type | Direction |
| ------------ | ---- | --------- |
| `name`       | `s`  | in        |
| `collection` | `o`  | out       |

### Service.SetAlias

Always answer `NotSupported`. The alias `default` belongs to the collection `login`, and the alias `session` to the collection `session`.

| Argument     | Type | Direction |
| ------------ | ---- | --------- |
| `name`       | `s`  | in        |
| `collection` | `o`  | in        |

### Service.CollectionCreated

The daemon serves a collection again whose file had a fault. It creates none yet.

| Argument     | Type |
| ------------ | ---- |
| `collection` | `o`  |

### Service.CollectionDeleted

The daemon stopped a collection, because its file has a fault. It deletes none yet.

| Argument     | Type |
| ------------ | ---- |
| `collection` | `o`  |

### Service.CollectionChanged

The label or the lock of a collection changed.

| Argument     | Type |
| ------------ | ---- |
| `collection` | `o`  |

### Service.Collections

The paths of the collections. One whose file has a fault is not among them.

| Type | Access | EmitsChangedSignal |
| ---- | ------ | ------------------ |
| `ao` | read   | `false`            |

## Session

Interface `org.freedesktop.Secret.Session`, at each object below `/org/freedesktop/secrets/session`.

### Session.Close

Close the session. Only its client can do that.
