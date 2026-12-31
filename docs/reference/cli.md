<!-- `just docs` generates this file. Do not edit it. -->

# Command line

## cifra

```text
Make a store for secrets, check it, change its password, and open the keyring of the daemon.

Use synthetic secrets only. No part of the code has an independent audit.

The store is the directory `cifra` in `$XDG_DATA_HOME`, or in `~/.local/share` without that variable. Each password is one line of standard input. A terminal does not show it.

Exit status: 0 after success, 1 after a fault, 2 for a wrong option, 5 for a wrong password, 6 when a file of the store is refused, `keys.copy` is not the same as `keys`, or `status` has a line that needs a person.

Usage: cifra <COMMAND>

Commands:
  init             Make a store with one password and the empty collection `login`
  verify           Open each file of the store, and print its state
  change-password  Replace a password. The first line of the input is the old one, the second line the new one
  recover          Bring back an older generation of a collection. Without a file, list what is there
  unlock           Open the keyring of the daemon with a password
  lock             Lock the keyring of the daemon. It then holds no key and no secret of the store
  status           Print the state of the daemon and of its store
  help             Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

### cifra init

```text
Make a store with one password and the empty collection `login`.

The data directory must be absent or empty.

Usage: cifra init [OPTIONS]

Options:
      --kdf-memory <MiB>
          The memory of the password hash

          [default: 256]

      --kdf-passes <N>
          The passes of the password hash over its memory

          [default: 3]

  -h, --help
          Print help (see a summary with '-h')
```

### cifra verify

```text
Open each file of the store, and print its state.

The output holds no label, no attribute and no secret.

Usage: cifra verify [OPTIONS]

Options:
      --no-password
          Read no password, and run only the checks that need none

      --repair
          Write the key file that opened over the other one, unless both are the same.

          This writes nothing while the system cannot read `keys`, because the error can pass and `keys.copy` can be older. To use `keys.copy`, move `keys` away first.

  -h, --help
          Print help (see a summary with '-h')
```

### cifra change-password

```text
Replace a password. The first line of the input is the old one, the second line the new one.

The collections stay as they are. An old copy of the key file still opens with the old password.

The daemon must not run, because it holds the store.

Usage: cifra change-password [OPTIONS]

Options:
      --kdf-memory <MiB>
          The memory of the password hash

          [default: 256]

      --kdf-passes <N>
          The passes of the password hash over its memory

          [default: 3]

  -h, --help
          Print help (see a summary with '-h')
```

### cifra recover

```text
Bring back an older generation of a collection. Without a file, list what is there.

The list has the current file of each collection and its history. Each line shows the generation, the number of items and the time of the last change, or why the file is refused. The output holds no label, no attribute and no secret.

The current file keeps its bytes. A whole one becomes a snapshot, so a `recover` of that snapshot goes back. A broken one becomes `<name>.collection.refused.<n>`, and nothing removes it.

The daemon must not run, because it holds the store.

Usage: cifra recover [FILE]

Arguments:
  [FILE]
          The file to bring back, such as `login.collection.prev`

Options:
  -h, --help
          Print help (see a summary with '-h')
```

### cifra unlock

```text
Open the keyring of the daemon with a password.

An unlock of an open keyring checks the password and changes nothing.

Usage: cifra unlock

Options:
  -h, --help
          Print help (see a summary with '-h')
```

### cifra lock

```text
Lock the keyring of the daemon. It then holds no key and no secret of the store

Usage: cifra lock

Options:
  -h, --help  Print help
```

### cifra status

```text
Print the state of the daemon and of its store.

The last line counts the lines that need a person. The output holds no label, no attribute and no secret. Without a daemon, it prints the state of each file and exits with 1.

Usage: cifra status

Options:
  -h, --help
          Print help (see a summary with '-h')
```

## cifrad

```text
Provide the Secret Service API to the programs of a session.

The collection `login` lives in the store that `cifra init` made, and starts locked. Run `cifra unlock` to open it, and `cifra status` for its state.

Exit status: 0 after a signal, 1 after a fault, 2 for a wrong option, 3 when another program owns org.freedesktop.secrets, 4 when the bus belongs to a login session, 7 when another program holds the store or the control socket.

Usage: cifrad [OPTIONS]

Options:
      --ephemeral
          Keep the secrets in memory only, and lose them at the end. This reads no store and opens no control socket

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```
