<!-- `just docs` generates this file. Do not edit it. -->

# Command line

## cifra

```text
Make a store for secrets, check it, change its password, and open the keyring of the daemon.

Use synthetic secrets only. No part of the code has an independent audit.

The store is the directory `cifra` in `$XDG_DATA_HOME`, or in `~/.local/share` without that variable. Each password is one line of standard input. A terminal does not show it.

Exit status: 0 after success, 1 after a fault, 2 for a wrong option, 4 when this build refuses the keyring file or the bus of a user, 5 for a wrong password, 6 when a file of the store is refused, `keys.copy` is not the same as `keys`, or `status` has a line that needs a person, or `import` finds an item that it cannot carry or that differs, 8 when the daemon gave no answer in time.

Usage: cifra <COMMAND>

Commands:
  init             Make a store with one password and the empty collection `login`
  import           Make a store with the items of a keyring file of gnome-keyring
  export           Write the items of the store into another keyring, and delete nothing there
  verify           Open each file of the store, and print its state
  change-password  Replace a password. The first line of the input is the old one, the second line the new one
  add-password     Let the password of the login open the keyring too. `passwd` runs this through PAM
  repair-password  Open the keyring when the password of the login changed without it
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

The data directory must be absent or empty. It can also hold what a creation left that stopped before its key file.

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

### cifra import

```text
Make a store with the items of a keyring file of gnome-keyring.

The password of the file becomes that of the store. Nothing writes to the file. The data directory must be absent or empty, and a daemon must not run on it.

The store gets each item with its label, attributes, secret and both times, or no store is made. A record that this program does not know stops the import. Access lists and a lock timeout stay behind, and the output counts them.

The output holds no label, no attribute and no secret. At the end, the command compares the file with the store, as `--verify` does.

Usage: cifra import [OPTIONS] <FILE>

Arguments:
  <FILE>
          The keyring file, such as a copy of `login.keyring`

Options:
      --dry-run
          Check the file and print the counts, without a store

      --verify
          Compare the file with the store that an import made, and change nothing.

          Exits with 6 when an item is different or missing, and prints its IDs. A daemon that runs must serve the same store, open and with the same items.

      --kdf-memory <MiB>
          The memory of the password hash

          [default: 256]

      --kdf-passes <N>
          The passes of the password hash over its memory

          [default: 3]

  -h, --help
          Print help (see a summary with '-h')
```

### cifra export

```text
Write the items of the store into another keyring, and delete nothing there.

The target must be gnome-keyring, with its keyring `login` open and as the default one. This command only reads the store. It needs no daemon of Cifra, and it takes no lock.

An item of the target with equal attributes gets the secret and the label of the store when those are newer. The target keeps its own secret when that one is newer, and each item that the store does not have. A stopped command can run again.

The output holds no label, no attribute and no secret. It shows the item IDs of each secret that is newer in the target.

Usage: cifra export --to-service

Options:
      --to-service
          Write to the program that owns org.freedesktop.secrets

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

The daemon must not run, because it holds the store. For a keyring that follows the login, use `passwd`.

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

### cifra add-password

```text
Let the password of the login open the keyring too. `passwd` runs this through PAM

Usage: cifra add-password --pam

Options:
      --pam   Read the password that `pam_exec` gives, and print one line when the keyring does not take it
  -h, --help  Print help
```

### cifra repair-password

```text
Open the keyring when the password of the login changed without it.

The first line of the input is the last password that opened the keyring, the second line the password of the login. Both open the store until the next unlock of the screen. So a mistyped password costs nothing, and the command can run again.

If nobody knows the old password, move the directory of the store to another place, restart the daemon, and unlock the screen. This makes an empty store. The old one opens again when its password comes back.

Usage: cifra repair-password

Options:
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

An unlock of an open keyring checks the password. Without `--pam`, it changes no file.

Usage: cifra unlock [OPTIONS]

Options:
      --pam
          Read the password of the login that `pam_exec` gives, and print nothing.

          This makes the store when there is none. A password that opens the store stays as the only one. An open keyring takes one that it does not know, and the next unlock removes the others.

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

      --listen-on-stdin
          Take the control socket from standard input, as a unit with `StandardInput=socket` passes it. The daemon then waits while another program owns org.freedesktop.secrets or holds the store

      --make-directory
          Make the directory of the store and the directories above it, and end

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```
