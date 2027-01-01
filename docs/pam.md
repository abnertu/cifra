# PAM and the user units

With two PAM lines, the password of the lock screen opens the keyring, and `passwd` gives the keyring the new password. Two user units start the daemon. This document has the place of each line, the NixOS settings and the limits.

Only the package `fixture` has the units and the PAM files, and only test machines install it. The default package has neither until the gates of [ADR 0008](adr/0008-gates-for-real-secrets.md) pass.

## The lines

`share/cifra/pam/` of the package has two files with the path of `cifra` filled in:

| File | Content | Place |
| --- | --- | --- |
| `lock` | One `auth` line | The PAM service of the lock screen, after `auth requisite pam_unix.so` |
| `passwd` | The whole stack for Arch Linux | `/etc/pam.d/passwd` |

- Put the `auth` line only into the service of the lock screen.
- Put the `password` line only into `passwd`. `login`, `sudo`, `su`, SSH and `system-auth` get no line.
- Keep `optional` for both lines, and keep them after the check of the password. PAM then ignores the result of the helper.
- Keep `requisite` for `pam_unix`, and the line of the helper after it. PAM then ends before the helper when the password is wrong.
- Let no module between the two ask for another text, such as a one-time code. The helper gets the last text that was typed.
- In a service that checks another account, such as `su`, the helper sends nothing ([Control socket](control-socket.md#the-helper-for-pam)).

The daemon cannot check what the helper sends. An open keyring takes each unknown text as the new password of the login, and it is normally open behind a locked screen. With each of these stacks, a text that is not the password of the login opens the store. It opens the store on the disk until the next unlock with the right password, and a backup of that time for good:

- `pam_unix` with `required`. After a rejected password, `pam_exec` then asks for a password again and gives that one to the helper.
- The line of the helper before `pam_unix`.
- A one-time code as the last text.

`cifra status` shows this only as one more slot in the line `keys`.

### Arch Linux

`/etc/pam.d/passwd` normally includes `system-auth` for its `password` lines. The file of the package has those lines itself, because only the control of `pam_unix` differs.

`passwd` then does not follow a later change of the `password` lines in `system-auth`, such as a policy module of an administrator. The package `shadow` owns `/etc/pam.d/passwd`, so its update writes a new version to `passwd.pacnew`. The package `pambase` owns `system-auth`. Compare the files after an update of one of these packages.

### NixOS

NixOS writes the stack of `passwd` itself. `pam_unix` is `sufficient` there, which ends the stack before a later line.

[`nix/pam.nix`](../nix/pam.nix) makes the NixOS settings from the two files: `lock` is the text of the `auth` line, and `passwdRule` is the rule for `passwd`. [`nix/login.nix`](../nix/login.nix) uses both for the check `login-unlock`:

1. Append `lock` to the text of the service of the lock screen.
2. Set the control of the rule `unix` of `passwd` to `requisite`.
3. Add `passwdRule` to the `password` rules of `passwd`, with an order after each other rule.

## The units

- `cifra.socket` listens at `$XDG_RUNTIME_DIR/cifra/control`. Before that, it makes the directory of the store.
- `cifra.service` starts with the first connection to that socket, or with the first call of `org.freedesktop.secrets`. The keyring is locked then. While the name or the store is not free, [the daemon waits](control-socket.md#a-daemon-that-waits).
- When `cifra status` shows `waiting: name-taken`, another program owns the name:
  1. Stop the unit of that program. The daemon then takes the name.
  2. Mask that unit, so that it does not start again.
- The service runs in a sandbox with an empty root. Only these paths are in it:
  - The bus of the session, the sockets of the journal and `/etc/passwd`.
  - `$XDG_DATA_HOME`, without `keyrings`, where gnome-keyring keeps its files. Only the directory of the store, `$XDG_DATA_HOME/cifra`, can be written.
  - `/nix/store`, `/proc`, `/sys` and a small `/dev` without the terminals.
- The service cannot read a key in a keyring of the kernel, such as a ticket of Kerberos.
- `$XDG_DATA_HOME` must be below `/home`. The service does not start with another place, or when the kernel gives no user namespace.
- A deployment by Home Manager keeps the running daemon, because both units have `X-SwitchMethod=keep-old`. `sd-switch` 0.6.3 honors this key. A restart would lock the keyring, and a client at a prompt would wait without an end. The new build starts with the next user manager, which comes after a logout of each session. `loginctl enable-linger` keeps the old one until the next boot.
- The sandbox needs the directory of the store at each start. After you move that directory away, run `systemctl --user restart cifra.socket`, which makes a new one.
- 2 seconds after a crash, systemd starts the service again, and the keyring is locked. `journalctl --user --unit=cifra.service` shows why the service ended.

### A service that fails at each start

An example is a store whose directory is away.

- systemd waits longer before each new start: 2, 3 and 6 seconds, and then 10 seconds. It never stops trying, so the daemon comes back within 10 seconds after the repair.
- Each crash since the last start by a person counts, also one of last week. `systemctl --user restart cifra.service` starts the service at once, and with the short waits again.
- The helper waits for a start for up to 20 seconds, so an unlock of the screen just after a crash still opens the keyring.
- While each start fails, each unlock of the screen and each `passwd` takes 20 seconds longer. Each start writes a few lines to the journal.
- To stop the starts, run `systemctl --user stop cifra.socket cifra.service`. The lock screen then has no delay, and the keyring stays away until the next login. `systemctl --user start cifra.socket` brings it back earlier.

## Limits

- A fault of the helper, of the daemon or of the store changes no result of PAM. It can delay the lock screen and `passwd` by at most 20 seconds, the limit of the helper. The check `login-faults` runs six such faults.
- A login on a terminal, by SSH or in a greeter does not open the keyring. The first unlock of the screen does.
- Only the service `passwd` tells the keyring of a new password. An expired password that `login` changes, `chpasswd` and `usermod --password` do not. The next unlock of the screen then gives `stale password`, and [`cifra repair-password`](control-socket.md#when-the-keyring-has-another-password) brings both in step.
- A lock of the screen and a suspend do not lock the keyring. `cifra lock` does.
- The keyring stays open while the user manager runs. With lingering or a second session, that is also after a logout.
- `pam_exec` cuts a password after 511 bytes, and `cifra unlock` sends the whole one. So `cifra unlock` does not open a keyring that the lock screen made with a longer password.
- The units take `XDG_DATA_HOME` from the environment that starts the user manager, and `~/.local/share` without one. They do not see `XDG_DATA_HOME` from `~/.config/environment.d`, but the programs of the session do. `cifra recover` would then look in another directory than the daemon. `cifra status` prints the directory of the daemon.
- `cifra verify --repair`, `cifra recover` and `cifra change-password` need the store for themselves. Stop `cifra.service` first. A later call of a client starts the daemon again, and it waits until the command ends.
