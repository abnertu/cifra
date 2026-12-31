# PAM and the user units

With two PAM lines, the password of the lock screen opens the keyring, and `passwd` gives the keyring the new password. Two user units start the daemon. This document has the place of each line, the NixOS settings and the limits.

Only the package `fixture` has the units and the PAM files, and only test machines install it. The default package has neither until the gates of [ADR 0008](adr/0008-gates-for-real-secrets.md) pass.

## The lines

`share/cifra/pam/` of the package has two files with the path of `cifra` filled in:

| File | Content | Place |
| --- | --- | --- |
| `lock` | One `auth` line | The PAM service of the lock screen, after `auth requisite pam_unix.so` |
| `passwd` | The whole stack for Arch Linux | `/etc/pam.d/passwd` |

- Put the `auth` line only into the service of the lock screen, and the `password` line only into `passwd`. `login`, `sudo`, `su`, SSH and `system-auth` get no line.
- Keep `optional` for both lines, and keep them after the check of the password. PAM then ignores the result of the helper.
- Keep `requisite` for `pam_unix`. After a rejected password, `required` would let `pam_exec` ask for a password again and give that one to the helper.
- In a service that checks another account, such as `su`, the helper sends nothing ([Control socket](control-socket.md#the-helper-for-pam)).

### Arch Linux

`/etc/pam.d/passwd` normally includes `system-auth` for its `password` lines. The file of the package has those lines itself, because only the control of `pam_unix` differs.

`passwd` then does not follow a later change of the `password` lines in `system-auth`, such as a policy module of an administrator. Compare both files after an update of the package `pambase`.

### NixOS

NixOS writes the stack of `passwd` itself. `pam_unix` is `sufficient` there, which ends the stack before a later line. The check `login-unlock` uses these settings, where `helper` is the path of `cifra`:

```nix
{
  security.pam.services = {
    lock.text = ''
      auth requisite pam_unix.so
      auth optional pam_exec.so expose_authtok quiet ${helper} unlock --pam
    '';
    passwd.rules.password = {
      unix.control = lib.mkForce "requisite";
      cifra = {
        order = 99999;
        control = "optional";
        modulePath = "pam_exec.so";
        args = [ "expose_authtok" "stdout" "quiet" helper "add-password" "--pam" ];
      };
    };
  };
}
```

## The units

- `cifra.socket` listens at `$XDG_RUNTIME_DIR/cifra/control`. Before that, it makes the directory of the store.
- `cifra.service` starts with the first connection to that socket, or with the first call of `org.freedesktop.secrets`. The keyring is locked then. While the name or the store is not free, [the daemon waits](control-socket.md#a-daemon-that-waits).
- The service runs in a sandbox. It writes only below the data directory, and it opens only Unix sockets. It cannot read `keyrings` in the data directory, where gnome-keyring keeps its files.
- After a crash, systemd starts the service again, and the keyring is locked. After 5 starts within 10 seconds, systemd stops that. Run `systemctl --user reset-failed cifra.service cifra.socket`, and then `systemctl --user start cifra.socket`.

## Limits

- A fault of the helper, of the daemon or of the store changes no result of PAM. It can delay the lock screen and `passwd` by at most 20 seconds, the limit of the helper. The check `login-faults` runs six such faults.
- A login on a terminal, by SSH or in a greeter does not open the keyring. The first unlock of the screen does.
- `pam_exec` cuts a password after 511 bytes, and `cifra unlock` sends the whole one. So `cifra unlock` does not open a keyring that the lock screen made with a longer password.
- The units take the data directory from the environment that starts the user manager, and `~/.local/share` without one. They do not see `XDG_DATA_HOME` from `~/.config/environment.d`, but the programs of the session do. `cifra recover` would then look in another directory than the daemon. `cifra status` prints the directory of the daemon.
- `cifra verify --repair`, `cifra recover` and `cifra change-password` need the store for themselves. Stop `cifra.service` first. A later call of a client starts the daemon again, and it waits until the command ends.
