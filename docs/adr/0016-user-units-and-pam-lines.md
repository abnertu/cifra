# 0016: Let systemd start the daemon, and PAM send the password

Status: accepted, 2026-12-31

## Context

The first unlock of the screen comes from PAM, and the first call of a client can come before it. Another keyring can own the name, and `cifra recover` can hold the store. A daemon that ends in such a case loses the next request, and a PAM line that fails keeps a person out.

## Decisions

### No result of Cifra changes a result of PAM

- Both lines have the control `optional` and stand after the check of the password.
- `pam_unix` has the control `requisite` in `passwd`. After a rejected password, `required` lets `pam_exec` ask for a password again, and the helper then sends one that the login does not have.
- Only the lock screen and `passwd` get a line. In `login`, `sudo`, `su` and `system-auth`, each fault would delay more programs and no keyring would open earlier.
- On Arch Linux, `passwd` gets a file of its own. A change in `system-auth` would reach each service that includes it.

### A socket and a D-Bus file start the daemon

The socket starts it for the lock screen, and the D-Bus file for a client. Without the D-Bus file, the bus starts another installed keyring at the first call, and that one keeps the name.

The program in `Exec=` of that file only fails. A bus without systemd would otherwise start a daemon outside of the sandbox.

### The listening socket comes as standard input

systemd can pass a socket as a numbered descriptor or as standard input. A numbered one needs `unsafe` code or a further crate.

### The daemon waits, and does not end

A daemon that ends while the name is taken would start again with each client. So it stays, opens no file of the store, and answers each call at once with an error. `status` names the cause.

### The units have no start limit

By default, systemd starts a unit at most 5 times within 10 seconds, and after 100 milliseconds each time. A fault that lasts one second would then stop `cifra.service` and `cifra.socket`, and the keyring would be gone until the next login. Restarts by a person or by an update count too.

So both units have no limit. A daemon that fails at each start would then write to the journal without an end, and each unlock of the screen would wait for it. Two rules limit that:

- The wait before a new start grows from 2 seconds to 10 seconds.
- The helper of PAM asks for 20 seconds whether the daemon answers, and sends the password only after an answer. So it covers the longest wait of systemd. A keyring that stays locked is worse than one slow unlock.

[The units](../pam.md#a-service-that-fails-at-each-start) has the command that stops the starts.

### The sandbox keeps each directive of the list

A NixOS machine and an Arch Linux container showed that the daemon can write, link, lock and serve with each directive in `nix/sandbox.nix`.

- The root is empty, and `nix/sandbox.nix` and the unit name each path in it. A list of hidden paths would miss the next socket in `/run` or `/tmp`.
- The daemon sees the whole of `$XDG_DATA_HOME`, except `keyrings`. With its own directory alone, it would not see that a person moved the store away, and would write on into it.
- The daemon writes only to the directory of the store. The rest of `$XDG_DATA_HOME` holds units and D-Bus files, which the session starts outside of the sandbox.
- `cifra.socket` makes the directory of the store. The service cannot do it, because its sandbox needs the directory first.
- The check `login-units` runs a probe with these directives. Without one of them, the probe reaches something more. Only `SystemCallArchitectures` has no such evidence, because the probe has no program of another architecture.

## Consequences

- A login on a terminal, by SSH or in a greeter does not open the keyring.
- `Type=exec` reports a start as good before the daemon owns its name. `cifra status` has the real state.
- `passwd` on Arch Linux does not follow a later change of `system-auth`.
- The package `default` has the units and the PAM files. The package `guarded` has neither, because its daemon refuses a login session.
