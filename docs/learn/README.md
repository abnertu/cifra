# Learn the Secret Service

These chapters explain the subject of the daemon to a programmer who is new to D-Bus and to cryptography.

1. [D-Bus and the objects of the Secret Service](01-dbus-and-objects.md)
2. [What the session encryption protects, and what it cannot](02-session-encryption.md)
3. [From a password to a key: Argon2id and why memory matters](03-password-to-key.md)
4. [Sealing a record: AEAD, nonces and a key hierarchy](04-sealed-records.md)
5. [Writing a file that survives a crash](05-surviving-a-crash.md)
6. [PAM, the lock screen and where a password lives](06-pam-and-the-password.md)
7. [Where secrets leak: memory, swap, core dumps and logs](07-where-secrets-leak.md)
8. [What clients really do with the Secret Service](08-what-clients-do.md)
9. [Reading the gnome-keyring file, and moving to another keyring](09-moving-to-another-keyring.md)

## Run the exercises

Each exercise has a question, a command and the output to expect. In an output, `...` stands for text that differs from run to run.

1. Run `nix develop` in a clone of the repository.
2. Run `just lab` for each chapter. It opens a shell with the daemon on a private bus.
3. Run the exercises of the chapter in their order. Later commands use the variables and items of earlier ones.
4. Compare your answers with the page in [answers](answers/).
5. Run `exit`. This deletes the items and the temporary home of the lab.

Use synthetic secrets only. The lab cannot reach your own keyring, because its bus is private and starts no other program.

Run no exercise outside of the lab, also when `just lab` fails. The lab has a build with a guard, and an installed Cifra has none.

An interactive shell also prints a line such as `[1] 4242` when a command starts or ends in the background. The outputs in the chapters leave it out.

On a system with swap, `cifra` first warns that secrets can reach it. The outputs leave out this line too. [Chapter 7](07-where-secrets-leak.md) explains swap.
