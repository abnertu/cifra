# Bring passwords in, and take them out

`cifra import` reads the keyring file of gnome-keyring. `cifra export` writes the passwords of Cifra into a running gnome-keyring, for a move to another keyring.

**Do not use this page with real passwords yet.** Until the gates of [ADR 0008](adr/0008-gates-for-real-secrets.md) pass, `cifra` refuses your keyring files and the bus of your session, with status 4.

Both commands print counts and IDs of items. They print no label, attribute or secret.

Both hold each secret in memory that the system can write to swap. So this page starts them with `systemd-run`, in a scope that gets no swap. The scope needs the user manager of systemd. A secret or a key of `cifra verify`, `cifra recover` and `cifra change-password` can reach swap too ([Threat model](threat-model.md#known-exposures-of-the-design)). Start them in the same way when your swap has no encryption.

## Bring passwords in

Import before the first unlock with Cifra. That unlock makes an empty store, and the import refuses a store that exists.

1. Close each application that keeps a password.
2. Import the file, and type its password:

   ```bash
   systemd-run --user --scope -p MemorySwapMax=0 cifra import ~/.local/share/keyrings/login.keyring
   ```

   With `--dry-run`, the command writes nothing and prints the counts.
3. After the first unlock with Cifra, compare the file with the store:

   ```bash
   systemd-run --user --scope -p MemorySwapMax=0 cifra import --verify ~/.local/share/keyrings/login.keyring
   ```

4. Start the applications when this shows `different: 0` and `missing: 0`.

What the results mean:

- `only in Cifra` counts the passwords that a program stored since the import.
- An `unknown record` or an `item above a limit` stops the import. No store is then made.
- `missing` above 0 directly after the import means that a program stored a password in gnome-keyring too late. Sign in again with that program.
- `stale password` in `cifra status` means that the file had another password than your login. Run `cifra repair-password`, and compare before the next lock of the screen.

The import never changes the old file, and no command of Cifra deletes it. Its key derivation is weaker than that of Cifra, and it opens with the first password of the store. Delete it and its copies when you no longer need them.

## Take passwords out

A password that a program stores in Cifra is only in Cifra until an export. **Today the export accepts only gnome-keyring as its target.**

It needs these conditions:

- gnome-keyring runs on the bus of your session and owns the names `org.freedesktop.secrets` and `org.gnome.keyring`. So the daemon of Cifra must not own the first name.
- Its keyring `login` is open, and is the default one.

The export reads the files of the store itself and needs no daemon of Cifra.

1. Close each application that keeps a password.
2. Export, and type the password that opens Cifra:

   ```bash
   systemd-run --user --scope -p MemorySwapMax=0 cifra export --to-service
   ```

3. Run the whole command of step 2 again. It must show `updated: 0` and `added: 0`.

- The export deletes nothing in gnome-keyring, and a newer secret there stays. [ADR 0020](adr/0020-export-into-gnome-keyring.md) has the rules.
- The times and the content types do not go over.
- Each item that it writes takes about a second.
- The store stays as it is.
- When a file of the store is refused, `cifra recover` lists the older ones.
