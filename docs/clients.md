# The clients

This page tells what each client does while the keyring is locked. Each result comes from a run on a private bus or in a virtual machine, with synthetic secrets.

## When a program waits

A client that needs a locked keyring waits until the keyring opens. pgAdmin and NetworkManager give up after some time. The daemon shows no dialog. The journal has one line about it, and `cifra status` counts the prompts that wait.

To let the program go on, lock the screen and unlock it, or run `cifra unlock`. When it still waits, run `cifra status`. It names a fault of the store and the way out.

| Client | Version | At a locked keyring |
| --- | --- | --- |
| Chromium | 159.0.8154.112 | It waits, and sends no cookie before the unlock. After 10 minutes, its cookie was still there. |
| Electron `safeStorage` | 45.8.2 | It waits. The call stops the main thread, so the window does not react. |
| Git with libsecret | libsecret 0.21.8.2 | It waits |
| Git Credential Manager | 2.7.3 | It waits |
| `secret-tool lookup` and `store` | libsecret 0.21.8.2 | It waits |
| Python `secretstorage` and `keyring` | The versions in `flake.lock` | It waits |
| qtkeychain with libsecret | 0.16.0 | It waits |
| Remmina | 1.4.43 | It waits |
| pgAdmin | 9.18 | It gives up after 3 seconds, and asks for a master password. |
| NetworkManager with its applet | 1.56.0, applet 1.36.0 | It waits for 120 seconds. Then the connection fails, and a person starts it again. |

- Electron on Hyprland takes the Secret Service only with `--password-store=gnome-libsecret`. Without this option, `safeStorage` reports that it has no encryption. Chromium needs no option.
- The Electron of Vesktop stands for Vesktop in the table. Vesktop itself needs an account, so no run shows its items.
- Chromium gives each call 3 seconds. In a virtual machine with six busy processes, the first call to a daemon that did not run took 172 milliseconds.
- Chromium 159 also asks the Secret portal for a key, and by default protects no data with it. With the flag `kSecretPortalKeyProviderUseForEncryption`, its data needs the program behind the portal.
- Start pgAdmin after the unlock. When it asks for a master password, end it without an answer, unlock the keyring and start it again. It then connected with its saved password.
- pgAdmin 9.18 from nixpkgs never uses a keyring. It looks for one with a second Python, and that one does not find the module `keyring`. The runs here set `PYTHONPATH` for it.
- In Seahorse, a person cannot make or delete a keyring. Seahorse shows the error of the daemon, and each item stays.
- Seahorse 47.0.1 shows no labels while the keyring is locked, and shows them after the unlock. The closed padlock at the collection stays until its next start.

## When the store has a fault

While `login` is [stopped](durability.md#why-a-stopped-collection-answers-an-error), Chromium waits as at a locked keyring and keeps its cookies. So do `secretstorage` and `keyring`. The clients with libsecret search first, and the search ends with an error. `secret-tool` prints `stopped: run cifra status`.

When the collection is whole again and open, a program with libsecret that ran all the time sees it as open. So does `secretstorage`.

## When the daemon ends

A client that waits does not go on when a new daemon starts, also not after an unlock. After a kill, a new start and an unlock, each client of the run still waited. The run had no Remmina, no pgAdmin and no NetworkManager. End the program and start it again.

Chromium kept its cookie in this case, and sent it after its next start.
