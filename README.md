<!-- Markdown has no centered block and no image width. -->
<!-- rumdl-disable MD033 MD041 -->
<div align="center">

<img src="docs/assets/mascot.svg" width="120" alt="The mascot of Cifra, an animal in the form of a padlock">

# Cifra

An encrypted keyring for the passwords of your Linux applications.

[![Validate](https://github.com/abnertu/cifra/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/abnertu/cifra/actions/workflows/validate.yml?query=branch%3Amain)

</div>
<!-- rumdl-enable MD033 MD041 -->

**No independent audit.** No independent expert reviewed the code, and a fault can lose or expose your passwords. Agents made both security reviews, and the long test run took 2 days ([ADR 0008](docs/adr/0008-gates-for-real-secrets.md)). [gnome-keyring](https://gitlab.gnome.org/GNOME/gnome-keyring) and [oo7](https://github.com/linux-credentials/oo7) provide the same API.

## Goal

Programs such as Git and Chromium store passwords through the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/). Cifra provides that API and opens the keyring with the password of the lock screen.

It is made for window managers such as Hyprland and Sway, which have no keyring of their own. GNOME and KDE Plasma have one.

It protects stored secrets against a stolen disk and against a crash. It cannot protect them against another program of the same user while the keyring is open. The [threat model](docs/threat-model.md) gives the details.

The project also teaches its subject, in [chapters with exercises](docs/learn/).

## Install

Install [Nix](https://nixos.org/download/) with flakes, and build the programs from a clone:

```bash
git clone https://github.com/abnertu/cifra
cd cifra
nix build
```

The build installs nothing. It puts `cifrad` and `cifra` into `result/bin`, and two user units, a D-Bus file and two PAM files beside them. A login session needs all of these. [PAM and the user units](docs/pam.md) describes them.

With a current stable Rust and libsodium, `cargo build --release` puts the two programs into `target/release`. That build is for development: it refuses the usual bus of a login session and your keyring files.

## Usage

These steps try the programs on a private bus. Use synthetic secrets only: values that you make up for the test.

The trial uses the package `guarded`. Its daemon refuses the usual bus of a login session, `$XDG_RUNTIME_DIR/bus`. It does not know a login bus at another place, such as that of `dbus-launch`.

Do steps 2 to 7 only in the shell that step 1 opens. In another shell, `cifra` can use the store in your own home.

1. Build the programs with the guard, and open a shell with the client programs and a private bus:

   ```bash
   nix build .#guarded --out-link result-guarded
   nix develop --command dbus-run-session --config-file=tests/interop/bus.conf bash
   ```

2. Point the programs to a temporary directory:

   ```bash
   demo=$(mktemp -d)
   mkdir -m 700 "$demo/runtime"
   export HOME="$demo" XDG_DATA_HOME="$demo/data" XDG_RUNTIME_DIR="$demo/runtime"
   ```

3. Make a store with a synthetic password, and start the daemon on it:

   ```bash
   result-guarded/bin/cifra init
   result-guarded/bin/cifrad &
   ```

4. Open the keyring with the same password:

   ```bash
   result-guarded/bin/cifra unlock
   ```

5. Store an item, and read it back:

   ```bash
   printf synthetic | secret-tool store --label=Example service example
   secret-tool lookup service example
   ```

6. Print the state of the daemon and of its store:

   ```bash
   result-guarded/bin/cifra status
   ```

7. Leave the shell. This ends the bus and the daemon:

   ```bash
   exit
   ```

`cifra lock` locks the keyring. A new start of the daemon also begins locked. `cifra recover` brings an older generation back. `cifrad --ephemeral` keeps each item in memory only, and needs no store.

A password that a program stores in Cifra is only there until you export it. Today `cifra export` accepts only gnome-keyring as its target.

Keep a backup of `~/.local/share/cifra`. When no known password opens the store, only an older copy of its file `keys` [can open it again](docs/control-socket.md#when-no-known-password-opens-the-keyring). An export is no backup, because it needs a password that opens the store.

The [reference](docs/reference/) lists each option and each member of the D-Bus interfaces. [Conformance](docs/conformance.md) lists each difference from gnome-keyring and oo7.

The private bus starts no other program, so these commands cannot reach your keyring. The checks also run Git, Python `secretstorage` and `busctl` against the daemon. [Durability](docs/durability.md) says what survives a crash, and what does not. [Bring passwords in, and take them out](docs/move-passwords.md) has the commands for an import and an export. [The clients](docs/clients.md) says what each program does while the keyring is locked.

## License

[GPL-3.0-or-later](LICENSE)
