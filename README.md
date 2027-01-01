<!-- Markdown has no centered block and no image width. -->
<!-- rumdl-disable MD033 MD041 -->
<div align="center">

<img src="docs/assets/mascot.svg" width="120" alt="The mascot of Cifra, an animal in the form of a padlock">

# Cifra

An encrypted keyring for the passwords of your Linux applications.

[![Validate](https://github.com/abnertu/cifra/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/abnertu/cifra/actions/workflows/validate.yml?query=branch%3Amain)

</div>
<!-- rumdl-enable MD033 MD041 -->

**Not usable yet.** The daemon does not start with a login session yet, and no part of the code has an independent audit. It refuses the usual bus of a login session, `$XDG_RUNTIME_DIR/bus`. It does not know a login bus at another place, such as that of `dbus-launch`. Keep your secrets in [gnome-keyring](https://gitlab.gnome.org/GNOME/gnome-keyring) or [oo7](https://github.com/linux-credentials/oo7).

## Goal

Programs such as Git and Chromium store passwords through the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/). Cifra will provide that API and open the keyring with the password of the lock screen.

It is made for window managers such as Hyprland and Sway, which have no keyring of their own. GNOME and KDE Plasma have one.

It will protect stored secrets against a stolen disk and against a crash. It cannot protect them against another program of the same user while the keyring is open. The [threat model](docs/threat-model.md) gives the details.

The project also teaches its subject. Each milestone adds [chapters with exercises](docs/learn/).

## Install

Install [Nix](https://nixos.org/download/) with flakes, and build the programs from a clone:

```bash
git clone https://github.com/abnertu/cifra
cd cifra
nix build
```

The build puts `cifrad` and `cifra` into `result/bin` and installs nothing. With a current stable Rust and libsodium, `cargo build --release` puts them into `target/release`.

## Usage

Use synthetic secrets only: values that you make up for the test.

1. Open a shell with the client programs, and in it a shell with a private bus:

   ```bash
   nix develop
   dbus-run-session --config-file=tests/interop/bus.conf bash
   ```

2. Point the programs to a temporary directory:

   ```bash
   demo=$(mktemp -d)
   mkdir -m 700 "$demo/runtime"
   export HOME="$demo" XDG_DATA_HOME="$demo/data" XDG_RUNTIME_DIR="$demo/runtime"
   ```

3. Make a store with a synthetic password, and start the daemon on it:

   ```bash
   result/bin/cifra init
   result/bin/cifrad &
   ```

4. Open the keyring with the same password:

   ```bash
   result/bin/cifra unlock
   ```

5. Store an item, and read it back:

   ```bash
   printf synthetic | secret-tool store --label=Example service example
   secret-tool lookup service example
   ```

6. Print the state of the daemon and of its store:

   ```bash
   result/bin/cifra status
   ```

7. Leave the shell. This ends the bus and the daemon:

   ```bash
   exit
   ```

`cifra lock` locks the keyring. A new start of the daemon also begins locked. `cifra recover` brings an older generation back. `cifrad --ephemeral` keeps each item in memory only, and needs no store.

A password that a program stores in Cifra is only there until you export it. Today `cifra export` accepts only gnome-keyring as its target.

The [reference](docs/reference/) lists each option and each member of the D-Bus interfaces. [Conformance](docs/conformance.md) lists each difference from gnome-keyring and oo7.

The private bus starts no other program, so these commands cannot reach your keyring. The checks also run Git, Python `secretstorage` and `busctl` against the daemon. [Durability](docs/durability.md) says what survives a crash, and what does not. [Bring passwords in, and take them out](docs/move-passwords.md) has the commands for an import and an export. [The clients](docs/clients.md) says what each program does while the keyring is locked.

## License

[GPL-3.0-or-later](LICENSE)
