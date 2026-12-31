# Operculum

A Secret Service provider for Linux desktop sessions without a desktop environment.

[![Validate](https://github.com/abnertu/operculum/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/abnertu/operculum/actions/workflows/validate.yml?query=branch%3Amain)

**Not usable yet.** The daemon keeps its items in memory only, and no part of the code has an independent audit. It refuses the usual bus of a login session, `$XDG_RUNTIME_DIR/bus`. It does not know a login bus at another place, such as that of `dbus-launch`. The command `operculum` makes an encrypted store and checks it, but the daemon does not use that store yet. Keep your secrets in [gnome-keyring](https://gitlab.gnome.org/GNOME/gnome-keyring) or [oo7](https://github.com/linux-credentials/oo7).

## Goal

Programs such as Git and Chromium store passwords through the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/). Operculum will provide that API and open the keyring with the password of the lock screen.

It will protect stored secrets against a stolen disk and against a crash. It cannot protect them against another program of the same user while the keyring is open. The [threat model](docs/threat-model.md) gives the details.

The project also teaches its subject. Each milestone adds [chapters with exercises](docs/learn/).

## Install

Install [Nix](https://nixos.org/download/) with flakes, and build the programs from a clone:

```bash
git clone https://github.com/abnertu/operculum
cd operculum
nix build
```

The build puts `operculumd` and `operculum` into `result/bin` and installs nothing. With a current stable Rust and libsodium, `cargo build --release` puts them into `target/release`.

## Usage

Use synthetic secrets only. The daemon loses each item when it ends.

1. Open a shell with the client programs, and in it a shell with a private bus:

   ```bash
   nix develop
   dbus-run-session --config-file=tests/interop/bus.conf bash
   ```

2. Start the daemon on that bus:

   ```bash
   result/bin/operculumd --ephemeral &
   ```

3. Store an item, and read it back:

   ```bash
   printf synthetic | secret-tool store --label=Example service example
   secret-tool lookup service example
   ```

4. Leave the shell. This ends the bus and the daemon:

   ```bash
   exit
   ```

The [reference](docs/reference/) lists each option and each member of the D-Bus interfaces.

The private bus starts no other program, so these commands cannot reach your keyring. The checks also run Git, Python `secretstorage` and `busctl` against the daemon.

## License

[GPL-3.0-or-later](LICENSE)
