# Operculum

A Secret Service provider for Linux desktop sessions without a desktop environment.

[![Validate](https://github.com/abnertu/operculum/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/abnertu/operculum/actions/workflows/validate.yml?query=branch%3Amain)

**Not usable yet.** The daemon owns its name on the bus but answers no request, and no part of the code has an independent audit. It refuses the bus of a login session, so it cannot replace your keyring by accident. Keep your secrets in [gnome-keyring](https://gitlab.gnome.org/GNOME/gnome-keyring) or [oo7](https://github.com/linux-credentials/oo7).

## Goal

Programs such as Git and Chromium store passwords through the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/). Operculum will provide that API and open the keyring with the password of the lock screen.

It will protect stored secrets against a stolen disk and against a crash. It cannot protect them against another program of the same user while the keyring is open. The [threat model](docs/threat-model.md) gives the details.

The project also teaches its subject. Each milestone adds chapters with exercises.

## License

[GPL-3.0-or-later](LICENSE)
