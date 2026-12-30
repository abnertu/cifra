# Security

Operculum has no release and no independent audit. Do not store real secrets in it.

## Report a fault

Report a fault through [private vulnerability reporting](https://github.com/abnertu/operculum/security/advisories/new). Do not open a public issue for a fault that exposes a secret.

Use synthetic secrets in each example. Never attach a real keyring file.

The [threat model](docs/threat-model.md) lists what the daemon does not protect.
