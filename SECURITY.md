# Security

Cifra has no independent audit. Read the [threat model](docs/threat-model.md) before you store real secrets in it.

## Report a fault

Report a fault through [private vulnerability reporting](https://github.com/abnertu/cifra/security/advisories/new). Do not open a public issue for a fault that exposes a secret.

Use synthetic secrets in each example. Never attach a real keyring file or a store. The output of `cifra import` and `cifra export` holds counts and item IDs, and no label, attribute or secret.

The threat model lists what the daemon does not protect.
