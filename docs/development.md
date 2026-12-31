# Development

## Commands

- `just check` runs each check in the Nix sandbox. CI runs the same command.
- `just advisories` compares the dependencies with the known faults of RustSec. A workflow runs it each day.
- `just interop NAME` runs one file of `tests/interop/` against a debug build.
- `just fuzz TARGET` runs one target of `fuzz/fuzz_targets/` until a finding. `just check` runs each target for 60 seconds.
- `just docs` generates `docs/reference/` from the daemon.
- `just fmt` formats each file. Run it in `nix develop`, or run `nix fmt`.

## Add a language or a tool

1. Add the tool to `sourceTools` in `flake.nix`.
2. Add its format command to the check `source-format` and to the recipe `fmt`.
3. Add its lint command to the check `source-lint`.
4. Break one file, and see `just check` fail.

## Toolchain

The Rust toolchain comes from the locked nixpkgs. The repository has no `rust-toolchain.toml`, because a second pin could differ from the first.

## CI

The workflow `Validate` runs the flake checks for `x86_64-linux`. No runner checks `aarch64-linux`.
