set shell := ["bash", "-euo", "pipefail", "-c"]

# List the available recipes.
default:
    @just --list

# Run every flake check with complete build logs.
check:
    nix flake check --no-update-lock-file --print-build-logs

# Format each file and apply the safe lint fixes. Run it in `nix develop`, or run `nix fmt`.
fmt:
    cargo fmt --all
    ruff check --fix --exit-zero .
    ruff format .
    nixfmt flake.nix
    rumdl fmt .
    yamlfmt .github .yamlfmt .yamllint.yml
    taplo fmt
    just --unstable --fmt
