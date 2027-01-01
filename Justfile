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
    python3 scripts/blank-lines.py --fix docs/learn/examples scripts/arch_pin.py scripts/conformance.py scripts/gates.py scripts/lab.py scripts/reference.py scripts/soak.py scripts/soak_live.py tests
    ruff check --fix --exit-zero .
    ruff format .
    nixfmt flake.nix nix/*.nix
    rumdl fmt .
    yamlfmt .github .yamlfmt .yamllint.yml
    taplo fmt
    just --unstable --fmt
    xmllint --format --output tests/interop/bus.conf tests/interop/bus.conf

# Generate the references in docs/reference/ from a debug build. Run it in `nix develop`.
docs *options:
    cargo build
    TEST_DAEMON="{{ justfile_directory() }}/target/debug/cifrad --ephemeral" python3 -B scripts/reference.py {{ options }}

# Compare a debug build with gnome-keyring and oo7, and write docs/conformance.md. Run it in `nix develop`.
conformance *options:
    cargo build
    TEST_DAEMON="{{ justfile_directory() }}/target/debug/cifrad --ephemeral" python3 -B scripts/conformance.py compare {{ options }}

# Open a shell with the daemon on a private bus, for the exercises in docs/learn/. `just lab --check` runs each exercise. Run it in `nix develop`.
lab *options:
    cargo build
    TEST_DAEMON="{{ justfile_directory() }}/target/debug/cifrad --ephemeral" python3 -B scripts/lab.py {{ options }}

# Run one file of the interop tests against a debug build, such as `just interop clients`. Run it in `nix develop`.
interop name *options:
    cargo build
    cargo build -p cifra-store --example synthetic
    TEST_DAEMON="{{ justfile_directory() }}/target/debug/cifrad --ephemeral" \
        TEST_CIFRAD="{{ justfile_directory() }}/target/debug/cifrad" \
        TEST_CIFRA="{{ justfile_directory() }}/target/debug/cifra" \
        TEST_SYNTHETIC="{{ justfile_directory() }}/target/debug/examples/synthetic" \
        python3 -B tests/interop/test_{{ name }}.py {{ options }}

# Run the login subtests in a disposable Arch Linux container. It needs rootless podman, and the network for the first run. Run it in `nix develop`.
arch-login:
    tools=$(nix build --no-update-lock-file --no-link --print-out-paths .#arch-tools) && \
        python3 -B tests/login/arch.py "$tools"

# Type passwords into the lock screen in a virtual machine with Arch Linux. It needs podman and /dev/kvm.
arch-lock:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p ~/.cache/cifra
    work=$(mktemp -d ~/.cache/cifra/arch-lock-XXXXXX)
    trap 'rm -rf "$work"' EXIT
    inputs=$(nix build --no-update-lock-file --no-link --print-out-paths .#arch-lock)
    for act in build control check; do
        python3 -B tests/login/arch_lock.py "$act" "$inputs" "$work"
    done

# Kill the daemon in a write loop and compare its store with a ledger, such as `just soak ~/.cache/soak --seconds 600`. The root must exist. Run it in `nix develop`.
soak root *options:
    cargo build --release
    TEST_CIFRAD="{{ justfile_directory() }}/target/release/cifrad" \
        TEST_CIFRA="{{ justfile_directory() }}/target/release/cifra" \
        python3 -B scripts/soak.py run --root {{ root }} {{ options }}

# Run one fuzz target until a finding or Ctrl-C, such as `just fuzz transfer -max_total_time=60`. Run it in `nix develop`.
fuzz name *options:
    RUSTC_BOOTSTRAP=1 cargo fuzz run --sanitizer none {{ name }} -- {{ options }}

# Compare the dependencies with the advisories of RustSec. It needs the network. Run it in `nix develop`.
advisories:
    cargo deny check advisories
