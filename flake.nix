{
  description = "A Secret Service provider for desktop sessions without a desktop environment";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems =
        function: nixpkgs.lib.genAttrs supportedSystems (system: function nixpkgs.legacyPackages.${system});
      # Cargo.toml holds the only version literal.
      inherit ((fromTOML (builtins.readFile ./Cargo.toml)).workspace.package) version;

      # The checks, `just fmt` and `nix fmt` use the same tools.
      sourceTools = pkgs: [
        pkgs.actionlint
        pkgs.cargo
        pkgs.deadnix
        pkgs.just
        pkgs.libxml2 # xmllint
        pkgs.nixfmt
        pkgs.python3
        pkgs.ruff
        pkgs.rumdl
        pkgs.rustfmt
        pkgs.shellcheck
        pkgs.statix
        pkgs.taplo
        pkgs.yamlfmt
        pkgs.yamllint
      ];

      # The Python of the interop tests.
      interopPython =
        pkgs:
        pkgs.python3.withPackages (python: [
          python.argon2-cffi
          python.cryptography
          python.jeepney
          python.pycryptodome
          python.secretstorage
        ]);

      # The real clients that the interop tests run.
      interopTools = pkgs: [
        (interopPython pkgs)
        pkgs.dbus
        pkgs.gitFull
        pkgs.libsecret
        pkgs.systemd
      ];

      # A change to a document then builds no crate.
      rustSource =
        let
          inherit (nixpkgs.lib) fileset;
        in
        fileset.toSource {
          root = ./.;
          fileset = fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./clippy.toml
            ./crates
            ./fuzz/Cargo.toml
            ./fuzz/fuzz_targets
            ./tests/vectors
          ];
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        operculum = pkgs.rustPlatform.buildRustPackage {
          pname = "operculum";
          inherit version;
          src = rustSource;
          cargoLock.lockFile = ./Cargo.lock;
          buildInputs = [ pkgs.libsodium ];
          meta.mainProgram = "operculumd";
        };
        default = operculum;
      });

      checks = forAllSystems (
        pkgs:
        let
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) operculum;
          sourceCheck =
            name: hint: script:
            pkgs.runCommand "operculum-${name}"
              {
                nativeBuildInputs = sourceTools pkgs;
                failureHook = "echo ${pkgs.lib.escapeShellArg hint} >&2";
              }
              ''
                cd ${self}
                ${script}
                touch "$out"
              '';
          # Run one file of the interop tests against the daemon on a private bus.
          interop =
            name:
            pkgs.runCommand "operculum-${name}"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${operculum}/bin/operculumd --ephemeral";
              }
              ''
                python -B ${./tests/interop}/test_${builtins.replaceStrings [ "-" ] [ "_" ] name}.py --verbose
                touch "$out"
              '';
        in
        {
          # The build runs the unit tests.
          package = operculum;

          clippy = operculum.overrideAttrs (old: {
            pname = "operculum-clippy";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
            buildPhase = ''
              runHook preBuild
              cargo clippy --offline --workspace --all-targets -- --deny warnings
              runHook postBuild
            '';
            doCheck = false;
            installPhase = ''touch "$out"'';
          });

          # Each fuzz target for a short time, all at once. A runner of GitHub has four cores for the
          # four targets. The gates of ADR 0008 ask for a long run.
          fuzz-smoke = operculum.overrideAttrs (old: {
            pname = "operculum-fuzz-smoke";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.cargo-fuzz ];
            # The instrumentation is an unstable option of the stable compiler.
            RUSTC_BOOTSTRAP = 1;
            buildPhase = ''
              targets=$(cargo fuzz list)
              test -n "$targets"
              # The runs start at the same time, so no run may wait for a build.
              cargo fuzz build --sanitizer none
              declare -A runs
              for target in $targets; do
                cargo fuzz run --sanitizer none "$target" -- -max_total_time=60 -seed=1 \
                  > "$target.log" 2>&1 &
                runs[$target]=$!
              done

              failed=
              for target in $targets; do
                wait "''${runs[$target]}" || failed+=" $target"
                echo "=== $target"
                cat "$target.log"
              done

              if test -n "$failed"; then
                echo "A finding in:$failed" >&2
                exit 1
              fi
            '';
            doCheck = false;
            installPhase = ''touch "$out"'';
          });

          # No compiler sees a buffer that is too short for a call of libsodium.
          crypto-memcheck = operculum.overrideAttrs (old: {
            pname = "operculum-crypto-memcheck";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.valgrind ];
            # The runner of Cargo starts each test program under valgrind.
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER = "valgrind --error-exitcode=9 --leak-check=no";
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER = "valgrind --error-exitcode=9 --leak-check=no";
            buildPhase = ''
              timeout 300 cargo test --offline -p operculum-crypto
            '';
            doCheck = false;
            installPhase = ''touch "$out"'';
          });

          # The licenses, the sources and the duplicates of the dependencies.
          dependencies = operculum.overrideAttrs (old: {
            pname = "operculum-dependencies";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.cargo-deny ];
            buildPhase = ''
              cp ${./deny.toml} deny.toml
              cargo deny --offline check bans licenses sources
            '';
            doCheck = false;
            installPhase = ''touch "$out"'';
          });

          clients = interop "clients";
          conformance = interop "conformance";
          # The race needs a second core, and the builders of Nix have it.
          first-call = interop "first-call";

          # The second reader of the store format, against the example files and against the files
          # that `operculum` writes. The example program is no part of the package.
          store-format = operculum.overrideAttrs (old: {
            pname = "operculum-store-format";
            nativeBuildInputs = old.nativeBuildInputs ++ interopTools pkgs;
            TEST_OPERCULUM = "${operculum}/bin/operculum";
            buildPhase = ''
              cargo build --offline --release -p operculum-store --example synthetic
              TEST_SYNTHETIC=$PWD/target/release/examples/synthetic \
                python -B ${self}/tests/interop/test_store.py --verbose
            '';
            doCheck = false;
            installPhase = ''touch "$out"'';
          });

          # The committed references are those of the daemon.
          docs-reference =
            pkgs.runCommand "operculum-docs-reference"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${operculum}/bin/operculumd --ephemeral";
              }
              ''
                python -B ${self}/scripts/reference.py --check
                touch "$out"
              '';

          # Each command in docs/learn/ gives the output that its chapter shows.
          lab =
            pkgs.runCommand "operculum-lab"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${operculum}/bin/operculumd --ephemeral";
              }
              ''
                python -B ${self}/scripts/lab.py --check
                touch "$out"
              '';

          python-types =
            pkgs.runCommand "operculum-python-types"
              {
                nativeBuildInputs = [ pkgs.pyright ];
              }
              ''
                cd ${self}
                pyright --pythonpath ${interopPython pkgs}/bin/python
                touch "$out"
              '';

          source-format = sourceCheck "source-format" "A file is not formatted. Run `just fmt`." ''
            cargo fmt --all --check
            ruff format --no-cache --check .
            python scripts/blank-lines.py docs/learn/examples scripts/lab.py scripts/reference.py tests
            nixfmt --check flake.nix
            rumdl fmt --no-cache --check .
            yamlfmt -lint .github .yamlfmt .yamllint.yml
            taplo fmt --check
            just --unstable --fmt --check
            xmllint --format tests/interop/bus.conf | diff - tests/interop/bus.conf
          '';

          source-lint = sourceCheck "source-lint" "Fix each finding. `just fmt` applies the safe fixes." ''
            ruff check --no-cache .
            statix check .
            deadnix --fail .
            # This also checks each relative link and its anchor (MD057 and MD051).
            rumdl check --no-cache .
            yamllint --strict .github .yamlfmt .yamllint.yml
            actionlint .github/workflows/*.yml
            taplo lint
          '';
        }
      );

      formatter = forAllSystems (
        pkgs:
        pkgs.writeShellApplication {
          name = "operculum-format";
          runtimeInputs = sourceTools pkgs;
          text = "just fmt";
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          buildInputs = [ pkgs.libsodium ];
          packages =
            interopTools pkgs
            ++ sourceTools pkgs
            ++ [
              pkgs.bashInteractive # The shell of `just lab`, with line editing.
              pkgs.cargo-deny
              pkgs.cargo-fuzz
              pkgs.clippy
              pkgs.git-cliff
              pkgs.pyright
              pkgs.rust-analyzer
              pkgs.rustc
            ];
        };
      });
    };
}
