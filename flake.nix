{
  description = "An encrypted keyring for the passwords of your Linux applications";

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

      # The real clients that the interop tests run, and strace for the calls of a write.
      interopTools = pkgs: [
        (interopPython pkgs)
        pkgs.dbus
        pkgs.gitFull
        pkgs.libsecret
        pkgs.strace
        pkgs.systemd
        pkgs.util-linux
        # Python with libsecret itself. The library `secretstorage` has its own client.
        (pkgs.writeShellScriptBin "gi-python" ''
          GI_TYPELIB_PATH=${
            pkgs.lib.makeSearchPathOutput "out" "lib/girepository-1.0" [
              pkgs.glib
              pkgs.gobject-introspection-unwrapped
              pkgs.libsecret
            ]
          } exec ${pkgs.python3.withPackages (python: [ python.pygobject3 ])}/bin/python3 "$@"
        '')
      ];

      # The other providers of the differential run.
      peers =
        pkgs:
        builtins.toJSON {
          gnome-keyring = {
            inherit (pkgs.gnome-keyring) version;
            command = "${pkgs.gnome-keyring}/bin/gnome-keyring-daemon --foreground --components=secrets --unlock";
          };
          oo7 = {
            inherit (pkgs.oo7-server) version;
            command = "${pkgs.oo7-server}/libexec/oo7-daemon --login";
          };
        };

      # The gnome-keyring that the checks import from and export to.
      oldKeyring = pkgs: "${pkgs.gnome-keyring}/bin/gnome-keyring-daemon";

      # The tests of the daemon and the kill loop. A change to a document then runs none of them.
      testSource =
        let
          inherit (nixpkgs.lib) fileset;
        in
        fileset.toSource {
          root = ./.;
          fileset = fileset.unions [
            ./scripts/gates.py
            ./scripts/soak.py
            ./scripts/soak_live.py
            ./tests/interop
            ./tests/soak
            ./tests/vectors
          ];
        };

      # The differential run also compares its document. Another document starts none.
      conformanceSource =
        let
          inherit (nixpkgs.lib) fileset;
        in
        fileset.toSource {
          root = ./.;
          fileset = fileset.unions [
            ./docs/conformance.md
            ./scripts/conformance.py
            ./tests/interop
          ];
        };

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
        # The programs refuse a login session and its keyrings (ADR 0008).
        guarded = pkgs.rustPlatform.buildRustPackage {
          pname = "cifra-guarded";
          inherit version;
          src = rustSource;
          cargoLock.lockFile = ./Cargo.lock;
          buildInputs = [ pkgs.libsodium ];
          # One test runs the service on a bus of its own.
          nativeCheckInputs = [
            pkgs.dbus
            pkgs.util-linux
          ];
          # The tests of each crash point take half a minute on 16 threads. A test that hangs ends here.
          preCheck = ''
            export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="timeout 600"
            export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="timeout 600"
          '';
          meta.mainProgram = "cifrad";
        };
        default = guarded;

        # The programs without the guard, with their units and the PAM files. ADR 0008 says where they may run.
        fixture = import ./nix/fixture.nix { inherit pkgs guarded; };

        # The long soak of gate 3 with its user unit. A change that is not committed has no commit here, and
        # its run never counts.
        soak = import ./nix/soak.nix {
          inherit pkgs guarded;
          python = interopPython pkgs;
          source = testSource;
          commit = self.rev or "unknown";
        };

        # The paths that `just arch-login` gives to its container.
        arch-tools =
          (import ./nix/login.nix {
            inherit
              pkgs
              guarded
              fixture
              soak
              ;
          }).archTools;

        # The image sources and the test driver for `just arch-lock`.
        arch-lock =
          (import ./nix/login.nix {
            inherit
              pkgs
              guarded
              fixture
              soak
              ;
          }).archLock;

        # The check of the lock screen. The workflow `Check the Lock Screen` runs both parts.
        inherit
          (import ./nix/login.nix {
            inherit
              pkgs
              guarded
              fixture
              soak
              ;
          })
          client-check
          lock-control
          lock-check
          ;

        # The built fuzz targets, for `fuzz-smoke` and the workflow `Fuzz Each Target`.
        fuzz-targets = guarded.overrideAttrs (old: {
          pname = "cifra-fuzz-targets";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.cargo-fuzz ];
          # The instrumentation is an unstable option of the stable compiler.
          RUSTC_BOOTSTRAP = 1;
          sanitizer = "none";
          buildPhase = ''
            cargo fuzz build --sanitizer "$sanitizer"
          '';
          doCheck = false;
          installPhase = ''
            for target in $(cargo fuzz list); do
              install -D -t $out/bin target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/$target
            done
          '';
        });

        # The same with AddressSanitizer. The Rust of nixpkgs comes without its runtime, and clang has it.
        fuzz-targets-address = fuzz-targets.overrideAttrs (old: {
          pname = "cifra-fuzz-targets-address";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.rustc.llvmPackages.clang ];
          RUSTFLAGS = "-Zexternal-clangrt -Clinker=clang -Clink-arg=-fsanitize=address";
          sanitizer = "address";
        });

        # The example program that fills a store for the interop tests. It is no part of the package.
        synthetic = guarded.overrideAttrs {
          pname = "cifra-synthetic";
          buildPhase = "cargo build --offline --release -p cifra-store --example synthetic";
          doCheck = false;
          installPhase = "install -D target/release/examples/synthetic $out/bin/synthetic";
          meta.mainProgram = "synthetic";
        };
      });

      checks = forAllSystems (
        pkgs:
        let
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system})
            guarded
            fixture
            soak
            synthetic
            ;
          sourceCheck =
            name: hint: script:
            pkgs.runCommand "cifra-${name}"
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
            pkgs.runCommand "cifra-${name}"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${guarded}/bin/cifrad --ephemeral";
              }
              ''
                python -B ${./tests/interop}/test_${builtins.replaceStrings [ "-" ] [ "_" ] name}.py --verbose
                touch "$out"
              '';

          # Run a script against the daemon on a store, with `cifra` beside it.
          durableTest =
            name: script:
            pkgs.runCommand "cifra-${name}"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${guarded}/bin/cifrad --ephemeral";
                TEST_CIFRAD = "${guarded}/bin/cifrad";
                TEST_CIFRA = "${guarded}/bin/cifra";
                TEST_SYNTHETIC = "${synthetic}/bin/synthetic";
                TEST_KEYRING = oldKeyring pkgs;
              }
              ''
                ${script}
                touch "$out"
              '';
        in
        (import ./nix/login.nix {
          inherit
            pkgs
            guarded
            fixture
            soak
            ;
        }).checks
        // {
          # The build runs the unit tests.
          package = guarded;

          clippy = guarded.overrideAttrs (old: {
            pname = "cifra-clippy";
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
          # six targets. The gates of ADR 0008 ask for a long run. The limit of 2 GiB finds a length of
          # an input that reserves memory.
          fuzz-smoke = pkgs.runCommand "cifra-fuzz-smoke" { } ''
            declare -A runs
            ulimit -v 2097152
            for program in ${self.packages.${pkgs.stdenv.hostPlatform.system}.fuzz-targets}/bin/*; do
              target=$(basename "$program")
              mkdir "$target"
              "$program" -max_total_time=60 -seed=1 "$target" > "$target.log" 2>&1 &
              runs[$target]=$!
            done

            failed=
            for target in "''${!runs[@]}"; do
              wait "''${runs[$target]}" || failed+=" $target"
              echo "=== $target"
              cat "$target.log"
            done

            if test -n "$failed"; then
              echo "A finding in:$failed" >&2
              exit 1
            fi

            touch "$out"
          '';

          # No compiler sees a buffer that is too short for a call of libsodium.
          crypto-memcheck = guarded.overrideAttrs (old: {
            pname = "cifra-crypto-memcheck";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.valgrind ];
            # The runner of Cargo starts each test program under valgrind.
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER = "valgrind --error-exitcode=9 --leak-check=no";
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER = "valgrind --error-exitcode=9 --leak-check=no";
            buildPhase = ''
              # The skipped test reads each freed block, also bytes that nobody wrote.
              timeout 300 cargo test --offline -p cifra-crypto -- --skip a_freed_block_holds_no_secret
            '';
            doCheck = false;
            installPhase = ''touch "$out"'';
          });

          # The licenses, the sources and the duplicates of the dependencies.
          dependencies = guarded.overrideAttrs (old: {
            pname = "cifra-dependencies";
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

          # docs/conformance.md has each result of this daemon and of the other providers.
          differential =
            pkgs.runCommand "cifra-differential"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${guarded}/bin/cifrad --ephemeral";
                TEST_PEERS = peers pkgs;
              }
              ''
                timeout 900 python -B ${conformanceSource}/scripts/conformance.py compare --check
                touch "$out"
              '';

          # The race needs a second core, and the builders of Nix have it.
          first-call = durableTest "first-call" "python -B ${testSource}/tests/interop/test_first_call.py --verbose";

          # The second reader of the store format, against the example files and against the files
          # that `cifra` writes.
          store-format =
            pkgs.runCommand "cifra-store-format"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_CIFRA = "${guarded}/bin/cifra";
                TEST_SYNTHETIC = "${synthetic}/bin/synthetic";
              }
              ''
                python -B ${self}/tests/interop/test_store.py --verbose
                touch "$out"
              '';

          # The daemon on a store of its own, with `cifra` beside it.
          durable = durableTest "durable" ''
            timeout 600 python -B ${testSource}/tests/interop/test_durable.py --verbose
            timeout 600 python -B ${testSource}/tests/interop/test_login.py --verbose
          '';

          # The files of gnome-keyring, and files that it never writes.
          import = durableTest "import" ''
            timeout 600 python -B ${testSource}/tests/interop/test_import.py --verbose
          '';

          # An import, changes and an export into gnome-keyring, with a stop after each call.
          export = durableTest "export" ''
            timeout 600 python -B ${testSource}/tests/interop/test_export.py --verbose
          '';

          # Kills in the middle of writes. A kill keeps the page cache, so the tests of the store and
          # `syscall-order` hold the order of the syncs. In 60 seconds, a runner of GitHub made 129
          # rounds, and a workstation under other load 72.
          kill-loop = durableTest "kill-loop" ''
            timeout 180 python -B ${testSource}/scripts/soak.py run --root "$TMPDIR" --seconds 60 \
              --least-rounds 40 --least-torn 5
          '';

          # The long soak of gate 3 with a faster clock, and with faults from outside.
          soak-live = durableTest "soak-live" "timeout 900 python -B ${testSource}/tests/soak/test_soak_live.py --verbose";

          # The model of the store tests has no real file system, and this check runs one.
          syscall-order = durableTest "syscall-order" ''
            timeout 120 python -B ${testSource}/tests/interop/test_syscalls.py --verbose
          '';

          power-cut = import ./nix/power.nix {
            inherit pkgs guarded;
            python = interopPython pkgs;
          };

          # The rules for the count of the gates and for the date of the Arch packages, with recorded
          # answers of GitHub, Nix and the archive.
          gates =
            pkgs.runCommand "cifra-gates"
              {
                nativeBuildInputs = [
                  pkgs.gitMinimal
                  pkgs.python3
                ];
              }
              ''
                python -B ${self}/tests/gates/test_gates.py --verbose
                python -B ${self}/tests/gates/test_arch_pin.py --verbose
                python -B ${self}/tests/gates/test_fuzz_time.py --verbose
                touch "$out"
              '';

          # The committed references are those of the daemon.
          docs-reference =
            pkgs.runCommand "cifra-docs-reference"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${guarded}/bin/cifrad --ephemeral";
              }
              ''
                python -B ${self}/scripts/reference.py --check
                touch "$out"
              '';

          # Each command in docs/learn/ gives the output that its chapter shows.
          lab =
            pkgs.runCommand "cifra-lab"
              {
                nativeBuildInputs = interopTools pkgs;
                TEST_DAEMON = "${guarded}/bin/cifrad --ephemeral";
              }
              ''
                python -B ${self}/scripts/lab.py --check
                touch "$out"
              '';

          python-types =
            pkgs.runCommand "cifra-python-types"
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
            python scripts/blank-lines.py docs/learn/examples scripts/arch_pin.py scripts/conformance.py scripts/gates.py scripts/lab.py scripts/reference.py scripts/soak.py scripts/soak_live.py tests
            nixfmt --check flake.nix nix/*.nix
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
          name = "cifra-format";
          runtimeInputs = sourceTools pkgs;
          text = "just fmt";
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          buildInputs = [ pkgs.libsodium ];
          TEST_PEERS = peers pkgs;
          TEST_KEYRING = oldKeyring pkgs;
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
