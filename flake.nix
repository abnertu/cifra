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
          meta.mainProgram = "operculumd";
        };
        default = operculum;
      });

      checks = forAllSystems (
        pkgs:
        let
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) operculum;
          sourceCheck =
            name: script:
            pkgs.runCommand "operculum-${name}" { nativeBuildInputs = sourceTools pkgs; } ''
              cd ${self}
              ${script}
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

          source-format = sourceCheck "source-format" ''
            cargo fmt --all --check
            ruff format --no-cache --check .
            nixfmt --check flake.nix
            rumdl fmt --no-cache --check .
            yamlfmt -lint .github .yamlfmt .yamllint.yml
            taplo fmt --check
            just --unstable --fmt --check
          '';

          source-lint = sourceCheck "source-lint" ''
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
          packages = sourceTools pkgs ++ [
            pkgs.clippy
            pkgs.git-cliff
            pkgs.rust-analyzer
            pkgs.rustc
          ];
        };
      });
    };
}
