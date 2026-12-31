# Checks in virtual machines: the fixture package under a real user manager, PAM and D-Bus. Each
# check boots one machine, and its subtests share that machine.
{
  pkgs,
  cifra,
  fixture,
}:
let
  inherit (pkgs) lib;
  python = pkgs.python3.withPackages (packages: [ packages.jeepney ]);
  exec = "${pkgs.linux-pam}/lib/security/pam_exec.so";
  helper = "${fixture}/bin/cifra";
  pam = import ./pam.nix {
    inherit lib;
    cifra = helper;
  };
  tools = {
    cifra = helper;
    default = "${cifra}/bin/cifrad";
    python = "${python}/bin/python3";
    pamtester = "${pkgs.pamtester}/bin/pamtester";
    tests = "${../tests/login}";
  };

  machine =
    { pkgs, ... }:
    {
      virtualisation.memorySize = 1024;
      users.users = {
        alice = {
          isNormalUser = true;
          uid = 1000;
          password = "alice-Synthetic-1";
        };
        bob = {
          isNormalUser = true;
          uid = 1001;
          password = "bob-Synthetic-1";
        };
      };
      environment.systemPackages = [
        fixture
        pkgs.libsecret
      ];
      services.dbus.packages = [ fixture ];
      systemd = {
        packages = [ fixture ];
        user.sockets.cifra.wantedBy = [ "sockets.target" ];
      };
      security.pam.services = {
        lock.text = "auth requisite pam_unix.so\n${pam.lock}";
        # NixOS has `sufficient`, which ends the stack before a later line.
        passwd.rules.password = {
          unix.control = lib.mkForce "requisite";
          cifra = pam.passwdRule // {
            order = 99999;
          };
        };
      };
    };

  check =
    name: module:
    pkgs.testers.runNixOSTest {
      name = "cifra-${name}";
      nodes.machine.imports = [
        machine
        module
      ];
      # pyright and ruff check the modules in tests/login.
      skipTypeCheck = true;
      skipLint = true;
      testScript = ''
        import sys

        sys.path.insert(0, "${tools.tests}")

        import ${builtins.replaceStrings [ "-" ] [ "_" ] name} as subtests
        from vm import Vm

        subtests.run(Vm(machine, ${builtins.toJSON tools}))
      '';
    };
in
{
  # What `just arch-login` takes from Nix. The loader of Arch gives `pamtester` the PAM of Arch.
  archTools = pkgs.writeText "cifra-arch-tools.json" (
    builtins.toJSON (
      # A build of the default package runs its tests, and no subtest in the container needs it.
      removeAttrs tools [ "default" ]
      // {
        fixture = "${fixture}";
        pamtester = "${pkgs.writeScript "pamtester" ''
          #!/bin/sh
          exec /usr/lib/ld-linux-x86-64.so.2 --library-path /usr/lib ${tools.pamtester} "$@"
        ''}";
      }
    )
  );

  checks.login-root = check "login-root" {
    users.users.alice.linger = true;
    security.pam.services = {
      # The helper is in the stack of `su` by mistake. The other two rules let the stack reach it.
      su.rules.auth = {
        unix.control = lib.mkForce "requisite";
        deny.enable = lib.mkForce false;
        cifra = {
          order = 99999;
          control = "optional";
          modulePath = exec;
          args = [
            "expose_authtok"
            "quiet"
            helper
            "unlock"
            "--pam"
          ];
        };
      };
      # Only the helper runs, so an account that `pam_unix` does not find can use this.
      helper.text = ''
        auth optional ${exec} expose_authtok quiet ${helper} unlock --pam
        auth required pam_permit.so
        password optional ${exec} expose_authtok stdout quiet ${helper} add-password --pam
        password required pam_permit.so
      '';
    };
  };

  # A person logs in on a terminal here, so the user manager starts with the login.
  checks.login-unlock = check "login-unlock" { };

  checks.login-units = check "login-units" { users.users.alice.linger = true; };

  checks.login-faults = check "login-faults" {
    users.users.alice = {
      linger = true;
      extraGroups = [ "wheel" ];
    };
  };
}
