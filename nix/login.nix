# Checks in virtual machines: the fixture package under a real user manager, PAM and D-Bus. Each
# check boots one machine, and its subtests share that machine.
{
  pkgs,
  guarded,
  fixture,
  soak,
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
    guarded = "${guarded}/bin/cifrad";
    python = "${python}/bin/python3";
    pamtester = "${pkgs.pamtester}/bin/pamtester";
    tests = "${../tests/login}";
    soak = "${soak}";
    sd_switch = "${pkgs.sd-switch}/bin/sd-switch";
    strace = "${pkgs.strace}/bin/strace";
  };

  user = {
    virtualisation.memorySize = lib.mkDefault 1024;
    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
      password = "alice-Synthetic-1";
    };
  };

  machine =
    { pkgs, ... }:
    {
      users.users = {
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

  # `script` calls the subtests of tests/login with the object `vm`.
  test =
    name: script: modules:
    pkgs.testers.runNixOSTest {
      name = "cifra-${name}";
      nodes.machine.imports = [ user ] ++ modules;
      # pyright and ruff check the modules in tests/login.
      skipTypeCheck = true;
      skipLint = true;
      testScript = ''
        import sys

        sys.path.insert(0, "${tools.tests}")

        from vm import Vm

        vm = Vm(machine, ${builtins.toJSON tools})
        ${script}
      '';
    };
  check =
    name:
    let
      subtests = builtins.replaceStrings [ "-" ] [ "_" ] name;
    in
    module:
    test name "import ${subtests}; ${subtests}.run(vm)" [
      machine
      module
    ];

  # The subtests wait for this color, because the lock takes no key before.
  hyprlockConfig = ''
    background {
      color = rgb(102030)
    }
    input-field {
      size = 300, 50
    }
  '';

  # The real compositor and the real lock screen. tty1 starts them without a password, as on a
  # desktop that begins locked.
  desktop = {
    virtualisation = {
      memorySize = lib.mkForce 2048;
      cores = 2;
      # Hyprland needs a kernel mode setting driver, and the default card has none.
      qemu.options = [ "-vga none -device virtio-gpu-pci" ];
    };
    programs.hyprland.enable = true;
    environment = {
      systemPackages = [
        pkgs.grim
        pkgs.hyprlock
      ];
      etc = {
        "lock/hyprland.conf".text = ''
          exec-once = hyprlock --config /etc/lock/hyprlock.conf
          misc {
            disable_hyprland_logo = true
            disable_splash_rendering = true
          }
          animations {
            enabled = false
          }
        '';
        "lock/hyprlock.conf".text = hyprlockConfig;
      };
    };
    systemd.services."getty@tty1" = {
      overrideStrategy = "asDropin";
      serviceConfig = {
        ExecStart = [
          ""
          "${pkgs.hyprland}/bin/Hyprland --config /etc/lock/hyprland.conf"
        ];
        User = "alice";
        PAMName = "login";
        UtmpMode = "user";
        RestartSec = 2;
      };
    };
  };
  # The loader of Arch gives `pamtester` the PAM of Arch.
  archTools =
    # A build of `guarded` runs its tests, and no subtest on Arch needs it.
    removeAttrs tools [ "guarded" ] // {
      fixture = "${fixture}";
      pamtester = "${pkgs.writeScript "pamtester" ''
        #!/bin/sh
        exec /usr/lib/ld-linux-x86-64.so.2 --library-path /usr/lib ${tools.pamtester} "$@"
      ''}";
    };
in
{
  # What `just arch-login` takes from Nix.
  archTools = pkgs.writeText "cifra-arch-tools.json" (builtins.toJSON archTools);

  # What `just arch-lock` takes from Nix.
  archLock = import ./arch-lock.nix {
    inherit pkgs hyprlockConfig;
    tools = archTools;
  };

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

  checks.login-units = check "login-units" {
    users.users.alice.linger = true;
    # The probe asks for its socket.
    services.resolved.enable = true;
  };

  checks.login-faults = check "login-faults" {
    users.users.alice = {
      linger = true;
      extraGroups = [ "wheel" ];
    };
  };

  # A session with gnome-keyring, which PAM opens, and without a file of the package `fixture`. The
  # unit of the soak comes into the home as Home Manager brings it.
  checks.soak-unit = test "soak-unit" "import soak_unit; soak_unit.run(vm)" [
    {
      virtualisation = {
        memorySize = 2048;
        # The share of the host does not come back after a suspend, and this image does.
        useNixStoreImage = true;
      };
      services = {
        gnome.gnome-keyring.enable = true;
        # The probe asks for its socket.
        resolved.enable = true;
      };
      # The test driver sets a panic, and one subtest needs a kill for memory.
      boot.kernel.sysctl."vm.panic_on_oom" = lib.mkForce 0;
      security.pam.services.login.enableGnomeKeyring = true;
      environment.systemPackages = [ pkgs.libsecret ];
    }
  ];

  # The two parts of one run of the workflow `Check the Lock Screen`. The control has no line of
  # Cifra, so a failure there is none of Cifra.
  lock-control = test "lock-control" "import lock_screen; lock_screen.control(vm)" [
    machine
    desktop
    {
      security.pam.services = {
        hyprlock.text = "auth requisite pam_unix.so";
        passwd.rules.password.cifra.enable = false;
      };
    }
  ];
  lock-check = test "lock-check" "import lock_screen; lock_screen.run(vm)" [
    machine
    desktop
    {
      security.pam.services.hyprlock.text = "auth requisite pam_unix.so\n${pam.lock}";
    }
  ];

  # The real clients over a restart of the machine. It is a script for recorded runs, and no check.
  client-check = test "client-check" "import clients; clients.run(vm)" [
    machine
    desktop
    ./clients.nix
    {
      security.pam.services.hyprlock.text = "auth requisite pam_unix.so\n${pam.lock}";
    }
  ];
}
