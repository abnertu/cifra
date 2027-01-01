# The programs with their user units, the D-Bus file and the PAM files. The daemon has no guard here, so only
# test machines install this package (ADR 0008).
{ pkgs, cifra }:
let
  programs = cifra.overrideAttrs (old: {
    pname = "cifra-fixture-programs";
    cargoBuildFeatures = [
      "cifra-cli/fixture"
      "cifrad/fixture"
    ];
    # The package `cifra` runs the tests.
    doCheck = false;
    meta = old.meta // {
      description = "Cifra without its guard, for test machines";
    };
  });
  out = placeholder "out";
  sandbox = import ./sandbox.nix { inherit pkgs; };
  pam = import ./pam.nix {
    inherit (pkgs) lib;
    cifra = "${out}/bin/cifra";
  };
in
pkgs.runCommand "cifra-fixture"
  {
    passthru = { inherit programs; };

    socket = ''
      [Unit]
      Description=Control socket of the keyring Cifra
      # As for the service.
      X-SwitchMethod=keep-old
      # A unit at its start limit stays down, and the keyring would be gone until the next login.
      StartLimitIntervalSec=0

      [Socket]
      ListenStream=%t/cifra/control
      SocketMode=0600
      DirectoryMode=0700
      # The service cannot start without this directory, and its sandbox cannot make it.
      Environment=XDG_DATA_HOME=%D
      ExecStartPre=${out}/bin/cifrad --make-directory

      [Install]
      WantedBy=sockets.target
    '';

    service = ''
      [Unit]
      Description=Keyring Cifra
      # sd-switch of Home Manager leaves the daemon alone when a new build changes this file. A new daemon
      # would be locked, and a client at a prompt would never go on. The next session starts the new build.
      X-SwitchMethod=keep-old
      # On Arch Linux, only dbus.socket sets the address of the bus.
      Requires=cifra.socket dbus.socket
      After=cifra.socket dbus.socket
      # As for the socket. A daemon that ends at each start gets a slower pace instead.
      StartLimitIntervalSec=0

      [Service]
      # The daemon can wait for its name, so `dbus` would run into the time limit of a start.
      Type=exec
      ExecStart=${out}/bin/cifrad --listen-on-stdin
      StandardInput=socket
      StandardOutput=journal
      StandardError=journal
      Environment=XDG_DATA_HOME=%D
      Restart=on-failure
      # 2, 3 and 6 seconds, and then 10 seconds each time. The helper of PAM waits for 20 seconds.
      RestartSec=2
      RestartSteps=3
      RestartMaxDelaySec=10
      # The guard refused the bus, and a new start would get the same answer.
      RestartPreventExitStatus=4
      TimeoutStopSec=30
      ${builtins.concatStringsSep "\n" sandbox}
      # Of the runtime directory, only the bus of the session.
      BindPaths=%t/bus
      # Of the home, only the directory of the data, and only the store in it can be written. The rest
      # of it holds units and D-Bus files, which the session starts outside of this sandbox. With the
      # store alone, the daemon would not see that a person moved it away, and write on into it.
      BindReadOnlyPaths=%D
      # `+` stands for the root of the sandbox.
      ReadWritePaths=+%D/cifra
      InaccessiblePaths=-+%D/keyrings
    '';

    # A bus without systemd would run `Exec`. The daemon needs its unit, so that program fails.
    bus = ''
      [D-BUS Service]
      Name=org.freedesktop.secrets
      Exec=${out}/libexec/cifra/needs-systemd
      SystemdService=cifra.service
    '';

    inherit (pam) lock passwd;

    passAsFile = [
      "socket"
      "service"
      "bus"
      "lock"
      "passwd"
    ];
  }
  ''
    mkdir -p $out/{bin,libexec/cifra}
    ln -s ${programs}/bin/{cifra,cifrad} $out/bin/
    ln -s ${pkgs.coreutils}/bin/false $out/libexec/cifra/needs-systemd
    install -Dm444 $socketPath $out/lib/systemd/user/cifra.socket
    install -Dm444 $servicePath $out/lib/systemd/user/cifra.service
    install -Dm444 $busPath $out/share/dbus-1/services/org.freedesktop.secrets.service
    install -Dm444 $lockPath $out/share/cifra/pam/lock
    install -Dm444 $passwdPath $out/share/cifra/pam/passwd
  ''
