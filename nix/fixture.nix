# The programs with their user units and the D-Bus file. The daemon has no guard here, so only
# test machines install this package (ADR 0008).
{ pkgs, cifra }:
let
  programs = cifra.overrideAttrs (old: {
    pname = "cifra-fixture-programs";
    cargoBuildFeatures = [ "cifrad/fixture" ];
    # The package `cifra` runs the tests.
    doCheck = false;
    meta = old.meta // {
      description = "Cifra without its guard, for test machines";
    };
  });
  out = placeholder "out";
in
pkgs.runCommand "cifra-fixture"
  {
    passthru = { inherit programs; };

    socket = ''
      [Unit]
      Description=Control socket of the keyring Cifra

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
      # On Arch Linux, only dbus.socket sets the address of the bus.
      Requires=cifra.socket dbus.socket
      After=cifra.socket dbus.socket

      [Service]
      # The daemon can wait for its name, so `dbus` would run into the time limit of a start.
      Type=exec
      ExecStart=${out}/bin/cifrad --listen-on-stdin
      StandardInput=socket
      StandardOutput=journal
      StandardError=journal
      Environment=XDG_DATA_HOME=%D
      Restart=on-failure
      # The guard refused the bus, and a new start would get the same answer.
      RestartPreventExitStatus=4
      TimeoutStopSec=30
      ${builtins.concatStringsSep "\n" (import ./sandbox.nix)}
    '';

    # A bus without systemd would run `Exec`. The daemon needs its unit, so that program fails.
    bus = ''
      [D-BUS Service]
      Name=org.freedesktop.secrets
      Exec=${out}/libexec/cifra/needs-systemd
      SystemdService=cifra.service
    '';

    passAsFile = [
      "socket"
      "service"
      "bus"
    ];
  }
  ''
    mkdir -p $out/{bin,libexec/cifra}
    ln -s ${programs}/bin/{cifra,cifrad} $out/bin/
    ln -s ${pkgs.coreutils}/bin/false $out/libexec/cifra/needs-systemd
    install -Dm444 $socketPath $out/lib/systemd/user/cifra.socket
    install -Dm444 $servicePath $out/lib/systemd/user/cifra.service
    install -Dm444 $busPath $out/share/dbus-1/services/org.freedesktop.secrets.service
  ''
