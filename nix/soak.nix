# The long soak of gate 3 with its user unit. It uses the default package, which has the guard, and a bus of
# its own. It owns no name on the bus of the session.
{
  pkgs,
  cifra,
  python,
  source,
  commit,
}:
let
  # The root of the run.
  root = "%S/cifra-soak";
  sandbox = import ./sandbox.nix { inherit pkgs; };
  program = pkgs.writeShellScript "cifra-soak" ''
    export PATH=${pkgs.lib.makeBinPath [ pkgs.dbus ]}
    export TEST_CIFRAD=${cifra}/bin/cifrad TEST_CIFRA=${cifra}/bin/cifra
    exec ${python}/bin/python3 -B ${source}/scripts/soak_live.py "$@"
  '';
in
pkgs.runCommand "cifra-soak"
  {
    unit = ''
      [Unit]
      Description=Long soak of the keyring Cifra with synthetic secrets

      [Service]
      Type=exec
      ExecStart=${placeholder "out"}/bin/cifra-soak live --commit ${commit} --root ${root}
      # systemd gives this short program the sandbox without its own network and IPC. It opens no socket.
      ExecStopPost=${placeholder "out"}/bin/cifra-soak ended --root ${root}
      # A fault ends the run for good, and a new start would only say so.
      Restart=no
      # The program ends its daemon and its bus.
      KillMode=mixed
      Nice=19
      MemoryMax=1G
      # A daemon that writes without an end stops here.
      LimitFSIZE=32M
      # The program writes the evidence of a kill for memory. By default, systemd would end it too.
      OOMPolicy=continue
      StateDirectory=cifra-soak
      StateDirectoryMode=0700
      ${builtins.concatStringsSep "\n" sandbox}
      # Of the home, only the root of the run.
      BindPaths=${root}
      # The names of the other processes of the user are out of sight too.
      PrivatePIDs=yes

      [Install]
      WantedBy=default.target
    '';
    passAsFile = [ "unit" ];
    meta.mainProgram = "cifra-soak";
  }
  ''
    install -Dm555 ${program} $out/bin/cifra-soak
    install -Dm444 $unitPath $out/lib/systemd/user/cifra-soak.service
  ''
