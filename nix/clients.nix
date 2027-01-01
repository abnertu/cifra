# The programs of the recorded client runs, in the machine of `client-check`.
{ pkgs, lib, ... }:
let
  python = pkgs.python3.withPackages (packages: [
    packages.keyring
    packages.pygobject3
    packages.secretstorage
  ]);
  # The Electron of Vesktop. It seals a text with `safeStorage` into a file, and opens it again.
  electron = pkgs.writeTextDir "main.js" ''
    const { app, safeStorage } = require('electron');
    const fs = require('fs');
    const [file, text] = [process.env.PROBE_FILE, process.env.PROBE_TEXT];

    app.whenReady().then(() => {
      if (!safeStorage.isEncryptionAvailable()) {
        console.log('no encryption');
      } else if (text) {
        fs.writeFileSync(file, safeStorage.encryptString(text));
        console.log('stored');
      } else {
        console.log(safeStorage.decryptString(fs.readFileSync(file)));
      }

      app.exit(0);
    });
  '';
  electronPackage = pkgs.writeTextDir "package.json" ''{"name":"probe","version":"1.0.0","main":"main.js"}'';
  # The package has no program, and its source has one for tests.
  qtkeychain = pkgs.kdePackages.qtkeychain.overrideAttrs (old: {
    pname = "qtkeychain-client";
    outputs = [ "out" ];
    dontWrapQtApps = true;
    cmakeFlags = old.cmakeFlags or [ ] ++ [ "-DBUILD_TEST_APPLICATION=ON" ];
    postInstall = ''
      find . -name testclient -type f -exec install -D {} $out/bin/testclient \;
      patchelf --set-rpath "$out/lib:$(patchelf --print-rpath $out/bin/testclient | tr ':' '\n' | grep -v ^/build | paste -sd:)" $out/bin/testclient
    '';
  });
  path = lib.makeSearchPathOutput "out" "lib/girepository-1.0" [
    pkgs.glib
    pkgs.gobject-introspection-unwrapped
    pkgs.libsecret
  ];
in
{
  virtualisation = {
    memorySize = lib.mkOverride 40 5120;
    cores = lib.mkForce 4;
    diskSize = 4096;
  };
  environment.systemPackages = [
    pkgs.chromium
    pkgs.git-credential-manager
    pkgs.gitFull
    pkgs.networkmanagerapplet
    pkgs.remmina
    pkgs.seahorse
    pkgs.tigervnc
    pkgs.wireguard-tools
    qtkeychain
    (pkgs.writeShellScriptBin "client-python" ''
      GI_TYPELIB_PATH=${path} exec ${python}/bin/python3 -W ignore "$@"
    '')
    # pgAdmin looks for a keyring with a new Python, which has no modules in nixpkgs. Without this path, it
    # never uses a keyring.
    (pkgs.writeShellScriptBin "pgadmin4" ''
      PYTHONPATH=${pkgs.python3Packages.makePythonPath [ pkgs.python3Packages.keyring ]} \
        exec ${pkgs.pgadmin4-desktopmode}/bin/pgadmin4
    '')
    (pkgs.writeShellScriptBin "electron-probe" ''
      exec ${pkgs.electron_45}/bin/electron --password-store=gnome-libsecret ${
        pkgs.symlinkJoin {
          name = "electron-probe";
          paths = [
            electron
            electronPackage
          ];
        }
      }
    '')
  ];
  networking = {
    networkmanager.enable = true;
    useDHCP = lib.mkForce false;
  };
  # No session of alice is active for polkit, because the commands do not come from a terminal.
  security.polkit.extraConfig = ''
    polkit.addRule(function (action, subject) {
      if (action.id.indexOf("org.freedesktop.NetworkManager.") == 0 && subject.user == "alice") {
        return polkit.Result.YES;
      }
    });
  '';
  services.postgresql = {
    enable = true;
    enableTCPIP = true;
    authentication = lib.mkForce ''
      local all all peer
      host all all 127.0.0.1/32 scram-sha-256
    '';
    initialScript = pkgs.writeText "alice.sql" ''
      CREATE ROLE alice LOGIN PASSWORD 'synthetic-database';
      CREATE DATABASE alice OWNER alice;
    '';
  };
}
