# A lost power on a real file system. The model of the store tests has none, and a kill keeps the
# page cache.
{
  pkgs,
  guarded,
  python,
}:
let
  kinds = [
    "ext4"
    "btrfs"
    "xfs"
  ];
  # The disk, its log and the replay.
  disks = pkgs.lib.concatMap (_: [
    384
    1024
    384
  ]) kinds;
in
pkgs.testers.runNixOSTest {
  name = "cifra-power-cut";
  nodes.machine = {
    virtualisation = {
      memorySize = 1536;
      emptyDiskImages = disks;
    };
    boot = {
      kernelModules = [
        "dm-log-writes"
        "dm-snapshot"
        "loop"
      ];
      supportedFilesystems = [
        "btrfs"
        "ext4"
        "xfs"
      ];
    };
    environment.systemPackages = [
      guarded
      pkgs.dbus
      pkgs.lvm2
      python
    ];
  };
  skipTypeCheck = true;
  skipLint = true;
  testScript = ''
    machine.wait_for_unit("multi-user.target")
    disks = [f"/dev/vd{letter}" for letter in "bcdefghij"]
    for number, kind in enumerate(${builtins.toJSON kinds}):
        with subtest(f"power cut: {kind}"):
            names = " ".join(disks[3 * number : 3 * number + 3])
            command = f"TEST_DAEMON=cifrad TEST_INTEROP=${../tests/interop} python3 -B ${../tests/power/power_cut.py} {kind} {names}"
            print(machine.succeed(f"{command} 2>&1", timeout=600))
  '';
}
