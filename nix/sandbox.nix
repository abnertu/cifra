# The sandbox of `cifra.service` and of `cifra-soak.service`. The root is empty, and only the paths named here
# are in it. Each unit adds its own paths, which must be below /home or /run.
{ pkgs }:
let
  # systemd cannot make the places for its mounts in the store.
  root = pkgs.runCommand "cifra-root" { } ''
    mkdir -p $out/{dev,etc,home,nix/store,proc,run,sys,tmp,var/tmp}
    touch $out/etc/passwd
  '';
in
[
  "NoNewPrivileges=yes"
  "LimitCORE=0"
  "UMask=0077"
  "RestrictAddressFamilies=AF_UNIX"
  "PrivateNetwork=yes"
  # Keys of the kernel, such as tickets of Kerberos. The unit gets no keyring of the session. The keyring of
  # the user could be linked again, so the calls for keys are out too.
  "KeyringMode=private"
  "SystemCallFilter=@system-service"
  "SystemCallFilter=~@keyring"
  "SystemCallArchitectures=native"
  "MemoryDenyWriteExecute=yes"
  "LockPersonality=yes"
  # When the kernel gives no user namespace, systemd refuses the start for this line. It can ignore others.
  "RootDirectory=${root}"
  "TemporaryFileSystem=/home:ro /run:ro"
  "BindReadOnlyPaths=/nix/store /etc/passwd"
  "PrivateIPC=yes"
  "PrivateDevices=yes"
  # `PrivateDevices` leaves the terminals of the user and the shared memory of the session. `+` stands for
  # the root of the sandbox.
  "InaccessiblePaths=-+/dev/pts -+/dev/shm -+/dev/mqueue"
  # The user can write to the groups of the other units.
  "ProtectControlGroups=yes"
  # A key must not reach the disk, also when the memory lock limit is too low.
  "MemorySwapMax=0"
]
