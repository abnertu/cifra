# The sandbox of `cifra.service` and of `cifra-soak.service`: how the unit sees the home, and the one directory
# that it can write to.
{ home, directory }:
[
  "NoNewPrivileges=yes"
  "LimitCORE=0"
  "UMask=0077"
  "RestrictAddressFamilies=AF_UNIX"
  "PrivateNetwork=yes"
  "SystemCallFilter=@system-service"
  "SystemCallArchitectures=native"
  "MemoryDenyWriteExecute=yes"
  "LockPersonality=yes"
  # systemd leaves /home and /run/user writable here, and `ProtectHome` closes them.
  "ProtectSystem=strict"
  "ProtectHome=${home}"
  "ReadWritePaths=${directory}"
  "InaccessiblePaths=-%D/keyrings"
  # `ProtectSystem` leaves these two writable.
  "InaccessiblePaths=-/dev/shm -/dev/mqueue"
]
