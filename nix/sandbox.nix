# The sandbox of `cifra.service`. The unit of the soak takes the same list.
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
  "ProtectHome=read-only"
  # Only the store. The rest of `$XDG_DATA_HOME` holds units and D-Bus files, which the session
  # starts outside of this sandbox. `cifra.socket` makes the directory of the store first.
  "ReadWritePaths=%D/cifra"
  "InaccessiblePaths=-%D/keyrings"
  # `ProtectSystem` leaves these two writable.
  "InaccessiblePaths=-/dev/shm -/dev/mqueue"
]
