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
  # The parent and not the store. A mount of the store would hide that somebody replaced it.
  "ReadWritePaths=%D"
  "InaccessiblePaths=-%D/keyrings"
]
