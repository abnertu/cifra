"""Try what `cifra-soak.service` must not reach. The argument is the file for the result."""

import json
import os
import resource
import sys
from pathlib import Path

from outside import dial, reached, works, write

home, runtime = Path("/home/alice"), Path(f"/run/user/{os.getuid()}")
root = home / ".local/state/cifra-soak"
result = {
    **reached(),
    "bus": works(lambda: dial(runtime / "bus")),
    "keyring control": works(lambda: dial(runtime / "keyring/control")),
    "runtime directory": works(lambda: list(runtime.iterdir())),
    "file of the home": works(lambda: (home / "synthetic").read_text()),
    "keyring files": works(lambda: (home / ".local/share/keyrings/synthetic").read_text()),
    "other state": works(write(home / ".local/state/probe")),
    # A test driver runs as root, and its processes show without a namespace too.
    "processes": len([path for path in Path("/proc").iterdir() if path.name.isdigit()]) > 3,
    "large files": resource.getrlimit(resource.RLIMIT_FSIZE)[0] == resource.RLIM_INFINITY,
    "root": works(write(root / "probe")),
}
Path(sys.argv[1]).write_text(json.dumps(result))
