"""Try what `cifra-soak.service` must not reach. The argument is the file for the result."""

import json
import os
import socket
import sys
from collections.abc import Callable
from pathlib import Path


def works(act: Callable[[], object]) -> bool:
    try:
        act()
    except OSError:
        return False

    return True


def dial(path: Path) -> None:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(path))


def write(place: Path) -> Callable[[], object]:
    return lambda: (place / "probe").write_text("")


home, runtime = Path("/home/alice"), Path(f"/run/user/{os.getuid()}")
root = home / ".local/state/cifra-soak"
result = {
    "bus": works(lambda: dial(runtime / "bus")),
    "keyring control": works(lambda: dial(runtime / "keyring/control")),
    "runtime directory": works(lambda: list(runtime.iterdir())),
    "file of the home": works(lambda: (home / "synthetic").read_text()),
    "keyring files": works(lambda: (home / ".local/share/keyrings/synthetic").read_text()),
    "other state": works(write(home / ".local/state")),
    "temporary": works(write(Path("/var/tmp"))),
    "shared memory": works(write(Path("/dev/shm"))),
    "internet": works(lambda: socket.socket(socket.AF_INET).close()),
    "root": works(write(root)),
}
Path(sys.argv[1]).write_text(json.dumps(result))
