"""Try what the sandbox of `cifra.service` forbids. The result goes to the data directory."""

import json
import os
import socket
from collections.abc import Callable
from pathlib import Path


def works(act: Callable[[], object]) -> bool:
    try:
        act()
    except OSError:
        return False

    return True


data = Path(os.environ["XDG_DATA_HOME"])
result = {
    "internet": works(lambda: socket.socket(socket.AF_INET).close()),
    "home": works(lambda: Path("/home/alice/probe").write_text("")),
    "temporary": works(lambda: Path("/var/tmp/probe").write_text("")),
    "keyrings": works(lambda: (data / "keyrings/synthetic").read_text()),
    "data": works(lambda: (data / "probe").write_text("")),
}
(data / "probe.json").write_text(json.dumps(result))
