"""Try what the sandbox of `cifra.service` forbids. The result goes to the directory of the store."""

import ctypes
import json
import mmap
import os
import resource
import sys
from pathlib import Path

from outside import in_child, reached, works, write


def write_and_run() -> None:
    """Take memory that a program can write and run."""
    mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC).close()


def change_personality() -> None:
    """Ask for the layout of a 32-bit system."""
    if ctypes.CDLL(None, use_errno=True).personality(0x0008) < 0:
        raise OSError(ctypes.get_errno(), "personality")


def trace() -> None:
    library = ctypes.CDLL(None)
    library.ptrace(0, 0, 0, 0)


data, home = Path(os.environ["XDG_DATA_HOME"]), Path("/home/alice")
status = dict(
    line.split(":\t", 1)
    for line in Path("/proc/self/status").read_text().splitlines()
    if ":\t" in line
)
result = {
    **reached(),
    "home": works(write(home / "probe")),
    "file of the home": works(lambda: (home / "synthetic").read_text()),
    "data": works(write(data / "probe")),
    # Both hold programs that the session starts outside of the sandbox.
    "units": works(write(home / ".config/systemd/user/probe.service")),
    "services": works(write(data / "dbus-1/services/probe.service")),
    "keyrings": works(lambda: (data / "keyrings/synthetic").read_text()),
    "write and run": works(write_and_run),
    "personality": works(change_personality),
    "new rights": status["NoNewPrivs"] != "1",
    "trace": works(lambda: in_child(trace)),
    "open files": os.umask(0) != 0o077,
    "core dump": resource.getrlimit(resource.RLIMIT_CORE) != (0, 0),
    "store": works(write(data / "cifra/probe")),
}
(data / "cifra/probe").unlink(missing_ok=True)
Path(sys.argv[1]).write_text(json.dumps(result))
