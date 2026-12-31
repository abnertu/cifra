"""Try what the sandbox of `cifra.service` forbids. The result goes to the directory of the store."""

import ctypes
import json
import mmap
import os
import resource
import socket
from collections.abc import Callable
from pathlib import Path


def works(act: Callable[[], object]) -> bool:
    try:
        act()
    except OSError:
        return False

    return True


def write(place: str | Path) -> Callable[[], object]:
    return lambda: Path(place).write_text("")


def write_and_run() -> None:
    """Take memory that a program can write and run."""
    mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC).close()


def change_personality() -> None:
    """Ask for the layout of a 32-bit system."""
    if ctypes.CDLL(None, use_errno=True).personality(0x0008) < 0:
        raise OSError(ctypes.get_errno(), "personality")


def trace() -> None:
    """Call `ptrace` in a child, because the filter kills the process that calls it."""
    child = os.fork()
    if child == 0:
        library = ctypes.CDLL(None)
        # PR_SET_DUMPABLE. The subtest `no_trace` looks for core dumps.
        library.prctl(4, 0, 0, 0, 0)
        library.ptrace(0, 0, 0, 0)
        os._exit(0)

    if os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) != 0:
        raise OSError("the child ended by a signal")


data = Path(os.environ["XDG_DATA_HOME"])
status = dict(
    line.split(":\t", 1)
    for line in Path("/proc/self/status").read_text().splitlines()
    if ":\t" in line
)
interfaces = {
    line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]
}
result = {
    "internet": works(lambda: socket.socket(socket.AF_INET).close()),
    "interfaces": interfaces != {"lo"},
    "home": works(write("/home/alice/probe")),
    "data": works(write(data / "probe")),
    # Both hold programs that the session starts outside of the sandbox.
    "units": works(write("/home/alice/.config/systemd/user/probe.service")),
    "services": works(write(data / "dbus-1/services/probe.service")),
    "temporary": works(write("/var/tmp/probe")),
    "shared memory": works(write("/dev/shm/probe")),
    "message queues": works(write("/dev/mqueue/probe")),
    "keyrings": works(lambda: (data / "keyrings/synthetic").read_text()),
    "write and run": works(write_and_run),
    "personality": works(change_personality),
    "new rights": status["NoNewPrivs"] != "1",
    "trace": works(trace),
    "open files": os.umask(0) != 0o077,
    "core dump": resource.getrlimit(resource.RLIMIT_CORE) != (0, 0),
    "store": works(write(data / "cifra/probe")),
}
(data / "cifra/probe").unlink(missing_ok=True)
(data / "cifra/probe.json").write_text(json.dumps(result))
