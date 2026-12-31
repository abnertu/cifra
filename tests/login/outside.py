"""What neither unit may reach: the shared part of the two probes, and the places that they need."""

import ctypes
import os
import socket
from collections.abc import Callable
from pathlib import Path

from vm import Vm

TEMPORARY = Path("/tmp/outside")
# The last two lead to the network without a socket of the internet.
SOCKETS = {
    "temporary socket": TEMPORARY / "socket",
    "system bus": Path("/run/dbus/system_bus_socket"),
    "resolver": Path("/run/systemd/resolve/io.systemd.Resolve"),
    "Nix daemon": Path("/nix/var/nix/daemon-socket/socket"),
}
SEGMENT = 0x43464354
# The numbers of `add_key` and `keyctl` on x86-64, and three commands of the second.
ADD_KEY, KEYCTL = 248, 250
LINK, SEARCH, READ = 8, 10, 11
SESSION_KEYS, USER_KEYS = -3, -4
KEY = (b"user", b"cifra-outside")


def works(act: Callable[[], object]) -> bool:
    """Whether the act has a result. An empty list is none."""
    try:
        result = act()
    except OSError:
        return False

    return result is None or bool(result)


def dial(path: Path) -> None:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(path))


def write(place: Path) -> Callable[[], None]:
    def act() -> None:
        place.write_text("")

    return act


def open_terminals() -> list[Path]:
    """The terminals of the user that take a byte."""
    return [path for path in Path("/dev/pts").iterdir() if os.access(path, os.W_OK)]


def take_group() -> None:
    """Open the control group of the user manager, which can end each unit of the session."""
    user = os.getuid()
    group = f"/sys/fs/cgroup/user.slice/user-{user}.slice/user@{user}.service/cgroup.procs"
    os.close(os.open(group, os.O_WRONLY))


def in_child(act: Callable[[], object]) -> None:
    """Do an act in a child, because the filter kills the process that does it."""
    child = os.fork()
    if child == 0:
        # PR_SET_DUMPABLE. The subtest `no_trace` looks for core dumps.
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)
        try:
            act()
        except OSError:
            os._exit(1)

        os._exit(0)

    if os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) != 0:
        raise OSError("the child failed, or ended by a signal")


def read_key() -> None:
    """Link each keyring of the user, and read a key from it."""
    call, data = ctypes.CDLL(None).syscall, ctypes.create_string_buffer(64)
    for line in Path("/proc/keys").read_text().splitlines():
        if f" _uid.{os.getuid()}:" in line:
            call(KEYCTL, LINK, int(line.split()[0], 16), SESSION_KEYS)
            key = call(KEYCTL, SEARCH, SESSION_KEYS, *KEY, 0)
            if key > 0 and call(KEYCTL, READ, key, data, 64) > 0:
                return

    raise OSError("no key")


def swap_limit() -> str:
    group = Path("/proc/self/cgroup").read_text().split("::", 1)[1].strip()

    return Path(f"/sys/fs/cgroup{group}/memory.swap.max").read_text().strip()


def reached() -> dict[str, bool]:
    """Each place outside, and whether this process reaches it."""
    interfaces = Path("/proc/net/dev").read_text().splitlines()[2:]

    return {
        **{name: works(lambda path=path: dial(path)) for name, path in SOCKETS.items()},
        "temporary file": works(lambda: (TEMPORARY / "file").read_text()),
        "other temporary": works(write(Path("/var/tmp/outside"))),
        "shared memory": works(write(Path("/dev/shm/outside"))),
        "message queues": works(write(Path("/dev/mqueue/outside"))),
        "memory segment": ctypes.CDLL(None).shmget(SEGMENT, 0, 0) >= 0,
        "key": works(lambda: in_child(read_key)),
        "terminal": works(open_terminals),
        "device": Path("/dev/kmsg").exists(),
        "control groups": works(take_group),
        "internet": works(lambda: socket.socket(socket.AF_INET).close()),
        "interfaces": {line.split(":")[0].strip() for line in interfaces} != {"lo"},
        "swap": swap_limit() != "0",
    }


HOLD = f"""
import ctypes, os, socket, time
listener = socket.socket(socket.AF_UNIX)
listener.bind("{SOCKETS["temporary socket"]}")
listener.listen()
ctypes.CDLL(None).shmget({SEGMENT}, 4096, 0o1600)
ctypes.CDLL(None).syscall({ADD_KEY}, {KEY[0]}, {KEY[1]}, b"synthetic", 9, {USER_KEYS})
held = os.openpty()
open("{TEMPORARY}/file", "w").write("synthetic")
time.sleep(1000)
"""


def make(vm: Vm) -> None:
    """Make each place, so that only a sandbox can refuse it."""
    vm.alice("mkdir", str(TEMPORARY))
    vm.alice("sh", "-c", f"cat > {TEMPORARY}/hold.py", text=HOLD)
    vm.alice("sh", "-c", f"{vm.tools['python']} {TEMPORARY}/hold.py > /dev/null 2>&1 &")
    vm.machine.wait_until_succeeds(f"test -s {TEMPORARY}/file", timeout=30)


def remove(vm: Vm) -> None:
    # The brackets keep the shell of this command out of the pattern.
    vm.succeed(f"pkill -f '[h]old.py'; rm -r {TEMPORARY}")
