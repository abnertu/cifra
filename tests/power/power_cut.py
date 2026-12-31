"""Stop a disk at each flush of a store, and read the store on what is there.

Usage: power_cut.py FILE_SYSTEM DISK LOG REPLAY

It runs as root in a virtual machine, and writes over the three disks. `dm-log-writes` keeps each
write of `DISK` in `LOG`, in the order of the disk. A mark in the log stands for each change that
the daemon acknowledged. The program then writes the log to `REPLAY`, stops at each flush, and
mounts a snapshot of that state. This is the state after a power loss: the disk had each write from
before the flush, and none of the later ones.
"""

import os
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

INTEROP = Path(os.environ["TEST_INTEROP"])
sys.path.insert(0, str(INTEROP))

from harness import ANY_SOCKET, BUS, SERVICE, Client  # noqa: E402
from jeepney.bus_messages import message_bus  # noqa: E402
from store_reader import read_store  # noqa: E402

SECTOR = 512
MAGIC = 0x6A736677736872
# The mark that the kernel writes when the device goes away.
END = b"dm-log-writes-end"
FLUSH, FUA, DISCARD, MARK = 1, 2, 4, 8
# The disk of the test has no data to remove, and a discard would only make the log longer.
MAKE = {
    "ext4": ("mkfs.ext4", "-q", "-E", "nodiscard"),
    "btrfs": ("mkfs.btrfs", "--quiet", "--nodiscard"),
    "xfs": ("mkfs.xfs", "-q", "-K"),
}
CHANGES = 8
PASSWORDS = (b"synthetic-1", b"synthetic-2")
# The daemon must open the store again after the change of the password.
CHANGE_OF_PASSWORD = 4


@dataclass(frozen=True)
class Promise:
    """What the store must hold from a mark on."""

    items: int
    # The passwords that can open it. The first one must, when it is alone.
    passwords: tuple[bytes, ...]


@dataclass(frozen=True)
class Entry:
    """One record of the log."""

    sector: int
    sectors: int
    flags: int
    data: bytes


def run(*command: str, text: bytes = b"", environment: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        command,
        input=text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=environment,
        timeout=120,
    )
    output = result.stdout.decode(errors="replace")
    if result.returncode != 0:
        raise AssertionError(f"{command} ended with {result.returncode}: {output}")

    return output


def sectors(disk: str) -> int:
    return int(run("blockdev", "--getsz", disk))


@contextmanager
def mapped(name: str, table: str) -> Iterator[str]:
    """A device of the device mapper."""
    run("dmsetup", "create", name, "--table", table)
    try:
        yield f"/dev/mapper/{name}"
    finally:
        run("dmsetup", "remove", "--retry", name)


@contextmanager
def mounted(kind: str, device: str, place: Path) -> Iterator[None]:
    run("mount", "-t", kind, device, str(place))
    try:
        yield
    finally:
        run("umount", str(place))


class Writer:
    """The daemon on the logged disk, with a mark after each answer."""

    def __init__(self, data: Path, home: Path, log: str) -> None:
        self.home = home
        self.log = log
        self.marks = 0
        self.promises: list[Promise] = []
        runtime = home / "runtime"
        (runtime / "dbus").mkdir(mode=0o700, parents=True)
        socket = runtime / "dbus" / "socket"
        config = home / "bus.conf"
        config.write_text(BUS.replace(ANY_SOCKET, f"unix:path={socket}"))
        self.address = f"unix:path={socket}"
        self.environment = {
            "DBUS_SESSION_BUS_ADDRESS": self.address,
            "HOME": str(home),
            "PATH": os.environ["PATH"],
            "XDG_DATA_HOME": str(data),
            "XDG_RUNTIME_DIR": str(runtime),
        }
        self.bus = subprocess.Popen(
            ["dbus-daemon", f"--config-file={config}", "--nofork"], env=self.environment
        )
        while not socket.exists():
            time.sleep(0.01)

    def mark(self, promise: Promise) -> None:
        self.promises.append(promise)
        run("dmsetup", "message", self.log, "0", "mark", str(self.marks))
        self.marks += 1

    def cifra(self, *options: str, text: bytes = b"") -> None:
        run("cifra", *options, text=text, environment=self.environment)

    @contextmanager
    def daemon(self, password: bytes) -> Iterator[Client]:
        client = Client(self.address)
        daemon = subprocess.Popen(["cifrad"], env=self.environment)
        try:
            query = message_bus.NameHasOwner(SERVICE)
            while not client.connection.send_and_get_reply(query, timeout=10).body[0]:
                time.sleep(0.01)

            end = time.monotonic() + 20
            while not (self.home / "runtime/cifra/control").exists():
                assert time.monotonic() < end and daemon.poll() is None
                time.sleep(0.01)

            self.cifra("unlock", text=password + b"\n")
            yield client
        finally:
            client.close()
            daemon.kill()
            daemon.wait()

    def store(self, password: bytes, numbers: range) -> None:
        """Store items, and mark each answer."""
        with self.daemon(password) as client:
            session = client.open_session()
            for number in numbers:
                name = str(number)
                client.create(session, name, {"number": name}, f"secret-{name}".encode())
                self.mark(Promise(number, (password,)))

    def write(self) -> None:
        """Make a store and change it, also its password."""
        first, second = PASSWORDS
        self.cifra("init", "--kdf-memory", "64", text=first + b"\n")
        self.mark(Promise(0, (first,)))
        self.store(first, range(1, CHANGE_OF_PASSWORD + 1))
        # Nobody waits for the change yet, so each password can be the right one.
        self.mark(Promise(CHANGE_OF_PASSWORD, PASSWORDS))
        text = b"\n".join(PASSWORDS) + b"\n"
        self.cifra("change-password", "--kdf-memory", "64", text=text)
        self.mark(Promise(CHANGE_OF_PASSWORD, (second,)))
        self.store(second, range(CHANGE_OF_PASSWORD + 1, CHANGES + 1))


def entries(log: str) -> Iterator[Entry]:
    """The records of the log, as `drivers/md/dm-log-writes.c` of Linux writes them."""
    with Path(log).open("rb") as file:
        magic, version, count, size = struct.unpack("<QQQI", file.read(28))
        assert (magic, version) == (MAGIC, 1), (magic, version)
        file.seek(size)
        for _ in range(count):
            head = file.read(size)
            sector, number, flags, length = struct.unpack_from("<QQQQ", head)
            if flags & MARK:
                # The text of a mark is in the block of its head.
                yield Entry(sector, 0, flags, head[32 : 32 + length].rstrip(b"\0"))
                continue

            data = b"" if flags & DISCARD else file.read(number * SECTOR)
            yield Entry(sector, number, flags, data)


def verify(password: bytes, environment: dict[str, str], *, is_change: bool) -> None:
    """`cifra verify` finds no fault. Inside a change of the password, the copy can be older."""
    result = subprocess.run(
        ["cifra", "verify"],
        input=password + b"\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=environment,
        timeout=120,
    )
    lines = result.stdout.decode().splitlines()
    faults = [line for line in lines if ": ok" not in line and line != "keys.copy: same"]
    if (result.returncode, faults) == (0, []):
        return

    if not is_change or (result.returncode, faults) != (6, ["keys.copy: differs"]):
        raise AssertionError(f"`cifra verify` ended with {result.returncode}: {lines}")


def assert_whole(store: Path, promise: Promise, environment: dict[str, str]) -> None:
    """Both programs open the store, and each acknowledged change is there."""
    faults = []
    for password in promise.passwords:
        try:
            verify(password, environment, is_change=len(promise.passwords) > 1)
            items = read_store(store, password).collections["login"].items
        except Exception as error:
            faults.append(repr(error))

            continue

        found = {int(item.attributes["number"]): item.value.decode() for item in items}
        expected = {number: f"secret-{number}" for number in range(1, promise.items + 1)}
        # The next change can be there before its answer.
        following = {promise.items + 1: f"secret-{promise.items + 1}"}
        assert found in (expected, expected | following), (promise, found)

        return

    raise AssertionError(faults, [path.name for path in store.iterdir()])


def replay(kind: str, log: str, disk: str, promises: list[Promise], place: Path) -> int:
    """Look at the store after each flush. Return the number of looks."""
    length = sectors(disk)
    changes = place / "changes"
    looks = 0
    promise = None
    state = place / "state"
    state.mkdir()
    environment = {
        "HOME": str(place),
        "PATH": os.environ["PATH"],
        "XDG_DATA_HOME": str(state / "data"),
        "XDG_RUNTIME_DIR": str(place),
    }
    with Path(disk).open("r+b", buffering=0) as target:
        for entry in entries(log):
            if entry.data == END:
                break

            if entry.flags & MARK:
                promise = promises[int(entry.data)]
            elif entry.flags & DISCARD:
                target.seek(entry.sector * SECTOR)
                target.write(bytes(entry.sectors * SECTOR))
            elif entry.data:
                target.seek(entry.sector * SECTOR)
                target.write(entry.data)

            if promise is None or not entry.flags & (FLUSH | FUA | MARK):
                continue

            os.fsync(target.fileno())
            changes.write_bytes(b"")
            os.truncate(changes, 64 << 20)
            loop = run("losetup", "--find", "--show", str(changes)).strip()
            # The look can repair the file system, so its writes go to a file beside it.
            table = f"0 {length} snapshot {disk} {loop} N 8"
            try:
                with mapped("look", table) as device, mounted(kind, device, state):
                    assert_whole(state / "data" / "cifra", promise, environment)
            except AssertionError as error:
                raise AssertionError(f"{kind}, look {looks} after {promise}: {error}") from error
            finally:
                run("losetup", "--detach", loop)

            looks += 1

    return looks


def main() -> None:
    kind, disk, log, target = sys.argv[1:]
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary)
        table = f"0 {sectors(disk)} log-writes {disk} {log}"
        with mapped("logged", table) as device:
            run(*MAKE[kind], device)
            place = home / "store"
            place.mkdir()
            with mounted(kind, device, place):
                data = place / "data"
                data.mkdir(mode=0o700)
                writer = Writer(data, home, "logged")
                try:
                    writer.write()
                finally:
                    writer.bus.terminate()
                    writer.bus.wait()

        looks = replay(kind, log, target, writer.promises, home)

    assert looks > len(writer.promises), looks
    print(f"{kind}: the store is whole at {looks} moments")


if __name__ == "__main__":
    main()
