#!/usr/bin/env python3
"""Kill the daemon while it writes, and compare its store with a ledger.

Two clients change synthetic items. A kill ends the daemon in the middle, and a
new daemon opens the store. Each change that a client saw as done must be there.

The run has a bus, a home and a store of its own below the given root. No child
inherits the environment of this program, and no call goes to a bus before this
program knows that its own daemon serves it.

`TEST_CIFRAD` and `TEST_CIFRA` hold the paths of the two programs.

Exit status: 0 after a good run, 1 after a difference, 4 when the bus can belong to somebody else.
"""

import argparse
import ctypes
import hashlib
import os
import random
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

INTEROP = Path(__file__).resolve().parent.parent / "tests" / "interop"
sys.path.insert(0, str(INTEROP))
os.environ.setdefault("TEST_DAEMON", os.environ["TEST_CIFRAD"])

from harness import (  # noqa: E402
    ANY_SOCKET,
    BUS,
    LOGIN,
    PROPERTIES,
    SECRET,
    SERVICE,
    Client,
    RemoteError,
    Session,
)
from jeepney.bus_messages import message_bus  # noqa: E402

CLIENTS = 2
# A client only deletes from this count of items on.
MOST_ITEMS = 60
# The longest time until a kill, in seconds.
LONGEST = 0.4
NEW_FILE = b".login.collection.new"
IN_MOVED_TO, IN_CREATE = 0x80, 0x100
# How far the clock of the computer can move while a change is open, in seconds.
MOST_CLOCK = 60
# What a call gets when the daemon ends before its answer, or before the call.
GONE = tuple(
    f"org.freedesktop.DBus.Error.{name}" for name in ("NoReply", "ServiceUnknown", "Disconnected")
)


class ForeignBusError(Exception):
    """The bus can belong to somebody else, so no call may go there."""


class DifferenceError(Exception):
    """The keyring is not what the ledger says, or a command failed."""


@dataclass(frozen=True)
class Version:
    """The versions of the secret and of the attributes of an item."""

    secret: int = 0
    attributes: int = 0


# The earliest and the latest value of a time, in seconds of 1970. `None` stands for now.
Span = tuple[float, float | None]


@dataclass
class Entry:
    """An item of the ledger. `None` stands for no item."""

    acknowledged: Version | None = None
    # The path of the item, from an answer or from the comparison after a restart.
    path: str = ""
    is_pending: bool = False
    pending: Version | None = None
    # When the last change went out.
    sent: float = 0
    # A comparison replaces a span by the time that it found.
    created: Span = (0, None)
    modified: Span = (0, None)

    def allows(self, found: Version | None) -> bool:
        """Whether the item can be in this state."""
        return found == self.acknowledged or (self.is_pending and found == self.pending)

    def check_times(self, version: Version, created: int, modified: int) -> None:
        """Refuse a time that the item cannot have in this version."""
        if version != self.acknowledged:
            self.modified = (self.sent - MOST_CLOCK, None)

        latest = time.time() + MOST_CLOCK
        for name, span, value in (
            ("created", self.created, created),
            ("modified", self.modified, modified),
        ):
            if not span[0] <= value <= (latest if span[1] is None else span[1]):
                raise DifferenceError(f"the time `{name}` is {value}, and the ledger has {span}")

        self.created, self.modified = (created, created), (modified, modified)


@dataclass
class Ledger:
    """Each item that a client ever sent."""

    seed: int
    entries: dict[int, Entry] = field(default_factory=dict[int, Entry])
    done: int = 0

    def secret(self, number: int, version: Version) -> bytes:
        """The secret of an item in one version."""
        text = f"{self.seed} {number} {version.secret}"

        return hashlib.sha256(text.encode()).hexdigest().encode()

    @staticmethod
    def attributes(number: int, version: Version) -> dict[str, str]:
        """The attributes of an item in one version."""
        return {"number": str(number), "version": str(version.attributes)}

    @staticmethod
    def names(number: int) -> tuple[str, str]:
        """The label and the content type of an item. No change touches them."""
        return f"synthetic {number}", f"text/synthetic-{number}"


def inode(path: Path) -> tuple[int, int] | None:
    """The device and the inode of a file, or `None` without one."""
    try:
        found = path.stat()
    except OSError:
        return None

    return found.st_dev, found.st_ino


def refuse_login_bus(address: str) -> None:
    """Refuse the bus of a login session, and each bus that cannot be compared with it."""
    match = re.fullmatch(r"unix:path=([^,;%]+)(,guid=[0-9a-f]+)?", address)
    if not match:
        raise ForeignBusError(f"the address {address} names no single socket file")

    ours = inode(Path(match[1]))
    login = [Path(f"/run/user/{os.getuid()}/bus")]
    if runtime := os.environ.get("XDG_RUNTIME_DIR"):
        login.append(Path(runtime) / "bus")

    if ours is None or ours in map(inode, login):
        raise ForeignBusError(f"{match[1]} is the bus of a login session, or no socket")


class Watch:
    """The names that files get in one directory, as inotify reports them."""

    def __init__(self, directory: Path, *names: bytes) -> None:
        self.names = names or (NEW_FILE,)
        libc = ctypes.CDLL(None, use_errno=True)
        self.descriptor = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if self.descriptor < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")

        events = IN_CREATE | IN_MOVED_TO
        if libc.inotify_add_watch(self.descriptor, bytes(directory), events) < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch")

    def wait(self, count: int, limit: float) -> bool:
        """Wait until one of the names appeared `count` times. `False` at the limit."""
        end = time.monotonic() + limit
        while count > 0 and (left := end - time.monotonic()) > 0:
            if select.select([self.descriptor], [], [], left)[0]:
                events = os.read(self.descriptor, 1 << 16)
                count -= sum(events.count(name + b"\0") for name in self.names)

        return count <= 0

    def close(self) -> None:
        """Drop the watch."""
        os.close(self.descriptor)


class Run:
    """One bus, one store and the daemons that serve it one after the other."""

    # The seconds until a daemon must serve.
    start_limit: float = 10

    def __init__(self, home: Path, seed: int, address: str | None) -> None:
        self.home = home
        self.random = random.Random(seed)
        self.ledger = Ledger(seed)
        self.password = secrets.token_hex(16).encode() + b"\n"
        self.store = home / "data" / "cifra"
        # The daemon refuses a bus at `<runtime>/bus`.
        self.runtime = home / "runtime"
        self.log = home / "daemon.log"
        self.environment = {
            "HOME": str(home),
            "PATH": os.environ["PATH"],
            "XDG_DATA_HOME": str(home / "data"),
            "XDG_RUNTIME_DIR": str(self.runtime),
        }
        self.address = address
        self.torn = 0
        self.is_killed = threading.Event()
        self.bus_process: subprocess.Popen[str] | None = None

    @contextmanager
    def bus(self) -> Iterator[None]:
        """Take the given bus, or start one that starts no service."""
        (self.runtime / "dbus").mkdir(mode=0o700, parents=True)
        bus = None
        try:
            if self.address is None:
                socket = self.runtime / "dbus" / "socket"
                config = self.home / "bus.conf"
                config.write_text(BUS.replace(ANY_SOCKET, f"unix:path={socket}"))
                bus = subprocess.Popen(
                    ["dbus-daemon", f"--config-file={config}", "--nofork", "--print-address"],
                    env=self.environment,
                    stdout=subprocess.PIPE,
                    text=True,
                )
                self.bus_process = bus
                assert bus.stdout
                self.address = bus.stdout.readline().strip()

            refuse_login_bus(self.address)
            self.environment["DBUS_SESSION_BUS_ADDRESS"] = self.address
            yield
        finally:
            if bus:
                bus.terminate()
                bus.communicate()

    def owner(self, client: Client) -> int | None:
        """The process that owns the name of the service. This asks the bus and not the owner."""
        query = message_bus.GetConnectionUnixProcessID(SERVICE)
        reply = client.connection.send_and_get_reply(query, timeout=10)
        # Without an owner, the answer is an error with a text.
        process = reply.body[0]

        return process if isinstance(process, int) else None

    @contextmanager
    def client(self) -> Iterator[Client]:
        """A connection to the bus of this run."""
        assert self.address
        client = Client(self.address)
        try:
            yield client
        finally:
            client.close()

    def cifra(self, *options: str) -> None:
        """Run `cifra`, which must succeed."""
        result = subprocess.run(
            [os.environ["TEST_CIFRA"], *options],
            env=self.environment,
            input=self.password,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
        )
        if result.returncode != 0:
            raise DifferenceError(
                f"`cifra {options[0]}` exited with {result.returncode}: {result.stdout.decode()}"
            )

    @contextmanager
    def daemon(self) -> Iterator[subprocess.Popen[bytes]]:
        """Start the daemon, and wait until it serves the bus. Kill it at the end."""
        with self.client() as client:
            if self.owner(client) is not None:
                raise ForeignBusError(f"another process owns {SERVICE}")

            with self.log.open("ab") as log:
                daemon = subprocess.Popen(
                    [os.environ["TEST_CIFRAD"]],
                    env=self.environment,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                )

            try:
                self.wait_for(daemon, client)
                yield daemon
            finally:
                daemon.kill()
                daemon.wait()

    def allows(self, _result: "subprocess.CompletedProcess[bytes]") -> bool:
        """Whether a report before the first unlock is right, also with an exit status above 0."""
        return False

    def wait_for(self, daemon: subprocess.Popen[bytes], client: Client) -> None:
        """Wait until this daemon owns the name and has its control socket."""
        end = time.monotonic() + self.start_limit
        while (owner := self.owner(client)) is None:
            if daemon.poll() is not None or time.monotonic() > end:
                raise DifferenceError(f"the daemon took no name: {self.log.read_text()}")

            time.sleep(0.002)

        if owner != daemon.pid:
            raise ForeignBusError(f"process {owner} owns {SERVICE}, and not the daemon of this run")

        # The daemon takes its name before it listens on its socket.
        while (
            result := subprocess.run(
                [os.environ["TEST_CIFRA"], "status"],
                env=self.environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
        ).returncode:
            if self.allows(result):
                return

            # 1 and 8 are an answer that is missing. Each other status is one that stays.
            if result.returncode not in (1, 8):
                raise DifferenceError(
                    f"`cifra status` exited with {result.returncode}: {result.stdout.decode()}"
                )

            if daemon.poll() is not None or time.monotonic() > end:
                raise DifferenceError(f"the daemon gave no report: {self.log.read_text()}")

            time.sleep(0.002)

    def compare(self) -> None:
        """Compare the keyring with the ledger, and take over the state of the pending items."""
        with self.client() as client:
            session = client.open_session()
            found: dict[int, tuple[str, Version]] = {}
            for path in client.get(LOGIN, "Collection", "Items")[1]:
                item = client.call(path, PROPERTIES, "GetAll", "s", f"{SECRET}.Item")[0]
                attributes = item["Attributes"][1]
                # A locked keyring shows its items without their attributes.
                if "number" not in attributes:
                    raise DifferenceError(f"{path} has no number. Is the keyring locked?")

                number = int(attributes["number"])
                entry = self.ledger.entries.get(number)
                if entry is None or number in found:
                    raise DifferenceError(f"item {number} is there and was not sent, or is double")

                answer = client.item(path, "GetSecret", "o", session.path)[0]
                secret, names = session.open(answer), (item["Label"][1], answer[3])
                if names != self.ledger.names(number):
                    raise DifferenceError(f"item {number} has the label and the type {names}")

                # The secret names its version, and the ledger says which ones can be there.
                states = (entry.acknowledged, entry.pending if entry.is_pending else None)
                versions = {
                    state.secret
                    for state in states
                    if state and self.ledger.secret(number, state) == secret
                }
                if not versions:
                    raise DifferenceError(f"item {number} has a secret that it cannot have")

                version = Version(versions.pop(), int(attributes["version"]))
                if attributes != self.ledger.attributes(number, version):
                    raise DifferenceError(f"item {number} has the attributes {attributes}")

                found[number] = (path, version)
                if entry.allows(version):
                    entry.check_times(version, item["Created"][1], item["Modified"][1])

        for number, entry in self.ledger.entries.items():
            path, version = found.get(number, ("", None))
            if not entry.allows(version):
                raise DifferenceError(f"item {number} is {version}, and the ledger has {entry}")

            entry.acknowledged = version
            entry.path = path
            entry.is_pending = False

        # A number is never used again, so an item that is gone needs no entry.
        self.ledger.entries = {
            number: entry for number, entry in self.ledger.entries.items() if entry.acknowledged
        }

    def change(self, client: Client, session: Session, number: int, choice: float) -> None:
        """Send one change of this item, and note its answer."""
        entry = self.ledger.entries.setdefault(number, Entry())
        old = entry.acknowledged
        if old is None:
            new = Version()
        elif choice < 0.4:
            new = Version(old.secret + 1, old.attributes)
        elif choice < 0.7:
            new = Version(old.secret, old.attributes + 1)
        else:
            new = None

        # The entry is pending before the call goes out.
        entry.pending = new
        entry.is_pending = True
        entry.sent = time.time()
        if old is None:
            entry.created = (entry.sent - MOST_CLOCK, None)

        self.on_pending()
        if new is None:
            client.item(entry.path, "Delete")
        elif old is None:
            attributes = self.ledger.attributes(number, new)
            value = self.ledger.secret(number, new)
            label, content_type = self.ledger.names(number)
            entry.path = client.create(session, label, attributes, value, content_type)
        elif new.secret != old.secret:
            secret = session.seal(self.ledger.secret(number, new), self.ledger.names(number)[1])
            client.item(entry.path, "SetSecret", "(oayays)", secret)
        else:
            attributes = self.ledger.attributes(number, new)
            client.set(entry.path, "Item", "Attributes", ("a{ss}", attributes))

        entry.acknowledged = new
        entry.modified = (entry.sent - MOST_CLOCK, None)
        entry.is_pending = False
        self.ledger.done += 1

    def on_pending(self) -> None:
        """A ledger on the disk gets its write here. This one is in memory."""

    def write(self, writer: int, seed: int, first: int, faults: list[Exception]) -> None:
        """Send changes until the daemon ends. Each client has its own items."""
        choices = random.Random(seed)
        next_number = first + writer
        ours = [number for number in self.ledger.entries if number % CLIENTS == writer]
        try:
            with self.client() as client:
                session = client.open_session()
                while True:
                    if not ours or (len(ours) < MOST_ITEMS and choices.random() < 0.4):
                        number = next_number
                        next_number += CLIENTS
                        ours.append(number)
                        self.change(client, session, number, 0)
                    else:
                        number = choices.choice(ours)
                        choice = 1 if len(ours) >= MOST_ITEMS else choices.random()
                        self.change(client, session, number, choice)
                        if self.ledger.entries[number].acknowledged is None:
                            ours.remove(number)
        except RemoteError as error:
            # Before the kill, no call may fail.
            if not self.is_killed.is_set() or error.name not in GONE:
                faults.append(error)
        except Exception as error:
            faults.append(error)

    def round(self, number: int) -> None:
        """Open the store, compare it, change it, and kill the daemon."""
        with self.daemon() as daemon:
            self.cifra("unlock")
            self.compare()
            # Both fail for a file of the history that is broken or above the current one.
            self.cifra("status")
            self.cifra("verify")
            if self.ledger.done and not (self.store / "login.collection.prev").exists():
                raise DifferenceError("no file has the generation before the last change")

            self.is_killed.clear()
            faults: list[Exception] = []
            first = max(self.ledger.entries, default=-1) + 1
            first += -first % CLIENTS
            writers = [
                threading.Thread(
                    target=self.write, args=(writer, self.random.getrandbits(64), first, faults)
                )
                for writer in range(CLIENTS)
            ]
            watch = Watch(self.store)
            for writer in writers:
                writer.start()

            if number % 2:
                watch.wait(self.random.randint(1, 100), 5)
            else:
                time.sleep(self.random.uniform(0, LONGEST))

            self.is_killed.set()
            daemon.kill()
            daemon.wait()
            watch.close()
            for writer in writers:
                writer.join()

            if faults:
                raise DifferenceError(f"a call failed before the kill: {faults[0]!r}")

        self.torn += (self.store / os.fsdecode(NEW_FILE)).exists()


def run(options: argparse.Namespace) -> int:
    """Run rounds until the time ends."""
    seed = options.seed if options.seed is not None else secrets.randbits(32)
    home = Path(tempfile.mkdtemp(prefix="soak-", dir=options.root))
    soak = Run(home, seed, options.bus)
    rounds = 0
    try:
        with soak.bus():
            soak.cifra("init", "--kdf-memory", "64")
            end = time.monotonic() + options.seconds
            while time.monotonic() < end:
                soak.round(rounds)
                rounds += 1

            # The state after the last kill.
            with soak.daemon():
                soak.cifra("unlock")
                soak.compare()
    except ForeignBusError as error:
        shutil.rmtree(home)
        print(f"soak: {error}", file=sys.stderr)

        return 4
    except Exception as error:
        # The store stays for a look at it. It holds synthetic items only.
        print(f"soak: seed {seed}, round {rounds}, {home}: {error!r}", file=sys.stderr)

        return 1

    shutil.rmtree(home)
    print(
        f"seed {seed}: {rounds} rounds, {soak.torn} kills inside a write,"
        f" {soak.ledger.done} changes acknowledged"
    )
    if rounds < options.least_rounds:
        print(f"soak: fewer than {options.least_rounds} rounds", file=sys.stderr)

        return 1

    if soak.torn < options.least_torn:
        print(f"soak: fewer than {options.least_torn} kills inside a write", file=sys.stderr)

        return 1

    return 0


def main() -> int:
    """Read the options and run."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("run", help="run rounds of changes and kills")
    command.add_argument("--root", type=Path, required=True, help="directory for the files")
    command.add_argument("--seconds", type=float, default=60, help="time of the run")
    command.add_argument("--seed", type=int, help="seed of the changes and of the kills")
    command.add_argument("--least-rounds", type=int, default=1, help="fail below this count")
    command.add_argument(
        "--least-torn", type=int, default=0, help="fail below this count of kills inside a write"
    )
    command.add_argument("--bus", help="address of a private bus that runs already")
    command.set_defaults(run=run)
    options = parser.parse_args()

    return options.run(options)


if __name__ == "__main__":
    sys.exit(main())
