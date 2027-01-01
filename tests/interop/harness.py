"""A private bus, the daemon under test and a small Secret Service client.

`TEST_DAEMON` holds the command of the daemon. Each test gets a bus and a home
of its own, so no call reaches the keyring of a user.
"""

import hashlib
import hmac
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from jeepney import DBusAddress, HeaderFields, MatchRule, MessageType, new_method_call
from jeepney.bus_messages import message_bus
from jeepney.io.blocking import DBusConnection, open_dbus_connection

DAEMON = shlex.split(os.environ["TEST_DAEMON"])
SERVICE = "org.freedesktop.secrets"
ROOT = "/org/freedesktop/secrets"
# Another provider can have another path for its default collection.
LOGIN = os.environ.get("TEST_COLLECTION", f"{ROOT}/collection/login")
SESSION = f"{ROOT}/collection/session"
DEFAULT = f"{ROOT}/aliases/default"
SECRET = "org.freedesktop.Secret"
PROPERTIES = "org.freedesktop.DBus.Properties"
IS_LOCKED = f"{SECRET}.Error.IsLocked"
NO_SESSION = f"{SECRET}.Error.NoSession"
NO_SUCH_OBJECT = f"{SECRET}.Error.NoSuchObject"
NOT_SUPPORTED = "org.freedesktop.DBus.Error.NotSupported"
LIMITS_EXCEEDED = "org.freedesktop.DBus.Error.LimitsExceeded"
STORAGE = "org.freedesktop.DBus.Error.IOError"
DH = "dh-ietf1024-sha256-aes128-cbc-pkcs7"

# The attribute of a marked case, with the reason.
ONLY_CIFRA = "only_cifra"
TestCase = TypeVar("TestCase", bound=Callable[..., object])

# The Second Oakley Group of RFC 2409, section 6.2.
PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
GENERATOR = 2

# The bus of the README. Only the place of its socket differs.
BUS = Path(__file__).with_name("bus.conf").read_text()
ANY_SOCKET = "unix:dir=/tmp"


def receive(connection: socket.socket, size: int) -> bytes:
    """Read `size` bytes, or fewer when the other side ends.

    A socket with a timeout ignores `MSG_WAITALL`, and a frame can arrive in parts.
    """
    data = b""
    while len(data) < size and (part := connection.recv(size - len(data))):
        data += part

    return data


class RemoteError(Exception):
    """An error reply of the daemon."""

    def __init__(self, name: str, body: tuple[Any, ...]) -> None:
        super().__init__(name, *body)
        self.name = name


@dataclass
class Session:
    """An open session, with the AES key of the DH algorithm or without a key."""

    path: str
    key: bytes | None = None

    def seal(self, value: bytes, content_type: str = "text/plain") -> tuple[Any, ...]:
        """The `Secret` struct that carries `value`."""
        if self.key is None:
            return (self.path, b"", value, content_type)

        iv = secrets.token_bytes(16)
        padder = PKCS7(128).padder()
        padded = padder.update(value) + padder.finalize()
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv)).encryptor()

        return (self.path, iv, cipher.update(padded) + cipher.finalize(), content_type)

    def open(self, secret: tuple[Any, ...]) -> bytes:
        """The value that a `Secret` struct carries."""
        path, parameters, value, _content_type = secret
        if path != self.path:
            raise AssertionError(f"the secret names the session {path}")

        if self.key is None:
            return bytes(value)

        cipher = Cipher(algorithms.AES(self.key), modes.CBC(bytes(parameters))).decryptor()
        unpadder = PKCS7(128).unpadder()

        return (
            unpadder.update(cipher.update(bytes(value)) + cipher.finalize()) + unpadder.finalize()
        )


def session_key(shared: int) -> bytes:
    """HKDF-SHA-256 with a zero salt and an empty info, over 128 bytes of the shared secret."""
    extracted = hmac.digest(bytes(32), shared.to_bytes(128, "big"), hashlib.sha256)

    return hmac.digest(extracted, b"\x01", hashlib.sha256)[:16]


def only_cifra(reason: str) -> Callable[[TestCase], TestCase]:
    """Mark a class or a case that says nothing about another provider."""

    def mark(case: TestCase) -> TestCase:
        setattr(case, ONLY_CIFRA, reason)

        return case

    return mark


class Client:
    """One connection to the bus."""

    # The seconds until a call without an answer fails.
    timeout: float = 10

    def __init__(self, bus: str = "SESSION") -> None:
        self.connection: DBusConnection = open_dbus_connection(bus)

    def close(self) -> None:
        """Leave the bus."""
        self.connection.close()

    def call(
        self, path: str, interface: str, member: str, signature: str = "", *body: Any
    ) -> tuple[Any, ...]:
        """Call a method of the daemon and return the body of its answer."""
        address = DBusAddress(path, SERVICE, interface)
        message = new_method_call(address, member, signature or None, body)
        reply = self.connection.send_and_get_reply(message, timeout=self.timeout)
        if reply.header.message_type is MessageType.error:
            raise RemoteError(reply.header.fields[HeaderFields.error_name], reply.body)

        return reply.body

    def service(self, member: str, signature: str = "", *body: Any) -> tuple[Any, ...]:
        """Call a method of `org.freedesktop.Secret.Service`."""
        return self.call(ROOT, f"{SECRET}.Service", member, signature, *body)

    def collection(
        self, path: str, member: str, signature: str = "", *body: Any
    ) -> tuple[Any, ...]:
        """Call a method of `org.freedesktop.Secret.Collection`."""
        return self.call(path, f"{SECRET}.Collection", member, signature, *body)

    def item(self, path: str, member: str, signature: str = "", *body: Any) -> tuple[Any, ...]:
        """Call a method of `org.freedesktop.Secret.Item`."""
        return self.call(path, f"{SECRET}.Item", member, signature, *body)

    def get(self, path: str, interface: str, name: str) -> tuple[str, Any]:
        """The signature and the value of a property."""
        return self.call(path, PROPERTIES, "Get", "ss", f"{SECRET}.{interface}", name)[0]

    def set(self, path: str, interface: str, name: str, value: tuple[str, Any]) -> None:
        """Set a property."""
        self.call(path, PROPERTIES, "Set", "ssv", f"{SECRET}.{interface}", name, value)

    def open_session(self) -> Session:
        """Open a session with the algorithm `plain`."""
        _output, path = self.service("OpenSession", "sv", "plain", ("s", ""))

        return Session(path)

    def open_dh_session(self, private: int | None = None) -> tuple[Session, int]:
        """Open a session with the DH algorithm. Return it with the shared secret."""
        private = private or secrets.randbits(1000) | 1
        public = pow(GENERATOR, private, PRIME).to_bytes(128, "big")
        (signature, output), path = self.service("OpenSession", "sv", DH, ("ay", public))
        if signature != "ay":
            raise AssertionError(f"the public key of the service has the type {signature}")

        shared = pow(int.from_bytes(bytes(output), "big"), private, PRIME)

        return Session(path, session_key(shared)), shared

    def create(
        self,
        session: Session,
        label: str,
        attributes: dict[str, str],
        value: bytes,
        content_type: str = "text/plain",
        *,
        collection: str = LOGIN,
        replace: bool = False,
    ) -> str:
        """Create an item and return its path."""
        properties = {
            f"{SECRET}.Item.Label": ("s", label),
            f"{SECRET}.Item.Attributes": ("a{ss}", attributes),
        }
        item, prompt = self.collection(
            collection,
            "CreateItem",
            "a{sv}(oayays)b",
            properties,
            session.seal(value, content_type),
            replace,
        )
        if prompt != "/":
            raise AssertionError("an open collection asked for a prompt")

        return item

    def read(self, session: Session, item: str) -> bytes:
        """The secret of an item."""
        return session.open(self.item(item, "GetSecret", "o", session.path)[0])

    @contextmanager
    def signals(
        self, interface: str, member: str, queue: deque[Any] | None = None
    ) -> Iterator[deque[Any]]:
        """Collect the signals with this name that arrive in the block.

        Two names with one queue keep the order between them.
        """
        rule = MatchRule(type="signal", interface=f"{SECRET}.{interface}", member=member)
        self.connection.send_and_get_reply(message_bus.AddMatch(rule), timeout=10)
        with self.connection.filter(rule, queue=queue) as found:
            yield found

    def next_signal(self, queue: deque[Any], timeout: float = 5) -> tuple[str, tuple[Any, ...]]:
        """The path and the body of the next signal."""
        message = self.connection.recv_until_filtered(queue, timeout=timeout)

        return message.header.fields[HeaderFields.path], message.body


class DaemonTest(unittest.TestCase):
    """A test with a private bus and the daemon on it."""

    # The runtime directory below the temporary home.
    runtime = "runtime"
    # The socket of the bus below the runtime directory.
    socket = "private-bus"
    # The directory for the temporary home. `None` is the one of the system.
    place: str | None = None
    # The daemon under test.
    command = DAEMON
    # The password that a provider can take from its standard input.
    password = b"synthetic"

    def setUp(self) -> None:
        self.start_bus()
        self.daemon = self.start_daemon()
        self.wait_for_name()
        self.client = self.connect()

    def start_bus(self) -> None:
        """Start a bus in a temporary home and point the environment to it."""
        temporary = tempfile.TemporaryDirectory(dir=self.place)
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        runtime = self.home / self.runtime
        runtime.mkdir(mode=0o700, parents=True)
        os.environ |= {
            "HOME": str(self.home),
            "XDG_RUNTIME_DIR": str(runtime),
            "XDG_DATA_HOME": str(self.home / "data"),
            "DBUS_SESSION_BUS_ADDRESS": self.launch_bus(runtime / self.socket),
            # oo7 takes /run/user for this socket, and not `XDG_RUNTIME_DIR`.
            "OO7_PAM_SOCKET": str(runtime / "pam.sock"),
        }
        if data := os.environ.get("TEST_DATA"):
            shutil.copytree(data, self.home / "data")

    def launch_bus(self, socket: Path) -> str:
        """Start a bus on `socket`, and return its address."""
        config = socket.with_suffix(".conf")
        self.assertIn(ANY_SOCKET, BUS)
        config.write_text(BUS.replace(ANY_SOCKET, f"unix:path={socket}"))
        bus_log = socket.with_suffix(".log")
        with bus_log.open("w") as log:
            # A killed test cleans up nothing, so the kernel ends the bus with it.
            bus = subprocess.Popen(
                [
                    *("setpriv", "--pdeathsig", "KILL"),
                    *("dbus-daemon", f"--config-file={config}", "--nofork", "--print-address"),
                ],
                stdout=subprocess.PIPE,
                stderr=log,
                text=True,
            )

        self.addCleanup(bus.wait)
        self.addCleanup(bus.terminate)
        assert bus.stdout
        self.addCleanup(bus.stdout.close)
        address = bus.stdout.readline().strip()
        self.assertIn(str(self.home), address, f"no private bus: {bus_log.read_text()}")

        return address

    def start_daemon(self) -> subprocess.Popen[bytes]:
        """Start the daemon under test. Its output goes to a file in the home."""
        self.log = self.home / "daemon.log"
        with self.log.open("wb") as log:
            daemon = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT
            )

        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)
        assert daemon.stdin
        # gnome-keyring takes its password here. Another daemon ignores it.
        # A daemon that ends at once closes it.
        with suppress(BrokenPipeError), daemon.stdin:
            daemon.stdin.write(self.password)

        return daemon

    def run_daemon(self) -> subprocess.CompletedProcess[str]:
        """Run a daemon that must end by itself."""
        return subprocess.run(
            self.command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def wait_for_name(self) -> None:
        """Wait until the daemon owns its name. Ask the bus, so no call reaches the daemon."""
        client = self.connect()
        deadline = time.monotonic() + 10
        query = message_bus.NameHasOwner(SERVICE)
        while not client.connection.send_and_get_reply(query, timeout=5).body[0]:
            if self.daemon.poll() is not None or time.monotonic() > deadline:
                self.fail(f"the daemon took no name: {self.log.read_text(errors='replace')}")

            time.sleep(0.02)

        client.close()

    def wait_for_socket(self) -> None:
        """Wait until the daemon listens for `cifra`. It takes its name before that."""
        path = Path(os.environ["XDG_RUNTIME_DIR"]) / "cifra" / "control"
        deadline = time.monotonic() + 10
        while True:
            with socket.socket(socket.AF_UNIX) as connection, suppress(OSError):
                connection.connect(str(path))

                return

            if self.daemon.poll() is not None or time.monotonic() > deadline:
                self.fail(f"the daemon has no socket: {self.log.read_text(errors='replace')}")

            time.sleep(0.02)

    def connect(self) -> Client:
        """A new client that leaves the bus at the end of the test."""
        client = Client()
        self.addCleanup(client.close)

        return client

    @contextmanager
    def refused(self, *names: str) -> Iterator[None]:
        """Expect an error reply, with one of `names` when the caller gives any."""
        with self.assertRaises(RemoteError) as caught:
            yield

        if names:
            self.assertIn(caught.exception.name, names, caught.exception)

    def assert_alive(self) -> None:
        """The daemon still runs and answers."""
        self.assertIsNone(self.daemon.poll(), "the daemon ended")
        self.connect().get(ROOT, "Service", "Collections")

    def assert_limits(self, collection: str) -> None:
        """The largest item fits, and one more byte or attribute changes nothing."""
        client = self.client
        session = client.open_session()
        largest = bytes(1 << 20)
        attributes = {f"name {number}": "value" for number in range(64)}

        item = client.create(session, "l" * 1024, attributes, largest, collection=collection)

        def content() -> tuple[Any, ...]:
            return (
                client.get(collection, "Collection", "Items"),
                client.get(item, "Item", "Label"),
                client.get(item, "Item", "Attributes"),
                client.read(session, item) == largest,
            )

        before = content()
        self.assertEqual(before[1:], (("s", "l" * 1024), ("a{ss}", attributes), True))

        for label, pairs, value, content_type in (
            ("l" * 1025, {}, b"", ""),
            ("", attributes | {"one": "more"}, b"", ""),
            ("", {"n" * 257: ""}, b"", ""),
            ("", {"": "v" * 4097}, b"", ""),
            ("", {}, largest + b"1", ""),
            ("", {}, b"", "t" * 256),
        ):
            secret = session.seal(value, content_type)
            properties = {
                f"{SECRET}.Item.Label": ("s", label),
                f"{SECRET}.Item.Attributes": ("a{ss}", pairs),
            }
            with self.refused(LIMITS_EXCEEDED):
                client.collection(
                    collection, "CreateItem", "a{sv}(oayays)b", properties, secret, False
                )

            with self.refused(LIMITS_EXCEEDED):
                if label:
                    client.set(item, "Item", "Label", ("s", label))
                elif pairs:
                    client.set(item, "Item", "Attributes", ("a{ss}", pairs))
                else:
                    client.item(item, "SetSecret", "(oayays)", secret)

            self.assertEqual(content(), before)
