"""gnome-keyring on a private bus, with a store of Cifra beside it.

`TEST_KEYRING` is the program of gnome-keyring. The password and each label, attribute and secret hold
a marker, and no output may show it.
"""

import os
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import store_reader
from durable import CIFRA, CIFRAD
from harness import DaemonTest, RemoteError, Session
from swap import without_warning

KEYRING = os.environ["TEST_KEYRING"]
MARKER = "marker"
PASSWORD = b"marker password"
GENERIC = "org.freedesktop.Secret.Generic"
SCHEMA = "xdg:schema"
COMPATIBLE = "gkr:compat:"
LOW = ("--kdf-memory", "64")

# The label, the attributes, the secret and both times.
Content = tuple[str, dict[str, str], bytes, int, int]


class KeyringTest(DaemonTest):
    """A test with a bus and a directory for keyring files. It starts no daemon."""

    password = PASSWORD

    def setUp(self) -> None:
        self.start_bus()
        self.data = self.home / "data"
        self.store = self.data / "cifra"
        self.keyrings = self.data / "keyrings"
        self.keyrings.mkdir(parents=True, mode=0o700)
        self.file = self.keyrings / "login.keyring"

    def start_cifra(self) -> None:
        """Start the daemon of Cifra, and wait until it answers `cifra` too."""
        self.command = [CIFRAD]
        self.daemon = self.start_daemon()
        self.wait_for_name()
        self.wait_for_socket()

    @contextmanager
    def gnome_keyring(self) -> Iterator[tuple[Session, str]]:
        """gnome-keyring on the directory. Gives a session and the path of its collection."""
        self.command = [KEYRING, "--foreground", "--components=secrets", "--unlock"]
        end = time.monotonic() + 30
        while True:
            self.daemon = self.start_daemon()
            self.wait_for_name()
            self.client = self.connect()
            try:
                session = self.client.open_session()
                collection = self.client.service("ReadAlias", "s", "default")[0]

                break
            except (RemoteError, ConnectionError, TimeoutError):
                # The release 50.0 can end at its first call, before it has an item.
                if self.daemon.wait(timeout=10) == 0 or time.monotonic() > end:
                    raise

        yield session, collection

        self.client.close()
        self.daemon.terminate()
        self.daemon.wait(timeout=10)

    def contents(self, session: Session, collection: str) -> dict[int, Content]:
        """The items that gnome-keyring serves, by their ID."""
        found = {}
        for path in self.client.get(collection, "Collection", "Items")[1]:
            _, label = self.client.get(path, "Item", "Label")
            _, attributes = self.client.get(path, "Item", "Attributes")
            _, created = self.client.get(path, "Item", "Created")
            _, modified = self.client.get(path, "Item", "Modified")
            value = self.client.read(session, path)
            found[int(path.rpartition("/")[2])] = (label, attributes, value, created, modified)

        return dict(sorted(found.items()))

    def cifra(
        self,
        *options: str,
        text: bytes = PASSWORD + b"\n",
        status: int = 0,
        program: tuple[str, ...] = (CIFRA,),
    ) -> str:
        """Run `cifra`, and return its output and its errors. They show no marker."""
        result = subprocess.run(
            [*program, *options],
            input=text,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
        )
        output = without_warning(result.stdout.decode())
        self.assertNotIn(MARKER, output)
        self.assertEqual(result.returncode, status, output)

        return output

    def run_import(self, *options: str, status: int = 0) -> str:
        """Run `cifra import` on the file."""
        cost = () if options else LOW

        return self.cifra("import", str(self.file), *cost, *options, status=status)

    def imported(self) -> tuple[store_reader.Item, ...]:
        """The items on the disk, as the second reader finds them."""
        return store_reader.read_store(self.store, PASSWORD).collections["login"].items

    def assert_same_items(self, served: dict[int, Content], *generic: int) -> None:
        """The store has what gnome-keyring serves, in ascending order of the old IDs.

        gnome-keyring adds the schema `Generic` to each item but those in `generic`.
        """
        items = self.imported()
        self.assertEqual([item.id for item in items], list(range(1, len(served) + 1)))
        for item, (old, expected) in zip(items, served.items(), strict=True):
            with self.subTest(old=old):
                label, attributes, value, created, modified = expected
                attributes = {
                    name: text
                    for name, text in attributes.items()
                    if not name.startswith(COMPATIBLE)
                }
                if attributes.get(SCHEMA) == GENERIC and old not in generic:
                    del attributes[SCHEMA]

                self.assertEqual(
                    (item.label, item.attributes, item.created, item.modified),
                    (label, attributes, created, modified),
                )
                self.assertTrue(item.value == value)
                self.assertEqual(item.content_type, "text/plain")

    def snapshot(self, directory: Path) -> dict[str, tuple[int, bytes]]:
        """The name, the time and the bytes of each file."""
        return {
            path.name: (path.stat().st_mtime_ns, path.read_bytes()) for path in directory.iterdir()
        }
