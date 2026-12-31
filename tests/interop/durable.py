"""The daemon on a store in a temporary directory, and `cifra` beside it.

`TEST_CIFRAD` and `TEST_CIFRA` hold the paths of the two programs, and
`TEST_SYNTHETIC` that of the example program that adds the synthetic items.
"""

import os
import re
import socket
import subprocess
import time
from contextlib import suppress
from pathlib import Path

import store_reader
from harness import LOGIN, DaemonTest

CIFRAD = os.environ["TEST_CIFRAD"]
CIFRA = os.environ["TEST_CIFRA"]
SYNTHETIC = os.environ["TEST_SYNTHETIC"]
PASSWORD = b"synthetic"


class DurableTest(DaemonTest):
    """A test with a store, and the daemon that keeps it."""

    command = [CIFRAD]  # noqa: RUF012
    # The lowest cost that the store accepts keeps the tests fast.
    cost = ("--kdf-memory", "64")
    # Whether the store gets the synthetic items.
    synthetic = True

    def setUp(self) -> None:
        self.start_bus()
        self.store = self.home / "data" / "cifra"
        self.runtime_directory = Path(os.environ["XDG_RUNTIME_DIR"]) / "cifra"
        self.make_store()
        self.prepare()
        self.start()

    def make_store(self) -> None:
        """Make the store with one password, before the daemon has its lock."""
        self.cifra("init", *self.cost, text=PASSWORD + b"\n")
        if self.synthetic:
            subprocess.run([SYNTHETIC], input=PASSWORD + b"\n", check=True, timeout=30)

    def prepare(self) -> None:
        """Change the store before the daemon starts."""

    def start(self) -> None:
        """Start the daemon, and connect a client."""
        self.daemon = self.start_daemon()
        self.wait_for_name()
        self.wait_for_socket()
        self.client = self.connect()

    def wait_for_socket(self) -> None:
        """Wait until the daemon listens for `cifra`. It takes its name before that."""
        deadline = time.monotonic() + 10
        while True:
            with socket.socket(socket.AF_UNIX) as connection, suppress(OSError):
                connection.connect(str(self.runtime_directory / "control"))

                return

            if self.daemon.poll() is not None or time.monotonic() > deadline:
                self.fail(f"the daemon has no socket: {self.log.read_text(errors='replace')}")

            time.sleep(0.02)

    def kill(self) -> None:
        """End the daemon without a word."""
        self.daemon.kill()
        self.daemon.wait()

    def cifra(self, *options: str, text: bytes = b"", status: int = 0) -> str:
        """Run `cifra`, and return its output and its errors."""
        result = subprocess.run(
            [CIFRA, *options],
            input=text,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
        )
        output = result.stdout.decode()
        self.assertEqual(result.returncode, status, output)

        return output

    def unlock(self, password: bytes = PASSWORD, status: int = 0) -> str:
        """Open the keyring with `cifra unlock`."""
        return self.cifra("unlock", text=password + b"\n", status=status)

    def report(self, status: int = 0) -> dict[str, str]:
        """The lines of `cifra status`."""
        lines = self.cifra("status", status=status).splitlines()

        return dict(line.split(": ", 1) for line in lines)

    def snapshot(self) -> dict[str, bytes]:
        """The names and the bytes of each file of the store."""
        return {path.name: path.read_bytes() for path in self.store.iterdir()}

    def read_login(self, password: bytes = PASSWORD) -> store_reader.Collection:
        """The collection on the disk, as the second reader finds it."""
        return store_reader.read_store(self.store, password).collections["login"]

    def locked_memory(self) -> int:
        """The memory of the daemon that is locked against swap, in kB."""
        status = Path(f"/proc/{self.daemon.pid}/status").read_text()
        found = re.search(r"^VmLck:\s+(\d+) kB$", status, re.MULTILINE)
        assert found

        return int(found[1])


def path_of(item: store_reader.Item) -> str:
    """The object path of an item of the store."""
    return f"{LOGIN}/{item.id}"
