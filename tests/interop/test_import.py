"""`cifra import`, with files that gnome-keyring and the writer of the tests made.

`TEST_KEYRING` is the program of gnome-keyring. The password and each label, attribute and secret hold
a marker, and no output may show it.
"""

import os
import pty
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import time
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

import store_reader
from durable import CIFRA, CIFRAD
from harness import ROOT, SERVICE, DaemonTest, RemoteError, Session
from jeepney.bus_messages import message_bus
from keyring_file import OldItem, write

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
        output = result.stdout.decode()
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


class ImportTest(KeyringTest):
    def test_the_items_of_gnome_keyring(self) -> None:
        account = {"server": "marker.example", "user": "marker"}
        values = [
            ("marker binary", {"kind": "marker 1"}, b"\x00\xffmarker\x00end\x00"),
            ("marker Schlüssel 鑰匙", {"kind": "marker ü"}, "marker 密碼".encode()),
            ("marker empty", {"kind": "marker 3"}, b""),
            ("marker large", {"kind": "marker 4"}, b"marker" + bytes((1 << 20) - 6)),
            ("marker account", account, b"marker one"),
            ("marker account", account, b"marker two"),
            ("marker alone", {}, b"marker alone"),
            (
                "Chromium Safe Storage marker",
                {"application": "marker", SCHEMA: "chrome_libsecret_os_crypt_password_v2"},
                b"bWFya2Vy",
            ),
        ]
        with self.gnome_keyring() as (session, collection):
            paths = [
                self.client.create(session, label, attributes, value, collection=collection)
                for label, attributes, value in values
            ]
            # The two times of this item then differ.
            time.sleep(1.1)
            secret = session.seal(b"marker new")
            self.client.item(paths[0], "SetSecret", "(oayays)", secret)

        # Its answers after a restart come from the file.
        with self.gnome_keyring() as (session, collection):
            served = self.contents(session, collection)

        self.assertEqual(len(served), len(values))
        self.assertTrue(any(created < modified for *_, created, modified in served.values()))
        self.file.chmod(0o400)
        before = self.snapshot(self.keyrings)
        output = self.run_import()
        self.assertIn(f"items: {len(values)}\ntypes: generic {len(values)}\n", output)
        self.assertIn(f"same: {len(values)}\ndifferent: 0\nmissing: 0\nonly in Cifra: 0\n", output)
        self.assertEqual(self.snapshot(self.keyrings), before)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o400)
        self.assert_same_items(served)

        # The IDs do not depend on the order in the file.
        first = self.imported()
        self.store.rename(self.data / "first")
        self.run_import()
        self.assertEqual(
            [(item.id, item.label, item.value) for item in self.imported()],
            [(item.id, item.label, item.value) for item in first],
        )

    def test_a_file_with_each_type(self) -> None:
        items = [
            OldItem(9, attributes=[(b"marker", b"marker last")]),
            OldItem(1, attributes=[(b"port", 443), (b"user", b"marker")], kind=1),
            OldItem(2, attributes=[(b"port", 0xFFFFFFFF)], access=2),
            OldItem(3, kind=2, label=None),
            OldItem(4, kind=3, secret=None),
            OldItem(5, kind=4, attributes=[(SCHEMA.encode(), b"org.example.marker")]),
            OldItem(6, kind=0x100, access=1),
            OldItem(7, attributes=[(SCHEMA.encode(), GENERIC.encode())]),
            OldItem(8, label=b"", secret=b"", attributes=[(b"", b"")], modified=2**33),
        ]
        self.file.write_bytes(write(items, PASSWORD, timeout=60))
        (self.keyrings / "other.keyring").write_bytes(b"")
        (self.keyrings / "default").write_bytes(b"login")
        dry = self.run_import("--dry-run")
        self.assertEqual(
            dry,
            "items: 9\n"
            "types: generic 4, network 1, note 1, chained keyring 1, encryption key 1, key store 1\n"
            "attributes that are numbers: 2\n"
            "access lists left out: 2\n"
            "lock timeouts left out: 1\n"
            "unknown records: 0\n"
            "items above a limit: 0\n"
            "other keyring files here: 1\n",
        )
        self.assertFalse(self.store.exists())

        self.assertTrue(self.run_import().startswith(dry))
        (self.keyrings / "other.keyring").unlink()
        with self.gnome_keyring() as (session, collection):
            self.assert_same_items(self.contents(session, collection), 7)

        # gnome-keyring gives these two the same schema, and only one of them has it in the file.
        last, seventh = self.imported()[8], self.imported()[6]
        self.assertNotIn(SCHEMA, last.attributes)
        self.assertEqual(seventh.attributes, {SCHEMA: GENERIC})


class RefusalTest(KeyringTest):
    def test_a_file_that_it_cannot_carry(self) -> None:
        marked = (b"marker", b"marker")
        most = "items above a limit: 1"
        cases: dict[str, tuple[bytes, str]] = {}

        def add(name: str, reason: str, *items: OldItem, **options: Any) -> None:
            cases[name] = (write([OldItem(1), *items], PASSWORD, **options), reason)

        add("an unknown type", "unknown records: 1", OldItem(2, kind=7))
        add("a type with a high bit", "unknown records: 1", OldItem(2, kind=0x10000))
        add("an ID two times", "unknown records: 1", OldItem(1))
        add("a name two times", "unknown records: 1", OldItem(2, attributes=[marked, marked]))
        add("no name", "unknown records: 1", OldItem(2, attributes=[(None, b"marker")]))
        add("no value", "unknown records: 1", OldItem(2, attributes=[(b"marker", None)]))
        own = (b"gkr:compat:marker", b"marker")
        add("a name of gnome-keyring", "unknown records: 1", OldItem(2, attributes=[own]))
        add("a reserved field", "unknown records: 1", OldItem(2, reserved=1))
        add("bytes after the items", "unknown records: 1", end=b"marker" * 3)
        add("two records", "unknown records: 2", OldItem(2, kind=7), OldItem(3, kind=8))
        add("a long label", most, OldItem(2, label=b"m" * 1025))
        add("a large secret", most, OldItem(2, secret=bytes((1 << 20) + 1)))
        names = [(b"%d" % place, b"") for place in range(65)]
        add("many attributes", most, OldItem(2, attributes=[*names]))
        add("a long value", most, OldItem(2, attributes=[(b"marker", b"v" * 4097)]))
        add("many iterations", "1 to 1048576", claim=2**32 - 1)
        cases |= {
            "plain text": (b"[keyring]\ndisplay-name=marker\n", "plain text"),
            "another file": (b"marker", "no keyring"),
            "no byte": (b"", "no keyring"),
            "a part": (write([OldItem(1)], PASSWORD)[:-16], "damaged"),
        }
        for name, (data, reason) in cases.items():
            for options in ((), ("--dry-run",)):
                with self.subTest(name, options=options):
                    self.file.write_bytes(data)
                    start = time.monotonic()
                    output = self.run_import(*options, status=6)
                    self.assertLess(time.monotonic() - start, 5)
                    self.assertIn(reason, output)
                    self.assertEqual([path.name for path in self.data.iterdir()], ["keyrings"])

    def test_a_wrong_password(self) -> None:
        self.file.write_bytes(write([OldItem(1)], b"another marker"))
        for options in ((), ("--dry-run",)):
            self.assertIn("the password is wrong", self.run_import(*options, status=5))

        self.assertFalse(self.store.exists())

    def test_a_path_without_a_file(self) -> None:
        target = self.keyrings / "target"
        target.write_bytes(write([OldItem(1)], PASSWORD))
        pipe = self.keyrings / "pipe"
        os.mkfifo(pipe)
        link = self.keyrings / "link"
        link.symlink_to(target)
        for path, reason in (
            (link, "is a link"),
            (pipe, "cannot read"),
            (self.keyrings, "cannot read"),
            (self.keyrings / "missing", "cannot read"),
            (self.keyrings / "missing" / "file", "cannot find"),
        ):
            with self.subTest(path.name):
                self.file = path
                self.assertIn(reason, self.run_import(status=1))

        self.assertFalse(self.store.exists())

    def test_a_store_that_is_there(self) -> None:
        self.file.write_bytes(write([OldItem(1)], PASSWORD))
        self.cifra("init", *LOW)
        for _ in range(2):
            before = self.snapshot(self.store)
            output = self.run_import(status=1)
            self.assertRegex(output, r"takes no new store. Move it to another place")
            self.assertEqual(self.snapshot(self.store), before)
            # The second round has a store with an item.
            shutil.rmtree(self.store)
            self.run_import()

    def test_an_empty_directory(self) -> None:
        self.file.write_bytes(write([OldItem(1)], PASSWORD))
        self.store.mkdir(mode=0o700)
        self.start_cifra()
        self.assertRegex(self.run_import(status=1), r"in use: .* Stop it, and import again")
        self.assertEqual(list(self.store.iterdir()), [])

        self.daemon.kill()
        self.daemon.wait()
        self.run_import()
        self.assertEqual(len(self.imported()), 1)
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o700)

    def test_the_rest_of_a_killed_import(self) -> None:
        self.file.write_bytes(write([OldItem(1), OldItem(2)], PASSWORD))
        self.cifra("init", *LOW)
        rest = self.data / "cifra.import"
        self.store.rename(rest)
        (rest / ".login.collection.new").write_bytes(b"a part")
        self.run_import()
        self.assertEqual(len(self.imported()), 2)
        self.assertFalse(rest.exists())


class GuardTest(KeyringTest):
    def run_as_user(self, *options: str, status: int) -> str:
        """Run `cifra` with a password database that has the home of the test."""
        accounts = self.home / "passwd"
        name = (self.home / "user").resolve()
        accounts.write_text(f"user:x:{os.getuid()}:{os.getgid()}::{name}:/bin/sh\n")
        script = 'mount --bind "$1" /etc/passwd && shift && exec "$@"'
        namespace = ("unshare", "--user", "--map-current-user", "--keep-caps", "--mount")

        return self.cifra(
            *options,
            status=status,
            program=(*namespace, "--", "sh", "-c", script, "sh", str(accounts), CIFRA),
        )

    def test_the_keyrings_of_a_user(self) -> None:
        home = self.home / "user"
        keyrings = home / ".local/share/keyrings"
        older = home / ".gnome2/keyrings"
        copy = self.home / "copy"
        below = keyrings / "below"
        for directory in (below, older, copy):
            directory.mkdir(parents=True)

        for directory in (keyrings, below, older, copy):
            (directory / "login.keyring").write_bytes(write([OldItem(1)], PASSWORD))

        link = self.home / "link"
        link.symlink_to(keyrings)
        relative = Path(os.path.relpath(keyrings))
        for directory in (
            keyrings,
            below,
            older,
            link,
            relative,
            copy / "../user/.gnome2/keyrings",
        ):
            for option in ("--dry-run", "--verify", LOW[0] + "=64"):
                with self.subTest(str(directory), option=option):
                    path = f"{directory}/login.keyring"
                    self.assertIn("refused", self.run_as_user("import", path, option, status=4))

        # The refusal comes before the open, so a missing file gives the same answer.
        self.run_as_user("import", f"{keyrings}/missing", "--dry-run", status=4)
        self.run_as_user("import", f"{copy}/login.keyring", "--dry-run", status=0)


class VerifyTest(KeyringTest):
    """An import of four items, and the store with changes after it."""

    def setUp(self) -> None:
        super().setUp()
        self.items = [
            OldItem(place, label=b"marker %d" % place, attributes=[(b"marker", b"%d" % place)])
            for place in (10, 20, 30, 40)
        ]
        self.file.write_bytes(write(self.items, PASSWORD))
        self.run_import()

    def verify(self, counts: tuple[int, int, int, int], *lines: str) -> None:
        """Compare, and expect these numbers and then these lines."""
        names = ("same", "different", "missing", "only in Cifra")
        expected = [f"{name}: {count}" for name, count in zip(names, counts, strict=True)]
        output = self.run_import("--verify", status=6 if counts[1] or counts[2] else 0)
        self.assertEqual(output.splitlines(), [*expected, *lines])

    def start(self) -> None:
        """Start the daemon of Cifra, and connect a client."""
        self.start_cifra()
        end = time.monotonic() + 10
        while "login.collection" not in self.status():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)

        self.client = self.connect()

    def status(self) -> str:
        """The output of `cifra status`, with any exit status."""
        return subprocess.run(
            [CIFRA, "status"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False
        ).stdout.decode()

    def test_each_field_counts(self) -> None:
        self.verify((4, 0, 0, 0))
        changed = "different: item 20 of the old file, item 2 of Cifra"
        for name, value in (
            ("label", b"marker another"),
            ("secret", b"marker another"),
            ("created", 1_600_000_000),
            ("modified", 1_800_000_000),
            ("attributes", [(b"marker", b"another")]),
        ):
            with self.subTest(name):
                before = getattr(self.items[1], name)
                setattr(self.items[1], name, value)
                self.file.write_bytes(write(self.items, PASSWORD))
                self.verify((3, 1, 0, 0), changed)
                setattr(self.items[1], name, before)

    def test_changes_beside_the_daemon(self) -> None:
        self.start()
        self.cifra("unlock")
        session = self.client.open_session()
        login = f"{ROOT}/collection/login"
        self.client.item(f"{login}/2", "SetSecret", "(oayays)", session.seal(b"marker new"))
        self.client.item(f"{login}/3", "Delete")
        self.client.create(session, "marker new", {"marker": "new"}, b"marker")
        lines = (
            "different: item 20 of the old file, item 2 of Cifra",
            "missing: item 30 of the old file",
        )
        self.verify((2, 1, 1, 1), *lines)

        # Without a daemon, the files alone count.
        self.daemon.kill()
        self.daemon.wait()
        self.verify((2, 1, 1, 1), *lines)

    def test_a_daemon_that_does_not_serve_the_store(self) -> None:
        self.start()
        self.assertIn("is locked. Run `cifra unlock`", self.run_import("--verify", status=1))

        # The disk has another state than the daemon.
        self.cifra("unlock")
        old = self.data / "old"
        self.store.rename(old)
        self.file.write_bytes(write(self.items[:3], PASSWORD))
        self.run_import()
        self.assertRegex(
            self.run_import("--verify", status=1),
            r"daemon has \(generation 1, 4 items\), and the disk has \(generation 1, 3 items\)",
        )

        # A daemon stops a collection whose file is broken.
        self.daemon.kill()
        self.daemon.wait()
        file = self.store / "login.collection"
        data = file.read_bytes()
        file.write_bytes(data[:-1])
        self.start()
        self.assertIn("does not serve the items: stopped", self.run_import("--verify", status=1))
        file.write_bytes(data)
        self.daemon.kill()
        self.daemon.wait()

        for has_store, reason in ((False, "has no store"), (True, "serves another store")):
            os.environ["XDG_DATA_HOME"] = str(self.home / "other")
            if has_store:
                self.cifra("init", *LOW)

            self.start_cifra()
            self.wait_for_report()
            os.environ["XDG_DATA_HOME"] = str(self.data)
            self.assertIn(reason, self.run_import("--verify", status=1))
            self.daemon.kill()
            self.daemon.wait()

    def wait_for_report(self) -> None:
        """Wait until the daemon answers `cifra status`."""
        end = time.monotonic() + 10
        while "daemon: running" not in self.status():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)

    def test_a_daemon_without_the_name(self) -> None:
        owner = self.connect()
        owner.connection.send_and_get_reply(message_bus.RequestName(SERVICE), timeout=5)
        directory = Path(os.environ["XDG_RUNTIME_DIR"]) / "cifra"
        directory.mkdir(mode=0o700)
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(directory / "control"))
        listener.listen()
        with (self.home / "waiting.log").open("wb") as log:
            daemon = subprocess.Popen(
                [CIFRAD, "--listen-on-stdin"], stdin=listener.fileno(), stdout=log, stderr=log
            )

        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)
        self.wait_for_report()
        self.assertRegex(self.run_import("--verify", status=1), "the daemon waits: name-taken")


def take_signals() -> None:
    """Let both signals end the command. A test in the background can inherit an ignored Ctrl-C."""
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, signal.SIG_DFL)


class TerminalTest(KeyringTest):
    def test_a_terminal_does_not_show_the_password(self) -> None:
        """A shell runs the command, and a signal ends it while the password is hidden."""
        self.file.write_bytes(write([OldItem(1)], PASSWORD))
        terminal, child = pty.openpty()
        self.addCleanup(os.close, terminal)
        self.addCleanup(os.close, child)
        shell = subprocess.Popen(
            ["setsid", "--ctty", "--wait", "bash", "--norc", "--noprofile", "-i"],
            env=os.environ | {"PS1": "ready> ", "TERM": "dumb"},
            stdin=child,
            stdout=child,
            stderr=child,
            preexec_fn=take_signals,
        )
        self.addCleanup(shell.wait)
        self.addCleanup(shell.kill)
        shown = ""

        def read_until(done: Callable[[], object]) -> None:
            nonlocal shown
            end = time.monotonic() + 20
            while not done():
                self.assertLess(time.monotonic(), end, shown)
                if select.select([terminal], [], [], 0.05)[0]:
                    with suppress(UnicodeDecodeError):
                        shown += os.read(terminal, 4096).decode()

        def enter(text: str) -> None:
            nonlocal shown
            shown = ""
            os.write(terminal, text.encode() + b"\n")

        read_until(lambda: "ready> " in shown)
        command = f"{CIFRA} import {self.file} {' '.join(LOW)}"
        prompt = re.compile(r"Password of login\.keyring: $")
        for end in (None, signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            enter(command)
            read_until(lambda: prompt.search(shown))
            if end:
                os.killpg(os.tcgetpgrp(terminal), end)
            else:
                # Ctrl-C also drops what was typed.
                os.write(terminal, PASSWORD + b"\x03")

            read_until(lambda: shown.endswith("ready> "))
            self.assertNotIn(MARKER, shown)
            enter("echo vis''ible")
            # One time as it was typed, and one time as the output.
            read_until(lambda: "vis''ible" in shown and "\nvisible" in shown)

        self.assertFalse(self.store.exists())
        enter(command)
        read_until(lambda: prompt.search(shown))
        os.write(terminal, PASSWORD + b"\n")
        read_until(lambda: shown.endswith("ready> "))
        self.assertNotIn(MARKER, shown)
        self.assertEqual(len(self.imported()), 1)


if __name__ == "__main__":
    unittest.main()
