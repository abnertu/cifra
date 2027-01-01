"""The daemon keeps its keyring in the encrypted store.

docs/durability.md and docs/control-socket.md hold the rules. Each test runs the
real daemon and the real `cifra` with a store and a bus of its own.
"""

import fcntl
import mmap
import os
import resource
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from collections import deque
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import store_reader
import store_vectors
from durable import CIFRA, CIFRAD, PASSWORD, DurableTest, path_of
from harness import (
    DEFAULT,
    IS_LOCKED,
    LIMITS_EXCEEDED,
    LOGIN,
    NO_SUCH_OBJECT,
    PROPERTIES,
    ROOT,
    SECRET,
    SERVICE,
    SESSION,
    STORAGE,
    Client,
    DaemonTest,
    RemoteError,
    Session,
    receive,
)
from jeepney import DBusAddress, new_method_call
from jeepney.bus_messages import message_bus

NONE = "/"
KEY_FILES = ("keys", "keys.copy")
SEARCH = {"application": "cifra"}
SECRET_STORAGE = """
import secretstorage
connection = secretstorage.dbus_init()
items = list(secretstorage.search_items(connection, {"application": "cifra"}))
print(len(items), {(item.is_locked(), item.get_label()) for item in items})
"""


def run(*command: str) -> subprocess.CompletedProcess[str]:
    """Run a client program."""
    return subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)


class WritersTest(DurableTest):
    synthetic = False

    def test_writers_at_the_same_time(self) -> None:
        self.unlock()

        def write(writer: int) -> None:
            client = Client()
            session = client.open_session()
            for number in range(50):
                name = f"{writer}-{number}"
                client.create(session, name, {"name": name}, f"synthetic-{name}".encode())

            client.close()

        start = time.monotonic()
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(write, range(8)))

        print(f"400 changes in {time.monotonic() - start:.2f} s")
        self.kill()
        self.start()
        self.unlock()
        session = self.client.open_session()
        _, items = self.client.get(LOGIN, "Collection", "Items")
        self.assertEqual(len(items), 400)
        for item in items:
            _, label = self.client.get(item, "Item", "Label")
            self.assertEqual(self.client.read(session, item), f"synthetic-{label}".encode())


class LockedTest(DurableTest):
    def setUp(self) -> None:
        super().setUp()
        self.expected = self.read_login()
        numbered = [path_of(item) for item in self.expected.items if "number" in item.attributes]
        # The newest item comes first.
        self.found = numbered[::-1]
        self.assertEqual(len(self.found), 10)

    def assert_locked_view(self) -> None:
        """Each row of the table in docs/durability.md and the ADR 0013."""
        client = self.client
        session = client.open_session()
        _, collections = client.get(ROOT, "Service", "Collections")
        self.assertEqual(collections, [LOGIN, SESSION])
        self.assertEqual(client.service("ReadAlias", "s", "default"), (LOGIN,))
        self.assertEqual(
            client.call(LOGIN, PROPERTIES, "GetAll", "s", f"{SECRET}.Collection")[0],
            {
                "Items": ("ao", [path_of(item) for item in self.expected.items]),
                "Label": ("s", "Login"),
                "Locked": ("b", True),
                "Created": ("t", self.expected.created),
                "Modified": ("t", self.expected.modified),
            },
        )
        self.assertEqual(client.service("SearchItems", "a{ss}", SEARCH), ([], self.found))
        self.assertEqual(
            client.collection(DEFAULT, "SearchItems", "a{ss}", {**SEARCH, "number": "3"}),
            ([self.found[-3]],),
        )
        self.assertEqual(client.service("SearchItems", "a{ss}", {"number": "none"}), ([], []))
        # One item has one path.
        for name in ("01", "0", "99", "x"):
            with self.refused(NO_SUCH_OBJECT):
                client.get(f"{LOGIN}/{name}", "Item", "Label")

        for item in self.expected.items:
            self.assertEqual(
                client.call(path_of(item), PROPERTIES, "GetAll", "s", f"{SECRET}.Item")[0],
                {
                    "Label": ("s", ""),
                    "Attributes": ("a{ss}", {}),
                    "Locked": ("b", True),
                    "Created": ("t", item.created),
                    "Modified": ("t", item.modified),
                },
            )

        self.assert_no_change(session)
        self.assert_the_clients_see_locked_items()

    def assert_no_change(self, session: Session) -> None:
        client, item = self.client, self.found[0]
        for change in (
            lambda: client.read(session, item),
            lambda: client.item(item, "SetSecret", "(oayays)", session.seal(b"other")),
            lambda: client.create(session, "new", {}, b"synthetic"),
            lambda: client.item(item, "Delete"),
            lambda: client.set(item, "Item", "Label", ("s", "new")),
            lambda: client.set(item, "Item", "Attributes", ("a{ss}", {})),
            lambda: client.set(LOGIN, "Collection", "Label", ("s", "new")),
        ):
            with self.refused(IS_LOCKED):
                change()

        self.assertEqual(client.service("GetSecrets", "aoo", self.found, session.path), ({},))

        opened, prompt = client.service("Unlock", "ao", [LOGIN])
        self.assertEqual(opened, [])
        with client.signals("Prompt", "Completed") as completed:
            client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")
            self.assertEqual(client.service("SearchItems", "a{ss}", {"number": "none"}), ([], []))
            self.assertEqual(list(completed), [])
            client.call(prompt, f"{SECRET}.Prompt", "Dismiss")
            self.assertEqual(client.next_signal(completed), (prompt, (True, ("ao", []))))

        kept = client.create(session, "session", {}, b"in memory", collection=SESSION)
        self.assertEqual(client.read(session, kept), b"in memory")

    def assert_the_clients_see_locked_items(self) -> None:
        # secret-tool asks for the secret of each item, and prints the error of each one.
        tool = run("secret-tool", "search", "--all", "application", "cifra")
        self.assertEqual(tool.returncode, 0)
        self.assertEqual(tool.stderr, "secret-tool: the collection is locked\n" * 10)
        self.assertEqual(tool.stdout.count("label = \n"), 10)

        result = run("python", "-c", SECRET_STORAGE)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, "10 {(True, '')}\n")

    def assert_open_view(self) -> None:
        client = self.client
        session = client.open_session()
        self.assertEqual(client.get(LOGIN, "Collection", "Locked"), ("b", False))
        self.assertEqual(client.service("SearchItems", "a{ss}", SEARCH), (self.found, []))
        for item in self.expected.items:
            path = path_of(item)
            self.assertEqual(client.get(path, "Item", "Locked"), ("b", False))
            self.assertEqual(client.get(path, "Item", "Label")[1], item.label)
            self.assertEqual(client.get(path, "Item", "Attributes")[1], item.attributes)
            secret = client.item(path, "GetSecret", "o", session.path)[0]
            self.assertTrue(session.open(secret) == item.value)
            self.assertEqual(secret[3], item.content_type)

    def test_a_lock_takes_the_keys_and_the_texts(self) -> None:
        self.assert_locked_view()
        before = self.locked_memory()
        for lock in (
            lambda: self.client.service("Lock", "ao", [LOGIN]),
            lambda: self.cifra("lock"),
        ):
            with self.client.signals("Service", "CollectionChanged") as changed:
                self.unlock()
                self.assertEqual(self.client.next_signal(changed)[1], (LOGIN,))
                self.assertEqual(self.report()["memory lock"], "ok")
                self.assertGreater(self.locked_memory(), before)
                self.assert_open_view()

                lock()
                self.assertEqual(self.client.next_signal(changed)[1], (LOGIN,))

            self.assertEqual(self.locked_memory(), before)
            self.assert_locked_view()


class OrderTest(DurableTest):
    """A search gives the newest item first, also when the keyring is locked."""

    def test_the_newest_item_comes_first(self) -> None:
        # The synthetic items have ascending times. So the numbers 10 to 1 are the right order.
        older = [path_of(item) for item in reversed(self.read_login().items[:10])]
        self.unlock()
        session = self.client.open_session()
        edited = older.pop(4)
        self.client.item(edited, "SetSecret", "(oayays)", session.seal(b"synthetic"))
        attributes = {"application": "cifra"}
        # Most of these have the same time, and then the last one is the newest.
        new = [self.client.create(session, "new", attributes, b"synthetic") for _ in range(20)]
        times = [self.client.get(item, "Item", "Modified")[1] for item in new]
        self.assertLess(len(set(times)), len(times))
        expected = [*reversed(new), edited, *older]

        self.assertEqual(self.client.service("SearchItems", "a{ss}", attributes), (expected, []))

        self.cifra("lock")
        self.assertEqual(self.client.service("SearchItems", "a{ss}", attributes), ([], expected))


class PromptTest(DurableTest):
    """A client waits at its prompt until the keyring opens."""

    def ask(self, client: Client, *objects: str) -> str:
        """Unlock the objects, and begin to wait."""
        opened, prompt = client.service("Unlock", "ao", list(objects))
        self.assertEqual(opened, [])
        client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")

        return prompt

    def assert_prompts(self, count: int) -> None:
        """The line of the report. It is no fault, so the exit status stays 0."""
        self.assertEqual(self.report()["prompts"], f"{count} waiting")

    def test_an_unlock_ends_each_wait_one_time(self) -> None:
        first, second = self.connect(), self.connect()
        item = path_of(self.read_login().items[0])
        with (
            first.signals("Prompt", "Completed") as to_first,
            second.signals("Prompt", "Completed") as to_second,
        ):
            dismissed = self.ask(first, LOGIN)
            waiting = self.ask(first, item, f"{LOGIN}/none", DEFAULT)
            other = self.ask(second, LOGIN)
            self.assert_prompts(3)

            first.call(dismissed, f"{SECRET}.Prompt", "Dismiss")
            self.assertEqual(first.next_signal(to_first), (dismissed, (True, ("ao", []))))
            self.unlock(b"another", status=5)
            self.assert_prompts(2)

            # Each path comes back as the client sent it.
            self.unlock()
            self.assertEqual(
                first.next_signal(to_first), (waiting, (False, ("ao", [item, DEFAULT])))
            )
            self.assertEqual(second.next_signal(to_second), (other, (False, ("ao", [LOGIN]))))

            self.cifra("lock")
            self.unlock()
            # The answer of a call comes after each signal before it.
            for client, signals in ((first, to_first), (second, to_second)):
                client.service("ReadAlias", "s", "default")
                self.assertEqual(list(signals), [])

        self.assert_prompts(0)

    def test_one_line_for_each_locked_period(self) -> None:
        line = "a program waits for the keyring"
        for period in range(1, 4):
            for _ in range(2):
                prompt = self.ask(self.client, LOGIN)
                self.client.call(prompt, f"{SECRET}.Prompt", "Dismiss")

            self.assertEqual(self.log.read_text().count(line), period, self.log.read_text())
            self.unlock()
            self.cifra("lock")

    def test_a_wait_without_an_object(self) -> None:
        """A deleted item, and an item that a stopped collection could not know."""
        item = path_of(self.read_login().items[0])
        gone = f"{LOGIN}/9999"
        dismissed = (True, ("ao", []))
        with self.client.signals("Prompt", "Completed") as completed:
            _opened, prompt = self.client.service("Unlock", "ao", [item])
            self.unlock()
            self.client.item(item, "Delete")
            self.client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")
            self.assertEqual(self.client.next_signal(completed), (prompt, dismissed))

            self.cifra("lock")
            login = self.store / "login.collection"
            good = login.read_bytes()
            login.write_bytes(store_vectors.flip(good, 200))
            self.unlock(status=6)
            prompt = self.ask(self.client, gone)
            # The same path two times ends as one.
            other = self.ask(self.client, gone, LOGIN, LOGIN)
            login.write_bytes(good)
            self.unlock()
            found = dict(self.client.next_signal(completed) for _ in range(2))
            self.assertEqual(found, {prompt: dismissed, other: (False, ("ao", [LOGIN]))})

        self.assert_prompts(0)

    def test_real_clients_wait(self) -> None:
        self.unlock()
        host = "protocol=https\nhost=git.example\nusername=probe\n"
        git = ("git", "-c", "credential.helper=", "-c", "credential.helper=libsecret", "credential")
        for command, given in (
            (("secret-tool", "store", "--label=probe", "app", "wait"), "synthetic-tool"),
            ((*git, "approve"), f"{host}password=synthetic-git\n"),
        ):
            subprocess.run(command, input=given, text=True, check=True, timeout=30)

        self.cifra("lock")
        unlock = """
import secretstorage
connection = secretstorage.dbus_init()
(item,) = secretstorage.search_items(connection, {"app": "wait"})
print(item.unlock(), item.get_secret())
"""
        started: list[tuple[subprocess.Popen[str], str]] = []
        for command, given, expected in (
            (("secret-tool", "lookup", "app", "wait"), "", "synthetic-tool"),
            ((*git, "fill"), f"{host}\n", "password=synthetic-git"),
            ((sys.executable, "-c", unlock), "", "False b'synthetic-tool'"),
        ):
            pipe = subprocess.PIPE
            client = subprocess.Popen(command, stdin=pipe, stdout=pipe, stderr=pipe, text=True)
            self.addCleanup(client.communicate)
            self.addCleanup(client.kill)
            assert client.stdin is not None
            client.stdin.write(given)
            client.stdin.flush()
            started.append((client, expected))

        deadline = time.monotonic() + 20
        while self.report()["prompts"] != "3 waiting":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)

        self.unlock()
        for client, expected in started:
            with self.subTest(client.args):
                output, errors = client.communicate(timeout=20)
                self.assertEqual(client.returncode, 0, errors)
                self.assertIn(expected, output)

    def test_an_unlock_before_the_wait(self) -> None:
        with self.client.signals("Prompt", "Completed") as completed:
            _opened, prompt = self.client.service("Unlock", "ao", [LOGIN])
            self.assert_prompts(0)
            self.unlock()
            self.assertEqual(list(completed), [])
            self.client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")
            self.assertEqual(self.client.next_signal(completed), (prompt, (False, ("ao", [LOGIN]))))

    def test_the_labels_after_an_unlock(self) -> None:
        """libsecret keeps the empty label of a locked item until the signal of that item."""
        items = [path_of(item) for item in self.read_login().items]
        for path in items:
            self.assertEqual(self.client.get(path, "Item", "Label"), ("s", ""))

        with self.client.signals("Collection", "ItemChanged") as changed:
            # No item changes with a wrong password or with a lock.
            self.unlock(b"another", status=5)
            order: deque[Any] = deque()
            waiting = self.connect()
            with (
                waiting.signals("Prompt", "Completed", order),
                waiting.signals("Collection", "ItemChanged", order),
            ):
                # A client that waits hears of its prompt before the item signals.
                prompt = self.ask(waiting, LOGIN)
                self.unlock()
                self.assertEqual(waiting.next_signal(order)[0], prompt)
                self.assertEqual(waiting.next_signal(order)[0], LOGIN)

            signals = [self.client.next_signal(changed) for _ in items]
            self.assertCountEqual(signals, [(LOGIN, (path,)) for path in items])
            labels = {self.client.get(path, "Item", "Label")[1] for path in items}
            self.assertIn("item 1", labels)

            self.unlock()
            self.cifra("lock")
            self.client.service("ReadAlias", "s", "default")
            self.assertEqual(list(changed), [])

    def test_the_signals_after_a_repair(self) -> None:
        """libsecret keeps a collection that went away, and reads it again at a change."""
        items = [path_of(item) for item in self.read_login().items]
        login = self.store / "login.collection"
        good = login.read_bytes()
        login.write_bytes(store_vectors.flip(good, 200))
        self.unlock(status=6)
        login.write_bytes(good)

        with (
            self.client.signals("Service", "CollectionChanged") as changed,
            self.client.signals("Collection", "ItemChanged") as readable,
        ):
            self.unlock()

            self.assertEqual(self.client.next_signal(changed), (ROOT, (LOGIN,)))
            signals = [self.client.next_signal(readable) for _ in items]
            self.assertCountEqual(signals, [(LOGIN, (path,)) for path in items])

    def test_a_client_that_leaves(self) -> None:
        leaving = self.connect()
        self.ask(leaving, LOGIN)
        self.assert_prompts(1)
        leaving.close()
        deadline = time.monotonic() + 10
        while self.report()["prompts"] != "0 waiting":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def test_a_wait_over_a_new_daemon(self) -> None:
        """Chromium listens on the path of its prompt, for each sender of the name."""
        with self.client.signals("Prompt", "Completed") as completed:
            old = self.ask(self.client, LOGIN)
            waiting = self.client
            self.kill()
            self.start()
            prompt = self.ask(self.client, LOGIN)
            self.assertNotEqual(prompt, old)

            self.client.call(prompt, f"{SECRET}.Prompt", "Dismiss")
            self.client.service("ReadAlias", "s", "default")
            waiting.service("ReadAlias", "s", "default")
            self.assertEqual(list(completed), [])


class ManyItemsTest(DurableTest):
    """The signals of an unlock with 1000 items, on a bus with a limit of 128 calls for a client."""

    synthetic = False
    # The creation of the items waits for the disk, and no part of this test does.
    place = "/dev/shm"
    count = 1000
    # A program that looks at the items, and prints how many labels it has in the end.
    labels = """
import gi, time
gi.require_version("Secret", "1")
from gi.repository import GLib, Secret
flags = Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS
service = Secret.Service.get_sync(flags, None)
(login,) = [found for found in service.get_collections() if found.get_label() == "Login"]
items = login.get_items()
print(sum(not item.get_label() for item in items), flush=True)
context, end = GLib.MainContext.default(), time.monotonic() + 10
while not all(item.get_label() for item in items) and time.monotonic() < end:
    context.iteration(False) or time.sleep(0.001)
print(sum(bool(item.get_label()) for item in items))
"""

    def prepare(self) -> None:
        self.start()
        self.unlock()
        session = self.client.open_session()
        start = time.monotonic()
        for number in range(self.count):
            self.client.create(session, f"label {number}", {}, b"synthetic")

        print(f"{self.count} items in {time.monotonic() - start:.2f} s")
        self.kill()

    def test_an_unlock_with_many_items(self) -> None:
        pipe = subprocess.PIPE
        clients = [
            subprocess.Popen(("gi-python", "-c", self.labels), stdout=pipe, stderr=pipe, text=True)
            for _ in range(3)
        ]
        for client in clients:
            self.addCleanup(client.communicate)
            self.addCleanup(client.kill)
            assert client.stdout
            self.assertEqual(client.stdout.readline(), f"{self.count}\n")

        _opened, prompt = self.client.service("Unlock", "ao", [LOGIN])
        order: deque[Any] = deque()
        with (
            self.client.signals("Prompt", "Completed", order),
            self.client.signals("Collection", "ItemChanged", order),
            self.client.signals("Collection", "ItemCreated", order),
            ThreadPoolExecutor(1) as pool,
        ):
            unlocked = pool.submit(self.unlock)
            found = [self.client.next_signal(order)]
            # A wait and a change that come now do not stand behind the signals of the items.
            self.client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")
            session = self.client.open_session()
            created = self.client.create(session, "new", {}, b"synthetic")
            found += [self.client.next_signal(order) for _ in range(self.count + 1)]
            unlocked.result()

        places = [[path for path, _ in found].index(prompt), found.index((LOGIN, (created,)))]
        print(f"the places among {len(found)} signals: {places}")
        self.assertLess(max(places), self.count)
        for client in clients:
            output, errors = client.communicate(timeout=20)
            self.assertEqual(output, f"{self.count}\n", errors)


class ChromiumTest(DurableTest):
    """The calls of `freedesktop_secret_key_provider.cc` in Chromium 159.0.8154.112.

    Chromium takes an error, a dismissed prompt and an answer after 3 seconds as the end of its key.
    It then removes its cookies.
    """

    synthetic = False

    def begin(self) -> tuple[Client, str, str]:
        """The calls up to the wait. Return the client, the collection and the prompt."""
        client = self.connect()
        client.timeout = 3
        (collection,) = client.service("ReadAlias", "s", "default")
        self.assertNotEqual(collection, NONE)
        client.get(collection, "Collection", "Label")
        opened, prompt = client.service("Unlock", "ao", [collection])
        self.assertEqual(opened, [])
        self.assertNotEqual(prompt, NONE)

        return client, collection, prompt

    def read_key(self, unlock: Callable[[], object]) -> bytes:
        """The key of a start before the unlock."""
        client, collection, prompt = self.begin()
        with client.signals("Prompt", "Completed") as completed:
            client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")
            unlock()
            self.assertEqual(client.next_signal(completed), (prompt, (False, ("ao", [collection]))))

        session = client.open_session()
        attributes = {"application": "chromium"}
        (found,) = client.collection(collection, "SearchItems", "a{ss}", attributes)
        if not found:
            key = b"synthetic-key"
            client.create(session, "key", attributes, key, collection=collection, replace=True)

            return key

        self.assertEqual(client.service("Unlock", "ao", found), (found, NONE))
        (secrets,) = client.service("GetSecrets", "aoo", found, session.path)

        return session.open(secrets[found[0]])

    def test_two_starts_have_one_key(self) -> None:
        first = self.read_key(self.unlock)
        self.kill()
        self.start()

        self.assertEqual(self.read_key(self.unlock), first)
        self.assertEqual(len(self.client.get(LOGIN, "Collection", "Items")[1]), 1)

    def test_a_stopped_collection(self) -> None:
        """The client waits, because the file can come back."""
        self.read_key(self.unlock)
        self.kill()
        login = self.store / "login.collection"
        good = login.read_bytes()
        login.write_bytes(store_vectors.flip(good, 200))
        self.start()

        def repair() -> None:
            self.unlock(status=6)
            login.write_bytes(good)
            self.unlock()

        self.assertEqual(self.read_key(repair), b"synthetic-key")


class StartTest(DurableTest):
    def begin(self, name: str) -> None:
        """Start a daemon on a new copy of the first store."""
        self.kill()
        shutil.rmtree(self.store)
        shutil.copytree(self.whole, self.store)
        self.change(name)
        self.before = self.snapshot()
        self.start()

    def prepare(self) -> None:
        self.whole = self.home / "whole"
        shutil.copytree(self.store, self.whole)

    def change(self, name: str) -> None:
        login = self.store / "login.collection"
        if name == "checksum":
            login.write_bytes(store_vectors.flip(login.read_bytes(), 200))
        elif name == "mac":
            # The time of the creation. An attacker computes the checksum again.
            data = store_vectors.flip(login.read_bytes(), 42)[:-32]
            login.write_bytes(data + store_reader.checksum(data))
        elif name == "no collection":
            login.unlink()
        elif name == "no keys":
            (self.store / "keys").unlink()
            (self.store / "keys.copy").unlink()

    def assert_stopped(self) -> None:
        client, item = self.client, f"{LOGIN}/1"
        session = client.open_session()
        self.assertEqual(client.get(ROOT, "Service", "Collections"), ("ao", [SESSION]))
        for call in (
            lambda: client.service("SearchItems", "a{ss}", SEARCH),
            lambda: client.service("GetSecrets", "aoo", [item], session.path),
            lambda: client.create(session, "new", {}, b"synthetic", collection=DEFAULT),
            lambda: client.service("CreateCollection", "a{sv}s", {}, "default"),
            lambda: client.call(LOGIN, PROPERTIES, "GetAll", "s", f"{SECRET}.Collection"),
            lambda: client.call(item, PROPERTIES, "GetAll", "s", f"{SECRET}.Item"),
            lambda: client.read(session, item),
        ):
            with self.assertRaises(RemoteError) as caught:
                call()

            self.assertEqual(caught.exception.name, STORAGE)
            self.assertIn("stopped: run cifra status", str(caught.exception))

        self.assertEqual(client.service("Lock", "ao", [LOGIN, item]), ([], NONE))
        # A client that wants an unlock waits, as at a locked collection.
        self.assertEqual(client.service("ReadAlias", "s", "default"), (LOGIN,))
        self.assertEqual(client.get(LOGIN, "Collection", "Label"), ("s", "Login"))
        self.assertEqual(client.get(LOGIN, "Collection", "Locked"), ("b", True))
        for path in (LOGIN, item):
            opened, prompt = client.service("Unlock", "ao", [path])
            self.assertEqual(opened, [])
            self.assertNotEqual(prompt, NONE)

        result = run("secret-tool", "lookup", "application", "cifra")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stopped", result.stderr)
        kept = client.create(session, "session", {}, b"in memory", collection=SESSION)
        self.assertEqual(client.read(session, kept), b"in memory")

    def test_a_fault_never_looks_like_an_empty_keyring(self) -> None:
        for name, line, state in (
            ("checksum", "login.collection", "stopped (checksum). Run `cifra recover`"),
            ("mac", "login.collection", "stopped (mac). Run `cifra recover`"),
            ("no collection", "login.collection", "stopped (missing). Run `cifra recover`"),
            ("no keys", "keys", "missing"),
        ):
            with self.subTest(name):
                self.begin(name)
                if name == "mac":
                    with self.client.signals("Service", "CollectionDeleted") as deleted:
                        self.assertIn("login.collection: refused (mac)", self.unlock(status=6))
                        self.assertEqual(self.client.next_signal(deleted)[1], (LOGIN,))

                self.assert_stopped()
                self.assertEqual(self.report(status=6)[line], state)
                self.assertEqual(self.snapshot(), self.before)

                # An unlock looks at the files again, and trusts no state from the start.
                for file in self.whole.iterdir():
                    shutil.copy2(file, self.store)

                self.unlock()
                self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", False))

    def test_an_empty_directory_is_no_fault(self) -> None:
        self.kill()
        for exists in (True, False):
            with self.subTest(exists):
                shutil.rmtree(self.store)
                if exists:
                    self.store.mkdir(mode=0o700)

                self.start()
                self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
                self.assertEqual(self.client.get(LOGIN, "Collection", "Items"), ("ao", []))
                self.assertEqual(self.client.service("SearchItems", "a{ss}", SEARCH), ([], []))
                self.assertIn("no store", self.unlock(status=6))
                self.assertEqual(self.report()["store"], "none")
                self.assertEqual(self.snapshot(), {})
                self.assertEqual(self.store.stat().st_mode & 0o777, 0o700)
                self.kill()


class LimitsTest(DurableTest):
    synthetic = False

    def test_an_item_above_a_limit_is_refused(self) -> None:
        self.unlock()
        for collection in (LOGIN, SESSION):
            with self.subTest(collection):
                self.assert_limits(collection)

        with self.refused(LIMITS_EXCEEDED):
            self.client.set(LOGIN, "Collection", "Label", ("s", "l" * 1025))


class WriteFailureTest(DurableTest):
    synthetic = False

    def test_a_failed_write_changes_nothing(self) -> None:
        limit = 256 * 1024
        resource.prlimit(self.daemon.pid, resource.RLIMIT_FSIZE, (limit, limit))
        self.unlock()
        session = self.client.open_session()
        secrets = [bytes([number]) * 64 * 1024 for number in range(8)]
        items: list[str] = []
        with self.assertRaises(RemoteError) as caught:
            for number, secret in enumerate(secrets):
                items.append(self.client.create(session, str(number), {}, secret))

        self.assertEqual(caught.exception.name, STORAGE)
        self.assertEqual(len(items), 3)
        self.assertEqual(self.client.get(LOGIN, "Collection", "Items"), ("ao", items))
        for item, secret in zip(items, secrets, strict=False):
            self.assertTrue(self.client.read(session, item) == secret)

        self.assert_alive()
        self.assertRegex(self.report(status=6)["last write"], r"^failed \(.+\)$")
        self.cifra("verify", text=PASSWORD + b"\n")

        self.client.item(items[0], "Delete")
        self.client.create(session, "small", {}, b"synthetic")
        self.assertEqual(self.report()["last write"], "ok")


class ReadOnlyTest(DurableTest):
    def prepare(self) -> None:
        self.expected = self.read_login()
        self.store.chmod(0o500)
        self.addCleanup(self.store.chmod, 0o700)

    def test_a_read_needs_no_right_to_write(self) -> None:
        self.unlock()
        session = self.client.open_session()
        for item in self.expected.items:
            self.assertTrue(self.client.read(session, path_of(item)) == item.value)

        with self.refused(STORAGE):
            self.client.create(session, "new", {}, b"synthetic")

        self.store.chmod(0o700)
        item = self.client.create(session, "new", {}, b"synthetic")
        self.assertEqual(self.client.read(session, item), b"synthetic")


class TwoDaemonsTest(DurableTest):
    def test_one_store_and_one_socket_have_one_daemon(self) -> None:
        before = self.snapshot()
        second = self.home / "second"
        (second / "run").mkdir(mode=0o700, parents=True)
        address = self.launch_bus(second / "bus")
        runtime = os.environ["XDG_RUNTIME_DIR"]
        for changed, named in (
            ({"XDG_RUNTIME_DIR": str(second / "run")}, str(self.store)),
            ({"XDG_DATA_HOME": str(second / "data")}, f"{runtime}/cifra/control"),
        ):
            with self.subTest(named):
                result = subprocess.run(
                    [CIFRAD],
                    env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": address, **changed},
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 7, result.stderr)
                self.assertEqual(result.stderr.count("\n"), 1)
                self.assertIn(named, result.stderr)

        for options, text in (
            (("change-password", *self.cost), b"synthetic\nchanged\n"),
            (("verify", "--repair"), b"synthetic\n"),
        ):
            self.assertIn("in use", self.cifra(*options, text=text, status=1))

        self.assertEqual(self.snapshot(), before)
        self.assertRegex(self.report()["daemon"], rf"process {self.daemon.pid}\)$")


class UnitTest(DurableTest):
    """The daemon gets its listener as standard input, as `cifra.socket` gives it."""

    command = [CIFRAD, "--listen-on-stdin"]  # noqa: RUF012

    def prepare(self) -> None:
        self.runtime_directory.mkdir(mode=0o700)
        self.path = self.runtime_directory / "control"
        self.listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.listener.close)
        self.listener.bind(str(self.path))
        self.listener.listen()

    def start_daemon(self) -> subprocess.Popen[bytes]:
        self.log = self.home / "daemon.log"
        with self.log.open("ab") as log:
            daemon = subprocess.Popen(
                self.command, stdin=self.listener.fileno(), stdout=log, stderr=subprocess.STDOUT
            )

        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)

        return daemon

    def files(self) -> dict[str, tuple[int, int, int]]:
        """The identity, the size and the time of the last change of each file of the store."""
        files = {path.name: path.stat() for path in self.store.iterdir()}

        return {name: (file.st_ino, file.st_size, file.st_ctime_ns) for name, file in files.items()}

    def assert_refused_at_once(self, reason: str) -> None:
        """No password reaches the store, and `status` tells why."""
        for command in ("unlock", "repair-password"):
            text = PASSWORD + b"\n" + b"new\nnew\n" * (command == "repair-password")
            start = time.monotonic()
            self.assertIn(reason, self.cifra(command, text=text, status=6))
            self.assertLess(time.monotonic() - start, 1)

        report = self.report(6)
        self.assertIn(reason, report["waiting"])
        self.assertEqual(report["store"], str(self.store))

    def assert_works(self) -> None:
        """The keyring is locked, and opens."""
        self.assertNotIn("waiting: ", run(CIFRA, "status").stdout)
        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
        self.unlock()
        self.assertNotIn("waiting", self.report())
        session = self.client.open_session()
        item = self.client.create(session, "label", {}, b"synthetic")
        self.assertEqual(self.client.read(session, item), b"synthetic")


class ListenerTest(UnitTest):
    def test_a_restart_keeps_the_socket(self) -> None:
        socket_file = self.path.stat()
        self.unlock()
        self.daemon.terminate()
        self.assertEqual(self.daemon.wait(10), 0, self.log.read_text())
        # A client that comes between two daemons waits for the next one.
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(self.path))
            client.sendall(b"CFCT\x01\x01" + bytes(4))
            self.start()
            self.assertEqual(receive(client, 6), b"CFCT\x01\x00")

        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
        self.assertEqual(self.path.stat().st_ino, socket_file.st_ino)

    def test_another_input(self) -> None:
        self.kill()
        first, second = socket.socketpair()
        with first, second, socket.create_server(("127.0.0.1", 0)) as internet:
            for given in (subprocess.DEVNULL, first.fileno(), internet.fileno()):
                with self.subTest(given):
                    result = subprocess.run(
                        self.command, stdin=given, capture_output=True, check=False, timeout=10
                    )
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(b"standard input is not a listening socket", result.stderr)


class ByHandTest(UnitTest):
    """A second daemon that a person starts keeps the socket of the unit."""

    def assert_ends(self) -> None:
        socket_file = self.path.stat()
        result = subprocess.run(
            [CIFRAD], stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=10
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn(str(self.path).encode(), result.stderr)
        self.assertEqual(self.path.stat().st_ino, socket_file.st_ino)

    def test_before_and_after_the_first_activation(self) -> None:
        self.assert_ends()
        self.kill()
        self.assert_ends()
        self.start()
        self.assert_works()

    def test_a_socket_that_nobody_serves(self) -> None:
        self.kill()
        self.listener.close()
        self.command = [CIFRAD]
        self.daemon = DaemonTest.start_daemon(self)
        self.wait_for_name()
        self.wait_for_socket()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)


class NameTakenTest(UnitTest):
    def start(self) -> None:
        self.owner = self.take_name()

    def take_name(self) -> Client:
        """A program that owns the name, or waits for it."""
        client = self.connect()
        client.connection.send_and_get_reply(message_bus.RequestName(SERVICE), timeout=5)

        return client

    def test_the_daemon_waits_for_the_name(self) -> None:
        before = self.files()
        next_owner = self.take_name()
        self.daemon = self.start_daemon()
        self.wait_for_socket()
        for owner in (self.owner, next_owner):
            name = owner.connection.unique_name
            deadline = time.monotonic() + 10
            while f"name-taken ({name}, process {os.getpid()})" not in self.report(6)["waiting"]:
                self.assertLess(time.monotonic(), deadline, self.report(6))
                time.sleep(0.02)

            self.assert_refused_at_once(name)
            owner.close()

        self.wait_for_name()
        self.client = self.connect()
        self.client.service("SearchItems", "a{ss}", {})
        self.assertEqual(self.files(), before)
        self.assert_works()

    def test_a_signal_ends_the_wait(self) -> None:
        self.daemon = self.start_daemon()
        self.wait_for_socket()
        self.report(6)
        self.daemon.terminate()
        self.assertEqual(self.daemon.wait(10), 0, self.log.read_text())


class InUseTest(UnitTest):
    def start(self) -> None:
        """Start the daemon while `cifra recover` waits for its password."""
        self.recover = subprocess.Popen(
            [CIFRA, "recover", "login.collection.prev"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        assert self.recover.stdin
        self.addCleanup(self.recover.stdin.close)
        self.addCleanup(self.recover.wait)
        self.addCleanup(self.recover.kill)
        directory = os.open(self.store, os.O_RDONLY)
        self.addCleanup(os.close, directory)
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                break

            fcntl.flock(directory, fcntl.LOCK_UN)
            self.assertLess(time.monotonic(), deadline, "`cifra recover` takes no lock")
            time.sleep(0.02)

        super().start()

    def test_the_daemon_waits_for_the_store(self) -> None:
        before = self.files()
        start = time.monotonic()
        for call in (
            lambda: self.client.service("SearchItems", "a{ss}", {}),
            lambda: self.client.get(LOGIN, "Collection", "Items"),
        ):
            with self.refused(STORAGE):
                call()

        # A client that wants an unlock waits until the store is free and open.
        self.assertEqual(self.client.service("ReadAlias", "s", "default"), (LOGIN,))
        self.assertEqual(self.client.get(LOGIN, "Collection", "Label"), ("s", "Login"))
        _opened, prompt = self.client.service("Unlock", "ao", [LOGIN])
        self.client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")

        self.assertLess(time.monotonic() - start, 1)
        self.assert_refused_at_once("in use")
        self.assertEqual(self.files(), before)
        with self.client.signals("Service", "CollectionCreated") as created:
            self.recover.kill()
            self.assertEqual(self.client.next_signal(created), (ROOT, (LOGIN,)))

        with self.client.signals("Prompt", "Completed") as completed:
            self.assert_works()
            self.assertEqual(self.client.next_signal(completed), (prompt, (False, ("ao", [LOGIN]))))


class ProcessTest(DurableTest):
    def test_the_memory_stays_out_of_core_dumps(self) -> None:
        directory = Path(f"/proc/{self.daemon.pid}")
        # A file of a process that is not dumpable belongs to root.
        self.assertNotEqual((directory / "environ").stat().st_uid, os.getuid())
        self.assertRegex((directory / "limits").read_text(), r"Max core file size +0 +0 ")

    def test_a_new_data_directory(self) -> None:
        data = self.home / "new" / "share"
        for _ in range(2):
            subprocess.run(
                [CIFRAD, "--make-directory"],
                env={"XDG_DATA_HOME": str(data)},
                check=True,
                timeout=10,
            )
            self.assertEqual((data / "cifra").stat().st_mode & 0o777, 0o700)
            self.assertEqual(list((data / "cifra").iterdir()), [])


class ControlTest(DurableTest):
    def dial(self) -> socket.socket:
        """A connection of its own to the control socket."""
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(connection.close)
        connection.settimeout(10)
        connection.connect(str(self.runtime_directory / "control"))

        return connection

    def test_an_unlock_checks_the_password(self) -> None:
        before = self.snapshot()
        self.unlock(b"another", status=5)
        self.assertEqual(self.report()["last unlock"], "wrong password")
        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
        self.assertEqual(self.snapshot(), before)
        self.unlock()
        self.assertEqual(self.report()["last unlock"], "ok")

    def test_an_unlock_of_an_open_keyring_keeps_its_items(self) -> None:
        self.unlock()
        expected = self.read_login()
        (self.store / "login.collection").unlink()
        self.unlock(b"another", status=5)
        self.unlock()
        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", False))
        session = self.client.open_session()
        for item in expected.items:
            self.assertTrue(self.client.read(session, path_of(item)) == item.value)

        self.client.create(session, "new", {}, b"synthetic")
        self.assertEqual(self.read_login().items[:-1], expected.items)
        self.assertEqual(self.report(status=6)["healed"], "yes")

    def test_half_a_request_stops_no_other_one(self) -> None:
        start = time.monotonic()
        for half in (b"CFCT\x01", b"CFCT\x01\x02\x09\0\0\0synth"):
            slow = self.dial()
            slow.sendall(half)
            self.assertEqual(self.report()["daemon"].split()[0], "running")
            # The slow connection is still open, so the report did not wait for its end.
            self.assertEqual(select.select([slow], [], [], 0), ([], [], []))
            self.assertEqual(slow.recv(1), b"")

        self.assertAlmostEqual(time.monotonic() - start, 10, delta=2)

    def test_a_request_can_arrive_in_parts(self) -> None:
        connection = self.dial()
        for byte in b"CFCT\x01\x02" + len(PASSWORD).to_bytes(4, "little") + PASSWORD:
            connection.sendall(bytes([byte]))
            time.sleep(0.02)

        self.assertEqual(receive(connection, 6), b"CFCT\x01\x00")
        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", False))

    def test_a_bad_request_gets_an_answer(self) -> None:
        for request in (
            b"XFCT\x01\x01\0\0\0\0",
            b"CFCT\x02\x01\0\0\0\0",
            b"CFCT\x01\x08\0\0\0\0",
            b"CFCT\x01\x06\x05\0\0\0",
            b"CFCT\x01\x01\x01\0\0\0",
            b"CFCT\x01\x02\0\0\0\0",
            b"CFCT\x01\x02\x01\x04\0\0",
        ):
            with self.subTest(request):
                connection = self.dial()
                connection.sendall(request)
                self.assertEqual(receive(connection, 10), b"CFCT\x01\x07\0\0\0\0")

        self.assert_alive()

    def test_idle_connections_only_delay_the_next_one(self) -> None:
        # The daemon serves 16 connections at one time.
        idle = [self.dial() for _ in range(17)]
        start = time.monotonic()
        self.assertEqual(self.report()["unlock"], "idle")
        # The answer came after the idle connections ran into their limit of 5 s.
        self.assertGreater(time.monotonic() - start, 4)
        for connection in idle:
            self.assertEqual(connection.recv(1), b"")

        self.assert_alive()

    def test_an_unlock_opens_no_directory_that_was_replaced(self) -> None:
        # The daemon holds the first directory. The hash reads the one at the path.
        self.store.rename(self.home / "moved")
        shutil.copytree(self.home / "moved", self.store)
        self.assertIn("changed", self.unlock(status=1))
        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))

    def test_the_socket_belongs_to_the_user(self) -> None:
        self.assertEqual(self.runtime_directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.runtime_directory / "control").stat().st_mode & 0o777, 0o600)


class LostFileTest(DurableTest):
    """The keys go with `cifra lock`. Before that, the memory can hold the only good copy."""

    # In memory, a write through a mapping never sets the time of a file. On a disk, the first one
    # after each write-back does.
    place = "/dev/shm"

    def drop_keys(self) -> None:
        """Make the daemon drop its keys."""
        self.cifra("lock")

    def assert_dropped(self, unsaved: str) -> None:
        """The keys are gone, and the daemon says whether a change can be lost."""
        log = self.log.read_text()
        self.assertEqual("changes can be lost" in log, unsaved != "no", log)
        if self.daemon.poll() is None:
            self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
            self.assertEqual(self.locked_memory(), self.memory)
            self.assertEqual(self.report(status=6)["unsaved"], unsaved)

    def open(self) -> str:
        """Open the keyring and store one item."""
        self.memory = self.locked_memory()
        self.unlock()

        return self.client.create(
            self.client.open_session(), "last", {"name": "last"}, b"synthetic-last"
        )

    def assert_whole(self, count: int) -> None:
        """The disk has each item again."""
        self.assertEqual(len(self.read_login().items), count)
        self.kill()
        self.cifra("verify", text=PASSWORD + b"\n")

    @contextmanager
    def decaying(self, *names: str) -> Iterator[None]:
        """Run the block with these files, and then change one byte of each as a bad disk does."""
        with ExitStack() as stack:
            pages: list[tuple[int, mmap.mmap]] = []
            for name in names:
                file = stack.enter_context((self.store / name).open("r+b"))
                page = stack.enter_context(mmap.mmap(file.fileno(), 0))
                pages.append((file.fileno(), page))

            yield
            for file, page in pages:
                before = os.stat(file)
                page[-1] ^= 1
                self.assertEqual(before.st_ctime_ns, os.stat(file).st_ctime_ns)

    def assert_key_files(self, keys: bytes) -> None:
        """Both key files have the bytes that opened, and the password opens the store."""
        for name in KEY_FILES:
            self.assertTrue((self.store / name).read_bytes() == keys, name)

    def test_lost_key_files_come_back(self) -> None:
        keys = (self.store / "keys").read_bytes()
        self.open()
        for name in KEY_FILES:
            (self.store / name).unlink()

        self.drop_keys()
        self.assert_dropped("no")
        self.assert_key_files(keys)
        self.assert_whole(14)

    def test_decayed_key_files_come_back(self) -> None:
        keys = (self.store / "keys").read_bytes()
        with self.decaying(*KEY_FILES):
            self.open()

        self.drop_keys()
        self.assert_dropped("no")
        self.assert_key_files(keys)
        self.assert_whole(14)

    def test_a_missing_file_comes_back(self) -> None:
        item = self.open()
        (self.store / "login.collection").unlink()
        self.drop_keys()
        self.assert_dropped("no")
        self.assert_whole(14)
        self.start()
        self.unlock()
        self.assertEqual(self.client.read(self.client.open_session(), item), b"synthetic-last")

    def test_a_decayed_file_comes_back(self) -> None:
        with self.decaying("login.collection"):
            self.memory = self.locked_memory()
            self.unlock()

        self.drop_keys()
        self.assert_dropped("no")
        self.assert_whole(13)

    def test_a_failed_write_stops_no_lock(self) -> None:
        self.open()
        (self.store / "login.collection").unlink()
        self.store.chmod(0o500)
        self.addCleanup(self.store.chmod, 0o700)
        self.drop_keys()
        self.assert_dropped("yes (cannot make the new file: Permission denied (os error 13))")
        history = [f"login.collection.{name}" for name in ("prev", "snapshot.1", "snapshot.2")]
        self.assertEqual(sorted(self.snapshot()), [*KEY_FILES, *history])

    def test_broken_key_files_stop_no_lock(self) -> None:
        # The collection is whole, and no password opens it any more.
        self.open()
        for name in KEY_FILES:
            (self.store / name).write_bytes(b"broken by a program")

        before = self.snapshot()
        self.drop_keys()
        self.assert_dropped("yes (no key file)")
        self.assertEqual(self.snapshot(), before)

    def test_missing_key_files_stop_no_lock(self) -> None:
        self.open()
        for name in KEY_FILES:
            (self.store / name).unlink()

        self.store.chmod(0o500)
        self.addCleanup(self.store.chmod, 0o700)
        before = self.snapshot()
        self.drop_keys()
        self.assert_dropped("yes (cannot make the new file: Permission denied (os error 13))")
        self.assertEqual(self.snapshot(), before)

    def test_a_newer_file_stays(self) -> None:
        path = self.store / "login.collection"
        old = path.read_bytes()
        self.open()
        self.open()
        newer = path.read_bytes()
        self.kill()
        path.write_bytes(old)
        self.start()
        self.open()
        path.write_bytes(newer)
        self.drop_keys()
        self.assert_dropped("yes (changed)")
        self.assertEqual(path.read_bytes(), newer)


class LostFileServiceLockTest(LostFileTest):
    """The same with a lock by a client of the bus."""

    def drop_keys(self) -> None:
        self.client.service("Lock", "ao", [LOGIN])


class LostFileTerminateTest(LostFileTest):
    """The same with the signal of a logout."""

    def drop_keys(self) -> None:
        self.daemon.terminate()
        self.assertEqual(self.daemon.wait(10), 0)


class LostFileBusEndTest(LostFileTest):
    """The same with a bus that ends before the daemon gets a signal."""

    def drop_keys(self) -> None:
        bus = "org.freedesktop.DBus"
        address = DBusAddress("/org/freedesktop/DBus", bus, bus)
        query = new_method_call(address, "GetConnectionUnixProcessID", "s", (bus,))
        reply = self.client.connection.send_and_get_reply(query, timeout=5)
        os.kill(reply.body[0], signal.SIGTERM)
        self.assertEqual(self.daemon.wait(10), 1)

    def test_a_missing_file_comes_back(self) -> None:
        self.open()
        (self.store / "login.collection").unlink()
        self.drop_keys()
        self.assert_dropped("no")
        self.assert_whole(14)


class ChangeWithoutKeyFilesTest(DurableTest):
    def test_a_change_brings_the_key_files_back(self) -> None:
        keys = (self.store / "keys").read_bytes()
        self.unlock()
        for name in KEY_FILES:
            (self.store / name).unlink()

        self.client.item(f"{LOGIN}/1", "Delete")
        for name in KEY_FILES:
            self.assertTrue((self.store / name).read_bytes() == keys, name)

        self.assertEqual(self.report(status=6)["healed"], "yes")
        self.assertEqual(len(self.read_login().items), 12)


class SilentDaemonTest(DaemonTest):
    """`cifra` ends when the daemon does not answer."""

    def setUp(self) -> None:
        self.start_bus()
        directory = Path(os.environ["XDG_RUNTIME_DIR"]) / "cifra"
        directory.mkdir(mode=0o700)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(str(directory / "control"))

    def ask(self, *options: str) -> subprocess.CompletedProcess[str]:
        """Run `cifra` with a time limit of its own."""
        return subprocess.run(
            [CIFRA, *options],
            input="synthetic\n",
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def assert_no_answer(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual((result.returncode, result.stdout), (8, ""), result.stderr)
        self.assertIn("in time", result.stderr)

    def test_a_status_ends_and_an_unlock_waits_for_its_hash(self) -> None:
        self.listener.listen(8)
        with ThreadPoolExecutor(3) as pool:
            unlock = pool.submit(self.ask, "unlock")
            # `unlock` first looks whether a daemon listens, before it asks for a password.
            self.listener.accept()[0].close()
            connection, _ = self.listener.accept()
            start = time.monotonic()
            others = [pool.submit(self.ask, command) for command in ("status", "lock")]
            for other in others:
                self.assert_no_answer(other.result())

            # The highest cost of a key slot takes longer than any other answer.
            time.sleep(max(0, start + 15 - time.monotonic()))
            with connection:
                connection.sendall(b"CFCT\x01\0\0\0\0\0")
                result = unlock.result()

            self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_full_queue_ends_too(self) -> None:
        self.listener.listen(0)
        waiting = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(waiting.close)
        waiting.connect(self.listener.getsockname())
        self.assert_no_answer(self.ask("status"))


class SlowHashTest(DurableTest):
    cost = ("--kdf-memory", "512", "--kdf-passes", "10")
    synthetic = False

    @contextmanager
    def running_unlock(self, password: bytes, status: int, output: str) -> Iterator[None]:
        """Run the block while an unlock computes its hash."""
        process = subprocess.Popen(
            [CIFRA, "unlock"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self.addCleanup(process.kill)
        assert process.stdin
        process.stdin.write(password + b"\n")
        process.stdin.flush()
        while self.report()["unlock"] != "running":
            self.assertIsNone(process.poll(), "the unlock ended before its status")

        yield

        found, _ = process.communicate(timeout=60)
        self.assertEqual(process.returncode, status, found)
        self.assertIn(output, found.decode())

    def test_the_daemon_answers_during_a_hash(self) -> None:
        limit = threading.Timer(120, self.daemon.kill)
        limit.start()
        self.addCleanup(limit.cancel)
        with self.running_unlock(b"another", 5, "wrong"):
            self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
            self.assertIn("busy", self.unlock(status=1))
            self.assertEqual(self.report()["unlock"], "running")

        with self.running_unlock(PASSWORD, 1, "superseded"):
            self.cifra("lock")
            self.assertEqual(self.report()["unlock"], "running")

        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
        self.unlock()


class StatusTest(DurableTest):
    def prepare(self) -> None:
        self.old = (self.store / "keys.copy").read_bytes()

    def assert_report(self, expected: dict[str, str], status: int = 0) -> None:
        report = self.report(status=status)
        snapshots = [name for name in expected if ".snapshot." in name]
        self.assertEqual(
            list(report),
            [
                "daemon",
                "store",
                "unlock",
                "prompts",
                "memory lock",
                "keys",
                "keys.copy",
                "login.collection",
                "login.collection.prev",
                *(snapshots or ["login.collection.snapshot.1"]),
                "last write",
                "history",
                "healed",
                "unsaved",
                "key file update",
                "last unlock",
                "last password change",
                "attention",
            ],
        )
        self.assertEqual({name: report[name] for name in expected}, expected)
        text = str(report)
        for value in ("item 1", "größe", "number", "secret-", "text/plain"):
            self.assertNotIn(value, text)

    def test_the_report_names_each_state(self) -> None:
        locked = {
            "store": str(self.store),
            "unlock": "idle",
            "memory lock": "ok",
            "keys": "whole (generation 1, 1 slot)",
            "keys.copy": "same",
            "login.collection": "locked (generation 2, 13 items)",
            "login.collection.prev": "whole (generation 1, 0 items)",
            "login.collection.snapshot.1": "whole (generation 1, 0 items)",
            "last write": "none",
            "history": "ok",
            "healed": "no",
            "unsaved": "no",
            "key file update": "ok",
            "last unlock": "none",
            "last password change": "none",
            "attention": "0",
        }
        self.assert_report(locked)
        self.unlock()
        self.client.item(f"{LOGIN}/1", "Delete")
        opened = locked | {
            "login.collection": "open (generation 3, 12 items)",
            "login.collection.prev": "whole (generation 2, 13 items)",
            "login.collection.snapshot.2": "whole (generation 2, 13 items)",
            "last write": "ok",
            "last unlock": "ok",
        }
        self.assert_report(opened)

        # The directory is not that of the daemon any more.
        self.store.rename(self.home / "moved")
        self.store.mkdir(mode=0o700)
        with self.refused(STORAGE):
            self.client.item(f"{LOGIN}/2", "Delete")

        self.assert_report(opened | {"last write": "failed (changed)", "attention": "1"}, 6)

    def test_an_old_copy_of_the_key_file_stays(self) -> None:
        self.kill()
        self.cifra("change-password", *self.cost, text=b"synthetic\nchanged\n")
        (self.store / "keys.copy").write_bytes(self.old)
        before = self.snapshot()
        self.start()
        self.unlock(status=5)
        self.unlock(b"changed")
        self.assert_report({"keys.copy": "differs", "attention": "1"}, 6)
        self.assertEqual(self.snapshot(), before)

    def test_another_collection_is_not_served(self) -> None:
        self.kill()
        path = self.store / "other.collection"
        shutil.copyfile(self.store / "login.collection", path)
        self.start()
        self.assertEqual(self.report()["other.collection"], "not served")
        self.assertEqual(self.client.get(ROOT, "Service", "Collections")[1], [LOGIN, SESSION])

    def test_a_lack_of_memory_is_no_broken_file(self) -> None:
        self.kill()
        with (self.store / "login.collection").open("r+b") as file:
            file.truncate(60 << 20)

        limit = 50 << 20
        result = subprocess.run(
            [CIFRA, "status"],
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (limit, limit)),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Cannot allocate memory", result.stderr)
        self.assertNotIn("refused", result.stdout)

    def test_a_report_without_a_daemon(self) -> None:
        self.kill()
        output = self.cifra("status", status=1)
        self.assertEqual(
            output,
            "daemon: not running\n"
            "keys: whole (generation 1, 1 slot)\n"
            "keys.copy: same\n"
            "login.collection: whole (generation 2, 13 items)\n"
            "login.collection.prev: whole (generation 1, 0 items)\n"
            "login.collection.snapshot.1: whole (generation 1, 0 items)\n",
        )


class HistoryReportTest(DurableTest):
    """`verify` and `status` name a fault of an older file, and an unlock does not."""

    def change(self, name: str) -> None:
        self.client.set(LOGIN, "Collection", "Label", ("s", name))

    def assert_named(self, file: str, state: str) -> None:
        """Both commands name the file, and the keyring opens."""
        self.cifra("lock")
        self.unlock()
        report = self.report(status=6)
        self.assertEqual((report[file], report["attention"]), (state, "1"))
        self.kill()
        output = self.cifra("verify", text=PASSWORD + b"\n", status=6)
        self.assertIn(f"{file}: {state}\n", output)
        self.start()

    def assert_no_fault(self) -> None:
        """Neither command names a fault."""
        self.assertEqual(self.report()["attention"], "0")
        self.kill()
        self.cifra("verify", text=PASSWORD + b"\n")
        self.start()

    def test_a_fault_of_an_older_file_needs_a_person(self) -> None:
        login, prev = self.store / "login.collection", self.store / "login.collection.prev"
        self.unlock()
        for name in ("one", "two"):
            self.change(name)

        old = prev.read_bytes()
        prev.write_bytes(store_vectors.flip(old, 200))
        self.assert_named(prev.name, "refused (checksum)")
        # A crash between the two writes of a change leaves equal files.
        prev.write_bytes(login.read_bytes())
        self.assert_no_fault()
        newer = login.read_bytes()
        login.write_bytes(old)
        self.assertEqual(prev.read_bytes(), newer)
        self.assert_named(prev.name, "above the current file (generation 4, 13 items)")

    def test_a_fault_of_a_snapshot_needs_a_person(self) -> None:
        self.unlock()
        self.change("one")
        path = self.store / "login.collection.snapshot.2"
        path.write_bytes(store_vectors.flip(path.read_bytes(), 200))
        self.assert_named(path.name, "refused (checksum)")

    def test_only_the_password_finds_a_changed_older_file(self) -> None:
        prev = self.store / "login.collection.prev"
        self.kill()
        data = store_vectors.flip(prev.read_bytes(), 42)[:-32]
        prev.write_bytes(data + store_reader.checksum(data))
        self.cifra("verify", "--no-password")
        output = self.cifra("verify", text=PASSWORD + b"\n", status=6)
        self.assertIn("login.collection.prev: refused (mac)\n", output)

    def test_a_failed_history_stops_no_change(self) -> None:
        self.unlock()
        prev = self.store / "login.collection.prev"
        prev.unlink()
        # No file takes the place of a directory.
        prev.mkdir()
        self.change("one")
        report = self.report(status=6)
        self.assertRegex(report["history"], r"^failed \(cannot rename the new file: .+\)$")
        self.assertEqual((report["last write"], report["healed"]), ("ok", "no"))
        prev.rmdir()
        self.change("two")
        self.assertEqual(self.report()["history"], "ok")


class HistoryAloneTest(DurableTest):
    def prepare(self) -> None:
        for name in ("keys", "keys.copy", "login.collection"):
            (self.store / name).unlink()

    def test_older_files_alone_are_no_empty_keyring(self) -> None:
        self.assertEqual(self.client.get(ROOT, "Service", "Collections"), ("ao", [SESSION]))
        with self.refused(STORAGE):
            self.client.service("SearchItems", "a{ss}", SEARCH)

        self.assertEqual(self.report(status=6)["login.collection"], "stopped (no key file)")

    def test_a_refused_file_alone_is_no_empty_keyring(self) -> None:
        self.kill()
        for path in self.store.iterdir():
            path.unlink()

        (self.store / "login.collection.refused.1").write_bytes(b"synthetic")
        self.start()
        self.test_older_files_alone_are_no_empty_keyring()


class RecoverStoreTest(DurableTest):
    """The store has the generations 1 without an item, 2 with 13 items and 3 without item 1."""

    def prepare(self) -> None:
        self.start()
        self.unlock()
        self.before = self.contents()
        self.client.item(f"{LOGIN}/1", "Delete")
        self.kill()

    def contents(self) -> dict[str, bytes]:
        """The secret of each item."""
        session = self.client.open_session()
        items = self.client.get(LOGIN, "Collection", "Items")[1]

        return {path: self.client.read(session, path) for path in items}

    def recover(self, file: str, status: int = 0) -> str:
        return self.cifra("recover", file, text=PASSWORD + b"\n", status=status)

    def assert_served(self, contents: dict[str, bytes]) -> None:
        self.start()
        self.unlock()
        self.assertEqual(self.contents(), contents)
        self.assertEqual(self.report()["attention"], "0")


class RecoverTest(RecoverStoreTest):
    def parse(self, name: str) -> store_reader.Collection:
        """The file, as the second reader finds it in the place of the current one."""
        place = self.home / "parse"
        place.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(self.store / "keys", place / "keys")
        shutil.copyfile(self.store / name, place / "login.collection")

        return store_reader.read_store(place, PASSWORD).collections["login"]

    def test_a_broken_file_gives_way(self) -> None:
        self.kill()
        path = self.store / "login.collection"
        data = path.read_bytes()
        wrong_mac = store_vectors.flip(data, -65)[:-32]
        for number, broken in enumerate(
            (
                store_vectors.flip(data, -1),
                wrong_mac + store_reader.checksum(wrong_mac),
                b"no collection",
            ),
            1,
        ):
            path.write_bytes(broken)
            output = self.recover("login.collection.prev")
            refused = f"login.collection.refused.{number}"
            self.assertIn(f"the file before it: {refused}\n", output)
            self.assertEqual((self.store / refused).read_bytes(), broken)

        kept = {f"login.collection.refused.{number}": "kept by a recovery" for number in (1, 2, 3)}
        lines = self.cifra("verify", text=PASSWORD + b"\n").splitlines()
        self.assertEqual(lines[-3:], [f"{name}: {state}" for name, state in kept.items()])
        self.assert_served(self.before)
        self.assertLessEqual(kept.items(), self.report().items())

    def test_a_missing_file_comes_back(self) -> None:
        self.kill()
        (self.store / "login.collection").unlink()
        lines = self.cifra("recover", text=PASSWORD + b"\n", status=6).splitlines()
        self.assertEqual((lines[0], len(lines)), ("login.collection: missing", 4))
        output = self.recover("login.collection.prev")
        self.assertIn("warning: login.collection: its generation and its item IDs", output)
        self.assertTrue(
            output.endswith(
                "recovered login.collection.prev\nlogin.collection: ok (generation 3, 13 items)\n"
            )
        )
        self.assert_served(self.before)

    def test_a_whole_file_can_come_back_again(self) -> None:
        self.unlock()
        after = self.contents()
        self.kill()
        current = (self.store / "login.collection").read_bytes()
        prev = (self.store / "login.collection.prev").read_bytes()
        output = self.recover("login.collection.prev")
        self.assertIn("login.collection: ok (generation 4, 13 items)\n", output)
        self.assertIn("the file before it: login.collection.snapshot.3\n", output)
        self.assertEqual((self.store / "login.collection.snapshot.3").read_bytes(), current)
        self.assertEqual((self.store / "login.collection.prev").read_bytes(), prev)
        self.assert_served(self.before)
        self.kill()
        output = self.recover("login.collection.snapshot.3")
        self.assertIn("login.collection: ok (generation 5, 12 items)\n", output)
        self.assert_served(after)

    def test_no_item_id_comes_back(self) -> None:
        """A client can still have the path of an item that only the broken file had."""
        self.unlock()
        session = self.client.open_session()
        lost = self.client.create(session, "lost", {"name": "lost"}, b"synthetic")
        self.kill()
        path = self.store / "login.collection"
        path.write_bytes(store_vectors.flip(path.read_bytes(), -1))
        # The first recover moves the broken file away. The second one still finds its numbers.
        for file in ("login.collection.snapshot.2", "login.collection.snapshot.1"):
            self.recover(file)

        # The broken file has the generation 4.
        self.assertEqual(self.parse("login.collection").generation, 6)
        self.start()
        self.unlock()
        session = self.client.open_session()
        new = self.client.create(session, "new", {"name": "new"}, b"synthetic")
        self.assertGreater(int(new.rpartition("/")[2]), int(lost.rpartition("/")[2]))

    def test_a_header_without_room_does_not_count(self) -> None:
        self.kill()
        path = self.store / "login.collection"
        data = bytearray(path.read_bytes())
        data[34:42] = (2**64 - 2).to_bytes(8, "little")
        path.write_bytes(data)
        output = self.recover("login.collection.prev")
        self.assertIn("login.collection: ok (generation 3, 13 items)\n", output)
        self.assertIn("warning: login.collection: its generation and its item IDs", output)
        self.assert_served(self.before)

    def test_the_list(self) -> None:
        self.kill()
        before = self.snapshot()
        output = self.cifra("recover", text=PASSWORD + b"\n")
        lines = dict(line.split(": ", 1) for line in output.splitlines())
        history = {"prev": 2, "snapshot.1": 1, "snapshot.2": 2}
        self.assertEqual(
            list(lines),
            ["login.collection", *(f"login.collection.{name}" for name in history)],
        )
        for name, line in lines.items():
            found = self.parse(name)
            time = datetime.fromtimestamp(found.modified, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
            count = len(found.items)
            self.assertEqual(line, f"ok (generation {found.generation}, {count} items), {time}")

        for value in ("item 1", "größe", "number", "secret-", "text/plain"):
            self.assertNotIn(value, output)

        self.assertEqual(self.snapshot(), before)


class RecoverRefusalTest(RecoverStoreTest):
    def assert_refused(self, file: str, status: int, reason: str) -> None:
        """The command names the reason and changes no file."""
        before = self.snapshot()
        self.assertIn(reason, self.recover(file, status=status))
        self.assertEqual(self.snapshot(), before)

    def test_a_refused_file_does_not_come_back(self) -> None:
        self.kill()
        vectors = store_vectors.VECTORS
        prev = self.store / "login.collection.prev"
        whole = prev.read_bytes()
        changed = store_vectors.flip(whole, 42)[:-32]
        sealed = (vectors / "refused" / "sealed--part-of-another-item.collection").read_bytes()
        for name in KEY_FILES:
            shutil.copyfile(vectors / "keys", self.store / name)

        for data, reason in (
            (store_vectors.flip(whole, -1), "checksum"),
            (changed + store_reader.checksum(changed), "foreign"),
            (sealed, "sealed"),
        ):
            prev.write_bytes(data)
            self.assert_refused(prev.name, 6, f"{prev.name}: refused ({reason})")
            output = self.cifra("recover", text=PASSWORD + b"\n", status=6)
            self.assertIn(f"{prev.name}: refused ({reason})\n", output)

    def test_a_changed_mac_does_not_come_back(self) -> None:
        self.kill()
        prev = self.store / "login.collection.prev"
        data = store_vectors.flip(prev.read_bytes(), -65)[:-32]
        prev.write_bytes(data + store_reader.checksum(data))
        self.assert_refused(prev.name, 6, f"{prev.name}: refused (mac)")

    def test_a_directory_in_the_way_stays(self) -> None:
        self.kill()
        path = self.store / "login.collection"
        path.unlink()
        path.mkdir()
        output = self.recover("login.collection.prev", status=1)
        self.assertIn("login.collection: something else has this name", output)
        self.assertTrue(path.is_dir())
        history = [f"login.collection.{name}" for name in ("prev", "snapshot.1", "snapshot.2")]
        names = sorted(path.name for path in self.store.iterdir())
        self.assertEqual(names, [*KEY_FILES, "login.collection", *history])

    def test_other_names_do_not_come_back(self) -> None:
        self.kill()
        shutil.copyfile(
            self.store / "login.collection.prev", self.store / "login.collection.refused.1"
        )
        for name in (
            "login.collection",
            "login.collection.refused.1",
            "login.collection.snapshot.01",
            "../login.collection.prev",
            "keys",
        ):
            self.assert_refused(name, 1, "can come back")

        self.assert_refused("login.collection.snapshot.9", 6, "missing")

    def test_a_wrong_password(self) -> None:
        self.kill()
        before = self.snapshot()
        for arguments in ((), ("login.collection.prev",)):
            self.cifra("recover", *arguments, text=b"wrong\n", status=5)

        self.assertEqual(self.snapshot(), before)

    def test_a_file_of_a_later_version_stays(self) -> None:
        self.kill()
        path = self.store / "login.collection"
        data = bytearray(path.read_bytes())
        data[8] = 2
        path.write_bytes(data)
        self.assert_refused("login.collection.prev", 6, "login.collection: refused (version)")


class RecoverInUseTest(DurableTest):
    def test_a_running_daemon_keeps_the_store(self) -> None:
        before = self.snapshot()
        for arguments in ((), ("login.collection.prev",)):
            output = self.cifra("recover", *arguments, text=PASSWORD + b"\n", status=1)
            self.assertIn("in use", output)

        self.assertEqual(self.snapshot(), before)


class SoakIsolationTest(DaemonTest):
    """The kill loop never calls a bus that can belong to somebody else."""

    soak = Path(__file__).resolve().parents[2] / "scripts" / "soak.py"

    def setUp(self) -> None:
        self.start_bus()

    @contextmanager
    def watched(self, address: str) -> Iterator[list[str]]:
        """Collect each message on this bus but those of the monitor and of this test."""
        messages: list[str] = []
        monitor = subprocess.Popen(
            ["dbus-monitor", "--address", address, "--profile"],
            stdout=subprocess.PIPE,
            text=True,
        )
        assert monitor.stdout
        with monitor.stdout:
            # The first signals tell that the monitor lost its own name.
            while "NameLost" not in monitor.stdout.readline():
                pass

            yield messages
            # This call is the end of the block for the monitor.
            Client(address).close()
            subprocess.run(["dbus-send", f"--bus={address}", "/", "end.of.the.Block"], check=True)
            for line in monitor.stdout:
                if "end.of.the" in line:
                    break

                messages.append(line)

            monitor.terminate()

        monitor.wait()

    def run_soak(self, *options: str) -> subprocess.CompletedProcess[str]:
        """Run the driver for one round."""
        root = self.home / "root"
        root.mkdir()

        return run(
            sys.executable,
            "-B",
            str(self.soak),
            "run",
            "--root",
            str(root),
            "--seconds",
            "0.1",
            *options,
        )

    def assert_refused(self, address: str) -> None:
        """The driver ends with status 4 and sends the service no call."""
        with self.watched(address) as messages:
            result = self.run_soak("--bus", address)

        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual([line for line in messages if SERVICE in line], [])

    def test_the_bus_of_a_login_session(self) -> None:
        runtime = self.home / "run" / "user" / str(os.getuid())
        runtime.mkdir(mode=0o700, parents=True)
        os.environ["XDG_RUNTIME_DIR"] = str(runtime)
        self.assert_refused(self.launch_bus(runtime / "bus"))

    def test_a_bus_with_another_keyring(self) -> None:
        self.daemon = self.start_daemon()
        self.wait_for_name()
        self.assert_refused(os.environ["DBUS_SESSION_BUS_ADDRESS"])

    def test_no_child_gets_the_bus_of_the_environment(self) -> None:
        with self.watched(os.environ["DBUS_SESSION_BUS_ADDRESS"]) as messages:
            result = self.run_soak()

        self.assertEqual(result.returncode, 0, result.stderr)
        # The two clients of `watched` are the only ones.
        self.assertEqual(sum("\tHello" in line for line in messages), 2, messages)


if __name__ == "__main__":
    unittest.main()
