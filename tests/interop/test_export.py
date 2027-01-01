"""`cifra export --to-service`, with a real gnome-keyring as the target."""

import os
import subprocess
import threading
import time
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from durable import CIFRA, CIFRAD
from harness import ROOT, SERVICE, Client, Session
from jeepney import (
    DBusAddress,
    HeaderFields,
    Message,
    MessageType,
    new_error,
    new_method_call,
    new_method_return,
)
from jeepney.bus_messages import message_bus
from jeepney.io.blocking import open_dbus_connection
from keyring_file import OldItem, write
from old_keyring import (
    COMPATIBLE,
    GENERIC,
    LOW,
    PASSWORD,
    SCHEMA,
    Content,
    KeyringTest,
)

LOGIN = f"{ROOT}/collection/login"
GNOME = "org.gnome.keyring"


def item(place: int, modified: int = 1_700_000_001, **fields: Any) -> OldItem:
    """An item of the old file with an attribute of its own."""
    fields = {
        "label": b"marker %d" % place,
        "attributes": [(b"marker", b"%d" % place)],
        "secret": b"marker %d" % place,
    } | fields

    return OldItem(place, modified=modified, **fields)


class ExportTest(KeyringTest):
    """A test with an old file, the store that an import made of it, and changes in both."""

    def take_over(self, *items: OldItem) -> None:
        """Import these items."""
        self.file.write_bytes(write([*items], PASSWORD))
        self.cifra("import", str(self.file), *LOW)

    @contextmanager
    def changing_cifra(self) -> Iterator[tuple[Client, Session]]:
        """The daemon of Cifra, open on the store."""
        self.start_cifra()
        self.cifra("unlock")
        client = self.connect()

        yield client, client.open_session()

        client.close()
        self.daemon.terminate()
        self.daemon.wait(timeout=10)

    def export(self, status: int = 0, text: bytes = PASSWORD + b"\n") -> str:
        """Run the export, without the line that only tells how long it takes."""
        output = self.cifra("export", "--to-service", status=status, text=text)

        return "\n".join(
            line for line in output.splitlines() if not line.startswith("items to write: ")
        )

    def assert_counts(self, output: str, *counts: int) -> None:
        """The five counts of an export, in their order."""
        names = ("same", "updated", "added", "newer in the target", "only in the target")
        expected = [f"{name}: {count}" for name, count in zip(names, counts, strict=True)]
        self.assertEqual(output.splitlines()[:5], expected)

    def without_added(self, content: Content) -> tuple[str, dict[str, str], bytes]:
        """The label, the attributes without those of gnome-keyring, and the secret."""
        label, attributes, value, *_ = content
        attributes = {
            name: text for name, text in attributes.items() if not name.startswith(COMPATIBLE)
        }
        if attributes.get(SCHEMA) == GENERIC:
            del attributes[SCHEMA]

        return label, attributes, value

    def served(self, session: Session, collection: str) -> list[tuple[str, dict[str, str], bytes]]:
        """What gnome-keyring serves, in a fixed order."""
        return sorted(
            map(self.without_added, self.contents(session, collection).values()), key=repr
        )

    def stored(self) -> list[tuple[str, dict[str, str], bytes]]:
        """What the store has, in the same order."""
        return sorted(
            ((found.label, found.attributes, found.value) for found in self.imported()), key=repr
        )


class RoundTest(ExportTest):
    def test_each_change_after_an_import(self) -> None:
        """Change each kind of item in Cifra, and export."""
        port = [(b"port", 443), (b"marker", b"number")]
        self.take_over(
            item(1),
            item(2),
            item(3),
            item(4),
            item(5, attributes=port, kind=1),
            item(6, attributes=[(b"marker", b"twin")]),
            item(7, attributes=[(b"marker", b"twin")]),
            item(8, attributes=[(b"marker", b"more"), (b"with", b"marker")]),
        )
        server = {"server": "marker"}
        with self.changing_cifra() as (client, session):
            old = session.seal(b"marker old")
            first = client.create(session, "marker first", server | {"user": "1"}, b"marker a")
            client.create(session, "marker second", server | {"user": "2"}, b"marker b")
            client.item(f"{LOGIN}/2", "SetSecret", "(oayays)", session.seal(b"marker changed"))
            client.set(f"{LOGIN}/3", "Item", "Label", ("s", "marker renamed"))
            client.item(f"{LOGIN}/4", "Delete")
            client.item(f"{LOGIN}/7", "SetSecret", "(oayays)", session.seal(b"marker twin"))
            client.create(session, "marker less", {"marker": "more"}, b"marker less")
            client.create(session, "marker binary", {}, b"\x00marker\xff\x00")
            client.create(session, "marker large", {"size": "marker"}, bytes(1 << 20))
            time.sleep(1.1)
            # The first account is the newer one now, with the lower ID.
            client.item(first, "SetSecret", "(oayays)", old)

        with self.gnome_keyring() as (session, collection):
            self.assert_counts(self.export(), 5, 2, 5, 0, 1)
            changed = self.served(session, collection)
            deleted = ("marker 4", {"marker": "4"}, b"marker 4")
            self.assertIn(deleted, changed)
            self.assertEqual([found for found in changed if found != deleted], self.stored())

        # The file has it too, and a second export finds nothing to do.
        with self.gnome_keyring() as (session, collection):
            before = self.contents(session, collection)
            self.assertEqual(self.served(session, collection), changed)
            self.assert_counts(self.export(), 12, 0, 0, 0, 1)
            self.assertEqual(self.contents(session, collection), before)
            found, _ = self.client.service("SearchItems", "a{ss}", server)
            labels = [self.client.get(path, "Item", "Label")[1] for path in found]
            self.assertEqual(labels, ["marker first", "marker second"])

    def test_a_target_that_is_empty(self) -> None:
        self.take_over(item(1), item(2, attributes=[(SCHEMA.encode(), GENERIC.encode())]))
        self.file.unlink()
        # A daemon that holds the store does not stop an export.
        holder = self.hold_store()
        with self.gnome_keyring() as (session, collection):
            self.assert_counts(self.export(), 0, 0, 2, 0, 0)
            self.assertEqual(
                [(label, value) for label, _, value in self.served(session, collection)],
                [(label, value) for label, _, value in self.stored()],
            )

        self.assertIsNone(holder.poll())
        with self.gnome_keyring():
            self.assert_counts(self.export(), 2, 0, 0, 0, 0)

    def hold_store(self) -> subprocess.Popen[bytes]:
        """A daemon of Cifra on the store, with a bus of its own."""
        runtime = self.home / "another"
        runtime.mkdir(mode=0o700)
        environment = os.environ | {
            "XDG_RUNTIME_DIR": str(runtime),
            "DBUS_SESSION_BUS_ADDRESS": self.launch_bus(runtime / "bus-of-another"),
        }
        with (self.home / "holder.log").open("wb") as log:
            daemon = subprocess.Popen([CIFRAD], env=environment, stdout=log, stderr=log)

        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)
        end = time.monotonic() + 10
        while "in use" not in self.try_to_hold():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)

        return daemon

    def try_to_hold(self) -> str:
        """The answer of a command that needs the lock."""
        result = subprocess.run(
            [CIFRA, "recover"], input=b"\n", capture_output=True, check=False, timeout=10
        )

        return result.stderr.decode()

    def test_a_secret_that_is_newer_in_the_target(self) -> None:
        self.take_over(item(1), item(2), item(30))
        with self.changing_cifra() as (client, session):
            client.item(f"{LOGIN}/1", "SetSecret", "(oayays)", session.seal(b"marker cifra"))

        time.sleep(1.1)
        with self.gnome_keyring() as (session, collection):
            for place in (1, 30):
                secret = session.seal(b"marker target")
                self.client.item(f"{collection}/{place}", "SetSecret", "(oayays)", secret)

            before = self.contents(session, collection)
            output = self.export()
            self.assert_counts(output, 1, 0, 0, 2, 0)
            self.assertEqual(
                output.splitlines()[5:],
                [
                    "newer in the target: item 3 of Cifra, item 30 of the target",
                    "newer in the target: item 1 of Cifra, item 1 of the target",
                ],
            )
            self.assertEqual(self.contents(session, collection), before)

    def test_an_item_without_a_secret(self) -> None:
        self.take_over(item(1), item(2))
        # The rest of a `CreateItem` that stopped. It looks newer than the item of Cifra.
        rest = item(2, modified=1_800_000_000, secret=None, label=b"marker")
        self.file.write_bytes(write([item(1), rest], PASSWORD))
        with self.gnome_keyring() as (session, collection):
            self.assert_counts(self.export(), 1, 1, 0, 0, 0)
            self.assertEqual(self.served(session, collection), self.stored())


class RefusalTest(ExportTest):
    def setUp(self) -> None:
        super().setUp()
        self.take_over(item(1))
        with self.changing_cifra() as (client, session):
            client.create(session, "marker new", {"marker": "new"}, b"marker")

    def test_no_provider(self) -> None:
        self.assertIn("Start gnome-keyring", self.export(status=1))

    def test_cifra_as_the_provider(self) -> None:
        with self.changing_cifra():
            self.assertIn("another program than gnome-keyring", self.export(status=1))
            # As on a machine where gnome-keyring runs without the name.
            owner = self.connect()
            owner.connection.send_and_get_reply(message_bus.RequestName(GNOME), timeout=5)
            self.assertIn("another program than gnome-keyring", self.export(status=1))

    def test_another_default_keyring(self) -> None:
        other = self.keyrings / "other.keyring"
        other.write_bytes(write([item(9)], PASSWORD))
        (self.keyrings / "default").write_bytes(b"other")
        before = other.read_bytes(), self.file.read_bytes()
        with self.gnome_keyring() as (_, collection):
            self.assertNotEqual(collection, LOGIN)
            self.assertIn("Make `login` the default one", self.export(status=1))

        self.assertEqual((other.read_bytes(), self.file.read_bytes()), before)

    def test_a_locked_target(self) -> None:
        before = self.file.read_bytes()
        with self.gnome_keyring() as (_, collection):
            self.client.service("Lock", "ao", [collection])
            self.assertIn("is locked. Open it with its password", self.export(status=1))

        self.assertEqual(self.file.read_bytes(), before)

    def test_a_wrong_password(self) -> None:
        with self.gnome_keyring():
            self.export(status=5, text=b"another marker\n")

    def test_the_bus_of_a_login(self) -> None:
        os.environ["XDG_RUNTIME_DIR"] = str(self.home / "login")
        bus = self.home / "login" / "bus"
        bus.parent.mkdir(mode=0o700)
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = self.launch_bus(bus)
        self.assertIn("refused", self.export(status=4))


class Relay:
    """A program that owns both names of gnome-keyring, and passes each call to the real one."""

    def __init__(self, real: str) -> None:
        self.outer = open_dbus_connection()
        self.inner = open_dbus_connection(real)
        for name in (SERVICE, GNOME):
            self.outer.send_and_get_reply(message_bus.RequestName(name), timeout=5)

        # Gets each call, and can answer in place of the real one.
        self.before: Callable[[str], tuple[str, str] | None] = lambda member: None
        # Gets each call after the real one did it, and before the caller has the answer.
        self.after: Callable[[str], None] = lambda member: None
        self.is_over = False
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self) -> None:
        """Serve until the end of the test."""
        while not self.is_over:
            with suppress(TimeoutError):
                message = self.outer.receive(timeout=0.05)
                if message.header.message_type is not MessageType.method_call:
                    continue

                member = message.header.fields[HeaderFields.member]
                if error := self.before(member):
                    reply = new_error(message, error[0], "s", (error[1],))
                else:
                    reply = self.forward(message)

                self.after(member)
                self.outer.send(reply)

    def forward(self, call: Message) -> Message:
        """The answer of the real one, for the caller."""
        fields = call.header.fields
        interface = fields.get(HeaderFields.interface)
        address = DBusAddress(fields[HeaderFields.path], SERVICE, interface=interface)
        signature = fields.get(HeaderFields.signature, "")
        reply = self.inner.send_and_get_reply(
            new_method_call(address, fields[HeaderFields.member], signature, call.body),
            timeout=10,
        )
        found = reply.header.fields
        signature = found.get(HeaderFields.signature, "")
        if reply.header.message_type is MessageType.error:
            return new_error(call, found[HeaderFields.error_name], signature, reply.body)

        return new_method_return(call, signature, reply.body)

    def close(self) -> None:
        """Stop the thread, and give the names back."""
        self.is_over = True
        self.thread.join()
        self.outer.close()
        self.inner.close()


class StopTest(ExportTest):
    """gnome-keyring on a bus of its own, behind a program that can stop `cifra`."""

    def setUp(self) -> None:
        super().setUp()
        # No two items share an attribute, so no write waits for the next second.
        self.old = [item(place, attributes=self.attributes(place)) for place in range(1, 5)]
        self.take_over(*self.old)
        with self.changing_cifra() as (client, session):
            secret = session.seal(b"marker changed")
            client.item(f"{LOGIN}/2", "SetSecret", "(oayays)", secret)
            client.set(f"{LOGIN}/2", "Item", "Label", ("s", "marker changed"))
            client.set(f"{LOGIN}/3", "Item", "Label", ("s", "marker renamed"))
            new = {SCHEMA: "org.example.marker.new"}
            client.create(session, "marker new", new, b"marker new")

    @staticmethod
    def attributes(place: int) -> list[tuple[bytes, bytes]]:
        """Attributes that no other item has."""
        return [(SCHEMA.encode(), b"org.example.marker%d" % place)]

    @contextmanager
    def relay(self) -> Iterator[tuple[Relay, Session, str]]:
        """The old file in a new gnome-keyring, and the relay on the bus of `cifra`."""
        self.file.write_bytes(write(self.old, PASSWORD))
        outer = os.environ["DBUS_SESSION_BUS_ADDRESS"]
        directory = Path(os.environ["XDG_RUNTIME_DIR"])
        inner = self.launch_bus(directory / f"real-{time.monotonic_ns()}")
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = inner
        try:
            with self.gnome_keyring() as (session, collection):
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = outer
                relay = Relay(inner)
                try:
                    yield relay, session, collection
                finally:
                    relay.close()
        finally:
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = outer

    def test_a_stop_after_each_call(self) -> None:
        # The items change at different calls, and the last round stops nothing.
        states = set()
        was_stopped = True
        for last in range(1, 100):
            with self.subTest(last), self.relay() as (relay, session, collection):
                state, was_stopped = self.stop_after(relay, last, session, collection)
                states.add(state)
                self.export()
                # A stop between the secret and the label leaves the old label.
                served = self.served(session, collection)
                self.assertCountEqual(
                    [found[1:] for found in served], [found[1:] for found in self.stored()]
                )

            if not was_stopped:
                break

        self.assertFalse(was_stopped)
        # The start, and the state after each of the four writes.
        self.assertEqual(len(states), 5)

    def stop_after(
        self, relay: Relay, last: int, session: Session, collection: str
    ) -> tuple[str, bool]:
        """End `cifra` after this call. Returns what the target has, and whether it was there."""
        calls = 0
        process = subprocess.Popen(
            [CIFRA, "export", "--to-service"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)

        def count(member: str) -> None:
            nonlocal calls
            calls += 1
            if calls == last:
                process.kill()
                process.wait()

        # The first call can come before this line, so the password comes after it.
        relay.after = count
        assert process.stdin
        with suppress(BrokenPipeError), process.stdin:
            process.stdin.write(PASSWORD + b"\n")

        process.wait(timeout=30)
        relay.after = lambda member: None

        return repr(self.served(session, collection)), process.returncode != 0

    def test_an_error_text_of_the_target(self) -> None:
        with self.relay() as (relay, _, _):
            for member in ("OpenSession", "ReadAlias", "GetSecret", "SetSecret", "CreateItem"):
                with self.subTest(member):
                    relay.before = lambda called, member=member: (
                        ("org.example.Refused", "marker text") if called == member else None
                    )
                    output = self.export(status=1)
                    self.assertIn(f"{member} of gnome-keyring failed: org.example.Refused", output)

    def test_a_target_that_keeps_nothing(self) -> None:
        with self.relay() as (relay, _, _):
            real = relay.forward

            def forward(call: Message) -> Message:
                if call.header.fields[HeaderFields.member] == "SetSecret":
                    return new_method_return(call)

                return real(call)

            relay.forward = forward
            self.assertIn("does not have each item", self.export(status=1))


if __name__ == "__main__":
    unittest.main()
