"""One case for each member of the Secret Service API draft 0.2.

Each class names the chapter that it follows.
"""

import os
import secrets
import subprocess
import time
import unittest

from harness import (
    DEFAULT,
    DH,
    IS_LOCKED,
    LIMITS_EXCEEDED,
    LOGIN,
    NO_SESSION,
    NO_SUCH_OBJECT,
    NOT_SUPPORTED,
    PRIME,
    ROOT,
    SECRET,
    SERVICE,
    SESSION,
    DaemonTest,
    Session,
    only_cifra,
)
from jeepney import MatchRule
from jeepney.bus_messages import message_bus

PROPERTIES = "org.freedesktop.DBus.Properties"
INVALID_ARGS = "org.freedesktop.DBus.Error.InvalidArgs"
# The draft names no error for a session or a prompt that ended.
GONE = (
    NO_SESSION,
    NO_SUCH_OBJECT,
    "org.freedesktop.DBus.Error.UnknownObject",
    "org.freedesktop.DBus.Error.UnknownMethod",
)

# Why no other provider runs a case.
WAITS = "Another provider asks its own dialog here, so its answer depends on the time."


class ServiceTest(DaemonTest):
    """Chapter 13, `org.freedesktop.Secret.Service`."""

    def test_open_session(self) -> None:
        output, path = self.client.service("OpenSession", "sv", "plain", ("s", ""))

        self.assertEqual(output, ("s", ""))
        self.assertTrue(path.startswith(f"{ROOT}/session/"), path)

    def test_open_session_refuses_an_unknown_algorithm(self) -> None:
        with self.refused(NOT_SUPPORTED):
            self.client.service("OpenSession", "sv", "rot13", ("s", ""))

    def test_collections(self) -> None:
        signature, paths = self.client.get(ROOT, "Service", "Collections")

        self.assertEqual(signature, "ao")
        self.assertLessEqual({LOGIN, SESSION}, set(paths))

    def test_search_items(self) -> None:
        session = self.client.open_session()
        wanted = self.client.create(session, "a", {"app": "x", "user": "a"}, b"synthetic")
        other = self.client.create(session, "b", {"app": "x", "user": "B"}, b"synthetic")

        def search(attributes: dict[str, str]) -> tuple[set[str], set[str]]:
            unlocked, locked = self.client.service("SearchItems", "a{ss}", attributes)

            return set(unlocked), set(locked)

        self.assertEqual(search({"app": "x"}), ({wanted, other}, set()))
        self.assertEqual(search({"app": "x", "user": "a"}), ({wanted}, set()))
        self.assertEqual(search({"user": "b"}), (set(), set()), "a match is case-sensitive")

        self.client.service("Lock", "ao", [LOGIN])
        self.assertEqual(search({"app": "x"}), (set(), {wanted, other}))

    def test_get_secrets(self) -> None:
        session = self.client.open_session()
        first = self.client.create(session, "a", {"n": "1"}, b"synthetic-1")
        second = self.client.create(session, "b", {"n": "2"}, b"synthetic-2")

        (found,) = self.client.service("GetSecrets", "aoo", [first, second], session.path)

        opened = {path: session.open(secret) for path, secret in found.items()}
        self.assertEqual(opened, {first: b"synthetic-1", second: b"synthetic-2"})
        self.assertEqual({secret[3] for secret in found.values()}, {"text/plain"})

    def test_get_secrets_leaves_a_locked_item_out(self) -> None:
        session = self.client.open_session()
        locked = self.client.create(session, "a", {"n": "1"}, b"synthetic-1")
        open_item = self.client.create(session, "b", {"n": "2"}, b"synthetic-2", collection=SESSION)
        self.client.service("Lock", "ao", [LOGIN])

        (found,) = self.client.service("GetSecrets", "aoo", [locked, open_item], session.path)

        self.assertEqual(list(found), [open_item])

    def test_unlock_of_an_open_collection_needs_no_prompt(self) -> None:
        self.assertEqual(self.client.service("Unlock", "ao", [LOGIN]), ([LOGIN], "/"))

    def test_lock(self) -> None:
        session = self.client.open_session()
        item = self.client.create(session, "a", {"n": "1"}, b"synthetic")

        self.assertEqual(self.client.service("Lock", "ao", [LOGIN]), ([LOGIN], "/"))

        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))
        self.assertEqual(self.client.get(item, "Item", "Locked"), ("b", True))

    def test_the_session_collection_stays_open(self) -> None:
        session = self.client.open_session()
        item = self.client.create(session, "a", {"n": "1"}, b"synthetic", collection=SESSION)

        self.assertEqual(self.client.service("Lock", "ao", [SESSION, item]), ([], "/"))

        self.assertEqual(self.client.read(session, item), b"synthetic")

    def test_read_alias(self) -> None:
        self.assertEqual(self.client.service("ReadAlias", "s", "default"), (LOGIN,))
        self.assertEqual(self.client.service("ReadAlias", "s", "nobody"), ("/",))

    @only_cifra(WAITS)
    def test_create_collection_returns_the_one_with_the_alias(self) -> None:
        answer = self.client.service("CreateCollection", "a{sv}s", {}, "default")

        self.assertEqual(answer, (LOGIN, "/"))

    @only_cifra(WAITS)
    def test_create_collection_sets_the_label_of_the_one_with_the_alias(self) -> None:
        label = {f"{SECRET}.Collection.Label": ("s", "renamed")}

        self.client.service("CreateCollection", "a{sv}s", label, "default")

        self.assertEqual(self.client.get(LOGIN, "Collection", "Label"), ("s", "renamed"))

    @only_cifra(
        "Fault of Cifra: the draft has new collections, and Cifra refuses them. Backlog: new "
        f"collections with one lock for all. {WAITS}"
    )
    def test_a_new_collection_is_refused(self) -> None:
        label = {f"{SECRET}.Collection.Label": ("s", "new")}
        with self.refused(NOT_SUPPORTED):
            self.client.service("CreateCollection", "a{sv}s", label, "")

    def test_set_alias_is_refused(self) -> None:
        with self.refused(NOT_SUPPORTED):
            self.client.service("SetAlias", "so", "default", SESSION)

    def test_the_end_of_a_collection_is_refused(self) -> None:
        with self.refused(NOT_SUPPORTED):
            self.client.collection(LOGIN, "Delete")


class CollectionTest(DaemonTest):
    """Chapter 13, `org.freedesktop.Secret.Collection`."""

    def test_properties(self) -> None:
        before = int(time.time())
        session = self.client.open_session()
        item = self.client.create(session, "a", {"n": "1"}, b"synthetic")

        for path in (LOGIN, DEFAULT):
            (found,) = self.client.call(path, PROPERTIES, "GetAll", "s", f"{SECRET}.Collection")

            self.assertEqual(found["Items"], ("ao", [item]))
            self.assertEqual(found["Label"][0], "s")
            self.assertEqual(found["Locked"], ("b", False))
            self.assertEqual(found["Created"][0], "t")
            self.assertEqual(found["Modified"][0], "t")
            self.assertGreaterEqual(found["Modified"][1], before)

    def test_label_is_writable(self) -> None:
        with self.client.signals("Service", "CollectionChanged") as changed:
            self.client.set(LOGIN, "Collection", "Label", ("s", "renamed"))

            self.assertEqual(self.client.next_signal(changed), (ROOT, (LOGIN,)))

        self.assertEqual(self.client.get(LOGIN, "Collection", "Label"), ("s", "renamed"))

    def test_search_items(self) -> None:
        session = self.client.open_session()
        here = self.client.create(session, "a", {"app": "x"}, b"synthetic")
        self.client.create(session, "b", {"app": "x"}, b"synthetic", collection=SESSION)

        self.assertEqual(
            self.client.collection(LOGIN, "SearchItems", "a{ss}", {"app": "x"}), ([here],)
        )

    def test_create_item_through_the_alias(self) -> None:
        session = self.client.open_session()
        item = self.client.create(session, "a", {"n": "1"}, b"synthetic", collection=DEFAULT)

        self.assertTrue(item.startswith(f"{LOGIN}/"), item)
        self.assertEqual(self.client.read(session, item), b"synthetic")

    def test_replace_takes_the_item_with_the_same_attributes(self) -> None:
        session = self.client.open_session()
        attributes = {"app": "x", "user": "a"}
        old = self.client.create(session, "old", attributes, b"synthetic-old")

        new = self.client.create(session, "new", attributes, b"synthetic-new", replace=True)

        self.assertEqual(new, old)
        self.assertEqual(self.client.read(session, new), b"synthetic-new")
        self.assertEqual(self.client.get(new, "Item", "Label"), ("s", "new"))
        second = self.client.create(session, "more", attributes, b"synthetic-more")
        self.assertNotEqual(second, new, "without `replace`, the call makes a new item")

    def test_the_newest_item_comes_first(self) -> None:
        session = self.client.open_session()
        attributes = {"app": "x", "user": "a"}

        def search() -> list[list[str]]:
            return [
                self.client.service("SearchItems", "a{ss}", {"app": "x"})[0],
                self.client.collection(LOGIN, "SearchItems", "a{ss}", {"app": "x"})[0],
            ]

        first = self.client.create(session, "first", attributes, b"synthetic")
        # A time has whole seconds.
        time.sleep(1.1)
        second = self.client.create(session, "second", attributes, b"synthetic")
        self.assertEqual(search(), [[second, first]] * 2)

        time.sleep(1.1)
        self.client.item(first, "SetSecret", "(oayays)", session.seal(b"synthetic-new"))
        self.assertEqual(search(), [[first, second]] * 2)

        time.sleep(1.1)
        self.client.item(second, "SetSecret", "(oayays)", session.seal(b"synthetic-new"))
        replaced = self.client.create(session, "new", attributes, b"synthetic", replace=True)
        self.assertEqual(replaced, second)

    def test_replace_keeps_an_item_with_more_attributes(self) -> None:
        session = self.client.open_session()
        kept = self.client.create(session, "a", {"app": "x", "user": "a"}, b"synthetic-kept")

        new = self.client.create(session, "b", {"app": "x"}, b"synthetic-new", replace=True)

        self.assertNotEqual(new, kept)
        self.assertEqual(self.client.read(session, kept), b"synthetic-kept")

    def test_a_locked_collection_refuses_a_change(self) -> None:
        session = self.client.open_session()
        self.client.service("Lock", "ao", [LOGIN])

        with self.refused(IS_LOCKED):
            self.client.create(session, "a", {"n": "1"}, b"synthetic")

        with self.refused(IS_LOCKED):
            self.client.set(LOGIN, "Collection", "Label", ("s", "renamed"))

    def test_signals(self) -> None:
        session = self.client.open_session()
        with self.client.signals("Collection", "ItemCreated") as created:
            item = self.client.create(session, "a", {"n": "1"}, b"synthetic")
            self.assertEqual(self.client.next_signal(created), (LOGIN, (item,)))

        with self.client.signals("Collection", "ItemChanged") as changed:
            self.client.set(item, "Item", "Label", ("s", "renamed"))
            self.assertEqual(self.client.next_signal(changed), (LOGIN, (item,)))

        with self.client.signals("Collection", "ItemDeleted") as deleted:
            self.client.item(item, "Delete")
            self.assertEqual(self.client.next_signal(deleted), (LOGIN, (item,)))


@only_cifra("The draft names no limits. These are the ones of our store.")
class LimitsTest(DaemonTest):
    """The limits of the store, which hold for a collection in memory too."""

    def test_an_item_above_a_limit_is_refused(self) -> None:
        for collection in (LOGIN, SESSION):
            with self.subTest(collection):
                self.assert_limits(collection)

        with self.refused(LIMITS_EXCEEDED):
            self.client.set(LOGIN, "Collection", "Label", ("s", "l" * 1025))

    def test_the_memory_has_an_end(self) -> None:
        session = self.client.open_session()
        largest = bytes(1 << 20)
        for collection in (LOGIN, SESSION):
            with self.subTest(collection):
                # The labels take a part of the 64 MiB, so secret 64 has no place.
                items = [
                    self.client.create(session, "label", {}, largest, collection=collection)
                    for _ in range(63)
                ]

                with self.refused(LIMITS_EXCEEDED):
                    self.client.create(session, "label", {}, largest, collection=collection)

                self.client.item(items[0], "Delete")
                self.client.create(session, "label", {}, largest, collection=collection)


class ItemTest(DaemonTest):
    """Chapter 13, `org.freedesktop.Secret.Item`."""

    def setUp(self) -> None:
        super().setUp()
        self.session = self.client.open_session()
        self.item = self.client.create(self.session, "label", {"app": "x"}, b"synthetic")

    def test_properties(self) -> None:
        (found,) = self.client.call(self.item, PROPERTIES, "GetAll", "s", f"{SECRET}.Item")

        self.assertEqual(found["Locked"], ("b", False))
        self.assertEqual(found["Label"], ("s", "label"))
        self.assertEqual(found["Attributes"], ("a{ss}", {"app": "x"}))
        for name in ("Created", "Modified"):
            self.assertEqual(found[name][0], "t")
            self.assertAlmostEqual(found[name][1], time.time(), delta=60)

    def test_label_and_attributes_are_writable(self) -> None:
        self.client.set(self.item, "Item", "Label", ("s", "renamed"))
        self.client.set(self.item, "Item", "Attributes", ("a{ss}", {"app": "y"}))

        self.assertEqual(self.client.get(self.item, "Item", "Label"), ("s", "renamed"))
        found = self.client.service("SearchItems", "a{ss}", {"app": "y"})
        self.assertEqual(found, ([self.item], []))
        self.assertEqual(self.client.service("SearchItems", "a{ss}", {"app": "x"}), ([], []))

    def test_set_secret(self) -> None:
        secret = self.session.seal(b"synthetic-\x00\xff", "application/octet-stream")
        self.client.item(self.item, "SetSecret", "(oayays)", secret)

        (found,) = self.client.item(self.item, "GetSecret", "o", self.session.path)

        self.assertEqual(self.session.open(found), b"synthetic-\x00\xff")
        self.assertEqual(found[3], "application/octet-stream")

    def test_delete_removes_only_the_item(self) -> None:
        more = self.client.create(self.session, "more", {"app": "x", "user": "a"}, b"synthetic-2")

        self.assertEqual(self.client.item(self.item, "Delete"), ("/",))

        self.assertEqual(self.client.get(LOGIN, "Collection", "Items"), ("ao", [more]))
        self.assertEqual(self.client.read(self.session, more), b"synthetic-2")
        with self.refused(NO_SUCH_OBJECT):
            self.client.item(self.item, "GetSecret", "o", self.session.path)

        with self.refused(NO_SUCH_OBJECT):
            self.client.call(self.item, PROPERTIES, "GetAll", "s", f"{SECRET}.Item")

    def test_a_locked_item_refuses_each_access(self) -> None:
        self.client.service("Lock", "ao", [LOGIN])

        with self.refused(IS_LOCKED):
            self.client.item(self.item, "GetSecret", "o", self.session.path)

        with self.refused(IS_LOCKED):
            self.client.item(self.item, "SetSecret", "(oayays)", self.session.seal(b"x"))

        with self.refused(IS_LOCKED):
            self.client.item(self.item, "Delete")

        with self.refused(IS_LOCKED):
            self.client.set(self.item, "Item", "Label", ("s", "renamed"))


class SessionTest(DaemonTest):
    """Chapters 6 and 7: sessions and the transfer of secrets."""

    def test_close(self) -> None:
        session = self.client.open_session()
        item = self.client.create(session, "a", {"n": "1"}, b"synthetic")

        self.client.call(session.path, f"{SECRET}.Session", "Close")

        with self.refused(NO_SESSION):
            self.client.item(item, "GetSecret", "o", session.path)

    def test_an_item_outlives_its_client(self) -> None:
        first = self.connect()
        item = first.create(first.open_session(), "a", {"n": "1"}, b"synthetic", collection=SESSION)
        gone = message_bus.NameHasOwner(first.connection.unique_name)
        first.close()
        # The daemon hears of the end of a client before the bus gives this answer.
        while self.client.connection.send_and_get_reply(gone, timeout=5).body[0]:
            pass

        self.assertEqual(self.client.read(self.client.open_session(), item), b"synthetic")

    @only_cifra("The draft names no limit of the sessions.")
    def test_a_client_has_a_limit_of_sessions(self) -> None:
        # A script with `secretstorage` opens one session for each item that it reads.
        sessions = [self.client.open_session() for _ in range(4096)]

        with self.refused(LIMITS_EXCEEDED):
            self.client.open_session()

        self.connect().open_session()
        self.client.call(sessions[0].path, f"{SECRET}.Session", "Close")
        self.client.open_session()

    def test_dh_round_trip(self) -> None:
        session, _shared = self.client.open_dh_session()
        for value in (b"", b"synthetic", b"synthetic-16-byte", secrets.token_bytes(5000)):
            item = self.client.create(session, "a", {"n": "1"}, value)
            self.assertEqual(self.client.read(session, item), value)

        plain = self.client.open_session()
        self.assertEqual(self.client.read(plain, item), value)

    def test_dh_edges(self) -> None:
        for name, public in (
            ("the key 0", 0),
            ("the key 1", 1),
            ("the key p-1", PRIME - 1),
            ("the key p", PRIME),
            ("the key p+1", PRIME + 1),
        ):
            with self.subTest(name), self.refused(INVALID_ARGS):
                key = public.to_bytes(129, "big").lstrip(b"\x00")
                self.client.service("OpenSession", "sv", DH, ("ay", key))

        for _ in range(4096):
            session, shared = self.client.open_dh_session()
            if shared < 1 << 1016:
                break
        else:
            self.fail("no shared secret had a leading zero byte")

        item = self.client.create(session, "a", {"n": "1"}, b"synthetic")
        self.assertEqual(self.client.read(session, item), b"synthetic")


@only_cifra(WAITS)
class PromptTest(DaemonTest):
    """Chapter 9: a prompt waits for an unlock, which this keyring has not. `Dismiss` ends it."""

    def setUp(self) -> None:
        super().setUp()
        self.client.service("Lock", "ao", [LOGIN])

    def unlock(self) -> str:
        unlocked, prompt = self.client.service("Unlock", "ao", [LOGIN])
        self.assertEqual(unlocked, [])
        self.assertTrue(prompt.startswith(f"{ROOT}/prompt/"), prompt)

        return prompt

    def test_dismiss(self) -> None:
        for is_asked in (False, True):
            with self.subTest(is_asked), self.client.signals("Prompt", "Completed") as completed:
                prompt = self.unlock()
                if is_asked:
                    # A second call changes nothing.
                    for _ in range(2):
                        self.client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")

                self.client.call(prompt, f"{SECRET}.Prompt", "Dismiss")

                path, (dismissed, result) = self.client.next_signal(completed)

                self.assertEqual((path, dismissed, result), (prompt, True, ("ao", [])))
                for member, signature, body in (("Prompt", "s", ("",)), ("Dismiss", "", ())):
                    with self.refused(*GONE):
                        self.client.call(prompt, f"{SECRET}.Prompt", member, signature, *body)

                self.assertEqual(list(completed), [])

        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", True))

    def test_a_prompt_belongs_to_its_client(self) -> None:
        prompt = self.unlock()

        with self.refused(*GONE, "org.freedesktop.DBus.Error.AccessDenied"):
            self.connect().call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")


class HostileInputTest(DaemonTest):
    """A call with a fault gets an error, and the daemon goes on."""

    def test_hostile_input(self) -> None:
        stored = b"synthetic-stored-value"
        session = self.client.open_session()
        sealed, _shared = self.client.open_dh_session()
        item = self.client.create(session, "a", {"n": "1"}, stored)
        foreign = self.connect().open_session()
        path, iv, value, kind = sealed.seal(stored)
        # Without the block of its padding, this value ends with a zero. That is no padding for any key.
        _path, zero_iv, zeros, _kind = sealed.seal(bytes(16))

        def set_secret(secret: tuple[object, ...]) -> None:
            self.client.item(item, "SetSecret", "(oayays)", secret)

        with self.subTest("a wrong signature"), self.refused():
            self.client.service("SearchItems", "s", stored.decode())

        with self.subTest("an unknown item"), self.refused(NO_SUCH_OBJECT):
            self.client.item(f"{LOGIN}/nobody", "GetSecret", "o", session.path)

        with self.subTest("an unknown collection"), self.refused(NO_SUCH_OBJECT):
            self.client.collection(f"{ROOT}/collection/nobody", "SearchItems", "a{ss}", {})

        with self.subTest("a session of another client"), self.refused(NO_SESSION):
            set_secret(foreign.seal(stored))

        with self.subTest("an unknown session"), self.refused(NO_SESSION):
            set_secret(Session(f"{ROOT}/session/nobody").seal(stored))

        for name, secret in (
            ("a short IV", (path, iv[:15], value, kind)),
            ("no IV", (path, b"", value, kind)),
            ("a cut block", (path, iv, value[:-1], kind)),
            ("no block", (path, iv, b"", kind)),
            ("a padding fault", (path, zero_iv, zeros[:16], kind)),
            ("a parameter in a plain session", (session.path, iv, stored, kind)),
        ):
            with self.subTest(name), self.refused(INVALID_ARGS):
                set_secret(secret)

        self.assertEqual(self.client.read(session, item), stored)
        self.assert_alive()
        self.assertNotIn(stored, self.log.read_bytes())


@only_cifra("The draft names no exit status.")
class NameTakenTest(DaemonTest):
    """The daemon leaves a bus alone that has another provider."""

    def setUp(self) -> None:
        self.start_bus()

    def test_name_taken(self) -> None:
        owner = self.connect().connection
        owner.send_and_get_reply(message_bus.RequestName(SERVICE), timeout=5)

        result = self.run_daemon()

        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
        self.assertIn(owner.unique_name, result.stderr)

    def test_the_status_without_a_reader_of_the_errors(self) -> None:
        owner = self.connect().connection
        owner.send_and_get_reply(message_bus.RequestName(SERVICE), timeout=5)
        reader, errors = os.pipe()
        os.close(reader)
        self.addCleanup(os.close, errors)

        result = subprocess.run(self.command, stderr=errors, check=False, timeout=10)

        self.assertEqual(result.returncode, 3)


@only_cifra("The guard of ADR 0008 is ours.")
class LoginBusTest(DaemonTest):
    """Until the gates of ADR 0008 pass, the default build refuses a login session."""

    runtime = f"run/user/{os.getuid()}"
    socket = "bus"

    def setUp(self) -> None:
        self.start_bus()

    def test_login_bus_refused(self) -> None:
        address = os.environ["DBUS_SESSION_BUS_ADDRESS"]
        watcher = self.connect().connection
        rule = MatchRule(type="signal", sender=message_bus.bus_name, member="NameOwnerChanged")
        rule.add_arg_condition(0, SERVICE)
        watcher.send_and_get_reply(message_bus.AddMatch(rule), timeout=5)
        link = self.home / "link"
        link.symlink_to(address.removeprefix("unix:path=").partition(",")[0])
        # The names of the bus, and addresses that name no socket file to compare.
        for name in (
            address,
            f"unix:path={link}",
            f"{address};{address}",
            "unix:abstract=/tmp/nobody",
            None,
        ):
            del os.environ["DBUS_SESSION_BUS_ADDRESS"]
            if name is not None:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = name

            with self.subTest(name), watcher.filter(rule) as requests:
                result = self.run_daemon()

                self.assertEqual(result.returncode, 4, result.stderr)
                self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                # The bus sends its signals and answers in order, so this ends the wait.
                watcher.send_and_get_reply(message_bus.GetId(), timeout=5)
                self.assertEqual(list(requests), [], "the daemon requested the name")

            os.environ["DBUS_SESSION_BUS_ADDRESS"] = address


if __name__ == "__main__":
    unittest.main()
