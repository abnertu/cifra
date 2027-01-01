"""The second reader opens the example store, and the store that `cifra` writes.

The expected hashes, the reasons and the list of the files come from docs/format.md,
so a change of only the document or only the files fails here.

`TEST_CIFRA` holds the path of `cifra`, and `TEST_SYNTHETIC` that of the
example program that adds the synthetic items. Each command gets a data directory
of its own, so no call reaches the store of a user.
"""

import fcntl
import os
import pty
import re
import resource
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path

import store_reader
import store_vectors
from store_reader import (
    Item,
    MissingKeyFile,
    OtherKeyFile,
    Refused,
    Store,
    UnsafeDirectory,
    read_key_file,
    read_store,
)
from swap import WARNING, without_warning

VECTORS = store_vectors.VECTORS
REFUSED = VECTORS / "refused"
CIFRA = os.environ["TEST_CIFRA"]
SYNTHETIC = os.environ["TEST_SYNTHETIC"]
FORMAT = Path(__file__).resolve().parents[2] / "docs" / "format.md"
PASSWORD = b"synthetic"


def section(title: str) -> str:
    """The text of the document between a heading and the next one."""
    _, found, rest = FORMAT.read_text().partition(f"# {title}\n")
    if not found:
        raise AssertionError(f"docs/format.md has no section {title!r}")

    return re.split(r"^#+ ", rest, maxsplit=1, flags=re.MULTILINE)[0]


def first_column(title: str) -> list[str]:
    """The code spans that start the rows of the table in a section."""
    return re.findall(r"^\| `([^`]+)` \|", section(title), re.MULTILINE)


class StoreTest(unittest.TestCase):
    """A temporary store with mode 0700."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Path(directory.name)

    def put(self, name: str, source: str) -> None:
        """Copy a committed file into the store."""
        (self.store / name).write_bytes((VECTORS / source).read_bytes())

    def read(self, password: bytes = PASSWORD) -> Store:
        return read_store(self.store, password)

    def assert_refused(self, reason: str, file: str, password: bytes = PASSWORD) -> None:
        with self.assertRaises(Refused) as caught:
            self.read(password)

        self.assertEqual((caught.exception.reason, caught.exception.file), (reason, file))


class ExampleTest(StoreTest):
    def setUp(self) -> None:
        super().setUp()
        self.put("keys", "keys")
        self.put("login.collection", "login.collection")

    def test_the_files_have_the_hashes_of_the_document(self) -> None:
        for title, name in (
            ("Example key file", "keys"),
            ("Example collection file", "login.collection"),
            ("Example with two slots", "two-slots/keys"),
            ("Example with bad passwords", "bad-passwords/keys"),
        ):
            with self.subTest(name):
                digest = sha256((VECTORS / name).read_bytes()).hexdigest()
                self.assertIn(f"SHA-256: `{digest}`", section(title))

    def test_the_store_has_each_field(self) -> None:
        store = self.read()
        keys = store.key_file
        self.assertEqual((store.used, store.other), ("keys", OtherKeyFile("missing")))
        self.assertEqual((keys.store_id, keys.generation), (bytes(range(0xA0, 0xB0)), 3))
        (slot,) = keys.slots
        self.assertEqual((slot.passes, slot.memory), (3, 64))
        self.assertEqual(slot.salt, bytes(range(0x10, 0x20)))
        self.assertEqual(slot.nonce, bytes(range(0x20, 0x38)))

        self.assertEqual(list(store.collections), ["login"])
        login = store.collections["login"]
        self.assertEqual(login.store_id, keys.store_id)
        self.assertEqual((login.file_id, login.generation), (0x0102030405060708, 7))
        self.assertEqual((login.created, login.modified), (1767225600, 1767225605))
        self.assertEqual((login.index_salt, login.next_id), (bytes(range(0x60, 0x70)), 6))
        self.assertEqual((login.name, login.label), ("login", "Login"))

    def test_the_items_have_each_field(self) -> None:
        items = self.read().collections["login"].items
        application = bytes.fromhex(
            "7a0f9a7f0aa3d7a43db3f966a19ffa154d061b7fadfe41c0a988bb7335f2a9bd"
        )
        for item, count in zip(items, (2, 0, 2), strict=True):
            self.assertEqual(len(item.hashes), count)
            self.assertEqual(application in item.hashes, count > 0)

        self.assertEqual(
            items,
            (
                Item(
                    id=1,
                    created=1767225600,
                    modified=1767225601,
                    hashes=items[0].hashes,
                    label="synthetic one",
                    attributes={"application": "cifra", "number": "one"},
                    content_type="text/plain",
                    value=b"synthetic-secret-1",
                ),
                Item(
                    id=2,
                    created=1767225602,
                    modified=1767225603,
                    hashes=(),
                    label="synthetisch zwei \u00fc",
                    attributes={},
                    content_type="",
                    value=b"",
                ),
                Item(
                    id=5,
                    created=1767225604,
                    modified=1767225605,
                    hashes=items[2].hashes,
                    label="",
                    attributes={
                        "application": "cifra",
                        "xdg:schema": "org.example.Synthetic",
                    },
                    content_type="application/octet-stream",
                    value=bytes(range(100)),
                ),
            ),
        )

    def test_each_password_of_two_slots_opens_the_items(self) -> None:
        expected = self.read().collections
        self.put("keys", "two-slots/keys")
        for password in (b"synthetic-old", PASSWORD):
            with self.subTest(password):
                self.assertEqual(self.read(password).collections, expected)

        self.assert_refused("password", "keys", b"synthetic-other")

    def test_a_password_outside_its_limits_is_refused(self) -> None:
        # Each password has a slot, so only the rule for the length can refuse it.
        self.put("keys", "bad-passwords/keys")
        self.read()
        self.assert_refused("password", "keys", b"")
        self.assert_refused("password", "keys", b"n" * 1025)


class KeyFileChoiceTest(StoreTest):
    def setUp(self) -> None:
        super().setUp()
        self.put("login.collection", "login.collection")

    def assert_uses(self, used: str, other: OtherKeyFile) -> None:
        store = self.read()
        self.assertEqual((store.used, store.other), (used, other))
        self.assertEqual(len(store.collections["login"].items), 3)

    def test_an_old_copy_never_replaces_a_whole_file(self) -> None:
        self.put("keys", "keys")
        self.put("keys.copy", "two-slots/keys")
        self.assert_uses("keys", OtherKeyFile("differs"))
        # This password opens only the copy, which even has the higher generation.
        self.assert_refused("password", "keys", b"synthetic-old")

    def test_a_cut_file_beside_a_good_copy(self) -> None:
        self.put("keys", "refused/length--cut.keys")
        self.put("keys.copy", "keys")
        self.assert_uses("keys.copy", OtherKeyFile("refused", "length"))

    def test_a_newer_file_beside_a_good_copy(self) -> None:
        self.put("keys", "refused/version--2.keys")
        self.put("keys.copy", "keys")
        self.assert_refused("version", "keys")

    def test_a_newer_copy_beside_a_good_file(self) -> None:
        self.put("keys", "keys")
        self.put("keys.copy", "refused/version--2.keys")
        self.assert_uses("keys", OtherKeyFile("refused", "version"))

    def test_two_bad_files_give_the_fault_of_the_first(self) -> None:
        self.put("keys.copy", "refused/length--cut.keys")
        with self.assertRaises(MissingKeyFile):
            self.read()

        self.put("keys", "refused/checksum--one-bit.keys")
        self.assert_refused("checksum", "keys")

    def test_a_copy_opens_alone(self) -> None:
        self.put("keys.copy", "two-slots/keys")
        key_file, _ = read_key_file(self.store / "keys.copy", PASSWORD)
        self.assertEqual((key_file.generation, len(key_file.slots)), (4, 2))


class RefusedTest(StoreTest):
    def test_each_file_gives_the_reason_in_its_name(self) -> None:
        files = sorted(REFUSED.iterdir())
        names = [file.name for file in files]
        self.assertEqual(names, sorted(first_column("Refused files")))
        # The bytes of a file cannot make it unreadable. `CopyTest` changes the mode.
        reasons = {name.partition("--")[0] for name in names} | {"unreadable"}
        self.assertEqual(reasons, set(first_column("Refusals")))
        for file in files:
            target = "keys" if file.suffix == ".keys" else "login.collection"
            with self.subTest(file.name):
                self.put("keys", "keys")
                self.put("login.collection", "login.collection")
                self.put(target, f"refused/{file.name}")
                self.assert_refused(file.name.partition("--")[0], target)

    def test_a_value_over_the_limit(self) -> None:
        self.put("keys", "keys")
        (self.store / "login.collection").write_bytes(store_vectors.large_value())
        self.assert_refused("sealed", "login.collection")

    def test_a_file_that_is_not_regular(self) -> None:
        self.put("keys", "keys")
        path = self.store / "login.collection"
        path.symlink_to(VECTORS / "login.collection")
        self.assert_refused("length", "login.collection")
        path.unlink()
        # Without the check, the open waits for a writer.
        os.mkfifo(path)
        self.assert_refused("length", "login.collection")

    def test_a_file_over_its_cap(self) -> None:
        head = (VECTORS / "keys").read_bytes()[:10]
        (self.store / "keys").write_bytes(head.ljust(24_580, b"\xff"))
        self.assert_refused("length", "keys")
        self.put("keys", "keys")
        path = self.store / "login.collection"
        path.write_bytes((VECTORS / "login.collection").read_bytes()[:10])
        os.truncate(path, 64 * 1024 * 1024 + 1)
        self.assert_refused("length", "login.collection")

    def test_a_directory_that_others_can_enter(self) -> None:
        self.put("keys", "keys")
        self.store.chmod(0o710)
        with self.assertRaises(UnsafeDirectory):
            self.read()


class VectorsTest(unittest.TestCase):
    def run_builder(self, option: str) -> str:
        result = subprocess.run(
            [sys.executable, "-B", store_vectors.__file__, option],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        return result.stdout

    def test_the_builder_gives_the_committed_files_and_the_block(self) -> None:
        self.run_builder("--check")
        self.assertIn(f"```text\n{self.run_builder('--dump')}```\n", section("Example key file"))


class CommandTest(unittest.TestCase):
    """A data directory without a store, and `cifra` with that directory."""

    # The lowest cost that the store accepts keeps the tests fast.
    LOW = ("--kdf-memory", "64")

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.store = self.home / "cifra"
        self.environment = {"HOME": directory.name, "XDG_DATA_HOME": directory.name}

    def run_program(
        self,
        *command: str,
        text: bytes = b"",
        status: int = 0,
        limit: Callable[[], None] | None = None,
    ) -> str:
        """Run a program with the store, and return its output and its errors.

        The warning about swap is left out, because it depends on the system.
        """

        return without_warning(self.run_as_it_is(*command, text=text, status=status, limit=limit))

    def run_as_it_is(
        self,
        *command: str,
        text: bytes = b"",
        status: int = 0,
        limit: Callable[[], None] | None = None,
    ) -> str:
        """Run a program with the store, and return its whole output."""
        result = subprocess.run(
            command,
            input=text,
            env=self.environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=limit,
            timeout=30,
            check=False,
        )
        output = result.stdout.decode()
        self.assertEqual(result.returncode, status, output)

        return output

    def run_store(
        self,
        *options: str,
        text: bytes = b"",
        status: int = 0,
        limit: Callable[[], None] | None = None,
    ) -> str:
        return self.run_program(CIFRA, *options, text=text, status=status, limit=limit)

    def make_store(self) -> None:
        """A store with one password and the synthetic items."""
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        self.run_program(SYNTHETIC, text=b"synthetic\n")

    def snapshot(self) -> dict[str, tuple[int, bytes]]:
        """The mode of the directory, and the mode and the bytes of each file."""
        files = {
            path.name: (path.stat().st_mode, path.read_bytes())
            for path in self.store.iterdir()
            if path.is_file()
        }

        return {".": (self.store.stat().st_mode, b""), **files}

    def key_files(self) -> list[bytes]:
        return [(self.store / name).read_bytes() for name in ("keys", "keys.copy")]

    def change_password(self, status: int = 0) -> str:
        return self.run_store(
            "change-password", *self.LOW, text=b"synthetic\nchanged\n", status=status
        )


def synthetic_items() -> list[tuple[str, dict[str, str], str, bytes]]:
    """The items of `crates/store/examples/synthetic.rs`."""
    counted = [
        (
            f"item {number}",
            {"application": "cifra", "number": str(number)},
            "text/plain",
            f"secret-{number}".encode(),
        )
        for number in range(1, 11)
    ]

    return [
        *counted,
        ("", {}, "", b""),
        (
            "größe 大",
            {f"a{number:02}": "x" * 4096 for number in range(64)},
            "t" * 255,
            bytes(place % 251 for place in range(1_048_576)),
        ),
        ("l" * 1024, {"n" * 256: ""}, "application/octet-stream", bytes(range(256))),
    ]


class InitTest(CommandTest):
    def test_init_makes_a_store(self) -> None:
        for options, cost in (
            (("--kdf-memory", "65", "--kdf-passes", "4"), (4, 65)),
            ((), (3, 256)),
        ):
            with self.subTest(cost):
                shutil.rmtree(self.store, ignore_errors=True)
                before = int(time.time())
                output = self.run_store("init", *options, text=b"synthetic\n")
                passes, memory = cost
                self.assertEqual(
                    output,
                    f"created {self.store}: keys (1 slot, Argon2id {memory} MiB, "
                    f"{passes} passes), login.collection\n",
                )
                modes = {name: stat.S_IMODE(mode) for name, (mode, _) in self.snapshot().items()}
                files = ("keys", "keys.copy", "login.collection")
                self.assertEqual(modes, {".": 0o700, **dict.fromkeys(files, 0o600)})

                store = read_store(self.store, PASSWORD)
                (slot,) = store.key_file.slots
                self.assertEqual((slot.passes, slot.memory), cost)
                self.assertEqual((store.used, store.other), ("keys", OtherKeyFile("same")))
                login = store.collections["login"]
                self.assertEqual((login.label, login.items, login.next_id), ("Login", (), 1))
                self.assertEqual((login.generation, store.key_file.generation), (1, 1))
                self.assertIn(login.created, range(before, int(time.time()) + 1))
                self.run_store("verify", text=b"synthetic\n")

    def test_init_accepts_an_empty_directory(self) -> None:
        self.store.mkdir(mode=0o700)
        self.run_store("init", *self.LOW, text=b"synthetic\n")

    def test_init_works_below_a_directory_that_nobody_can_list(self) -> None:
        self.home.chmod(0o300)
        self.addCleanup(self.home.chmod, 0o700)
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        self.run_store("verify", text=b"synthetic\n")

    def test_init_changes_nothing_when_it_refuses(self) -> None:
        self.store.mkdir(mode=0o700)
        self.run_store("init", "--kdf-memory", "32", text=b"synthetic\n", status=2)
        self.assertEqual(list(self.store.iterdir()), [])

        self.store.chmod(0o755)
        self.run_store("init", *self.LOW, text=b"synthetic\n", status=1)
        self.assertEqual(list(self.store.iterdir()), [])
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o755)

        self.store.chmod(0o700)
        (self.store / "notes").write_text("another file")
        before = self.snapshot()
        self.run_store("init", *self.LOW, text=b"synthetic\n", status=1)
        self.assertEqual(self.snapshot(), before)


class RustFilesTest(CommandTest):
    def test_the_second_reader_reads_each_item(self) -> None:
        self.make_store()
        login = read_store(self.store, PASSWORD).collections["login"]

        self.assertEqual(login.generation, 2)
        for place, (item, expected) in enumerate(
            zip(login.items, synthetic_items(), strict=True), start=1
        ):
            with self.subTest(place):
                times = (1767225600 + place,) * 2
                self.assertEqual((item.id, item.created, item.modified), (place, *times))
                found = (item.label, item.attributes, item.content_type, item.value)
                self.assertTrue(found == expected)


class ChangePasswordTest(CommandTest):
    def test_only_the_key_files_change(self) -> None:
        self.make_store()
        before = self.snapshot()
        items = read_store(self.store, PASSWORD).collections
        output = self.change_password()
        self.assertEqual(output, "changed the password: keys (generation 2, 1 slot)\n")

        after = self.snapshot()
        self.assertEqual(after.keys(), before.keys())
        for name in before.keys() - {"keys", "keys.copy"}:
            self.assertEqual(after[name], before[name])

        self.assertEqual(after["keys.copy"], after["keys"])
        self.assertTrue(read_store(self.store, b"changed").collections == items)
        for name in ("keys", "keys.copy"):
            key_file, _ = read_key_file(self.store / name, b"changed")
            self.assertEqual((key_file.generation, len(key_file.slots)), (2, 1))
            with self.assertRaises(Refused) as caught:
                read_key_file(self.store / name, PASSWORD)

            self.assertEqual(caught.exception.reason, "password")

        self.run_store("verify", text=b"synthetic\n", status=5)
        self.run_store("verify", text=b"changed\n")

    def test_a_wrong_old_password_changes_nothing(self) -> None:
        self.run_store("init", *self.LOW, text=b"another\n")
        before = self.snapshot()
        self.change_password(status=5)
        self.assertEqual(self.snapshot(), before)


class VerifyTest(CommandTest):
    def test_verify_names_the_check_that_failed(self) -> None:
        self.make_store()
        whole = self.run_store("verify", text=b"synthetic\n")
        self.assertEqual(
            whole,
            "keys: ok (generation 1, 1 slot)\nkeys.copy: same\n"
            "login.collection: ok (generation 2, 13 items)\n"
            "login.collection.prev: ok (generation 1, 0 items)\n"
            "login.collection.snapshot.1: ok (generation 1, 0 items)\n",
        )
        wrong = self.run_store("verify", text=b"wrong\n", status=5)

        # The last sealed secret ends before the MAC and the checksum.
        path = self.store / "login.collection"
        data = store_vectors.flip(path.read_bytes(), -65)
        path.write_bytes(data)
        broken = self.run_store("verify", "--no-password", status=6)
        self.assertIn("login.collection: refused (checksum)\n", broken)

        path.write_bytes(data[:-32] + store_reader.checksum(data[:-32]))
        locked = self.run_store("verify", "--no-password")
        self.assertIn("login.collection: whole (generation 2, 13 items)\n", locked)
        changed = self.run_store("verify", text=b"synthetic\n", status=6)
        self.assertIn("login.collection: refused (mac)\n", changed)

        for output in (whole, wrong, broken, locked, changed):
            for value in ("item 1", "größe", "cifra\n", "number", "secret-", "text/plain"):
                self.assertNotIn(value, output)

    def test_verify_opens_each_secret(self) -> None:
        self.store.mkdir(mode=0o700)
        for name in ("keys", "keys.copy"):
            shutil.copyfile(VECTORS / "keys", self.store / name)

        path = self.store / "login.collection"
        shutil.copyfile(REFUSED / "sealed--part-of-another-item.collection", path)
        output = self.run_store("verify", text=b"synthetic\n", status=6)
        self.assertIn("login.collection: refused (sealed)\n", output)

    def test_a_bad_collection_leaves_the_others(self) -> None:
        self.make_store()
        for name, source in (
            ("foreign", REFUSED / "foreign--store.collection"),
            # Both readers judge this name before the content.
            ("log-in", REFUSED / "length--cut.keys"),
            ("other", REFUSED / "foreign--store.collection"),
        ):
            shutil.copyfile(source, self.store / f"{name}.collection")

        (self.store / "other.collection").chmod(0)
        for options, state in (((), "ok"), (("--no-password",), "whole")):
            output = self.run_store("verify", *options, text=b"synthetic\n", status=6)
            self.assertIn(
                "foreign.collection: refused (foreign)\n"
                "log-in.collection: refused (foreign)\n"
                f"login.collection: {state} (generation 2, 13 items)\n"
                "other.collection: refused (unreadable)\n",
                output,
            )

        # The Python reader stops at the first fault.
        for name, reason in (
            ("foreign", "foreign"),
            ("log-in", "foreign"),
            ("other", "unreadable"),
        ):
            path = self.store / f"{name}.collection"
            with self.assertRaises(Refused) as caught:
                read_store(self.store, PASSWORD)

            self.assertEqual((caught.exception.file, caught.exception.reason), (path.name, reason))
            path.unlink()

    def test_verify_reads_the_store_of_the_key_file_without_a_password(self) -> None:
        """`login` of another store has the right name, so only the store ID tells."""
        self.store.mkdir(mode=0o700)
        shutil.copyfile(VECTORS / "keys", self.store / "keys")
        shutil.copyfile(REFUSED / "foreign--store.collection", self.store / "login.collection")
        output = self.run_store("verify", "--no-password", status=6)
        self.assertIn("login.collection: refused (foreign)\n", output)

    def test_a_repair_needs_the_password(self) -> None:
        self.run_store("verify", "--repair", "--no-password", status=2)

    def test_a_strange_name_does_not_reach_the_terminal(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        (self.store / "a\x1b[2J\n.collection").write_bytes(b"")
        output = self.run_store("verify", text=b"synthetic\n", status=6)
        self.assertIn("a\\x1b[2J\\n.collection: refused (foreign)\n", output)


class FailedWriteTest(CommandTest):
    def setUp(self) -> None:
        super().setUp()
        self.run_store("init", *self.LOW, text=b"synthetic\n")

    def test_a_directory_without_the_right_to_write(self) -> None:
        before = self.key_files()
        self.store.chmod(0o500)
        self.addCleanup(self.store.chmod, 0o700)
        self.change_password(status=1)
        self.assertEqual(self.key_files(), before)

    def test_a_lock_of_another_process(self) -> None:
        before = self.key_files()
        lock = os.open(self.store, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        self.assertIn("in use", self.change_password(status=1))

        self.assertEqual(self.key_files(), before)

    def test_a_file_of_a_later_version_stays(self) -> None:
        for newer, good in (("keys", "keys.copy"), ("keys.copy", "keys")):
            with self.subTest(newer):
                shutil.copyfile(VECTORS / "keys", self.store / good)
                shutil.copyfile(REFUSED / "version--2.keys", self.store / newer)
                (self.store / "login.collection").unlink(missing_ok=True)
                before = self.key_files()
                for options in (("verify",), ("verify", "--repair")):
                    output = self.run_store(*options, text=b"synthetic\n", status=6)
                    self.assertIn(f"{newer}: refused (version)\n", output)
                    # A good copy never stands in for a newer `keys`.
                    self.assertNotIn("keys.copy: ok", output)

                self.assertIn(f"{newer}: refused (version)", self.change_password(status=6))
                self.assertEqual(self.key_files(), before)

    def test_the_way_out_keeps_a_refused_file(self) -> None:
        old = (self.store / "keys.copy").read_bytes()
        self.change_password()
        keys, away = self.store / "keys", self.home / "keys"
        broken = keys.read_bytes()[:-1]
        keys.write_bytes(broken)
        (self.store / "keys.copy").write_bytes(old)
        # The old password opens the old copy, and only the broken file has the new one.
        hint = "move keys away and run `cifra verify --repair`"
        self.assertIn(hint, self.change_password(status=6))
        self.assertEqual(self.key_files(), [broken, old])

        keys.rename(away)
        self.run_store("verify", "--repair", text=b"synthetic\n")
        self.change_password()
        read_key_file(keys, b"changed")
        self.assertEqual(away.read_bytes(), broken)

    def test_a_copy_that_cannot_be_written(self) -> None:
        _, before = self.key_files()
        blocker = self.store / ".keys.copy.new"
        blocker.mkdir()
        self.assertIn("cifra verify --repair", self.change_password(status=1))
        self.assertEqual(self.key_files()[1], before)
        read_key_file(self.store / "keys", b"changed")
        with self.assertRaises(Refused):
            read_key_file(self.store / "keys", PASSWORD)

        blocker.rmdir()
        self.run_store("verify", "--repair", text=b"changed\n")
        first, second = self.key_files()
        self.assertEqual(first, second)


class OutputTest(CommandTest):
    def run_without_output(self, *options: str, text: bytes, status: int = 0) -> str:
        """Run `cifra` with a full standard output, and return its errors."""
        with Path("/dev/full").open("wb") as full:
            result = subprocess.run(
                [CIFRA, *options],
                input=text,
                env=self.environment,
                stdout=full,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )

        errors = result.stderr.decode()
        self.assertEqual(result.returncode, status, errors)

        return errors

    def test_a_lost_message_does_not_hide_a_change(self) -> None:
        errors = self.run_without_output("init", *self.LOW, text=b"synthetic\n")
        self.assertIn(f"created {self.store}", errors)
        old = (self.store / "keys").read_bytes()
        errors = self.run_without_output("change-password", *self.LOW, text=b"synthetic\nchanged\n")
        self.assertIn("changed the password", errors)
        read_key_file(self.store / "keys", b"changed")

        (self.store / "keys.copy").write_bytes(old)
        # The report of `verify` is its purpose, so its loss is a fault.
        errors = self.run_without_output("verify", "--repair", text=b"changed\n", status=1)
        self.assertIn("repaired keys.copy", errors)
        self.assertEqual(*self.key_files())


class ResourcesTest(CommandTest):
    def test_missing_memory_is_no_wrong_password(self) -> None:
        self.run_store("init", text=b"synthetic\n")
        size = 200 * 1024 * 1024
        output = self.run_store(
            "verify",
            text=b"synthetic\n",
            status=1,
            limit=lambda: resource.setrlimit(resource.RLIMIT_AS, (size, size)),
        )
        self.assertIn("resources", output)


class CopyTest(CommandTest):
    def break_file(self, name: str, how: str) -> None:
        path = self.store / name
        if how == "missing":
            path.unlink()
        elif how == "refused (unreadable)":
            path.chmod(0)
        else:
            path.write_bytes(store_vectors.flip(path.read_bytes(), 40))

    def test_each_key_file_replaces_the_other(self) -> None:
        self.make_store()
        before = self.key_files()
        for broken, used in (("keys", "keys.copy"), ("keys.copy", "keys")):
            for how, state in (
                ("missing", OtherKeyFile("missing")),
                ("refused (checksum)", OtherKeyFile("refused", "checksum")),
                ("refused (unreadable)", OtherKeyFile("refused", "unreadable")),
            ):
                with self.subTest(f"{broken} {how}"):
                    self.break_file(broken, how)
                    store = read_store(self.store, PASSWORD)
                    self.assertEqual((store.used, store.other), (used, state))

                    output = self.run_store("verify", text=b"synthetic\n", status=6)
                    self.assertIn(f"{broken}: {how}\n", output)
                    self.assertIn(f"{used}: ok (generation 1, 1 slot)\n", output)
                    self.assertIn("login.collection: ok (generation 2, 13 items)\n", output)
                    self.assertIn(
                        f"{broken}: {how}\n", self.run_store("verify", "--no-password", status=6)
                    )

                    if (broken, how) == ("keys", "refused (unreadable)"):
                        self.assert_no_write_beside_an_unreadable_file()
                        self.break_file(broken, "missing")

                    output = self.run_store("verify", "--repair", text=b"synthetic\n")
                    self.assertTrue(output.startswith(f"repaired {broken}\n"), output)
                    self.assertEqual(self.key_files(), before)

    def assert_no_write_beside_an_unreadable_file(self) -> None:
        """The error can pass, and `keys.copy` can be older than `keys`."""
        before = (self.store / "keys").stat(), (self.store / "keys.copy").read_bytes()
        for output in (
            self.run_store("verify", "--repair", text=b"synthetic\n", status=6),
            self.change_password(status=6),
        ):
            self.assertIn("Nothing was written", output)

        after = (self.store / "keys").stat(), (self.store / "keys.copy").read_bytes()
        self.assertEqual(after[0].st_ino, before[0].st_ino)
        self.assertEqual(after[1], before[1])

    def test_a_fault_of_the_system_does_not_lead_to_the_copy(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        # The directory gets the last descriptor, so `keys` does not open.
        for options in ((), ("--no-password",)):
            output = self.run_store(
                "verify",
                *options,
                text=b"synthetic\n",
                status=1,
                limit=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (4, 4)),
            )
            self.assertIn("cannot open a file of the store", output)
            self.assertNotIn("refused", output)

    def test_two_broken_files_stay(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        for name in ("keys", "keys.copy"):
            self.break_file(name, "refused (checksum)")

        before = self.snapshot()
        for options in (("verify",), ("verify", "--repair"), ("verify", "--no-password")):
            output = self.run_store(*options, text=b"synthetic\n", status=6)
            self.assertIn("keys: refused (checksum)\nkeys.copy: refused (checksum)\n", output)

        self.assertEqual(self.snapshot(), before)


class StaleCopyTest(CommandTest):
    def test_an_old_copy_never_opens_a_whole_store(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        old = (self.store / "keys.copy").read_bytes()
        self.change_password()
        # A crash between the two renames leaves this state.
        (self.store / "keys.copy").write_bytes(old)

        self.run_store("verify", text=b"synthetic\n", status=5)
        with self.assertRaises(Refused) as caught:
            read_store(self.store, PASSWORD)

        self.assertEqual(caught.exception.reason, "password")
        self.assertEqual(read_store(self.store, b"changed").other, OtherKeyFile("differs"))
        output = self.run_store("verify", text=b"changed\n", status=6)
        self.assertIn("keys.copy: differs\n", output)

        self.run_store("verify", "--repair", text=b"changed\n")
        for name in ("keys", "keys.copy"):
            read_key_file(self.store / name, b"changed")
            with self.assertRaises(Refused):
                read_key_file(self.store / name, PASSWORD)


class SwapTest(CommandTest):
    """`cifra` in a mount namespace with a list of the swaps, and in no group of version 2."""

    HEADER = "Filename\tType\tSize\tUsed\tPriority\n"

    def run_with_swaps(self, entry: str, *options: str) -> str:
        swaps, groups = self.home / "swaps", self.home / "groups"
        swaps.write_text(self.HEADER + entry)
        groups.write_text("")
        # The program keeps the process of the shell, and so its group file.
        script = (
            'mount --bind "$1" /proc/swaps && mount --bind "$2" "/proc/$$/cgroup" && shift 2'
            ' && exec "$@"'
        )
        namespace = ("unshare", "--user", "--map-current-user", "--keep-caps", "--mount")
        result = subprocess.run(
            [*namespace, "--", "sh", "-c", script, "sh", str(swaps), str(groups), CIFRA, *options],
            input=b"synthetic\nchanged\n",
            env=self.environment | {"PATH": os.environ["PATH"]},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )

        return result.stdout.decode()

    def test_which_commands_warn(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        missing = str(self.home / "missing")
        rows = (
            (True, ("init", *self.LOW)),
            (True, ("import", missing)),
            (True, ("import", missing, "--dry-run")),
            (True, ("import", missing, "--verify")),
            (True, ("export", "--to-service")),
            (True, ("verify",)),
            (True, ("recover",)),
            (True, ("change-password", *self.LOW)),
            (False, ("verify", "--no-password")),
            (False, ("unlock",)),
            (False, ("unlock", "--pam")),
            (False, ("add-password", "--pam")),
            (False, ("repair-password",)),
            (False, ("lock",)),
            (False, ("status",)),
        )
        for warns, options in rows:
            with self.subTest(options):
                self.assertNotRegex(self.run_with_swaps("", *options), WARNING)
                output = self.run_with_swaps("/swapfile\tfile\t4096\t0\t-1\n", *options)
                # The warning comes before a prompt and each other line.
                self.assertEqual(WARNING.match(output) is not None, warns, output)
                self.assertNotIn("mount", output)


class InputTest(CommandTest):
    def test_a_password_outside_its_limits_makes_no_store(self) -> None:
        for text in (b"n" * 1025 + b"\n", b"n" * 1025, b"\n", b""):
            with self.subTest(text[:4], length=len(text)):
                self.run_store("init", *self.LOW, text=text, status=1)
                self.assertFalse(self.store.exists())

        self.run_store("init", *self.LOW, text=b"n" * 1024 + b"\n")
        read_store(self.store, b"n" * 1024)

    def test_a_password_keeps_each_byte(self) -> None:
        # A space, a carriage return, a byte that is no UTF-8, and no end of the line.
        password = b" one\r\xff "
        self.run_store("init", *self.LOW, text=password)
        read_store(self.store, password)

    def type_passwords(self, *entries: bytes) -> tuple[int, str]:
        """Run `init` on a terminal of its own. Returns its status and what the terminal shows."""
        terminal, child = pty.openpty()
        self.addCleanup(os.close, terminal)
        self.addCleanup(os.close, child)
        process = subprocess.Popen(
            [CIFRA, "init", *self.LOW],
            env=self.environment,
            stdin=child,
            stdout=child,
            stderr=child,
        )
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        shown = b""

        def read_until(done: Callable[[], bool]) -> None:
            nonlocal shown
            end = time.monotonic() + 10
            while not done():
                self.assertLess(time.monotonic(), end, shown)
                if select.select([terminal], [], [], 0.05)[0]:
                    shown += os.read(terminal, 1024)

        for number, entry in enumerate(entries, start=1):
            read_until(lambda number=number: without_warning(shown.decode()).count(": ") == number)
            os.write(terminal, entry + b"\n")

        status = process.wait(timeout=10)
        read_until(lambda: not select.select([terminal], [], [], 0.05)[0])
        # The terminal shows the typed text again.
        self.assertTrue(termios.tcgetattr(child)[3] & termios.ECHO)

        return status, without_warning(shown.decode())

    def test_a_terminal_does_not_show_a_password(self) -> None:
        status, shown = self.type_passwords(b"synthetic", b"synthetik")
        self.assertEqual(status, 1, shown)
        self.assertFalse(self.store.exists())

        status, shown = self.type_passwords(b"synthetic", b"synthetic")
        self.assertEqual(status, 0, shown)
        self.assertNotIn("synth", shown)
        read_store(self.store, PASSWORD)


class ProcessTest(CommandTest):
    def test_a_waiting_process_leaves_no_core(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        process = subprocess.Popen(
            [CIFRA, "verify"],
            env=self.environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        self.addCleanup(process.communicate)
        files = Path("/proc") / str(process.pid)

        def is_hard() -> bool:
            limits = (files / "limits").read_text()
            no_core = re.search(r"^Max core file size +0 +0 ", limits, re.MULTILINE)

            # The files of a process that is not dumpable belong to root.
            return no_core is not None and (files / "environ").stat().st_uid != os.getuid()

        end = time.monotonic() + 5
        while not is_hard():
            self.assertLess(time.monotonic(), end, "the process can leave a core")
            time.sleep(0.01)

        self.assertIsNone(process.poll())

    def test_a_failed_lock_gives_a_warning(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        self.assertNotIn("swap", self.run_store("verify", text=b"synthetic\n"))
        output = self.run_store(
            "verify",
            text=b"synthetic\n",
            limit=lambda: resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0)),
        )
        self.assertIn("warning: the memory lock limit is too low", output)

    def test_a_key_file_that_is_not_regular(self) -> None:
        self.run_store("init", *self.LOW, text=b"synthetic\n")
        names = ("keys", "keys.copy")
        for name in names:
            (self.store / name).rename(self.home / name)
            (self.store / name).symlink_to(self.home / name)

        def assert_refused() -> None:
            start = time.monotonic()
            output = self.run_store("verify", text=b"synthetic\n", status=6)
            self.assertLess(time.monotonic() - start, 5)
            self.assertIn("keys: refused (length)\nkeys.copy: refused (length)\n", output)

        assert_refused()
        for name in names:
            (self.store / name).unlink()
            os.mkfifo(self.store / name)

        assert_refused()


if __name__ == "__main__":
    unittest.main()
