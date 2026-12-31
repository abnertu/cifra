"""The second reader opens the example store and refuses each file with its reason.

The expected hashes, the reasons and the list of the files come from docs/format.md,
so a change of only the document or only the files fails here.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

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

VECTORS = store_vectors.VECTORS
REFUSED = VECTORS / "refused"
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
            "06a0ebdbca2b3300971005bae52a9fbccae2363d13c0a1e6f6d328a78513ba4b"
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
                    attributes={"application": "operculum", "number": "one"},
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
                        "application": "operculum",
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


if __name__ == "__main__":
    unittest.main()
