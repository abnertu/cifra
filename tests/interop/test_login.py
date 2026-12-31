"""The password of the login opens the keyring, and stays in step with it.

docs/control-socket.md and docs/durability.md hold the rules. The helper runs as `pam_exec`
starts it: the password comes without an end of the line, and the environment has only the
variables of PAM. The directory of the socket is that of the test.
"""

import os
import pwd
import resource
import shutil
import signal
import socket
import subprocess
import threading
import time
import unittest
from contextlib import suppress
from pathlib import Path

import store_reader
from durable import CIFRA, PASSWORD, DurableTest, path_of
from harness import LOGIN, DaemonTest, receive

NEW = b"synthetic-new"
MISTYPED = b"synthetic-mistyped"
KEY_FILES = ("keys", "keys.copy")
STAGES = {"unlock": "auth", "add-password": "password"}
HEAD = 10
# The kinds of a request.
UNLOCK = b"\x02"
UNLOCK_LOGIN = b"\x04"
# The request `hello`, which has no payload.
HELLO = b"CFCT\x01\x07" + bytes(4)
# The codes of an answer.
BUSY = 4
SUPERSEDED = 5
STALE = 9
USER = pwd.getpwuid(os.getuid()).pw_name


def helper(command: str, password: bytes, stage: str = "") -> subprocess.CompletedProcess[str]:
    """Run the helper to its end."""
    process = start_helper(command, stage)
    output, _ = process.communicate(password, timeout=60)

    return subprocess.CompletedProcess(process.args, process.returncode, output.decode())


def start_helper(
    command: str, stage: str = "", *, user: str = USER, before: str = ""
) -> subprocess.Popen[bytes]:
    """Start the helper with the environment of `pam_exec`, after a line of the shell."""
    program = [CIFRA, command, "--pam"]
    if before:
        program = ["bash", "-c", f'{before}\nexec "$@"', "bash", *program]

    return subprocess.Popen(
        program,
        env={
            "PAM_TYPE": stage or STAGES[command],
            "PAM_USER": user,
            "PATH": os.environ["PATH"],
            "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"],
        },
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


class LoginTest(DurableTest):
    def log_in(self, password: bytes, status: int = 0) -> None:
        """Unlock the screen. The helper never prints."""
        result = helper("unlock", password)
        self.assertEqual((result.returncode, result.stdout), (status, ""))

    def change_password(self, password: bytes, reason: str = "", status: int = 1) -> None:
        """Run `passwd`. The helper prints one line when the keyring does not follow."""
        result = helper("add-password", password)
        self.assertEqual(result.returncode, status if reason else 0, result.stdout)
        if reason:
            self.assertEqual(result.stdout.count("\n"), 1)
            self.assertIn("did not take the new password", result.stdout)
            self.assertIn(reason, result.stdout)
        else:
            self.assertEqual(result.stdout, "")

    def connect_login(self, password: bytes, kind: bytes = UNLOCK_LOGIN) -> socket.socket:
        """Send the frame of `unlock --pam`, or another one, and wait for no answer."""
        connection = socket.socket(socket.AF_UNIX)
        self.addCleanup(connection.close)
        connection.settimeout(60)
        connection.connect(str(self.runtime_directory / "control"))
        connection.sendall(b"CFCT\x01" + kind + len(password).to_bytes(4, "little") + password)

        return connection

    def restart(self) -> None:
        """End the daemon, and start it again."""
        self.kill()
        self.start()

    def opens(self, password: bytes) -> bool:
        """Whether the store on the disk opens with a password, as the second reader finds it."""
        try:
            self.read_login(password)
        except store_reader.Refused as error:
            self.assertEqual(error.reason, "password")

            return False

        return True

    def assert_locked(self, locked: bool) -> None:
        self.assertEqual(self.client.get(LOGIN, "Collection", "Locked"), ("b", locked))

    def slots(self) -> int:
        """The number of passwords in the key file."""
        return len(store_reader.check_key_file(self.store / "keys").slots)


class LoginCreateTest(LoginTest):
    def make_store(self) -> None:
        """Make another store, whose files the tests take."""
        environment = os.environ | {"XDG_DATA_HOME": str(self.home / "other")}
        subprocess.run(
            [CIFRA, "init", *self.cost],
            input=PASSWORD + b"\n",
            env=environment,
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=30,
        )
        self.other = self.home / "other" / "cifra"

    def test_only_a_login_makes_a_store(self) -> None:
        self.unlock(status=6)
        self.change_password(NEW)
        self.assertEqual(helper("unlock", PASSWORD, "password").returncode, 2)
        self.assertEqual(helper("add-password", PASSWORD, "auth").returncode, 2)
        self.assertEqual(self.snapshot(), {})
        self.assertEqual(self.report()["last password change"], "ok")

        self.log_in(PASSWORD)
        self.assert_locked(False)
        self.assertEqual(set(self.snapshot()), {*KEY_FILES, "login.collection"})
        self.client.create(self.client.open_session(), "new", {}, b"secret")
        report = self.report()
        self.assertEqual((report["last unlock"], report["attention"]), ("ok", "0"))
        self.restart()
        self.log_in(PASSWORD)
        self.assertEqual(len(self.read_login().items), 1)

    def test_a_stopped_creation_is_no_store(self) -> None:
        self.kill()
        shutil.copy(self.other / "login.collection", self.store)
        (self.store / ".keys.new").write_bytes(b"half")
        self.start()
        self.assertIn("no key file", self.report(status=6)["login.collection"])
        self.log_in(PASSWORD)
        self.assert_locked(False)
        self.assertEqual(set(self.snapshot()), {*KEY_FILES, "login.collection"})
        self.assertTrue(self.opens(PASSWORD))

    def test_a_foreign_file_has_a_name_in_the_report(self) -> None:
        self.kill()
        (self.store / "notes.txt").write_bytes(b"a file of a person")
        self.start()
        self.assertEqual(self.report()["attention"], "0")
        self.log_in(PASSWORD, status=6)
        self.assertEqual(set(self.snapshot()), {"notes.txt"})
        report = self.report(status=6)
        self.assertRegex(report["last unlock"], r"^refused \(notes\.txt: ")
        self.assertEqual(report["attention"], "1")
        (self.store / "notes.txt").unlink()
        self.log_in(PASSWORD)
        self.assertEqual(self.report()["attention"], "0")

    def test_older_files_are_a_store(self) -> None:
        first = self.other / "login.collection"
        for name in (
            "login.collection.prev",
            "login.collection.snapshot.1",
            "login.collection.refused.1",
        ):
            with self.subTest(name):
                self.kill()
                shutil.copy(first, self.store / name)
                self.start()
                before = self.snapshot()
                self.log_in(PASSWORD, status=6)
                self.assertEqual(self.snapshot(), before)
                self.assertIn("stopped", self.report(status=6)["login.collection"])
                (self.store / name).unlink()


class LostKeysTest(LoginTest):
    def test_a_collection_with_items_is_a_store(self) -> None:
        self.kill()
        for name in KEY_FILES:
            (self.store / name).unlink()

        for name in ("login.collection.prev", "login.collection.snapshot.1"):
            (self.store / name).unlink()

        self.start()
        before = self.snapshot()
        self.log_in(PASSWORD, status=6)
        self.assertEqual(self.snapshot(), before)


class PasswdTest(LoginTest):
    def test_the_keyring_follows_the_login(self) -> None:
        self.log_in(PASSWORD)
        self.change_password(NEW)
        self.assertEqual(self.report()["last password change"], "ok")
        # Until the new one opened the store, both do.
        self.assertTrue(self.opens(PASSWORD))
        self.assertTrue(self.opens(NEW))
        self.client.create(self.client.open_session(), "new", {}, b"secret")
        items = self.read_login().items

        self.restart()
        self.log_in(NEW)
        self.assertEqual(self.read_login(NEW).items, items)
        self.assertFalse(self.opens(PASSWORD))
        self.assertEqual(self.slots(), 1)
        # An open keyring knows its password, and nothing changes.
        before = self.snapshot()
        self.log_in(NEW)
        self.assertEqual(self.snapshot(), before)

    def test_a_second_change_in_one_session(self) -> None:
        self.log_in(PASSWORD)
        self.change_password(NEW)
        self.log_in(NEW)
        self.assertEqual(self.slots(), 1)
        self.change_password(b"synthetic-third")
        self.assertTrue(self.opens(NEW))
        self.assertTrue(self.opens(b"synthetic-third"))

    def test_a_password_in_two_parts(self) -> None:
        self.log_in(PASSWORD)
        process = start_helper("add-password")
        self.addCleanup(process.kill)
        assert process.stdin
        process.stdin.write(NEW[:4])
        process.stdin.flush()
        time.sleep(0.5)
        output, _ = process.communicate(NEW[4:], timeout=60)
        self.assertEqual((process.returncode, output), (0, b""))
        self.assertTrue(self.opens(NEW))

    def test_the_password_of_another_account(self) -> None:
        self.unlock()
        before = self.snapshot()
        for command in STAGES:
            for user in ("root", "synthetic-other"):
                with self.subTest(command, user=user):
                    process = start_helper(command, user=user)
                    output, _ = process.communicate(NEW, timeout=60)
                    self.assertEqual((process.returncode, output), (0, b""))
                    self.assertEqual(self.snapshot(), before)

        report = self.report()
        self.assertEqual((report["last password change"], report["last unlock"]), ("none", "ok"))


class StalePasswordTest(LoginTest):
    def setUp(self) -> None:
        super().setUp()
        self.items = self.read_login().items

    def repair(self, old: bytes, login: bytes, status: int = 0) -> str:
        return self.cifra("repair-password", text=old + b"\n" + login + b"\n", status=status)

    def assert_stale(self, password: bytes) -> None:
        before = self.snapshot()
        self.log_in(password, status=5)
        report = self.report(status=6)
        self.assertIn("stale password", report["last unlock"])
        self.assertIn("cifra repair-password", report["last unlock"])
        self.assertEqual(self.snapshot(), before)
        self.assert_locked(True)

    def test_a_repair_brings_the_items_back(self) -> None:
        self.change_password(NEW, "locked")
        self.assertIn("locked", self.report(status=6)["last password change"])
        self.assert_stale(NEW)
        self.assertIn("password", self.repair(MISTYPED, NEW, status=5))

        # A mistyped password of the login costs nothing.
        self.repair(PASSWORD, MISTYPED)
        self.assert_locked(False)
        self.cifra("lock")
        self.assert_stale(NEW)
        self.repair(PASSWORD, NEW)
        self.assertEqual(self.report()["attention"], "0")
        for password in (PASSWORD, MISTYPED, NEW):
            self.assertTrue(self.opens(password))

        # An open keyring checks the old password too.
        self.assertIn("password", self.repair(b"unknown", b"synthetic-third", status=5))
        self.assertFalse(self.opens(b"synthetic-third"))

        # This password opens a slot already.
        before = self.snapshot()
        self.repair(PASSWORD, NEW)
        self.assertEqual(self.snapshot(), before)

        self.restart()
        self.log_in(NEW)
        self.assertEqual(self.read_login(NEW).items, self.items)
        self.assertFalse(self.opens(PASSWORD))
        self.assertFalse(self.opens(MISTYPED))

    def test_a_repair_of_a_full_key_file(self) -> None:
        self.unlock()
        for number in range(7):
            self.change_password(b"number %d" % number)

        self.cifra("lock")
        self.assertEqual(self.slots(), 8)
        # The oldest slot is the one that opens now, so the next one goes.
        self.repair(PASSWORD, NEW)
        self.assertEqual(self.slots(), 8)
        self.assertTrue(self.opens(PASSWORD))
        self.assertTrue(self.opens(NEW))
        self.assertFalse(self.opens(b"number 0"))

    def test_an_unknown_password(self) -> None:
        # The person moves the store away and restarts the daemon.
        self.assert_stale(NEW)
        self.kill()
        moved = self.home / "moved"
        self.store.rename(moved)
        self.start()
        self.log_in(NEW)
        self.assertEqual(len(self.read_login(NEW).items), 0)
        self.assertEqual(self.report()["attention"], "0")

        self.kill()
        self.store.rename(self.home / "second")
        moved.rename(self.store)
        self.start()
        self.unlock()
        self.assertEqual(self.read_login().items, self.items)

    def test_a_bad_length_gets_an_answer(self) -> None:
        for payload in (
            b"\x00\x00\x00\x00ab",
            b"\x02\x00\x00\x00ab",
            b"\xff\xff\xff\xffab",
            b"\x01\x04\x00\x00" + b"a" * 1026,
        ):
            with self.subTest(payload[:6]), socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(10)
                connection.connect(str(self.runtime_directory / "control"))
                head = b"CFCT\x01\x06" + len(payload).to_bytes(4, "little")
                connection.sendall(head + payload)
                self.assertEqual(receive(connection, HEAD), b"CFCT\x01\x07\0\0\0\0")

        self.assert_alive()


class LoginRepairTest(LoginTest):
    synthetic = False

    def make_store(self) -> None:
        """Keep the key file of each generation. The current one is the second."""
        super().make_store()
        self.first = (self.store / "keys").read_bytes()
        self.cifra("change-password", *self.cost, text=PASSWORD + b"\n" + PASSWORD + b"\n")
        self.keys = (self.store / "keys").read_bytes()
        self.cifra("change-password", *self.cost, text=PASSWORD + b"\n" + PASSWORD + b"\n")
        self.newer = (self.store / "keys").read_bytes()

    def set_keys(self, keys: bytes | None, copy: bytes | None) -> None:
        """Put the two key files in place, with a locked daemon beside them."""
        self.cifra("lock")
        for name, content in zip(KEY_FILES, (keys, copy), strict=True):
            path = self.store / name
            path.unlink(missing_ok=True)
            if content is not None:
                path.write_bytes(content)

    def pairs(self) -> tuple[tuple[bytes | None, bytes | None], ...]:
        """Each pair with a lost or an old file."""
        broken = self.keys[:-1] + bytes([self.keys[-1] ^ 1])

        return (
            (self.keys, None),
            (self.keys, broken),
            (self.keys, self.first),
            (None, self.keys),
            (broken, self.keys),
        )

    def test_a_terminal_repairs_nothing(self) -> None:
        # A person can type an old password that opens an old copy.
        for keys, copy in self.pairs():
            with self.subTest(keys=keys and len(keys), copy=copy and len(copy)):
                self.set_keys(keys, copy)
                before = self.snapshot()
                self.unlock()
                self.assertEqual(self.snapshot(), before)

    def test_no_addition_writes_over_a_refused_key_file(self) -> None:
        # The broken file can hold the only slot of a newer password.
        broken = self.newer[:-1] + bytes([self.newer[-1] ^ 1])
        additions = {
            "repair": lambda: self.cifra(
                "repair-password", text=b"\n".join((PASSWORD, NEW, b"")), status=6
            ),
            "passwd": lambda: (self.unlock(), self.change_password(NEW, "keys: refused", 6)),
            "login": lambda: (self.unlock(), self.log_in(NEW, status=6)),
        }
        for name, add in additions.items():
            with self.subTest(name):
                self.set_keys(broken, self.first)
                before = self.snapshot()
                add()
                self.assertEqual(self.snapshot(), before)
                self.assert_locked(False)

        # Only a login password that opens the copy vouches for it.
        self.log_in(PASSWORD)
        self.assertEqual((self.store / "keys").read_bytes(), self.first)

    def test_a_login_repairs_the_pair(self) -> None:
        for keys, copy in self.pairs():
            with self.subTest(keys=keys and len(keys), copy=copy and len(copy)):
                self.set_keys(keys, copy)
                before = self.snapshot()
                self.log_in(PASSWORD)
                self.assertEqual(self.snapshot(), before | dict.fromkeys(KEY_FILES, self.keys))
                self.assertEqual(self.report()["attention"], "0")

    def test_a_better_copy_stays(self) -> None:
        later = self.keys[:8] + b"\x02" + self.keys[9:]
        for copy in (self.newer, later):
            with self.subTest(copy[8]):
                self.set_keys(self.keys, copy)
                before = self.snapshot()
                self.log_in(PASSWORD)
                self.assert_locked(False)
                self.assertEqual(self.snapshot(), before)
                self.assertIn("failed", self.report(status=6)["key file update"])

    def test_an_unreadable_copy_stays(self) -> None:
        self.set_keys(self.keys, self.first)
        (self.store / "keys.copy").chmod(0)
        self.log_in(PASSWORD)
        self.assertIn("failed", self.report(status=6)["key file update"])
        (self.store / "keys.copy").chmod(0o600)
        self.assertEqual((self.store / "keys.copy").read_bytes(), self.first)
        # The next login ends this.
        self.log_in(PASSWORD)
        self.assertEqual((self.store / "keys.copy").read_bytes(), self.keys)
        self.assertEqual(self.report()["attention"], "0")


class SlotTest(LoginTest):
    def test_a_full_key_file_takes_two_more_passwords(self) -> None:
        self.log_in(PASSWORD)
        passwords = [b"number %d" % number for number in range(9)]
        for password in passwords[:7]:
            self.change_password(password)

        self.assertEqual(self.slots(), 8)
        before = self.snapshot()
        self.change_password(passwords[3])
        self.assertEqual(self.snapshot(), before)
        for password in passwords[7:]:
            self.change_password(password)

        self.assertEqual(self.slots(), 8)
        found = [self.opens(password) for password in (PASSWORD, *passwords)]
        self.assertEqual(found, [True, False, False, *[True] * 7])


class SlotWriteBackTest(LoginTest):
    def test_the_new_password_comes_back(self) -> None:
        self.log_in(PASSWORD)
        self.change_password(NEW)
        expected = self.snapshot()
        for name in KEY_FILES:
            (self.store / name).unlink()

        self.client.item(path_of(self.read_first()), "Delete")
        after = self.snapshot()
        self.assertEqual([after[name] for name in KEY_FILES], [expected["keys"]] * 2)
        self.assertTrue(self.opens(NEW))

    def read_first(self) -> store_reader.Item:
        """An item of the collection, whose key files are gone."""
        paths = self.client.get(LOGIN, "Collection", "Items")[1]

        return next(item for item in self.items if path_of(item) == paths[0])

    def setUp(self) -> None:
        super().setUp()
        self.items = self.read_login().items


class FailedPasswordChangeTest(LoginTest):
    def assert_in_step_again(self) -> None:
        """An open keyring takes the login password at the next unlock of the screen."""
        self.log_in(NEW)
        report = self.report()
        self.assertEqual((report["last password change"], report["attention"]), ("none", "0"))
        self.assertEqual(self.slots(), 2)
        self.log_in(NEW)
        self.assertEqual(self.slots(), 1)
        self.restart()
        self.log_in(NEW)
        self.assert_locked(False)

    def test_a_full_disk(self) -> None:
        self.log_in(PASSWORD)
        before = self.snapshot()
        resource.prlimit(self.daemon.pid, resource.RLIMIT_FSIZE, (100, resource.RLIM_INFINITY))
        self.change_password(NEW, "cannot write")
        self.assertIn("failed", self.report(status=6)["last password change"])
        self.log_in(NEW, status=1)
        self.assertEqual(self.snapshot(), before)
        # The keyring still opens with the old password, which clears no failure.
        self.unlock()
        self.assertIn("failed", self.report(status=6)["last password change"])
        unlimited = (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
        resource.prlimit(self.daemon.pid, resource.RLIMIT_FSIZE, unlimited)
        self.assert_in_step_again()

    def test_a_daemon_without_an_answer(self) -> None:
        self.log_in(PASSWORD)
        self.daemon.send_signal(signal.SIGSTOP)
        self.change_password(NEW, "in time", status=8)
        self.log_in(NEW, status=8)
        self.daemon.send_signal(signal.SIGCONT)
        # The helper sent no password to a daemon that did not answer.
        self.assertEqual(self.report()["last password change"], "none")
        self.log_in(NEW)
        self.log_in(NEW)
        self.assertEqual(self.slots(), 1)
        self.assertEqual(self.report()["attention"], "0")

    def test_a_daemon_that_answers_late(self) -> None:
        self.log_in(PASSWORD)
        for command, password in (("add-password", NEW), ("unlock", NEW)):
            self.daemon.send_signal(signal.SIGSTOP)
            process = start_helper(command)
            self.addCleanup(process.kill)
            continues = threading.Timer(12, self.daemon.send_signal, [signal.SIGCONT])
            continues.start()
            output, _ = process.communicate(password, timeout=60)
            continues.join()
            self.assertEqual((process.returncode, output), (0, b""), command)

        self.assertEqual(self.slots(), 1)

    def test_no_daemon(self) -> None:
        self.kill()
        self.change_password(NEW, "not running")
        self.log_in(NEW, status=1)


class SlowLoginTest(LoginTest):
    """A request that comes while a password hash runs."""

    cost = ("--kdf-memory", "512", "--kdf-passes", "10")
    synthetic = False

    def start_hash(self, command: str, password: bytes) -> subprocess.Popen[bytes]:
        """Start the helper, and wait until the daemon computes its hash."""
        process = self.send(command, password)
        while self.report()["unlock"] != "running":
            self.assertIsNone(process.poll(), "the helper ended before its status")

        return process

    def send(self, command: str, password: bytes) -> subprocess.Popen[bytes]:
        """Start the helper with its whole input."""
        process = start_helper(command)
        self.addCleanup(process.kill)
        assert process.stdin
        process.stdin.write(password)
        process.stdin.close()

        return process

    def assert_end(self, process: subprocess.Popen[bytes], status: int) -> None:
        assert process.stdout
        with process.stdout as output:
            self.assertEqual(process.wait(timeout=60), status, output.read())

    def test_a_lock_wins_against_a_login(self) -> None:
        login = self.start_hash("unlock", PASSWORD)
        self.cifra("lock")
        self.assert_end(login, 1)
        self.assert_locked(True)

        # The second login waits behind the first one, and the lock counts for both.
        first = self.start_hash("unlock", PASSWORD)
        second = self.send("unlock", PASSWORD)
        time.sleep(0.5)
        self.cifra("lock")
        self.assert_end(first, 1)
        self.assert_end(second, 1)
        self.assert_locked(True)

    def test_a_login_that_waits_keeps_the_new_password(self) -> None:
        self.log_in(PASSWORD)
        change = self.start_hash("add-password", NEW)
        login = self.send("unlock", PASSWORD)
        self.assert_end(change, 0)
        self.assert_end(login, 0)
        self.assertTrue(self.opens(NEW))
        self.log_in(NEW)
        self.assertEqual(self.slots(), 1)

    def test_a_new_password_waits_for_a_login(self) -> None:
        login = self.start_hash("unlock", PASSWORD)
        change = self.send("add-password", NEW)
        self.assert_end(login, 0)
        self.assert_end(change, 0)
        self.assertTrue(self.opens(NEW))

    def test_a_lock_stops_each_login_before_its_hash(self) -> None:
        start = time.monotonic()
        first = self.start_hash("unlock", PASSWORD)
        others = [self.connect_login(PASSWORD) for _ in range(6)]
        # The last frame arrived when the daemon answers a later client.
        time.sleep(0.3)
        self.cifra("lock")
        self.assert_end(first, 1)
        one_hash = time.monotonic() - start
        for other in others:
            self.assertEqual(receive(other, HEAD)[5], SUPERSEDED)

        self.assertLess(time.monotonic() - start, 3 * one_hash)
        self.assert_locked(True)

    def test_abandoned_logins_delay_nobody(self) -> None:
        start = time.monotonic()
        first = self.start_hash("unlock", MISTYPED)
        locked = self.locked_memory()
        for _ in range(20):
            self.connect_login(MISTYPED).close()

        # Each password goes while the first hash still runs.
        time.sleep(0.2)
        while self.locked_memory() > locked:
            self.assertIsNone(first.poll(), "a password stays after its client left")
            time.sleep(0.01)

        # A manual unlock gets this answer only while the first hash runs.
        manual = self.connect_login(MISTYPED, UNLOCK)
        self.assertEqual(receive(manual, HEAD)[5], BUSY)

        person = self.send("unlock", PASSWORD)
        self.assert_end(first, 5)
        one_hash = time.monotonic() - start
        self.assert_end(person, 0)
        self.assertLess(time.monotonic() - start, 4 * one_hash)
        self.assert_locked(False)

    def test_a_login_of_a_client_that_left_has_no_hash(self) -> None:
        # The daemon reads each request after its client left.
        self.daemon.send_signal(signal.SIGSTOP)
        for _ in range(4):
            self.connect_login(PASSWORD).close()

        self.daemon.send_signal(signal.SIGCONT)
        time.sleep(0.2)
        self.assertEqual(self.report()["last unlock"], "none")
        # A manual unlock does not wait, so it shows that no hash runs.
        manual = self.connect_login(PASSWORD, UNLOCK)
        self.assertEqual(receive(manual, HEAD)[5], 0)


class LongWaitTest(LoginTest):
    """The daemon drops a login when its helper has ended."""

    cost = ("--kdf-memory", "1024", "--kdf-passes", "10")
    synthetic = False

    def test_a_login_waits_no_longer_than_its_helper(self) -> None:
        # The wrong password needs one hash each time. All of them need more than 20 seconds.
        logins = [self.connect_login(MISTYPED) for _ in range(15)]
        codes = [receive(login, HEAD)[5] for login in logins]
        self.assertIn(STALE, codes)
        self.assertIn(BUSY, codes)
        self.log_in(PASSWORD)


class BusyTest(DaemonTest):
    """The helper asks again while another password hash runs."""

    def setUp(self) -> None:
        self.start_bus()
        directory = Path(os.environ["XDG_RUNTIME_DIR"]) / "cifra"
        directory.mkdir(mode=0o700)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(str(directory / "control"))
        self.listener.listen(8)
        self.listener.settimeout(10)

    def answer(self, code: int, length: int = HEAD + len(NEW)) -> bytes:
        """Give one client an answer, and return its request."""
        connection, _ = self.listener.accept()
        with connection:
            connection.settimeout(10)
            request = receive(connection, length)
            connection.sendall(b"CFCT\x01" + bytes([code]) + b"\0\0\0\0")

        return request

    def test_the_helper_asks_again(self) -> None:
        for command, kind in (("unlock", b"\x04"), ("add-password", b"\x05")):
            with self.subTest(command):
                process = start_helper(command)
                self.addCleanup(process.kill)
                assert process.stdin
                process.stdin.write(NEW)
                process.stdin.close()
                request = b"CFCT\x01" + kind + len(NEW).to_bytes(4, "little") + NEW
                # The first daemon ends without an answer. The password goes only to one that answers.
                connection, _ = self.listener.accept()
                self.assertEqual(connection.recv(1000), HELLO)
                connection.close()
                self.assertEqual(self.answer(0, HEAD), HELLO)
                for code in (4, 4, 0):
                    self.assertEqual(self.answer(code), request)

                self.assertEqual(process.wait(timeout=10), 0)
                assert process.stdout
                self.assertEqual(process.stdout.read(), b"")
                process.stdout.close()

    def test_a_daemon_that_stays_busy(self) -> None:
        process = start_helper("add-password")
        self.addCleanup(process.kill)
        assert process.stdin
        assert process.stdout
        self.addCleanup(process.stdout.close)
        process.stdin.write(NEW)
        process.stdin.close()
        self.assertEqual(self.answer(0, HEAD), HELLO)
        self.listener.settimeout(0.5)
        start = time.monotonic()
        while process.poll() is None:
            self.assertLess(time.monotonic() - start, 22)
            # The helper can end between the check and its next request.
            with suppress(TimeoutError, ConnectionError):
                self.answer(4)

        self.assertEqual(process.returncode, 8)
        lines = process.stdout.read().decode().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("did not take the new password", lines[0])


class HelperLimitTest(LoginTest):
    """No login waits longer than the limit of the helper."""

    def assert_ends(self, *processes: subprocess.Popen[bytes]) -> None:
        start = time.monotonic()
        for process in processes:
            self.addCleanup(process.kill)
            self.assertEqual(process.wait(timeout=40), 8)
            for pipe in (process.stdin, process.stdout):
                assert pipe
                pipe.close()

        self.assertLess(time.monotonic() - start, 22)

    def test_an_input_that_stays_open(self) -> None:
        processes = list(map(start_helper, STAGES))
        for process in processes:
            self.assert_hidden(process.pid)

        self.assert_ends(*processes)

    def assert_hidden(self, process: int) -> None:
        """No core dump and no program of the user gets the memory of the process."""
        directory = Path(f"/proc/{process}")
        deadline = time.monotonic() + 10
        # A file of a process that is not dumpable belongs to root.
        while (directory / "environ").stat().st_uid == os.getuid():
            self.assertLess(time.monotonic(), deadline, "the process stays dumpable")
            time.sleep(0.02)

        self.assertRegex((directory / "limits").read_text(), r"Max core file size +0 +0 ")

    def test_no_further_thread(self) -> None:
        self.log_in(PASSWORD)
        for command in STAGES:
            process = start_helper(command, before="ulimit -u 1")
            output, _ = process.communicate(NEW, timeout=60)
            self.assertEqual(process.returncode, 1, output)
            lines = output.decode().splitlines()
            self.assertEqual(len(lines), 1 if command == "add-password" else 0, lines)
            self.assertTrue(all("did not take the new password" in line for line in lines))

    def test_a_daemon_that_hangs(self) -> None:
        self.daemon.send_signal(signal.SIGSTOP)
        self.addCleanup(self.daemon.send_signal, signal.SIGCONT)
        processes = [start_helper(command) for command in STAGES]
        for process in processes:
            assert process.stdin
            process.stdin.write(PASSWORD)
            process.stdin.close()

        self.assert_ends(*processes)


if __name__ == "__main__":
    unittest.main()
