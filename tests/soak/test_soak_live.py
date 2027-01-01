"""`scripts/soak_live.py` with the real daemon, a faster clock and faults from outside.

`TEST_CIFRAD` and `TEST_CIFRA` hold the paths of the two programs.
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = ROOT / "scripts" / "soak_live.py"
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests" / "interop")]
os.environ.setdefault("TEST_DAEMON", os.environ["TEST_CIFRAD"])

from harness import LOGIN, SERVICE, Client  # noqa: E402
from jeepney.bus_messages import message_bus  # noqa: E402
from soak_live import CHECK, PASSWORD, ROUND  # noqa: E402

# A round each 0.25 seconds of the test, and a kill each 8 seconds.
SPEED = 600


# `soak_live.py`, which ends when Cifra did a change and the ledger does not know it yet.
ENDS_AFTER_A_CHANGE = """
import os, sys
sys.path[:0] = [".", "../tests/interop"]
import soak_live
kind = sys.argv.pop(1)
call, command = soak_live.Client.call, soak_live.Live.command

def end_after_call(self, path, interface, member, *body):
    answer = call(self, path, interface, member, *body)
    if kind == "item" and member in ("CreateItem", "SetSecret", "Set", "Delete"):
        os._exit(9)
    return answer

def end_after_command(self, *options, **given):
    status = command(self, *options, **given)
    if kind == "password" and options[0] == "add-password":
        os._exit(9)
    return status

soak_live.Client.call = end_after_call
soak_live.Live.command = end_after_command
sys.exit(soak_live.main())
"""


class Soak(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.process: subprocess.Popen[str] | None = None
        self.addCleanup(self.stop)

    def start(self, *options: str, program: str = "") -> None:
        """Start the run, with another program for the daemon if there is one."""
        command = [sys.executable, "-B", str(SCRIPT), "live", "--root", str(self.root)]
        command += ["--speed", str(SPEED), "--kdf-memory", "64", *options]
        self.process = subprocess.Popen(
            command,
            env=os.environ | ({"TEST_CIFRAD": program} if program else {}),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def stop(self) -> None:
        if self.process:
            self.process.terminate()
            self.process.communicate(timeout=30)
            self.process = None

    def ledger(self) -> dict[str, Any]:
        try:
            return json.loads((self.root / "ledger.json").read_text())
        except FileNotFoundError:
            return {"rounds": 0, "changes": 0, "kills": 0}

    def edit(self, **changes: Any) -> None:
        file = self.root / "ledger.json"
        file.write_text(json.dumps(json.loads(file.read_text()) | changes))

    def jump(self, seconds: int, **changes: Any) -> None:
        """Set the running time, with the rounds and the checks that belong to it."""
        counts = {"rounds": seconds // ROUND + 1, "verifies": seconds // CHECK}
        self.edit(seconds=seconds, **counts, **changes)

    def wait(self, is_ready: Callable[[dict[str, Any]], bool], seconds: float = 60) -> None:
        assert self.process
        end = time.monotonic() + seconds
        while not is_ready(self.ledger()):
            if self.process.poll() is not None or time.monotonic() > end:
                self.fail(f"{self.process.poll()}: {self.report()}")

            time.sleep(0.02)

    def report(self) -> str:
        fault = self.root / "fault.json"

        if fault.exists():
            return fault.read_text()

        return str({name: value for name, value in self.ledger().items() if name != "entries"})

    def files(self) -> dict[str, tuple[int, int, int]]:
        found = {}
        for path in self.root.rglob("*"):
            status = path.lstat()
            found[str(path)] = status.st_ino, status.st_size, status.st_mtime_ns

        return found

    def finish(self, seconds: float = 60) -> tuple[int, str]:
        assert self.process
        try:
            output = self.process.communicate(timeout=seconds)[0]
        except subprocess.TimeoutExpired:
            log = (self.root / "daemon.log").read_text()
            self.fail(f"the program goes on: {self.report()}\n{log}")

        status = self.process.returncode
        self.process = None

        return status, output

    def daemon(self) -> int:
        """The daemon of this run."""
        assert self.process
        children = Path(f"/proc/{self.process.pid}/task/{self.process.pid}/children")
        for child in children.read_text().split():
            if Path(f"/proc/{child}/comm").read_text().strip() == "cifrad":
                return int(child)

        self.fail("no daemon runs")

    def client(self) -> Client:
        """A connection to the bus of the run, when the daemon has its name."""
        client = Client(f"unix:path={self.root}/runtime/dbus/socket")
        self.addCleanup(client.close)
        end = time.monotonic() + 60
        while not client.connection.send_and_get_reply(message_bus.NameHasOwner(SERVICE)).body[0]:
            self.assertLess(time.monotonic(), end, self.report())
            time.sleep(0.02)

        return client

    def run_until(self, rounds: int, *options: str, program: str = "") -> None:
        self.start(*options, program=program)
        self.wait(lambda ledger: ledger["rounds"] >= rounds)

    def run_without_kills(self, *options: str) -> None:
        """Go on until a round of a run that has its kills and its changes of the password.

        A test that uses the daemon from outside would else meet a planned kill.
        """
        self.run_until(1, *options)
        self.stop()
        self.edit(
            kills=28, killed_writes=14, killed_waits=8, ended_waits=28, changes=4, killed_changes=2
        )
        self.run_until(self.ledger()["rounds"] + 2, *options)

    def assert_fault(self, name: str, text: str = "") -> dict[str, Any]:
        """The run ends for good with this class, and a new start changes no file."""
        fault = self.assert_first_fault(name, text)
        before = self.files()
        self.start()
        self.assertEqual(self.finish()[0], 1)
        self.assertEqual(self.files(), before)

        return fault

    def assert_first_fault(self, name: str, text: str) -> dict[str, Any]:
        status, output = self.finish()
        fault = json.loads((self.root / "fault.json").read_text())
        self.assertEqual((status, fault["class"]), (1, name), (output, fault))
        self.assertIn(text, fault["error"])
        ledger = self.ledger()
        for secret in filter(None, (ledger["password"], ledger["next_password"])):
            self.assertNotIn(secret, json.dumps(fault) + output)

        return fault

    # A run that goes on

    def test_a_kill_of_the_program_at_any_time(self) -> None:
        rounds = 0
        for number in range(6):
            self.start()
            self.wait(lambda ledger, rounds=rounds: ledger["rounds"] > rounds)
            self.stop_hard(0.07 * number)
            rounds = self.ledger()["rounds"]

        self.run_until(rounds + 3)
        self.stop()
        self.assertFalse((self.root / "fault.json").exists(), self.report())

    def test_a_kill_of_the_program_in_a_change_of_the_password(self) -> None:
        self.run_until(1)
        self.stop()
        # With and without a planned kill of the daemon inside the change.
        for killed in (1, 0):
            for number in range(3):
                with self.subTest(killed=killed, number=number):
                    self.jump(2 * PASSWORD, changes=1, killed_changes=killed)
                    self.start()
                    self.wait(lambda ledger: bool(ledger["next_password"]))
                    self.stop_hard(0.03 * number)
                    self.assertTrue(self.ledger()["next_password"], "the change was over")
                    self.run_until(self.ledger()["rounds"] + 2)
                    self.stop()
                    self.assertFalse((self.root / "fault.json").exists(), self.report())

    def test_the_kills_in_a_write(self) -> None:
        self.run_until(1)
        self.stop()
        # Each check is due and no round is, so one kill follows the other.
        due = {"seconds": 40 * CHECK, "verifies": 0, "rounds": 40 * CHECK // ROUND + 1}
        self.edit(kills=0, killed_writes=0, writes=[], **due)
        self.start()
        self.wait(lambda ledger: ledger["kills"] >= 12, 120)
        ledger = self.ledger()
        self.stop()
        writes = [write for write in ledger["writes"] if write["is_there"] is not None]
        self.assertGreaterEqual(ledger["killed_writes"], 5, writes)
        self.assertEqual(len(writes), ledger["killed_writes"])
        # Each other kill comes while a client waits at a prompt.
        self.assertGreaterEqual(ledger["killed_waits"], 4)
        # The unlock after each start ends the wait of another client.
        self.assertGreaterEqual(ledger["ended_waits"], 12)
        found = {(write["step"], write["is_there"]) for write in writes}
        # A change is there from its rename on.
        self.assertLessEqual({("history", False), ("rename", True)}, found)
        self.assertNotIn(("rename", False), found)
        self.assertIn("new file", {step for step, _ in found})

    def test_an_unlock_that_ends_no_wait(self) -> None:
        """A daemon that gives no prompt for a locked keyring adds nothing to the count."""
        self.start_changed('soak_live.Live.wait_at_prompt = lambda self, client: "/"')
        self.wait(lambda ledger: ledger["rounds"] >= 1)
        self.stop()
        self.assertEqual(self.ledger()["ended_waits"], 0)

    def test_the_evidence_of_a_lost_creation(self) -> None:
        self.run_until(1)
        self.stop()
        # The program ended after a kill and before its comparison. The creation never came.
        number = str(self.ledger()["next_number"])
        new = {"secret": 0, "attributes": 0}
        entry = {"acknowledged": None, "path": "", "is_pending": True, "pending": new}
        write = {"item": int(number), "seconds": 0, "step": "history", "change": new}
        self.edit(
            entries=self.ledger()["entries"] | {number: entry},
            next_number=int(number) + 1,
            writes=[write | {"is_there": None}],
        )
        self.run_until(self.ledger()["rounds"] + 1)
        self.assertIs(self.ledger()["writes"][0]["is_there"], False)

    def stop_hard(self, seconds: float) -> None:
        """Kill the program and its children, as a lost power does for them."""
        assert self.process
        time.sleep(seconds)
        children = Path(f"/proc/{self.process.pid}/task/{self.process.pid}/children")
        pids = [int(child) for child in children.read_text().split()]
        self.process.kill()
        for pid in pids:
            os.kill(pid, signal.SIGKILL)

        # The bus holds the same output, so this waits for the bus too.
        self.process.communicate()
        self.process = None

    def test_a_kill_between_an_answer_and_its_note(self) -> None:
        self.run_until(2)
        self.stop()
        for name in ("item", "password", "item", "password"):
            with self.subTest(name):
                if name == "password":
                    # A change without a kill of the daemon is the next act.
                    self.jump(PASSWORD, changes=0, killed_changes=0)

                command = [sys.executable, "-B", "-c", ENDS_AFTER_A_CHANGE, name, "live"]
                command += ["--root", str(self.root), "--speed", str(SPEED), "--kdf-memory", "64"]
                process = subprocess.Popen(
                    command, cwd=SCRIPT.parent, stdout=subprocess.DEVNULL, start_new_session=True
                )
                self.assertEqual(process.wait(60), 9, self.report())
                # Its bus and its daemon still run.
                os.killpg(process.pid, signal.SIGKILL)

                new = self.ledger()["next_password"]
                self.run_until(self.ledger()["rounds"] + 2)
                self.stop()
                self.assertFalse((self.root / "fault.json").exists(), self.report())
                if name == "password":
                    # The old password still opens the store, but the run goes on with the new one.
                    self.assertEqual(self.ledger()["password"], new)

    def test_a_password_that_the_store_already_has(self) -> None:
        self.run_until(1)
        self.stop()
        password = self.ledger()["password"]
        self.edit(password="lost", next_password=password)
        self.run_until(self.ledger()["rounds"] + 1)
        self.stop()
        self.assertEqual(self.ledger()["password"], password)

    def test_a_slow_answer_adds_no_password(self) -> None:
        self.run_until(1)
        self.stop()
        before = self.ledger()
        # A change that never reached the store. The daemon opens with the old password, and its
        # answer comes too late.
        self.edit(next_password="synthetic")
        self.start_changed("""
unlock, late = soak_live.Live.unlock, []
def slow_unlock(self, password):
    is_open = unlock(self, password)
    if is_open and not late:
        late.append(1)
        raise TimeoutError
    return is_open
soak_live.Live.unlock = slow_unlock
""")
        self.wait(lambda ledger: ledger["rounds"] > before["rounds"])
        after = self.ledger()
        self.stop()
        self.assertTrue(after["slow"])
        self.assertEqual(
            (after["changes"], after["password"]), (before["changes"], before["password"])
        )

    def test_a_stop_adds_no_time(self) -> None:
        self.run_until(3)
        self.stop()
        before = self.ledger()["seconds"]
        time.sleep(3)
        self.start()
        self.wait(lambda ledger: ledger["seconds"] > before)
        # 3 seconds of a stop would count as half an hour.
        self.assertLess(self.ledger()["seconds"] - before, 3 * SPEED * 0.9)
        self.stop()

    def test_a_full_count_ends(self) -> None:
        self.run_until(2)
        self.stop()
        # On a busy machine, a kill aimed at a write or at a change of the password can come after the
        # answer, and the run then goes on for hours of its own time. So the last acts here need none.
        full: dict[str, Any] = {"kills": 27, "killed_writes": 14, "changes": 3, "killed_changes": 2}
        full |= {"killed_waits": 8, "ended_waits": 27}
        full["writes"] = [
            {"item": 0, "seconds": 0, "step": step, "change": None, "is_there": True}
            for step in ("history", "new file", "rename")
        ]
        # The last check and its kill are at 48 hours.
        self.jump(48 * 3600 - 100, **full, daemons=[{"seconds": 6 * 3600}])
        self.start()
        status, output = self.finish()
        self.assertEqual(status, 0, output + self.report())
        ledger = self.ledger()
        self.assertGreaterEqual(ledger["seconds"], 48 * 3600)
        self.assertGreaterEqual(ledger["kills"], 28)
        self.assertGreaterEqual(ledger["changes"], 4)
        self.assertGreaterEqual(ledger["killed_changes"], 2)
        before = self.files()
        self.start()
        self.assertEqual(self.finish()[0], 0)
        self.assertEqual(self.files(), before)

        command = [sys.executable, "-B", str(SCRIPT), "report", "--root", str(self.root)]
        text = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout
        self.assertIn("kills: 28 of 28", text)
        self.assertNotIn(ledger["password"], text)

    def test_a_slow_daemon_is_no_fault(self) -> None:
        self.run_without_kills("--call-limit", "1", "--patience", "20")
        daemon = self.daemon()
        os.kill(daemon, signal.SIGSTOP)
        time.sleep(3)
        os.kill(daemon, signal.SIGCONT)
        rounds = self.ledger()["rounds"]
        self.wait(lambda ledger: ledger["rounds"] > rounds + 2)
        self.stop()
        self.assertTrue(self.ledger()["slow"])
        self.assertFalse((self.root / "fault.json").exists(), self.report())

    def test_another_build_needs_a_new_root(self) -> None:
        self.run_until(1)
        self.stop()
        before = self.files()
        self.start("--commit", "another")
        status, output = self.finish()
        self.assertEqual(status, 1)
        self.assertIn("for a new run", output)
        self.assertEqual(self.files(), before)

    def test_a_second_program(self) -> None:
        self.run_until(1)
        first, self.process = self.process, None
        self.start()
        status, output = self.finish()
        self.process = first
        self.assertEqual(status, 1)
        self.assertIn("another program uses", output)
        self.assertNotIn("Traceback", output)

    # Faults of Cifra

    def test_a_changed_byte(self) -> None:
        self.run_without_kills()
        self.stop()
        file = self.root / "data/cifra/login.collection"
        data = bytearray(file.read_bytes())
        data[len(data) // 2] ^= 1
        file.write_bytes(data)
        self.start()
        self.assert_fault("cifra")

    def test_a_fault_of_a_key_file(self) -> None:
        """An unlock repairs the pair, so the report before it has to show the fault."""
        self.run_until(1)
        self.stop()
        keys, copy = (self.root / "data/cifra" / name for name in ("keys", "keys.copy"))
        whole, old = keys.read_bytes(), copy.read_bytes()
        broken = bytes([whole[0], whole[1] ^ 1]) + whole[2:]
        # A new password gives the pair new bytes, and `old` is whole.
        self.jump(PASSWORD, changes=0, killed_changes=0)
        self.start()
        self.wait(lambda ledger: ledger["changes"] == 1 and not ledger["is_changing"])
        self.stop()
        ledger, whole = self.ledger(), keys.read_bytes()
        for name, file, data, is_changing in (
            ("a lost copy", copy, None, True),
            ("a broken copy", copy, broken, True),
            ("a broken file", keys, broken, True),
            ("an old copy without a change", copy, old, False),
            ("an old copy after a change", copy, old, True),
        ):
            with self.subTest(name):
                (self.root / "fault.json").unlink(missing_ok=True)
                self.edit(**ledger | {"is_changing": is_changing})
                keys.write_bytes(whole)
                copy.write_bytes(whole)
                file.unlink() if data is None else file.write_bytes(data)
                self.start()
                if name == "an old copy after a change":
                    self.wait(lambda found: found["rounds"] > ledger["rounds"] + 1)
                    self.stop()
                else:
                    self.assert_first_fault("cifra", "`cifra status` exited with 6")

    def test_a_changed_property(self) -> None:
        for name, value in (("Label", ("s", "another")), ("", None)):
            with self.subTest(name or "content type"):
                self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                self.run_without_kills()
                client = self.client()
                for item in client.get(LOGIN, "Collection", "Items")[1]:
                    if value:
                        client.set(item, "Item", name, value)
                    else:
                        session = client.open_session()
                        same = client.read(session, item)
                        secret = session.seal(same, "text/another")
                        client.item(item, "SetSecret", "(oayays)", secret)

                self.assert_fault("cifra", "has the label and the type")

    def test_a_changed_time(self) -> None:
        for name in ("created", "modified"):
            with self.subTest(name):
                self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                self.run_without_kills()
                self.stop()
                entries = self.ledger()["entries"]
                for entry in entries.values():
                    entry[name] = [time_ - 100 if time_ else time_ for time_ in entry[name]]

                known = [entry for entry in entries.values() if entry[name][1]]
                self.assertTrue(known, entries)
                self.edit(entries=entries)
                self.start()
                self.assert_fault("cifra", name)

    def test_a_loss_after_the_last_kill(self) -> None:
        """No act follows the last change of the password, and its loss is a fault."""
        self.run_until(1)
        self.stop()
        full = {"kills": 28, "killed_writes": 14, "killed_waits": 8, "changes": 3}
        full |= {"killed_changes": 1, "ended_waits": 28}
        writes = [
            {"item": 0, "seconds": 0, "step": step, "change": None, "is_there": True}
            for step in ("history", "new file", "rename")
        ]
        self.jump(48 * 3600, **full, writes=writes, daemons=[{"seconds": 6 * 3600}])
        self.edit(verifies=30, rounds=2000)
        self.start_changed("""
from harness import LOGIN
change = soak_live.Live.change_password
def lose(self):
    change(self)
    with self.client() as client:
        client.item(client.get(LOGIN, "Collection", "Items")[1][0], "Delete")
soak_live.Live.change_password = lose
""")
        self.assert_fault("cifra", "item")

    def test_a_wait_that_never_ends(self) -> None:
        self.run_until(1, "--patience", "4")
        self.stop()
        # The client asks for its prompt and never begins to wait, so the daemon has nobody to tell.
        self.start_changed(
            """
def ask(self, client):
    return client.service("Unlock", "ao", [soak_live.LOGIN])[1]
soak_live.Live.wait_at_prompt = ask
""",
            "--patience",
            "4",
        )
        self.assert_first_fault("cifra", "the unlock ended no wait")

    def test_a_password_that_never_arrives(self) -> None:
        self.run_until(1, "--patience", "4")
        self.stop()
        self.jump(2 * PASSWORD, changes=1, killed_changes=0)
        program = self.change_cifra('[ "$1" != add-password ] || exit 8')
        self.start_changed(f"{program}; soak_live.HELPER_LIMIT = 1", "--patience", "4")
        self.assert_first_fault("cifra", "no answer in 4.0 s: add-password")

    def test_a_lost_item(self) -> None:
        self.run_without_kills()
        client = self.client()
        client.item(client.get(LOGIN, "Collection", "Items")[1][0], "Delete")
        self.assert_fault("cifra")

    def test_a_removed_item_that_comes_back(self) -> None:
        self.run_without_kills()
        client = self.client()
        session = client.open_session()
        client.create(session, "synthetic", {"number": "100000", "version": "0"}, b"secret")
        self.assert_fault("cifra", "item 100000")

    def test_a_keyring_that_locks_itself(self) -> None:
        self.run_without_kills()
        self.client().service("Lock", "ao", [LOGIN])
        # A lock inside a round shows in another way than one between two rounds.
        error = self.assert_fault("cifra")["error"]
        self.assertTrue("IsLocked" in error or "keyring locked" in error, error)

    def test_an_abort(self) -> None:
        self.run_without_kills()
        os.kill(self.daemon(), signal.SIGABRT)
        self.assertEqual(self.assert_fault("cifra")["daemon"], -signal.SIGABRT)

    def test_a_fault_before_a_stop(self) -> None:
        # With this clock, the program waits for some seconds between two rounds.
        self.run_without_kills("--speed", "60")
        # The daemon dies in that time.
        self.end_and_stop(signal.SIGABRT)
        self.assertEqual(self.assert_fault("cifra")["daemon"], -signal.SIGABRT)

    def end_and_stop(self, sent: signal.Signals) -> None:
        """End the daemon, and stop the program before it can see that."""
        assert self.process
        daemon = self.daemon()
        self.process.send_signal(signal.SIGSTOP)
        os.kill(daemon, sent)
        self.process.terminate()
        self.process.send_signal(signal.SIGCONT)

    def test_a_stop_while_the_marker_is_written(self) -> None:
        self.run_without_kills("--call-limit", "1", "--patience", "3")
        os.kill(self.daemon(), signal.SIGSTOP)
        assert self.process
        # The evidence of a daemon that hangs takes some seconds.
        time.sleep(5)
        self.process.terminate()
        self.assert_fault("cifra", "no answer")

    def test_a_crash_by_the_kernel(self) -> None:
        for sent in (signal.SIGSEGV, signal.SIGBUS):
            with self.subTest(sent):
                self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                self.run_without_kills()
                daemon = self.daemon()
                # The first signal only takes the handler of Rust away.
                with suppress(ProcessLookupError):
                    for _ in range(100):
                        os.kill(daemon, sent)
                        time.sleep(0.01)

                self.assertEqual(self.assert_fault("cifra")["daemon"], -sent)

    def test_an_exit_status(self) -> None:
        # Without its line about a signal, also the status 0 is a fault of the daemon.
        for status in (0, 1):
            with self.subTest(status):
                self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                program = self.root / "cifrad"
                program.write_text(f"#!/bin/sh\nexit {status}\n")
                program.chmod(0o755)
                self.start(program=str(program))
                self.assertEqual(self.finish()[0], 1)
                fault = json.loads((self.root / "fault.json").read_text())
                self.assertEqual((fault["class"], fault["daemon"]), ("cifra", status), fault)

    def test_a_helper_that_fails_at_once(self) -> None:
        self.run_until(1)
        self.stop()
        # The next change has a planned kill, so it does not go through the usual command.
        self.jump(2 * PASSWORD, changes=1, killed_changes=0)
        self.start_changed(self.change_cifra('[ "$1" != add-password ] || exit 2'))
        self.assert_first_fault("cifra", "exited with 2")

    def change_cifra(self, line: str) -> str:
        """Put a line of the shell before `cifra`, and return the change for `start_changed`."""
        program = self.root / "cifra"
        program.write_text(f'#!/bin/sh\n{line}\nexec {os.environ["TEST_CIFRA"]} "$@"\n')
        program.chmod(0o755)
        self.edit(programs=[self.ledger()["programs"][0], str(program)])

        return f"import os; os.environ['TEST_CIFRA'] = {str(program)!r}"

    def test_the_log_before_a_restart(self) -> None:
        self.run_until(1)
        self.stop()
        (self.root / "daemon.log").write_text("synthetic line")
        self.run_until(self.ledger()["rounds"] + 1)
        os.kill(self.daemon(), signal.SIGABRT)
        self.assertIn("synthetic line", self.assert_fault("cifra")["old_log"])

    def test_a_daemon_that_never_answers(self) -> None:
        self.run_without_kills("--call-limit", "1", "--patience", "3")
        os.kill(self.daemon(), signal.SIGSTOP)
        self.assert_fault("cifra", "no answer")

    def test_the_memory_of_a_new_password(self) -> None:
        self.run_until(1)
        self.stop()
        kills = {"kills": 28, "killed_writes": 14, "killed_waits": 8, "killed_changes": 2}
        kills["ended_waits"] = 28
        self.jump(PASSWORD - 40 * 60, changes=0, **kills)
        # A new password takes 128 KiB with this cost, and 512 KiB with the usual one.
        self.start_changed("soak_live.MOST_GROWTH_KIB = 64; soak_live.STEPS = ()")
        self.wait(lambda ledger: bool(ledger["daemons"][-1]["settled"]))
        self.assertEqual(self.ledger()["changes"], 0)
        self.wait(lambda ledger: ledger["changes"] == 1)
        rounds = self.ledger()["rounds"]
        self.wait(lambda ledger: ledger["rounds"] > rounds + 20)
        self.stop()

    def test_a_growth_of_the_descriptors(self) -> None:
        self.run_without_kills()
        self.wait(lambda ledger: bool(ledger["daemons"][-1]["settled"]))
        # Each open connection takes one descriptor of the daemon for 5 seconds.
        count = self.ledger()["rounds"]
        clients = self.enterContext(Holders(self.root / "runtime/cifra/control"))
        self.assertGreater(clients.hold(8), 0)
        self.assert_fault("cifra", "the daemon grew")
        self.assertGreaterEqual(self.ledger()["rounds"], count)

    def test_a_growth_of_the_memory(self) -> None:
        self.run_without_kills()
        self.wait(lambda ledger: bool(ledger["daemons"][-1]["settled"]))
        clients = [self.client() for _ in range(4)]
        for client in clients:
            for _ in range(4000):
                client.open_session()

        fault = self.assert_fault("cifra", "the daemon grew")
        self.assertIsNone(fault["daemon"])

    # Faults of something else

    def test_a_signal_from_outside(self) -> None:
        for sent, status in (
            (signal.SIGKILL, -signal.SIGKILL),
            (signal.SIGHUP, -signal.SIGHUP),
            (signal.SIGTERM, 0),
            (signal.SIGINT, 0),
        ):
            with self.subTest(sent):
                self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                self.run_without_kills()
                os.kill(self.daemon(), sent)
                self.assertEqual(self.assert_fault("infrastructure")["daemon"], status)

    def test_a_stop_of_each_process(self) -> None:
        """`systemctl kill` and the end of the machine send one signal to all of them."""
        self.run_without_kills()
        for number in range(8):
            with self.subTest(number):
                assert self.process
                time.sleep(0.05 * number)
                children = Path(f"/proc/{self.process.pid}/task/{self.process.pid}/children")
                # The others see the signal first.
                for process in (*children.read_text().split(), self.process.pid):
                    with suppress(ProcessLookupError):
                        os.kill(int(process), signal.SIGTERM)

                status, output = self.finish()
                self.assertEqual(status, 0, output + self.report())
                self.run_until(self.ledger()["rounds"] + 1)

    def test_a_slow_comparison_on_a_full_disk(self) -> None:
        self.run_without_kills()
        self.stop()
        # The ledger takes no write, and then the daemon gives no answer.
        self.start_changed(
            """
save = soak_live.Live.save
def full(self):
    if self.state.rounds > before + 1:
        soak_live.Run.compare = late
        raise soak_live.HarnessError("cannot write the ledger: No space left on device")
    save(self)
def late(self):
    raise TimeoutError
soak_live.Live.save = full
soak_live.FULL = 1 << 60
""".replace("before", str(self.ledger()["rounds"]))
        )
        fault = self.assert_first_fault("infrastructure", "No space")
        self.assertFalse(fault["is_compared"])

    def test_a_marker_that_fails_at_first(self) -> None:
        self.run_without_kills()
        # Nothing can write here for a while, as after a kill for memory.
        place = self.root / ".fault.json.new"
        place.mkdir()
        os.kill(self.daemon(), signal.SIGABRT)
        time.sleep(3)
        place.rmdir()
        self.assert_fault("cifra")

    def test_a_marker_without_an_output(self) -> None:
        self.run_without_kills()
        assert self.process and self.process.stdout
        # When memory is short, a line for the journal fails like the marker.
        self.process.stdout.close()
        place = self.root / ".fault.json.new"
        place.mkdir()
        os.kill(self.daemon(), signal.SIGABRT)
        time.sleep(3)
        place.rmdir()
        self.process.wait(30)
        self.process = None
        self.assertIn('"class": "cifra"', self.report())

    def test_an_error_of_the_program(self) -> None:
        self.run_without_kills()
        # The ledger cannot be replaced, and the marker still can be written.
        while not (self.root / ".ledger.json.new").is_dir():
            with suppress(FileExistsError):
                (self.root / ".ledger.json.new").mkdir()

        self.assert_fault("harness", "cannot write the ledger")

    def start_changed(self, change: str, *options: str) -> None:
        """Start the program after a change of its code."""
        program = "import sys; sys.path[:0] = ['.', '../tests/interop']; import soak_live\n"
        program += f"{change}\nsys.exit(soak_live.main())"
        command = [sys.executable, "-B", "-c", program, "live", "--root", str(self.root)]
        command += ["--speed", str(SPEED), "--kdf-memory", "64", *options]
        self.process = subprocess.Popen(
            command,
            cwd=SCRIPT.parent,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def test_a_defect_of_the_program(self) -> None:
        self.run_until(1)
        self.stop()
        self.start_changed("soak_live.Live.measure = lambda self: int('synthetic')")
        self.assert_fault("harness", "synthetic")

    def test_no_evidence(self) -> None:
        self.run_without_kills()
        self.stop()
        rounds = self.ledger()["rounds"]
        # The marker comes without it, and names no other class without proof.
        self.start_changed("soak_live.Live.evidence = lambda self, error: int('synthetic')")
        self.wait(lambda ledger: ledger["rounds"] > rounds)
        os.kill(self.daemon(), signal.SIGKILL)
        self.assert_fault("cifra", "")

    def test_an_end_by_the_system(self) -> None:
        # What systemd gives to `ExecStopPost`.
        for result, status, name in (
            ("success", "0", ""),
            ("exit-code", "1", ""),
            ("signal", "KILL", "infrastructure"),
            ("oom-kill", "KILL", "infrastructure"),
            # At a stop, a slow answer of Cifra is no proof of a fault. The next start goes on.
            ("timeout", "KILL", ""),
            ("core-dump", "SEGV", "harness"),
        ):
            with self.subTest(result):
                fault = self.root / "fault.json"
                fault.unlink(missing_ok=True)
                given = {"SERVICE_RESULT": result, "EXIT_STATUS": status}
                command = [sys.executable, "-B", str(SCRIPT), "ended", "--root", str(self.root)]
                subprocess.run(command, env=os.environ | given, check=True)
                found = json.loads(fault.read_text())["class"] if fault.exists() else ""
                self.assertEqual(found, name)


class Holders:
    """Connections to the control socket that send no request."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.process: subprocess.Popen[str] | None = None

    def __enter__(self) -> "Holders":
        return self

    def hold(self, count: int) -> int:
        """Hold some connections, and replace each one that the daemon closes."""
        program = (
            "import socket, sys, time\n"
            "def dial():\n"
            "    client = socket.socket(socket.AF_UNIX); client.connect(sys.argv[1])\n"
            "    return client\n"
            "held = [dial() for _ in range(int(sys.argv[2]))]\n"
            "print('ready', flush=True)\n"
            "while True:\n"
            "    time.sleep(1); held = held[1:] + [dial()]\n"
        )
        self.process = subprocess.Popen(
            [sys.executable, "-c", program, str(self.path), str(count)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        assert self.process.stdout

        return len(self.process.stdout.readline())

    def __exit__(self, *_: object) -> None:
        if self.process:
            self.process.kill()
            self.process.communicate()


if __name__ == "__main__":
    unittest.main()
