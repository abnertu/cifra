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

from harness import LOGIN, Client  # noqa: E402
from soak_live import CHECK, FULL, MIB, PASSWORD, ROUND, classify  # noqa: E402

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

    def start(self, *options: str) -> None:
        command = [sys.executable, "-B", str(SCRIPT), "live", "--root", str(self.root)]
        command += ["--speed", str(SPEED), "--kdf-memory", "64", *options]
        self.process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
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
        client = Client(f"unix:path={self.root}/runtime/dbus/socket")
        self.addCleanup(client.close)

        return client

    def run_until(self, rounds: int, *options: str) -> None:
        self.start(*options)
        self.wait(lambda ledger: ledger["rounds"] >= rounds)

    def assert_fault(self, name: str, text: str = "") -> dict[str, Any]:
        """The run ends for good with this class, and a new start changes no file."""
        status, output = self.finish()
        fault = json.loads((self.root / "fault.json").read_text())
        self.assertEqual((status, fault["class"]), (1, name), (output, fault))
        self.assertIn(text, fault["error"])
        ledger = self.ledger()
        for secret in filter(None, (ledger["password"], ledger["next_password"])):
            self.assertNotIn(secret, json.dumps(fault) + output)

        before = self.files()
        self.start()
        self.assertEqual(self.finish()[0], 1)
        self.assertEqual(self.files(), before)

        return fault

    # A run that goes on

    def test_a_kill_of_the_program_at_any_time(self) -> None:
        rounds = 0
        for number in range(6):
            self.start()
            self.wait(lambda ledger, rounds=rounds: ledger["rounds"] > rounds)
            self.stop_hard(0.07 * number)
            if number < 4:
                # The next act is a change of the password, so a kill of the program meets one.
                self.jump((self.ledger()["changes"] + 1) * PASSWORD)

            rounds = self.ledger()["rounds"]

        self.run_until(rounds + 3)
        self.assertGreater(self.ledger()["changes"], 0)
        self.stop()
        self.assertFalse((self.root / "fault.json").exists(), self.report())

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
        full = {"kills": 27, "changes": 3, "killed_changes": 1}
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
        self.run_until(2, "--call-limit", "1", "--patience", "20")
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
        self.assertIn("new root", output)
        self.assertEqual(self.files(), before)

    # Faults of Cifra

    def test_a_changed_byte(self) -> None:
        self.run_until(2)
        self.stop()
        file = self.root / "data/cifra/login.collection"
        data = bytearray(file.read_bytes())
        data[len(data) // 2] ^= 1
        file.write_bytes(data)
        self.start()
        self.assert_fault("cifra")

    def test_a_lost_item(self) -> None:
        self.run_until(2)
        client = self.client()
        client.item(client.get(LOGIN, "Collection", "Items")[1][0], "Delete")
        self.assert_fault("cifra")

    def test_a_removed_item_that_comes_back(self) -> None:
        self.run_until(2)
        client = self.client()
        session = client.open_session()
        client.create(session, "synthetic", {"number": "100000", "version": "0"}, b"secret")
        self.assert_fault("cifra", "item 100000")

    def test_a_keyring_that_locks_itself(self) -> None:
        self.run_until(2)
        self.client().service("Lock", "ao", [LOGIN])
        # A lock inside a round shows in another way than one between two rounds.
        error = self.assert_fault("cifra")["error"]
        self.assertTrue("IsLocked" in error or "keyring locked" in error, error)

    def test_an_abort(self) -> None:
        self.run_until(2)
        os.kill(self.daemon(), signal.SIGABRT)
        self.assertEqual(self.assert_fault("cifra")["daemon"], -signal.SIGABRT)

    def test_a_daemon_that_never_answers(self) -> None:
        self.run_until(2, "--call-limit", "1", "--patience", "3")
        os.kill(self.daemon(), signal.SIGSTOP)
        self.assert_fault("cifra", "no answer")

    def test_a_growth_of_the_descriptors(self) -> None:
        self.start()
        self.wait(lambda ledger: bool(ledger["rounds"] and ledger["daemons"][-1]["settled"]))
        # Each open connection takes one descriptor of the daemon for 5 seconds.
        count = self.ledger()["rounds"]
        clients = self.enterContext(Holders(self.root / "runtime/cifra/control"))
        self.assertGreater(clients.hold(8), 0)
        self.assert_fault("cifra", "the daemon grew")
        self.assertGreaterEqual(self.ledger()["rounds"], count)

    def test_a_growth_of_the_memory(self) -> None:
        self.start()
        self.wait(lambda ledger: bool(ledger["rounds"] and ledger["daemons"][-1]["settled"]))
        clients = [self.client() for _ in range(4)]
        for client in clients:
            for _ in range(4000):
                client.open_session()

        fault = self.assert_fault("cifra", "the daemon grew")
        self.assertIsNone(fault["daemon"])

    # Faults of something else

    def test_a_signal_from_outside(self) -> None:
        for sent, status in ((signal.SIGKILL, -signal.SIGKILL), (signal.SIGTERM, 0)):
            with self.subTest(sent):
                self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                self.run_until(2)
                os.kill(self.daemon(), sent)
                self.assertEqual(self.assert_fault("infrastructure")["daemon"], status)

    def test_a_marker_that_fails_at_first(self) -> None:
        self.run_until(2)
        # Nothing can write here for a while, as after a kill for memory.
        place = self.root / ".fault.json.new"
        place.mkdir()
        os.kill(self.daemon(), signal.SIGABRT)
        time.sleep(3)
        place.rmdir()
        self.assert_fault("cifra")

    def test_a_marker_without_an_output(self) -> None:
        self.run_until(2)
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
        self.run_until(2)
        # The ledger cannot be replaced, and the marker still can be written.
        while not (self.root / ".ledger.json.new").is_dir():
            with suppress(FileExistsError):
                (self.root / ".ledger.json.new").mkdir()

        self.assert_fault("harness", "cannot write the ledger")

    # Evidence that a test cannot make without root

    def evidence(self, **changes: Any) -> dict[str, Any]:
        return {
            "is_harness": False,
            "daemon": None,
            "daemon_peak_kib": 300 * 1024,
            "bus": None,
            "memory_events": ({"oom_kill": 0}, {"oom_kill": 0}),
            "free": 100 * FULL,
            "store": MIB,
            **changes,
        }

    def test_the_classes(self) -> None:
        killed = {"daemon": -signal.SIGKILL, "memory_events": ({"oom_kill": 1}, {"oom_kill": 2})}
        rows: tuple[tuple[str, dict[str, Any]], ...] = (
            ("cifra", {}),
            ("infrastructure", killed),
            ("cifra", killed | {"daemon_peak_kib": 401 * 1024}),
            # Without the peak, nothing shows that the daemon was small.
            ("cifra", killed | {"daemon_peak_kib": 0}),
            *(("infrastructure", {"daemon": -one}) for one in (signal.SIGINT, signal.SIGHUP)),
            *(("cifra", {"daemon": -one}) for one in (signal.SIGSEGV, signal.SIGBUS)),
            ("cifra", {"daemon": 1}),
            ("infrastructure", {"daemon": 1, "bus": -signal.SIGKILL}),
            ("infrastructure", {"free": FULL - 1}),
            ("cifra", {"free": FULL - 1, "store": 200 * MIB}),
            ("cifra", {"free": FULL - 1, "daemon": 1}),
        )
        for name, changes in rows:
            with self.subTest(changes):
                self.assertEqual(classify(self.evidence(**changes)), name)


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
