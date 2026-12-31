#!/usr/bin/env python3
"""The long soak of gate 3: one store with synthetic secrets, until each condition holds.

`live` runs without an end, and goes on after a stop. It has a bus, a store and a daemon of its own
below the root. All its acts follow its running time, which is `CLOCK_MONOTONIC` while it runs. So
a stop, a suspend or a switched-off computer adds nothing.

The first fault ends the run for good. `live` then writes `fault.json` with the evidence, and each
later start ends at once. A new run needs a new root.

Exit status of `live`: 0 after a stop or a full count, 1 with a fault, 4 when the bus can belong to
somebody else. `TEST_CIFRAD` and `TEST_CIFRA` hold the paths of the two programs.
"""

import argparse
import fcntl
import json
import os
import random
import secrets
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, NoReturn

from gates import DAEMON_SECONDS, NEEDED
from soak import Client, DifferenceError, Entry, ForeignBusError, RemoteError, Run, Version

# The running time between two acts, in seconds.
ROUND = 150
CHECK = 80 * 60
PASSWORD = 9 * 3600
CHANGES_IN_ROUND = 5
ITEMS = 40
# A daemon has its usual size after this time. Later values are compared with that one.
SETTLED = 30 * 60
# In faster runs, the memory moved by 36 KiB after that time.
MOST_GROWTH_KIB = 1024
ROUNDS_ABOVE = 3
MIB = 1 << 20
MOST_ROOT = 256 * MIB
# A store with these few items is far smaller. A bigger one is a fault of Cifra.
MOST_STORE = 128 * MIB
MOST_DAEMON_KIB = 400 * 1024
FULL = 16 * MIB
# `cifra` waits 10 seconds for a step, and its helper for PAM ends after 20.
SHORTEST_LIMIT = 9.5
OUTSIDE = (signal.SIGKILL, signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

LEDGER, FAULT, DONE, RESERVE = "ledger.json", "fault.json", "done.json", "reserve"


class HarnessError(Exception):
    """A fault of this program."""


@dataclass
class Daemon:
    """The life of one daemon, and its size after each round."""

    seconds: float = 0
    # `RssAnon` in KiB, and the number of descriptors.
    first: tuple[int, int] | None = None
    highest: tuple[int, int] = (0, 0)
    last: tuple[int, int] = (0, 0)
    settled: tuple[int, int] | None = None
    rounds_above: int = 0


@dataclass
class State:
    """What `ledger.json` holds. All secrets in it are synthetic."""

    commit: str
    programs: list[str]
    speed: float
    seed: int
    password: str
    # The new password from before its change until the store showed which one it has.
    next_password: str | None = None
    is_kill_inside: bool = False
    # How long the last change without a kill took. A kill comes within this time.
    change_time: float = 0.3
    entries: dict[int, Entry] = field(default_factory=dict[int, Entry])
    # A number is never used again, so an item that comes back after its removal shows.
    next_number: int = 0
    seconds: float = 0
    rounds: int = 0
    kills: int = 0
    verifies: int = 0
    changes: int = 0
    killed_changes: int = 0
    slow: list[str] = field(default_factory=list[str])
    daemons: list[Daemon] = field(default_factory=list[Daemon])

    @staticmethod
    def load(path: Path) -> "State":
        """Read the ledger."""
        data = json.loads(path.read_text())

        def version(found: dict[str, int] | None) -> Version | None:
            return Version(**found) if found else None

        data["entries"] = {
            int(number): Entry(
                acknowledged=version(entry["acknowledged"]),
                path=entry["path"],
                is_pending=entry["is_pending"],
                pending=version(entry["pending"]),
            )
            for number, entry in data["entries"].items()
        }
        data["daemons"] = [Daemon(**daemon) for daemon in data["daemons"]]

        return State(**data)

    def lacks(self) -> list[str]:
        """The conditions of gate 3 that do not hold yet."""
        lacks = [name for name, least in NEEDED.items() if getattr(self, name) < least]
        if max((daemon.seconds for daemon in self.daemons), default=0) < DAEMON_SECONDS:
            lacks.append("daemon")

        return lacks


def write_synced(path: Path, data: Any) -> None:
    """Replace a file so that a crash leaves the old one or the new one."""
    new = path.with_name(f".{path.name}.new")
    with new.open("w") as file:
        json.dump(data, file, indent=2)
        file.flush()
        os.fsync(file.fileno())

    new.rename(path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def size(directory: Path) -> int:
    """The bytes of the files below a directory."""
    total = 0
    for folder, _, names in os.walk(directory):
        for name in names:
            try:
                total += os.lstat(Path(folder) / name).st_size
            except FileNotFoundError:
                # The daemon renames its files at each time.
                continue

    return total


def memory_events() -> dict[str, int]:
    """The counts of the control group, with `oom_kill`."""
    try:
        group = Path("/proc/self/cgroup").read_text().split("::", 1)[1].strip()
        text = Path(f"/sys/fs/cgroup{group}/memory.events").read_text()
    except (OSError, IndexError):
        return {}

    return {name: int(count) for name, count in map(str.split, text.splitlines())}


def classify(evidence: dict[str, Any]) -> str:
    """The class of a fault. A fault without proof of another class is one of Cifra."""
    if evidence["free"] < FULL and evidence["store"] < MOST_STORE and evidence["daemon"] is None:
        return "infrastructure"

    if evidence["is_harness"]:
        return "harness"

    before, after = evidence["memory_events"]
    daemon, bus = evidence["daemon"], evidence["bus"]
    killed = -signal.SIGKILL
    if killed in (daemon, bus) and after.get("oom_kill", 0) > before.get("oom_kill", 0):
        peak = evidence["daemon_peak_kib"]

        return "infrastructure" if peak and peak < MOST_DAEMON_KIB else "cifra"

    # `cifrad` ends with 0 only after a signal that asks it to end.
    if daemon == 0 or any(-one in (daemon, bus) for one in OUTSIDE):
        return "infrastructure"

    return "cifra"


class Live(Run):
    """The run that goes on."""

    def __init__(self, options: argparse.Namespace, state: State) -> None:
        super().__init__(options.root, state.seed, None)
        self.state = state
        self.speed = options.speed
        self.patience = options.patience
        self.start_limit = options.patience
        self.limit = options.call_limit
        self.ledger.entries = state.entries
        self.random = random.Random()
        self.began = time.monotonic()
        self.before = state.seconds
        self.events = memory_events()
        self.process: subprocess.Popen[bytes] | None = None
        self.peak = 0
        # Whether an error now is one of a call to Cifra or of a comparison.
        self.is_calling = False

    def now(self) -> float:
        """The running time."""
        return self.before + (time.monotonic() - self.began) * self.speed

    def save(self) -> None:
        """Write the ledger."""
        self.state.seconds = self.now()
        self.state.entries = self.ledger.entries
        try:
            write_synced(self.home / LEDGER, asdict(self.state))
        except OSError as error:
            raise HarnessError(f"cannot write the ledger: {error}") from error

    @contextmanager
    def client(self) -> Iterator[Client]:
        """A connection to the bus of this run, with the time limit of this run."""
        with super().client() as client:
            client.timeout = self.limit
            yield client

    # The calls

    def patient(self, name: str, act: Callable[[], None]) -> None:
        """Do an act again after a call without an answer in time. This is slow and no fault."""
        start, done = time.monotonic(), self.ledger.done
        while True:
            try:
                self.is_calling = True
                act()
                self.is_calling = False

                return
            except (TimeoutError, subprocess.TimeoutExpired) as error:
                if self.ledger.done > done:
                    start, done = time.monotonic(), self.ledger.done

                if time.monotonic() - start > self.patience:
                    raise DifferenceError(f"no answer in {self.patience} s: {name}") from error

                self.state.slow.append(f"{name} at {self.now():.0f} s")
                self.save()

    def command(self, *options: str, text: str = "", stage: str = "") -> int:
        """Run `cifra`, and return its exit status. A status that nobody expects is a fault."""
        environment = self.environment | ({"PAM_TYPE": stage} if stage else {})
        start = time.monotonic()
        result = subprocess.run(
            [os.environ["TEST_CIFRA"], *options],
            env=environment,
            input=text.encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=self.patience,
            check=False,
        )
        if result.returncode == 1 and time.monotonic() - start > min(self.limit, SHORTEST_LIMIT):
            raise TimeoutError

        if result.returncode not in (0, 5) or (result.returncode == 5 and not stage):
            raise DifferenceError(
                f"`cifra {options[0]}` exited with {result.returncode}: {result.stdout.decode()}"
            )

        return result.returncode

    def unlock(self, password: str) -> bool:
        """Open the keyring as the lock screen does."""
        return self.command("unlock", "--pam", text=password, stage="auth") == 0

    # The daemon

    def start(self) -> None:
        """Start a daemon, and open its keyring."""
        with self.client() as client:
            if self.owner(client) is not None:
                raise ForeignBusError("another process owns the name")

            with self.log.open("wb") as log:
                self.process = subprocess.Popen(
                    [os.environ["TEST_CIFRAD"]],
                    env=self.environment,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                )

            self.peak = 0
            self.life_began = self.now()
            self.state.daemons.append(Daemon())
            process = self.process
            self.patient("start", lambda: self.wait_for(process, client))

        self.patient("unlock", self.open)

    def open(self) -> None:
        """Open the keyring with the password of the ledger, and settle a change that was open."""
        state = self.state
        if state.next_password and self.unlock(state.next_password):
            state.password = state.next_password
            state.changes += 1
        elif not self.unlock(state.password):
            raise DifferenceError("no password of the ledger opens the store")

        # A kill inside counts with the old and with the new password after it.
        state.killed_changes += state.is_kill_inside
        state.next_password = None
        state.is_kill_inside = False
        self.save()

    def ended(self, patience: float = 0) -> int | None:
        """How the daemon ended, or `None` while it runs. This notes its highest memory."""
        process = self.process
        end = time.monotonic() + patience
        while process and process.returncode is None:
            number, status, usage = os.wait4(process.pid, os.WNOHANG)
            if number:
                self.peak = usage.ru_maxrss
                process.returncode = os.waitstatus_to_exitcode(status)
            elif time.monotonic() > end:
                break
            else:
                time.sleep(0.01)

        return process.returncode if process else None

    def kill(self) -> None:
        """Kill the daemon. One that died before is a fault."""
        assert self.process
        if (status := self.ended()) is not None:
            raise DifferenceError(f"the daemon ended with {status} before its kill")

        self.process.kill()
        self.process.wait()
        self.process = None

    # The acts

    def round(self, number: int) -> None:
        """Compare the keyring with the ledger, and change some items."""
        self.patient("round", self.call)
        self.patient("status", lambda: self.require("status"))
        self.measure()
        self.state.rounds += 1
        self.save()
        if (whole := size(self.home)) > MOST_ROOT:
            message = f"the root has {whole >> 20} MiB"

            raise (
                DifferenceError(message) if size(self.store) > MOST_STORE else HarnessError(message)
            )

    def require(self, *options: str) -> None:
        self.command(*options, text=self.state.password + "\n")

    def call(self) -> None:
        """The calls of one round. The first comparison settles a change without an answer."""
        self.compare()
        with self.client() as client:
            session = client.open_session()
            for _ in range(CHANGES_IN_ROUND):
                entries = self.ledger.entries
                number = self.state.next_number
                choice = 0.0
                if len(entries) >= ITEMS or (entries and self.random.random() < 0.5):
                    number = self.random.choice(list(entries))
                    choice = 1.0 if len(entries) >= ITEMS else self.random.uniform(0, 0.7)

                self.state.next_number = max(self.state.next_number, number + 1)
                self.change(client, session, number, choice)
                if entries[number].acknowledged is None:
                    del entries[number]

                self.save()

        self.compare()

    def on_pending(self) -> None:
        """The ledger is on the disk before a change goes out."""
        self.save()

    def measure(self) -> None:
        """Note the size of the daemon while no client is there, and refuse a growth."""
        assert self.process
        daemon = self.state.daemons[-1]
        daemon.seconds = self.now() - self.life_began
        place = Path(f"/proc/{self.process.pid}")

        def look() -> tuple[int, int]:
            lines = (place / "status").read_text().splitlines()
            memory = next(int(line.split()[1]) for line in lines if line.startswith("RssAnon:"))

            # The daemon hides the names of its descriptors, and not their number.
            return memory, (place / "fd").stat().st_size

        # The daemon closes the connections of the last calls a moment later.
        looks = [look()]
        for _ in range(4):
            time.sleep(0.05)
            looks.append(look())

        found = min(memory for memory, _ in looks), min(count for _, count in looks)
        daemon.last = found
        daemon.first = daemon.first or found
        daemon.highest = max(daemon.highest[0], found[0]), max(daemon.highest[1], found[1])
        if daemon.settled is None:
            if daemon.seconds >= SETTLED:
                daemon.settled = found

            return

        memory, count = daemon.settled
        is_above = found[0] > memory + MOST_GROWTH_KIB or found[1] > count
        daemon.rounds_above = daemon.rounds_above + 1 if is_above else 0
        if daemon.rounds_above >= ROUNDS_ABOVE:
            raise DifferenceError(f"the daemon grew from {daemon.settled} to {found}")

    def check(self) -> None:
        """Verify the store, and kill the daemon until there are enough kills."""
        self.patient("verify", lambda: self.require("verify"))
        self.state.verifies += 1
        if self.state.kills < NEEDED["kills"]:
            self.kill()
            self.start()
            self.state.kills += 1

        self.save()

    def change_password(self) -> None:
        """Change the password as `passwd` does. A kill inside comes with each second change."""
        state = self.state
        state.next_password = secrets.token_hex(16)
        self.save()
        if state.killed_changes >= (state.changes + 1) // 2:
            start = time.monotonic()
            self.patient("add-password", self.add_password)
            state.change_time = time.monotonic() - start
            self.patient("unlock", self.open)

            return

        helper = subprocess.Popen(
            [os.environ["TEST_CIFRA"], "add-password", "--pam"],
            env=self.environment | {"PAM_TYPE": "password"},
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        assert helper.stdin
        helper.stdin.write(state.next_password.encode())
        helper.stdin.close()
        wait = self.random.uniform(0, state.change_time)
        time.sleep(wait)
        is_inside = helper.poll() is None
        state.is_kill_inside = is_inside
        if not is_inside:
            state.change_time = wait

        self.kill()
        helper.wait()
        self.save()
        self.start()
        # The change was over before the kill. The next one comes at once, with a shorter time.
        if not is_inside:
            self.change_password()

    def add_password(self) -> None:
        """Send the new password. After the answer, the store must have it."""
        assert self.state.next_password
        if self.command("add-password", "--pam", text=self.state.next_password, stage="password"):
            raise DifferenceError("the open keyring refused a new password")

        self.state.password, old = self.state.next_password, self.state.password
        self.state.next_password = None
        self.state.changes += 1
        self.save()
        assert old != self.state.password

    def next_act(self) -> tuple[float, Callable[[], None]]:
        """The act with the earliest place in the running time."""
        state = self.state
        acts: list[tuple[float, Callable[[], None]]] = [
            (state.rounds * ROUND, lambda: self.round(state.rounds)),
            ((state.verifies + 1) * CHECK, self.check),
        ]
        if state.changes < NEEDED["changes"] or state.killed_changes < NEEDED["killed_changes"]:
            acts.append(((state.changes + 1) * PASSWORD, self.change_password))

        return min(acts, key=lambda act: act[0])

    def serve(self) -> None:
        """Do one act after the other until each condition holds."""
        if not self.store.exists():
            text = self.state.password + "\n"
            memory = str(self.memory)
            self.patient("init", lambda: self.create(memory, text))

        self.start()
        while self.state.lacks():
            place, act = self.next_act()
            if (wait := (place - self.now()) / self.speed) > 0:
                time.sleep(wait)

            if (status := self.ended()) is not None:
                self.is_calling = True

                raise DifferenceError(f"the daemon ended with {status}")

            act()

    memory = 256

    def create(self, memory: str, text: str) -> None:
        self.command("init", "--kdf-memory", memory, text=text)

    def stop(self) -> None:
        """End the daemon with this program."""
        if self.process and self.ended() is None:
            self.process.kill()
            self.process.wait()

    def evidence(self, error: Exception) -> dict[str, Any]:
        """What the class of a fault rests on. It holds no secret."""
        # A client can hear of the end of the daemon before the system tells it.
        daemon = self.ended(2)
        is_found = self.is_calling or isinstance(error, DifferenceError | RemoteError)
        is_harness = isinstance(error, HarnessError) or (daemon is None and not is_found)
        found = {
            "error": repr(error),
            "is_harness": is_harness,
            "daemon": daemon,
            "daemon_peak_kib": self.peak,
            "bus": self.bus_process.poll() if self.bus_process else None,
            "memory_events": (self.events, memory_events()),
            "free": shutil.disk_usage(self.home).free,
            "store": size(self.store),
            "seconds": self.now(),
            "log": self.log.read_text(errors="replace")[-2000:] if self.log.exists() else "",
        }
        for name in ("status", "verify"):
            try:
                result = subprocess.run(
                    [os.environ["TEST_CIFRA"], name],
                    env=self.environment,
                    input=self.state.password.encode() + b"\n",
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=30,
                    check=False,
                )
                found[name] = f"{result.returncode}: {result.stdout.decode(errors='replace')}"
            except (OSError, subprocess.SubprocessError) as fault:
                found[name] = repr(fault)

        return found

    def write_marker(self, error: Exception) -> None:
        """Try until the marker is on the disk. Without it, the next start would hide the fault."""
        while True:
            try:
                evidence = self.evidence(error)
                # A full disk must not keep the marker out.
                (self.home / RESERVE).unlink(missing_ok=True)
                write_synced(self.home / FAULT, {"class": classify(evidence)} | evidence)
            except OSError as fault:
                # Memory can be short for a moment, and then this line can fail too.
                with suppress(OSError):
                    print(f"soak: no marker yet: {fault!r}", file=sys.stderr, flush=True)

                time.sleep(1)
            else:
                return


def end(_signal: int, _frame: object) -> NoReturn:
    """A stop of the unit. The ledger is on the disk before each call, so nothing is lost."""
    raise SystemExit(0)


def live(options: argparse.Namespace) -> int:
    """Go on with the run of this root."""
    root: Path = options.root
    if (root / FAULT).exists():
        print(f"soak: a fault ended this run: {root / FAULT}", file=sys.stderr)

        return 1

    if (root / DONE).exists():
        print("soak: the count is full")

        return 0

    # One program at a time.
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    programs = [str(Path(os.environ[name]).resolve()) for name in ("TEST_CIFRAD", "TEST_CIFRA")]
    ledger = root / LEDGER
    if ledger.exists():
        state = State.load(ledger)
        ours = (options.commit, programs, options.speed)
        if (state.commit, state.programs, state.speed) != ours:
            print("soak: another build made this root. Take a new root", file=sys.stderr)

            return 1
    else:
        state = State(
            options.commit, programs, options.speed, secrets.randbits(32), secrets.token_hex(16)
        )

    (root / RESERVE).write_bytes(bytes(MIB))
    signal.signal(signal.SIGTERM, end)
    shutil.rmtree(root / "runtime", ignore_errors=True)
    run = Live(options, state)
    run.memory = options.kdf_memory
    try:
        with run.bus():
            try:
                run.serve()
                run.save()
                write_synced(root / DONE, {"seconds": state.seconds})
            except ForeignBusError:
                raise
            except Exception as error:
                # The marker comes first. The ledger can be what failed.
                run.write_marker(error)
                run.save()

                raise
            finally:
                run.stop()
    except ForeignBusError as error:
        print(f"soak: {error}", file=sys.stderr)

        return 4
    except Exception as error:
        print(f"soak: {error!r}", file=sys.stderr)

        return 1

    print("soak: the count is full")

    return 0


def report(options: argparse.Namespace) -> int:
    """Print the counts without an item or a password."""
    root: Path = options.root
    data = json.loads((root / LEDGER).read_text())
    for name in ("password", "next_password", "is_kill_inside", "entries", "seed"):
        del data[name]

    fault = root / FAULT
    data["fault"] = json.loads(fault.read_text()) if fault.exists() else None
    data["is_full"] = (root / DONE).exists()
    if options.json:
        print(json.dumps(data, indent=2))

        return 0

    for name in ("commit", "is_full", *NEEDED):
        least = f" of {NEEDED[name]}" if name in NEEDED else ""
        value = f"{data[name]:.0f}" if name == "seconds" else data[name]
        print(f"{name}: {value}{least}")

    for number, daemon in enumerate(data["daemons"], 1):
        sizes = ", ".join(f"{name} {daemon[name]}" for name in ("first", "highest", "last"))
        print(f"daemon {number}: {daemon['seconds']:.0f} s, [KiB, descriptors] {sizes}")

    for text in data["slow"]:
        print(f"slow: {text}")

    print(f"fault: {json.dumps(data['fault'], indent=2)}")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("live", help="go on until the count is full")
    command.add_argument("--commit", default="unknown", help="the commit of the programs")
    tests = command.add_argument_group("for the tests; gate 3 takes no run with a faster clock")
    tests.add_argument("--speed", type=float, default=1, help="how fast the running time goes")
    tests.add_argument("--patience", type=float, default=600, help="time without an answer")
    tests.add_argument("--call-limit", type=float, default=10, help="time of one call")
    tests.add_argument("--kdf-memory", type=int, default=256, help="memory of the hash in MiB")
    command.set_defaults(run=live)
    second = commands.add_parser("report", help="print the counts")
    second.add_argument("--json", action="store_true", help="print the form for `gates.py`")
    second.set_defaults(run=report)
    for each in (command, second):
        each.add_argument("--root", type=Path, required=True, help="the directory of the run")

    options = parser.parse_args()

    return options.run(options)


if __name__ == "__main__":
    sys.exit(main())
