#!/usr/bin/env python3
"""The long soak of gate 3: one store with synthetic secrets, until each condition holds.

`live` runs without an end, and goes on after a stop. It has a bus, a store and a daemon of its own
below the root. All its acts follow its running time, which is `CLOCK_MONOTONIC` while it runs. So
a stop, a suspend or a switched-off computer adds nothing.

The first fault ends the run for good. `live` then writes `fault.json` with the evidence, and each
later start ends at once. A new run needs a new root. `ended` runs after `live`, and writes that file
when the system ended `live` before it could.

Exit status of `live`: 0 after a stop or a full count, 1 with a fault or without a start, 4 when the
bus can belong to somebody else. `TEST_CIFRAD` and `TEST_CIFRA` hold the paths of the two programs.
"""

import argparse
import fcntl
import itertools
import json
import os
import random
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from gates import DAEMON_SECONDS, NEEDED, SETTINGS, STEPS
from soak import (
    GONE,
    LOGIN,
    NEW_FILE,
    SECRET,
    Client,
    DifferenceError,
    Entry,
    ForeignBusError,
    RemoteError,
    Run,
    Session,
    Version,
    Watch,
)

# The running time between two acts, in seconds.
ROUND = 150
CHECK = 80 * 60
PASSWORD = 9 * 3600
CHANGES_IN_ROUND = 5
ITEMS = 40
# A daemon has its usual size after this time. Later values are compared with that one. The first new
# password in its life starts the time again: the allocator keeps the 512 KiB of its hash once or twice.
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
# What `cifra` exits with when the daemon gave no answer in time.
NO_ANSWER = 8
# The helper for PAM ends after 20 seconds.
HELPER_LIMIT = 25
KEY_FILES = (b".keys.new", b".keys.copy.new")
# The name that begins each step of a write.
STEP_FILES = dict(
    zip(STEPS, (b".login.collection.history.new", NEW_FILE, b"login.collection"), strict=True)
)
# The daemon writes this before it ends with 0.
SIGNAL_LINE = "cifrad: ended by a signal"
STOPS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

LEDGER, FAULT, DONE, RESERVE = "ledger.json", "fault.json", "done.json", "reserve"
OLD_LOG = "daemon.log.old"


class HarnessError(Exception):
    """A fault of this program."""


class RefusedError(DifferenceError):
    """Cifra refused to write a new password, and said so."""


class Stopped(Exception):
    """A stop of the unit. It is no fault."""


@dataclass
class Daemon:
    """The life of one daemon, and its size after each round."""

    seconds: float = 0
    # `RssAnon` in KiB, and the number of descriptors.
    first: tuple[int, int] | None = None
    highest: tuple[int, int] = (0, 0)
    last: tuple[int, int] = (0, 0)
    settled: tuple[int, int] | None = None
    # The life at which the size is the usual one.
    settles: float = SETTLED
    rounds_above: int = 0
    has_new_password: bool = False


@dataclass
class State:
    """What `ledger.json` holds. All secrets in it are synthetic."""

    commit: str
    programs: list[str]
    settings: dict[str, float]
    seed: int
    password: str
    # The new password from before its change until the store showed which one it has.
    next_password: str | None = None
    is_kill_inside: bool = False
    # From before a new password until an unlock made both key files the same again.
    is_changing: bool = False
    entries: dict[int, Entry] = field(default_factory=dict[int, Entry])
    # A number is never used again, so an item that comes back after its removal shows.
    next_number: int = 0
    seconds: float = 0
    rounds: int = 0
    kills: int = 0
    verifies: int = 0
    changes: int = 0
    killed_changes: int = 0
    # The kills after the daemon began to write a change and before its answer.
    killed_writes: int = 0
    # The kills while a client waited at a prompt.
    killed_waits: int = 0
    # The waits of a client that an unlock ended.
    ended_waits: int = 0
    # One line for each of them: the step, the change, and whether it was there after the kill.
    writes: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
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
                **entry | {name: version(entry[name]) for name in ("acknowledged", "pending")}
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

        if {write["step"] for write in self.writes if write["is_there"] is not None} < set(STEPS):
            lacks.append("steps")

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

        return {name: int(count) for name, count in map(str.split, text.splitlines())}
    except (OSError, IndexError, ValueError):
        return {}


def memory(process: int) -> dict[str, int]:
    """The sizes of a process in KiB, such as `RssAnon` and `VmHWM`."""
    lines = Path(f"/proc/{process}/status").read_text().splitlines()

    return {line.split(":")[0]: int(line.split()[1]) for line in lines if line.endswith(" kB")}


def is_outside(daemon: int | None, bus: int | None, command: int | None, log: str) -> bool:
    """Whether a signal that this program did not send ended one of its processes."""
    signals = [-one for one in STOPS]

    # The bus ends with 0 only after a signal, and the daemon has a line for that.
    return (
        bus == 0
        or (daemon == 0 and SIGNAL_LINE in log)
        or not {daemon, bus, command}.isdisjoint(signals)
    )


def classify(evidence: dict[str, Any]) -> str:
    """The class of a fault. A fault without proof of another class is one of Cifra."""
    # Only a write that was refused, and only after each acknowledged item was still there.
    if evidence["is_refused"] and evidence["free"] < FULL and evidence["store"] < MOST_STORE:
        return "infrastructure"

    if evidence["is_harness"]:
        return "harness"

    before, after = evidence["memory_events"]
    daemon = evidence["daemon"]
    ends = (daemon, evidence["bus"], evidence["command"])
    if -signal.SIGKILL in ends and after.get("oom_kill", 0) > before.get("oom_kill", 0):
        peak = evidence["daemon_peak_kib"]

        return "infrastructure" if peak and peak < MOST_DAEMON_KIB else "cifra"

    if -signal.SIGKILL in ends or is_outside(*ends, evidence["log"]):
        return "infrastructure"

    return "cifra"


class Live(Run):
    """The run that goes on."""

    # The handler of the signal only sets this, because an exception from it could hide a fault.
    is_stopping: ClassVar[bool] = False

    def __init__(self, root: Path, state: State) -> None:
        super().__init__(root, state.seed, None)
        self.state = state
        self.speed = state.settings["speed"]
        self.patience = state.settings["patience"]
        self.start_limit = self.patience
        self.limit = state.settings["call_limit"]
        self.ledger.entries = state.entries
        self.random = random.Random()
        self.began = time.monotonic()
        self.before = state.seconds
        self.events = memory_events()
        self.process: subprocess.Popen[bytes] | None = None
        self.peak = 0
        # How the last command ended.
        self.status: int | None = None
        self.output = b""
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
                self.look()
                if self.is_stopping:
                    raise Stopped from error

    def command(self, *options: str, text: str = "", stage: str = "") -> int:
        """Run `cifra`, and return its exit status. A status that nobody expects is a fault."""
        environment = self.environment | ({"PAM_TYPE": stage} if stage else {})
        result = subprocess.run(
            [os.environ["TEST_CIFRA"], *options],
            env=environment,
            input=text.encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=self.patience,
            check=False,
        )
        self.status, self.output = result.returncode, result.stdout
        if self.status == NO_ANSWER:
            raise TimeoutError

        if self.status not in (0, 5) or (self.status == 5 and not stage):
            raise self.failure(options[0], self.status, result.stdout)

        return self.status

    @staticmethod
    def failure(name: str, status: int, output: bytes) -> DifferenceError:
        is_refused = name == "add-password" and status == 1
        text = f"`cifra {name}` exited with {status}: {output.decode(errors='replace')}"

        return RefusedError(text) if is_refused else DifferenceError(text)

    def unlock(self, password: str) -> bool:
        """Open the keyring as the lock screen does."""
        return self.command("unlock", "--pam", text=password, stage="auth") == 0

    # The daemon

    def allows(self, result: "subprocess.CompletedProcess[bytes]") -> bool:
        """A kill in a change of the password can leave the old `keys.copy` until the next unlock."""
        lines = result.stdout.decode(errors="replace").splitlines()

        return self.state.is_changing and {"keys.copy: differs", "attention: 1"} <= set(lines)

    def start(self) -> None:
        """Start a daemon, open its keyring, and compare each item."""
        with self.client() as client:
            if self.owner(client) is not None:
                raise ForeignBusError("another process owns the name")

            # A fault can show after the restart, so the log of the daemon before it stays.
            if self.log.exists():
                self.log.replace(self.home / OLD_LOG)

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

        self.patient("unlock", self.open_for_a_client)
        self.patient("status", self.require_no_wait)
        self.patient("compare", self.compare)

    def wait_at_prompt(self, client: Client) -> str:
        """Let a client wait for the keyring, and return its prompt. An open keyring has none."""
        prompt = client.service("Unlock", "ao", [LOGIN])[1]
        if prompt != "/":
            client.call(prompt, f"{SECRET}.Prompt", "Prompt", "s", "")

        return prompt

    def open_for_a_client(self) -> None:
        """Open the keyring while a client waits for it. The unlock must end the wait."""
        with self.client() as client, client.signals("Prompt", "Completed") as completed:
            prompt = self.wait_at_prompt(client)
            self.open()
            if prompt == "/":
                # A try before this one opened the keyring, and its answer came too late. This adds
                # nothing to the count, so a daemon that never gives a prompt does not reach it.
                return

            try:
                found = client.next_signal(completed, self.patience)
            except TimeoutError as error:
                raise DifferenceError("the unlock ended no wait of a client") from error

            if found != (prompt, (False, ("ao", [LOGIN]))):
                raise DifferenceError(f"the wait of a client ended with {found}")

        self.state.ended_waits += 1

    def require_no_wait(self) -> None:
        """No prompt stays after an unlock."""
        self.require("status")
        if b"prompts: 0 waiting" not in self.output.splitlines():
            raise DifferenceError(f"a prompt still waits: {self.output.decode()}")

    def open(self) -> None:
        """Open the keyring with the password of the ledger, and settle a change that was open."""
        state = self.state
        if state.next_password:
            # An open keyring would add the new password, and the answer would prove nothing.
            self.command("lock")

        if state.next_password and self.unlock(state.next_password):
            state.password = state.next_password
            state.changes += 1
        elif not self.unlock(state.password):
            raise DifferenceError("no password of the ledger opens the store")

        # A kill inside counts with the old and with the new password after it.
        state.killed_changes += state.is_kill_inside
        state.next_password = None
        state.is_kill_inside = False
        state.is_changing = False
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

    def look(self) -> None:
        """Find a daemon that died, and a root that is too big."""
        if (status := self.ended()) is not None:
            raise DifferenceError(f"the daemon ended with {status}")

        if (whole := size(self.home)) > MOST_ROOT:
            message = f"the root has {whole >> 20} MiB"

            raise (
                DifferenceError(message) if size(self.store) > MOST_STORE else HarnessError(message)
            )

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

    def compare(self) -> None:
        """Compare, and note what became of a change that a kill cut off."""
        super().compare()
        last = self.state.writes[-1] if self.state.writes else None
        if last and last["is_there"] is None:
            found = self.ledger.entries.get(last["item"])
            version = found.acknowledged if found else None
            last["is_there"] = (asdict(version) if version else None) == last["change"]
            self.state.killed_writes += 1
            self.save()

    def require(self, *options: str) -> None:
        self.command(*options, text=self.state.password + "\n")

    def call(self) -> None:
        """The calls of one round. The first comparison settles a change without an answer."""
        self.compare()
        with self.client() as client:
            session = client.open_session()
            for _ in range(CHANGES_IN_ROUND):
                self.change_one(client, session)

        self.compare()

    def change_one(self, client: Client, session: Session) -> None:
        """Change an item, or make a new one."""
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

    def on_pending(self) -> None:
        """The ledger is on the disk before a change goes out."""
        self.save()

    def measure(self) -> None:
        """Note the size of the daemon while no client is there, and refuse a growth."""
        assert self.process
        daemon = self.state.daemons[-1]
        daemon.seconds = self.now() - self.life_began
        process = self.process.pid

        def look() -> tuple[int, int]:
            # The daemon hides the names of its descriptors, and not their number.
            return memory(process)["RssAnon"], Path(f"/proc/{process}/fd").stat().st_size

        # The daemon closes the connections of the last calls a moment later.
        looks = [look()]
        for _ in range(4):
            time.sleep(0.05)
            looks.append(look())

        found = min(size for size, _ in looks), min(count for _, count in looks)
        daemon.last = found
        daemon.first = daemon.first or found
        daemon.highest = max(daemon.highest[0], found[0]), max(daemon.highest[1], found[1])
        if daemon.settled is None:
            if daemon.seconds >= daemon.settles:
                daemon.settled = found

            return

        kib, count = daemon.settled
        is_above = found[0] > kib + MOST_GROWTH_KIB or found[1] > count
        daemon.rounds_above = daemon.rounds_above + 1 if is_above else 0
        if daemon.rounds_above >= ROUNDS_ABOVE:
            raise DifferenceError(f"the daemon grew from {daemon.settled} to {found}")

    def check(self) -> None:
        """Verify the store, and kill the daemon until there are enough kills."""
        state = self.state
        self.patient("verify", lambda: self.require("verify"))
        state.verifies += 1
        if {"kills", "killed_writes", "killed_waits", "ended_waits", "steps"} & set(state.lacks()):
            # At least each second kill comes inside a write.
            if state.killed_writes * 2 <= state.kills:
                self.patient("kill in a write", self.kill_in_a_write)
                self.start()
            else:
                self.kill_in_a_wait()

            state.kills += 1

        self.save()

    def kill_in_a_wait(self) -> None:
        """Kill the daemon while a client waits for the keyring, and start a new one.

        The client still listens on the path of its prompt. The unlock of the new daemon ends the wait
        of another client, and this one must not hear of it.
        """
        with self.client() as client, client.signals("Prompt", "Completed") as completed:

            def wait() -> None:
                self.command("lock")
                self.wait_at_prompt(client)

            self.patient("wait", wait)
            self.kill()
            self.start()
            # The answer of the bus comes after each signal before it.
            self.owner(client)
            if completed:
                raise DifferenceError("a client heard of the prompt of another one")

        self.state.killed_waits += 1

    def kill_in_a_write(self) -> None:
        """Send a change, and kill the daemon in one step of its write."""
        assert self.process
        process = self.process
        self.compare()
        step = STEPS[self.state.kills % len(STEPS)]
        watch = Watch(self.store, STEP_FILES[step])
        is_seen = threading.Event()

        def act() -> None:
            if watch.wait(1, self.limit):
                is_seen.set()
                process.kill()

        killer = threading.Thread(target=act)
        error: Exception | None = None
        try:
            with self.client() as client:
                session = client.open_session()
                killer.start()
                self.change_one(client, session)
        except (RemoteError, TimeoutError) as found:
            error = found
        finally:
            if killer.ident:
                killer.join()

            watch.close()
            if is_seen.is_set() and process.wait() == -signal.SIGKILL:
                # This kill is ours, so the evidence of an error here must not name it.
                self.process = None

        if self.process:
            if (status := self.ended(1)) is not None:
                raise DifferenceError(f"the daemon ended with {status} before its kill")

            raise error or DifferenceError("a change was done without a write")

        if isinstance(error, RemoteError) and error.name not in GONE:
            raise error

        if error:
            entries = self.ledger.entries
            number = next(number for number in entries if entries[number].is_pending)
            new = entries[number].pending
            self.state.writes.append(
                {
                    "item": number,
                    "seconds": self.now(),
                    "step": step,
                    "change": asdict(new) if new else None,
                    "is_there": None,
                }
            )
            self.save()

    def change_password(self) -> None:
        """Change the password as `passwd` does. A kill inside comes with each second change."""
        is_kill_due = self.state.killed_changes < (self.state.changes + 1) // 2
        self.patient("add-password", self.kill_in_a_change if is_kill_due else self.add_password)
        if self.process:
            self.patient("unlock", self.open)
        else:
            self.start()

    def new_password(self) -> bytes:
        """A new password that the ledger has before the daemon gets it."""
        self.state.next_password = secrets.token_hex(16)
        self.state.is_changing = True
        self.save()

        return self.state.next_password.encode()

    def kill_in_a_change(self) -> None:
        """Send a new password, and kill the daemon when it began to write one of the key files."""
        if self.state.next_password:
            # A try before this one had no answer in time.
            self.open()

        password = self.new_password()
        watch = Watch(self.store, *KEY_FILES)
        with subprocess.Popen(
            [os.environ["TEST_CIFRA"], "add-password", "--pam"],
            env=self.environment | {"PAM_TYPE": "password"},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as helper:
            assert helper.stdin and helper.stdout
            # A helper that ends early does not read it. Its status says why.
            with suppress(BrokenPipeError), helper.stdin:
                helper.stdin.write(password)

            is_seen = watch.wait(self.random.randint(1, 2), HELPER_LIMIT)
            watch.close()
            if is_seen:
                self.kill()

            try:
                self.status = helper.wait(HELPER_LIMIT)
            finally:
                helper.kill()

            output = helper.stdout.read()

        is_lost = self.status == NO_ANSWER or b"the daemon gave no answer" in output
        # A kill takes the answer away, or comes after it. Without a kill, only a slow daemon does.
        if not is_lost and not (is_seen and self.status == 0):
            raise self.failure("add-password", self.status, output)

        if not is_seen:
            raise TimeoutError

        self.state.is_kill_inside = is_lost
        self.save()

    def add_password(self) -> None:
        """Send the new password. After the answer, the store must have it."""
        password = self.state.next_password or self.new_password().decode()
        if self.command("add-password", "--pam", text=password, stage="password"):
            raise DifferenceError("the open keyring refused a new password")

        daemon = self.state.daemons[-1]
        if not daemon.has_new_password:
            daemon.has_new_password = True
            daemon.settled, daemon.settles = None, self.now() - self.life_began + SETTLED

        self.state.password = password
        self.state.next_password = None
        self.state.changes += 1
        self.save()

    def next_act(self) -> tuple[float, Callable[[], None]]:
        """The act with the earliest place in the running time."""
        state = self.state
        acts: list[tuple[float, Callable[[], None]]] = [
            (state.rounds * ROUND, lambda: self.round(state.rounds)),
            ((state.verifies + 1) * CHECK, self.check),
        ]
        if state.changes < NEEDED["changes"] or state.killed_changes < NEEDED["killed_changes"]:
            # A planned kill that came after the answer leaves a place that is over.
            is_late = state.killed_changes < state.changes // 2
            acts.append(((state.changes + (not is_late)) * PASSWORD, self.change_password))

        return min(acts, key=lambda act: act[0])

    def serve(self) -> None:
        """Do one act after the other until each condition holds."""
        if not self.store.exists():
            cost = f"--kdf-memory={self.state.settings['kdf_memory']:.0f}"
            self.patient("init", lambda: self.require("init", cost))

        self.start()
        while self.state.lacks():
            place, act = self.next_act()
            self.rest(place)
            self.look()
            if self.is_stopping:
                raise Stopped

            act()

        # No act follows the last kill.
        self.patient("compare", self.compare)
        self.look()

    def rest(self, place: float) -> None:
        """Wait for a place in the running time, or for a stop."""
        while not self.is_stopping and (left := (place - self.now()) / self.speed) > 0:
            time.sleep(min(left, 1))

    def is_stopped(self) -> bool:
        """Whether one signal to all processes ended the daemon, the bus or a command.

        The next start compares each item again, so a loss still shows.
        """
        # The daemon writes its last line before it ends.
        daemon = self.ended(2)
        bus = self.bus_process.poll() if self.bus_process else None
        log = self.log.read_text(errors="replace") if self.log.exists() else ""
        if not is_outside(daemon, bus, self.status, log):
            return False

        # The signal to this program can come last.
        end = time.monotonic() + 1
        while not self.is_stopping and time.monotonic() < end:
            time.sleep(0.01)

        return self.is_stopping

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
        is_refused = isinstance(error, HarnessError | RefusedError) or (
            isinstance(error, RemoteError) and error.name.endswith(".IOError")
        )
        loss, is_compared = None, False
        for _ in range(3 * is_refused):
            try:
                super().compare()
                is_compared = True

                break
            except (TimeoutError, subprocess.TimeoutExpired):
                # A slow answer is no loss.
                continue
            except Exception as fault:
                is_refused, loss = False, repr(fault)

                break

        if daemon is None and self.process:
            self.peak = memory(self.process.pid)["VmHWM"]

        logs = (self.home / OLD_LOG, self.log)
        found = {
            "error": repr(error),
            "loss": loss,
            "is_compared": is_compared,
            "is_refused": is_refused,
            "is_harness": loss is None
            and (isinstance(error, HarnessError) or (daemon is None and not is_found)),
            "daemon": daemon,
            "daemon_peak_kib": self.peak,
            "bus": self.bus_process.poll() if self.bus_process else None,
            "command": self.status,
            "memory_events": (self.events, memory_events()),
            "free": shutil.disk_usage(self.home).free,
            "store": size(self.store),
            "seconds": self.now(),
            "old_log": "",
            "log": "",
        }
        for name, log in zip(("old_log", "log"), logs, strict=True):
            if log.exists():
                found[name] = log.read_text(errors="replace")[-2000:]

        return found | {"class": classify(found)}

    def outputs(self) -> dict[str, str]:
        """What `cifra` says after a fault."""
        found = {}
        for name in ("status", "verify"):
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

        return found

    def write_marker(self, error: Exception) -> None:
        """Try until the marker is on the disk. Without it, the next start would hide the fault."""
        bare: dict[str, Any] = {"class": "cifra", "error": repr(error)}
        found = bare
        for number in itertools.count():
            try:
                # Evidence that cannot be had must not keep the marker out, and neither must a disk
                # that is full.
                found = self.evidence(error) if number < 10 else bare
                (self.home / RESERVE).unlink(missing_ok=True)
                write_synced(self.home / FAULT, found)

                break
            except Exception as fault:
                # Memory can be short for a moment, and then this line can fail too.
                with suppress(OSError):
                    print(f"soak: no marker yet: {fault!r}", file=sys.stderr, flush=True)

                time.sleep(1)

        # The class stands. These two can wait for a daemon that hangs.
        with suppress(Exception):
            write_synced(self.home / FAULT, found | self.outputs())


def stop(_signal: int, _frame: object) -> None:
    """A stop of the unit. The run ends between two acts."""
    Live.is_stopping = True


def live(options: argparse.Namespace) -> int:
    """Go on with the run of this root."""
    signal.signal(signal.SIGTERM, stop)
    root: Path = options.root
    if (root / FAULT).exists():
        print(f"soak: a fault ended this run: {root / FAULT}", file=sys.stderr)

        return 1

    if (root / DONE).exists():
        print("soak: the count is full")

        return 0

    try:
        # systemd can start a unit without a part of its sandbox when the kernel refuses that part.
        lines = Path("/proc/net/dev").read_text().splitlines()[2:]
        if (interfaces := {line.split(":")[0].strip() for line in lines}) != {"lo"}:
            raise HarnessError(f"this program needs a sandbox without a network: {interfaces}")

        # One program at a time.
        lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = open_ledger(options)
        (root / RESERVE).write_bytes(bytes(MIB))
        shutil.rmtree(root / "runtime", ignore_errors=True)
    except BlockingIOError:
        print(f"soak: another program uses {root}", file=sys.stderr)

        return 1
    except (OSError, ValueError, HarnessError) as error:
        print(f"soak: cannot start: {error}", file=sys.stderr)

        return 1

    run = Live(root, state)
    try:
        with run.bus():
            try:
                run.serve()
                run.save()
                write_synced(root / DONE, {"seconds": state.seconds})
            except (ForeignBusError, Stopped):
                raise
            except Exception as error:
                if run.is_stopped():
                    raise Stopped from error

                # The marker comes first. The ledger can be what failed.
                run.write_marker(error)
                run.save()

                raise
            finally:
                run.stop()
    except Stopped:
        print("soak: stopped, and the next start goes on")

        return 0
    except ForeignBusError as error:
        print(f"soak: {error}", file=sys.stderr)

        return 4
    except Exception as error:
        print(f"soak: {error!r}", file=sys.stderr)

        return 1

    print("soak: the count is full")

    return 0


def open_ledger(options: argparse.Namespace) -> State:
    """The state of this root, or a new one."""
    programs = [str(Path(os.environ[name]).resolve()) for name in ("TEST_CIFRAD", "TEST_CIFRA")]
    settings = {name: getattr(options, name) for name in SETTINGS}
    ledger: Path = options.root / LEDGER
    if not ledger.exists():
        seed, password = secrets.randbits(32), secrets.token_hex(16)

        return State(options.commit, programs, settings, seed, password)

    state = State.load(ledger)
    if (state.commit, state.programs, state.settings) != (options.commit, programs, settings):
        raise HarnessError(
            f"another build or other options made this root. Delete {options.root} for a new run"
        )

    return state


def ended(options: argparse.Namespace) -> int:
    """Write the marker for a program that the system ended. systemd gives the reason."""
    result = os.environ.get("SERVICE_RESULT", "success")
    # With an exit status, the program wrote its marker itself.
    if result in ("success", "exit-code") or (options.root / FAULT).exists():
        return 0

    status = os.environ.get("EXIT_STATUS", "")
    if result == "timeout":
        # A stop came inside a slow act. That proves no fault, and the next start goes on.
        print("soak: the program did not stop in time")

        return 0

    # The process of the unit is this program, so its crash is none of Cifra.
    name = "infrastructure" if status == "KILL" else "harness"
    error = f"systemd saw the end of the program: {result}, {status}"
    write_synced(options.root / FAULT, {"class": name, "error": error})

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

    for name in ("commit", "settings", "is_full", *NEEDED):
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
    tests = command.add_argument_group("for the tests; gate 3 takes only the defaults")
    for name, text in (
        ("speed", "how fast the running time goes"),
        ("patience", "seconds without an answer"),
        ("call_limit", "seconds of one call"),
        ("kdf_memory", "memory of the hash in MiB"),
    ):
        option = f"--{name.replace('_', '-')}"
        tests.add_argument(option, type=float, default=SETTINGS[name], help=text)

    command.set_defaults(run=live)
    third = commands.add_parser("ended", help="note an end that `live` could not note")
    third.set_defaults(run=ended)
    second = commands.add_parser("report", help="print the counts")
    second.add_argument("--json", action="store_true", help="print the form for `gates.py`")
    second.set_defaults(run=report)
    for each in (command, second, third):
        each.add_argument("--root", type=Path, required=True, help="the directory of the run")

    options = parser.parse_args()

    return options.run(options)


if __name__ == "__main__":
    sys.exit(main())
