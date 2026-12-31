"""What the subtests in a machine share. It runs in the NixOS test driver, or in `arch.py`."""

import base64
import json
import shlex
import textwrap
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from typing import Any, Protocol

ALICE, BOB = 1000, 1001
RUNTIME = f"/run/user/{ALICE}"
SOCKET = f"{RUNTIME}/cifra/control"
DATA = "/home/alice/.local/share"
STORE = f"{DATA}/cifra"
PATH = "/run/wrappers/bin:/run/current-system/sw/bin"


class Machine(Protocol):
    """The part of the NixOS test driver that the subtests use."""

    def execute(self, command: str) -> tuple[int, str]: ...
    def succeed(self, *commands: str, timeout: int | None = None) -> str: ...
    def wait_for_unit(self, unit: str, user: str | None = None) -> None: ...
    def wait_until_succeeds(self, command: str, timeout: int = 900) -> str: ...
    def wait_until_tty_matches(self, tty: str, regexp: str, timeout: int = 900) -> None: ...
    def send_chars(self, chars: str, delay: float | None = 0.01) -> None: ...
    def send_key(self, key: str) -> None: ...
    def shutdown(self) -> None: ...
    def start(self) -> None: ...
    def nested(self, name: str) -> AbstractContextManager[None]: ...


@dataclass
class Result:
    """How a command on a terminal ended."""

    status: int
    output: str
    prompts: int
    seconds: float

    @property
    def helper(self) -> list[str]:
        """The lines that the helper printed."""
        return [line for line in self.output.splitlines() if "cifra: " in line]


class Vm:
    """The machine, with the commands of the user alice."""

    path = PATH
    # This file shows that the login of alice is done.
    ready = SOCKET
    # The primary group of alice.
    group = 100
    # What the probe of the soak finds nowhere on this machine.
    absent: frozenset[str] = frozenset()

    def __init__(self, machine: Machine, tools: dict[str, str]) -> None:
        self.machine = machine
        self.tools = tools
        self.password = "alice-Synthetic-1"

    @contextmanager
    def subtest(self, name: str) -> Iterator[None]:
        """One named part of the log."""
        with self.machine.nested(f"subtest: {name}"):
            yield

    def log_in(self) -> None:
        """Log in on the first terminal, as a person does."""
        self.machine.wait_for_unit("getty@tty1.service")
        self.machine.wait_until_tty_matches("1", "login: ")
        self.succeed(f"test ! -e {RUNTIME}")
        self.machine.send_chars("alice\n")
        self.machine.wait_until_tty_matches("1", "Password: ")
        self.machine.send_chars(f"{self.password}\n")
        self.machine.wait_until_succeeds(f"test -S {self.ready}", timeout=60)

    def start_again(self) -> None:
        """End everything that runs for alice, and begin with a new login."""
        self.machine.shutdown()
        self.machine.start()
        self.log_in()

    def succeed(self, script: str) -> str:
        """Run a script as root."""
        return self.machine.succeed(textwrap.dedent(script)).strip()

    def as_alice(self, *command: str) -> str:
        """The shell command that runs `command` in the session of alice."""
        environment = [
            f"XDG_RUNTIME_DIR={RUNTIME}",
            f"DBUS_SESSION_BUS_ADDRESS=unix:path={RUNTIME}/bus",
            "HOME=/home/alice",
            f"PATH={self.path}",
        ]
        user = f"setpriv --reuid={ALICE} --regid={self.group} --clear-groups"

        return f"cd / && {user} env -i {shlex.join([*environment, *command])}"

    def alice(self, *command: str, text: str = "", status: int | None = 0) -> str:
        """Run a command as alice, and return its output and its errors."""
        given = base64.b64encode(text.encode()).decode()
        code, output = self.machine.execute(
            f"echo {given} | base64 -d | ({self.as_alice(*command)}) 2>&1"
        )
        if status is not None and code != status:
            raise AssertionError(f"{command} ended with {code} and not {status}: {output}")

        return output.strip()

    def report(self) -> dict[str, str]:
        """The lines of `cifra status`."""
        lines = self.alice("cifra", "status", status=None).splitlines()

        return dict(line.split(": ", 1) for line in lines if ": " in line)

    def wait_for_report(self, is_ready: Callable[[dict[str, str]], bool]) -> None:
        """Ask for the report until it is as expected."""
        end = time.monotonic() + 60
        while not is_ready(report := self.report()):
            check(time.monotonic() < end, report)
            time.sleep(0.2)

    def converse(
        self, *command: str, answers: tuple[str, ...], user: int = ALICE, background: str = ""
    ) -> Result:
        """Run a command on a terminal with the bare environment of a login.

        With `background`, the result goes to that file, for `finish`.
        """
        request: dict[str, Any] = {
            "command": command,
            "answers": answers,
            "user": user,
            "group": self.group if user else 0,
            "environment": {"PATH": self.path, "TERM": "dumb"},
        }
        given = base64.b64encode(json.dumps(request).encode()).decode()
        program = f"{self.tools['python']} {self.tools['tests']}/converse.py {given}"
        if background:
            self.succeed(f"rm -f {background}; {program} > {background} 2>&1 &")

            return Result(0, "", 0, 0)

        return Result(**json.loads(self.succeed(program)))

    def finish(self, background: str) -> Result:
        """Wait for a command in the background."""
        self.machine.wait_until_succeeds(f"test -s {background}", timeout=60)

        return Result(**json.loads(self.succeed(f"cat {background}")))

    def pam(
        self, service: str, password: str, *acts: str, user: str = "alice", background: str = ""
    ) -> Result:
        """Run a PAM service as alice, as a lock screen does."""
        return self.converse(
            self.tools["pamtester"],
            service,
            user,
            *(acts or ("authenticate",)),
            answers=(password,) * 3,
            background=background,
        )

    def passwd(self, new: str, *, old: str | None = None, background: str = "") -> Result:
        """Alice changes the password of the login."""
        answers = (old or self.password, new, new)

        return self.converse("passwd", answers=answers, background=background)


def check(condition: object, *found: object) -> None:
    """Fail with what the test found."""
    if not condition:
        raise AssertionError(*found)
