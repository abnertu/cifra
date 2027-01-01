#!/usr/bin/env python3
"""Open the shell for the exercises of docs/learn/, or run each exercise.

The shell has a private bus with the daemon on it, a temporary home, and `cifra`
in its `PATH`. `just lab`
runs this program. `TEST_DAEMON` holds the command of the daemon, as for the
interop tests.

An exercise is a `bash` block and the `text` block after it. The second one is a
pattern: `...` stands for any text in a line, and alone for any number of lines.

Exit status: that of the shell. With `--check`: 0 when each output matches, 1 otherwise.
"""

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INTEROP = REPO / "tests" / "interop"
sys.path.insert(0, str(INTEROP))

from harness import DAEMON, DaemonTest  # noqa: E402
from swap import without_warning  # noqa: E402

FENCE = re.compile(r"^```(\w*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
ANY = "..."
# The line between the outputs of two exercises.
END = "=== the end of an exercise ==="
TIMEOUT = 60


@dataclass
class Exercise:
    """A command of a chapter and the pattern of its output."""

    place: str
    command: str
    pattern: str

    def matches(self, output: str) -> bool:
        """Whether the whole output has the form of the pattern."""
        lines = (
            r"(?:.*\n)*" if line == ANY else re.escape(line).replace(re.escape(ANY), ".*") + r"\n"
            for line in self.pattern.splitlines()
        )

        return re.fullmatch("".join(lines), output.rstrip("\n") + "\n") is not None


def read_exercises(page: Path) -> list[Exercise]:
    """The exercises of a page, in their order."""
    text = page.read_text()
    blocks = [
        (f"{page.relative_to(REPO)}:{text.count('\n', 0, block.start()) + 1}", *block.groups())
        for block in FENCE.finditer(text)
    ]
    # An indented block or an open one would stay without a check.
    if len(blocks) * 2 != text.count("```"):
        raise SystemExit(f"{page.relative_to(REPO)}: start and end each code block at column 1")

    exercises = []
    for (place, language, command), following in zip_longest(blocks, blocks[1:]):
        if language != "bash":
            continue

        if following is None or following[1] != "text":
            raise SystemExit(f"{place}: put a `text` block with the expected output after this")

        exercises.append(Exercise(place, command, following[2]))

    return exercises


@contextmanager
def open_lab() -> Iterator[Path]:
    """Start the bus and the daemon, and set the environment. Yields the temporary home."""
    daemon = DaemonTest()
    try:
        daemon.setUp()
        # Leave the bus, so that a list of its clients does not show this program.
        daemon.client.close()
        os.environ |= {
            "HISTFILE": str(daemon.home / "history"),
            "LC_ALL": "C.UTF-8",
            # One build puts `cifra` beside the daemon.
            "PATH": f"{Path(DAEMON[0]).parent}{os.pathsep}{os.environ['PATH']}",
            "PS1": "lab$ ",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(INTEROP),
            "SYSTEMD_PAGER": "",
        }
        yield daemon.home
    finally:
        daemon.doCleanups()


def run(exercises: list[Exercise]) -> list[str]:
    """Run the exercises of one page in one shell. Return the output of each one that ended."""
    with open_lab() as home:
        script = home / "exercises.sh"
        script.write_text("".join(f"{each.command}\necho; echo '{END}'\n" for each in exercises))
        output = home / "output"
        # A command that hangs shows as a missing output. A pipe would wait for its children.
        with output.open("wb") as file, suppress(subprocess.TimeoutExpired):
            subprocess.run(
                ["bash", str(script)],
                cwd=REPO,
                stdin=subprocess.DEVNULL,
                stdout=file,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=TIMEOUT,
            )

        # The chapters leave out the warning, which depends on the system.
        return without_warning(output.read_text(errors="replace")).split(f"\n{END}\n")[:-1]


def check() -> int:
    """Compare the output of each exercise with its pattern."""
    pages = {page: read_exercises(page) for page in sorted((REPO / "docs/learn").rglob("*.md"))}
    failed = total = 0
    for exercises in filter(None, pages.values()):
        for exercise, output in zip_longest(exercises, run(exercises)):
            total += 1
            if output is None:
                print(f"{exercise.place}: the command did not end:\n{exercise.command}")
                failed += 1

                break

            if not exercise.matches(output):
                print(
                    f"{exercise.place}: the output does not match.\n"
                    f"--- command\n{exercise.command}"
                    f"--- pattern\n{exercise.pattern}"
                    f"--- output\n{output}\n"
                )
                failed += 1

    if not total:
        raise SystemExit("docs/learn/ holds no exercise")

    print(f"{total} exercises, {failed} failed")
    if failed:
        print("Correct the chapter or the daemon. Then run `just lab --check`.", file=sys.stderr)

    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Open the shell for the exercises of docs/learn/.")
    parser.add_argument("--check", action="store_true", help="run each exercise, and open no shell")
    if parser.parse_args().check:
        return check()

    with open_lab():
        print("A private bus with the daemon. Use synthetic secrets only. `exit` ends the lab.")

        return subprocess.run(["bash", "--noprofile", "--norc"], cwd=REPO, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
