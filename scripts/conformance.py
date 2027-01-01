#!/usr/bin/env python3
"""Compare this daemon with gnome-keyring and oo7, and write docs/conformance.md.

Each provider gets the cases of `tests/interop/test_conformance.py` on a private bus. A result that is
not `pass` needs an entry in `tests/interop/differences.toml` with its class and its reason.

`TEST_DAEMON` holds the command of this daemon, and `TEST_PEERS` a JSON object from the name of each
other provider to its version and its command.

Exit status: 0 current or written, 1 for a difference without an entry, for an entry without a
difference, and for a stale document.
"""

import argparse
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
INTEROP = REPO / "tests" / "interop"
sys.path.insert(0, str(INTEROP))

from harness import LOGIN, ONLY_CIFRA, Client, DaemonTest, RemoteError  # noqa: E402

OUTPUT = REPO / "docs" / "conformance.md"
ENTRIES = INTEROP / "differences.toml"
OURS = "Cifra"
CLASSES = ("fault of Cifra", "fault of the other", "choice")
DEAD = "the provider ended"
NO_ANSWER = "no answer"
# A peer can end in a first call, or answer late on a busy computer. Cifra gets one try.
TRIES = 3


def describe(error: BaseException, text: str) -> str:
    """A failure without a path, a number or a time."""
    if isinstance(error, RemoteError):
        return f"error `{short(error.name)}`"

    if isinstance(error, TimeoutError):
        return NO_ANSWER

    if "RemoteError not raised" in text:
        return "no error"

    if found := re.match(r"'([\w.]+)' not found in \(", text):
        return f"error `{short(found[1])}`"

    return "another answer" if isinstance(error, AssertionError) else type(error).__name__


def short(name: str) -> str:
    """The last part of the name of an error."""
    return name.rpartition(".")[2]


class Results(unittest.TestResult):
    """The result of each part of one case."""

    def __init__(self) -> None:
        super().__init__()
        self.found: dict[str, str] = {}

    def note(self, test: unittest.TestCase, name: str, error: Any) -> None:
        """Note a part that does not pass."""
        self.found[name] = describe(error[1], str(error[1]))
        if daemon := getattr(test, "daemon", None):
            # The bus can tell the end of a provider before the system does.
            with suppress(subprocess.TimeoutExpired):
                daemon.wait(0.5)
                self.found[name] = DEAD

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        self.note(test, "", err)

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        self.note(test, "", err)

    def addSubTest(self, test: unittest.TestCase, subtest: unittest.TestCase, err: Any) -> None:
        if err:
            # A path in the name of a subtest differs between the providers.
            name = str(getattr(subtest, "_message", "")).rpartition("/")[2]
            self.note(test, name, err)


def run_case(case: unittest.TestCase, tries: int) -> dict[str, str]:
    """The parts of a case that do not pass."""
    found: dict[str, str] = {}
    for _ in range(tries):
        results = Results()
        case.run(results)
        found = results.found
        if not {DEAD, NO_ANSWER} & set(found.values()):
            break

    return found


def cases() -> list[unittest.TestCase]:
    """Each conformance case, in the order of the file."""
    import test_conformance

    loader = unittest.TestLoader()
    classes = [
        value
        for value in vars(test_conformance).values()
        if isinstance(value, type) and issubclass(value, DaemonTest) and value is not DaemonTest
    ]

    return [
        value(name)
        for value in sorted(classes, key=lambda value: inspect.getsourcelines(value)[1])
        for name in loader.getTestCaseNames(value)
    ]


def reason(case: unittest.TestCase) -> str | None:
    """Why only Cifra runs a case."""
    method = getattr(case, case.id().rpartition(".")[2])

    return getattr(method, ONLY_CIFRA, None) or getattr(case, ONLY_CIFRA, None)


def name_of(case: unittest.TestCase) -> str:
    """The class and the method of a case."""
    return ".".join(case.id().split(".")[-2:])


class Peer:
    """What another provider needs in place of the methods of `DaemonTest`."""

    wait_for_name = DaemonTest.wait_for_name

    @staticmethod
    def wait_for_objects(test: DaemonTest) -> None:
        """oo7 takes its name before it serves its objects."""
        Peer.wait_for_name(test)
        end = time.monotonic() + 10
        while True:
            try:
                test.connect().get(LOGIN, "Collection", "Locked")

                return
            except (RemoteError, TimeoutError, ConnectionError):
                if test.daemon.poll() is not None or time.monotonic() > end:
                    raise

                time.sleep(0.05)


def results(options: argparse.Namespace) -> int:
    """Print what the provider in `TEST_DAEMON` does in each case."""
    if not options.ours:
        Client.timeout = 5
        DaemonTest.wait_for_name = Peer.wait_for_objects

    found = {
        name_of(case): run_case(case, 1 if options.ours else TRIES)
        for case in cases()
        if options.ours or not reason(case)
    }
    print(json.dumps(found))

    return 0


def first(options: argparse.Namespace) -> int:
    """Print the path of the default collection, and keep the files of a first start."""
    for _ in range(TRIES):
        test = DaemonTest()
        try:
            test.setUp()
            print(test.client.service("ReadAlias", "s", "default")[0])
            test.daemon.terminate()
            test.daemon.wait()
            if options.keep:
                shutil.copytree(test.home / "data", options.keep)

            return 0
        except (AssertionError, ConnectionError):
            # gnome-keyring can end at its first call.
            continue
        finally:
            test.doCleanups()

    return 1


def call(daemon: str, data: Path | None, *options: str) -> str:
    """Run this program for one provider, and return its output."""
    environment = os.environ | {"TEST_DAEMON": daemon}
    if data:
        environment["TEST_DATA"] = str(data)
        environment["TEST_COLLECTION"] = call(daemon, None, "first")

    return subprocess.run(
        [sys.executable, "-B", __file__, *options],
        env=environment,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout.strip()


def run_all(ours: str, peers: dict[str, dict[str, str]]) -> dict[str, dict[str, dict[str, str]]]:
    """The results of each provider."""
    with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor() as pool:
        # oo7 opens only a keyring that exists, and takes over the files of gnome-keyring.
        data = Path(directory) / "data"
        call(peers["gnome-keyring"]["command"], None, "first", "--keep", str(data))
        running = {OURS: pool.submit(call, ours, None, "results", "--ours")} | {
            name: pool.submit(call, peer["command"], data, "results")
            for name, peer in peers.items()
        }

        return {name: json.loads(run.result()) for name, run in running.items()}


def read_entries() -> dict[tuple[str, str, str], dict[str, str]]:
    """Each entry by its provider, its case and its part."""
    entries = {}
    for entry in tomllib.loads(ENTRIES.read_text())["difference"]:
        key = entry["provider"], entry["case"], entry.get("part", "")
        if key in entries or entry["class"] not in CLASSES or not entry["reason"]:
            raise SystemExit(f"{ENTRIES.name}: a second or a wrong entry for {key}")

        entries[key] = entry

    return entries


def table(*rows: tuple[str, ...]) -> str:
    """A Markdown table. The first row is its head."""
    head, *body = ("| " + " | ".join(row) + " |" for row in rows)

    return "\n".join([head, "|" + " --- |" * len(rows[0]), *body])


def write(
    versions: dict[str, str],
    found: dict[str, dict[str, dict[str, str]]],
    entries: dict[tuple[str, str, str], dict[str, str]],
) -> str:
    """The text of docs/conformance.md."""
    parts = [
        "<!-- `just conformance` generates this file. Do not edit it. -->",
        "# Conformance",
        "The cases in `tests/interop/test_conformance.py` follow the draft 0.2 of the "
        "[Secret Service API](https://specifications.freedesktop.org/secret-service/latest/). "
        "Each provider runs them on a private bus. This page lists each case that does not pass.",
        "- `choice`: the draft leaves it open, and the providers differ.\n"
        "- `fault of the other`: the draft says something else.\n"
        "- `fault of Cifra`: the draft has it, and Cifra does not.",
    ]
    totals = [("Provider", "Cases", "Cases that pass")]
    for name, version in versions.items():
        passed = sum(not case for case in found[name].values())
        totals.append((f"{name} {version}".strip(), str(len(found[name])), str(passed)))

    parts.append(table(*totals))
    for name in versions:
        rows = [("Case", "Result", "Class", "Reason")]
        for case, results_ in found[name].items():
            for part, result in results_.items():
                entry = entries[name, case, part]
                title = f"`{case}`" + (f", {part}" if part else "")
                rows.append((title, result, entry["class"], entry["reason"]))

        if len(rows) > 1:
            parts += [f"## {name}", table(*rows)]

    rows = [("Case", "Reason")]
    rows += [(f"`{name_of(case)}`", why) for case in cases() if (why := reason(case))]
    parts += ["## The cases for Cifra alone", table(*rows)]

    return "\n\n".join(parts) + "\n"


def compare(options: argparse.Namespace) -> int:
    """Run all providers, and compare the results with the entries and with the document."""
    peers: dict[str, dict[str, str]] = json.loads(os.environ["TEST_PEERS"])
    found = run_all(os.environ["TEST_DAEMON"], peers)
    if options.json:
        print(json.dumps(found, indent=2))

        return 0

    entries = read_entries()
    seen = {
        (name, case, part): result
        for name, results_ in found.items()
        for case, parts in results_.items()
        for part, result in parts.items()
    }
    faults = [
        f"no entry has the result `{result}` of {key}"
        for key, result in seen.items()
        if entries.get(key, {}).get("result") != result
    ]
    faults += [f"an entry without a difference: {key}" for key in entries.keys() - seen.keys()]
    if faults:
        print(*sorted(faults), sep="\n", file=sys.stderr)

        return 1

    versions = {OURS: ""} | {name: peer["version"] for name, peer in peers.items()}
    text = write(versions, found, entries)
    if options.check:
        if OUTPUT.read_text() != text:
            print(f"{OUTPUT.name} is stale. Run `just conformance`.", file=sys.stderr)

            return 1
    else:
        OUTPUT.write_text(text)

    return 0


def main() -> int:
    """Read the options and run."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("compare", help="run all providers, and write the document")
    command.add_argument("--check", action="store_true", help="only compare the document")
    command.add_argument("--json", action="store_true", help="only print the results")
    command.set_defaults(run=compare)
    command = commands.add_parser("results", help="print the results of one provider")
    command.add_argument("--ours", action="store_true", help="also run the cases for Cifra alone")
    command.set_defaults(run=results)
    command = commands.add_parser("first", help="print the path of the default collection")
    command.add_argument("--keep", type=Path, help="a new directory for the files of this start")
    command.set_defaults(run=first)
    options = parser.parse_args()

    return options.run(options)


if __name__ == "__main__":
    sys.exit(main())
