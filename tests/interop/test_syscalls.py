"""The system calls of a write, in the order that docs/durability.md gives.

The tests of the store use a file system in memory. This one sees that the real
one gets each sync. `strace` reports the calls of the two programs.
"""

import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from durable import CIFRA, CIFRAD, PASSWORD, DurableTest

STRACE = shutil.which("strace") or "strace"
CALL = re.compile(r"(\w+)\((.*)\)\s+= (\d+)")
NAMES = re.compile(r'"([^"]*)"')


def strace(trace: Path, *command: str) -> list[str]:
    """The command under strace. The command stays the child, so a kill hits it."""
    calls = "trace=openat,write,fsync,fdatasync,renameat,renameat2"

    return [STRACE, "-D", "-f", "-o", str(trace), "-e", calls, *command]


def read_calls(trace: Path) -> list[tuple[str, str, list[str]]]:
    """The calls that change the store. Each has a descriptor and its names."""
    # strace runs beside the program, and its last line says how the program ended.
    end = time.monotonic() + 10
    while "+++" not in (text := trace.read_text()).splitlines()[-1]:
        if time.monotonic() > end:
            raise AssertionError(f"the trace has no end: {text[-500:]}")

        time.sleep(0.02)

    calls: list[tuple[str, str, list[str]]] = []
    new_file = ""
    for line in text.splitlines():
        if not (match := CALL.search(line)):
            continue

        name, arguments, result = match.groups()
        first = arguments.split(",", 1)[0]
        if name == "openat" and "O_CREAT" in arguments:
            new_file = result
            calls.append(("create", result, NAMES.findall(arguments)))
        # A write to another descriptor wakes a thread, or goes to the terminal.
        elif name != "openat" and (name != "write" or first == new_file):
            calls.append((name.removesuffix("2"), first, NAMES.findall(arguments)))

    return calls


class SystemCallTest(DurableTest):
    def test_a_change(self) -> None:
        self.kill()
        trace = self.home / "daemon.trace"
        self.command = strace(trace, CIFRAD)
        self.start()
        self.unlock()
        session = self.client.open_session()
        self.client.create(session, "label", {"name": "value"}, b"synthetic")
        self.kill()

        calls = read_calls(trace)
        first = calls.index(next(call for call in calls if ".login.collection.new" in call[2]))
        create, write, sync, rename, last_sync = calls[first : first + 5]
        self.assertEqual((create[0], write[0], write[1]), ("create", "write", create[1]))
        self.assertEqual(sync[:2], ("fsync", create[1]))
        self.assertEqual(
            (rename[0], rename[2]), ("renameat", [".login.collection.new", "login.collection"])
        )
        self.assertEqual(last_sync[:2], ("fsync", rename[1]))

    def test_a_password_change(self) -> None:
        self.kill()
        trace = self.home / "cifra.trace"
        subprocess.run(
            strace(trace, CIFRA, "change-password", *self.cost),
            input=PASSWORD + b"\nchanged\n",
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=60,
        )

        # The process of `cifra` hides its memory, so the trace has no names.
        calls = read_calls(trace)
        self.assertEqual(
            [call[0] for call in calls], ["create", "write", "fsync", "renameat", "fsync"] * 2
        )
        for create, _write, sync, rename, last_sync in (calls[:5], calls[5:]):
            self.assertEqual(sync[1], create[1])
            self.assertEqual(last_sync[1], rename[1])
            self.assertNotEqual(sync[1], last_sync[1])


if __name__ == "__main__":
    unittest.main()
