"""The program behind gate 2, with shell scripts in place of the fuzz targets."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent.parent / "scripts" / "fuzz_time.py"
# The exit status of libFuzzer after SIGINT.
GOOD = "trap 'exit 72' INT; while :; do :; done"
# 2 seconds of CPU time.
HOURS = 2 / 3600


class FuzzTimeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def run_target(self, script: str) -> tuple[int, str]:
        """The exit status and the output for a target with this body."""
        target = self.home / "target"
        target.write_text(f"#!/bin/sh\n{script}\n")
        target.chmod(0o755)
        command = [sys.executable, "-B", str(SCRIPT), str(target), "--hours", str(HOURS)]
        command += ["--processes", "2", "--seed", "5", "--output", str(self.home / "output")]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)

        return result.returncode, result.stdout + result.stderr

    def test_the_full_time(self) -> None:
        status, output = self.run_target(f'echo "$*"; {GOOD}')
        self.assertEqual(status, 0, output)
        self.assertRegex(output, r"CPU time: 0\.000\d hours, and 0\.0006 are necessary")
        # Each process has a seed of its own, and the log is in the output.
        self.assertIn("-seed=5 ", output)
        self.assertIn("-seed=6 ", output)

    def test_a_process_that_waits_adds_no_time(self) -> None:
        # 3 seconds on the clock, and then an end without the time.
        status, output = self.run_target("sleep 3")
        self.assertEqual(status, 1)
        self.assertIn("ended by itself with status 0", output)

    def test_a_finding_in_one_process(self) -> None:
        status, output = self.run_target(
            f'case "$*" in *-seed=6*) echo "a finding"; exit 77;; esac; {GOOD}'
        )
        self.assertEqual(status, 1)
        self.assertIn("ended by itself with status 77", output)
        self.assertIn("a finding", output)

    def test_a_finding_at_the_end(self) -> None:
        status, output = self.run_target(GOOD.replace("72", "77"))
        self.assertEqual(status, 1)
        self.assertIn("ended with status 77", output)


if __name__ == "__main__":
    unittest.main()
