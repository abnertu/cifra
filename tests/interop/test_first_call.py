"""New clients call the daemon at once, and the daemon answers each.

gnome-keyring can handle the first call of a client before it registers the
client. It then aborts, about one time in some hundred calls. One core hides
the fault, so the test needs two.
"""

import os
import subprocess
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from durable import DurableTest
from harness import LOGIN, ROOT, SECRET, SERVICE

SECONDS = 15
UNLOCK_AT = 7
READ = ("get-property", SERVICE, LOGIN, f"{SECRET}.Collection", "Locked")
OPEN = ("call", SERVICE, ROOT, f"{SECRET}.Service", "OpenSession", "sv", "plain", "s", "")


def busctl(arguments: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    """One call from a client of its own."""
    return subprocess.run(
        ["busctl", "--user", "--timeout=5", *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


class FirstCallTest(DurableTest):
    def call_until(self, end: float, answers: str) -> None:
        """Send calls until this time. Each answer has one of the forms."""
        with ThreadPoolExecutor(4) as pool:
            while time.monotonic() < end:
                for result in pool.map(busctl, (READ, OPEN) * 10):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertRegex(result.stdout, answers)

    def test_each_new_client_gets_its_answer(self) -> None:
        self.assertGreaterEqual(len(os.sched_getaffinity(0)), 2, "needs two cores")
        start = time.monotonic()
        session = 'vo s "" "/'

        self.call_until(start + UNLOCK_AT, f"^(b true|{session})")
        with ThreadPoolExecutor(1) as pool:
            unlock = pool.submit(self.unlock)
            while not unlock.done():
                self.call_until(time.monotonic() + 0.1, f"^(b (true|false)|{session})")

            unlock.result()

        self.call_until(start + SECONDS, f"^(b false|{session})")
        self.assert_alive()


if __name__ == "__main__":
    unittest.main()
