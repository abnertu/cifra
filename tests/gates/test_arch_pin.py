"""`scripts/arch_pin.py update` with an archive of its own, which can lack a day."""

import datetime
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "scripts"))

import arch_pin

TODAY = datetime.date(2027, 1, 1)


class Archive(BaseHTTPRequestHandler):
    """Two archives and the list of images. `answers` has the status of each path."""

    answers: dict[str, int]

    def do_GET(self) -> None:
        if self.path == "/tags":
            names = ("base-20261231.0.1", "base-20261228.0.1", "base-20261220.0.1")
            tags = [{"name": name, "digest": name} for name in names]
            self.reply(200, json.dumps({"results": tags}).encode())
        else:
            self.reply(self.answers.get(self.path, 404))

    do_HEAD = do_GET

    def reply(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class UpdateTest(unittest.TestCase):
    def setUp(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Archive)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{server.server_port}"
        self.lock = Path(self.enterContext(tempfile.TemporaryDirectory())) / "arch.json"
        self.before = {"snapshot": "2026-12-01", "image": "old", "mirror": "synthetic"}
        self.lock.write_text(json.dumps(self.before))
        for name, value in (
            ("LOCK", self.lock),
            ("TAGS", f"{address}/tags"),
            ("ARCHIVES", (f"{address}/first", f"{address}/second")),
            ("today", lambda: TODAY),
        ):
            self.enterContext(mock.patch.object(arch_pin, name, value))

    def update(self, days: dict[str, int]) -> dict[str, str]:
        """Update with the status that some days have. Each other day is missing."""
        Archive.answers = {
            f"/{archive}/{day}/core/os/x86_64/core.db": status
            for name, status in days.items()
            for archive, day in [name.split(" ")]
        }
        with mock.patch.object(sys, "argv", ["arch_pin.py", "update"]):
            arch_pin.main()

        return json.loads(self.lock.read_text())

    def test_the_newest_day_that_an_archive_has(self) -> None:
        for days, snapshot, image in (
            ({"first 2026/12/31": 200, "first 2026/12/29": 200}, "2026-12-31", "20261228"),
            ({"first 2026/12/29": 200, "first 2026/12/28": 200}, "2026-12-29", "20261228"),
            ({"second 2026/12/30": 200, "first 2026/12/29": 200}, "2026-12-30", "20261228"),
            ({"first 2026/12/25": 200}, "2026-12-25", "20261220"),
        ):
            with self.subTest(days):
                lock = self.update(days)
                self.assertEqual(lock["snapshot"], snapshot)
                self.assertIn(image, lock["image"])

    def test_no_answer_changes_nothing(self) -> None:
        old = {"first 2026/12/29": 200}
        for days in (
            {"first 2026/12/24": 200},
            old | {"first 2026/12/31": 503},
            old | {"second 2026/12/31": 503},
        ):
            with self.subTest(days):
                with self.assertRaises(SystemExit) as error:
                    self.update(days)

                self.assertIsInstance(error.exception.code, str)
                self.assertEqual(json.loads(self.lock.read_text()), self.before)


if __name__ == "__main__":
    unittest.main()
