"""Real clients of the Secret Service store and read secrets."""

import subprocess
import time
import unittest

import secretstorage
from harness import LOGIN, ROOT, SESSION, DaemonTest


def run(*command: str, given: str = "", status: int = 0) -> str:
    """Run a client and return its output."""
    result = subprocess.run(
        command, input=given, capture_output=True, text=True, check=False, timeout=30
    )
    if result.returncode != status:
        raise AssertionError(f"{command[0]} ended with {result.returncode}: {result.stderr}")

    return result.stdout


class ClientsTest(DaemonTest):
    def test_secret_tool(self) -> None:
        run("secret-tool", "store", "--label=probe", "app", "interop", given="synthetic-tool")

        self.assertEqual(run("secret-tool", "lookup", "app", "interop"), "synthetic-tool")
        self.assertIn("label = probe", run("secret-tool", "search", "app", "interop"))

        run("secret-tool", "clear", "app", "interop")
        run("secret-tool", "lookup", "app", "interop", status=1)

    def test_secret_tool_in_the_session_collection(self) -> None:
        # The path that libsecret makes of its constant `SECRET_COLLECTION_SESSION`.
        store = ("secret-tool", "store", "--label=probe", f"--collection={ROOT}/aliases/session")
        run(*store, "app", "session", given="synthetic-session")

        self.assertEqual(run("secret-tool", "lookup", "app", "session"), "synthetic-session")
        _signature, items = self.client.get(SESSION, "Collection", "Items")
        self.assertEqual(len(items), 1)

    def test_git_credential(self) -> None:
        git = ("git", "-c", "credential.helper=", "-c", "credential.helper=libsecret")
        host = "protocol=https\nhost=git.example\n"
        run(*git, "credential", "approve", given=f"{host}username=probe\npassword=synthetic-git\n")

        filled = run(*git, "credential", "fill", given=f"{host}\n")

        self.assertIn("username=probe\npassword=synthetic-git\n", filled)

    def test_secretstorage(self) -> None:
        connection = secretstorage.dbus_init()
        self.addCleanup(connection.close)
        collection = secretstorage.get_default_collection(connection)
        created = collection.create_item("probe", {"app": "storage"}, b"synthetic-storage")

        (found,) = collection.search_items({"app": "storage"})

        self.assertEqual(found.item_path, created.item_path)
        self.assertEqual(found.get_secret(), b"synthetic-storage")

    def test_dh_on_the_wire(self) -> None:
        captured = self.home / "bus.pcap"
        with captured.open("wb") as output:
            capture = subprocess.Popen(["busctl", "--user", "capture"], stdout=output)
            self.addCleanup(capture.wait)
            self.addCleanup(capture.terminate)
            marker = self.client.open_session()
            deadline = time.monotonic() + 10
            # The first secret crosses in a plain session, so the capture must hold it.
            while b"synthetic-in-the-open" not in captured.read_bytes():
                self.assertLess(time.monotonic(), deadline, "the capture holds no message")
                self.client.create(marker, "open", {"app": "open"}, b"synthetic-in-the-open")
                time.sleep(0.1)

            session, _shared = self.client.open_dh_session()
            item = self.client.create(session, "sealed", {"app": "sealed"}, b"synthetic-sealed")
            self.assertEqual(self.client.read(session, item), b"synthetic-sealed")

            run("secret-tool", "store", "--label=tool", "app", "tool", given="synthetic-by-tool")
            self.assertEqual(run("secret-tool", "lookup", "app", "tool"), "synthetic-by-tool")
            # The last secret in the open ends the part that the test reads.
            while b"synthetic-the-end" not in captured.read_bytes():
                self.assertLess(time.monotonic(), deadline, "the capture ended early")
                self.client.create(marker, "end", {"app": "end"}, b"synthetic-the-end")
                time.sleep(0.1)

        wire = captured.read_bytes()
        self.assertNotIn(b"synthetic-sealed", wire)
        self.assertNotIn(b"synthetic-by-tool", wire)
        self.assertTrue(item.startswith(LOGIN))


if __name__ == "__main__":
    unittest.main()
