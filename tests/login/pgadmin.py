"""Use pgAdmin as its window does: `store` saves a server with its password, and `read` connects to it.

The command line of pgAdmin has no way to do that, so this program sends the requests of the window.
"""

import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

ROOT = "http://127.0.0.1:5050"
SERVER = {
    "name": "probe",
    "host": "127.0.0.1",
    "port": 5432,
    "db": "alice",
    "username": "alice",
    "password": "synthetic-database",
    "save_password": True,
    "connect_now": True,
    "connection_params": [{"name": "sslmode", "value": "prefer", "keyword": "sslmode"}],
}


class Window:
    """The requests of one window."""

    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar()), urllib.request.ProxyHandler({})
        )
        self.token = ""

    def ask(self, path: str, body: object = None) -> str:
        """The answer to one request, also when it is an error."""
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "X-pgA-CSRFToken": self.token}
        request = urllib.request.Request(ROOT + path, data, headers)
        try:
            with self.opener.open(request, timeout=300) as answer:
                return answer.read().decode()
        except urllib.error.HTTPError as error:
            return error.read().decode()

    def open(self) -> None:
        """Wait for the program, and take the token that each later request needs."""
        # The start takes 25 seconds on an idle computer, and more than 60 beside other checks.
        end = time.monotonic() + 300
        while True:
            try:
                page = self.ask("/browser/") + self.ask("/browser/js/utils.js")

                break
            except OSError:
                if time.monotonic() > end:
                    raise

                time.sleep(0.5)

        found = re.search(r"csrf_token'?\]? ?[=:] ?['\"]([^'\"]+)", page)
        if not found:
            raise SystemExit(f"no token: {page[:2000]}")

        self.token = found[1]


def main(act: str, wait: str = "0", password: str = "") -> None:
    """Start pgAdmin, wait as a person does, and print what its window would show."""
    with subprocess.Popen(
        ["pgadmin4"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ) as program:
        try:
            window = Window()
            window.open()
            time.sleep(float(wait))
            answer = json.loads(window.ask("/browser/master_password", {"password": password}))
            if not answer["data"]["present"]:
                print("pgAdmin asks for a master password")
            elif act == "store":
                print(window.ask("/browser/server/obj/1/", SERVER))
            else:
                print(window.ask("/browser/server/connect/1/1", {}))
        finally:
            program.terminate()


main(*sys.argv[1:])
