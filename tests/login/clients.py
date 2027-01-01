"""The real clients: each one stores a secret, and reads it after a restart of the machine.

It is a script for recorded runs and no check. The last lines of the log have the results.
"""

import json
import shlex
import time
from collections import Counter
from dataclasses import dataclass
from typing import Protocol, cast

from lock_screen import is_open, session, start, unlock
from vm import SOCKET, STORE, Machine, Vm, check

HOST = "protocol=https\nhost=git.example\n"
LOGIN = f"{HOST}username=alice\n"
WITH_PASSWORD = f"{LOGIN}password=synthetic\n"
GIT = ("git", "-c", "credential.helper=", "-c", "credential.helper=libsecret", "credential")
CHROMIUM = (
    "chromium",
    "--headless",
    "--disable-gpu",
    "--user-data-dir=/home/alice/chromium",
    "--dump-dom",
)
PAGE = "http://127.0.0.1:8000"
COLLECTION = """\
import secretstorage
collection = secretstorage.get_default_collection(secretstorage.dbus_init())
if collection.is_locked():
    collection.unlock()
"""
# A change of a collection that a real client asks for, and that Cifra refuses.
REFUSED = ("SetAlias", "CreateCollection", "Delete")
PROFILE = "/home/alice/probe.remmina"
# Programs that hold the keyring open, and tell each second what they see.
LIBSECRET = """
import gi
gi.require_version("Secret", "1")
from gi.repository import GLib, Secret
service = Secret.Service.get_sync(Secret.ServiceFlags.LOAD_COLLECTIONS, None)
def look():
    print([(c.get_label(), c.get_locked(), sorted(i.get_label() for i in c.get_items()))
        for c in service.get_collections() if c.get_object_path().endswith("/login")], flush=True)
    return True
GLib.timeout_add(1000, look)
GLib.MainLoop().run()
"""
SECRETSTORAGE = """
import secretstorage, time
bus = secretstorage.dbus_init()
while True:
    try:
        collection = secretstorage.get_default_collection(bus)
        print(collection.is_locked(), len(list(collection.get_all_items())), flush=True)
    except Exception as error:
        print(type(error).__name__, error, flush=True)
    time.sleep(1)
"""


@dataclass
class Client:
    """How a client stores its secret, and what it prints when it has the secret again."""

    name: str
    store: tuple[str, ...]
    read: tuple[str, ...]
    expected: str
    given: str = ""
    asked: str = ""


CLIENTS = (
    Client(
        "secret-tool",
        ("secret-tool", "store", "--label=probe", "client", "secret-tool"),
        ("secret-tool", "lookup", "client", "secret-tool"),
        "synthetic",
        given="synthetic",
    ),
    Client(
        "git-libsecret",
        (*GIT, "approve"),
        (*GIT, "fill"),
        "password=synthetic",
        given=WITH_PASSWORD,
        asked=f"{LOGIN}\n",
    ),
    Client(
        "git-credential-manager",
        ("git-credential-manager", "store"),
        ("git-credential-manager", "get"),
        "password=synthetic",
        given=WITH_PASSWORD,
        asked=f"{LOGIN}\n",
    ),
    Client(
        "python-keyring",
        ("client-python", "-m", "keyring", "set", "probe", "alice"),
        ("client-python", "-m", "keyring", "get", "probe", "alice"),
        "synthetic",
        given="synthetic",
    ),
    Client(
        "secretstorage",
        (
            "client-python",
            "-c",
            f"{COLLECTION}collection.create_item('probe', {{'client': 'ss'}}, b'synthetic')",
        ),
        (
            "client-python",
            "-c",
            f"{COLLECTION}for item in collection.search_items({{'client': 'ss'}}):\n"
            "    print(item.get_label(), item.get_secret())",
        ),
        "probe b'synthetic'",
    ),
    Client(
        "qtkeychain",
        ("env", "QT_QPA_PLATFORM=offscreen", "testclient", "store", "probe", "synthetic"),
        ("env", "QT_QPA_PLATFORM=offscreen", "testclient", "restore", "probe"),
        "synthetic",
    ),
    Client(
        "electron",
        ("env", "PROBE_TEXT=synthetic", "PROBE_FILE=/home/alice/electron", "electron-probe"),
        ("env", "PROBE_FILE=/home/alice/electron", "electron-probe"),
        "synthetic",
    ),
    Client("chromium", (*CHROMIUM, f"{PAGE}/set"), (*CHROMIUM, f"{PAGE}/get"), "probe=synthetic"),
)


def start_client(vm: Vm, name: str, *command: str, given: str = "") -> str:
    """Start a client beside the compositor, and return the file with its output at its end."""
    file = f"/tmp/{name}"
    line = session(
        vm,
        "env",
        "XDG_CURRENT_DESKTOP=Hyprland",
        "XDG_SESSION_TYPE=wayland",
        "LANG=C.UTF-8",
        "GCM_CREDENTIAL_STORE=secretservice",
        "GCM_INTERACTIVE=0",
        "GIT_TERMINAL_PROMPT=0",
        "GSETTINGS_BACKEND=memory",
        *command,
    )
    vm.succeed(f"rm -f {file} {file}.new")
    vm.succeed(
        f"(printf %s {shlex.quote(given)} | ({line}) > {file}.new 2>&1; mv {file}.new {file}) "
        "> /dev/null 2>&1 &"
    )

    return file


def end_client(vm: Vm, file: str, timeout: int = 60) -> str:
    """Wait for the end of a client, and return its output."""
    return vm.machine.wait_until_succeeds(f"cat {file}", timeout=timeout).strip()


def run_client(vm: Vm, name: str, *command: str, given: str = "", timeout: int = 60) -> str:
    """Run a client to its end."""
    return end_client(vm, start_client(vm, name, *command, given=given), timeout)


def begin(vm: Vm, number: int) -> None:
    """Start what the clients need, and record each message on the bus."""
    start(vm)
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=60)
    for unit in ("postgresql-setup.service", "NetworkManager.service"):
        vm.machine.wait_for_unit(unit)

    server = f"{vm.tools['python']} {vm.tools['tests']}/cookie_server.py"
    monitor = vm.as_alice("busctl", "--user", "monitor", "--json=short")
    vm.succeed(f"({server}) > /dev/null 2>&1 &")
    vm.succeed(f"({monitor}) > /var/log/bus-{number} 2> /dev/null &")
    vm.succeed("printf 'synthetic\\n' | vncpasswd -f > /tmp/vnc")
    vm.succeed("(Xvnc :9 -rfbauth /tmp/vnc -localhost > /tmp/Xvnc 2>&1) > /dev/null 2>&1 &")
    start_client(vm, "applet", "nm-applet")


def calls(vm: Vm, number: int) -> Counter[str]:
    """How often the clients called each member."""
    found: Counter[str] = Counter()
    for line in vm.succeed(f"cat /var/log/bus-{number}").splitlines():
        if not line.endswith("}"):
            continue

        message = json.loads(line)
        path = str(message.get("path"))
        if message["type"] == "method_call" and path.startswith("/org/freedesktop/secrets"):
            # An item has a `Delete` too, which Cifra has.
            is_item = message["member"] == "Delete" and path.count("/") > 5
            found["Item.Delete" if is_item else message["member"]] += 1

    return found


def rows(vm: Vm) -> str:
    """The version of the encryption of each cookie in the database of Chromium."""
    program = (
        "import sqlite3; base = sqlite3.connect('/home/alice/chromium/Default/Cookies'); "
        "print([value[:3] for (value,) in base.execute('select encrypted_value from cookies')])"
    )

    return vm.succeed(f"{vm.tools['python']} -c {shlex.quote(program)}")


def run_pgadmin(vm: Vm, *options: str) -> str:
    """Run pgAdmin with the requests of its window."""
    program = f"{vm.tools['tests']}/pgadmin.py"

    # The program waits for the start of pgAdmin itself, and says why it ends.
    return run_client(vm, "pgadmin", vm.tools["python"], program, *options, timeout=360)


def store(vm: Vm) -> None:
    """Each client stores its secret at the open keyring."""
    for client in CLIENTS:
        output = run_client(vm, client.name, *client.store, given=client.given)
        print(client.name, "stored:", output)

    check(rows(vm) == "[b'v11']", rows(vm))
    vm.succeed(
        f"printf '[remmina]\\nname=probe\\nprotocol=VNC\\nserver=127.0.0.1:5909\\n' > {PROFILE}"
    )
    vm.succeed(f"chown alice {PROFILE}")
    change = ("remmina", "--update-profile", PROFILE, "--set-option", "password=synthetic")
    print("remmina stored:", run_client(vm, "remmina", *change))
    vm.succeed(f"! grep synthetic {PROFILE}")
    key = vm.succeed("wg genkey")
    wireguard = (
        "connection add type wireguard ifname wg9 con-name wg9 autoconnect no ipv4.method manual "
        "ipv4.addresses 10.9.0.1/24 wireguard.private-key-flags 1 wireguard.private-key"
    )
    print("networkmanager stored:", vm.alice("nmcli", *wireguard.split(), key))
    print("pgadmin stored:", run_pgadmin(vm, "store", "5")[:300])


class Camera(Machine, Protocol):
    """The driver of a virtual machine, which can copy a file out of it."""

    def copy_from_vm(self, source: str) -> None: ...


def take_picture(vm: Vm, name: str) -> None:
    """Keep a picture of the screen beside the log."""
    vm.succeed(f"({session(vm, 'grim', '-')}) > /tmp/{name}.png")
    cast(Camera, vm.machine).copy_from_vm(f"/tmp/{name}.png")


def wait_for_vnc(vm: Vm) -> str:
    """Whether the VNC server took the password. It names the format of its pixels after that."""
    vm.machine.execute(
        "timeout 30 sh -c 'until grep -q \"default pixel format\" /tmp/Xvnc; do sleep 1; done'"
    )
    log = vm.succeed("cat /tmp/Xvnc")

    return "has its secret" if "default pixel format" in log else log[-300:]


def read(vm: Vm) -> dict[str, str]:
    """Start each client at the locked keyring, type the password, and see what each one has."""
    found: dict[str, str] = {}
    start_client(vm, "seahorse", "seahorse")
    files = {
        client.name: start_client(vm, client.name, *client.read, given=client.asked)
        for client in CLIENTS
    }
    start_client(vm, "remmina", "remmina", "--connect", PROFILE)
    start_client(vm, "networkmanager", "nmcli", "--wait", "110", "connection", "up", "wg9")
    found["pgadmin, locked"] = run_pgadmin(vm, "read", "5")[:300]
    time.sleep(5)
    for name, file in files.items():
        check(vm.machine.execute(f"test -e {file}")[0], name, "ended before the unlock")

    found["prompts before the unlock"] = vm.report()["prompts"]
    unlock(vm)
    check(is_open(vm), vm.report())
    for client in CLIENTS:
        output = end_client(vm, files[client.name])
        found[client.name] = "has its secret" if client.expected in output else output

    found["chromium, rows"] = rows(vm)
    found["networkmanager"] = end_client(vm, "/tmp/networkmanager").splitlines()[-1]
    found["remmina"] = wait_for_vnc(vm)
    vm.machine.execute("pkill remmina")
    found["pgadmin"] = run_pgadmin(vm, "read", "5")[:300]

    return found


def wait_for_long(vm: Vm) -> str:
    """Chromium waits for 10 minutes, and has its cookie."""
    vm.alice("cifra", "lock")
    file = start_client(vm, "chromium", *CHROMIUM, f"{PAGE}/get")
    vm.wait_for_report(lambda report: report.get("prompts") != "0 waiting")
    time.sleep(600)
    check(vm.machine.execute(f"test -e {file}")[0], "Chromium ended before the unlock")
    vm.alice("cifra", "unlock", text=f"{vm.password}\n")

    return f"{'probe=synthetic' in end_client(vm, file)}, {rows(vm)}"


def stop_collection(vm: Vm) -> list[str]:
    """Clients that live for long see the collection go at a fault of its file, and come back."""
    found = []
    long = {"libsecret": LIBSECRET, "long-secretstorage": SECRETSTORAGE}
    for name, program in long.items():
        start_client(vm, name, "client-python", "-c", program)

    def look(moment: str) -> None:
        time.sleep(4)
        take_picture(vm, moment)
        for name in long:
            found.append(f"{moment}, {name}: {vm.succeed(f'tail -n 1 /tmp/{name}.new')}")

        for name in ("seahorse", "nm-applet"):
            status, _ = vm.machine.execute(f"pgrep -f '^{name}'")
            found.append(f"{moment}, {name}: {'runs' if status == 0 else 'ended'}")

    look("open")
    vm.alice("cifra", "lock")
    file = f"{STORE}/login.collection"
    vm.succeed(f"cp {file} /tmp/good; printf x | dd of={file} bs=1 seek=200 conv=notrunc")
    vm.alice("cifra", "unlock", text=f"{vm.password}\n", status=None)
    found.append(vm.report()["login.collection"])
    look("stopped")
    vm.succeed(f"cat /tmp/good > {file}")
    vm.alice("cifra", "unlock", text=f"{vm.password}\n", status=None)
    found.append(vm.report()["login.collection"])
    look("repaired")

    return found


def run(vm: Vm) -> None:
    """Store, restart the machine, start the clients, unlock at the lock screen, and read."""
    begin(vm, 1)
    unlock(vm)
    store(vm)
    first = calls(vm, 1)
    vm.machine.shutdown()
    vm.machine.start()
    begin(vm, 2)
    found = read(vm)
    found["chromium, 10 minutes"] = wait_for_long(vm)
    check(found["chromium, 10 minutes"] == "True, [b'v11']", found)
    lines = stop_collection(vm)
    second = calls(vm, 2)
    for name, result in found.items():
        print(f"RESULT {name}: {result}")

    for line in lines:
        print(f"RESULT {line}")

    check("Server connected" in found["pgadmin"], "pgAdmin has no password")
    check("success" in found["networkmanager"], "the profile of NetworkManager did not come up")
    for name in [*(client.name for client in CLIENTS), "remmina"]:
        check(found[name] == "has its secret", name, found[name])

    check("False" in lines[-4], "libsecret sees the repaired collection as locked")
    for number, members in enumerate((first, second), 1):
        print(f"RESULT calls of start {number}: {dict(members)}")
        check(not any(members[name] for name in REFUSED), "a client called a refused member")
