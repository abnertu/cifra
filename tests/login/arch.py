#!/usr/bin/env python3
"""Run the login subtests in an Arch Linux container with systemd, PAM and gnome-keyring.

The container is rootless, has no network, and goes away at the end. The passwords are synthetic.
Nothing of the host gets into it but the Nix store, which it can only read.

The argument is the file `archTools` of `nix/login.nix`. `just arch-login` builds it.
"""

import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import arch_pin  # noqa: E402
import login_faults  # noqa: E402
import login_units  # noqa: E402
import login_unlock  # noqa: E402
import soak_unit  # noqa: E402
from vm import ALICE, DATA, RUNTIME, SOCKET, Vm, check  # noqa: E402

NAME = "cifra-arch-login"
IMAGE = f"localhost/{NAME}"
# A download that stalls ends here, and the second try keeps the finished layers.
BUILD_SECONDS = 600
START_SECONDS = 60
# podman 6.2.1 once kept the client of a finished command for 4 minutes.
POLL_SECONDS = 30

CONTAINERFILE = """
FROM {image}
RUN printf '{servers}' > /etc/pacman.d/mirrorlist
RUN pacman -Syu --noconfirm --needed gnome-keyring libsecret sudo && pacman -Scc --noconfirm
"""

# The account, the programs and the units. Home Manager links the units into the home in the same way.
SETUP = """
set -eu
fixture=$1
useradd --create-home --uid 1000 --groups wheel alice
echo 'alice:alice-Synthetic-1' | chpasswd
ln -s "$fixture"/bin/cifra "$fixture"/bin/cifrad /usr/bin/
cd /home/alice
units=.config/systemd/user
setpriv --reuid=1000 --regid=1000 --clear-groups mkdir -p "$units"/sockets.target.wants
ln -s "$fixture"/lib/systemd/user/cifra.* "$units"/
ln -s ../cifra.socket "$units"/sockets.target.wants/
"""

# It runs before systemd. dbus-broker needs a machine ID, and finds no user from after the boot.
PREPARE = f"""
{SETUP}
tr -d - < /proc/sys/kernel/random/uuid > /etc/machine-id
echo '%wheel ALL=(ALL:ALL) ALL' > /etc/sudoers.d/wheel
{{ echo 'auth requisite pam_unix.so'; cat "$fixture"/share/cifra/pam/lock; }} > /etc/pam.d/lock
cat "$fixture"/share/cifra/pam/passwd > /etc/pam.d/passwd
exec /usr/lib/systemd/systemd
"""


class Podman:
    """The part of the NixOS test driver that the subtests use, for a container."""

    def __init__(self, name: str) -> None:
        self.name = name

    def execute(self, command: str, timeout: int = 900) -> tuple[int, str]:
        result = subprocess.run(
            ["podman", "exec", self.name, "bash", "-o", "pipefail", "-c", command],
            stdout=subprocess.PIPE,
            timeout=timeout,
        )

        return result.returncode, result.stdout.decode(errors="replace")

    def succeed(self, *commands: str, timeout: int | None = None) -> str:
        output = ""
        for command in commands:
            status, part = self.execute(f"set -eu; {command}")
            if status != 0:
                raise AssertionError(f"{command} ended with {status}: {part}")

            output += part

        return output

    def wait_until_succeeds(self, command: str, timeout: int = 900) -> str:
        end = time.monotonic() + timeout
        while True:
            try:
                status, output = self.execute(command, timeout=POLL_SECONDS)
            except subprocess.TimeoutExpired:
                status, output = 124, "the call did not end"

            if status == 0:
                return output

            if time.monotonic() > end:
                raise AssertionError(f"{command} did not succeed in {timeout} s: {output}")

            time.sleep(0.2)

    def wait_for_unit(self, unit: str, user: str | None = None) -> None:
        self.wait_until_succeeds(f"systemctl is-active {unit}", timeout=START_SECONDS)

    @contextmanager
    def nested(self, name: str) -> Iterator[None]:
        print(f"=== {name}", flush=True)
        start = time.monotonic()
        yield
        print(f"    passed in {time.monotonic() - start:.1f} s", flush=True)

    def wait_until_tty_matches(self, tty: str, regexp: str, timeout: int = 900) -> None:
        raise NotImplementedError

    def send_chars(self, chars: str, delay: float | None = 0.01) -> None:
        raise NotImplementedError

    def send_key(self, key: str) -> None:
        raise NotImplementedError

    def shutdown(self) -> None:
        raise NotImplementedError

    def start(self) -> None:
        raise NotImplementedError


class Container(Vm):
    """Arch Linux in a container. It has no first terminal and no restart."""

    path = "/usr/bin"
    absent = frozenset({"resolver", "Nix daemon", "device", "interfaces", "key"})
    group = 1000

    def log_in(self) -> None:
        """Log in with `login` on a terminal. The shell stays until the session ends."""
        self.succeed(f"test ! -e {RUNTIME}")
        answers = (self.password,)
        self.converse("login", "alice", answers=answers, user=0, background="/tmp/login")
        self.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=START_SECONDS)

    def start_again(self) -> None:
        """A new user manager is in the place of the restart."""
        before = self.succeed(f"systemctl show --value --property=MainPID user@{ALICE}.service")
        self.succeed("loginctl terminate-user alice")
        self.machine.wait_until_succeeds(
            f"test ! -e /proc/{before} && test ! -e {RUNTIME}", timeout=START_SECONDS
        )
        self.log_in()


def build_image(name: str, text: str, context: Path, *options: str) -> None:
    """Build an image on the Arch Linux of `checks/arch.json`."""
    lock = arch_pin.load()
    servers = arch_pin.servers(lock).replace("\n", "\\n")
    text = text.format(image=lock["image"], servers=servers)
    command = ["podman", "build", "--quiet", "--tag", name, *options, "--file", "-", str(context)]
    for is_last in (False, True):
        try:
            subprocess.run(command, input=text.encode(), check=True, timeout=BUILD_SECONDS)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if is_last:
                raise

            print("The image failed. One more try.", file=sys.stderr)
        else:
            return


@contextmanager
def container(fixture: str) -> Iterator[Podman]:
    """Start the container, and remove it at the end."""
    options = ["--rm", "--detach", "--name", NAME, "--network", "none", "--memory", "2g"]
    # systemd and two of the faults mount file systems, inside the user namespace of the container.
    options += [
        "--systemd",
        "always",
        "--cap-add",
        "SYS_ADMIN",
        "--volume",
        "/nix/store:/nix/store:ro",
        # A unit with its own processes needs a new `/proc`, and the kernel refuses that beside a masked one.
        "--security-opt",
        "unmask=/proc/*",
    ]
    subprocess.run(["podman", "rm", "--force", "--ignore", NAME], check=True)
    command = ["podman", "run", *options, IMAGE, "bash", "-c", PREPARE, "prepare", fixture]
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    machine = Podman(NAME)
    try:
        machine.wait_for_unit("multi-user.target")
        yield machine
    except BaseException:
        print(machine.execute("journalctl --no-pager --lines 60")[1], file=sys.stderr)
        raise
    finally:
        subprocess.run(["podman", "rm", "--force", "--time", "5", NAME], check=True)


def dbus(vm: Container) -> None:
    """our daemon answers beside an installed gnome-keyring"""
    # Home Manager links the file to this place too. It comes late, so that the first login has a
    # home without `~/.local/share`.
    name = "dbus-1/services/org.freedesktop.secrets.service"
    vm.succeed(f"test -e /usr/share/{name}")
    vm.alice("mkdir", "-p", f"{DATA}/dbus-1/services")
    vm.alice("ln", "-s", f"{vm.tools['fixture']}/share/{name}", f"{DATA}/{name}")
    bus = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
    vm.alice("busctl", "--user", "call", *bus, "ReloadConfig")
    login_units.dbus(vm)


def soak(vm: Container) -> None:
    """the long soak runs in its sandbox, and ends without its declaration"""
    soak_unit.switch(vm, is_declared=True)
    soak_unit.wait_for_report(vm, "rounds", 1)
    # The probe looks for the control socket of gnome-keyring.
    soak_unit.control(vm, "start", "gnome-keyring-daemon.socket")
    soak_unit.sandbox(vm)
    soak_unit.withdraw(vm)


def update(vm: Container) -> None:
    """a generation with other unit files keeps the daemon, which holds the key"""
    login_units.check_open(vm)
    show = ("systemctl", "--user", "show", "--value")
    before = [vm.alice(*show, "--property=MainPID", "cifra.service")]
    before.append(vm.alice(*show, "--property=ActiveEnterTimestampMonotonic", "cifra.socket"))
    # The same programs at their own store path, as a new build would have them.
    fixture = f"{vm.tools['fixture']}/bin"
    programs = vm.succeed(f"dirname $(readlink -f {fixture}/cifrad)").strip()
    vm.succeed(f"""
        cp -rL {soak_unit.UNITS} /tmp/before
        for unit in cifra.socket cifra.service; do
          sed 's|{fixture}/|{programs}/|' /tmp/before/$unit > /tmp/$unit
          rm {soak_unit.UNITS}/$unit
          cp /tmp/$unit {soak_unit.UNITS}/
        done
    """)
    vm.alice(vm.tools["sd_switch"], "--old-units", "/tmp/before", "--new-units", soak_unit.UNITS)
    after = [vm.alice(*show, "--property=MainPID", "cifra.service")]
    after.append(vm.alice(*show, "--property=ActiveEnterTimestampMonotonic", "cifra.socket"))
    check(after == before, before, after)
    check(vm.report()["login.collection"].startswith("open"), vm.report())
    # The next start takes the new files.
    for unit, prop in (("cifra.service", "ExecStart"), ("cifra.socket", "ExecStartPre")):
        check(programs in vm.alice(*show, f"--property={prop}", unit), unit)


def main() -> None:
    tools = json.loads(Path(sys.argv[1]).read_text())
    with tempfile.TemporaryDirectory() as empty:
        build_image(IMAGE, CONTAINERFILE, Path(empty))

    with container(tools["fixture"]) as machine:
        vm = Container(machine, tools)
        login_unlock.run(vm)
        with vm.subtest(f"dbus: {dbus.__doc__}"):
            dbus(vm)

        with vm.subtest(f"many_starts: {login_units.many_starts.__doc__}"):
            # Nobody knows the password of the last keyring.
            login_faults.fresh(vm)
            login_units.many_starts(vm)

        with vm.subtest(f"update: {update.__doc__}"):
            update(vm)

        login_faults.run(vm)
        with vm.subtest(f"soak: {soak.__doc__}"):
            soak(vm)


if __name__ == "__main__":
    main()
