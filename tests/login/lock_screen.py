"""The real lock screen: hyprlock in Hyprland, with keys that arrive as from a keyboard."""

import time

from login_unlock import check_item, store_item
from vm import ALICE, RUNTIME, SOCKET, STORE, Vm, check

LOCKER = "pgrep -x hyprlock"
# The background of the lock in `nix/login.nix`.
COLOR = "16 32 48"


def session(vm: Vm, *command: str) -> str:
    """The shell command that runs `command` beside the compositor of alice."""
    # Hyprland names a directory after its instance.
    instance = f"HYPRLAND_INSTANCE_SIGNATURE=$(ls {RUNTIME}/hypr | head -n 1)"
    display = f"WAYLAND_DISPLAY=$(ls {RUNTIME} | grep -x 'wayland-[0-9]*' | head -n 1)"

    return vm.as_alice("sh", "-c", f'{instance} {display} exec "$@"', "session", *command)


def corner(vm: Vm) -> str:
    """The color in the corner of the screen, or nothing before it has one."""
    shot = session(vm, "timeout", "5", "grim", "-g", "0,0 1x1", "-t", "ppm", "-")

    return " ".join(vm.machine.execute(f"{shot} | tail -c 3 | od -An -tu1")[1].split())


def wait_for_lock(vm: Vm) -> None:
    """Wait for the surface of the lock, which takes no key before."""
    vm.machine.wait_until_succeeds(LOCKER, timeout=120)
    end = time.monotonic() + 60
    while (found := corner(vm)) != COLOR:
        check(time.monotonic() < end, f"the corner is {found!r}")
        time.sleep(0.2)


def lock(vm: Vm) -> None:
    """Lock the screen again."""
    command = session(vm, "hyprlock", "--config", "/etc/lock/hyprlock.conf")
    vm.succeed(f"({command}) > /tmp/hyprlock 2>&1 &")
    wait_for_lock(vm)


def refuse(vm: Vm) -> None:
    """Type a wrong password, and see the lock stay."""
    count = "journalctl --no-pager | grep -c 'pam_unix(hyprlock:auth): authentication failure'"
    before = int(vm.machine.execute(count)[1])
    vm.machine.send_chars("wrong\n")
    vm.machine.wait_until_succeeds(f"test $({count}) -gt {before}", timeout=30)
    time.sleep(3)
    vm.succeed(LOCKER)


def unlock(vm: Vm) -> None:
    """Type the password, and see the lock go."""
    vm.machine.send_chars(f"{vm.password}\n")
    vm.machine.wait_until_succeeds(f"! {LOCKER}", timeout=30)


def start(vm: Vm) -> None:
    # `wait_for_unit` fails before the first terminal asks for the unit.
    vm.machine.wait_until_succeeds(f"systemctl is-active user@{ALICE}.service", timeout=120)
    wait_for_lock(vm)


def control(vm: Vm) -> None:
    """The lock works without Cifra."""
    start(vm)
    with vm.subtest("control: a wrong password, the right one, and the lock again"):
        refuse(vm)
        unlock(vm)
        lock(vm)
        refuse(vm)
        unlock(vm)


def start_lookup(vm: Vm, number: int) -> str:
    """Start a program that needs the closed keyring, and return the file with its output."""
    file = "/tmp/lookup"
    command = vm.as_alice("secret-tool", "lookup", "number", str(number))
    vm.succeed(f"rm -f {file}")
    vm.succeed(f"({command} > {file}.new 2>&1; mv {file}.new {file}) > /dev/null 2>&1 &")

    return file


def is_open(vm: Vm) -> bool:
    return vm.report().get("login.collection", "").startswith("open")


def run(vm: Vm) -> None:
    """The password at the lock opens the keyring, and follows `passwd`."""
    start(vm)
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=60)
    with vm.subtest("wrong: a wrong password makes and opens nothing"):
        refuse(vm)
        vm.succeed(f'test -z "$(ls -A {STORE})"')

    with vm.subtest("unlock: the password opens the keyring"):
        unlock(vm)
        check(is_open(vm), vm.report())
        store_item(vm, 1)

    with vm.subtest("again: a locked keyring stays locked for a wrong password"):
        vm.alice("cifra", "lock")
        lock(vm)
        refuse(vm)
        check(not is_open(vm), vm.report())
        unlock(vm)
        check(is_open(vm), vm.report())
        check_item(vm, 1)

    with vm.subtest("passwd: the new password opens the keyring after a restart"):
        result = vm.passwd("alice-Synthetic-2")
        check(result.status == 0 and not result.helper, result)
        vm.password = "alice-Synthetic-2"
        vm.machine.shutdown()
        vm.machine.start()
        start(vm)
        check(not is_open(vm), vm.report())
        # A program that starts before the first unlock waits for the typed password.
        file = start_lookup(vm, 1)
        vm.wait_for_report(lambda report: report.get("prompts") == "1 waiting")
        refuse(vm)
        vm.succeed(f"test ! -e {file}")
        unlock(vm)
        check(is_open(vm), vm.report())
        found = vm.machine.wait_until_succeeds(f"cat {file}", timeout=30).strip()
        check(found == "secret-1", found, vm.report())
        check_item(vm, 1)
