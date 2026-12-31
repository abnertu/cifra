"""The units: activation, the states that wait, the guard, the sandbox and what a crash leaves."""

import json
import re
import time

from vm import ALICE, BOB, DATA, PATH, RUNTIME, SOCKET, STORE, Vm, check

SERVICE = "org.freedesktop.secrets"
SEARCH = (
    "busctl", "--user", "call", SERVICE, "/org/freedesktop/secrets",
    "org.freedesktop.Secret.Service", "SearchItems", "a{ss}", "0",
)  # fmt: skip


def run(vm: Vm) -> None:
    vm.machine.wait_for_unit(f"user@{ALICE}.service")
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=60)
    for subtest in (
        guard,
        by_hand,
        dbus,
        activation,
        name_taken,
        in_use,
        sandbox,
        other_user,
        no_trace,
    ):
        # systemd refuses the sixth start within 10 seconds, and the subtests start more often.
        control(vm, "reset-failed", "cifra.service")
        with vm.subtest(f"{subtest.__name__}: {subtest.__doc__}"):
            subtest(vm)


def control(vm: Vm, *command: str) -> str:
    return vm.alice("systemctl", "--user", *command)


def stop(vm: Vm) -> None:
    """End the daemon. The socket still listens."""
    control(vm, "stop", "cifra.service")
    vm.succeed("! pgrep -x cifrad")


def owner(vm: Vm) -> str:
    """The process that owns the name of the service."""
    command = ("busctl", "--user", "--no-pager", "status", SERVICE)
    lines = vm.alice(*command, status=None).splitlines()

    return next((line.removeprefix("PID=") for line in lines if line.startswith("PID=")), "")


def check_open(vm: Vm) -> None:
    """The lock screen opens the keyring."""
    check(vm.pam("lock", vm.password).status == 0)
    check(vm.report()["login.collection"].startswith("open"), vm.report())


def files(vm: Vm) -> str:
    """The identity, the size and the times of each file of the store."""
    return vm.succeed(f"cd {STORE} && stat -c '%n %i %s %y %z' $(ls -A)")


def guard(vm: Vm) -> None:
    """the default package refuses the bus of a login session"""
    control(vm, "stop", "cifra.service", "cifra.socket")
    # A guard that is gone would serve until the end of the time.
    output = vm.alice("timeout", "10", vm.tools["default"], status=4)
    check("refused" in output, output)
    check(owner(vm) == "", "somebody owns the name")
    control(vm, "start", "cifra.socket")


def by_hand(vm: Vm) -> None:
    """a daemon that a person starts leaves the socket to the unit"""
    vm.succeed("! pgrep -x cifrad")
    for _ in ("before the first activation", "after it"):
        output = vm.alice("timeout", "10", "cifrad", status=7)
        check(SOCKET in output, output)
        check_open(vm)


def dbus(vm: Vm) -> None:
    """a search before the first unlock finds a locked keyring"""
    vm.alice("secret-tool", "store", "--label=synthetic", "number", "1", text="secret-1")
    stop(vm)
    # The first list has the open items, and the second one the locked items.
    output = vm.alice(*SEARCH)
    check(re.match("aoao 0 [1-9]", output), output)
    check(owner(vm) == vm.succeed("pgrep -x cifrad"), owner(vm))


def activation(vm: Vm) -> None:
    """the lock starts the daemon"""
    stop(vm)
    check_open(vm)
    check(control(vm, "is-active", "cifra.service") == "active")


def name_taken(vm: Vm) -> None:
    """the daemon waits while another program owns the name"""
    stop(vm)
    before = files(vm)
    program = f"{vm.tools['python']} {vm.tools['tests']}/own_name.py"
    vm.alice("sh", "-c", f"{program} > /tmp/owner 2>&1 &")
    vm.machine.wait_until_succeeds("grep -q ' 1$' /tmp/owner", timeout=30)
    name = vm.succeed("cut -d ' ' -f 1 /tmp/owner")
    check(vm.pam("lock", vm.password).status == 0)
    report = vm.report()
    check(f"name-taken ({name}, process " in report["waiting"], report)
    check(files(vm) == before, "a file of the store changed")
    check(control(vm, "is-active", "cifra.service") == "active")
    check(control(vm, "show", "--value", "--property=NRestarts", "cifra.service") == "0")

    vm.succeed("pkill -f own_name.py")
    vm.wait_for_report(lambda report: "waiting" not in report)
    check_open(vm)


def in_use(vm: Vm) -> None:
    """the daemon waits while `cifra recover` holds the store"""
    stop(vm)
    recover = "sleep 1000 | cifra recover login.collection.prev"
    vm.alice("sh", "-c", f"({recover}) > /tmp/recover 2>&1 &")
    vm.machine.wait_until_succeeds("pgrep -x cifra", timeout=30)
    vm.machine.wait_until_succeeds(f"! flock --nonblock {STORE} true", timeout=30)
    control(vm, "start", "cifra.service")
    vm.wait_for_report(lambda report: report.get("waiting", "").startswith("in use"))
    for command, text in ((SEARCH, ""), (("cifra", "unlock"), f"{vm.password}\n")):
        start = time.monotonic()
        output = vm.alice(*command, text=text, status=None)
        check(time.monotonic() - start < 1, output)
        check("stopped" in output or "in use" in output, output)

    vm.succeed("pkill -x cifra; pkill -f 'sleep 1000'")
    vm.wait_for_report(lambda report: "waiting" not in report)
    vm.alice(*SEARCH)
    check_open(vm)


def sandbox(vm: Vm) -> None:
    """the daemon keeps its history, and a probe reaches nothing else"""
    for number in ("2", "3"):
        vm.alice("secret-tool", "store", "--label=synthetic", "number", number, text="secret")
        vm.succeed("date --set '+1 day'")

    vm.alice("secret-tool", "store", "--label=synthetic", "number", "4", text="secret")
    vm.succeed(f"ls {STORE}/login.collection.prev {STORE}/login.collection.snapshot.*")
    check(vm.report()["history"] == "ok", vm.report())

    vm.alice("mkdir", "-p", f"{DATA}/keyrings")
    vm.alice("sh", "-c", f"echo synthetic > {DATA}/keyrings/synthetic")
    override = f"{RUNTIME}/systemd/user/cifra.service.d"
    program = f"{vm.tools['python']} {vm.tools['tests']}/probe.py"
    vm.alice("mkdir", "-p", override)
    # `Type=oneshot` makes the start wait for the end of the probe.
    text = f"[Service]\nType=oneshot\nRestart=no\nExecStart=\nExecStart={program}\n"
    vm.alice("sh", "-c", f"cat > {override}/probe.conf", text=text)
    control(vm, "daemon-reload")
    control(vm, "restart", "cifra.service")
    result = json.loads(vm.succeed(f"cat {DATA}/probe.json"))
    allowed = {name for name, works in result.items() if works}
    check(allowed == {"data"}, result)
    vm.alice("rm", "-r", override, f"{DATA}/keyrings")
    control(vm, "daemon-reload")
    check_open(vm)


def other_user(vm: Vm) -> None:
    """a second user gets no answer and gives no password"""
    vm.succeed(f"chmod 711 {RUNTIME} {RUNTIME}/cifra; chmod 666 {SOCKET}")
    bob = f"cd / && setpriv --reuid={BOB} --regid=100 --clear-groups env -i PATH={PATH}"
    program = (
        "import socket; client = socket.socket(socket.AF_UNIX); client.settimeout(10); "
        f"client.connect('{SOCKET}'); client.sendall(b'CFCT' + bytes([1, 1]) + bytes(4)); "
        "print(len(client.recv(100)))"
    )
    found = vm.machine.execute(f'{bob} {vm.tools["python"]} -c "{program}" 2>&1')
    # The daemon can close the connection before the frame, and the client then hears that.
    check(found[1].strip() == "0" or "Error" in found[1], found)
    unlock = f"{bob} XDG_RUNTIME_DIR={RUNTIME} HOME=/home/bob cifra unlock"
    status, output = vm.machine.execute(f"echo bob-Synthetic-1 | ({unlock}) 2>&1")
    check(status == 1 and "belongs to a process of another user" in output, status, output)
    vm.succeed(f"chmod 700 {RUNTIME} {RUNTIME}/cifra; chmod 600 {SOCKET}")

    # Root gets through the mode 0700 of alice, so only the owner stops it.
    verify = f"echo {vm.password} | env XDG_DATA_HOME={DATA} cifra verify"
    status, output = vm.machine.execute(f"({verify}) 2>&1")
    check(status != 0 and "the data directory must belong to you" in output, status, output)


def crash(vm: Vm, process: str) -> None:
    """End a process as a fault does. The first signal only takes the handler of Rust away."""
    vm.machine.wait_until_succeeds(f"! kill -SEGV {process}", timeout=30)


def no_trace(vm: Vm) -> None:
    """a crash leaves no memory and no password behind"""
    process = vm.succeed("pgrep -x cifrad")
    crash(vm, process)
    vm.machine.wait_until_succeeds(f"pgrep -x cifrad | grep -vx {process}", timeout=60)
    check(vm.report()["login.collection"].startswith("locked"), vm.report())

    control(vm, "stop", "cifra.service", "cifra.socket")
    vm.succeed(f"rm -f {SOCKET}")
    # A limit of the parent lets each core dump through, and `sleep` shows that one arrives.
    unlimited = "ulimit -c unlimited; exec"
    vm.alice("sh", "-c", f"({unlimited} sleep 1001) > /dev/null 2>&1 &")
    vm.alice("sh", "-c", f"({unlimited} cifrad) > /tmp/by-hand 2>&1 &")
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=30)
    vm.succeed("pkill -STOP -x cifrad")
    helper = f"{unlimited} env PAM_TYPE=auth PAM_USER=alice cifra unlock --pam"
    vm.alice("sh", "-c", f"cat > {RUNTIME}/typed", text=vm.password)
    vm.alice("sh", "-c", f"({helper}) < {RUNTIME}/typed > /dev/null 2>&1 &")
    vm.machine.wait_until_succeeds("pgrep -x cifra", timeout=30)
    vm.succeed("sleep 1")
    lines = vm.succeed("cat /proc/$(pgrep -x cifra)/cmdline /proc/$(pgrep -x cifrad)/cmdline")
    check(vm.password not in lines, lines)
    crash(vm, vm.succeed("pgrep -x cifra"))
    vm.succeed("pkill -CONT -x cifrad")
    crash(vm, vm.succeed("pgrep -x cifrad"))
    vm.succeed("pkill -SEGV -f 'sleep 1001'")
    names = "coredumpctl --no-pager --field=COREDUMP_COMM"
    vm.machine.wait_until_succeeds(f"{names} | grep -x sleep", timeout=60)
    check(vm.succeed(names) == "sleep", vm.succeed(names))
    vm.succeed("journalctl --sync")
    for text in (vm.password, "secret-1"):
        found = vm.machine.execute(f"journalctl --no-pager | grep -c -- {text}")[1].strip()
        check(found == "0", f"the journal has {text} {found} times")
