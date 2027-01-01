"""The units: activation, the states that wait, the guard, the sandbox and what a crash leaves."""

import json
import re
from pathlib import Path

import outside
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
        guard_of_passwords,
        by_hand,
        dbus,
        activation,
        moved_store,
        name_taken,
        sandbox,
        many_starts,
        other_user,
        no_trace,
    ):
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


def files(vm: Vm, store: str = STORE) -> str:
    """The identity, the size and the times of each file of the store."""
    return vm.succeed(f"cd {store} && stat -c '%n %i %s %y %z' $(ls -A)")


def guard(vm: Vm) -> None:
    """the package `guarded` refuses the bus of a login session"""
    control(vm, "stop", "cifra.service", "cifra.socket")
    # A guard that is gone would serve until the end of the time.
    output = vm.alice("timeout", "10", vm.tools["guarded"], status=4)
    check("refused" in output, output)
    check(owner(vm) == "", "somebody owns the name")

    # This is no refusal, so systemd may try again.
    output = vm.alice("env", "--unset=DBUS_SESSION_BUS_ADDRESS", "cifrad", status=1)
    check("DBUS_SESSION_BUS_ADDRESS" in output, output)
    control(vm, "start", "cifra.socket")


def guard_of_passwords(vm: Vm) -> None:
    """the package `guarded` opens no real keyring file, and writes to no bus of a login"""
    home = "/home/bob"
    keyrings = f"{home}/.local/share/keyrings"
    program = f"{Path(vm.tools['guarded']).parent}/cifra"
    bob = f"setpriv --reuid={BOB} --regid=100 --clear-groups env -i PATH={vm.path}"
    vm.succeed(f"""
        {bob} mkdir -p {keyrings}/below {home}/elsewhere
        {bob} ln -s {keyrings}/below {home}/linked
        echo synthetic | {bob} tee {keyrings}/login.keyring {keyrings}/below/login.keyring \
          > {home}/elsewhere/login.keyring
    """)
    # `cifra` hides its memory, so only root sees the names in its calls.
    trace = f"{vm.tools['strace']} --follow-forks --trace=%file --output={home}/trace"
    for directory, file, is_opened in (
        (home, f"{keyrings}/login.keyring", False),
        (f"{keyrings}/below", "login.keyring", False),
        (home, "linked/login.keyring", False),
        (home, "elsewhere/login.keyring", True),
    ):
        # Another `HOME` does not move the keyrings of the user.
        command = f"cd {directory} && {trace} {bob} HOME=/tmp {program} import --dry-run {file}"
        status, output = vm.machine.execute(f"({command}) < /dev/null 2>&1")
        opened = vm.machine.execute(f"grep 'open.*login[.]keyring' {home}/trace")[0] == 0
        check(opened == is_opened, file, output)
        check((status == 4) != is_opened, file, status, output)

    command = ("env", "XDG_DATA_HOME=/tmp/guard", program)
    vm.alice(*command, "init", "--kdf-memory", "64", text="synthetic\n")
    output = vm.alice(*command, "export", "--to-service", status=4)
    check("refused" in output, output)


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


def moved_store(vm: Vm) -> None:
    """a store that a person moves away takes no change, and a restart makes a new one"""
    old = f"{DATA}/old-store"
    vm.alice("mv", STORE, old)
    before = files(vm, old)
    vm.alice("secret-tool", "store", "--label=synthetic", "number", "9", text="x", status=1)
    check(files(vm, old) == before, "a file of the moved store changed")
    control(vm, "restart", "cifra.socket")
    check_open(vm)
    check("1 slot" in vm.report()["keys"], vm.report())
    vm.alice("secret-tool", "lookup", "number", "1", status=1)

    control(vm, "stop", "cifra.service", "cifra.socket")
    vm.alice("rm", "-r", STORE)
    vm.alice("mv", old, STORE)
    control(vm, "start", "cifra.socket")
    check_open(vm)
    check(vm.alice("secret-tool", "lookup", "number", "1") == "secret-1")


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


def many_starts(vm: Vm) -> None:
    """neither restarts nor a fault that lasts take the keyring away"""
    for _ in range(8):
        control(vm, "restart", "cifra.socket", "cifra.service")

    check_open(vm)

    # The sandbox needs the directory of the store, so each start fails while it is away.
    show = ("systemctl", "--user", "show", "--value", "cifra.service")
    started = vm.alice(*show, "--property=ActiveEnterTimestampMonotonic")
    old = f"{DATA}/old-store"
    vm.alice("mv", STORE, old)
    vm.alice("systemctl", "--user", "restart", "cifra.service", status=None)
    delay = vm.as_alice(*show, "--property=RestartUSecNext")
    vm.machine.wait_until_succeeds(f'test "$({delay})" = 10s', timeout=60)
    # After 2, 3 and 6 seconds. A pace of 2 seconds has twice as many starts in this time.
    starts = int(vm.alice(*show, "--property=NRestarts"))
    check(starts <= 4, starts)

    result = vm.pam("lock", vm.password)
    check(result.status == 0 and result.seconds < 25, result)
    # systemd sets this time when the program runs in its sandbox. No failed start gets that far.
    last = vm.alice(*show, "--property=ActiveEnterTimestampMonotonic")
    check(last == started, last, started)
    # The helper runs before the directory is back, so it waits for the next start.
    vm.pam("lock", vm.password, background="/tmp/lock")
    vm.machine.wait_until_succeeds("pgrep -x cifra", timeout=30)
    vm.alice("mv", old, STORE)
    result = vm.finish("/tmp/lock")
    check(result.status == 0, result)
    check(vm.report()["login.collection"].startswith("open"), vm.report())

    # A start by a person begins with the short delay again.
    control(vm, "restart", "cifra.service")
    check(control(vm, "show", "--value", "--property=NRestarts", "cifra.service") == "0")
    check_open(vm)


def sandbox(vm: Vm) -> None:
    """the daemon keeps its history, and a probe reaches nothing else"""
    for number in ("2", "3"):
        vm.alice("secret-tool", "store", "--label=synthetic", "number", number, text="secret")
        vm.succeed("date --set '+1 day'")

    vm.alice("secret-tool", "store", "--label=synthetic", "number", "4", text="secret")
    vm.succeed(f"ls {STORE}/login.collection.prev {STORE}/login.collection.snapshot.*")
    check(vm.report()["history"] == "ok", vm.report())

    # Without the unit, the probe reaches each place. So only the unit can refuse one.
    places = (f"{DATA}/keyrings", f"{DATA}/dbus-1/services", "/home/alice/.config/systemd/user")
    vm.alice("mkdir", "-p", *places)
    vm.alice("sh", "-c", f"echo synthetic | tee {DATA}/keyrings/synthetic > /home/alice/synthetic")
    outside.make(vm)
    probe = f"{vm.tools['python']} {vm.tools['tests']}/probe.py"
    vm.alice(
        "sh", "-c", f"ulimit -c unlimited; umask 022; XDG_DATA_HOME={DATA} {probe} /tmp/probe.json"
    )
    result = json.loads(vm.succeed("cat /tmp/probe.json"))
    check(all(result.values()), result)

    override = f"{RUNTIME}/systemd/user/cifra.service.d"
    vm.alice("mkdir", "-p", override)
    # `Type=oneshot` makes the start wait for the end of the probe.
    text = (
        f"[Service]\nType=oneshot\nRestart=no\nExecStart=\nExecStart={probe} {STORE}/probe.json\n"
    )
    vm.alice("sh", "-c", f"cat > {override}/probe.conf", text=text)
    control(vm, "daemon-reload")
    control(vm, "restart", "cifra.service")
    result = json.loads(vm.succeed(f"cat {STORE}/probe.json; rm {STORE}/probe.json"))
    allowed = {name for name, is_reached in result.items() if is_reached}
    check(allowed == {"store"}, allowed)

    # A sandbox that the kernel refuses must stop the start, and not go away.
    limit = "/proc/sys/user/max_user_namespaces"
    before = vm.succeed(f"cat {limit}; echo 0 > {limit}")
    control_status = vm.as_alice("systemctl", "--user", "restart", "cifra.service")
    vm.succeed(f"! {control_status} && test ! -e {STORE}/probe.json; echo {before} > {limit}")

    outside.remove(vm)
    vm.alice("rm", "-r", override, f"{DATA}/keyrings", f"{DATA}/dbus-1", "/home/alice/synthetic")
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
    ends = ("0", "ConnectionResetError:", "BrokenPipeError:")
    check(found[1].strip().splitlines()[-1].startswith(ends), found)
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
