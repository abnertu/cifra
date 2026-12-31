"""`cifra-soak.service` in a session that has another keyring."""

import json
import time
from typing import Any

from vm import ALICE, RUNTIME, Vm, check

UNIT = "cifra-soak.service"
UNITS = "/home/alice/.config/systemd/user"
ROOT = "/home/alice/.local/state/cifra-soak"
KEYRINGS = "/home/alice/.local/share/keyrings"
OVERRIDE = f"{RUNTIME}/systemd/user/{UNIT}.d"
SERVICE = "org.freedesktop.secrets"
SPEED = 600


def run(vm: Vm) -> None:
    vm.ready = f"{RUNTIME}/bus"
    vm.log_in()
    for subtest in (session_keyring, sandbox, suspend, memory, disk, withdraw):
        with vm.subtest(f"{subtest.__name__}: {subtest.__doc__}"):
            subtest(vm)


def control(vm: Vm, *command: str, status: int | None = 0) -> str:
    return vm.alice("systemctl", "--user", *command, status=status)


def owner(vm: Vm) -> str:
    """The process that owns the name of the keyring on the bus of the session."""
    lines = vm.alice("busctl", "--user", "--no-pager", "status", SERVICE).splitlines()

    return next(line for line in lines if line.startswith("PID="))


def switch(vm: Vm, *, is_declared: bool) -> None:
    """Link the unit or take it away, and call `sd-switch`, as Home Manager does."""
    old = "/tmp/old-units"
    vm.succeed(f"rm -rf {old}; mkdir {old}")
    vm.succeed(f"if [ -e {UNITS} ]; then cp -a {UNITS}/. {old}; fi; chmod -R a+rX {old}")
    vm.alice("mkdir", "-p", f"{UNITS}/default.target.wants")
    links = (f"{UNITS}/{UNIT}", f"{UNITS}/default.target.wants/{UNIT}")
    for link in links:
        if is_declared:
            vm.alice("ln", "-sf", f"{vm.tools['soak']}/lib/systemd/user/{UNIT}", link)
        else:
            vm.alice("rm", link)

    vm.alice(vm.tools["sd_switch"], "--old-units", old, "--new-units", UNITS)


def report(vm: Vm) -> dict[str, Any]:
    program = f"{vm.tools['soak']}/bin/cifra-soak"
    output = vm.alice(program, "report", "--json", "--root", ROOT, status=None)

    return json.loads(output) if output.startswith("{") else {}


def wait_for_report(vm: Vm, name: str, least: int, seconds: float = 120) -> dict[str, Any]:
    end = time.monotonic() + seconds
    while (found := report(vm)).get(name, 0) < least:
        check(time.monotonic() < end and not found.get("fault"), found)
        time.sleep(0.5)

    return found


def replace(vm: Vm, command: str) -> None:
    """Start the unit with another program or other options. The rest of the unit stays."""
    control(vm, "stop", UNIT)
    vm.succeed(f"find {ROOT} -mindepth 1 -delete")
    vm.alice("mkdir", "-p", OVERRIDE)
    text = f"[Service]\nExecStart=\nExecStart={command}\n"
    vm.alice("sh", "-c", f"cat > {OVERRIDE}/test.conf", text=text)
    control(vm, "daemon-reload")
    control(vm, "start", UNIT)


def replace_with_faster_clock(vm: Vm) -> None:
    program = f"{vm.tools['soak']}/bin/cifra-soak"
    replace(vm, f"{program} live --root %S/cifra-soak --speed {SPEED}")


def fault(vm: Vm) -> dict[str, Any]:
    """The fault that ended the unit."""
    vm.machine.wait_until_succeeds(f"test -e {ROOT}/fault.json", timeout=60)
    vm.machine.wait_until_succeeds(
        f"test $({vm.as_alice('systemctl', '--user', 'is-failed', UNIT)}) = failed", timeout=60
    )

    return report(vm)["fault"]


def session_keyring(vm: Vm) -> None:
    """the keyring of the session keeps its name and its items"""
    vm.alice("secret-tool", "store", "--label=synthetic", "number", "1", text="secret-1")
    before = owner(vm)
    switch(vm, is_declared=True)
    wait_for_report(vm, "rounds", 1)
    replace_with_faster_clock(vm)
    found = wait_for_report(vm, "changes", 1, 240)
    check(found["kills"] > 0, found)
    check(owner(vm) == before, before, owner(vm))
    check(vm.alice("secret-tool", "lookup", "number", "1") == "secret-1")


def sandbox(vm: Vm) -> None:
    """the unit reaches nothing of the session and of the home"""
    vm.alice("mkdir", "-p", KEYRINGS)
    vm.alice("touch", "/home/alice/synthetic", f"{KEYRINGS}/synthetic")
    # Without the unit, the probe reaches each place. So only the unit can refuse one.
    probe = f"{vm.tools['python']} {vm.tools['tests']}/soak_probe.py"
    vm.alice(*probe.split(), "/tmp/probe.json")
    result = json.loads(vm.succeed("cat /tmp/probe.json"))
    check(all(result.values()), result)

    replace(vm, f"{probe} {ROOT}/probe.json")
    vm.machine.wait_until_succeeds(f"test -s {ROOT}/probe.json", timeout=30)
    result = json.loads(vm.succeed(f"cat {ROOT}/probe.json"))
    check({name for name, is_open in result.items() if is_open} == {"root"}, result)


HOG = """
import os, sys, time
held = []
while os.path.exists(f"/proc/{sys.argv[1]}/exe"):
    held.append(b"x" * (1 << 20))
    time.sleep(0.005)
"""


def memory(vm: Vm) -> None:
    """a kill for memory leaves its evidence, and the daemon was small"""
    replace_with_faster_clock(vm)
    wait_for_report(vm, "rounds", 2)
    # Another program in the group takes the memory, and the kernel ends the daemon for it.
    group = control(vm, "show", "--value", "--property=ControlGroup", UNIT)
    vm.succeed(f"cat > /tmp/hog.py <<'EOF'\n{HOG}EOF")
    vm.succeed(f"""
        daemon=$(pgrep -x cifrad)
        echo 1000 > /proc/$daemon/oom_score_adj
        for process in $$ $(cat /sys/fs/cgroup{group}/cgroup.procs); do
            [ $process = $daemon ] || echo -1000 > /proc/$process/oom_score_adj
        done
        echo $$ > /sys/fs/cgroup{group}/cgroup.procs
        exec {vm.tools["python"]} /tmp/hog.py $daemon
    """)
    found = fault(vm)
    check((found["class"], found["daemon"]) == ("infrastructure", -9), found)
    before, after = found["memory_events"]
    check(after["oom_kill"] > before["oom_kill"], found)


def disk(vm: Vm) -> None:
    """a full disk leaves its evidence too"""
    control(vm, "stop", UNIT, status=None)
    vm.succeed(f"mount -t tmpfs -o size=64M,mode=700,uid={ALICE},gid={vm.group} tmpfs {ROOT}")
    replace_with_faster_clock(vm)
    wait_for_report(vm, "rounds", 2)
    vm.succeed(f"cat /dev/zero > {ROOT}/full 2> /dev/null || true")
    found = fault(vm)
    check(found["class"] == "infrastructure" and found["free"] < 16 << 20, found)
    vm.succeed(f"umount {ROOT}")


def withdraw(vm: Vm) -> None:
    """without its declaration, the unit and each of its processes end"""
    replace_with_faster_clock(vm)
    wait_for_report(vm, "rounds", 2)
    group = control(vm, "show", "--value", "--property=ControlGroup", UNIT)
    processes = vm.succeed(f"cat /sys/fs/cgroup{group}/cgroup.procs").split()
    # The program, its bus and its daemon.
    check(len(processes) >= 3, processes)
    vm.alice("rm", "-r", OVERRIDE)
    switch(vm, is_declared=False)
    vm.succeed(" && ".join(f"test ! -e /proc/{process}" for process in processes))
    check(control(vm, "is-active", UNIT, status=None) == "inactive")
    vm.succeed(f"test -e {ROOT}/ledger.json && test ! -e {ROOT}/fault.json")


def clocks(vm: Vm) -> tuple[float, float]:
    """The clock that stops in a suspend, and the one that goes on."""
    program = "import time; print(time.monotonic(), time.clock_gettime(time.CLOCK_BOOTTIME))"
    first, second = vm.succeed(f"{vm.tools['python']} -c '{program}'").split()

    return float(first), float(second)


def suspend(vm: Vm) -> None:
    """a suspend adds no time and is no fault"""
    replace_with_faster_clock(vm)
    before = wait_for_report(vm, "rounds", 4)
    running, whole = clocks(vm)
    # The console of the test driver must be idle in the suspend.
    vm.succeed("(sleep 1; rtcwake --mode mem --seconds 20) > /tmp/rtcwake 2>&1 &")
    time.sleep(30)
    later, whole_later = clocks(vm)
    asleep = (whole_later - whole) - (later - running)
    check(asleep > 10, "the machine did not suspend", asleep)

    after = wait_for_report(vm, "rounds", before["rounds"] + 4)
    awake = clocks(vm)[0] - running
    # The first report is a moment older than the first look at the clocks.
    check(after["seconds"] - before["seconds"] < (awake + 5) * SPEED, before, after, awake)
