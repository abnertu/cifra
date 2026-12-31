"""The helper with the rights of root, and at the socket of another user."""

from vm import ALICE, BOB, RUNTIME, SOCKET, Vm, check

OLD_PASSWORD = "keeps its old password"


class Listener:
    """A program at the path of a control socket that counts what arrives."""

    def __init__(self, vm: Vm, name: str, path: str, user: int) -> None:
        self.vm, self.unit, self.counts = vm, f"listener-{name}", f"/tmp/{name}.counts"
        program = f"{vm.tools['python']} {vm.tools['tests']}/listener.py"
        vm.succeed(f"rm -f {self.counts}; mkdir -p $(dirname {path})")
        vm.succeed(f"systemd-run --unit={self.unit} {program} {path} {user} {self.counts}")
        vm.machine.wait_until_succeeds(f"test -e {self.counts}", timeout=30)

    def bytes(self) -> int:
        """The number of bytes so far, after the last connection ended."""
        # A connection of the helper ends within the time limit of the listener.
        self.vm.succeed("sleep 1")

        return sum(map(int, self.vm.succeed(f"cat {self.counts}").split()))

    def stop(self) -> None:
        self.vm.succeed(f"systemctl stop {self.unit}")


def run(vm: Vm) -> None:
    vm.machine.wait_for_unit(f"user@{ALICE}.service")
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=60)
    with vm.subtest("root: the helper has only the rights of the user"):
        rights(vm)

    vm.alice("systemctl", "--user", "stop", "cifra.service", "cifra.socket")
    with vm.subtest("root: a password goes to nobody else"):
        others(vm)

    with vm.subtest("root: another account in `su`"):
        another_account(vm)

    with vm.subtest("root: a user without a line in /etc/passwd"):
        unlisted(vm)


def rights(vm: Vm) -> None:
    vm.alice("cifra", "init", "--kdf-memory", "64", text=f"{vm.password}\n")
    vm.alice("cifra", "unlock", text=f"{vm.password}\n")
    vm.succeed("pkill -STOP -x cifrad")
    vm.passwd("alice-Synthetic-2", background="/tmp/passwd")
    vm.machine.wait_until_succeeds("pgrep -x cifra", timeout=30)
    # The helper drops its rights before each other act.
    vm.succeed("sleep 1")
    ids = vm.succeed("grep -E '^(Uid|Gid):' /proc/$(pgrep -x cifra)/status").split()
    vm.succeed("pkill -CONT -x cifrad")
    result = vm.finish("/tmp/passwd")
    check(ids == ["Uid:", *["1000"] * 4, "Gid:", *["100"] * 4], ids)
    check(result.status == 0 and not result.helper, result)
    vm.password = "alice-Synthetic-2"


def others(vm: Vm) -> None:
    root = Listener(vm, "root", "/run/user/0/cifra/control", 0)
    # The other user gets through the directories only here.
    vm.succeed(f"chmod 711 {RUNTIME} {RUNTIME}/cifra")
    bob = Listener(vm, "bob", SOCKET, BOB)
    result = vm.converse("passwd", "alice", answers=("alice-Synthetic-3",) * 2, user=0)
    check(result.status == 0 and OLD_PASSWORD in "".join(result.helper), result)
    vm.password = "alice-Synthetic-3"
    result = vm.converse("passwd", answers=("root-Synthetic-1",) * 2, user=0)
    check(result.status == 0 and not result.helper, result)
    # The socket is at the right path, but it belongs to bob.
    result = vm.passwd("alice-Synthetic-4")
    check(result.status == 0 and len(result.helper) == 1, result)
    vm.password = "alice-Synthetic-4"
    vm.pam("helper", vm.password)
    check((root.bytes(), bob.bytes()) == (0, 0), root.bytes(), bob.bytes())
    root.stop()
    bob.stop()


def another_account(vm: Vm) -> None:
    listener = Listener(vm, "su", SOCKET, ALICE)
    result = vm.converse("su", "bob", "--command", "id --user", answers=("bob-Synthetic-1",))
    check(result.status == 0 and f"{BOB}" in result.output, result)
    check(listener.bytes() == 0, "the helper sent the password of bob to alice")
    # The listener sees the password of alice herself.
    vm.pam("helper", vm.password)
    check(listener.bytes() > len(vm.password), "the listener counts nothing")
    listener.stop()


def unlisted(vm: Vm) -> None:
    listener = Listener(vm, "unlisted", SOCKET, ALICE)
    vm.succeed(
        "grep -v ^alice: /etc/passwd > /tmp/accounts; mount --bind /tmp/accounts /etc/passwd"
    )
    unlock = vm.pam("helper", vm.password)
    change = vm.pam("helper", vm.password, "chauthtok")
    check(listener.bytes() == 0, "the helper sent the password of an unknown account")
    check(unlock.status == 0 and unlock.prompts == 1 and not unlock.helper, unlock)
    line = "".join(change.helper)
    check(change.status == 0 and "has no line for this user" in line, change)
    listener.stop()

    vm.succeed(f"rm {SOCKET}")
    vm.alice("systemctl", "--user", "start", "cifra.service")
    check(vm.report().get("login", "").startswith("not followed"), vm.report())
    vm.succeed("umount /etc/passwd")
