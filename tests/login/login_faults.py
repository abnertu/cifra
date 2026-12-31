"""No fault of the helper or of the daemon keeps a person out."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager

from vm import ALICE, SOCKET, STORE, Result, Vm, check

# The helper ends after 20 seconds.
LONGEST = 25
# `sudo` does not start the helper. This leaves room for a slow machine.
USUAL = 10

Fault = Callable[[Vm], AbstractContextManager[None]]


def run(vm: Vm) -> None:
    vm.machine.wait_for_unit(f"user@{ALICE}.service")
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=60)
    with vm.subtest("no_line: `sudo` does not start the helper"):
        fresh(vm)
        assert_no_line(vm)

    faults = (missing_helper, crashing_helper, stopped_daemon, no_daemon, refused_store, full_disk)
    for number, fault in enumerate(faults):
        with vm.subtest(f"no_lockout: {fault.__doc__}"):
            fresh(vm)
            with fault(vm):
                assert_no_lockout(vm, f"alice-Synthetic-{number}-new")


def units(vm: Vm, act: str) -> None:
    vm.alice("systemctl", "--user", act, "cifra.socket", "cifra.service")


def fresh(vm: Vm) -> None:
    """Begin with an open keyring that has the password of the login."""
    units(vm, "stop")
    vm.succeed(f"rm -rf {STORE}")
    units(vm, "start")
    check(vm.pam("lock", vm.password).status == 0)
    check(vm.report()["login.collection"].startswith("open"), vm.report())


def check_time(result: Result, limit: int, *, is_success: bool = True) -> None:
    check((result.status == 0) == is_success, result)
    check(result.seconds < limit, result)


def assert_no_lockout(vm: Vm, new: str) -> None:
    check_time(vm.pam("lock", vm.password), LONGEST)
    check_time(vm.pam("lock", "wrong"), LONGEST, is_success=False)
    old = vm.password
    check_time(vm.passwd(new), LONGEST)
    vm.password = new
    check_time(vm.pam("lock", new), LONGEST)
    check_time(vm.pam("lock", old), LONGEST, is_success=False)


def assert_no_line(vm: Vm) -> None:
    """`sudo` has no line of Cifra, so it does not wait for a daemon that hangs.

    `login` needs no row. It runs PAM as root, and the helper sends nothing for root.
    """
    with stopped_daemon(vm):
        check_time(vm.converse("sudo", "--reset-timestamp", "id", answers=(vm.password,)), USUAL)


@contextmanager
def in_place_of_the_programs(vm: Vm, prepare: str) -> Iterator[None]:
    programs = vm.succeed(f"dirname {vm.tools['cifra']}")
    vm.succeed(f"rm -rf /tmp/programs; mkdir /tmp/programs; {prepare}")
    vm.succeed(f"mount --bind /tmp/programs {programs}")
    yield
    vm.succeed(f"umount {programs}")


def missing_helper(vm: Vm) -> AbstractContextManager[None]:
    """the helper is missing"""
    return in_place_of_the_programs(vm, "true")


def crashing_helper(vm: Vm) -> AbstractContextManager[None]:
    """the helper ends by a signal"""
    text = "#!/bin/sh\\nkill -SEGV $$\\n"

    return in_place_of_the_programs(
        vm, f"printf '{text}' > /tmp/programs/cifra; chmod 755 /tmp/programs/cifra"
    )


@contextmanager
def stopped_daemon(vm: Vm) -> Iterator[None]:
    """the daemon does not answer"""
    vm.succeed("pkill -STOP -x cifrad")
    yield
    vm.succeed("pkill -CONT -x cifrad")


@contextmanager
def no_daemon(vm: Vm) -> Iterator[None]:
    """nobody serves the socket"""
    units(vm, "stop")
    vm.succeed(f"test -S {SOCKET}")
    yield


@contextmanager
def refused_store(vm: Vm) -> Iterator[None]:
    """the store is refused"""
    vm.succeed(f"for file in {STORE}/keys*; do echo synthetic > $file; done")
    vm.alice("systemctl", "--user", "restart", "cifra.service")
    yield
    check(vm.report()["keys"].startswith("refused"), vm.report())


@contextmanager
def full_disk(vm: Vm) -> Iterator[None]:
    """the disk is full"""
    units(vm, "stop")
    vm.succeed(f"cp -a {STORE} /tmp/store; mount -t tmpfs -o size=64k tmpfs {STORE}")
    vm.succeed(
        f"cp -a /tmp/store/. {STORE}; chown --reference=/tmp/store {STORE}; chmod 700 {STORE}"
    )
    vm.succeed(f"cat /dev/zero > {STORE}/full 2> /dev/null || true")
    units(vm, "start")
    yield
    check("failed" in vm.report()["last password change"], vm.report())
    units(vm, "stop")
    vm.succeed(f"umount {STORE}; rm -r /tmp/store")
