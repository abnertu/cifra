"""The lock screen opens the keyring, and `passwd` keeps it in step."""

from vm import DATA, RUNTIME, SOCKET, STORE, Vm, check


def run(vm: Vm) -> None:
    log_in(vm)
    with vm.subtest("unlock: the lock makes and opens the keyring"):
        unlock(vm)

    with vm.subtest("rejected_change: `passwd` that fails changes nothing"):
        rejected_change(vm)

    with vm.subtest("passwd: the new password opens the keyring after a restart"):
        passwd(vm)

    with vm.subtest("stale_password: a password that the keyring missed"):
        stale_password(vm)

    with vm.subtest("stale_password: nobody knows the old password"):
        unknown_password(vm)


def log_in(vm: Vm) -> None:
    """Log in on the first terminal, as a person does."""
    vm.machine.wait_for_unit("getty@tty1.service")
    vm.machine.wait_until_tty_matches("1", "login: ")
    vm.succeed("test ! -e /run/user/1000")
    vm.machine.send_chars("alice\n")
    vm.machine.wait_until_tty_matches("1", "Password: ")
    vm.machine.send_chars(f"{vm.password}\n")
    vm.machine.wait_until_succeeds(f"test -S {SOCKET}", timeout=60)


def store_item(vm: Vm, number: int) -> None:
    text = f"secret-{number}"
    vm.alice("secret-tool", "store", "--label=synthetic", "number", str(number), text=text)


def check_item(vm: Vm, number: int) -> None:
    found = vm.alice("secret-tool", "lookup", "number", str(number), status=None)
    check(found == f"secret-{number}", found, vm.report())


def unlock(vm: Vm) -> None:
    vm.succeed(f'test -z "$(ls -A {STORE})"; test $(stat -c %U {DATA}) = alice')
    result = vm.pam("lock", "wrong")
    check(result.status != 0 and result.prompts == 1, result)
    check(vm.report().get("store") == "none", vm.report())
    vm.succeed(f'test -z "$(ls -A {STORE})"')

    result = vm.pam("lock", vm.password)
    check(result.status == 0 and result.prompts == 1, result)
    check(vm.report()["login.collection"].startswith("open"), vm.report())
    store_item(vm, 1)
    check_item(vm, 1)


def rejected_change(vm: Vm) -> None:
    before = vm.succeed(f"sha256sum {STORE}/keys*")
    # The two new passwords differ.
    answers = (vm.password, "one-Synthetic", "two-Synthetic")
    result = vm.converse("passwd", answers=answers)
    check(result.status != 0 and not result.helper, result)
    # `pam_exec` would ask again for a password that `pam_unix` rejected.
    check(result.prompts == 3, result)
    check(vm.succeed(f"sha256sum {STORE}/keys*") == before)
    vm.alice("cifra", "lock")
    check(vm.pam("lock", vm.password).status == 0)
    check_item(vm, 1)


def change(vm: Vm, new: str) -> list[str]:
    """Change the password with `passwd`, and return the lines of the helper."""
    result = vm.passwd(new)
    check(result.status == 0 and result.prompts == 3, result)
    vm.password = new

    return result.helper


def passwd(vm: Vm) -> None:
    old = vm.password
    check(change(vm, "alice-Synthetic-2") == [])
    store_item(vm, 2)
    vm.machine.shutdown()
    vm.machine.start()
    log_in(vm)
    check(vm.pam("lock", vm.password).status == 0)
    check_item(vm, 1)
    check_item(vm, 2)
    vm.alice("cifra", "lock")
    vm.alice("cifra", "unlock", text=f"{old}\n", status=5)


def stale_password(vm: Vm) -> None:
    old = vm.password
    vm.alice("cifra", "lock")
    lines = change(vm, "alice-Synthetic-3")
    check(len(lines) == 1 and "cifra repair-password" in lines[0], lines)
    check(vm.pam("lock", vm.password).status == 0)
    check(vm.report()["last unlock"].startswith("stale password"), vm.report())
    text = f"{old}\n{vm.password}\n{vm.password}\n"
    vm.alice("cifra", "repair-password", text=text)
    check_item(vm, 1)
    check_item(vm, 2)


def unknown_password(vm: Vm) -> None:
    old = vm.password
    vm.alice("cifra", "lock")
    change(vm, "alice-Synthetic-4")
    vm.alice("mv", STORE, f"{DATA}/old-store")
    vm.alice("systemctl", "--user", "restart", "cifra.service")
    check(vm.pam("lock", vm.password).status == 0)
    report = vm.report()
    check(report["last unlock"] == "ok" and "1 slot" in report["keys"], report)
    vm.alice("secret-tool", "lookup", "number", "1", status=1)

    # The way back, when the old password is known again.
    vm.alice("systemctl", "--user", "stop", "cifra.service")
    vm.alice("mv", STORE, f"{DATA}/new-store")
    vm.alice("mv", f"{DATA}/old-store", STORE)
    vm.alice("cifra", "unlock", text=f"{old}\n")
    check_item(vm, 1)
    vm.succeed(f"test $(stat -c %a {RUNTIME}/cifra) = 700")
