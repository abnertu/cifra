#!/usr/bin/env python3
"""Count gates 3 and 4 of docs/adr/0008-gates-for-real-secrets.md for one commit.

Gate 3 needs the report of a finished soak: `soak_live.py report --json --root DIRECTORY`. Gate 4 asks
GitHub for the runs of the workflow `Check the Lock Screen`.

A count can come from an earlier commit with the same inputs: `--counted COMMIT`. The commit that
lifts the guard changes `flake.nix`. It takes the count of its parent when its default package is
the package `fixture` of the parent.

Exit status: 0 when both gates hold, 1 otherwise.
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TypedDict

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = "check-lock-screen.yml"
# The control and the check on NixOS, and both on Arch Linux. A green run has all four.
PARTS = (
    ("Run the Control", "Run the Check"),
    ("Run the Control on Arch", "Run the Check on Arch"),
)

# What decides over the programs, their units and their PAM files.
INPUTS = ("Cargo.lock", "Cargo.toml", "crates", "flake.lock", "flake.nix", "nix")
SOAK_INPUTS = (
    *INPUTS,
    "scripts/gates.py",
    "scripts/soak.py",
    "scripts/soak_live.py",
    "tests/interop",
)
LOCK_INPUTS = (
    *INPUTS,
    f".github/workflows/{WORKFLOW}",
    "checks/arch.json",
    "scripts/arch_pin.py",
    "scripts/gates.py",
    "tests/login",
)

HOUR = 3600
NEEDED = {
    "seconds": 48 * HOUR,
    "rounds": 1000,
    "kills": 28,
    "verifies": 28,
    "changes": 4,
    "killed_changes": 2,
    "killed_writes": 14,
    "killed_waits": 8,
    # Each of the 28 kills needs a new daemon, and its unlock ends the wait of a client.
    "ended_waits": 28,
}
# Where in a write a kill can come. Each step needs one kill.
STEPS = ("history", "new file", "rename")
# The options of a run that counts. A test can use a faster clock and a smaller hash.
SETTINGS = {"speed": 1, "patience": 600, "call_limit": 10, "kdf_memory": 256}
DAEMON_SECONDS = 6 * HOUR
GREEN_RUNS = 28
# GitHub gives at most this number, and the 28 runs are among the last ones.
MOST_RUNS = 1000


class Run(TypedDict):
    """A run as `gh run list` prints it."""

    databaseId: int
    headSha: str
    event: str
    status: str
    conclusion: str
    attempt: int
    url: str


def output(*command: str) -> str:
    """Run a command in the repository, and return its output."""
    return subprocess.run(
        command, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True, timeout=300
    ).stdout.strip()


def commit_of(name: str) -> str:
    return output("git", "rev-parse", "--verify", f"{name}^{{commit}}")


def package(commit: str, name: str) -> str:
    """The store path of a package at a commit."""
    flake = f"git+file://{ROOT}?rev={commit}#packages.x86_64-linux.{name}.outPath"

    return output("nix", "eval", "--raw", flake)


def differences(release: str, counted: str, inputs: Sequence[str]) -> list[str]:
    """Why a count at `counted` does not hold for the release."""
    changed = output("git", "diff", "--name-only", counted, release, "--", *inputs).splitlines()
    if not changed:
        return []

    if changed != ["flake.nix"]:
        return [f"{name} differs between the two commits" for name in changed]

    if package(release, "default") != package(counted, "fixture"):
        return ["the default package of the release is not the package `fixture` of the count"]

    return []


def soak_faults(report: dict[str, Any], counted: str) -> list[str]:
    """What gate 3 misses in the report of a soak."""
    faults = []
    if report["commit"] != counted:
        faults.append(f"the soak ran on {report['commit']}")

    if report["settings"] != SETTINGS:
        faults.append(f"the settings of the soak: {report['settings']}, and not {SETTINGS}")

    faults += [
        f"{name}: {report[name]} of {least}"
        for name, least in NEEDED.items()
        if report[name] < least
    ]
    seen = {write["step"] for write in report["writes"] if write["is_there"] is not None}
    faults += [f"no kill in the step `{step}` of a write" for step in STEPS if step not in seen]
    longest = max((daemon["seconds"] for daemon in report["daemons"]), default=0)
    if longest < DAEMON_SECONDS:
        faults.append(f"the longest life of a daemon: {longest:.0f} s of {DAEMON_SECONDS} s")

    if fault := report["fault"]:
        faults.append(f"a fault of the class `{fault['class']}`: {json.dumps(fault, indent=2)}")

    return faults


def steps(run: Run) -> dict[str, str]:
    """The conclusion of each step at the first attempt. GitHub keeps it after a second one."""
    path = f"repos/{{owner}}/{{repo}}/actions/runs/{run['databaseId']}/attempts/1/jobs"
    jobs = json.loads(output("gh", "api", path))["jobs"]

    return {step["name"]: step["conclusion"] or "" for job in jobs for step in job["steps"]}


def classify_part(control: str, check: str) -> str:
    """The class of one system in a run that is not green."""
    if control == "failure":
        return "harness"

    # A step that did not begin is skipped, or absent when no runner took the job.
    if {control, check} == {"skipped"}:
        return "infrastructure"

    return "cifra"


def classify(found: dict[str, str]) -> str:
    """The class of a run that is not green. A fault without proof of another class is Cifra's."""
    ends = [tuple(found.get(name, "skipped") for name in part) for part in PARTS]
    classes = {classify_part(*end) for end in ends if end != ("success", "success")}
    for name in ("cifra", "harness", "infrastructure"):
        if name in classes:
            return name

    return "cifra"


def lock_runs(counted: str) -> tuple[int, list[str]]:
    """The green runs in a row at the end, and each run that started the row again."""
    fields = ",".join(Run.__annotations__)
    command = ("gh", "run", "list", "--workflow", WORKFLOW, "--limit", str(MOST_RUNS))
    runs: list[Run] = json.loads(output(*command, "--json", fields))
    row, faults = 0, []
    for run in sorted(runs, key=lambda run: run["databaseId"]):
        if run["event"] != "workflow_dispatch" or run["headSha"] != counted:
            continue

        if run["status"] != "completed":
            faults.append(f"{run['url']} still runs, so the count ends before it")

            break

        if run["conclusion"] == "success" and run["attempt"] == 1:
            row += 1

            continue

        found = steps(run)
        faults.append(
            f"{run['url']}: {run['conclusion']} at attempt {run['attempt']}, after {row} green"
            f" runs, class `{classify(found)}`, steps {json.dumps(found)}"
        )
        row = 0

    return row, faults


def show(gate: str, missing: list[str], notes: list[str]) -> bool:
    """Print the result of a gate, and return whether it holds."""
    print(f"{gate}: {'does not hold' if missing else 'holds'}")
    for line in missing:
        print(f"  missing: {line}")

    for line in notes:
        print(f"  seen: {line}")

    return not missing


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--commit", required=True, help="the commit of the release")
    parser.add_argument("--counted", help="the commit of the counts, by default the same one")
    parser.add_argument("--soak", type=Path, help="the report of the soak as JSON")
    options = parser.parse_args()
    release = commit_of(options.commit)
    counted = commit_of(options.counted or options.commit)

    missing = differences(release, counted, SOAK_INPUTS)
    if options.soak:
        missing += soak_faults(json.loads(options.soak.read_text()), counted)
    else:
        missing.append("no report of a soak")

    is_soak = show("gate 3, the soak", missing, [])

    row, faults = lock_runs(counted)
    missing = differences(release, counted, LOCK_INPUTS)
    if row < GREEN_RUNS:
        missing.append(f"{row} of {GREEN_RUNS} green runs in a row")

    is_lock = show("gate 4, the lock screen", missing, faults)

    return 0 if is_soak and is_lock else 1


if __name__ == "__main__":
    sys.exit(main())
