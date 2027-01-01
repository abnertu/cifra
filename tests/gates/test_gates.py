"""`scripts/gates.py` in a repository of its own, with recorded answers of `gh` and `nix`."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parent.parent.parent / "scripts" / "gates.py"

# Both programs answer from the files beside them. `nix eval` knows the store path of a package at
# a commit.
FAKE = """#!{python}
import json, sys
from pathlib import Path
answers = json.loads(Path({answers!r}).read_text())
arguments = " ".join(sys.argv[1:])
for part, answer in answers.items():
    if part in arguments:
        print(answer, end="")
        break
else:
    sys.exit(f"no answer for {{arguments}}")
"""
FILES = (
    ".github/workflows/check-lock-screen.yml",
    "Cargo.lock",
    "Cargo.toml",
    "crates/daemon/src/main.rs",
    "flake.lock",
    "flake.nix",
    "nix/sandbox.nix",
    "scripts/soak.py",
    "scripts/soak_live.py",
    "tests/interop/harness.py",
    "tests/login/lock_screen.py",
)
GREEN = {
    "Install Nix": "success",
    "Run the Control": "success",
    "Run the Check": "success",
    "Run the Control on Arch": "success",
    "Run the Check on Arch": "success",
}


class Gates(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.programs = self.root / "programs"
        self.programs.mkdir()
        self.repository = self.root / "repository"
        for name in (*FILES, "README.md"):
            self.write(name, "first")

        self.write("scripts/gates.py", SCRIPT.read_text())
        self.git("init", "--quiet")
        self.counted = self.commit()
        self.steps: dict[int, dict[str, str]] = {}
        self.runs = [self.run_of(number) for number in range(1, 29)]
        self.paths: dict[str, str] = {}
        self.report: dict[str, Any] = {
            "commit": self.counted,
            "settings": {"speed": 1, "patience": 600, "call_limit": 10, "kdf_memory": 256},
            "seconds": 48 * 3600,
            "rounds": 1000,
            "kills": 28,
            "verifies": 28,
            "changes": 4,
            "killed_changes": 2,
            "killed_writes": 14,
            "killed_waits": 8,
            "ended_waits": 28,
            "writes": [
                {"step": step, "is_there": True} for step in ("history", "new file", "rename")
            ],
            "daemons": [{"seconds": 4800}, {"seconds": 6 * 3600}],
            "fault": None,
        }

    def git(self, *command: str) -> str:
        environment = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            **{
                f"GIT_{role}_{field}": f"synthetic{field}"
                for role in ("AUTHOR", "COMMITTER")
                for field in ("NAME", "EMAIL")
            },
        }

        return subprocess.run(
            ["git", *command],
            cwd=self.repository,
            env=environment,
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        ).stdout.strip()

    def write(self, name: str, text: str) -> None:
        path = self.repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self) -> str:
        self.git("add", "--all")
        self.git("commit", "--quiet", "--message", "synthetic")

        return self.git("rev-parse", "HEAD")

    def run_of(self, number: int, **changes: Any) -> dict[str, Any]:
        self.steps[number] = GREEN

        return {
            "databaseId": number,
            "headSha": self.counted,
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "success",
            "attempt": 1,
            "url": f"run-{number}",
            **changes,
        }

    def fake(self, name: str, answers: dict[str, str]) -> None:
        file = self.programs / f"{name}.json"
        file.write_text(json.dumps(answers))
        program = self.programs / name
        program.write_text(FAKE.format(python=sys.executable, answers=str(file)))
        program.chmod(0o755)

    def gates(self, *options: str) -> tuple[int, str]:
        """Count, and return the exit status with the output."""
        answers = {"run list": json.dumps(self.runs)}
        for number, steps in self.steps.items():
            job = {"steps": [{"name": name, "conclusion": end} for name, end in steps.items()]}
            answers[f"/runs/{number}/attempts/1/jobs"] = json.dumps({"jobs": [job]})

        self.fake("gh", answers)
        self.fake("nix", self.paths)
        report = self.root / "report.json"
        report.write_text(json.dumps(self.report))
        result = subprocess.run(
            [
                *(sys.executable, "-B", "scripts/gates.py", "--soak", str(report)),
                *(options or ("--commit", self.counted)),
            ],
            cwd=self.repository,
            env={"PATH": f"{self.programs}:{os.environ['PATH']}", "HOME": str(self.root)},
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        return result.returncode, result.stdout

    def assert_missing(self, text: str, *options: str) -> None:
        status, output = self.gates(*options)
        self.assertEqual(status, 1, output)
        self.assertIn(text, output)

    def test_a_full_count_holds(self) -> None:
        status, output = self.gates()
        self.assertEqual(status, 0, output)
        self.assertIn("gate 3, the soak: holds", output)
        self.assertIn("gate 4, the lock screen: holds", output)

    def test_27_green_runs_are_too_few(self) -> None:
        self.runs.pop()
        self.assert_missing("27 of 28 green runs")

    def test_runs_that_do_not_count(self) -> None:
        for change in ({"event": "push"}, {"headSha": "0" * 40}):
            with self.subTest(change):
                self.runs[3] = self.run_of(4, **change)
                self.assert_missing("27 of 28 green runs")

    def test_each_other_end_starts_the_row_again(self) -> None:
        skipped = {"Run the Control": "skipped", "Run the Check": "skipped"}
        skipped_on_arch = {
            "Run the Control on Arch": "skipped",
            "Run the Check on Arch": "skipped",
        }
        rows: tuple[tuple[dict[str, Any], dict[str, str], str], ...] = (
            ({"conclusion": "failure"}, GREEN | {"Run the Check": "failure"}, "cifra"),
            ({"conclusion": "cancelled"}, GREEN | {"Run the Check": "cancelled"}, "cifra"),
            (
                {"conclusion": "success", "attempt": 2},
                GREEN | {"Run the Check": "failure"},
                "cifra",
            ),
            (
                {"conclusion": "failure"},
                GREEN | {"Run the Control": "failure", "Run the Check": "skipped"},
                "harness",
            ),
            # Each system has its own proof, and the class `cifra` wins.
            ({"conclusion": "failure"}, GREEN | {"Run the Check on Arch": "failure"}, "cifra"),
            ({"conclusion": "failure"}, GREEN | skipped_on_arch, "infrastructure"),
            (
                {"conclusion": "failure"},
                GREEN
                | {
                    "Run the Control": "failure",
                    "Run the Check": "skipped",
                    "Run the Check on Arch": "failure",
                },
                "cifra",
            ),
            ({"conclusion": "failure"}, {"Install Nix": "failure", **skipped}, "infrastructure"),
            ({"conclusion": "cancelled"}, {}, "infrastructure"),
            # The control has no proof for a run that somebody ends inside it.
            (
                {"conclusion": "cancelled"},
                {"Run the Control": "cancelled", "Run the Check": "skipped"},
                "cifra",
            ),
        )
        for changes, steps, name in rows:
            with self.subTest(changes=changes, steps=steps):
                self.runs[9] = self.run_of(10, **changes)
                self.steps[10] = steps
                self.assert_missing("18 of 28 green runs")
                self.assertIn(f"class `{name}`", self.gates()[1])

    def test_an_unfinished_run_ends_the_count(self) -> None:
        self.runs[27] = self.run_of(28, status="in_progress", conclusion="")
        self.runs += [self.run_of(number) for number in range(29, 60)]
        self.assert_missing("27 of 28 green runs")

    def test_each_condition_of_the_soak(self) -> None:
        rows: dict[str, tuple[Any, str]] = {
            "seconds": (47 * 3600, "seconds"),
            "rounds": (999, "rounds"),
            "kills": (27, "kills"),
            "verifies": (27, "verifies"),
            "changes": (3, "changes: 3"),
            "killed_changes": (1, "killed_changes"),
            "daemons": ([{"seconds": 6 * 3600 - 1}], "the longest life"),
            "killed_writes": (13, "killed_writes"),
            "killed_waits": (7, "killed_waits"),
            "ended_waits": (27, "ended_waits"),
            "writes": (self.report["writes"][:2], "no kill in the step `rename`"),
            "settings": ({"speed": 100}, "settings"),
            "commit": ("0" * 40, "the soak ran on"),
            "fault": ({"class": "harness"}, "class `harness`"),
        }
        full = self.report
        for name, (value, text) in rows.items():
            with self.subTest(name):
                self.report = full | {name: value}
                self.assert_missing(text)

    def test_no_report(self) -> None:
        self.fake("gh", {"run list": "[]"})
        result = subprocess.run(
            [sys.executable, "-B", "scripts/gates.py", "--commit", self.counted],
            cwd=self.repository,
            env={"PATH": f"{self.programs}:{os.environ['PATH']}"},
            check=False,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("no report of a soak", result.stdout)

    def later(self, change: Callable[[], None]) -> tuple[str, ...]:
        """A release after the counts, with a change."""
        self.git("checkout", "--quiet", self.counted)
        change()

        return ("--commit", self.commit(), "--counted", self.counted)

    def test_a_change_of_an_input_needs_a_new_count(self) -> None:
        for name in FILES:
            if name == "flake.nix":
                continue

            with self.subTest(name):
                options = self.later(lambda name=name: self.write(name, "second"))
                self.assert_missing(f"{name} differs", *options)

        options = self.later(lambda: self.write("README.md", "second"))
        self.assertEqual(self.gates(*options)[0], 0)

    def test_a_change_of_a_limit_needs_a_new_count(self) -> None:
        name = "scripts/gates.py"
        program = (self.repository / name).read_text()
        options = self.later(lambda: self.write(name, f"{program}\n# Another limit.\n"))
        status, output = self.gates(*options)
        self.assertEqual(status, 1, output)
        # Gate 3 and gate 4.
        self.assertEqual(output.count(f"missing: {name} differs"), 2, output)

    def test_the_commit_that_lifts_the_guard(self) -> None:
        options = self.later(lambda: self.write("flake.nix", "second"))
        release = options[1]
        fixture = f"rev={self.counted}#packages.x86_64-linux.fixture"
        default = f"rev={release}#packages.x86_64-linux.default"
        self.paths = {fixture: "/nix/store/a", default: "/nix/store/a"}
        self.assertEqual(self.gates(*options)[0], 0, self.gates(*options)[1])

        self.paths[default] = "/nix/store/b"
        self.assert_missing("is not the package `fixture`", *options)

        def change_both() -> None:
            self.write("flake.nix", "second")
            self.write("flake.lock", "second")

        self.paths = {"nix": "/nix/store/a", "eval": "/nix/store/a"}
        self.assert_missing("flake.lock differs", *self.later(change_both))


if __name__ == "__main__":
    unittest.main()
