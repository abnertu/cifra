#!/usr/bin/env python3
"""Run one fuzz target until the kernel counted its CPU time, for gate 2 of ADR 0008.

Each process has its own seed, and all of them share one corpus. The run fails at the first process that
ends by itself, which is a finding. The output directory then has the input and the logs.
"""

import argparse
import os
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path

# The exit status of libFuzzer after SIGINT. A process without its handler yet ends by the signal.
STOPPED = (72, -signal.SIGINT)
TICKS = os.sysconf("SC_CLK_TCK")


def cpu_seconds(process: subprocess.Popen[bytes]) -> float:
    """The CPU time of a process that nobody waited for yet."""
    # The name in the second field can have spaces. utime and stime are the fields 14 and 15.
    fields = Path(f"/proc/{process.pid}/stat").read_text().rpartition(")")[2].split()

    return (int(fields[11]) + int(fields[12])) / TICKS


def run(options: argparse.Namespace) -> list[str]:
    """Run the processes. Give the faults."""
    corpus = options.output / "corpus"
    corpus.mkdir(parents=True)
    limits = [f"-timeout={options.timeout}", "-rss_limit_mb=2048", "-reload=1"]
    processes: dict[int, subprocess.Popen[bytes]] = {}
    for seed in range(options.seed, options.seed + options.processes):
        command = [options.target, f"-seed={seed}", *limits]
        command += [f"-artifact_prefix={options.output}/", str(corpus)]
        with (options.output / f"{seed}.log").open("wb") as log:
            processes[seed] = subprocess.Popen(command, stdout=log, stderr=log)

    needed = options.hours * 3600
    faults: list[str] = []
    while not faults and sum(map(cpu_seconds, processes.values())) < needed:
        time.sleep(0.2)
        # A process that ended stays readable until this loop waits for it.
        for seed, process in processes.items():
            if (status := process.poll()) is not None:
                faults.append(
                    f"the process with the seed {seed} ended by itself with status {status}"
                )

    for process in processes.values():
        process.send_signal(signal.SIGINT)

    for seed, process in processes.items():
        status = process.wait()
        if not faults and status not in STOPPED:
            faults.append(f"the process with the seed {seed} ended with status {status}")

    return faults


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="the program of the target")
    parser.add_argument("--hours", type=float, default=12.5, help="the CPU time of all processes")
    parser.add_argument("--processes", type=int, default=4)
    parser.add_argument("--seed", type=int, default=1, help="the seed of the first process")
    parser.add_argument("--timeout", type=int, default=30, help="the seconds for one input")
    parser.add_argument(
        "--output", type=Path, required=True, help="a directory that is not there yet"
    )
    options = parser.parse_args()

    faults = run(options)
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    hours = (usage.ru_utime + usage.ru_stime) / 3600
    if not faults and hours < options.hours:
        faults.append("the CPU time is too short")

    for log in sorted(options.output.glob("*.log")):
        lines = log.read_text(errors="replace").splitlines()
        print(f"=== {log.name}", *lines[:5], "...", *lines[-40:], sep="\n")

    print(f"CPU time: {hours:.4f} hours, and {options.hours:.4f} are necessary")
    for fault in faults:
        print(f"fault: {fault}", file=sys.stderr)

    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
