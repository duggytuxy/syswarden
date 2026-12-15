#!/usr/bin/env python3
"""Run the CLI module's fresh tests, race tests and vet on a single runner."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


CLI = Path(__file__).resolve().parents[2] / "src/core/syswarden-cli"
MODULE = "syswarden-cli"
SSH_POLICY = f"{MODULE}/pkg/sshpolicy"
IMPORT_PATH = re.compile(rf"{re.escape(MODULE)}(?:/[A-Za-z0-9_][A-Za-z0-9_-]*)*")


def effective_cpus() -> int:
    """Bound concurrent work by the runner, its affinity and Linux cgroup v2."""
    if "ACT" in os.environ or os.environ.get("SYSWARDEN_ACT_CONTAINER_ISOLATION"):
        return 1
    limits = [os.cpu_count() or 1]
    try:
        limits.append(len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        pass
    try:
        maximum = int(os.environ.get("GOMAXPROCS", "0"))
        if maximum > 0:
            limits.append(maximum)
    except ValueError:
        pass

    # A runner may have a quota on its own cgroup or on any ancestor.
    group = Path("/sys/fs/cgroup")
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::/") and ".." not in Path(line[3:]).parts:
                group /= line[3:].lstrip("/")
                break
    except OSError:
        pass
    while group.is_relative_to("/sys/fs/cgroup"):
        try:
            quota, period = (group / "cpu.max").read_text().split()
            if quota != "max" and int(period) > 0:
                limits.append(int(quota) // int(period))
        except (OSError, ValueError):
            pass
        group = group.parent
    return max(1, min(limits))


def other_packages(*, race: bool) -> list[str]:
    """Validate a complete module listing before taking out exactly sshpolicy."""
    flags = ["-race"] if race else []
    result = subprocess.run(
        ["go", "list", "-mod=readonly", *flags, "./..."],
        cwd=CLI,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    packages = result.stdout.splitlines()
    # Accept only literal CLI imports, never options, patterns or file names.
    if (
        MODULE not in packages
        or SSH_POLICY not in packages
        or len(set(packages)) != len(packages)
        or any(not IMPORT_PATH.fullmatch(package) for package in packages)
    ):
        mode = "race" if race else "regular"
        raise ValueError(f"Invalid or incomplete CLI {mode} package inventory")
    return [package for package in packages if package != SSH_POLICY]


def check(label: str, args: list[str]) -> bool:
    start = time.monotonic()
    # Inherit the workflow's isolation settings, Go build cache and diagnostics.
    result = subprocess.run(["go", *args], cwd=CLI, check=False)
    elapsed = time.monotonic() - start
    print(f"CLI {label} exit={result.returncode} elapsed={elapsed:.1f}s", flush=True)
    return result.returncode == 0


def test_lane(label: str, workers: int | None, regular: list[str], race: list[str]) -> bool:
    parallel = [] if workers is None else [f"-p={workers}"]
    regular_ok = check(
        f"{label} regular",
        ["test", "-count=1", "-timeout=20m", "-mod=readonly", *parallel, *regular],
    )
    race_ok = check(
        f"{label} race",
        ["test", "-count=1", "-timeout=40m", "-race", "-mod=readonly", *parallel, *race],
    )
    return regular_ok and race_ok


def main() -> int:
    try:
        cpus = effective_cpus()
        # Race build constraints may change which packages exist.
        regular = other_packages(race=False)
        race = other_packages(race=True)
        if cpus <= 2:
            tests_ok = test_lane("all", None, ["./..."], ["./..."])
        else:
            with ThreadPoolExecutor(max_workers=2) as pool:
                ssh = pool.submit(test_lane, "sshpolicy", 1, [SSH_POLICY], [SSH_POLICY])
                others = pool.submit(test_lane, "remaining", cpus - 1, regular, race)
                ssh_ok, others_ok = ssh.result(), others.result()
            tests_ok = ssh_ok and others_ok
        vet_ok = check("vet", ["vet", "-mod=readonly", "./..."])
        return 0 if tests_ok and vet_ok else 1
    except (OSError, UnicodeError, subprocess.CalledProcessError) as error:
        print(f"CLI Go checks could not complete ({type(error).__name__})", file=sys.stderr)
    except ValueError as error:
        print(error, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
