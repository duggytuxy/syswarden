#!/usr/bin/env python3
"""Run the pinned Security Audit fuzz inventory with at most two packages active."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

if __package__:
    from .cli_go_checks import effective_cpus
else:
    from cli_go_checks import effective_cpus

ROOT = Path(__file__).resolve().parents[2]
# SHA-256 of the 41 ordered, unindented fuzz_target lines, including final LF.
INVENTORY_SHA256 = "57cdb5b289dc5c5e34ba15f4a0c0370b400bcb3ab895507158a6008dd8ae8725"
EXECUTIONS = 100_000
BUDGET = [f"-fuzztime={EXECUTIONS}x", "-parallel=2"]
MAX_REPORT_BYTES = 4 * 1024 * 1024


class Campaign(NamedTuple):
    module: str
    package: str
    target: str

    @property
    def import_path(self) -> str:
        return f"{Path(self.module).name}/{self.package.removeprefix('./')}"


def inventory(data: bytes) -> list[Campaign]:
    # Validate the whole declaration block before using any path or target.
    if hashlib.sha256(data).hexdigest() != INVENTORY_SHA256:
        raise ValueError("expected the exact ordered Security Audit fuzz inventory")
    campaigns = [Campaign(*line.split()[1:]) for line in data.decode("ascii").splitlines()]
    if len(campaigns) != 41 or len(set(campaigns)) != 41:
        raise ValueError("expected 41 distinct fuzz campaigns")
    return campaigns


def groups(campaigns: list[Campaign], cpus: int) -> list[list[Campaign]]:
    if cpus < 4:
        return [campaigns]
    packages: dict[str, list[Campaign]] = {}
    for campaign in campaigns:
        packages.setdefault(campaign.import_path, []).append(campaign)
    # Start the largest package immediately. Never split one package's targets.
    batches: list[list[Campaign]] = [[], []]
    for package in sorted(packages.values(), key=len, reverse=True):
        min(batches, key=len).extend(package)
    return batches


def verify(campaign: Campaign, report: bytes) -> None:
    if len(report) > MAX_REPORT_BYTES:
        raise ValueError("oversized fuzz report")
    expected = [
        ("start", None), ("run", campaign.target),
        ("pass", campaign.target), ("pass", None),
    ]
    executions = 0
    for line in report.splitlines():
        event = json.loads(line)
        if not isinstance(event, dict) or event.get("Package") != campaign.import_path or not expected:
            raise ValueError("unexpected fuzz package or data after completion")
        action, test = event.get("Action"), event.get("Test")
        if action == "output":
            # Go exposes the coordinator count only in the target's progress
            # output. An interrupted coordinator can still return success.
            output = event.get("Output")
            if test not in (None, campaign.target) or not isinstance(output, str):
                raise ValueError("unexpected fuzz output event")
            if (
                test == campaign.target and expected[0] == ("pass", test)
                and output.startswith("fuzz:") and "execs:" in output
            ):
                match = re.search(r"[\s,]execs:\s*([0-9]+)(?=\s|$)", output)
                if not match or output.count("execs:") != 1:
                    raise ValueError("invalid fuzz execution count")
                executions = int(match[1])
            continue
        if (action, test) != expected.pop(0):
            raise ValueError("invalid fuzz event order, skipped or failed target")
    # Go can finish a few iterations beyond the requested budget.
    if expected or executions < EXECUTIONS:
        raise ValueError(f"incomplete fuzz campaign ({executions} executions reported)")


def run_campaign(campaign: Campaign, parallel: bool) -> Campaign:
    print(f"Fuzzing {campaign.import_path} {campaign.target}", flush=True)
    build_flags = ["-p=2"] if parallel else []
    command = [
        "go", "test", "-json", "-count=1", "-mod=readonly", *build_flags, "-run", "^$",
        "-fuzz", f"^{campaign.target}$", *BUDGET, campaign.package,
    ]
    try:
        with tempfile.TemporaryFile() as report:
            subprocess.run(
                command, cwd=ROOT / campaign.module, check=True,
                stdout=report, stderr=subprocess.DEVNULL,
            )
            report.seek(0)
            verify(campaign, report.read(MAX_REPORT_BYTES + 1))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            reason = f"go test exited with code {error.returncode}"
        elif isinstance(error, OSError):
            reason = "could not execute Go or read its report"
        else:
            reason = "invalid or incomplete Go fuzz report"
        # Only the prevalidated command belongs in CI logs, never child output.
        reproduce = shlex.join(["go", "-C", campaign.module, *command[1:]])
        raise RuntimeError(
            f"{campaign.import_path} {campaign.target} failed ({reason}). "
            f"From the repository root, reproduce locally with {reproduce}"
        ) from None
    return campaign


def run_group(batch: list[Campaign], parallel: bool) -> list[Campaign]:
    return [run_campaign(campaign, parallel) for campaign in batch]


def main() -> None:
    if sys.argv[1:] != BUDGET:
        raise SystemExit("expected -fuzztime=100000x -parallel=2")
    campaigns = inventory(sys.stdin.buffer.read(4096))
    batches = groups(campaigns, effective_cpus())
    with ThreadPoolExecutor(max_workers=len(batches)) as pool:
        futures = [pool.submit(run_group, batch, len(batches) > 1) for batch in batches]
        completed = Counter(item for future in futures for item in future.result())
    if completed != Counter(campaigns):
        raise SystemExit("incomplete or duplicated fuzz campaigns")
    print(f"Verified {len(campaigns)} fuzz campaigns with at least {EXECUTIONS} executions each.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError) as error:
        sys.exit(f"Fuzz checks failed. {error}")
