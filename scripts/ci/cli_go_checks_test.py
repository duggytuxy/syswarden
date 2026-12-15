#!/usr/bin/env python3
"""Exercise the CLI test schedule without running Go or accessing the network."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cli_go_checks as gate


SSH = "syswarden-cli/pkg/sshpolicy"
REGULAR_PACKAGES = ["syswarden-cli", "syswarden-cli/pkg/ordinary"]
RACE_PACKAGES = ["syswarden-cli", "syswarden-cli/pkg/instrumented"]
LIST = ["go", "list", "-mod=readonly", "./..."]
LIST_RACE = ["go", "list", "-mod=readonly", "-race", "./..."]
REGULAR = ["go", "test", "-count=1", "-timeout=20m", "-mod=readonly"]
RACE = ["go", "test", "-count=1", "-timeout=40m", "-race", "-mod=readonly"]
VET = ["go", "vet", "-mod=readonly", "./..."]


class CLIGoChecksTest(unittest.TestCase):
    def simulate(self, cpus=4, *, regular=None, race=None, failure=None, overlap=False):
        calls = []
        barrier = threading.Barrier(2, timeout=5)

        def run(argv, *, cwd, check, **kwargs):
            self.assertEqual(cwd, Path(__file__).resolve().parents[2] / "src/core/syswarden-cli")
            self.assertIsInstance(argv, list)
            calls.append(argv)
            if argv[1] == "list":
                self.assertTrue(check)
                self.assertEqual(kwargs, {"stdout": subprocess.PIPE, "text": True})
                if argv == failure:
                    raise subprocess.CalledProcessError(1, argv)
                if argv == LIST:
                    packages = regular if regular is not None else [SSH, *REGULAR_PACKAGES]
                else:
                    self.assertEqual(argv, LIST_RACE)
                    packages = race if race is not None else [*RACE_PACKAGES, SSH]
                output = "".join(package + "\n" for package in packages)
                return subprocess.CompletedProcess(argv, 0, stdout=output)

            self.assertFalse(check)
            self.assertEqual(kwargs, {})  # Inherit the cache, isolation flags and diagnostics.
            if overlap and argv[: len(REGULAR)] == REGULAR:
                barrier.wait()
            return subprocess.CompletedProcess(argv, int(argv == failure))

        with (
            mock.patch.object(gate, "effective_cpus", return_value=cpus),
            mock.patch.object(subprocess, "run", side_effect=run),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            status = gate.main()
        return status, calls

    def test_split_overlaps_complete_lanes_and_preserves_mode_specific_inventory(self):
        for cpus in (3, 4, 8):
            with self.subTest(cpus=cpus):
                status, calls = self.simulate(cpus, overlap=True)
                self.assertEqual(status, 0)
                self.assertEqual(calls[:2], [LIST, LIST_RACE])
                self.assertEqual(calls[-1], VET)
                tests = calls[2:-1]
                self.assertEqual(
                    [cmd for cmd in tests if SSH in cmd],
                    [[*REGULAR, "-p=1", SSH], [*RACE, "-p=1", SSH]],
                )
                self.assertEqual(
                    [cmd for cmd in tests if SSH not in cmd],
                    [
                        [*REGULAR, f"-p={cpus - 1}", *REGULAR_PACKAGES],
                        [*RACE, f"-p={cpus - 1}", *RACE_PACKAGES],
                    ],
                )

    def test_small_runners_keep_the_original_full_commands(self):
        for cpus in (1, 2):
            status, calls = self.simulate(cpus)
            self.assertEqual(status, 0)
            self.assertEqual(
                calls, [LIST, LIST_RACE, [*REGULAR, "./..."], [*RACE, "./..."], VET]
            )

    def test_failures_propagate_after_both_lanes_finish(self):
        for failure in (
            [*REGULAR, "-p=1", SSH],
            [*RACE, "-p=1", SSH],
            [*REGULAR, "-p=3", *REGULAR_PACKAGES],
            [*RACE, "-p=3", *RACE_PACKAGES],
            VET,
        ):
            with self.subTest(failure=failure):
                status, calls = self.simulate(failure=failure, overlap=True)
                self.assertNotEqual(status, 0)
                self.assertEqual(len(calls), 7)
                self.assertEqual(calls[-1], VET)
                self.assertIn(failure, calls)
        self.assertNotEqual(self.simulate(2, failure=[*REGULAR, "./..."])[0], 0)

    def test_failed_or_invalid_listings_block_all_tests(self):
        for failure in (LIST, LIST_RACE):
            status, calls = self.simulate(failure=failure)
            self.assertNotEqual(status, 0)
            self.assertEqual(calls[-1], failure)
        valid = ["syswarden-cli", SSH]
        for extra in (
            "",
            SSH,
            "-run=^$",
            "./...",
            "elsewhere",
            "syswarden-cli/../other",
            "syswarden-cli/...",
            "syswarden-cli/a b",
            "syswarden-cli/pkg/file.go",
        ):
            for mode in ("regular", "race"):
                with self.subTest(extra=extra, mode=mode):
                    status, calls = self.simulate(**{mode: [*valid, extra]})
                    self.assertNotEqual(status, 0)
                    self.assertTrue(all(cmd[1] == "list" for cmd in calls))
        for packages in ([], [SSH], REGULAR_PACKAGES):
            for cpus in (2, 4):
                for mode in ("regular", "race"):
                    status, calls = self.simulate(cpus, **{mode: packages})
                    self.assertNotEqual(status, 0)
                    self.assertTrue(all(cmd[1] == "list" for cmd in calls))

    def test_required_workflow_preserves_module_and_isolation_checks(self):
        workflow = (gate.CLI.parents[2] / ".github/workflows/security-audit.yml").read_text(
            encoding="utf-8"
        )
        step = workflow.split(
            "      - name: Run Go tests, race detector and vet by module\n", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("SYSWARDEN_TEST_APK_PODMAN_USERNS:", step)
        self.assertIn("SYSWARDEN_ACT_CONTAINER_ISOLATION:", step)
        lines = [line.strip() for line in step.splitlines()]
        scheduler = "python3 -B scripts/ci/cli_go_checks.py"
        self.assertEqual(lines.count(scheduler), 1)
        self.assertLess(lines.index("set -euo pipefail"), lines.index(scheduler))
        self.assertLess(lines.index(scheduler), lines.index(
            "for module in src/core/syswarden-core src/core/syswarden-tui; do"
        ))
        for command in (
            "time go test -count=1 -timeout=20m -mod=readonly ./...",
            "time go test -count=1 -timeout=20m -race -mod=readonly ./...",
            "export GOWORK=off",
            "time go test -count=1 -mod=readonly ./...",
            "time go test -count=1 -race -mod=readonly ./...",
        ):
            self.assertEqual(lines.count(command), 1)
        self.assertEqual(lines.count("time go vet -mod=readonly ./..."), 2)
        self.assertNotIn("continue-on-error", step)

    def test_compatibility_cache_is_step_local(self):
        workflow = (gate.CLI.parents[2] / ".github/workflows/security-audit.yml").read_text(
            encoding="utf-8"
        )
        step = workflow.split(
            "      - name: Compare frozen and candidate CLI process contracts\n", 1
        )[1].split("      - name:", 1)[0]
        for line in (
            "GOENV: 'off'", "GOCACHEPROG: ''", 'go_cache="$(go env GOCACHE)"',
            '[[ "${go_cache}" == /* ]]',
            'GOCACHE="${go_cache}" PYTHONDONTWRITEBYTECODE=1 python3 scripts/ci/cli_process_compatibility.py',
        ):
            self.assertIn(line, step)

    def test_cpu_limits(self):
        files = {"/proc/self/cgroup": "0::/runner/step"}

        def read_text(path):
            return files.get(str(path), "max 100000")

        with (
            mock.patch.dict(os.environ, {"SYSWARDEN_ACT_CONTAINER_ISOLATION": ""}, clear=True),
            mock.patch.object(os, "cpu_count", return_value=8),
            mock.patch.object(os, "sched_getaffinity", return_value=set(range(6))),
            mock.patch.object(Path, "read_text", autospec=True, side_effect=read_text),
        ):
            self.assertEqual(gate.effective_cpus(), 6)
            files["/sys/fs/cgroup/runner/cpu.max"] = "350000 100000"
            self.assertEqual(gate.effective_cpus(), 3)
            with mock.patch.dict(os.environ, {"GOMAXPROCS": "2"}):
                self.assertEqual(gate.effective_cpus(), 2)
            for key in ("ACT", "SYSWARDEN_ACT_CONTAINER_ISOLATION"):
                with mock.patch.dict(os.environ, {key: "enabled"}):
                    self.assertEqual(gate.effective_cpus(), 1)
            files["/sys/fs/cgroup/runner/step/cpu.max"] = "80000 100000"
            self.assertEqual(gate.effective_cpus(), 1)


if __name__ == "__main__":
    unittest.main()
