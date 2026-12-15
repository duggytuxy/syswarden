#!/usr/bin/env python3
"""Exercise the Security Audit fuzz contract without invoking Go."""

from __future__ import annotations

import io
import json
import shlex
import subprocess
import sys
import textwrap
import threading
import unittest
from unittest import mock

if __package__:
    from . import fuzz_campaigns as fuzz
else:
    import fuzz_campaigns as fuzz


def events(campaign: fuzz.Campaign) -> list[dict[str, str]]:
    package = {"Package": campaign.import_path}
    target = {**package, "Test": campaign.target}
    return [
        {**package, "Action": "start"},
        {**target, "Action": "run"},
        {**target, "Action": "output", "Output": "fuzz: elapsed: 0s, execs: 0 (0/sec)\n"},
        {**target, "Action": "output", "Output": "fuzz: elapsed: 1s, execs: 100000 (100000/sec)\n"},
        {**target, "Action": "pass"},
        {**package, "Action": "pass"},
    ]


def encode(report: list[dict[str, str]]) -> bytes:
    return b"".join(json.dumps(event).encode() + b"\n" for event in report)


class FuzzCampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        workflow = (fuzz.ROOT / ".github/workflows/security-audit.yml").read_text(encoding="utf-8")
        block = workflow.split("<<'FUZZ_TARGETS'\n", 1)[1].split("          FUZZ_TARGETS\n", 1)[0]
        cls.data = textwrap.dedent(block).encode("ascii")
        cls.campaigns = fuzz.inventory(cls.data)

    def setUp(self) -> None:
        self.go = self.enterContext(mock.patch.object(subprocess, "run"))
        self.enterContext(mock.patch("builtins.print"))

    def invoke(self, cpus: int, data: bytes, *args: str) -> None:
        with (
            mock.patch.object(fuzz, "effective_cpus", return_value=cpus),
            mock.patch.object(sys, "stdin", buffer=io.BytesIO(data)),
            mock.patch.object(sys, "argv", ["fuzz_campaigns.py", *args]),
        ):
            fuzz.main()

    def test_validate_entire_inventory_and_flags_before_execution(self) -> None:
        first, second, rest = self.data.split(b"\n", 2)
        for data in (
            b"", rest, first + b"\n" + first + b"\n" + rest,
            second + b"\n" + first + b"\n" + rest,
            self.data.replace(b"./config", b"./other", 1),
            self.data.replace(b"syswarden-cli", b"syswarden-core", 1),
            self.data.replace(b"FuzzIsValidIP", b"FuzzUnknown", 1),
            self.data + b"echo unexpected\n",
        ):
            with self.assertRaises(ValueError):
                self.invoke(4, data, *fuzz.BUDGET)
        for args in ([], ["-fuzztime=0x", "-parallel=2"], [*fuzz.BUDGET, "-exec=other"]):
            with self.assertRaises(SystemExit):
                self.invoke(4, self.data, *args)
        self.go.assert_not_called()

    def test_run_all_targets_once_in_bounded_groups_and_keep_package_order(self) -> None:
        by_target = {campaign.target: campaign for campaign in self.campaigns}
        self.assertEqual(len(by_target), 41)
        for cpus in (1, 3, 4, 16):
            batches = fuzz.groups(self.campaigns, cpus)
            self.assertEqual(len(batches), 1 if cpus < 4 else 2)
            barrier = threading.Barrier(len(batches), timeout=5)
            seen = []

            def execute(command, *, cwd, check, stdout, stderr):
                self.assertEqual(stderr, subprocess.DEVNULL)
                target = command[command.index("-fuzz") + 1][1:-1]
                campaign = by_target[target]
                self.assertEqual(cwd, fuzz.ROOT / campaign.module)
                self.assertIs(check, True)
                flags = ["-p=2"] if cpus >= 4 else []
                self.assertEqual(command, [
                    "go", "test", "-json", "-count=1", "-mod=readonly", *flags, "-run", "^$",
                    "-fuzz", f"^{target}$", "-fuzztime=100000x", "-parallel=2", campaign.package,
                ])
                if campaign in (batch[0] for batch in batches):
                    barrier.wait()
                seen.append(campaign)
                stdout.write(encode(events(campaign)))

            self.go.side_effect = execute
            self.invoke(cpus, self.data, *fuzz.BUDGET)
            self.assertCountEqual(seen, self.campaigns)
            if cpus < 4:
                self.assertEqual(seen, self.campaigns)
            for package in {item.import_path for item in self.campaigns}:
                expected = [item for item in self.campaigns if item.import_path == package]
                self.assertEqual([item for item in seen if item.import_path == package], expected)
                self.assertEqual(sum(expected[0] in batch and expected[-1] in batch for batch in batches), 1)

    def test_failed_or_incomplete_worker_cannot_pass(self) -> None:
        self.go.side_effect = subprocess.CalledProcessError(1, ["go", "test"])
        with self.assertRaises(RuntimeError):
            self.invoke(4, self.data, *fuzz.BUDGET)
        for result in ([], self.campaigns[:-1] + self.campaigns[:1]):
            with mock.patch.object(fuzz, "run_group", return_value=result), self.assertRaises(SystemExit):
                self.invoke(2, self.data, *fuzz.BUDGET)

    def test_diagnostics_use_only_validated_reproduction_command_and_exit_code(self) -> None:
        campaign = self.campaigns[0]
        self.go.side_effect = subprocess.CalledProcessError(
            7, ["go", "test", "untrusted-path"], output=b"untrusted-output", stderr=b"untrusted-input"
        )
        with self.assertRaises(RuntimeError) as raised:
            fuzz.run_campaign(campaign, parallel=False)
        message = str(raised.exception)
        self.assertIn(campaign.import_path, message)
        self.assertIn(campaign.target, message)
        self.assertIn("exited with code 7", message)
        self.assertNotIn("untrusted", message)
        original = self.go.call_args.args[0]
        self.assertEqual(
            shlex.split(message.split("reproduce locally with ", 1)[1]),
            ["go", "-C", campaign.module, *original[1:]],
        )

    def test_require_named_run_pass_and_package_completion(self) -> None:
        campaign = self.campaigns[0]
        rows = events(campaign)
        start, run, initial, final, passed, done = rows
        for bad in (
            [], [start, done], rows[1:], rows[:-1], rows + [done],
            [start, run, run, final, passed, done],
            [start, run, final, {**passed, "Action": "skip"}, done],
            [start, run, final, {**passed, "Action": "fail"}, done],
            [start, run, final, passed, {**done, "Action": "fail"}],
            [start, run, initial, passed, done],
            [start, run, {**final, "Test": "FuzzOther"}, passed, done],
            [start, run, {**final, "Package": "other"}, passed, done],
            [start, run, {**final, "Output": "fuzz: execs: 99999"}, passed, done],
            [start, run, {**final, "Output": "execs: 100000"}, passed, done],
            [start, final, run, passed, done],
        ):
            with self.assertRaises(ValueError):
                fuzz.verify(campaign, encode(bad))
        for bad in (b"invalid", b"null", b" " * (fuzz.MAX_REPORT_BYTES + 1)):
            with self.assertRaises(ValueError):
                fuzz.verify(campaign, bad)

    def test_reject_malformed_or_ambiguous_progress_even_after_an_earlier_pass_count(self) -> None:
        campaign = self.campaigns[0]
        for field in ("", "100000.5", "100000x", "100000,000", "+100000", "100000 execs: 1"):
            rows = events(campaign)
            rows.insert(-2, {**rows[3], "Output": f"fuzz: execs: {field}\n"})
            with self.subTest(field=field), self.assertRaises(ValueError):
                fuzz.verify(campaign, encode(rows))

    def test_accept_coordinator_overshoot_and_ignore_unrelated_formatting(self) -> None:
        campaign = self.campaigns[-1]
        rows = events(campaign)
        rows[3]["Output"] = "fuzz: elapsed: 3s, execs: 100027 (33342/sec), new interesting: 5\n"
        fuzz.verify(campaign, encode(rows))


if __name__ == "__main__":
    unittest.main()
