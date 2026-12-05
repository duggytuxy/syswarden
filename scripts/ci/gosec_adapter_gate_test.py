"""Regression checks for complete-package scanner admission and self-coverage."""
from __future__ import annotations

import collections
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import security_gate


class ScannerBuildIdentityTests(unittest.TestCase):
    def metadata(self) -> str:
        return (
            "scanner: go1.26.10\n"
            "\tpath\tsyswarden-gosecscan\n"
            "\tmod\tsyswarden-gosecscan\t(devel)\t\n"
            "\tdep\tgithub.com/securego/gosec/v2\tv2.28.0\t"
            "h1:ZsSdiDb0AtTpLFVol5z91gbMei9ZiLEPG/pZjZujp7c=\n"
        )

    def test_original_cli_and_exact_adapter_are_recognized(self) -> None:
        self.assertEqual(security_gate.gosec_build_version(self.metadata()), "v2.28.0")
        upstream = "\tmod\tgithub.com/securego/gosec/v2\tv2.28.0\th1:upstream\n"
        self.assertEqual(security_gate.gosec_build_version(upstream), "v2.28.0")

    def test_replacement_or_ambiguous_adapter_cannot_claim_pinned_rules(self) -> None:
        valid = self.metadata()
        variants = {
            "foreign main": valid.replace("mod\tsyswarden-gosecscan", "mod\tforeign"),
            "foreign command": valid.replace("path\tsyswarden-gosecscan", "path\tforeign"),
            "different version": valid.replace("v2.28.0", "v2.27.0"),
            "missing checksum": valid.replace(security_gate.GOSEC_ADAPTER_SUM, ""),
            "different checksum": valid.replace(security_gate.GOSEC_ADAPTER_SUM, "h1:other"),
            "missing dependency": "\n".join(valid.splitlines()[:-1]),
            "duplicate dependency": valid + valid.splitlines()[-1] + "\n",
            "replacement": valid + "\t=>\t/tmp/modified-rules\t(devel)\n",
            "duplicate main": valid + "\tmod\tsyswarden-gosecscan\t(devel)\n",
            "duplicate command": valid + "\tpath\tsyswarden-gosecscan\n",
        }
        for name, metadata in variants.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                security_gate.gosec_build_version(metadata)

    def test_original_scanner_replacement_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "replacement"):
            security_gate.gosec_build_version(
                "\tmod\tgithub.com/securego/gosec/v2\tv2.28.0\th1:upstream\n"
                "\t=>\t/tmp/modified-rules\t(devel)\n"
            )


class ScannerSelfCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.report = self.root / "report.json"
        self.log = self.root / "scan.log"
        self.inventory = collections.Counter({"scripts/gosecscan/main.go": 2,
                                              "scripts/gosecscan/main_test.go": 1})
        self.document = {"Stats": {"files": 3, "lines": 30, "nosec": 0, "found": 0},
                         "Issues": [], "Golang errors": {}}
        self.log.write_text("".join(
            f"[gosec] Checking file: {self.root / name}\n" * count
            for name, count in self.inventory.items()
        ), encoding="utf-8")

    def check(self) -> int:
        self.report.write_text(json.dumps(self.document), encoding="utf-8")
        with mock.patch.object(security_gate, "gosec_binary_version", return_value="v2.28.0"), \
             mock.patch.object(security_gate, "expected_gosec_inventory", return_value=self.inventory):
            return security_gate.check_gosec_self(
                self.report, self.root, self.root / "scanner", self.log
            )

    def test_complete_zero_finding_self_scan_passes(self) -> None:
        self.assertEqual(self.check(), 0)

    def test_findings_have_no_baseline_exception(self) -> None:
        self.document["Issues"] = [{"rule_id": "G115"}]
        self.document["Stats"]["found"] = 1
        with self.assertRaisesRegex(ValueError, "findings"):
            self.check()

    def test_loading_error_cannot_be_reported_as_success(self) -> None:
        self.document["Golang errors"] = {"main.go": [{"error": "undefined"}]}
        with self.assertRaisesRegex(ValueError, "loading errors"):
            self.check()

    def test_missing_test_file_fails_even_with_matching_report_count(self) -> None:
        self.log.write_text(f"[gosec] Checking file: {self.root / 'scripts/gosecscan/main.go'}\n" * 2)
        self.document["Stats"]["files"] = 2
        with self.assertRaisesRegex(ValueError, "inventory mismatch"):
            self.check()

    def test_partial_rule_analysis_is_a_failure(self) -> None:
        for message in ("Error running analyzer", "Error waiting for analyzers", "Rule error:",
                        "Panic when running SSA analyzer"):
            with self.subTest(message=message):
                self.log.write_text(
                    f"[gosec] Checking file: {self.root / 'scripts/gosecscan/main.go'}\n{message}\n"
                )
                with self.assertRaisesRegex(ValueError, "partial scan"):
                    self.check()

    def test_adapter_is_included_in_nosec_policy(self) -> None:
        path = self.root / "scripts/gosecscan/main.go"
        path.parent.mkdir(parents=True)
        path.write_text("package main\nfunc main() {} // #nosec\n", encoding="utf-8")
        files = security_gate.current_go_files(self.root)
        legacy, total, qualified = security_gate.nosec_inventory(files)
        self.assertEqual((sum(legacy.values()), total, qualified), (1, 1, 0))


if __name__ == "__main__":
    unittest.main()
