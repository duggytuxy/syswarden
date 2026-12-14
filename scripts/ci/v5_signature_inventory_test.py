"""Offline regression checks for the WP15 inventory and its evidence boundary."""

from __future__ import annotations

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import sys
import unittest
from unittest.mock import patch

try:
    from scripts.ci import v5_signature_inventory as inventory
except ModuleNotFoundError:
    import v5_signature_inventory as inventory


def synthetic_metadata():
    categories = sorted(inventory.CATEGORIES)
    return {
        "catalog_version": "sw-signatures-v1",
        "risk_model_version": "sw-risk-v1",
        "risk_categories": {name: [f"case-{i}"] for i, name in enumerate(categories)},
        "metric_excluded_rules": ["case-0"],
        "rules": [{"id": f"case-{i}", "type": "aho-corasick", "service": "example"}
                  for i in range(len(categories))],
    }


class SignatureInventoryTests(unittest.TestCase):
    def test_bundled_catalog_matches_reviewed_inventory(self):
        report = inventory.check()
        self.assertEqual(report["catalog_sha256"], inventory.CATALOG_SHA256)
        self.assertEqual(report["ivv"], "not_assessed")
        rules = report["rules"]
        self.assertEqual(len(rules), 78)
        self.assertEqual(len({r["id"] for r in rules}), 78)
        self.assertEqual(Counter(r["action"] for r in rules), {"ban": 37, "track": 32, "detect": 9})
        self.assertEqual([r["id"] for r in rules if r["metric_excluded"]], ["ha-cluster"])
        self.assertEqual(sum(r["default_action"] for r in rules), 37)
        self.assertEqual(sum(r["threshold"] is not None for r in rules), 4)
        for row in rules:
            with self.subTest(rule=row["id"]):
                self.assertEqual(row["evidence"], "unlinked")
                checks = set(row["gaps"])
                self.assertTrue({"positive_fixture", "benign_control", "detection"} <= checks)
                if row["action"] == "track":
                    tracking = {"below_threshold", "threshold_crossing", "window_boundary"}
                    self.assertTrue(tracking <= checks)
                if row["action"] == "detect":
                    self.assertIn("non_blocking", checks)
                    self.assertNotIn("native_enforcement", checks)
                else:
                    native = {"native_enforcement", "kernel_verification", "expiry", "removal"}
                    self.assertTrue(native <= checks)

    def test_exact_catalog_bytes_required_before_reading_inventory(self):
        raw = inventory.read_input(inventory.CATALOG)
        for changed in (raw + b"\n", json.dumps(synthetic_metadata()).encode()):
            with patch.object(inventory, "read_input", side_effect=[changed]):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    inventory.check()

    def test_missing_extra_duplicate_reordered_and_changed_rows_fail(self):
        raw = inventory.read_input(inventory.CATALOG)
        baseline = inventory.read_input(inventory.BASELINE)
        rows = json.loads(baseline)
        changes = (
            rows[1:], rows + [dict(rows[0], id="extra")], [rows[1], *rows[1:]], rows[::-1],
            [{k: v for k, v in rows[0].items() if k != "evidence"}, *rows[1:]],
            [dict(rows[0], metric_excluded=True), *rows[1:]],
            [dict(rows[0], default_action=0), *rows[1:]],
            [dict(rows[0], evidence="verified"), *rows[1:]],
            [dict(rows[0], ivv="accepted"), *rows[1:]],
        )
        for changed in changes:
            inputs = [raw, inventory.baseline_bytes(changed)]
            with patch.object(inventory, "read_input", side_effect=inputs):
                with self.assertRaisesRegex(ValueError, "reviewed inventory"):
                    inventory.check()
        duplicate = baseline.replace(b'{"id":', b'{"id": "ignored", "id":', 1)
        with patch.object(inventory, "read_input", side_effect=[raw, duplicate]):
            with self.assertRaisesRegex(ValueError, "reviewed inventory"):
                inventory.check()

    def test_rule_category_and_exclusion_consistency(self):
        for change in (
            lambda c: c["rules"].append(c["rules"][0]),
            lambda c: c["rules"].pop(),
            lambda c: c["risk_categories"]["abuse"].append("case-1"),
            lambda c: c["risk_categories"]["abuse"].clear(),
            lambda c: c["metric_excluded_rules"].append("case-0"),
            lambda c: c["metric_excluded_rules"].append("missing"),
        ):
            catalog = synthetic_metadata()
            change(catalog)
            with self.assertRaises(ValueError):
                inventory.metadata(catalog)
        with self.assertRaises(ValueError):
            json.loads('{"row": {"id": "one", "id": "two"}}',
                       object_pairs_hook=inventory.unique_object)

    def test_defaults_and_invalid_rule_metadata(self):
        catalog = synthetic_metadata()
        row = inventory.metadata(catalog)[0]
        defaults = row["action"], row["default_action"], row["match_scope"]
        self.assertEqual(defaults, ("ban", True, "record"))
        for changes in ({"action": "unknown"}, {"threshold": 3}, {"unexpected": True},
                        {"action": "track", "threshold": True},
                        {"action": "track", "window": -1}, {"trusted_host_capture": 1},
                        {"match_scope": "request-target", "trusted_host_capture": True}):
            catalog = synthetic_metadata()
            catalog["rules"][0].update(changes)
            with self.assertRaises(ValueError):
                inventory.metadata(catalog)

    def test_report_contains_only_checked_metadata(self):
        out = io.StringIO()
        with patch.object(sys, "argv", ["inventory", "--report"]), redirect_stdout(out):
            self.assertEqual(inventory.main(), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report, inventory.check())
        self.assertFalse(any({"pattern", "patterns"} & row.keys() for row in report["rules"]))

    def test_oversized_input_fails_without_emitting_a_report(self):
        out = io.StringIO()
        args = ["inventory", "--report"]
        with patch.object(sys, "argv", args), patch.object(inventory, "MAX_BYTES", 1):
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                self.assertEqual(inventory.main(), 1)
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
