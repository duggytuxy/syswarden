"""Synthetic index fixtures. These tests contain no release evidence."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_alert_evidence as evidence
else:
    import v5_alert_evidence as evidence


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def encode(index):
    return json.dumps(index).encode("utf-8")


class AlertEvidenceTests(unittest.TestCase):
    pins = ("a" * 40, "b" * 64, "DEB-13", "syswarden-base")

    def setUp(self):
        self.index = evidence.template(*self.pins)

    def review(self, doc):
        data = encode(doc)
        return evidence.review(data, digest(data), *self.pins)

    def test_inventory_and_native_cells(self):
        for cell in evidence.acceptance.check_contract():
            doc = evidence.template(*self.pins[:2], cell["profile"], cell["package"])
            self.assertEqual(doc["cell"], cell)
        result = self.review(self.index)
        self.assertEqual(result["rules"], 78)
        self.assertEqual(result["results"], {"missing": 1021, "failed": 0, "passed": 0, "skipped": 0})
        self.assertEqual(result["outstanding"], 1021)
        self.assertEqual(result["ivv"], "not_assessed")

    def test_pins_are_independent(self):
        data = encode(self.index)
        pins = [digest(data), *self.pins]
        for i, changed in enumerate(["c" * 64, "d" * 40, "e" * 64, "unknown", "syswarden"]):
            args = pins.copy()
            args[i] = changed
            with self.assertRaises(ValueError):
                evidence.review(data, *args)
        for i, changed in enumerate(["A" * 40, "0" * 64, "", "other"]):
            args = list(self.pins)
            args[i] = changed
            with self.assertRaises(ValueError):
                evidence.template(*args)

    def test_reject_structural_drift(self):
        changes = (
            lambda d: d.update(ivv="accepted"),
            lambda d: d.update(catalog_sha256="c" * 64),
            lambda d: d["cell"].update(platform="unknown"),
            lambda d: d["components"].pop(),
            lambda d: d["components"].reverse(),
            lambda d: d["rules"].pop(),
            lambda d: d["rules"].reverse(),
            lambda d: d["rules"].__setitem__(1, d["rules"][0]),
            lambda d: d["rules"][0].update(action="other"),
            lambda d: d["rules"][-1]["checks"].pop(),
            lambda d: d["rules"][0]["checks"][0].update(raw="private"),
        )
        for change in changes:
            doc = json.loads(encode(self.index))
            change(doc)
            with self.assertRaises(ValueError):
                self.review(doc)

    def test_malformed_bytes_and_duplicates(self):
        raw = encode(self.index)
        for data in (b"", b"\xff", b"[]", raw[:-1], raw + b"{}",
                     b'{"rules":[],' + raw[1:], b" " * evidence.MAX_BYTES + raw,
                     raw.replace(b'"result":', b'"result":"passed","result":', 1)):
            with self.assertRaises(ValueError):
                evidence.review(data, digest(data), *self.pins)

    def test_unique_check_specific_records(self):
        row, other = self.index["components"][:2]
        for result, ref in [("passed", None), ("skipped", None), ("missing", "a" * 64),
                            ("failed", "0" * 64), ("waived", "a" * 64), (True, None)]:
            row.update(result=result, evidence_sha256=ref)
            with self.assertRaises(ValueError):
                self.review(self.index)
        for check in (row, other):
            check.update(result="passed", evidence_sha256=digest(b"shared"))
        with self.assertRaises(ValueError):
            self.review(self.index)

    def test_all_references_cannot_grant_acceptance(self):
        checks = self.index["components"] + [c for r in self.index["rules"] for c in r["checks"]]
        for i, check in enumerate(checks):
            check.update(result="passed", evidence_sha256=digest(str(i).encode("ascii")))
        summary = self.review(self.index)
        self.assertEqual(summary["outstanding"], 0)
        self.assertEqual(summary["ivv"], "not_assessed")
        checks[-1]["result"] = "skipped"
        checks[-2]["result"] = "failed"
        self.assertEqual(self.review(self.index)["outstanding"], 2)

    def test_command_exit_and_disclosure(self):
        for blob, expected in [(encode(self.index), 1), (b'{"private-value":true}', 2)]:
            argv = ["review", "--source", self.pins[0], "--artifact-sha256", self.pins[1],
                    "--profile", self.pins[2], "--package", self.pins[3], "--index-sha256", digest(blob)]
            output = io.StringIO()
            with (patch.object(sys, "argv", argv), patch.object(sys, "stdout", output),
                  patch.object(sys, "stderr", output),
                  patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(blob)))):
                self.assertEqual(evidence.main(), expected)
            self.assertNotIn("private-value", output.getvalue())
            self.assertNotIn(self.pins[1], output.getvalue())


if __name__ == "__main__":
    unittest.main()
