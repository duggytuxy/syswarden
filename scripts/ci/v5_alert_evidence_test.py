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

    def bind(self, slot, payload, result="passed", rule=None):
        slot["result"] = result
        slot["evidence_sha256"] = evidence.record_digest(self.index, rule, slot, payload)
        return len(payload).to_bytes(4, "big") + payload

    def verify(self, frames, doc=None, pins=None):
        data = encode(self.index if doc is None else doc)
        return evidence.review(data, digest(data), *(pins or self.pins), records=io.BytesIO(frames))

    def test_record_bytes_bind_candidate_cell_role_and_result(self):
        row = self.index["components"][0]
        frame = self.bind(row, b"reviewed sample\n")
        self.assertEqual(row["evidence_sha256"],
                         "b8c675d874ca069beea9df68b50d2770c5fdca0bdeaef3fc5b1a06c9b38ebca3")
        self.assertEqual(self.verify(frame)["records_matched"], 1)
        for replacement in [b"", frame[:3], frame[:-1], frame[:-1] + b" ", frame + b"x",
                            bytes(4), (evidence.MAX_RECORD_BYTES + 1).to_bytes(4, "big")]:
            with self.assertRaises(ValueError):
                self.verify(replacement)
        for i, value in ((0, "c" * 40), (1, "d" * 64), (3, "syswarden")):
            pins = list(self.pins)
            pins[i] = value
            other = evidence.template(*pins)
            other["components"][0] = row
            with self.assertRaises(ValueError):
                self.verify(frame, other, pins)
        row["result"] = "skipped"
        with self.assertRaises(ValueError):
            self.verify(frame)
        self.index["components"][1].update(result="passed", evidence_sha256=row["evidence_sha256"])
        row.update(result="missing", evidence_sha256=None)
        with self.assertRaises(ValueError):
            self.verify(frame)

    def test_removal_paths_require_distinct_retained_observations(self):
        uninstall, remove, purge = self.index["components"][-3:]
        first = self.bind(uninstall, b"operator removal")
        second = self.bind(remove, b"native removal", "failed")
        third = self.bind(purge, b"native removal")
        with self.assertRaises(ValueError):
            self.verify(first + second + third)
        third = self.bind(purge, b"native purge", "skipped")
        with self.assertRaises(ValueError):
            self.verify(second + first + third)
        with patch.object(evidence, "MAX_TOTAL_BYTES", len(first + second + third) - 13):
            with self.assertRaises(ValueError):
                self.verify(first + second + third)
        summary = self.verify(first + second + third)
        results = summary["coverage"]["components"]
        self.assertEqual([results[name] for name in ("uninstall", "remove", "purge")],
                         ["passed", "failed", "skipped"])
        self.assertEqual(results["installed_upgrade"], "missing")
        self.assertEqual(summary["outstanding"], 1020)

    def test_coverage_counts_whole_rules_across_the_reviewed_inventory(self):
        frames = bytearray()
        for row in self.index["components"]:
            frames.extend(self.bind(row, row["check"].encode()))
        for rule in self.index["rules"]:
            for slot in rule["checks"]:
                data = encode([rule["id"], slot["check"]])
                frames.extend(self.bind(slot, data, rule=rule))
        result = self.verify(frames)
        self.assertEqual(result["records_matched"], 1021)
        self.assertEqual(result["outstanding"], 0)
        self.assertEqual(result["ivv"], "not_assessed")
        actions = result["coverage"]["by_action"]
        self.assertEqual({k: v["rules"] for k, v in actions.items()}, {"ban": 37, "detect": 9, "track": 32})
        for dimension in ("by_action", "by_category"):
            self.assertEqual(sum(r["all_reported_passed"] for r in result["coverage"][dimension].values()), 78)
        last = self.index["rules"][-1]
        slot = last["checks"][-1]
        witness = encode([last["id"], slot["check"]])
        slot["result"] = "failed"
        with self.assertRaises(ValueError):
            self.verify(frames)
        slot["evidence_sha256"] = evidence.record_digest(self.index, last, slot, witness)
        partial = self.verify(frames)
        self.assertEqual(partial["outstanding"], 1)
        for dimension in ("by_action", "by_category"):
            self.assertEqual(sum(r["all_reported_passed"] for r in partial["coverage"][dimension].values()), 77)

    def test_record_stream_rejects_bad_boundaries_without_disclosure(self):
        frame = self.bind(self.index["components"][0], b"private sample data")
        data = encode(self.index)
        argv = ["review", "--source", self.pins[0], "--artifact-sha256", self.pins[1],
                "--profile", self.pins[2], "--package", self.pins[3], "--index-sha256", digest(data)]
        option = ["--records-after", str(len(data))]
        for args, content, status in (
            (option, data + frame, 1),
            (option, data + frame[:-1], 2),
            (option, data + frame + frame, 2),
            (option + option, data + frame, 2),
            (["--records-after", "private sample data"], data, 2),
            (["--records-after", str(evidence.MAX_BYTES + 1)], data, 2),
            (["--records-after", str(len(data) - 1)], data + frame, 2),
        ):
            output = io.StringIO()
            with (patch.object(sys, "argv", argv + args), patch.object(sys, "stdout", output),
                  patch.object(sys, "stderr", output),
                  patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(content)))):
                try:
                    code = evidence.main()
                except SystemExit as exc:
                    code = exc.code
            self.assertEqual(code, status)
            self.assertNotIn("private sample data", output.getvalue())
            self.assertNotIn(self.pins[1], output.getvalue())
            if status == 2:
                self.assertNotIn("coverage", output.getvalue())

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
