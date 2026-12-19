"""Synthetic historical samples for the offline migration comparison."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

if __package__:
    from .v5_migration_filter import check_filters
else:
    from v5_migration_filter import check_filters


def _wire(captured, **changes):
    fields = {
        "schema": "syswarden.enforcement.v2", "scope": "nft-input-ingress-forward",
        "captured_unix_ms": captured, "generation": 42,
        "input": "matched", "ingress": "matched", "forward": "matched",
    }
    return json.dumps({**fields, **changes}, separators=(",", ":"))


def filter_fixture(stages: list[tuple[str, int, int]]) -> list:
    """Build fresh synthetic rows with a separate reference for each check."""
    rows = []
    for stage, earliest, observed in stages:
        row = {"stage": stage, "receipt": _wire((earliest + observed) // 2)}
        for family in ("ipv4", "ipv6"):
            row[family] = {}
            for check in ("blocked", "allowed", "administrator"):
                record = f"synthetic filter {stage} {family} {check}".encode("ascii")
                row[family][check] = {"result": "passed", "evidence_sha256": hashlib.sha256(record).hexdigest()}
        rows.append(row)
    return rows


class MigrationFilterTests(unittest.TestCase):
    stages = [
        ("recovered", 1_800_000_000_000, 1_800_000_001_000),
        ("reloaded", 1_800_000_100_000, 1_800_000_101_000),
        ("rebooted", 1_800_000_200_000, 1_800_000_201_000),
        ("repeated", 1_800_000_300_000, 1_800_000_301_000),
    ]

    def reject(self, rows, stages=None):
        with self.assertRaisesRegex(ValueError, "^invalid historical firewall sample$"):
            check_filters(rows, self.stages if stages is None else stages)

    def test_shared_go_forward_vectors(self):
        path = Path(__file__).resolve().parents[2] / "testdata/contracts/v5-enforcement-forward.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(vectors), 10)
        for i, vector in enumerate(vectors):
            with self.subTest(case=i):
                stages = [("recovered", vector["earliest_unix_ms"], vector["now_unix_ms"]), *self.stages[1:]]
                rows = filter_fixture(stages)
                rows[0]["receipt"] = vector["wire"]
                if vector["status"] == vector["forward"] == "matched":
                    self.assertIsNone(check_filters(rows, stages))
                else:
                    self.reject(rows, stages)

    def test_boundaries_and_same_generation_across_reads(self):
        stages = [("recovered", 1, 30_000), *self.stages[1:3], ("repeated", 253402300799999, 253402300799999)]
        rows = filter_fixture(stages)
        self.assertIsNone(check_filters(rows, stages))
        rows[0]["receipt"] = _wire(1, generation=4294967295)
        self.assertIsNone(check_filters(rows, stages))
        rows[0]["receipt"] = _wire(30_000, generation=1)
        self.assertIsNone(check_filters(rows, stages))
        self.reject(rows, [("recovered", True, 30_000), *stages[1:]])
        self.reject(rows, [("recovered", 1, 30_000.0), *stages[1:]])
        self.reject(rows, [("recovered", 1, 30_001), *stages[1:]])

    def test_receipt_requires_original_bytes(self):
        rows = filter_fixture(self.stages)
        wire = rows[0]["receipt"]
        for bad in (
            None, json.loads(wire), wire.encode("ascii"), "", " " * 513, wire + "\n", wire + wire,
            "SYSWARDEN_FORWARD_TOPOLOGY " + wire, wire.replace(",", ", ", 1),
            wire.replace("matched", r"m\u0061tched"), wire.replace("matched", "\ud800"),
            wire.replace('"input"', '"Input"'), wire.replace('"input"', '"input":"matched","input"'),
            wire.replace('"input":"matched",', ""), wire.replace(',"forward":"matched"', ""),
            wire.replace('"ingress":"matched","forward"', '"forward":"matched","ingress"'),
            wire.replace("42", "042"), wire.replace("42", "\uff14\uff12"), wire.replace("42", "42e0"),
        ):
            rows[0]["receipt"] = bad
            self.reject(rows)

    def test_only_matched_v2_with_uint32_generation(self):
        rows = filter_fixture(self.stages)
        _, earliest, observed = self.stages[0]
        for field, values in {
            "schema": ["syswarden.enforcement.v1", "unknown"], "scope": ["nft-input-ingress", "other"],
            "generation": [None, "42", 42.0, True, 0, -1, 4294967296],
            "captured_unix_ms": [0, "1", True, float(earliest), earliest - 1, observed + 1],
            "input": ["missing", "unknown"], "ingress": ["mismatch", "unknown"],
            "forward": ["mismatch", "unknown"], "live_protection": [True],
        }.items():
            for value in values:
                rows[0]["receipt"] = _wire(earliest, **{field: value})
                self.reject(rows)

    def test_independent_ordered_windows(self):
        rows = filter_fixture(self.stages)
        for bad in (None, tuple(rows), rows[:-1], [*rows, rows[0]], rows[::-1], [None, *rows[1:]]):
            self.reject(bad)
        for stages in (tuple(self.stages), self.stages[:-1], self.stages[::-1], [*self.stages, self.stages[0]]):
            self.reject(rows, stages)
        for window in ((), list(self.stages[0]), ("other", 1, 2),
                       ("recovered", 0, 1), ("recovered", 2, 1)):
            self.reject(rows, [window, *self.stages[1:]])
        for start, end in [(253402300800000, 253402300800000), (self.stages[2][2], self.stages[2][2] + 1)]:
            stages = [*self.stages[:3], ("repeated", start, end)]
            self.reject(filter_fixture(stages), stages)
        rows[1]["receipt"] = rows[0]["receipt"]
        self.reject(rows)
        rows[0]["receipt"], rows[1]["receipt"] = _wire(self.stages[1][1]), _wire(self.stages[0][1])
        self.reject(rows)

    def test_both_families_require_each_independent_pass(self):
        for i in range(len(self.stages)):
            for family in ("ipv4", "ipv6"):
                rows = filter_fixture(self.stages)
                del rows[i][family]
                self.reject(rows)
                for name in ("blocked", "allowed", "administrator"):
                    rows = filter_fixture(self.stages)
                    check = rows[i][family][name]
                    for result in ("failed", "skipped", "missing", True, None):
                        check["result"] = result
                        self.reject(rows)
                    del rows[i][family][name]
                    self.reject(rows)

    def test_reject_ambiguous_evidence(self):
        rows = filter_fixture(self.stages)
        check = rows[1]["ipv6"]["blocked"]
        for digest in (
            None, [], 1, "0" * 64, "a" * 63, "a" * 65, "A" * 64, "x" * 64,
            rows[1]["ipv6"]["allowed"]["evidence_sha256"], rows[0]["ipv4"]["administrator"]["evidence_sha256"],
            hashlib.sha256(rows[3]["receipt"].encode("ascii")).hexdigest(),
        ):
            check["evidence_sha256"] = digest
            self.reject(rows)
        rows = filter_fixture(self.stages)
        for obj in (rows[0], rows[0]["ipv6"], rows[0]["ipv6"]["administrator"]):
            obj["live_protection"] = True
            self.reject(rows)
            del obj["live_protection"]


if __name__ == "__main__":
    unittest.main()
