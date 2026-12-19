"""Synthetic migration records only. No packages, operator data or host access."""

from __future__ import annotations

import hashlib
import unittest
from copy import deepcopy

if __package__:
    from . import v5_migration_history as history
else:
    import v5_migration_history as history


def _digest(label: str) -> str:
    return hashlib.sha256(("synthetic:" + label).encode("ascii")).hexdigest()


def synthetic_history(*, source_sha256: str, package_sha256: str, baseline_sha256: str,
                      host_sha256: str, now_ms: int) -> dict:
    """Build an independent example for the history and integration tests."""
    rows = []
    result = {
        "schema": "syswarden.migration-history.v1", "platform": "linux/amd64",
        "profile": "DEB-13", "package": "syswarden", "source": "v4.10.4", "target": "v5.00.0",
        "approval_sha256": _digest("approval"), "approved_unix_ms": now_ms - 140000,
        "independent_ssh_proof_sha256": _digest("access"),
        "independent_ssh_verified_unix_ms": now_ms - 130000,
        "backup_sha256": _digest("backup"), "backup_verified_unix_ms": now_ms - 120000,
        "restore_proof_sha256": _digest("proof"), "restore_verified_unix_ms": now_ms - 110000,
        "observations": rows,
    }
    for i, stage in enumerate(("initial", "interrupted", "recovered", "reloaded",
                               "rebooted", "restored", "repeated", "final_restore")):
        earliest = now_ms - 100000 + i * 10000
        boot = (1, 1, 1, 1, 2, 3, 3, 4)[i]
        row = {
            "stage": stage, "earliest_unix_ms": earliest, "observed_unix_ms": earliest + 9000,
            "evidence_sha256": _digest(stage), "host_sha256": host_sha256,
            "baseline_sha256": baseline_sha256, "boot_sha256": _digest(f"boot {boot}"),
            "unrelated_packages_sha256": _digest("other packages"),
            "unrelated_config_sha256": _digest("other config"),
            "independent_ssh": True, "retired_reporting_in_logs": False,
        }
        if stage in ("initial", "restored", "final_restore"):
            row.update(status="verified", release="v4.10.4", deb_sha256=source_sha256,
                       config_sha256=_digest("original config"))
            if stage != "initial":
                row["restored_from_sha256"] = _digest("backup")
        elif stage == "interrupted":
            row.update(status="interrupted", release=None, deb_sha256=None, config_sha256=None,
                       origin_sha256=_digest("initial"), attempted_deb_sha256=package_sha256)
        else:
            row.update(status="verified", release="v5.00.0", deb_sha256=package_sha256,
                       config_sha256=_digest("migrated config"), retired_reporting_active=False)
            if stage == "recovered":
                row["origin_sha256"] = _digest("interrupted")
            if stage == "repeated":
                row["origin_sha256"] = _digest("restored")
        rows.append(row)
    return result


class MigrationHistoryTests(unittest.TestCase):
    def setUp(self):
        self.pins = dict(source_sha256=_digest("v4"), package_sha256=_digest("v5"),
                         baseline_sha256=_digest("hardening"), host_sha256=_digest("host"),
                         now_ms=1800000000000)
        self.doc = synthetic_history(**self.pins)
        self.rows = self.doc["observations"]

    def reject(self, doc, **pins):
        with self.assertRaises(ValueError):
            history.check_history(doc, **(self.pins | pins))

    def reject_field(self, row, key, *values):
        for value in values:
            with self.subTest(stage=row.get("stage"), key=key, value=value):
                original = row.copy()
                try:
                    row[key] = value
                    self.reject(self.doc)
                finally:
                    row.clear()
                    row.update(original)

    def test_exact_windows_and_read_only_comparison(self):
        before = deepcopy(self.doc)
        expected = [
            ("recovered", 1799999920000, 1799999929000),
            ("reloaded", 1799999930000, 1799999939000),
            ("rebooted", 1799999940000, 1799999949000),
            ("repeated", 1799999960000, 1799999969000),
        ]
        self.assertEqual(history.check_history(self.doc, **self.pins), expected)
        self.assertEqual(self.doc, before)
        self.pins["now_ms"] = self.rows[-1]["observed_unix_ms"]
        self.assertEqual(history.check_history(self.doc, **self.pins), expected)

    def test_exact_fields_and_scalar_types(self):
        self.reject(None)
        self.reject([])
        for record in [self.doc, *self.rows]:
            self.reject_field(record, "unexpected", "private", None)
            self.reject_field(record, "release_acceptance", False, True)
            for key, value in list(record.items()):
                with self.subTest(stage=record.get("stage"), missing=key):
                    del record[key]
                    try:
                        self.reject(self.doc)
                    finally:
                        record[key] = value
                if type(value) is bool:
                    self.reject_field(record, key, int(value), not value, None)
                elif type(value) is int:
                    self.reject_field(record, key, True, float(value), str(value))
                elif value is None:
                    self.reject_field(record, key, False, "", _digest("claim"))
                else:
                    self.reject_field(record, key, {}, None, "")

    def test_external_pins_platform_and_versions(self):
        for key in ("source_sha256", "package_sha256", "baseline_sha256", "host_sha256"):
            self.reject(self.doc, **{key: _digest("changed pin")})
            for value in ("0" * 64, "A" * 64, "f" * 63, "x" * 64, [], False):
                pins = self.pins | {key: value}
                self.reject(synthetic_history(**pins), **pins)
        pins = self.pins | {"source_sha256": self.pins["package_sha256"]}
        self.reject(synthetic_history(**pins), **pins)
        for key, value in (("schema", "unknown"), ("platform", "other"), ("profile", "DEB-12"),
                           ("package", "syswarden-base"), ("source", "v4.10.3"), ("target", "v5.00.1")):
            self.reject_field(self.doc, key, value)

    def test_exact_order_and_stage_count(self):
        rows = self.rows
        self.reject_field(self.doc, "observations", tuple(rows), rows[:-1], rows + [rows[-1]],
                          list(reversed(rows)), [rows[0]] * len(rows), [None] + rows[1:])
        for row in rows:
            self.reject_field(row, "stage", "unknown")
        for a, b in zip(rows, rows[1:]):
            self.reject_field(a, "stage", b["stage"])

    def test_prerequisites_and_separate_historical_windows(self):
        for now in (True, 1.0, 0, 253402300800000, self.rows[-1]["observed_unix_ms"] - 1):
            self.reject(self.doc, now_ms=now)
        clock = [(self.doc, key) for key in ("approved_unix_ms", "independent_ssh_verified_unix_ms",
                                             "backup_verified_unix_ms", "restore_verified_unix_ms")]
        clock.extend((row, key) for row in self.rows for key in ("earliest_unix_ms", "observed_unix_ms"))
        previous = 0
        for row, key in clock:
            self.reject_field(row, key, previous, previous - 1, self.pins["now_ms"] + 1)
            previous = row[key]

    def test_retained_records_are_distinct(self):
        for key in ("approval_sha256", "independent_ssh_proof_sha256", "backup_sha256", "restore_proof_sha256"):
            self.reject_field(self.doc, key, "0" * 64, "B" * 64, self.pins["host_sha256"])
        self.reject_field(self.doc, "restore_proof_sha256", self.doc["backup_sha256"])
        for i, row in enumerate(self.rows):
            self.reject_field(row, "evidence_sha256", self.doc["approval_sha256"],
                              self.rows[i - 1]["evidence_sha256"], row["boot_sha256"], "0" * 64)

    def test_host_baseline_and_unrelated_state_survive_every_step(self):
        for row in self.rows:
            for key in ("host_sha256", "baseline_sha256", "unrelated_packages_sha256",
                        "unrelated_config_sha256"):
                self.reject_field(row, key, _digest("unexpected change"))
        for row in self.rows:
            row["unrelated_config_sha256"] = row["unrelated_packages_sha256"]
        self.reject(self.doc)

    def test_new_boot_only_on_reboot_and_cold_restores(self):
        for i in (0, 1, 2, 3, 5, 6):
            self.reject_field(self.rows[i], "boot_sha256", _digest("unexpected boot"))
        for i in (4, 5, 7):
            self.reject_field(self.rows[i], "boot_sha256", self.rows[i - 1]["boot_sha256"],
                              self.rows[0]["boot_sha256"], "0" * 64)
        self.rows[5]["boot_sha256"] = self.rows[6]["boot_sha256"] = self.rows[4]["boot_sha256"]
        self.reject(self.doc)

    def test_interruption_is_never_success_or_a_new_origin(self):
        attempt = self.rows[1]
        self.reject_field(attempt, "status", "verified", "skipped")
        self.reject_field(attempt, "release", "v4.10.4", "v5.00.0")
        self.reject_field(attempt, "attempted_deb_sha256", self.pins["source_sha256"])
        self.reject_field(attempt, "retired_reporting_active", False)
        for i in (1, 2, 6):
            self.reject_field(self.rows[i], "origin_sha256", self.rows[i]["evidence_sha256"],
                              self.rows[i - 1]["deb_sha256"], self.doc["backup_sha256"])

    def test_exact_deb_config_rollback_and_repeat(self):
        for i in (0, 2, 3, 4, 5, 6, 7):
            row = self.rows[i]
            self.reject_field(row, "release", "v4.10.3", "v5.00.1")
            self.reject_field(row, "deb_sha256", _digest("other deb"))
            self.reject_field(row, "config_sha256", _digest("changed configuration"))
            self.reject_field(row, "status", "interrupted", "failed")
        for i in (5, 7):
            self.reject_field(self.rows[i], "restored_from_sha256", self.doc["restore_proof_sha256"],
                              _digest("other backup"))
        for i in (2, 3, 4, 6):
            self.rows[i]["config_sha256"] = self.rows[0]["config_sha256"]
        self.reject(self.doc)


if __name__ == "__main__":
    unittest.main()
