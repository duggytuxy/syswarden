"""Synthetic RPM histories only. No packages, host access or operator records."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import unittest

if __package__:
    from . import v5_rpm_history as history
else:
    import v5_rpm_history as history


PREREQUISITE_LABELS = {
    "ssh.bin": "access", "backup-manifest.bin": "backup", "restore.bin": "proof",
    "approval.bin": "approval", "ordinary.bin": "ordinary", "stopped-scope.bin": "scope",
    "execution.bin": "execution", "pending.bin": "pending", "closure.bin": "closure",
    "repeat-approval.bin": "repeat approval", "repeat-ordinary.bin": "repeat ordinary",
    "repeat-stopped-scope.bin": "repeat scope", "repeat-execution.bin": "repeat execution",
    "repeat-pending.bin": "repeat pending", "repeat-closure.bin": "repeat closure",
}


def _digest(label):
    return hashlib.sha256(("synthetic:" + label).encode("ascii")).hexdigest()


def synthetic_history(*, source_sha256: str, package_sha256: str, baseline_sha256: str,
                      host_sha256: str, now_ms: int) -> dict:
    """Example for the timeline and integration tests. Filenames never come from the input."""
    rows = []
    authority = dict(host_sha256=host_sha256, source_sha256=source_sha256,
                     package_sha256=package_sha256, maintenance_authorized=True, reboot_authorized=True)
    result = {
        "schema": "syswarden.rpm-migration-history.v1", "platform": "linux/amd64", "profile": "RPM-A10",
        "distribution": "almalinux", "distribution_version": "10.2", "installation": "standard",
        "mode": "stopped-target", "package": "syswarden", "source": "v4.10.4", "target": "v5.00.0",
        "authorization": dict(**authority, operation="upgrade_and_recover", approval_sha256=_digest("approval"),
                              approved_unix_ms=now_ms - 160000, expires_unix_ms=now_ms - 50900,
                              ordinary_approved_unix_ms=now_ms - 110800, stopped_approved_unix_ms=now_ms - 110400),
        "repeat_authorization": dict(**authority, operation="repeat", approval_sha256=_digest("repeat approval"),
                                     approved_unix_ms=now_ms - 50800, expires_unix_ms=now_ms - 20000,
                                     ordinary_approved_unix_ms=now_ms - 50600, stopped_approved_unix_ms=now_ms - 50200),
        "approval_sha256": _digest("approval"), "ordinary_sha256": _digest("ordinary"),
        "stopped_scope_sha256": _digest("scope"), "execution_sha256": _digest("execution"),
        "pending_sha256": _digest("pending"), "closure_sha256": _digest("closure"),
        "repeat_approval_sha256": _digest("repeat approval"), "repeat_ordinary_sha256": _digest("repeat ordinary"),
        "repeat_stopped_scope_sha256": _digest("repeat scope"), "repeat_execution_sha256": _digest("repeat execution"),
        "repeat_pending_sha256": _digest("repeat pending"), "repeat_closure_sha256": _digest("repeat closure"),
        "independent_ssh_proof_sha256": _digest("access"), "independent_ssh_verified_unix_ms": now_ms - 150000,
        "backup_sha256": _digest("backup"), "backup_verified_unix_ms": now_ms - 140000,
        "restore_proof_sha256": _digest("proof"), "restore_verified_unix_ms": now_ms - 130000,
        "observations": rows,
    }
    for i, stage in enumerate(("initial", "interrupted", "offline_recovery", "recovered", "reloaded",
                               "rebooted", "restored", "repeat_rescue", "repeated", "final_restore")):
        earliest = now_ms - 120000 + i * 10000
        boot = (1, 2, 2, 3, 3, 4, 5, 6, 7, 8)[i]
        prefix = "repeat " if i >= 7 else ""
        row = dict(stage=stage, earliest_unix_ms=earliest, observed_unix_ms=earliest + 9000,
                   approval_sha256=_digest(prefix + "approval"), evidence_sha256=_digest(stage),
                   host_sha256=host_sha256, baseline_sha256=baseline_sha256, boot_sha256=_digest(f"boot {boot}"),
                   root_filesystem_sha256=_digest("filesystem"), selinux="enforcing", retired_reporting_in_logs=False,
                   unrelated_packages_sha256=_digest("packages"), unrelated_reasons_sha256=_digest("reasons"),
                   unrelated_config_sha256=_digest("unrelated config"))
        if rows:
            row["origin_sha256"] = rows[-1]["evidence_sha256"]
        if stage in ("interrupted", "offline_recovery", "repeat_rescue"):
            row.update(status="interrupted" if stage == "interrupted" else "pending_return",
                       release=None, rpm_sha256=None, config_sha256=None, attempted_rpm_sha256=package_sha256,
                       ordinary_sha256=_digest(prefix + "ordinary"), stopped_scope_sha256=_digest(prefix + "scope"),
                       network_isolated=True, exclusive_disk_custody=True, target_stopped=True,
                       incoming_action="upgrade", outgoing_action="upgraded")
            if stage != "interrupted":
                row["scriptlets_verified"] = True
        else:
            row.update(status="verified", independent_ssh=True, ssh_denial_verified=True, cron_verified=True,
                       unrelated_services_sha256=_digest("services"), unrelated_firewall_sha256=_digest("rules"))
            if stage in ("initial", "restored", "final_restore"):
                row.update(release="v4.10.4", rpm_sha256=source_sha256, config_sha256=_digest("original config"))
                if stage != "initial":
                    row["restored_from_sha256"] = _digest("backup")
            else:
                row.update(release="v5.00.0", rpm_sha256=package_sha256, config_sha256=_digest("migrated config"),
                           retired_reporting_active=False)
        if stage in ("recovered", "repeated", "offline_recovery", "repeat_rescue"):
            row.update(execution_sha256=_digest(prefix + "execution"), pending_sha256=_digest(prefix + "pending"))
            if stage in ("recovered", "repeated"):
                row["closure_sha256"] = _digest(prefix + "closure")
        rows.append(row)
    return result


class RPMHistoryTests(unittest.TestCase):
    def setUp(self):
        self.pins = dict(source_sha256=_digest("v4"), package_sha256=_digest("v5"),
                         baseline_sha256=_digest("baseline"), host_sha256=_digest("host"), now_ms=1800000000000)
        self.doc = synthetic_history(**self.pins)
        self.rows = self.doc["observations"]
        self.first = self.doc["authorization"]
        self.repeat = self.doc["repeat_authorization"]

    def reject(self, doc, **pins):
        with self.assertRaises(ValueError):
            history.check_history(doc, **(self.pins | pins))

    def reject_field(self, row, key, *values):
        for value in values:
            with self.subTest(stage=row.get("stage"), field=key, value=value):
                original = row.copy()
                try:
                    row[key] = value
                    self.reject(self.doc)
                finally:
                    row.clear()
                    row.update(original)

    def test_exact_windows_and_retained_records(self):
        original = deepcopy(self.doc)
        expected = [
            ("recovered", 1799999910000, 1799999919000),
            ("reloaded", 1799999920000, 1799999929000),
            ("rebooted", 1799999930000, 1799999939000),
            ("repeated", 1799999960000, 1799999969000),
        ]
        self.assertEqual(history.check_history(self.doc, **self.pins), expected)
        self.assertEqual(self.doc, original)
        self.assertEqual(history.PREREQUISITES.keys(), PREREQUISITE_LABELS.keys())
        for name, key in history.PREREQUISITES.items():
            self.assertEqual(self.doc[key], _digest(PREREQUISITE_LABELS[name]))
        # The observed instant can equal the review clock. Approval deadlines
        # are exclusive and need not still be open when the review is run.
        self.pins["now_ms"] = self.rows[-1]["observed_unix_ms"]
        self.repeat["expires_unix_ms"] = self.pins["now_ms"] + 1
        self.assertEqual(history.check_history(self.doc, **self.pins), expected)

    def test_exact_records_and_scalar_types(self):
        self.reject(None)
        self.reject([])
        for record in (self.doc, self.first, self.repeat, *self.rows):
            self.reject_field(record, "release_acceptance", False, True)
            self.reject_field(record, "extra", None)
            for key, value in list(record.items()):
                with self.subTest(stage=record.get("stage"), missing=key):
                    del record[key]
                    try:
                        self.reject(self.doc)
                    finally:
                        record[key] = value
                if type(value) is bool:
                    self.reject_field(record, key, not value, int(value), None)
                elif type(value) is int:
                    self.reject_field(record, key, True, float(value), str(value))
                elif value is None:
                    self.reject_field(record, key, False, "", _digest("claim"))
                else:
                    self.reject_field(record, key, {}, None, "")

    def test_only_the_standard_full_rpm_and_exact_archive_pair(self):
        for key, value in (("schema", "syswarden.migration-history.v1"), ("platform", "other"),
                           ("profile", "RPM-A9"), ("distribution", "fedora"), ("distribution_version", "10.1"),
                           ("installation", "legacy"), ("mode", "online"), ("package", "syswarden-base"),
                           ("source", "v4.10.3"), ("target", "v5.00.1")):
            self.reject_field(self.doc, key, value)
        for key in ("source_sha256", "package_sha256", "baseline_sha256", "host_sha256"):
            self.reject(self.doc, **{key: _digest("changed")})
            for value in (False, [], "0" * 64, "A" * 64, "f" * 63, "x" * 64):
                pins = self.pins | {key: value}
                self.reject(synthetic_history(**pins), **pins)
        pins = self.pins | {"source_sha256": self.pins["package_sha256"]}
        self.reject(synthetic_history(**pins), **pins)

    def test_approval_scope_review_order_and_expiry(self):
        for approval, prior, rescue, last in ((self.first, 0, 1, 6), (self.repeat, 6, 7, 9)):
            for key in ("host_sha256", "source_sha256", "package_sha256", "approval_sha256"):
                self.reject_field(approval, key, _digest("wrong authorization"))
            self.reject_field(approval, "operation", "repair")
            self.reject_field(approval, "approved_unix_ms", 0, self.rows[rescue]["earliest_unix_ms"])
            self.reject_field(approval, "ordinary_approved_unix_ms", self.rows[prior]["observed_unix_ms"],
                              approval["stopped_approved_unix_ms"])
            self.reject_field(approval, "stopped_approved_unix_ms", approval["ordinary_approved_unix_ms"],
                              self.rows[rescue]["earliest_unix_ms"])
            self.reject_field(approval, "expires_unix_ms", approval["approved_unix_ms"],
                              self.rows[last]["observed_unix_ms"], 253402300800000)
        self.reject_field(self.doc, "repeat_authorization", self.first)
        self.reject_field(self.repeat, "approved_unix_ms", self.first["expires_unix_ms"] - 1)
        self.reject_field(self.repeat, "ordinary_approved_unix_ms", self.repeat["approved_unix_ms"])
        self.reject_field(self.first, "approved_unix_ms", self.doc["independent_ssh_verified_unix_ms"])

    def test_exact_sequence_and_nonoverlapping_history(self):
        rows = self.rows
        self.reject_field(self.doc, "observations", tuple(rows), rows[:-1], rows + [rows[-1]],
                          list(reversed(rows)), [rows[0]] * len(rows), [None] + rows[1:])
        for now in (True, 1.0, 0, 253402300800000, rows[-1]["observed_unix_ms"] - 1):
            self.reject(self.doc, now_ms=now)
        clock = [(self.doc, key) for key in ("independent_ssh_verified_unix_ms",
                                             "backup_verified_unix_ms", "restore_verified_unix_ms")]
        clock.extend((row, key) for row in rows for key in ("earliest_unix_ms", "observed_unix_ms"))
        previous = self.first["approved_unix_ms"]
        for record, key in clock:
            self.reject_field(record, key, previous, previous - 1, self.pins["now_ms"] + 1)
            previous = record[key]
        for i, row in enumerate(rows):
            self.reject_field(row, "stage", rows[i - 1]["stage"])
            self.reject_field(row, "status", "skipped", "failed")
            if i:
                self.reject_field(row, "origin_sha256", row["evidence_sha256"], rows[i - 2]["evidence_sha256"])

    def test_reject_replayed_approvals_and_receipts(self):
        for key in history.PREREQUISITES.values():
            self.reject_field(self.doc, key, "0" * 64, "B" * 64, self.pins["host_sha256"])
        for i, row in enumerate(self.rows):
            self.reject_field(row, "evidence_sha256", self.rows[i - 1]["evidence_sha256"],
                              row["boot_sha256"], self.doc["approval_sha256"])
            for key in ("approval_sha256", "ordinary_sha256", "stopped_scope_sha256", "execution_sha256",
                        "pending_sha256", "closure_sha256"):
                if key in row:
                    self.reject_field(row, key, self.doc[("" if i >= 7 else "repeat_") + key])
        # Update every reference to the same ordinary review, including the
        # repeat. Internal consistency must not hide reuse across operations.
        self.doc["repeat_ordinary_sha256"] = self.rows[7]["ordinary_sha256"] = self.doc["ordinary_sha256"]
        self.reject(self.doc)

    def test_interruption_and_rescue_never_establish_a_live_upgrade(self):
        for i in (1, 2, 7):
            row = self.rows[i]
            self.reject_field(row, "status", "verified", "pending_return" if i == 1 else "interrupted")
            self.reject_field(row, "release", "v4.10.4", "v5.00.0")
            self.reject_field(row, "attempted_rpm_sha256", self.pins["source_sha256"])
            self.reject_field(row, "incoming_action", "reinstall", "install")
            self.reject_field(row, "outgoing_action", "reinstalled", "erased")
            self.reject_field(row, "independent_ssh", True)
            self.reject_field(row, "retired_reporting_active", False)
            self.reject_field(row, "closure_sha256", self.doc["closure_sha256"])
        for key in ("execution_sha256", "pending_sha256"):
            self.reject_field(self.rows[1], key, self.doc[key])

    def test_preserved_state_and_both_cold_restores(self):
        for i, row in enumerate(self.rows):
            self.reject_field(row, "selinux", "permissive", "disabled")
            for key in ("host_sha256", "baseline_sha256", "root_filesystem_sha256", "unrelated_packages_sha256",
                        "unrelated_reasons_sha256", "unrelated_config_sha256", "unrelated_services_sha256",
                        "unrelated_firewall_sha256"):
                if key in row:
                    self.reject_field(row, key, _digest("drift"))
            if i not in (1, 2, 7):
                self.reject_field(row, "release", "v4.10.3", "v5.00.1")
                self.reject_field(row, "rpm_sha256", _digest("other package"))
                self.reject_field(row, "config_sha256", _digest("changed configuration"))
            if i in (6, 9):
                self.reject_field(row, "restored_from_sha256", self.doc["restore_proof_sha256"])
        for i in (3, 4, 5, 8):
            self.rows[i]["config_sha256"] = self.rows[0]["config_sha256"]
        self.reject(self.doc)

    def test_distinct_ordinary_rescue_return_reboot_and_restore_boots(self):
        for i, row in enumerate(self.rows):
            self.reject_field(row, "boot_sha256", _digest("filesystem"), "0" * 64)
            if i in (1, 2, 3, 4):
                self.reject_field(row, "boot_sha256", _digest("unexpected restart"))
            else:
                self.reject_field(row, "boot_sha256", self.rows[i - 1]["boot_sha256"])
        self.rows[3]["boot_sha256"] = self.rows[4]["boot_sha256"] = self.rows[0]["boot_sha256"]
        self.reject(self.doc)


if __name__ == "__main__":
    unittest.main()
