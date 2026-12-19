"""Compare the declared history of a private Debian 13 migration rehearsal.

The caller supplies independently reviewed pins and a trusted clock. Evidence
digests identify retained records, but this reader cannot authenticate them,
inspect the host or establish native migration or release acceptance.
"""

from __future__ import annotations

import re


SCHEMA = "syswarden.migration-history.v1"
SOURCE = "v4.10.4"
TARGET = "v5.00.0"
STAGES = ("initial", "interrupted", "recovered", "reloaded",
          "rebooted", "restored", "repeated", "final_restore")
V5_STAGES = ("recovered", "reloaded", "rebooted", "repeated")
V4_STAGES = ("initial", "restored", "final_restore")
# This scenario uses cold restores. A reload or a retry stays on the same boot.
BOOTS = (("initial", "interrupted", "recovered", "reloaded"),
         ("rebooted",), ("restored", "repeated"), ("final_restore",))
PREREQUISITES = (
    ("approval_sha256", "approved_unix_ms"),
    ("independent_ssh_proof_sha256", "independent_ssh_verified_unix_ms"),
    ("backup_sha256", "backup_verified_unix_ms"),
    ("restore_proof_sha256", "restore_verified_unix_ms"),
)


def _record(row: object, fixed: dict, *remaining: str) -> None:
    if type(row) is not dict or row.keys() != set(fixed).union(remaining):
        raise ValueError("unexpected migration record fields")
    for key, value in fixed.items():
        if type(row[key]) is not type(value) or row[key] != value:
            raise ValueError("inconsistent migration record")


def _distinct(value: object, used: set[str]) -> None:
    if (type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value)
            or value == "0" * 64 or value in used):
        raise ValueError("invalid or reused migration digest")
    used.add(value)


def _same(rows: dict, stages: tuple[str, ...], key: str, used: set[str]) -> None:
    """Assign one distinct identity to a group of observations."""
    expected = rows[stages[0]][key]
    _distinct(expected, used)
    for stage in stages[1:]:
        value = rows[stage][key]
        if type(value) is not str or value != expected:
            raise ValueError("migration identity changed")


def _time(value: object, previous: int, now_ms: int) -> int:
    if type(value) is not int or not previous < value <= now_ms:
        raise ValueError("invalid migration chronology")
    return value


def check_history(history: dict, *, source_sha256: str, package_sha256: str,
                  baseline_sha256: str, host_sha256: str, now_ms: int) -> list[tuple[str, int, int]]:
    """Return only the four inclusive v5 firewall windows after all checks pass."""
    if type(now_ms) is not int or not 0 < now_ms <= 253402300799999:
        raise ValueError("invalid migration clock")
    used = set()
    for pin in (source_sha256, package_sha256, baseline_sha256, host_sha256):
        _distinct(pin, used)
    _record(history, {
        "schema": SCHEMA, "platform": "linux/amd64", "profile": "DEB-13",
        "package": "syswarden", "source": SOURCE, "target": TARGET,
    }, "observations", *(key for pair in PREREQUISITES for key in pair))
    previous = 0
    for digest, timestamp in PREREQUISITES:
        _distinct(history[digest], used)
        previous = _time(history[timestamp], previous, now_ms)

    observations = history["observations"]
    if type(observations) is not list or len(observations) != len(STAGES):
        raise ValueError("incomplete migration history")
    rows = {}
    windows = []
    for stage, row in zip(STAGES, observations, strict=True):
        expected = {
            "stage": stage, "host_sha256": host_sha256, "baseline_sha256": baseline_sha256,
            "independent_ssh": True, "retired_reporting_in_logs": False,
        }
        if stage == "interrupted":
            # Never infer the installed version or configuration from an attempt.
            expected.update(status="interrupted", release=None, deb_sha256=None,
                            origin_sha256=rows["initial"]["evidence_sha256"],
                            attempted_deb_sha256=package_sha256)
        elif stage in V5_STAGES:
            expected.update(status="verified", release=TARGET, deb_sha256=package_sha256,
                            retired_reporting_active=False)
            if stage in ("recovered", "repeated"):
                origin = "interrupted" if stage == "recovered" else "restored"
                expected["origin_sha256"] = rows[origin]["evidence_sha256"]
        else:
            expected.update(status="verified", release=SOURCE, deb_sha256=source_sha256)
            if stage != "initial":
                expected["restored_from_sha256"] = history["backup_sha256"]
        _record(row, expected, "earliest_unix_ms", "observed_unix_ms", "evidence_sha256",
                "boot_sha256", "config_sha256", "unrelated_packages_sha256", "unrelated_config_sha256")
        _distinct(row["evidence_sha256"], used)
        earliest = _time(row["earliest_unix_ms"], previous, now_ms)
        previous = _time(row["observed_unix_ms"], earliest, now_ms)
        if stage in V5_STAGES:
            windows.append((stage, earliest, previous))
        rows[stage] = row

    for group in BOOTS:
        _same(rows, group, "boot_sha256", used)
    for key in ("unrelated_packages_sha256", "unrelated_config_sha256"):
        _same(rows, STAGES, key, used)
    if rows["interrupted"]["config_sha256"] is not None:
        raise ValueError("interrupted configuration claimed")
    _same(rows, V4_STAGES, "config_sha256", used)
    _same(rows, V5_STAGES, "config_sha256", used)
    return windows
