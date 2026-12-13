"""Inventory the former reporter in tracked sources and unpacked package payloads.

This lexical check complements runtime and package provenance tests. It does
not execute the supplied product. Diagnostics never print matched content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CLI = "src/core/syswarden-cli/config/"
CORE = "src/core/syswarden-core/config/"
# The legacy names here are negative controls and migration vocabulary.
RETIRED = re.compile(rb"abuseipdb|enable[._-]?abuse|abuse[._-]?api[._-]?key", re.I)
FORBIDDEN = re.compile(
    rb"abuseipdb[.]com|reportabuse|setupabuse|abuseipdbconfig|"
    rb"abuseipdbselection|abusehttpclient|abusereport(?:ing|url|request|limiter)|"
    rb"deliverabusereport|/api/v2/report\b", re.I,
)
HISTORICAL = {
    CLI + "historical_defaults_v4028.json",
    CLI + "historical_defaults_v4104.json",
    CLI + "testdata/v4.02.8/40-integrations.toml",
    CLI + "testdata/v4.02.8/legacy-ha-default.conf",
    *(f"scripts/ci/release_ivv_v410{patch}_impact.json" for patch in range(1, 5)),
}
MIGRATION = {
    CLI + "reporting_retirement.go",
    CORE + "retired_reporting.go",
}
CHECKS = {
    CLI + "reporting_retirement_test.go",
    CLI + "compat_normalization_test.go",
    CORE + "retired_reporting_test.go",
    "scripts/ci/native_fresh_configuration_probe.py",
    "scripts/ci/native_fresh_configuration_probe_test.py",
    "scripts/ci/retired_reporting_inventory.py",
    "scripts/ci/retired_reporting_inventory_test.py",
}
GUIDANCE = {"docs/v5/CONFIGURATION_LIFECYCLE.md", "docs/v5/REPORTING_RETIREMENT.md"}
BINARIES = ("syswarden-cli", "syswarden-core", "syswarden-tui")


def inventory_entry(name: str, data: bytes, *, payload: bool = False) -> dict | None:
    """Classify only known files. Never allow a reporting endpoint in a binary."""
    path = name.encode()
    if (RETIRED.search(path) or FORBIDDEN.search(path)
            or re.search(rb"/telemetry/abuse(?:[._]|$)", path, re.I)):
        raise ValueError("retired product path")
    lower = data.lower()
    if b"abuse" not in lower and b"/api/v2/report" not in lower:
        return None
    if FORBIDDEN.search(data) and (payload or name not in CHECKS):
        raise ValueError("retired reporter or destination found")
    markers = RETIRED.findall(data)
    if not markers:
        return None
    if payload:
        if name not in ("opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-core"):
            raise ValueError("retired setting outside the migration binaries")
        role = "migration binary"
    elif name in HISTORICAL:
        role = "historical record"
    elif name in MIGRATION:
        role = "migration"
    elif name in CHECKS:
        role = "verification"
    elif name in GUIDANCE:
        role = "retirement guidance"
    else:
        raise ValueError("retired integration outside the reviewed inventory")
    return {"path": name, "purpose": role, "matches": len(markers),
            "sha256": hashlib.sha256(data).hexdigest()}


def source_inventory() -> list[dict]:
    raw = subprocess.check_output(["git", "-c", "core.fsmonitor=false", "ls-files", "-z"], cwd=ROOT)
    files = raw.decode("utf-8").split("\0")
    if not raw or files.pop() or len(set(files)) != len(files):
        raise ValueError("invalid tracked file inventory")
    result = []
    for name in files:
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(ROOT):
            raise ValueError("unexpected source entry")
        entry = inventory_entry(name, path.read_bytes())
        if entry:
            result.append(entry)
    return result


def binary_inventory(directory: Path) -> list[dict]:
    result = []
    for name in BINARIES:
        file = directory / name
        if file.is_symlink() or not file.is_file():
            raise ValueError("missing or invalid package binary")
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF\x02\x01") or data[18:20] != b"\x3e\x00":
            raise ValueError("expected Linux AMD64 payload")
        entry = inventory_entry("opt/syswarden/bin/" + name, data, payload=True)
        result.append({"binary": name, "sha256": hashlib.sha256(data).hexdigest(),
                       "migration_matches": entry["matches"] if entry else 0})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, help="also inspect the three unpacked runtime binaries")
    args = parser.parse_args()
    try:
        report = {"source": source_inventory()}
        if args.bin_dir:
            report["binaries"] = binary_inventory(args.bin_dir)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Reporting inventory failed ({type(exc).__name__}).", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
