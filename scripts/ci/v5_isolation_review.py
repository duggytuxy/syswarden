"""Review private WP19 inventory and observation bytes without granting IVV."""

from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
import subprocess
import sys
from typing import BinaryIO

if __package__:
    from . import authority_executable_controls as executable
    from . import unprivileged_controls as cross
    from . import v5_acceptance as acceptance
    from . import v5_migration_build as build
    from . import v5_package_records as packages
else:
    import authority_executable_controls as executable
    import unprivileged_controls as cross
    import v5_acceptance as acceptance
    import v5_migration_build as build
    import v5_package_records as packages

IDENTITIES = ("ordinary_user", "unrelated_service", "unintended_group")
STAGES = ("install", "migration", "restart", "reload", "reboot", "uninstall", "remove", "purge")
CHECKS = ("identity", "positive_control", "expected_refusal", "integrity",
          "authorized_operation", "unrelated_protection", "recovery")
RESULTS = ("passed", "failed", "skipped", "timed_out", "unsupported")
TOOLS = ("syswarden-authority", "syswarden-authority-exec", "syswarden-authority-launch")
MAX_TOOL = 32 * 1024 * 1024
MAX_INDEX = 512 * 1024
MAX_RECORD = 1024 * 1024
MAX_TOTAL = 64 * MAX_RECORD


def _check(condition: bool) -> None:
    if not condition:
        raise ValueError("invalid private isolation evidence")


def _frame(stream: BinaryIO, limit: int) -> bytes:
    header = stream.read(4)
    _check(len(header) == 4)
    length = int.from_bytes(header, "big")
    _check(0 < length <= limit)
    data = stream.read(length)
    _check(len(data) == length)
    return data


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reserved(value):
    """Keep package bytes, detached signatures and other pinned inputs out of native slots."""
    if isinstance(value, dict):
        for item in value.values():
            yield from _reserved(item)
    elif isinstance(value, list):
        for item in value:
            yield from _reserved(item)
    elif isinstance(value, str) and len(value) == 64:
        yield value


def _inventory(stream: BinaryIO, release: str, source: str,
               qualification_sha256: str) -> tuple[dict, set[str], dict]:
    raw = _frame(stream, packages.gate.MAX_JSON_BYTES)
    files = packages.review_records(raw, qualification_sha256, release, source)
    artifacts = {}
    for item, coord in zip(files, packages.identity.identity_coordinates(release), strict=True):
        _check(item["filename"] == coord.filename)
        artifacts[(coord.family, coord.package_name)] = item["sha256"]

    # Components have their own required Go test inventories. Neither grants
    # a single installed-product result, even if both reports are complete.
    components = {}
    for name, gate in (("cross_uid", cross), ("executable", executable)):
        report = _frame(stream, gate.MAX_REPORT_BYTES)
        components[name] = {"cases": gate.verify(report), "sha256": _digest(report)}

    cells = []
    for cell in acceptance.check_contract():
        family = cell["profile"].partition("-")[0].lower()
        key = family, cell["package"]
        _check(key in artifacts)
        rows = [{"identity": identity, "stage": stage, "checks": None, "record_sha256": None}
                for identity in IDENTITIES for stage in STAGES]
        cells.append({**cell, "artifact_sha256": artifacts[key], "rows": rows})
    _check(len(cells) == 16 and {c["artifact_sha256"] for c in cells} == set(artifacts.values()))
    index = {"schema": "syswarden.isolation.v1", "release": release, "source": source,
             "qualification_sha256": qualification_sha256, "components": components, "cells": cells}
    summary = packages.gate.decode_json(raw, "signed header qualification")
    return index, set(_reserved(summary)), summary


def template(stream: BinaryIO, release: str, source: str, qualification_sha256: str) -> dict:
    """Create an empty native inventory from a pinned summary and two reports."""
    inventory, _, _ = _inventory(stream, release, source, qualification_sha256)
    _check(stream.read(1) == b"")
    return inventory


def _row(stream: BinaryIO, row: dict, seen: set[str], remaining: int) -> tuple[str, int]:
    checks = row["checks"]
    if checks is None:
        _check(row["record_sha256"] is None)
        return "missing", 0
    _check(isinstance(checks, dict) and checks.keys() == set(CHECKS))
    _check(all(result in RESULTS for result in checks.values()))
    raw = _frame(stream, min(MAX_RECORD, remaining))
    digest = _digest(raw)
    _check(digest == row["record_sha256"] and digest not in seen)
    seen.add(digest)
    if "failed" in checks.values():
        return "failed", len(raw)
    if all(value == "passed" for value in checks.values()):
        return "reported_pass", len(raw)
    return "incomplete", len(raw)


def _reject_number(_):
    raise ValueError("invalid private isolation number")


def _compare_builds(stream: BinaryIO, plan_sha256: str, index_sha256: str,
                    summary: dict, seen: set[str]) -> None:
    """Check only the three pinned component executables. Never run them."""
    raw = _frame(stream, 4096)
    _check(_digest(raw) == plan_sha256 and plan_sha256 not in seen)
    seen.add(plan_sha256)
    plan = packages.gate.decode_json(raw, "component builds")
    packages.gate.exact_keys(plan, {"schema", "index_sha256", "executables"}, "component plan")
    _check(plan["schema"] == "syswarden.isolation-builds.v1" and plan["index_sha256"] == index_sha256)
    pins = packages.gate.exact_keys(plan["executables"], set(TOOLS), "executable digests")
    epoch = summary["native_signatures"]["source_date_epoch"]
    stamp = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for name in TOOLS:
        blob = _frame(stream, MAX_TOOL)
        digest = _digest(blob)
        _check(digest == pins[name] and digest not in seen)
        seen.add(digest)
        # Keep the ELF and Go readers on the same immutable bytes. The
        # reviewed input supplies neither a command nor a filesystem path.
        fd = os.memfd_create("component", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            _check(os.write(fd, blob) == len(blob))
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
            build._check_elf(fd, len(blob), static_apk=True)
            build._check_metadata(fd, "syswarden-core/cmd/" + name, "go" + summary["go_version"],
                                  summary["release_sha"], stamp, static_apk=True, module="syswarden-core")
        finally:
            os.close(fd)
        del blob


def review(stream: BinaryIO, release: str, source: str, qualification_sha256: str,
           index_sha256: str, builds_sha256: str | None = None) -> dict:
    """Require the independently approved index before processing private records."""
    expected, seen, summary = _inventory(stream, release, source, qualification_sha256)
    raw = _frame(stream, MAX_INDEX)
    _check(_digest(raw) == index_sha256)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=acceptance.unique_object,
                     parse_float=_reject_number, parse_constant=_reject_number)
    _check(isinstance(doc, dict) and doc.keys() == expected.keys())
    for name in expected.keys() - {"cells"}:
        _check(doc[name] == expected[name])
    _check(isinstance(doc["cells"], list) and len(doc["cells"]) == len(expected["cells"]))
    seen.update((qualification_sha256, index_sha256))
    seen.update(item["sha256"] for item in expected["components"].values())
    if builds_sha256 is not None:
        try:
            _compare_builds(stream, builds_sha256, index_sha256, summary, seen)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError, subprocess.SubprocessError):
            raise ValueError("component build comparison failed") from None
    remaining = MAX_TOTAL
    totals = dict.fromkeys(("reported_pass", "failed", "missing", "incomplete"), 0)
    cells = []
    for cell, target in zip(doc["cells"], expected["cells"], strict=True):
        _check(isinstance(cell, dict) and cell.keys() == target.keys())
        for name in target.keys() - {"rows"}:
            _check(cell[name] == target[name])
        _check(isinstance(cell["rows"], list) and len(cell["rows"]) == len(target["rows"]))
        gaps = []
        by_stage = {stage: dict.fromkeys(totals, 0) for stage in STAGES}
        for row, slot in zip(cell["rows"], target["rows"], strict=True):
            _check(isinstance(row, dict) and row.keys() == slot.keys())
            _check(row["identity"] == slot["identity"] and row["stage"] == slot["stage"])
            status, length = _row(stream, row, seen, remaining)
            remaining -= length
            by_stage[slot["stage"]][status] += 1
            totals[status] += 1
            if status != "reported_pass":
                # Publish only fixed vocabulary. Never include a private
                # record, a record digest or an administrator identifier.
                reasons = {name: result for name, result in (row["checks"] or {}).items() if result != "passed"}
                gaps.append({"identity": slot["identity"], "stage": slot["stage"],
                             "status": status, "checks": reasons})
        cells.append({"profile": target["profile"], "package": target["package"], "stages": by_stage,
                      "gaps": gaps})
    _check(stream.read(1) == b"")
    return {"ivv": "not_assessed", "release_acceptance": False, "source": source,
            "release": release, "index_sha256": index_sha256, "native": totals, "cells": cells,
            **({"component_builds_compared": len(TOOLS), "execution_verified": False}
               if builds_sha256 is not None else {}),
            "components": {name: item["cases"] for name, item in expected["components"].items()}}


def main() -> int:
    args = sys.argv[1:]
    if not args or len(args) != {"template": 4, "review": 5, "review-builds": 6}.get(args[0]):
        print("Usage: template RELEASE COMMIT QUALIFICATION_SHA256 or "
              "review RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 or "
              "review-builds RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 BUILDS_SHA256", file=sys.stderr)
        return 2
    try:
        operation = template if args[0] == "template" else review
        result = operation(sys.stdin.buffer, *args[1:])
    except (ValueError, TypeError, RecursionError, RuntimeError, OSError):
        print("Private isolation review failed.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
