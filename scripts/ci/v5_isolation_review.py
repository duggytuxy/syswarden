"""Review private WP19 inventory and observation bytes without granting IVV."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import BinaryIO

if __package__:
    from . import authority_executable_controls as executable
    from . import unprivileged_controls as cross
    from . import v5_acceptance as acceptance
    from . import v5_migration_build as build
    from . import v5_migration_records as private
    from . import v5_migration_seal as seal
    from . import v5_package_records as packages
else:
    import authority_executable_controls as executable
    import unprivileged_controls as cross
    import v5_acceptance as acceptance
    import v5_migration_build as build
    import v5_migration_records as private
    import v5_migration_seal as seal
    import v5_package_records as packages

IDENTITIES = ("ordinary_user", "unrelated_service", "unintended_group")
STAGES = ("install", "migration", "restart", "reload", "reboot", "uninstall", "remove", "purge")
CHECKS = ("identity", "positive_control", "expected_refusal", "integrity",
          "authorized_operation", "unrelated_protection", "recovery")
RESULTS = ("passed", "failed", "skipped", "timed_out", "unsupported")
TOOLS = ("syswarden-authority", "syswarden-authority-exec", "syswarden-authority-launch")
MAX_TOOL = 32 * 1024 * 1024
MAX_INDEX = 512 * 1024
MAX_RECEIPT = 4096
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


def _inventory(stream: BinaryIO, release: str, source: str, qualification_sha256: str, *,
               native: bool) -> tuple[dict, set[str], dict, list[bytes]]:
    raw = _frame(stream, packages.gate.MAX_JSON_BYTES)
    files = packages.review_records(raw, qualification_sha256, release, source)
    artifacts = {}
    for item, coord in zip(files, packages.identity.identity_coordinates(release), strict=True):
        _check(item["filename"] == coord.filename)
        artifacts[(coord.family, coord.package_name)] = item["sha256"]

    # Components have their own required Go test inventories. Neither grants
    # a single installed-product result, even if both reports are complete.
    reports = []
    components = {}
    for name, gate in (("cross_uid", cross), ("executable", executable)):
        report = _frame(stream, gate.MAX_REPORT_BYTES)
        reports.append(report)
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
    schema = "syswarden.isolation.v2" if native else "syswarden.isolation.v1"
    index = {"schema": schema, "release": release, "source": source,
             "qualification_sha256": qualification_sha256, "components": components, "cells": cells}
    summary = packages.gate.decode_json(raw, "signed header qualification")
    seen = set(_reserved(summary))
    seen.add(qualification_sha256)
    seen.update(item["sha256"] for item in components.values())
    return index, seen, summary, reports


def template(stream: BinaryIO, release: str, source: str, qualification_sha256: str, *,
             native: bool = False) -> dict:
    """Create an empty native inventory from a pinned summary and two reports."""
    inventory, _, _, _ = _inventory(stream, release, source, qualification_sha256, native=native)
    _check(stream.read(1) == b"")
    return inventory


def _receipt_binding(index: dict, cell: dict, slot: dict) -> dict:
    """Derive the required coordinates from the qualified inventory."""
    return {
        "schema": "syswarden.isolation-receipt.v1",
        **{key: index[key] for key in ("release", "source", "qualification_sha256")},
        **{key: cell[key] for key in ("profile", "package", "platform", "artifact_sha256")},
        "identity": slot["identity"], "stage": slot["stage"],
    }


def _record(stream: BinaryIO, limit: int, digest: str, seen: set[str]) -> bytes:
    _check(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest) is not None)
    _check(digest not in seen)
    data = _frame(stream, limit)
    _check(_digest(data) == digest)
    seen.add(digest)
    return data


def _validate_checks(checks: dict) -> None:
    _check(isinstance(checks, dict) and checks.keys() == set(CHECKS))
    _check(all(result in RESULTS for result in checks.values()))


def _receipt(stream: BinaryIO, digest: str, seen: set[str], remaining: int) -> tuple[dict, dict, int]:
    """Read one pair and return every binding field for exact comparison."""
    raw = _record(stream, min(MAX_RECEIPT, remaining), digest, seen)
    receipt = json.loads(raw.decode("utf-8"), object_pairs_hook=acceptance.unique_object,
                         parse_float=_reject_number, parse_constant=_reject_number)
    _check(isinstance(receipt, dict))
    checks = receipt.pop("checks", None)
    _validate_checks(checks)
    # A second receipt for the same bytes cannot add another observation.
    evidence = receipt.pop("evidence_sha256", None)
    data = _record(stream, min(MAX_RECORD, remaining - len(raw)), evidence, seen)
    return receipt, checks, len(raw) + len(data)


def _row(stream: BinaryIO, row: dict, seen: set[str], remaining: int,
         binding: dict | None = None) -> tuple[str, int]:
    checks = row["checks"]
    if checks is None:
        _check(row["record_sha256"] is None)
        return "missing", 0
    if binding is None:
        _validate_checks(checks)
        size = len(_record(stream, min(MAX_RECORD, remaining), row["record_sha256"], seen))
    else:
        actual, outcomes, size = _receipt(stream, row["record_sha256"], seen, remaining)
        _check(actual == binding and outcomes == checks)
    if "failed" in checks.values():
        return "failed", size
    if all(value == "passed" for value in checks.values()):
        return "reported_pass", size
    return "incomplete", size


def _reject_number(_):
    raise ValueError("invalid private isolation number")


def _compare_builds(stream: BinaryIO, plan_sha256: str, index_sha256: str,
                    summary: dict, seen: set[str]) -> list[str]:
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
    return [pins[name] for name in TOOLS]


_CAPTURE = "SYSWARDEN_PRIVATE_CAPTURE_V1"
_LINKS = {"permitted": "kernel permitted cross-UID link, testing endpoint refusal",
          "denied": "kernel denied cross-UID link, testing refusal with an owner-created link"}


def _check_capture(report: bytes, gate, fields: list[str], profile: str) -> None:
    """Read only complete output records after the normal test gate has passed."""
    root = gate.ROOT_TEST
    names = gate.required_tests()
    active = []
    before = [root + "/" + name for name in ("verified-binary", "verified-bootstrap", "verified-launcher")
              if gate is executable]
    first = root + ("/launch-configuration" if gate is cross else "/executable-snapshot")
    marker = _CAPTURE + " " + " ".join(fields) + "\n"
    pending = {root + "/" + name for name in ("endpoint-hardlink", "endpoint-owner-hardlink")
               if root == cross.ROOT_TEST}
    found = False
    for line in report.splitlines():
        event = json.loads(line.decode("utf-8"))
        owner, action = event.get("Test"), event["Action"]
        # These suites run synchronously. A slash in a case name need
        # not have a corresponding parent test in the gate inventory.
        if action != "output":
            _check("Output" not in event)
            if owner is None:
                _check(not active)
            elif action == "run":
                parent = owner.rpartition("/")[0]
                while parent and parent not in names:
                    parent = parent.rpartition("/")[0]
                _check(parent == (active[-1] if active else ""))
                if parent and not found:
                    _check(bool(before) and before.pop(0) == owner)
                elif first and parent:
                    _check(owner == first)
                    first = ""
                active.append(owner)
            else:
                _check(bool(active) and active.pop() == owner)
            continue
        _check(owner == (active[-1] if active else None))
        text = event["Output"]
        if _CAPTURE in text:
            _check(not found and not before and owner == root and re.fullmatch(
                r" *isolation_capture_linux_test\.go:[1-9][0-9]*: " + re.escape(marker), text) is not None)
            found = True
        if "cross-UID link," in text:
            _check(found and owner in pending and re.fullmatch(
                r" *unprivileged_linux_test\.go:[1-9][0-9]*: " + re.escape(_LINKS[profile]) + "\n", text) is not None)
            pending.remove(owner)
    _check(found and not pending and not first and not active)


_EXPIRY = "TestPrivateExpiryFileControls"
_EXPIRY_MARKER = "SYSWARDEN_PRIVATE_EXPIRY_"
_MAX_EXPIRY = 64 * 1024


def _expiry_events(data: bytes, run: str, harness: str, *, writes: bool = False) -> None:
    """Require one sequential permissions suite bracketed by authorized reviews."""
    expected = [("start", None), ("run", _EXPIRY)]
    for case in ("authorized-before", *IDENTITIES, "authorized-after"):
        if case == IDENTITIES[0]:
            expected.append(("capture", _EXPIRY))
        actions = ("run", "write", "pass") if writes and case in IDENTITIES else ("run", "pass")
        expected.extend((action, _EXPIRY + "/" + case) for action in actions)
    expected.extend((("pass", _EXPIRY), ("pass", None)))
    active = []
    position = 0
    for line in data.splitlines():
        _check(position < len(expected))
        event = json.loads(line.decode("utf-8"), object_pairs_hook=cross._event_fields,
                           parse_float=cross._finite_number, parse_constant=_reject_number)
        _check(isinstance(event, dict) and event.get("Package") == "syswarden-core/response")
        action, owner = event.get("Action"), event.get("Test")
        _check("Test" not in event or isinstance(owner, str))
        if action == "output":
            text = event.get("Output")
            _check(position > 0 and isinstance(text, str) and owner == (active[-1] if active else None))
            if _EXPIRY_MARKER not in text:
                continue
            action, required_owner = expected[position]
            _check(owner == required_owner and action in ("write", "capture"))
            if action == "write":
                role = owner.rsplit("/", 1)[-1]
                marker = f"{_EXPIRY_MARKER}WRITE_V2 {role} 4\n"
            else:
                version = "V2" if writes else "V1"
                marker = f"{_EXPIRY_MARKER}{version} {run} {harness}\n"
            _check(re.fullmatch(r" *expiry_permissions_linux_amd64_test\.go:[1-9][0-9]*: "
                                + re.escape(marker), text) is not None)
        else:
            _check(action in ("start", "run", "pass") and "Output" not in event)
        _check((action, owner) == expected[position])
        if action == "run":
            active.append(owner)
        elif action == "pass" and owner:
            active.pop()
        position += 1
    _check(position == len(expected))


def _expiry_reports(stream: BinaryIO, approval: str, pair_sha256: str, pair: dict, seen: set[str]) -> dict:
    raw = _frame(stream, 4096)
    _check(_digest(raw) == approval and approval not in seen)
    seen.add(approval)
    plan = packages.gate.decode_json(raw, "expiry file controls")
    packages.gate.exact_keys(plan, {"schema", "pair_sha256", "harness_sha256",
                                   "permitted_sha256", "denied_sha256"}, "expiry file controls")
    _check(plan["schema"] in ("syswarden.expiry-files.v1", "syswarden.expiry-files.v2")
           and plan["pair_sha256"] == pair_sha256)
    writes = plan["schema"] == "syswarden.expiry-files.v2"
    harness = plan["harness_sha256"]
    _check(isinstance(harness, str) and re.fullmatch("[0-9a-f]{64}", harness) is not None
           and harness != "0" * 64 and harness not in seen)
    seen.add(harness)
    checks = {}
    for profile in _LINKS:
        data = _frame(stream, _MAX_EXPIRY)
        pin = _digest(data)
        _check(pin == plan[profile + "_sha256"] and pin not in seen)
        seen.add(pin)
        _expiry_events(data, pair[profile + "_run"], harness, writes=writes)
        checks[profile] = {"identities": list(IDENTITIES), "authorized_reviews": 2, "files_per_identity": 4}
        if writes:
            count = 4 * len(IDENTITIES)
            checks[profile].update(positive_writes=count, write_opens_denied=count, parent_writes_denied=count)
    return checks


def _compare_pair(stream: BinaryIO, pair_sha256: str, builds_sha256: str, tools: list[str],
                  reports: list[bytes], seen: set[str], expiry_sha256: str | None) -> dict:
    raw = _frame(stream, 4096)
    _check(_digest(raw) == pair_sha256 and pair_sha256 not in seen)
    seen.add(pair_sha256)
    pair = packages.gate.decode_json(raw, "component pair")
    packages.gate.exact_keys(pair, {"schema", "builds_sha256", "harness_sha256", "permitted_run",
                                   "denied_run", "denied_cross_sha256", "denied_executable_sha256"}, "pair")
    _check(pair["schema"] == "syswarden.isolation-pair.v1" and pair["builds_sha256"] == builds_sha256)
    harness = pair["harness_sha256"]
    for value in (harness, pair["permitted_run"], pair["denied_run"]):
        _check(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None
               and value != "0" * 64 and value not in seen)
        seen.add(value)

    counts = {}
    for profile in _LINKS:
        fields = [pair[profile + "_run"], harness]
        counts[profile] = {}
        for i, (name, gate) in enumerate((("cross", cross), ("executable", executable))):
            if profile == "permitted":
                report = reports[i]
            else:
                report = _frame(stream, gate.MAX_REPORT_BYTES)
                digest = _digest(report)
                _check(digest == pair["denied_" + name + "_sha256"] and digest not in seen)
                seen.add(digest)
            counts[profile][name] = gate.verify(report)
            _check_capture(report, gate, fields + (tools if i else []), profile)
    result = {"paired_components": counts}
    if expiry_sha256 is not None:
        result["expiry_file_controls"] = _expiry_reports(stream, expiry_sha256, pair_sha256, pair, seen)
    return result


def _compare_archives(stream: BinaryIO, summary: dict) -> dict:
    """Compare the exact six candidate files and both detached signatures in order."""
    # The qualification pin and both inventories have already been checked.
    # Stream each object rather than loading up to six 256 MiB packages.
    files = [item["file"] for item in summary["native_signatures"]["artifacts"]]
    signatures = [item["file"] for item in summary["native_signatures"]["deb_signatures"]]
    _check(len(files) == 6 and len(signatures) == 2)
    for record in files + signatures:
        remaining = record["size"]
        header = stream.read(4)
        _check(len(header) == 4 and int.from_bytes(header, "big") == remaining)
        digest = hashlib.sha256()
        while remaining:
            limit = min(remaining, 64 * 1024)
            chunk = stream.read(limit)
            _check(0 < len(chunk) <= limit)
            digest.update(chunk)
            remaining -= len(chunk)
        _check(digest.hexdigest() == record["sha256"])
    return {"packages": len(files), "detached_signatures": len(signatures),
            "signatures_verified": False, "installed_bytes_verified": False}


def _campaign(states: list[str]) -> str:
    """Count complete targets without averaging distinct operations or accounts."""
    if "failed" in states:
        return "failed"
    if all(state == "missing" for state in states):
        return "missing"
    if all(state == "reported_pass" for state in states):
        return "reported_pass"
    return "incomplete"


def _read_index(stream: BinaryIO, index_sha256: str, expected: dict, seen: set[str]) -> dict:
    raw = _record(stream, MAX_INDEX, index_sha256, seen)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=acceptance.unique_object,
                     parse_float=_reject_number, parse_constant=_reject_number)
    _check(isinstance(doc, dict) and doc.keys() == expected.keys())
    for name in expected.keys() - {"cells"}:
        _check(doc[name] == expected[name])
    _check(isinstance(doc["cells"], list) and len(doc["cells"]) == len(expected["cells"]))
    for cell, target in zip(doc["cells"], expected["cells"], strict=True):
        _check(isinstance(cell, dict) and cell.keys() == target.keys())
        for name in target.keys() - {"rows"}:
            _check(cell[name] == target[name])
        _check(isinstance(cell["rows"], list) and len(cell["rows"]) == len(target["rows"]))
        for row, slot in zip(cell["rows"], target["rows"], strict=True):
            _check(isinstance(row, dict) and row.keys() == slot.keys())
            _check(row["identity"] == slot["identity"] and row["stage"] == slot["stage"])
    return doc


def _replay(stream: BinaryIO, doc: dict, seen: set[str]) -> int:
    remaining = MAX_TOTAL
    for cell in doc["cells"]:
        for row in cell["rows"]:
            _, size = _row(stream, row, seen, remaining, _receipt_binding(doc, cell, row))
            remaining -= size
    return remaining


def merge_native(stream: BinaryIO, release: str, source: str, qualification_sha256: str,
                 index_sha256: str, incoming_sha256: str) -> dict:
    """Combine two independently pinned collections for the same candidate."""
    expected, seen, _, _ = _inventory(stream, release, source, qualification_sha256, native=True)
    doc = _read_index(stream, index_sha256, expected, seen)
    incoming = _read_index(stream, incoming_sha256, expected, seen)
    added = False
    for cell, batch in zip(doc["cells"], incoming["cells"], strict=True):
        for current, other in zip(cell["rows"], batch["rows"], strict=True):
            if other["checks"] is None:
                _check(other["record_sha256"] is None)
            elif current["checks"] is None:
                _check(current["record_sha256"] is None)
                current.update(other)
                added = True
            else:
                # Identical shared history consumes exactly one receipt.
                _check(current == other)
    _check(added)
    _replay(stream, doc, seen)
    _check(stream.read(1) == b"")
    return doc


def extend_native(stream: BinaryIO, release: str, source: str, qualification_sha256: str,
                  index_sha256: str, receipt_sha256: str) -> dict:
    """Replay the approved inventory before filling one vacant position."""
    expected, seen, _, _ = _inventory(stream, release, source, qualification_sha256, native=True)
    doc = _read_index(stream, index_sha256, expected, seen)
    remaining = _replay(stream, doc, seen)

    binding, checks, _ = _receipt(stream, receipt_sha256, seen, remaining)
    _check(stream.read(1) == b"")
    slots = [row for cell in doc["cells"] for row in cell["rows"]
             if _receipt_binding(doc, cell, row) == binding]
    _check(len(slots) == 1 and slots[0]["checks"] is None)
    slots[0].update(checks=checks, record_sha256=receipt_sha256)
    return doc


def _progress(previous: dict, current: dict) -> dict:
    """Preserve every populated slot and identify additions before reading receipts."""
    retained = 0
    added = dict.fromkeys(STAGES, 0)
    for old, new in zip(previous["cells"], current["cells"], strict=True):
        for before, after in zip(old["rows"], new["rows"], strict=True):
            if before["checks"] is not None:
                # The current stream must supply the original receipt and
                # observation again, including failed and incomplete results.
                _check(before == after)
                retained += 1
            else:
                _check(before["record_sha256"] is None)
                if after["checks"] is not None:
                    added[after["stage"]] += 1
    _check(any(added.values()))
    return {"retained": retained, "added_by_operation": added}


def _authenticate(stream: BinaryIO, authority: str, revoked: tuple[str, ...],
                  domain: bytes, pins: tuple[str, ...], seen: set[str]) -> None:
    """Verify one detached signature without granting authority over other roles."""
    _check(seal._pin(authority) and all(map(seal._pin, revoked)) and authority not in revoked)
    _check(all(map(seal._pin, pins)))
    key = _record(stream, seal.KEY_BYTES, authority, seen)
    signature = _frame(stream, seal.SIGNATURE_BYTES)
    _check(len(key) == seal.KEY_BYTES and key.startswith(seal._ED25519)
           and len(signature) == seal.SIGNATURE_BYTES and _digest(signature) not in seen)
    seen.add(_digest(signature))
    message = domain + b"\0" + bytes.fromhex("".join(pins))
    try:
        seal._verify_signature(message, signature, key)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("isolation signature verification failed") from None


def _collectors(stream: BinaryIO, roster_sha256: str, revoked: tuple[str, ...],
                doc: dict, seen: set[str]) -> int:
    """Verify each active profile's observations under its independently enrolled collector."""
    raw = _record(stream, 4096, roster_sha256, seen)
    roster = json.loads(raw.decode("ascii"), object_pairs_hook=acceptance.unique_object,
                        parse_float=_reject_number, parse_constant=_reject_number)
    _check(isinstance(roster, dict) and roster.keys() == {"schema", "qualification_sha256", "collectors"})
    qualification = doc["qualification_sha256"]
    _check(roster["schema"] == "syswarden.isolation-roster.v1" and roster["qualification_sha256"] == qualification)
    assignments = roster["collectors"]
    active = {cell["profile"] for cell in doc["cells"] if any(row["checks"] is not None for row in cell["rows"])}
    _check(active and isinstance(assignments, dict) and assignments.keys() == active)
    _check(all(map(seal._pin, assignments.values())))
    groups = {}
    for cell in doc["cells"]:
        if cell["profile"] in active:
            # Include both package identities and all empty positions. Changes
            # by another collector need no new signature from this collector.
            groups.setdefault(assignments[cell["profile"]], []).append(cell)
    for key, cells in groups.items():
        encoded = json.dumps(cells, sort_keys=True, separators=(",", ":")).encode("ascii")
        _authenticate(stream, key, revoked, b"syswarden.isolation-collector.v1",
                      (qualification, _digest(encoded)), seen)
    return len(groups)


_LEDGER = "witness-challenges.v1"
_HEADER = b"syswarden.isolation-challenges.v1\n"
_MAX_CHALLENGES = 65536


@contextmanager
def _locked_challenge(directory: Path, challenge: str, approved_sha256: str | None = None):
    """Spend before replay and retain the same locked ledger until the review finishes."""
    _check(directory.is_absolute() and seal._pin(challenge))
    entry = _digest(bytes.fromhex(challenge)).encode("ascii")
    with private.files._private_root(directory) as (parent, root):
        # Never initialize a missing ledger or repair an interrupted write.
        info = private._private_file(parent, root.st_dev, _LEDGER)
        _check(stat.S_IMODE(info.st_mode) == 0o600)
        flags = os.O_RDWR | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(_LEDGER, flags, dir_fd=parent)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = os.fstat(fd)
            _check(private.files._stamp(before) == private.files._stamp(info))
            length = before.st_size - len(_HEADER)
            _check(0 <= length < 65 * _MAX_CHALLENGES and length % 65 == 0)
            raw = os.pread(fd, before.st_size + 1, 0)
            _check(len(raw) == before.st_size and raw.startswith(_HEADER))
            if approved_sha256 is not None:
                # Check the independently retained predecessor while holding
                # the same exclusive lock that protects the append.
                _check(seal._pin(approved_sha256) and _digest(raw) == approved_sha256)
            rows = raw[len(_HEADER):].split(b"\n")
            _check(rows.pop() == b"" and len(set(rows)) == len(rows) and entry not in rows)
            _check(all(re.fullmatch(rb"[0-9a-f]{64}", row) for row in rows))
            _check(os.write(fd, entry + b"\n") == 65)
            os.fsync(fd)
            os.fsync(parent)
            after = private._private_file(parent, root.st_dev, _LEDGER)
            _check(os.path.samestat(before, after) and stat.S_IMODE(after.st_mode) == 0o600
                   and after.st_size == before.st_size + 65
                   and os.pread(fd, after.st_size + 1, 0) == raw + entry + b"\n")
            yield
            # A cooperating reviewer cannot append concurrently. A writer
            # ignoring the lock could still truncate or replace the ledger.
            stamp = private.files._stamp(after)
            _check(private.files._stamp(os.fstat(fd)) == stamp
                   and os.pread(fd, after.st_size + 1, 0) == raw + entry + b"\n"
                   and private.files._stamp(private._private_file(parent, root.st_dev, _LEDGER)) == stamp)
        finally:
            os.close(fd)


def review(stream: BinaryIO, release: str, source: str, qualification_sha256: str,
           index_sha256: str, builds_sha256: str | None = None,
           pair_sha256: str | None = None, expiry_sha256: str | None = None, *,
           native: bool = False, archives: bool = False,
           previous_sha256: str | None = None, authority_sha256: str | None = None,
           revoked: tuple[str, ...] = (), roster_sha256: str | None = None,
           witness: tuple[str, str] | None = None) -> dict:
    """Require the independently approved index before processing private records."""
    expected, seen, summary, reports = _inventory(stream, release, source, qualification_sha256, native=native)
    doc = _read_index(stream, index_sha256, expected, seen)
    progress = {}
    if previous_sha256 is not None:
        _check(native)
        previous = _read_index(stream, previous_sha256, expected, seen)
        progress = _progress(previous, doc)
        progress["previous_sha256"] = previous_sha256
    _check(type(revoked) is tuple and (authority_sha256 is not None or not revoked and roster_sha256 is None))
    _check(witness is None or (roster_sha256 is not None and type(witness) is tuple and len(witness) == 2))
    if authority_sha256 is not None:
        _check(native and archives and previous_sha256 is not None and builds_sha256 is not None
               and pair_sha256 is not None and expiry_sha256 is not None)
        checkpoint = (qualification_sha256, previous_sha256, index_sha256,
                      builds_sha256, pair_sha256, expiry_sha256)
        _authenticate(stream, authority_sha256, revoked, b"syswarden.isolation-checkpoint.v1", checkpoint, seen)
        progress["checkpoint_signature_verified"] = True
        if roster_sha256 is not None:
            progress["collector_signatures_verified"] = _collectors(stream, roster_sha256, revoked, doc, seen)
            if witness is not None:
                # The caller supplies and retires the challenge outside the evidence stream.
                key, challenge = witness
                _check(seal._pin(challenge) and challenge not in seen and challenge not in checkpoint)
                seen.add(challenge)
                _authenticate(stream, key, revoked, b"syswarden.isolation-witness.v1",
                              (challenge, authority_sha256, roster_sha256, *checkpoint), seen)
                progress["witness_signature_verified"] = True
    if builds_sha256 is not None:
        try:
            tools = _compare_builds(stream, builds_sha256, index_sha256, summary, seen)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError, subprocess.SubprocessError):
            raise ValueError("component build comparison failed") from None
    _check(expiry_sha256 is None or pair_sha256 is not None)
    paired = {"progress": progress} if progress else {}
    if pair_sha256 is not None:
        if builds_sha256 is None:
            raise ValueError("missing component plan")
        try:
            paired.update(_compare_pair(stream, pair_sha256, builds_sha256, tools, reports, seen, expiry_sha256))
        except (RuntimeError, ValueError, TypeError, RecursionError):
            raise ValueError("component pair comparison failed") from None
    if archives:
        _check(native)
        paired["archives_compared"] = _compare_archives(stream, summary)
    remaining = MAX_TOTAL
    totals = dict.fromkeys(("reported_pass", "failed", "missing", "incomplete"), 0)
    by_operation = {stage: totals.copy() for stage in STAGES}
    campaigns = {group: totals.copy() for group in ("all_stages", "removal")}
    cells = []
    for cell, target in zip(doc["cells"], expected["cells"], strict=True):
        gaps = []
        states = {identity: {} for identity in IDENTITIES}
        by_stage = {stage: dict.fromkeys(totals, 0) for stage in STAGES}
        for row, slot in zip(cell["rows"], target["rows"], strict=True):
            binding = _receipt_binding(expected, target, slot) if native else None
            status, length = _row(stream, row, seen, remaining, binding)
            states[slot["identity"]][slot["stage"]] = status
            by_operation[slot["stage"]][status] += 1
            remaining -= length
            by_stage[slot["stage"]][status] += 1
            totals[status] += 1
            if status != "reported_pass":
                # Publish only fixed vocabulary. Never include a private
                # record, a record digest or an administrator identifier.
                reasons = {name: result for name, result in (row["checks"] or {}).items() if result != "passed"}
                gaps.append({"identity": slot["identity"], "stage": slot["stage"],
                             "status": status, "checks": reasons})
        for identity in IDENTITIES:
            outcomes = states[identity]
            campaigns["all_stages"][_campaign([outcomes[k] for k in STAGES])] += 1
            removal = [outcomes[k] for k in ("uninstall", "remove", "purge")]
            campaigns["removal"][_campaign(removal)] += 1
        cells.append({"profile": target["profile"], "package": target["package"], "stages": by_stage,
                      "gaps": gaps})
    _check(stream.read(1) == b"")
    if native:
        paired.update(native_by_operation=by_operation, native_campaigns=campaigns,
                      receipts_compared=sum(totals.values()) - totals["missing"],
                      execution_verified=False)
    return {**paired, "ivv": "not_assessed", "release_acceptance": False, "source": source,
            "release": release, "index_sha256": index_sha256, "native": totals, "cells": cells,
            **({"component_builds_compared": len(TOOLS), "execution_verified": False}
               if builds_sha256 is not None else {}),
            "components": {name: item["cases"] for name, item in expected["components"].items()}}


def _roadmap(report: dict) -> dict:
    """Count each postcondition separately after replaying every occupied row."""
    counts = {stage: {check: dict.fromkeys((*RESULTS, "missing"), 0) for check in CHECKS}
              for stage in STAGES}
    for cell in report["cells"]:
        for stage, checks in counts.items():
            for tally in checks.values():
                tally["passed"] += cell["stages"][stage]["reported_pass"]
        for gap in cell["gaps"]:
            for check, tally in counts[gap["stage"]].items():
                outcome = "missing" if gap["status"] == "missing" else gap["checks"].get(check, "passed")
                tally[outcome] += 1
    expected = len(report["cells"]) * len(IDENTITIES)
    _check(all(sum(tally.values()) == expected for checks in counts.values() for tally in checks.values()))
    fields = ("source", "release", "index_sha256", "native_by_operation", "receipts_compared",
              "execution_verified", "ivv", "release_acceptance")
    return {**{field: report[field] for field in fields}, "checks_by_operation": counts}


def _coverage(report: dict) -> dict:
    """Keep installed outcomes and both guests' required write controls separate."""
    priority = ("failed", "incomplete", "missing")
    accounts = len(IDENTITIES)
    expected = 16 * accounts
    targets = []
    remaining = dict.fromkeys(STAGES, 0)
    _check(len(report["cells"]) == 16)
    for cell in report["cells"]:
        # For equal urgency preserve inventory order, including separate
        # operations on each identity. Never borrow coverage from a peer.
        gaps = cell["gaps"]
        first = min(gaps, key=lambda gap: priority.index(gap["status"]), default=None)
        for gap in gaps:
            remaining[gap["stage"]] += 1
        targets.append({"profile": cell["profile"], "package": cell["package"],
                        "open_rows": len(gaps), "next": first})
    for stage, count in remaining.items():
        _check(report["native_by_operation"][stage]["reported_pass"] + count == expected)
    complete = not any(remaining.values())
    if complete:
        _check(report["receipts_compared"] == report["native"]["reported_pass"] == expected * len(STAGES))
        for group in ("all_stages", "removal"):
            _check(report["native_campaigns"][group]["reported_pass"] == expected)
    checks = report.get("expiry_file_controls", {})
    writes = all(checks.get(profile, {}).get(field) == 4 * accounts
                 for profile in _LINKS
                 for field in ("positive_writes", "write_opens_denied", "parent_writes_denied"))
    return {"all_rows_reported_pass": complete, "expiry_writes_compared": writes,
            "open_by_operation": remaining, "targets": targets}


def main() -> int:
    args = sys.argv[1:]
    modes = {"template": 4, "review": 5, "review-builds": 6, "review-pair": 7, "review-expiry": 8,
             "template-native": 4, "extend-native": 6, "merge-native": 6,
             "review-native": 5, "summarize-native": 5, "review-native-progress": 6,
             "review-native-expiry": 8, "review-native-archives": 5, "review-native-expiry-archives": 8,
             "require-native-coverage": 8, "require-native-progress": 9,
             "require-native-checkpoint": 10, "require-native-collectors": 11, "require-native-witness": 13,
             "require-native-witness-once": 14, "require-native-witness-pinned": 15}
    mode = args[0] if args else ""
    count = modes.get(mode)
    pinned = mode == "require-native-witness-pinned"
    retire = pinned or mode == "require-native-witness-once"
    witnessed = retire or mode == "require-native-witness"
    signed = witnessed or mode in ("require-native-checkpoint", "require-native-collectors")
    if count is None or len(args) < count or (len(args) > count and not signed):
        print("Usage: template or template-native RELEASE COMMIT QUALIFICATION_SHA256 or "
              "extend-native RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 RECEIPT_SHA256 or "
              "merge-native RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 INCOMING_SHA256 or "
              "review or review-native or summarize-native or review-native-archives "
              "RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 or "
              "review-native-progress RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 PREVIOUS_SHA256 or "
              "review-builds RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 BUILDS_SHA256 or "
              "review-pair RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 BUILDS_SHA256 PAIR_SHA256 or "
              "review-expiry or review-native-expiry or review-native-expiry-archives or require-native-coverage "
              "RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 "
              "BUILDS_SHA256 PAIR_SHA256 EXPIRY_SHA256 or "
              "require-native-progress RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 "
              "BUILDS_SHA256 PAIR_SHA256 EXPIRY_SHA256 PREVIOUS_SHA256 or "
              "require-native-checkpoint RELEASE COMMIT QUALIFICATION_SHA256 INDEX_SHA256 "
              "BUILDS_SHA256 PAIR_SHA256 EXPIRY_SHA256 PREVIOUS_SHA256 AUTHORITY_SHA256 [REVOKED_SHA256 ...] or "
              "require-native-collectors with ROSTER_SHA256 between AUTHORITY_SHA256 and the revocations or "
              "require-native-witness with WITNESS_SHA256 CHALLENGE after ROSTER_SHA256 or "
              "require-native-witness-once with PRIVATE_LEDGER_DIRECTORY after CHALLENGE or "
              "require-native-witness-pinned with LEDGER_SHA256 after PRIVATE_LEDGER_DIRECTORY",
              file=sys.stderr)
        return 2
    try:
        require = mode.startswith("require-native-")
        if mode == "extend-native":
            result = extend_native(sys.stdin.buffer, *args[1:])
        elif mode == "merge-native":
            result = merge_native(sys.stdin.buffer, *args[1:])
        elif mode in ("template", "template-native"):
            result = template(sys.stdin.buffer, *args[1:], native=mode == "template-native")
        else:
            options = {"native": "native" in mode}
            ledger = nullcontext()
            if signed:
                options.update(authority_sha256=args[9], revoked=tuple(args[count:]))
                if mode == "require-native-collectors" or witnessed:
                    options["roster_sha256"] = args[10]
                if witnessed:
                    options["witness"] = (args[11], args[12])
                if retire:
                    ledger = _locked_challenge(Path(args[13]), args[12], args[14] if pinned else None)
                args = args[:9]
            if signed or mode in ("review-native-progress", "require-native-progress"):
                options["previous_sha256"] = args.pop()
            if require or mode.endswith("-archives"):
                options["archives"] = True
            with ledger:
                result = review(sys.stdin.buffer, *args[1:], **options)
            if retire:
                result["progress"]["witness_challenge_retired"] = True
                if pinned:
                    result["progress"]["witness_ledger_matched"] = True
            if mode == "summarize-native":
                result = _roadmap(result)
        if require:
            result["coverage"] = _coverage(result)
    except (ValueError, TypeError, RecursionError, RuntimeError, OSError):
        print("Private isolation review failed.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    if require and not (result["coverage"]["all_rows_reported_pass"]
                        and result["coverage"]["expiry_writes_compared"]):
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
