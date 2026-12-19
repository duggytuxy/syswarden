"""Read the fixed, private files for a standard AlmaLinux migration comparison.

The caller holds the root directory open and supplies independently approved
pins. No evidence filename, command or filesystem selector comes from JSON.
"""

from __future__ import annotations

import os
import stat
import struct

if __package__:
    from . import v5_archive_rpm as rpm
    from . import retired_reporting_inventory as retirement
    from . import v5_delivery_review as delivery
    from . import v5_package_payload as files
    from . import v5_rpm_history as history
    from . import v5_rpm_return as native
else:
    import v5_archive_rpm as rpm
    import retired_reporting_inventory as retirement
    import v5_delivery_review as delivery
    import v5_package_payload as files
    import v5_rpm_history as history
    import v5_rpm_return as native


SOURCE = "syswarden-4.10.4-1.x86_64.rpm"
# Match the published v4 manifest exception in nativeRPMManifestPackageName.
SOURCE_BYTES = 17_303_647
SOURCE_SHA256 = "7e4a7a2bc0b4a9d7304c4e091547f8122da1c780b008a469117b7665c846b56c"
TARGET = "syswarden-5.00.0-1.x86_64.rpm"
MAX_RECORD_BYTES = 1 << 20
MAX_RECORDS = 192


def check_identity(data: bytes, release: str) -> None:
    """Check selected scalar tags inside a bounded immutable RPM v4 header.

    This comparison supplements the separately trusted native verification.
    Never use a matching name, lead or a self-declared signature as trust.
    """
    if release not in (history.SOURCE, history.TARGET):
        raise ValueError("unsupported standard RPM")
    required = set(files._BINARIES)

    def member(name, mode, content):
        if name == "control/rpm-header":
            _check_header(content, release)
        elif name in required:
            if (not stat.S_ISREG(mode) or not mode & 0o111 or mode & 0o022
                    or not content.startswith(b"\x7fELF\x02\x01") or content[18:20] != b"\x3e\x00"):
                raise ValueError("invalid AMD64 executable in RPM")
            required.remove(name)

    # Consume the complete bounded gzip/newc stream including its trailer.
    # A digest and well-formed main header alone do not rule out truncation.
    rpm.read_rpm(data, member)
    if required:
        raise ValueError("incomplete standard RPM payload")


def _check_header(data: bytes, release: str) -> None:
    end = len(data)
    count = struct.unpack_from(">I", data, 8)[0]
    values = 16 * (count + 1)
    expected = {1000: b"syswarden", 1001: release[1:].encode("ascii"),
                1002: b"1", 1021: b"linux", 1022: b"x86_64"}
    # The structural parser checks ordering, region extents and uniqueness.
    for tag, kind, offset, number in struct.iter_unpack(">IIII", memoryview(data)[16:values]):
        if tag == 1003:
            if ((kind, number) != (4, 1) or offset % 4 or values + offset + 4 > end - 16
                    or data[values + offset:values + offset + 4] != bytes(4)):
                raise ValueError("unsupported RPM epoch")
        if tag in expected:
            value = expected.pop(tag) + b"\0"
            pos = values + offset
            if (kind, number) != (6, 1) or pos + len(value) > end - 16 or not data.startswith(value, pos):
                raise ValueError("standard RPM identity mismatch")
    if expected:
        raise ValueError("incomplete standard RPM identity")


class Records:
    """Pin each private record on its first read, then recheck the complete set."""

    def __init__(self, directory: int):
        self._directory = directory
        self._device = os.fstat(directory).st_dev
        self._seen = {}

    def _stat(self, name):
        info = os.stat(name, dir_fd=self._directory, follow_symlinks=False)
        if (info.st_dev != self._device or info.st_uid != os.geteuid()
                or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise ValueError("unsafe private record")
        return info

    def read(self, name: str, limit: int, pin: str | None = None) -> bytes:
        if (not name or name in (".", "..") or "/" in name or name in self._seen
                or len(self._seen) >= MAX_RECORDS):
            raise ValueError("invalid private inventory")
        before = self._stat(name)
        if not 0 < before.st_size <= limit:
            raise ValueError("invalid record length")
        with files._opened(self._directory, name, before) as fd:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(before.st_size + 1)
            if len(raw) != before.st_size:
                raise ValueError("record changed during capture")
            if pin is not None:
                delivery._match(raw, pin)
        self._seen[name] = files._stamp(before)
        return raw

    def recheck(self) -> None:
        remaining = self._seen.copy()
        with os.scandir(self._directory) as entries:
            for entry in entries:
                if remaining.pop(entry.name, None) != files._stamp(self._stat(entry.name)):
                    raise ValueError("changed or unexpected record")
        if remaining:
            raise ValueError("missing private records")


def compare(records: Records, campaign: dict, interop: dict[str, str], reserved: set[str], *,
            cli: str, reviewer: str) -> int:
    """Compare every retained file with its own role. Never print its contents."""
    facts = campaign["history"]
    pins = {name: facts[key] for name, key in history.PREREQUISITES.items()}
    if campaign["source_sha256"] != SOURCE_SHA256:
        raise ValueError("source is not the published standard RPM")
    pins[SOURCE] = SOURCE_SHA256
    pins["baseline.bin"] = campaign["baseline_sha256"]
    for row in facts["observations"]:
        stage = row["stage"]
        pins[stage + ".log"] = row["evidence_sha256"]
        if stage in history.V5_STAGES:
            pins[stage + ".config"] = row["config_sha256"]
    for row in campaign["filters"]:
        for family in ("ipv4", "ipv6"):
            for kind in ("blocked", "allowed", "administrator"):
                pins[f'{row["stage"]}-{family}-{kind}.bin'] = row[family][kind]["evidence_sha256"]
    if pins.keys() & interop.keys():
        raise ValueError("conflicting record names")
    pins.update(interop)
    # Only the effective v5 configuration can be reused across four stages.
    if (len(set(pins.values())) != len(pins) - len(history.V5_STAGES) + 1
            or not reserved.isdisjoint(pins.values())):
        raise ValueError("record reused across roles")
    receipts = {}
    for name, digest in pins.items():
        limit = SOURCE_BYTES if name == SOURCE else MAX_RECORD_BYTES
        raw = records.read(name, limit, digest)
        if name == SOURCE:
            if len(raw) != SOURCE_BYTES:
                raise ValueError("wrong standard RPM size")
            check_identity(raw, history.SOURCE)
        elif name in history.PREREQUISITES:
            receipts[name] = raw
        elif name.endswith((".log", ".config")):
            if b"\0" in raw or not raw.decode("utf-8").strip():
                raise ValueError("expected a text export")
            retirement.inventory_entry(name, raw, payload=True)
        del raw
    stages = {row["stage"]: row for row in facts["observations"]}
    for prefix, before, stopped, returned in (
        ("", "initial", "offline_recovery", "recovered"),
        ("repeat-", "restored", "repeat_rescue", "repeated"),
    ):
        inputs = {key: receipts[prefix + key + ".bin"]
                  for key in ("ordinary", "stopped-scope", "execution", "pending", "closure")}
        native.check_return(inputs, stages[before], stages[stopped], stages[returned],
                            cli=cli, reviewer=reviewer)
    return len(pins)
