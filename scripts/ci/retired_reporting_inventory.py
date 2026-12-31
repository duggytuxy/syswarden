"""Inventory the former reporter in tracked sources and unpacked package payloads.

This lexical check complements runtime and package provenance tests. It does
not execute the supplied product. Diagnostics never print matched content.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import unicodedata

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
_EXECUTABLES = {"opt/syswarden/bin/" + name for name in BINARIES}


def inventory_entry(name: str, data: bytes, *, payload: bool = False) -> dict | None:
    """Classify only known files. Never allow a reporting endpoint in a binary."""
    path = name.encode()
    if (RETIRED.search(path) or FORBIDDEN.search(path)
            or re.search(rb"(?:^|/)telemetry/abuse(?:[._/]|$)", path, re.I)):
        raise ValueError("retired product path")
    if payload and name not in _EXECUTABLES:
        # A default configuration or an install helper may also contain
        # quoted settings. Do not select the decoder by filename extension
        # or skip a file because it has a binary prefix.
        if len(data) > 8 << 20:
            raise ValueError("package entry exceeds inventory limit")
        _check_escaped(data.decode("utf-8", errors="surrogateescape"))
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


# Logs and configuration exports can contain quoted TOML keys, JSON paths
# and URL escapes. Unicode matching also covers case aliases such as dotted I.
_EXPORT_MARKERS = re.compile(
    RETIRED.pattern.decode("ascii") + "|" + FORBIDDEN.pattern.decode("ascii")
    + r"|abusereport(?:payload|timeout)|abusecachelock|initabuse\b", re.I,
)
_EXPORT_ESCAPE = re.compile(
    r"\\{1,2}(?:/|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})|%[0-9a-fA-F]{2}"
)


def _export_character(match: re.Match) -> str:
    token = match.group().lstrip("\\")
    if token == "/":
        return "/"
    value = int(token[1:], 16)
    return chr(value) if value <= 0x10ffff else match.group()


def _export_layers(text: str):
    # A quoted configuration export can itself contain a URL or escaped
    # setting name. Check each layer before the next pass can alter a
    # token boundary. Never normalize the caller's evidence or its digest.
    for _ in range(2):
        yield text
        decoded = _EXPORT_ESCAPE.sub(_export_character, text)
        if decoded == text:
            return
        text = decoded
    yield text


def _check_escaped(text: str) -> None:
    if any(_EXPORT_MARKERS.search(layer) for layer in _export_layers(text)):
        raise ValueError("retired reporting marker")


def fixture_marker(commit: str) -> bytes:
    """Derive a public synthetic value. Never supply an actual credential."""
    if type(commit) is not str or not re.fullmatch(r"[0-9a-f]{40}", commit) or commit == "0" * 40:
        raise ValueError("invalid fixture revision")
    return b"syswarden-retired-fixture-" + commit.encode("ascii")


def _encoded_fixture(text: str, marker: bytes) -> bool:
    """Look for a complete synthetic value inside hexadecimal and Base64 byte exports."""
    if marker.hex() in text.lower():
        return True
    # A JSON byte field may include bytes on either side of the marker.
    # Decode contiguous runs once, without interpreting the decoded data
    # as a document. The caller limits each signed export to 1 MiB.
    minimum = (8 * len(marker) + 5) // 6
    for match in re.finditer(r"[A-Za-z0-9+/_-]{" + str(minimum) + r",}", text):
        run = match.group().replace("-", "+").replace("_", "/").encode("ascii")
        # A binary record can have adjacent characters in the same alphabet.
        # Try each quartet alignment and discard a final incomplete sextet.
        for offset in range(min(4, len(run) - minimum + 1)):
            part = run[offset:]
            if len(part) % 4 == 1:
                part = part[:-1]
            if marker in base64.b64decode(part + b"=" * (-len(part) % 4), validate=True):
                return True
    return False


def check_fixture_absence(data: bytes, marker: bytes) -> None:
    """Screen a signed observation even when a value has lost its identifying key."""
    text = data.decode("utf-8", errors="surrogateescape")
    expected = marker.decode("ascii")
    if any(expected in layer or _encoded_fixture(layer, marker) for layer in _export_layers(text)):
        raise ValueError("synthetic reporting value retained")


def check_text_export(name: str, data: bytes) -> None:
    """Screen a private text record without modifying or quoting any bytes."""
    if (type(name) is not str or not name.endswith((".log", ".config"))
            or type(data) is not bytes or not 0 < len(data) <= 1 << 20):
        raise ValueError("invalid text export")
    try:
        text = data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise ValueError("invalid text export encoding") from None
    # Tabs and line breaks are layout. Reject bare carriage returns, terminal
    # controls, byte order marks, invisible format characters and lossy text.
    if (not text.strip() or "\ufffd" in text or any(
            not char.isprintable() and char not in "\t\n" and unicodedata.category(char) != "Zs"
            for char in text)):
        raise ValueError("empty or ambiguous text export")
    inventory_entry(name, data, payload=True)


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
