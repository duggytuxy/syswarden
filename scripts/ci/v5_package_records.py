"""Compare an independently authenticated v5 signed-header summary offline.

The caller supplies the protected digest of the original qualification output,
release and source commit. This reader compares recorded claims only. It never
opens packages, authenticates signatures, runs tools or accepts a release.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from dataclasses import asdict, fields

try:
    from scripts.ci import native_package_identity_evidence as identity
    from scripts.ci import native_package_signature_gate as gate
    from scripts.ci import native_rpm_preservation as rpm
except ModuleNotFoundError:
    import native_package_identity_evidence as identity
    import native_package_signature_gate as gate
    import native_rpm_preservation as rpm


def _object(value: object, fixed: dict, *remaining: str) -> dict:
    """Require the writer's exact fields, including integer and boolean types."""
    row = gate.exact_keys(value, set(fixed).union(remaining), "qualification record")
    identity._equal({key: row[key] for key in fixed}, fixed, "qualification fields")
    return row


def _rows(value: object, count: int) -> list:
    if type(value) is not list or len(value) != count:
        raise ValueError("unexpected qualification record count")
    return value


def _digest(value: object) -> str:
    if type(value) is not str or not gate.SHA256.fullmatch(value) or value == "0" * 64:
        raise ValueError("invalid qualification digest")
    return value


def _size(value: object, maximum: int = gate.MAX_PACKAGE_BYTES) -> int:
    if type(value) is not int or not 0 < value <= maximum:
        raise ValueError("invalid qualification size")
    return value


def _file(value: object, name: str, maximum: int = gate.MAX_PACKAGE_BYTES) -> dict:
    row = _object(value, {"name": name}, "size", "sha256")
    _size(row["size"], maximum)
    _digest(row["sha256"])
    return row


def _rpm(value: object, coordinate: identity.Coordinate, signed: dict) -> None:
    row = _object(value, {"coordinate": asdict(coordinate), "signed": signed,
                          "comparison": "observed-region-sizes-and-sha256"}, "unsigned", "preserved_content")
    original = _file(row["unsigned"], coordinate.filename)
    content = gate.exact_keys(row["preserved_content"], {f.name for f in fields(rpm.RPMContent)}, "RPM content")
    for field in ("lead_sha256", "main_header_sha256", "compressed_payload_sha256"):
        _digest(content[field])
    # RPM v4 has a 96-byte lead and an eight-byte aligned signature region.
    # Each header has a 16-byte intro, at least one index and a region trailer.
    limit = 16 + 16 * rpm.MAX_HEADER_INDEXES + rpm.MAX_HEADER_DATA_BYTES
    header = _size(content["main_header_size"], limit)
    payload = _size(content["compressed_payload_size"])
    if header < 48 or signed["sha256"] == original["sha256"]:
        raise ValueError("invalid RPM preservation claim")
    for package in (original, signed):
        region = package["size"] - 96 - header - payload
        if not 48 <= region <= limit or region % 8:
            raise ValueError("inconsistent RPM byte regions")


def _apk(value: object, coordinate: identity.Coordinate, signed: dict) -> dict:
    row = _object(value, {"coordinate": asdict(coordinate), "signed": signed, "exact_unsigned_suffix": True},
                  "unsigned", "signature_prefix", "signature_entry", "signature_sha256", "key")
    original = _file(row["unsigned"], coordinate.filename)
    prefix = _object(row["signature_prefix"], {}, "size", "sha256")
    size = _size(prefix["size"], identity.legacy.MAX_APK_SIGNATURE_PREFIX_BYTES)
    _digest(prefix["sha256"])
    _digest(row["signature_sha256"])
    if size < 18 or signed["size"] != original["size"] + size or signed["sha256"] == original["sha256"]:
        raise ValueError("inconsistent APK byte regions")
    key = gate.exact_keys(row["key"], set(identity.KEY_FIELDS), "APK key")
    path = key["public_key"]
    if type(path) is not str or not gate.SAFE_RELATIVE_KEY_PATH.fullmatch(path):
        raise ValueError("invalid APK key path")
    parts = path.split("/")
    if (type(key["id"]) is not str or not gate.KEY_ID.fullmatch(key["id"])
            or parts[0] != "native-package-keys" or any(p in (".", "..") for p in parts)
            or not re.fullmatch(r"[A-Za-z0-9._+-]+\.rsa\.pub", parts[-1])
            or row["signature_entry"] != ".SIGN.RSA256." + parts[-1]
            or key["fingerprint"] != _digest(key["public_key_sha256"])):
        raise ValueError("inconsistent APK signature identity")
    return key


def _inventory(native: dict, coordinates: tuple[identity.Coordinate, ...]) -> list[dict]:
    signed = {}
    for coordinate, item in zip(coordinates, _rows(native["artifacts"], len(coordinates)), strict=True):
        row = _object(item, {"coordinate": asdict(coordinate)}, "file")
        signed[coordinate] = _file(row["file"], coordinate.filename)
    signatures, keys = [], []
    for family, field in (("deb", "deb_signatures"), ("rpm", "rpm_transformations"), ("apk", "apk_transformations")):
        selected = [c for c in coordinates if c.family == family]
        for coordinate, item in zip(selected, _rows(native[field], len(selected)), strict=True):
            if family == "deb":
                row = _object(item, {"coordinate": asdict(coordinate)}, "file")
                signatures.append(_file(row["file"], coordinate.filename + ".asc", gate.MAX_DEB_SIGNATURE_BYTES))
            elif family == "rpm":
                _rpm(item, coordinate, signed[coordinate])
            else:
                keys.append(_apk(item, coordinate, signed[coordinate]))
    identity._equal(keys[0], keys[1], "APK verification key")
    files = [*signed.values(), *signatures]
    if len({item["sha256"] for item in files}) != len(files):
        raise ValueError("repeated package or detached signature digest")
    return [{"filename": f["name"], "size": f["size"], "sha256": f["sha256"]} for f in signed.values()]


def review_records(raw: bytes, expected_sha256: str, release: str, commit: str) -> list[dict]:
    """Return the six ordered package records only after checking both inventories."""
    if (type(raw) is not bytes or not 0 < len(raw) <= gate.MAX_JSON_BYTES
            or type(release) is not str or len(release) > len("v5.00.2147483647")
            or type(commit) is not str or not identity.COMMIT.fullmatch(commit) or commit == "0" * 40
            or hashlib.sha256(raw).hexdigest() != _digest(expected_sha256)):
        raise ValueError("invalid qualification input or external pin")
    try:
        coordinates = identity.identity_coordinates(release)
        scope = {"release": release, "release_sha": commit, "publishing": False}
        summary = _object(gate.decode_json(raw, "signed header qualification"), {
            **scope, "schema_version": 1, "profile": "syswarden-signed-native-header-qualification/v5",
            "release_acceptance": False,
        }, "native_signatures", "native_headers", "go_version", "header_report_sha256")
        _digest(summary["header_report_sha256"])
        version = summary["go_version"]
        if type(version) is not str or not re.fullmatch(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
            raise ValueError("invalid header toolchain version")
        native = _object(summary["native_signatures"], {
            **scope, "schema_version": 2, "profile": identity.SUMMARY_PROFILE, "purpose": "qualification",
            "status": "native-signatures-reverified-not-release-qualified",
            "rpm_preservation": "independently-observed-lead-header-compressed-payload",
            "native_metadata": "caller-authenticated-build-inventory",
        }, "seal_sha256", "policy_sha256", "as_of", "source_date_epoch", "artifacts",
            "deb_signatures", "rpm_transformations", "apk_transformations")
        _digest(native["seal_sha256"])
        _digest(native["policy_sha256"])
        day = gate.parse_day(native["as_of"], "qualification date")
        epoch = native["source_date_epoch"]
        if (day.isoformat() != native["as_of"] or type(epoch) is not int
                or not 0 < epoch <= (day - dt.date(1970, 1, 1)).days * 86400 + 86399):
            raise ValueError("invalid qualification date or source epoch")
        records = _inventory(native, coordinates)
        identity._equal(summary["native_headers"], {
            "schema_version": 1, "status": "generated-native-identity-verified", "release": release,
            "artifacts": records, "signature_acceptance": False, "native_installation_acceptance": False,
            "release_acceptance": False,
        }, "signed header summary")
        return records
    except (identity.IdentityEvidenceError, RecursionError) as exc:
        raise ValueError("invalid signed header qualification summary") from exc
