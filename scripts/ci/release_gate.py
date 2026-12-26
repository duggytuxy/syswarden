#!/usr/bin/env python3
"""Validate and assemble the exact SYSwarden release asset inventory."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from decimal import Decimal, InvalidOperation
from pathlib import Path, PurePosixPath
from typing import Any, Iterable


VERSION_PATTERN = re.compile(r"^v([0-9]+)\.([0-9]{2})\.([0-9]+)$")
CHECKSUM_PATTERN = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$")
BUNDLE_NAME = "syswarden-release.tar.gz"
SBOM_NAME = "syswarden-sbom.spdx.json"
COMPLIANCE_ARCHIVE_NAME = "plumber-report.zip"
PLUMBER_REPORT_NAME = "plumber-report.json"
# Plumber v0.7.9 embeds the analyzed workflows and scoring-v4 evidence.
# A measured development report is about 779 KiB. Keep separate bounded
# report and aggregate budgets; compressed size alone is not a safety limit.
PLUMBER_REPORT_MAX_UNCOMPRESSED_BYTES = 1024 * 1024
COMPLIANCE_ARCHIVE_MAX_MEMBERS = 128
COMPLIANCE_ARCHIVE_MAX_UNCOMPRESSED_BYTES = 2 * 1024 * 1024
PACKAGE_CHECKSUM_NAME = "SHA256SUMS.txt"
RELEASE_CHECKSUM_NAME = "RELEASE_SHA256SUMS.txt"
UPDATE_MANIFEST_NAME = "syswarden-update-manifest-v1.json"
UPDATE_SIGNATURE_NAME = f"{UPDATE_MANIFEST_NAME}.sig"
UPDATE_MANIFEST_TOOL = "scripts/ci/update_manifest.go"
UPDATE_PRIVATE_KEY_ENV = "SYSWARDEN_UPDATE_ED25519_PRIVATE_KEY"
FIRST_SIGNED_UPDATE_TAG = "v4.02.9"
FIRST_NATIVE_SIGNED_PACKAGE_TAG = "v4.10.0"
FIRST_BOUND_PLUMBER_REPORT_TAG = "v4.10.0"
FIRST_RHEL_PACKAGE_OWNED_TAG = "v4.10.0"
# One-release bridge for qualifying the current Linux release against its exact public predecessor.
# Delete this bridge once v4.02.8 is no longer the qualification predecessor.
HISTORICAL_LINUX_TRANSITION_TAG = "v4.02.8"
HISTORICAL_LINUX_TRANSITION_REPOSITORY = "duggytuxy/syswarden"
HISTORICAL_LINUX_TRANSITION_RELEASE_ID = 369665546
HISTORICAL_LINUX_TRANSITION_MANIFEST_SHA256 = (
    "1d706ac8e1c68742ed990899e42846594159962d57a626b59242d3e951d40424"
)
HISTORICAL_RETIRED_PACKAGE_SUFFIX = "." + "txz"
HISTORICAL_RETIRED_PACKAGE_NAME = (
    "syswarden-4.02.8" + HISTORICAL_RETIRED_PACKAGE_SUFFIX
)
HISTORICAL_LINUX_TRANSITION_MANIFEST_RECORDS = (
    (
        "syswarden_4.02.8_amd64.deb",
        "0497748e73b5ec4859a15c8f62732c6c07ce588c9a1e3198288dec79605c22b0",
    ),
    (
        "syswarden_4.02.8_arm64.deb",
        "b49802ae91d64947ac80e67df166dac2499bc152652e54e34a22592498e39d4e",
    ),
    (
        "syswarden-4.02.8-1.aarch64.rpm",
        "9a972228b7fd54aff1f043102501f74e3f5fdf94211e5279c8e8ac7ffc11f21c",
    ),
    (
        "syswarden-4.02.8-1.x86_64.rpm",
        "fdc6145fca4a8134f33533b59b18f7d2c212c412f9b242f6f7cb1c205a6947a2",
    ),
    (
        HISTORICAL_RETIRED_PACKAGE_NAME,
        "8b3b489821450b3afd74548c6db5ad92001b8a69f923e2b9a99ce550353b6e37",
    ),
    (
        "syswarden_4.02.8_aarch64.apk",
        "80a16b099d299db4053249f7bcb3d7c234ee662ad1e10e7081ae92553d13d275",
    ),
    (
        "syswarden_4.02.8_x86_64.apk",
        "c0869bcb6f9adc1e4ca191ae5f5ed7962c9c89fb2bac9a4d52c0c246b09036d4",
    ),
)
HISTORICAL_LINUX_TRANSITION_ASSETS = {
    "SHA256SUMS.txt": {
        "id": 512484364,
        "size": 655,
        "digest": "sha256:" + HISTORICAL_LINUX_TRANSITION_MANIFEST_SHA256,
    },
    "syswarden-4.02.8-1.aarch64.rpm": {
        "id": 512484365,
        "size": 11510311,
        "digest": "sha256:9a972228b7fd54aff1f043102501f74e3f5fdf94211e5279c8e8ac7ffc11f21c",
    },
    "syswarden-4.02.8-1.x86_64.rpm": {
        "id": 512484361,
        "size": 12718934,
        "digest": "sha256:fdc6145fca4a8134f33533b59b18f7d2c212c412f9b242f6f7cb1c205a6947a2",
    },
    HISTORICAL_RETIRED_PACKAGE_NAME: {
        "id": 512484362,
        "size": 7517668,
        "digest": "sha256:8b3b489821450b3afd74548c6db5ad92001b8a69f923e2b9a99ce550353b6e37",
    },
    "syswarden_4.02.8_aarch64.apk": {
        "id": 512484371,
        "size": 12229632,
        "digest": "sha256:80a16b099d299db4053249f7bcb3d7c234ee662ad1e10e7081ae92553d13d275",
    },
    "syswarden_4.02.8_amd64.deb": {
        "id": 512484391,
        "size": 12727958,
        "digest": "sha256:0497748e73b5ec4859a15c8f62732c6c07ce588c9a1e3198288dec79605c22b0",
    },
    "syswarden_4.02.8_arm64.deb": {
        "id": 512484392,
        "size": 11519454,
        "digest": "sha256:b49802ae91d64947ac80e67df166dac2499bc152652e54e34a22592498e39d4e",
    },
    "syswarden_4.02.8_x86_64.apk": {
        "id": 512484393,
        "size": 13452637,
        "digest": "sha256:c0869bcb6f9adc1e4ca191ae5f5ed7962c9c89fb2bac9a4d52c0c246b09036d4",
    },
}
SBOM_PRODUCT_MODULES = {
    "src/core/syswarden-cli/go.mod",
    "src/core/syswarden-core/go.mod",
    "src/core/syswarden-tui/go.mod",
}
# Trivy reports repository tooling as applications in a source-tree scan.
# These tools are outside the three programs shipped in the binary bundle.
SBOM_GOSEC_MODULE = "scripts/gosecscan/go.mod"
SBOM_FPM_LOCK = "scripts/ci/fpm/Gemfile.lock"
HISTORICAL_SBOM_APPLICATIONS = SBOM_PRODUCT_MODULES | {"scripts/versionctl/go.mod"}
GO_SBOM_APPLICATIONS = HISTORICAL_SBOM_APPLICATIONS | {SBOM_GOSEC_MODULE}
EXPECTED_SBOM_APPLICATIONS = GO_SBOM_APPLICATIONS | {SBOM_FPM_LOCK}
LAST_RELEASE_BEFORE_SBOM_GOSEC = "v4.10.4"

BUNDLE_FILES = {
    "bin/syswarden-cli",
    "bin/syswarden-core",
    "bin/syswarden-tui",
    "signatures.json",
}


class ReleaseGateError(ValueError):
    """Raised when release evidence is incomplete or inconsistent."""


def parse_tag(tag: str) -> str:
    match = VERSION_PATTERN.fullmatch(tag)
    if match is None:
        raise ReleaseGateError(
            f"invalid release tag {tag!r}; expected vMAJOR.MINOR.PATCH with a two-digit minor"
        )
    return tag[1:]


def tag_components(tag: str) -> tuple[int, int, int]:
    match = VERSION_PATTERN.fullmatch(tag)
    if match is None:
        parse_tag(tag)
        raise AssertionError("unreachable")
    return tuple(int(component) for component in match.groups())


def signed_update_required(tag: str) -> bool:
    return tag_components(tag) >= tag_components(FIRST_SIGNED_UPDATE_TAG)


def native_package_signatures_required(tag: str) -> bool:
    return tag_components(tag) >= tag_components(FIRST_NATIVE_SIGNED_PACKAGE_TAG)


def rhel_package_owned_required(tag: str) -> bool:
    version = tag_components(tag)
    return version[0] == 4 and version >= tag_components(FIRST_RHEL_PACKAGE_OWNED_TAG)


def bound_plumber_report_required(tag: str) -> bool:
    return tag_components(tag) >= tag_components(FIRST_BOUND_PLUMBER_REPORT_TAG)


def package_names(version: str) -> list[str]:
    """Return the unsigned build inventory in update-manifest identity order."""
    identities = ["syswarden"]
    if tag_components(f"v{version}")[0] >= 5:
        identities.append("syswarden-base")
    names: list[str] = []
    for identity in identities:
        names.extend(
            [
                f"{identity}_{version}_amd64.deb",
                f"{identity}-{version}-1.x86_64.rpm",
                f"{identity}_{version}_x86_64.apk",
            ]
        )
    return names


def _require_supported_publication(tag: str) -> None:
    # A six-package build inventory is not publication authority. The current
    # release evidence binds only one native package identity per format.
    if tag_components(tag)[0] >= 5:
        raise ReleaseGateError(
            "v5 and later release publication requires identity-bound native "
            "signature proofs; only unsigned package inventory validation is supported"
        )


def deb_signature_name(version: str) -> str:
    return f"syswarden_{version}_amd64.deb.asc"


def rhel_package_owned_name(version: str) -> str:
    return f"syswarden-{version}-1.rhelpo.x86_64.rpm"


def validate_rhel_package_owned_rpm(path: Path, version: str) -> None:
    expected_name = rhel_package_owned_name(version)
    if path.name != expected_name:
        raise ReleaseGateError(
            "RHEL package-owned RPM filename is not canonical"
        )
    regular_nonempty_file(path, "RHEL package-owned RPM")


def validate_deb_signature(path: Path) -> None:
    regular_nonempty_file(path, "DEB detached signature")
    try:
        from scripts.ci import native_package_signature_gate
    except ModuleNotFoundError:
        import native_package_signature_gate
    try:
        native_package_signature_gate.validate_detached_signature_container(
            path.read_bytes()
        )
    except native_package_signature_gate.SignatureGateError as exc:
        raise ReleaseGateError(f"DEB detached signature is invalid: {exc}") from exc


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def regular_nonempty_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ReleaseGateError(f"{label} is not a regular file: {path}")
    if path.stat().st_size == 0:
        raise ReleaseGateError(f"{label} is empty: {path}")


def directory_files(directory: Path, label: str) -> list[Path]:
    if directory.is_symlink() or not directory.is_dir():
        raise ReleaseGateError(f"{label} directory is missing: {directory}")
    files: list[Path] = []
    for entry in sorted(directory.rglob("*")):
        if entry.is_symlink():
            raise ReleaseGateError(f"{label} contains a symbolic link: {entry}")
        if entry.is_file():
            regular_nonempty_file(entry, label)
            files.append(entry)
        elif not entry.is_dir():
            raise ReleaseGateError(f"{label} contains an unsupported entry: {entry}")
    return files


def exact_root_files(directory: Path, expected: Iterable[str], label: str) -> None:
    files = directory_files(directory, label)
    actual = {path.relative_to(directory).as_posix() for path in files}
    expected_set = set(expected)
    if actual != expected_set:
        missing = sorted(expected_set - actual)
        unexpected = sorted(actual - expected_set)
        raise ReleaseGateError(
            f"{label} inventory mismatch; missing={missing}, unexpected={unexpected}"
        )


def parse_checksum_manifest(path: Path) -> dict[str, str]:
    regular_nonempty_file(path, "checksum manifest")
    records: dict[str, str] = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = CHECKSUM_PATTERN.fullmatch(line)
        if match is None:
            raise ReleaseGateError(
                f"invalid checksum record at {path}:{line_number}: {line!r}"
            )
        digest, name = match.groups()
        if name in records:
            raise ReleaseGateError(f"duplicate checksum entry for {name} in {path}")
        records[name] = digest
    return records


def validate_manifest(directory: Path, manifest_name: str, expected_names: set[str]) -> None:
    records = parse_checksum_manifest(directory / manifest_name)
    if set(records) != expected_names:
        raise ReleaseGateError(
            f"{manifest_name} inventory mismatch; expected={sorted(expected_names)}, "
            f"actual={sorted(records)}"
        )
    for name, expected_digest in records.items():
        path = directory / name
        regular_nonempty_file(path, f"asset listed by {manifest_name}")
        actual_digest = sha256(path)
        if actual_digest != expected_digest:
            raise ReleaseGateError(
                f"checksum mismatch for {name}: expected {expected_digest}, got {actual_digest}"
            )


def validate_packages(directory: Path, version: str) -> list[str]:
    names = package_names(version)
    expected = set(names) | {PACKAGE_CHECKSUM_NAME}
    exact_root_files(directory, expected, "package artifact")
    validate_manifest(directory, PACKAGE_CHECKSUM_NAME, set(names))
    return names


def _strict_json_file(path: Path, label: str, *, max_mib: int = 1) -> Any:
    regular_nonempty_file(path, label)
    if path.stat().st_size > max_mib * 1024 * 1024:
        raise ReleaseGateError(f"{label} exceeds the {max_mib} MiB limit: {path}")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ReleaseGateError(f"{label} contains duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ReleaseGateError(f"{label} contains non-finite number {value!r}")

    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseGateError(f"cannot read {label} {path}: {exc}") from exc


def _write_exclusive_file(path: Path, content: bytes, label: str) -> None:
    if not content:
        raise ReleaseGateError(f"refusing to write empty {label}")
    if path.exists() or path.is_symlink():
        raise ReleaseGateError(f"{label} output already exists: {path}")
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ReleaseGateError(f"{label} output parent is not a real directory: {parent}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise ReleaseGateError(f"cannot create {label} output {path}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        try:
            path.unlink()
        except OSError:
            pass
        raise ReleaseGateError(f"cannot write {label} output {path}: {exc}") from exc


def _require_unused_output(path: Path, label: str) -> None:
    if path.exists() or path.is_symlink():
        raise ReleaseGateError(f"{label} output already exists: {path}")
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise ReleaseGateError(
            f"{label} output parent is not a real directory: {path.parent}"
        )


def normalize_v4028_linux_packages(
    *,
    repository: str,
    release_id: int,
    tag: str,
    source_manifest: Path,
    asset_metadata: Path,
    packages: Path,
    output_manifest: Path,
    provenance_output: Path,
) -> dict[str, Any]:
    """Derive the one-time Linux checksum view from the exact v4.02.8 release."""

    if repository != HISTORICAL_LINUX_TRANSITION_REPOSITORY:
        raise ReleaseGateError("historical package transition repository is not canonical")
    if release_id != HISTORICAL_LINUX_TRANSITION_RELEASE_ID:
        raise ReleaseGateError("historical package transition release ID is not exact")
    if tag != HISTORICAL_LINUX_TRANSITION_TAG:
        raise ReleaseGateError(
            "historical package transition is restricted to exact v4.02.8 evidence"
        )

    source_manifest = source_manifest.absolute()
    asset_metadata = asset_metadata.absolute()
    packages = packages.absolute()
    output_manifest = output_manifest.absolute()
    provenance_output = provenance_output.absolute()
    if source_manifest == asset_metadata:
        raise ReleaseGateError("historical manifest and asset metadata must be distinct files")
    regular_nonempty_file(source_manifest, "historical package checksum manifest")
    if source_manifest.stat().st_size != HISTORICAL_LINUX_TRANSITION_ASSETS[
        PACKAGE_CHECKSUM_NAME
    ]["size"]:
        raise ReleaseGateError("historical package checksum manifest size is not exact")
    source_manifest_sha256 = sha256(source_manifest)
    if source_manifest_sha256 != HISTORICAL_LINUX_TRANSITION_MANIFEST_SHA256:
        raise ReleaseGateError("historical package checksum manifest digest is not exact")

    source_records = parse_checksum_manifest(source_manifest)
    expected_source_records = dict(HISTORICAL_LINUX_TRANSITION_MANIFEST_RECORDS)
    if source_records != expected_source_records:
        raise ReleaseGateError("historical package checksum records are not exact")

    metadata_document = _strict_json_file(
        asset_metadata, "historical public release asset metadata"
    )
    if not isinstance(metadata_document, list) or not metadata_document:
        raise ReleaseGateError("historical public release asset metadata must be an array")
    metadata_by_name: dict[str, dict[str, Any]] = {}
    metadata_ids: set[int] = set()
    for index, record in enumerate(metadata_document):
        if not isinstance(record, dict) or set(record) != {
            "digest",
            "id",
            "name",
            "size",
            "state",
        }:
            raise ReleaseGateError(
                f"historical public release asset metadata record {index} is not exact"
            )
        name = record["name"]
        asset_id = record["id"]
        size = record["size"]
        if (
            not isinstance(name, str)
            or not name
            or type(asset_id) is not int
            or asset_id <= 0
            or type(size) is not int
            or size <= 0
            or record["state"] != "uploaded"
            or not isinstance(record["digest"], str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", record["digest"]) is None
        ):
            raise ReleaseGateError(
                f"historical public release asset metadata record {index} is invalid"
            )
        if name in metadata_by_name or asset_id in metadata_ids:
            raise ReleaseGateError("historical public release asset metadata is ambiguous")
        metadata_by_name[name] = record
        metadata_ids.add(asset_id)

    package_suffixes = (".deb", ".rpm", ".apk", HISTORICAL_RETIRED_PACKAGE_SUFFIX)
    public_package_names = {
        name
        for name in metadata_by_name
        if name.startswith("syswarden") and name.endswith(package_suffixes)
    }
    expected_public_package_names = set(expected_source_records)
    if public_package_names != expected_public_package_names:
        raise ReleaseGateError(
            "historical public package asset inventory is not exactly seven packages"
        )
    expected_asset_names = expected_public_package_names | {PACKAGE_CHECKSUM_NAME}
    for name in sorted(expected_asset_names):
        record = metadata_by_name.get(name)
        expected = HISTORICAL_LINUX_TRANSITION_ASSETS.get(name)
        if record is None or expected is None:
            raise ReleaseGateError(f"historical public release asset is missing: {name}")
        if any(record[field] != expected[field] for field in ("id", "size", "digest")):
            raise ReleaseGateError(
                f"historical public release asset identity changed: {name}"
            )

    linux_names = package_names(HISTORICAL_LINUX_TRANSITION_TAG.removeprefix("v"))
    exact_root_files(packages, linux_names, "historical Linux package artifact")
    for name in linux_names:
        actual_digest = sha256(packages / name)
        if actual_digest != expected_source_records[name]:
            raise ReleaseGateError(f"historical Linux package checksum mismatch: {name}")

    if output_manifest.parent != packages or output_manifest.name != PACKAGE_CHECKSUM_NAME:
        raise ReleaseGateError(
            "derived Linux checksum manifest must be the exact package-directory SHA256SUMS.txt"
        )
    if provenance_output.parent == packages:
        raise ReleaseGateError(
            "historical transition provenance must remain outside the package directory"
        )
    if len(
        {
            source_manifest,
            asset_metadata,
            output_manifest,
            provenance_output,
        }
    ) != 4:
        raise ReleaseGateError("historical transition inputs and outputs must be distinct")
    _require_unused_output(output_manifest, "derived Linux checksum manifest")
    _require_unused_output(provenance_output, "historical transition provenance")
    derived_content = "".join(
        f"{expected_source_records[name]}  {name}\n" for name in linux_names
    ).encode("utf-8")
    derived_sha256 = hashlib.sha256(derived_content).hexdigest()

    selected_package_assets = [
        {
            "digest": metadata_by_name[name]["digest"],
            "id": metadata_by_name[name]["id"],
            "name": name,
            "size": metadata_by_name[name]["size"],
        }
        for name in sorted(expected_public_package_names)
    ]
    provenance: dict[str, Any] = {
        "derived_linux_manifest": {
            "name": PACKAGE_CHECKSUM_NAME,
            "package_count": len(linux_names),
            "sha256": derived_sha256,
        },
        "repository": repository,
        "release_id": release_id,
        "schema": "syswarden-historical-linux-package-transition/v1",
        "source_manifest": {
            "asset_id": metadata_by_name[PACKAGE_CHECKSUM_NAME]["id"],
            "asset_digest": metadata_by_name[PACKAGE_CHECKSUM_NAME]["digest"],
            "asset_size": metadata_by_name[PACKAGE_CHECKSUM_NAME]["size"],
            "name": PACKAGE_CHECKSUM_NAME,
            "package_count": len(expected_source_records),
            "sha256": source_manifest_sha256,
        },
        "source_package_assets": selected_package_assets,
        "source_tag": tag,
    }
    provenance_content = (
        json.dumps(provenance, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    provenance_sha256 = hashlib.sha256(provenance_content).hexdigest()

    created_outputs: list[Path] = []
    try:
        _write_exclusive_file(
            provenance_output, provenance_content, "historical transition provenance"
        )
        created_outputs.append(provenance_output)
        _write_exclusive_file(
            output_manifest, derived_content, "derived Linux checksum manifest"
        )
        created_outputs.append(output_manifest)
        if sha256(output_manifest) != derived_sha256:
            raise ReleaseGateError(
                "derived Linux checksum manifest changed after publication"
            )
        if sha256(provenance_output) != provenance_sha256:
            raise ReleaseGateError(
                "historical transition provenance changed after publication"
            )
        validate_packages(packages, HISTORICAL_LINUX_TRANSITION_TAG.removeprefix("v"))
    except (OSError, ReleaseGateError):
        for created_output in reversed(created_outputs):
            try:
                created_output.unlink()
            except FileNotFoundError:
                pass
        raise
    provenance["provenance_sha256"] = provenance_sha256
    return provenance


def normalize_archive_name(raw_name: str) -> str:
    name = raw_name
    while name.startswith("./"):
        name = name[2:]
    path = PurePosixPath(name)
    if (
        not name
        or "\\" in name
        or re.match(r"^[A-Za-z]:", name) is not None
        or path.is_absolute()
        or ".." in path.parts
    ):
        raise ReleaseGateError(f"unsafe bundle entry: {raw_name!r}")
    return path.as_posix()


def validate_bundle(path: Path) -> None:
    regular_nonempty_file(path, "release bundle")
    files: set[str] = set()
    try:
        with tarfile.open(path, mode="r:gz") as archive:
            for member in archive.getmembers():
                name = normalize_archive_name(member.name)
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ReleaseGateError(
                        f"release bundle contains a non-regular entry: {member.name}"
                    )
                if member.size <= 0:
                    raise ReleaseGateError(f"release bundle contains an empty file: {member.name}")
                if name in files:
                    raise ReleaseGateError(f"release bundle contains duplicate file {name}")
                files.add(name)
    except (tarfile.TarError, OSError) as exc:
        raise ReleaseGateError(f"cannot read release bundle {path}: {exc}") from exc
    if files != BUNDLE_FILES:
        raise ReleaseGateError(
            f"release bundle inventory mismatch; missing={sorted(BUNDLE_FILES - files)}, "
            f"unexpected={sorted(files - BUNDLE_FILES)}"
        )


def release_sbom_requires_gosec(tag: str) -> bool:
    return tag_components(tag) > tag_components(LAST_RELEASE_BEFORE_SBOM_GOSEC)


def sbom_applications(path: Path) -> list[str]:
    """Read pinned Trivy applications, preserving duplicates for exact comparison."""
    document = _strict_json_file(path, "SPDX SBOM", max_mib=4)
    if not isinstance(document, dict):
        raise ReleaseGateError("SPDX SBOM root must be a JSON object")
    spdx_version = document.get("spdxVersion")
    if spdx_version != "SPDX-2.3":
        raise ReleaseGateError("SPDX SBOM must use SPDX-2.3")
    if document.get("SPDXID") != "SPDXRef-DOCUMENT":
        raise ReleaseGateError("SPDX SBOM has no SPDXRef-DOCUMENT identifier")
    packages = document.get("packages")
    if not isinstance(packages, list) or not packages:
        raise ReleaseGateError("SPDX SBOM contains no package inventory")
    creation = document.get("creationInfo")
    creators = creation.get("creators") if isinstance(creation, dict) else None
    if not isinstance(creators, list) or "Tool: trivy-0.70.0" not in creators:
        raise ReleaseGateError("SPDX SBOM was not generated by pinned Trivy 0.70.0")
    applications = [
        package.get("name")
        for package in packages
        if isinstance(package, dict)
        and package.get("primaryPackagePurpose") == "APPLICATION"
    ]
    if not all(isinstance(name, str) for name in applications):
        raise ReleaseGateError("SPDX application names must be strings")
    return sorted(applications)


def validate_sbom(path: Path, *, includes_gosec: bool = True) -> None:
    if not isinstance(includes_gosec, bool):
        raise ReleaseGateError("SPDX inventory selection requires a boolean")
    expected = EXPECTED_SBOM_APPLICATIONS if includes_gosec else HISTORICAL_SBOM_APPLICATIONS
    applications = sbom_applications(path)
    if applications != sorted(expected):
        raise ReleaseGateError(
            "SPDX application inventory mismatch; "
            f"expected={sorted(expected)}, actual={applications}"
        )


def write_compliance_archive(
    source: Path,
    destination: Path,
    *,
    repository: Path | None = None,
    expected_commit: str | None = None,
) -> None:
    files = directory_files(source, "Plumber report artifact")
    if not files:
        raise ReleaseGateError("Plumber report artifact contains no report files")
    with zipfile.ZipFile(
        destination, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for path in files:
            relative = path.relative_to(source).as_posix()
            info = zipfile.ZipInfo(relative, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    regular_nonempty_file(destination, "Plumber report archive")
    validate_compliance_archive(
        destination,
        repository=repository,
        expected_commit=expected_commit,
    )


def _strict_plumber_report(content: bytes) -> dict[str, Any]:
    label = "Plumber report"

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ReleaseGateError(f"{label} contains duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ReleaseGateError(f"{label} contains non-finite number {value!r}")

    def parse_finite_decimal(value: str) -> Decimal:
        try:
            number = Decimal(value)
        except InvalidOperation as exc:
            raise ReleaseGateError(
                f"{label} contains invalid number {value!r}"
            ) from exc
        if not number.is_finite():
            raise ReleaseGateError(f"{label} contains non-finite number {value!r}")
        return number

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseGateError(f"{label} is not strict UTF-8: {exc}") from exc
    try:
        document = json.loads(
            text,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
            parse_float=parse_finite_decimal,
        )
    except json.JSONDecodeError as exc:
        raise ReleaseGateError(f"{label} is not strict JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ReleaseGateError(f"{label} root must be a JSON object")
    return document


def _validate_plumber_verdict(report: dict[str, Any]) -> None:
    def exact_finite_numeric_100(value: Any) -> bool:
        if type(value) is int:
            return value == 100
        if isinstance(value, Decimal):
            return value.is_finite() and value == Decimal(100)
        return False

    if report.get("passed") is not True:
        raise ReleaseGateError("Plumber report must declare passed exactly true")
    if report.get("ciValid") is not True:
        raise ReleaseGateError("Plumber report must declare ciValid exactly true")
    if report.get("ciMissing") is not False:
        raise ReleaseGateError("Plumber report must declare ciMissing exactly false")
    if not exact_finite_numeric_100(report.get("minPoints")):
        raise ReleaseGateError("Plumber report minPoints must be finite numeric 100")
    if report.get("threshold") is not None:
        raise ReleaseGateError("Plumber report threshold must be absent or exactly null")

    score = report.get("plumberScore")
    if not isinstance(score, dict):
        raise ReleaseGateError("Plumber report plumberScore must be a JSON object")
    if score.get("score") != "A":
        raise ReleaseGateError("Plumber report score must be exactly A")
    final_points = score.get("finalPoints")
    if not exact_finite_numeric_100(final_points):
        raise ReleaseGateError("Plumber report finalPoints must be finite numeric 100")

    counts = score.get("counts")
    if not isinstance(counts, dict):
        raise ReleaseGateError("Plumber report counts must be a JSON object")
    for severity in ("critical", "high", "medium", "low"):
        count = counts.get(severity)
        if type(count) is not int or count != 0:
            raise ReleaseGateError(
                f"Plumber report {severity} count must be exact integer 0"
            )


def _validate_plumber_provenance(
    report: dict[str, Any], repository: Path, expected_commit: str
) -> None:
    if re.fullmatch(r"[0-9a-f]{40}", expected_commit) is None:
        raise ReleaseGateError(
            f"invalid expected Plumber commit SHA: {expected_commit!r}"
        )
    if report.get("headCommitSha") != expected_commit:
        raise ReleaseGateError(
            "Plumber report headCommitSha does not match the exact release commit"
        )
    if (
        "dataCollectionDegraded" in report
        and report.get("dataCollectionDegraded") is not False
    ):
        raise ReleaseGateError("Plumber report data collection must not be degraded")
    for field in ("degradedReasons", "warnings", "partialControls"):
        if field in report and report.get(field) != []:
            raise ReleaseGateError(
                f"Plumber report {field} must be absent or an empty array"
            )

    branch_result = report.get("branchProtectionResult")
    if (
        not isinstance(branch_result, dict)
        or branch_result.get("enabled") is not True
        or branch_result.get("status") != "passed"
    ):
        raise ReleaseGateError(
            "Plumber branch protection result must be enabled and passed"
        )
    branch_data = branch_result.get("data")
    if (
        not isinstance(branch_data, list)
        or not branch_data
        or any(
            not isinstance(branch, dict)
            or branch.get("protectionDetailsKnown") is not True
            for branch in branch_data
        )
    ):
        raise ReleaseGateError(
            "Plumber branch protection details must be complete for every branch"
        )
    branch_metrics = branch_result.get("metrics")
    if not isinstance(branch_metrics, dict):
        raise ReleaseGateError("Plumber branch protection metrics are missing")
    required_metrics = {
        "branchesToProtect": lambda value: type(value) is int and value >= 1,
        "nonCompliantBranches": lambda value: type(value) is int and value == 0,
        "projectsCorrectlyProtected": lambda value: type(value) is int and value >= 1,
    }
    for metric, predicate in required_metrics.items():
        if not predicate(branch_metrics.get(metric)):
            raise ReleaseGateError(
                f"Plumber branch protection metric {metric} is not release-ready"
            )

    workflow_root = repository.resolve() / ".github" / "workflows"
    if workflow_root.is_symlink() or not workflow_root.is_dir():
        raise ReleaseGateError("repository GitHub workflow directory is unsafe or missing")
    expected_workflows: dict[str, str] = {}
    for workflow in sorted(workflow_root.iterdir(), key=lambda item: item.name):
        if workflow.suffix not in {".yml", ".yaml"}:
            continue
        if workflow.is_symlink() or not workflow.is_file():
            raise ReleaseGateError(
                f"repository workflow is not a regular file: {workflow.name}"
            )
        try:
            expected_workflows[
                f".github/workflows/{workflow.name}"
            ] = workflow.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ReleaseGateError(
                f"cannot read repository workflow {workflow.name}: {exc}"
            ) from exc
    if not expected_workflows:
        raise ReleaseGateError("repository contains no GitHub workflows")

    analyzed = report.get("analyzedCiConfig")
    if not isinstance(analyzed, dict) or set(analyzed) != {"workflows"}:
        raise ReleaseGateError(
            "Plumber report analyzedCiConfig must contain exactly workflows"
        )
    workflows = analyzed.get("workflows")
    if not isinstance(workflows, list):
        raise ReleaseGateError("Plumber report workflows must be an array")
    actual_workflows: dict[str, str] = {}
    for entry in workflows:
        if not isinstance(entry, dict) or set(entry) != {"path", "content"}:
            raise ReleaseGateError(
                "each Plumber workflow must contain exactly path and content"
            )
        workflow_path = entry.get("path")
        workflow_content = entry.get("content")
        if (
            not isinstance(workflow_path, str)
            or not workflow_path
            or not isinstance(workflow_content, str)
        ):
            raise ReleaseGateError("Plumber workflow path or content is invalid")
        if workflow_path not in expected_workflows:
            raise ReleaseGateError(
                f"Plumber report contains unexpected workflow path {workflow_path!r}"
            )
        if workflow_path in actual_workflows:
            raise ReleaseGateError(
                f"Plumber report contains duplicate workflow {workflow_path}"
            )
        actual_workflows[workflow_path] = workflow_content
    if actual_workflows != expected_workflows:
        raise ReleaseGateError(
            "Plumber report workflow inventory or content does not match the exact checkout"
        )


def validate_compliance_archive(
    path: Path,
    *,
    repository: Path | None = None,
    expected_commit: str | None = None,
) -> None:
    regular_nonempty_file(path, "Plumber report archive")
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if not members:
                raise ReleaseGateError("Plumber report archive contains no native report")
            if len(members) > COMPLIANCE_ARCHIVE_MAX_MEMBERS:
                raise ReleaseGateError(
                    "Plumber report archive exceeds the 128-entry limit"
                )
            if (
                sum(member.file_size for member in members)
                > COMPLIANCE_ARCHIVE_MAX_UNCOMPRESSED_BYTES
            ):
                raise ReleaseGateError(
                    "Plumber report archive exceeds the two-megabyte "
                    "aggregate uncompressed size limit"
                )
            entries: dict[str, bool] = {}
            report_member: zipfile.ZipInfo | None = None
            for member in members:
                name = normalize_archive_name(member.filename)
                if name in entries:
                    raise ReleaseGateError(
                        f"Plumber report archive contains duplicate entry {name}"
                    )
                is_directory = member.is_dir()
                for existing_name, existing_is_directory in entries.items():
                    if (
                        name.startswith(existing_name + "/")
                        and not existing_is_directory
                    ) or (
                        existing_name.startswith(name + "/")
                        and not is_directory
                    ):
                        raise ReleaseGateError(
                            "Plumber report archive contains a file/descendant "
                            f"path conflict: {name} and {existing_name}"
                        )
                entries[name] = is_directory
                if member.create_system == 3:
                    member_type = stat.S_IFMT(member.external_attr >> 16)
                    expected_types = (
                        (0, stat.S_IFDIR)
                        if is_directory
                        else (0, stat.S_IFREG)
                    )
                    if member_type not in expected_types:
                        raise ReleaseGateError(
                            "Plumber report archive contains a non-regular entry: "
                            f"{member.filename}"
                        )
                if is_directory:
                    continue
                if member.file_size <= 0:
                    raise ReleaseGateError(
                        f"Plumber report archive contains an empty entry: {member.filename}"
                    )
                if PurePosixPath(name).name == PLUMBER_REPORT_NAME:
                    if name != PLUMBER_REPORT_NAME or report_member is not None:
                        raise ReleaseGateError(
                            "Plumber report archive must contain exactly one root "
                            f"{PLUMBER_REPORT_NAME}"
                        )
                    report_member = member
            if not entries:
                raise ReleaseGateError("Plumber report archive contains no native report file")
            if report_member is None:
                raise ReleaseGateError(
                    f"Plumber report archive must contain one root {PLUMBER_REPORT_NAME}"
                )
            if report_member.file_size > PLUMBER_REPORT_MAX_UNCOMPRESSED_BYTES:
                raise ReleaseGateError(
                    "Plumber report exceeds the 1-MiB uncompressed size limit"
                )
            bad_member = archive.testzip()
            if bad_member is not None:
                raise ReleaseGateError(
                    f"Plumber report archive failed CRC validation at {bad_member}"
                )
            with archive.open(report_member) as stream:
                report_content = stream.read(
                    PLUMBER_REPORT_MAX_UNCOMPRESSED_BYTES + 1
                )
            if len(report_content) > PLUMBER_REPORT_MAX_UNCOMPRESSED_BYTES:
                raise ReleaseGateError(
                    "Plumber report exceeds the 1-MiB uncompressed size limit"
                )
            report = _strict_plumber_report(report_content)
            _validate_plumber_verdict(report)
            if (repository is None) != (expected_commit is None):
                raise ReleaseGateError(
                    "Plumber provenance validation requires repository and expected commit together"
                )
            if repository is not None and expected_commit is not None:
                _validate_plumber_provenance(report, repository, expected_commit)
    except zipfile.BadZipFile as exc:
        raise ReleaseGateError(f"invalid Plumber report archive: {exc}") from exc


def release_notes(repository: Path, tag: str) -> str:
    path = repository / "changelog.md"
    try:
        content = path.read_text(encoding="utf-8-sig").replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReleaseGateError(f"cannot read changelog.md: {exc}") from exc
    lines = content.splitlines()
    expected_heading = f"# Release {tag}"
    if not lines or lines[0] != expected_heading:
        actual = lines[0] if lines else ""
        raise ReleaseGateError(
            f"changelog first heading is {actual!r}; expected {expected_heading!r}"
        )
    try:
        separator = lines.index("---", 1)
    except ValueError as exc:
        raise ReleaseGateError("changelog first release block has no exact --- separator") from exc
    block = lines[:separator]
    if not any(line.startswith("### ") for line in block[1:]):
        raise ReleaseGateError("changelog first release block has no ### section")
    if not any(line.startswith("- ") and line[2:].strip() for line in block[1:]):
        raise ReleaseGateError("changelog first release block has no non-empty bullet")
    evidence = [
        "",
        "## RELEASE EVIDENCE",
        "- Package integrity is recorded in `SHA256SUMS.txt`.",
        "- The complete release inventory is recorded in `RELEASE_SHA256SUMS.txt`.",
        "- The SPDX SBOM is attached as `syswarden-sbom.spdx.json`.",
        "- The native Plumber compliance report is preserved in `plumber-report.zip`.",
        "- GitHub build provenance attestations cover the exact published asset inventory.",
    ]
    if signed_update_required(tag):
        evidence.append(
            "- The updater package set is bound by the authenticated "
            "`syswarden-update-manifest-v1.json` and detached Ed25519 signature."
        )
    return "\n".join(block + evidence) + "\n"


def ensure_empty_output(directory: Path) -> None:
    if directory.exists():
        if directory.is_symlink() or not directory.is_dir():
            raise ReleaseGateError(f"release output is not a directory: {directory}")
        if any(directory.iterdir()):
            raise ReleaseGateError(f"release output must be empty: {directory}")
    else:
        directory.mkdir(parents=True)


def write_checksum_manifest(directory: Path, names: Iterable[str], output_name: str) -> None:
    lines = [f"{sha256(directory / name)}  {name}" for name in sorted(names)]
    (directory / output_name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_signed_update_manifest(
    repository: Path,
    tag: str,
    packages: Path,
    manifest_path: Path,
    signature_path: Path,
) -> None:
    regular_nonempty_file(manifest_path, "signed update manifest")
    regular_nonempty_file(signature_path, "signed update manifest signature")
    environment = os.environ.copy()
    environment.pop(UPDATE_PRIVATE_KEY_ENV, None)
    environment["GOFLAGS"] = "-mod=readonly"
    command = [
        "go",
        "run",
        f"./{UPDATE_MANIFEST_TOOL}",
        "verify",
        "--repository",
        str(repository),
        "--tag",
        tag,
        "--packages",
        str(packages),
        "--manifest",
        str(manifest_path),
        "--signature",
        str(signature_path),
    ]
    try:
        result = subprocess.run(
            command,
            cwd=repository,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseGateError(f"cannot execute signed update manifest verifier: {exc}") from exc
    if result.returncode != 0:
        diagnostic = result.stderr.strip() or "verifier exited unsuccessfully"
        raise ReleaseGateError(f"signed update manifest verification failed: {diagnostic}")


def prepare(args: argparse.Namespace) -> None:
    _require_supported_publication(args.tag)
    repository = args.repository.resolve()
    version = parse_tag(args.tag)
    expected_plumber_commit = getattr(args, "expected_plumber_commit", None)
    packages = args.packages.resolve()
    bundle_dir = args.bundle.resolve()
    sbom_dir = args.sbom.resolve()
    compliance = args.compliance.resolve()
    output = args.output.resolve()
    notes_output = args.notes_output.resolve()

    package_assets = validate_packages(packages, version)

    native_signature_assets: list[str] = []
    if native_package_signatures_required(args.tag):
        signature_path = getattr(args, "deb_signature", None)
        if signature_path is None:
            raise ReleaseGateError(
                f"DEB detached signature is required for {args.tag}"
            )
        signature_path = signature_path.resolve()
        if signature_path.name != deb_signature_name(version):
            raise ReleaseGateError("DEB detached signature filename is not canonical")
        validate_deb_signature(signature_path)
        native_signature_assets = [signature_path.name]

    rhel_package_owned_assets: list[str] = []
    if rhel_package_owned_required(args.tag):
        package_path = getattr(args, "rhel_package_owned_rpm", None)
        if package_path is None:
            raise ReleaseGateError(
                f"RHEL package-owned RPM is required for {args.tag}"
            )
        package_path = package_path.resolve()
        validate_rhel_package_owned_rpm(package_path, version)
        rhel_package_owned_assets = [package_path.name]

    signed_assets: list[str] = []
    if signed_update_required(args.tag):
        update_manifest_directory = getattr(args, "update_manifest_dir", None)
        if update_manifest_directory is None:
            raise ReleaseGateError(
                f"signed update manifest directory is required for {args.tag}"
            )
        update_manifest_directory = update_manifest_directory.resolve()
        exact_root_files(
            update_manifest_directory,
            {UPDATE_MANIFEST_NAME, UPDATE_SIGNATURE_NAME},
            "signed update manifest artifact",
        )
        verify_signed_update_manifest(
            repository,
            args.tag,
            packages,
            update_manifest_directory / UPDATE_MANIFEST_NAME,
            update_manifest_directory / UPDATE_SIGNATURE_NAME,
        )
        signed_assets = [UPDATE_MANIFEST_NAME, UPDATE_SIGNATURE_NAME]

    exact_root_files(bundle_dir, {BUNDLE_NAME}, "bundle artifact")
    exact_root_files(sbom_dir, {SBOM_NAME}, "SBOM artifact")
    bundle = bundle_dir / BUNDLE_NAME
    sbom = sbom_dir / SBOM_NAME
    validate_bundle(bundle)
    validate_sbom(sbom, includes_gosec=release_sbom_requires_gosec(args.tag))
    ensure_empty_output(output)

    for name in package_assets + [PACKAGE_CHECKSUM_NAME]:
        shutil.copyfile(packages / name, output / name)
    if native_signature_assets:
        shutil.copyfile(args.deb_signature.resolve(), output / native_signature_assets[0])
    if rhel_package_owned_assets:
        shutil.copyfile(
            args.rhel_package_owned_rpm.resolve(),
            output / rhel_package_owned_assets[0],
        )
    shutil.copyfile(bundle, output / BUNDLE_NAME)
    shutil.copyfile(sbom, output / SBOM_NAME)
    if bound_plumber_report_required(args.tag) and expected_plumber_commit is None:
        raise ReleaseGateError(
            f"expected Plumber commit SHA is required for {args.tag}"
        )
    write_compliance_archive(
        compliance,
        output / COMPLIANCE_ARCHIVE_NAME,
        repository=repository if bound_plumber_report_required(args.tag) else None,
        expected_commit=(
            expected_plumber_commit
            if bound_plumber_report_required(args.tag)
            else None
        ),
    )
    if signed_assets:
        update_manifest_directory = args.update_manifest_dir.resolve()
        for name in signed_assets:
            shutil.copyfile(update_manifest_directory / name, output / name)

    inventory_without_release_manifest = set(package_assets) | {
        PACKAGE_CHECKSUM_NAME,
        BUNDLE_NAME,
        SBOM_NAME,
        COMPLIANCE_ARCHIVE_NAME,
    } | set(signed_assets)
    inventory_without_release_manifest |= set(native_signature_assets)
    inventory_without_release_manifest |= set(rhel_package_owned_assets)
    write_checksum_manifest(
        output, inventory_without_release_manifest, RELEASE_CHECKSUM_NAME
    )
    verify_assets(
        output,
        args.tag,
        repository,
        expected_plumber_commit=expected_plumber_commit,
    )

    notes = release_notes(repository, args.tag)
    notes_output.parent.mkdir(parents=True, exist_ok=True)
    notes_output.write_text(notes, encoding="utf-8")


def expected_release_assets(tag: str) -> set[str]:
    _require_supported_publication(tag)
    version = parse_tag(tag)
    assets = set(package_names(version)) | {
        PACKAGE_CHECKSUM_NAME,
        RELEASE_CHECKSUM_NAME,
        BUNDLE_NAME,
        SBOM_NAME,
        COMPLIANCE_ARCHIVE_NAME,
    }
    if signed_update_required(tag):
        assets |= {UPDATE_MANIFEST_NAME, UPDATE_SIGNATURE_NAME}
    if native_package_signatures_required(tag):
        assets.add(deb_signature_name(version))
    if rhel_package_owned_required(tag):
        assets.add(rhel_package_owned_name(version))
    return assets


def verify_assets(
    directory: Path,
    tag: str,
    repository: Path | None = None,
    *,
    expected_plumber_commit: str | None = None,
) -> None:
    expected = expected_release_assets(tag)
    exact_root_files(directory, expected, "release asset")
    version = parse_tag(tag)
    validate_manifest(directory, PACKAGE_CHECKSUM_NAME, set(package_names(version)))
    validate_manifest(directory, RELEASE_CHECKSUM_NAME, expected - {RELEASE_CHECKSUM_NAME})
    validate_bundle(directory / BUNDLE_NAME)
    validate_sbom(directory / SBOM_NAME, includes_gosec=release_sbom_requires_gosec(tag))
    compliance_archive = directory / COMPLIANCE_ARCHIVE_NAME
    regular_nonempty_file(compliance_archive, "Plumber report archive")
    if bound_plumber_report_required(tag):
        if repository is None or expected_plumber_commit is None:
            raise ReleaseGateError(
                f"repository and expected Plumber commit SHA are required for {tag}"
            )
        validate_compliance_archive(
            compliance_archive,
            repository=repository,
            expected_commit=expected_plumber_commit,
        )
    else:
        validate_compliance_archive(compliance_archive)
    if native_package_signatures_required(tag):
        validate_deb_signature(directory / deb_signature_name(version))
    if rhel_package_owned_required(tag):
        validate_rhel_package_owned_rpm(
            directory / rhel_package_owned_name(version), version
        )
    if signed_update_required(tag):
        if repository is None:
            raise ReleaseGateError(
                f"repository is required to verify signed update assets for {tag}"
            )
        verify_signed_update_manifest(
            repository.resolve(),
            tag,
            directory,
            directory / UPDATE_MANIFEST_NAME,
            directory / UPDATE_SIGNATURE_NAME,
        )


def verify_github_signed_tag_object(
    path: Path,
    expected_tag: str,
    expected_tag_object_sha: str,
    expected_commit_sha: str,
) -> None:
    parse_tag(expected_tag)
    for value, label in (
        (expected_tag_object_sha, "tag object SHA"),
        (expected_commit_sha, "tag commit SHA"),
    ):
        if re.fullmatch(r"[0-9a-f]{40}", value) is None:
            raise ReleaseGateError(f"invalid expected {label}: {value!r}")
    if expected_tag_object_sha == expected_commit_sha:
        raise ReleaseGateError("release tag must be an annotated tag object")

    document = _strict_json_file(path.resolve(), "GitHub signed tag object")
    if not isinstance(document, dict):
        raise ReleaseGateError("GitHub signed tag object must be a JSON object")
    target = document.get("object")
    verification = document.get("verification")
    tagger = document.get("tagger")
    if (
        document.get("tag") != expected_tag
        or document.get("sha") != expected_tag_object_sha
        or not isinstance(document.get("message"), str)
        or not document.get("message")
        or not isinstance(target, dict)
        or target.get("type") != "commit"
        or target.get("sha") != expected_commit_sha
        or not isinstance(tagger, dict)
        or not all(
            isinstance(tagger.get(field), str) and tagger.get(field)
            for field in ("name", "email", "date")
        )
        or not isinstance(verification, dict)
        or verification.get("verified") is not True
        or verification.get("reason") != "valid"
        or not isinstance(verification.get("signature"), str)
        or not verification.get("signature")
        or not isinstance(verification.get("payload"), str)
        or not verification.get("payload")
    ):
        raise ReleaseGateError(
            "GitHub did not verify the exact annotated release tag signature"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare_parser = subparsers.add_parser("prepare", help="validate and stage release assets")
    prepare_parser.add_argument("--repository", type=Path, required=True)
    prepare_parser.add_argument("--tag", required=True)
    prepare_parser.add_argument("--packages", type=Path, required=True)
    prepare_parser.add_argument("--bundle", type=Path, required=True)
    prepare_parser.add_argument("--sbom", type=Path, required=True)
    prepare_parser.add_argument("--compliance", type=Path, required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    prepare_parser.add_argument("--notes-output", type=Path, required=True)
    prepare_parser.add_argument("--update-manifest-dir", type=Path)
    prepare_parser.add_argument("--deb-signature", type=Path)
    prepare_parser.add_argument("--rhel-package-owned-rpm", type=Path)
    prepare_parser.add_argument("--expected-plumber-commit")

    verify_parser = subparsers.add_parser("verify", help="verify a final release asset directory")
    verify_parser.add_argument("--tag", required=True)
    verify_parser.add_argument("--assets", type=Path, required=True)
    verify_parser.add_argument("--repository", type=Path)
    verify_parser.add_argument("--expected-plumber-commit")

    packages_parser = subparsers.add_parser(
        "verify-packages", help="verify a package workflow artifact directory"
    )
    packages_parser.add_argument("--tag", required=True)
    packages_parser.add_argument("--packages", type=Path, required=True)

    bundle_parser = subparsers.add_parser(
        "verify-bundle", help="verify the exact compiled release bundle contract"
    )
    bundle_parser.add_argument("--bundle", type=Path, required=True)

    sbom_parser = subparsers.add_parser(
        "verify-sbom", help="verify the pinned source SBOM contract"
    )
    sbom_parser.add_argument("--sbom", type=Path, required=True)

    signed_update_parser = subparsers.add_parser(
        "requires-signed-update",
        help="print whether a release tag requires the signed update contract",
    )
    signed_update_parser.add_argument("--tag", required=True)

    signed_tag_parser = subparsers.add_parser(
        "verify-github-signed-tag",
        help="verify GitHub's signature result for one exact annotated release tag",
    )
    signed_tag_parser.add_argument("--tag-object-json", type=Path, required=True)
    signed_tag_parser.add_argument("--expected-tag", required=True)
    signed_tag_parser.add_argument("--expected-tag-object-sha", required=True)
    signed_tag_parser.add_argument("--expected-commit-sha", required=True)

    historical_parser = subparsers.add_parser(
        "normalize-v4028-linux-packages",
        help="derive the exact Linux-only checksum view from public v4.02.8 evidence",
    )
    historical_parser.add_argument("--repository", required=True)
    historical_parser.add_argument("--release-id", type=int, required=True)
    historical_parser.add_argument("--tag", required=True)
    historical_parser.add_argument("--source-manifest", type=Path, required=True)
    historical_parser.add_argument("--asset-metadata", type=Path, required=True)
    historical_parser.add_argument("--packages", type=Path, required=True)
    historical_parser.add_argument("--output-manifest", type=Path, required=True)
    historical_parser.add_argument("--provenance-output", type=Path, required=True)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args)
            print(f"Release asset validation passed for {args.tag}")
        elif args.command == "verify":
            _require_supported_publication(args.tag)
            repository = args.repository.resolve() if args.repository is not None else None
            verify_assets(
                args.assets.resolve(),
                args.tag,
                repository,
                expected_plumber_commit=args.expected_plumber_commit,
            )
            print(f"Release asset inventory passed for {args.tag}")
        elif args.command == "verify-packages":
            # Preserve a supplied root symlink for the inventory gate to reject.
            validate_packages(args.packages.absolute(), parse_tag(args.tag))
            print(f"Package artifact validation passed for {args.tag}")
        elif args.command == "verify-bundle":
            validate_bundle(args.bundle.resolve())
            print("Release bundle validation passed")
        elif args.command == "verify-sbom":
            validate_sbom(args.sbom.resolve())
            print("Source SBOM validation passed")
        elif args.command == "requires-signed-update":
            print("true" if signed_update_required(args.tag) else "false")
        elif args.command == "verify-github-signed-tag":
            verify_github_signed_tag_object(
                args.tag_object_json,
                args.expected_tag,
                args.expected_tag_object_sha,
                args.expected_commit_sha,
            )
            print(f"GitHub signed tag validation passed for {args.expected_tag}")
        else:
            provenance = normalize_v4028_linux_packages(
                repository=args.repository,
                release_id=args.release_id,
                tag=args.tag,
                source_manifest=args.source_manifest,
                asset_metadata=args.asset_metadata,
                packages=args.packages,
                output_manifest=args.output_manifest,
                provenance_output=args.provenance_output,
            )
            print(
                "Historical v4.02.8 Linux package transition passed: "
                f"source={provenance['source_manifest']['sha256']} "
                f"derived={provenance['derived_linux_manifest']['sha256']} "
                f"provenance={provenance['provenance_sha256']}"
            )
    except (ReleaseGateError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
