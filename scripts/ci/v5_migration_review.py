"""Reconcile a private Debian 13 rehearsal with one authenticated v5 mirror.

This is a historical comparison. No package is installed, no command from
the candidate is executed and no host, release or migration is approved.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

if __package__:
    from . import retired_reporting_inventory as retirement
    from . import v5_delivery_review as delivery
    from . import v5_migration_build as build
    from . import v5_migration_filter as firewall
    from . import v5_migration_history as history
    from . import v5_origin_review as mirror
else:
    import retired_reporting_inventory as retirement
    import v5_delivery_review as delivery
    import v5_migration_build as build
    import v5_migration_filter as firewall
    import v5_migration_history as history
    import v5_origin_review as mirror


SCHEMA = "syswarden.migration-review.v1"
SOURCE = "syswarden_4.10.4_amd64.deb"
TARGET = "syswarden_5.00.0_amd64.deb"
MAX_RECORD_BYTES = 1 << 20


def _document(observed, path, pin):
    raw = observed.read(path, delivery.gate.MAX_JSON_BYTES)
    delivery._match(raw, pin)
    return delivery.gate.decode_json(raw, "migration input")


def _records(campaign):
    """Use only fixed local names. Never interpret a recorded path or command."""
    facts = campaign["history"]
    pins = {
        SOURCE: campaign["source_sha256"],
        "baseline.bin": campaign["baseline_sha256"],
        "approval.bin": facts["approval_sha256"],
        "ssh.bin": facts["independent_ssh_proof_sha256"],
        "backup-manifest.bin": facts["backup_sha256"],
        "restore.bin": facts["restore_proof_sha256"],
    }
    for row in facts["observations"]:
        stage = row["stage"]
        pins[stage + ".log"] = row["evidence_sha256"]
        if stage in history.V5_STAGES:
            pins[stage + ".config"] = row["config_sha256"]
    for row in campaign["filters"]:
        for family in ("ipv4", "ipv6"):
            for kind in ("blocked", "allowed", "administrator"):
                name = f'{row["stage"]}-{family}-{kind}.bin'
                pins[name] = row[family][kind]["evidence_sha256"]
    # Repeated v5 configuration is the one intentional byte-for-byte reuse.
    if len(set(pins.values())) != len(pins) - len(history.V5_STAGES) + 1:
        raise ValueError("evidence reused across roles")
    return pins


def _check_records(observed, directory, campaign):
    pins = _records(campaign)
    observed.directory(directory, set(pins) | {"campaign.json"}, set())
    for name, pin in pins.items():
        limit = delivery.gate.MAX_PACKAGE_BYTES if name == SOURCE else MAX_RECORD_BYTES
        raw = observed.read(directory / name, limit)
        delivery._match(raw, pin)
        if name.endswith((".log", ".config")):
            # The input profile requires plain UTF-8 exports, never compressed
            # logs or a shell transcript. Lexical screening cannot prove absence
            # of network activity or determine which settings were effective.
            if b"\0" in raw or not raw.decode("utf-8").strip():
                raise ValueError("expected a text record")
            retirement.inventory_entry(name, raw, payload=True)
        del raw
    for name in (*pins, "campaign.json"):
        info = (directory / name).lstat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o400, 0o600):
            raise ValueError("private evidence required")


def _bindings(observed, directory, support, binding_sha256, campaign, preview, *, target=TARGET):
    binding = _document(observed, support / "binding.json", binding_sha256)
    transition = binding["originating_transition"]
    if (transition["prefix"] != "Upgrade" or transition["previous_version"] != history.SOURCE
            or preview["schema"] != "syswarden-origin-archive-preview/v1" or not preview["mirror_compared"]
            or campaign["inventory_sha256"] != preview["inventory_sha256"]
            or preview["selected_url"] != mirror.BASE + history.TARGET + "/" + target):
        raise ValueError("wrong migration origin")
    package, = (item for item in preview["objects"] if item["filename"] == target)
    plan = _document(observed, directory / "review.json", binding["plan_sha256"])
    selected = plan["payloads"][target]
    if selected["archive_sha256"] != package["sha256"]:
        raise ValueError("wrong reviewed package")
    headers = _document(observed, directory / "headers.json", plan["headers_sha256"])
    if "go" + headers["go_version"] != campaign["go_version"]:
        raise ValueError("header toolchain differs from the reviewed build")
    return package["sha256"], selected["executables"], headers["native_signatures"]["source_date_epoch"]


def _review(*, repository, directory, support, origin, evidence, evidence_sha256,
            binding_sha256, commit, channel_sha256, first, previous, previous_sha256):
    start = time.time_ns()
    if any(not isinstance(p, Path) or not p.is_absolute()
           for p in (repository, directory, support, origin, evidence)):
        raise ValueError("expected absolute paths")
    observed = delivery.identity._ObservedFiles()
    with delivery.v5_package_payload._private_root(evidence):
        campaign = delivery.gate.exact_keys(
            _document(observed, evidence / "campaign.json", evidence_sha256),
            {"schema", "commit", "binding_sha256", "inventory_sha256", "go_version",
             "host_sha256", "baseline_sha256", "source_sha256", "history", "filters"},
            "migration review",
        )
        if (campaign["schema"] != SCHEMA or campaign["commit"] != commit
                or campaign["binding_sha256"] != binding_sha256):
            raise ValueError("wrong review scope")
        # Resolve discovery once. The existing channel and delivery readers
        # verify the source lineage, catalog, SBOM, signatures and six archives.
        preview = mirror.rehearse(
            origin=origin, channel_sha256=channel_sha256, first=first,
            previous=previous, previous_sha256=previous_sha256,
            repository=repository, directory=directory, support=support, binding_sha256=binding_sha256,
            release=history.TARGET, commit=commit, family="deb", installation="syswarden",
            installed_release=history.SOURCE, compare_archives=True,
        )
        package, executables, epoch = _bindings(
            observed, directory, support, binding_sha256, campaign, preview,
        )
        stages = history.check_history(
            campaign["history"], source_sha256=campaign["source_sha256"], package_sha256=package,
            baseline_sha256=campaign["baseline_sha256"], host_sha256=campaign["host_sha256"],
            now_ms=start // 1_000_000,
        )
        # Disallow reuse of any approved history digest as a topology receipt
        # or packet record, including proofs carried only in the stage rows.
        facts = campaign["history"]
        reserved = frozenset(value for row in (campaign, facts, *facts["observations"])
                             for key, value in row.items() if key.endswith("_sha256") and value is not None)
        firewall.check_filters(campaign["filters"], stages, reserved=reserved)
        _check_records(observed, evidence, campaign)
        attempt, = (row for row in facts["observations"] if row["stage"] == "interrupted")
        build.check_build(repository, commit, directory / "payloads" / TARGET, executables,
                          campaign["go_version"], attempted_ms=attempt["earliest_unix_ms"], source_date_epoch=epoch)
        expected = {item["filename"]: (item["size"], item["sha256"]) for item in preview["objects"]}
        mirror.files.verify_directory(origin / history.TARGET, expected)
        mirror.files.read_discovery(origin / "latest", channel_sha256)
        observed.recheck()
    end = time.time_ns()
    if end < start or end // 1_000_000_000 >= preview["expires_at"]:
        raise ValueError("channel expired or clock rolled back")
    # Keep private host, configuration, boot and receipt identifiers out of
    # every result. The interrupted attempt remains visible on a full match.
    return {
        "schema": "syswarden.migration-comparison.v1", "commit": commit,
        "source": history.SOURCE, "target": history.TARGET, "profile": "DEB-13",
        "package": TARGET, "package_sha256": package, "go_version": campaign["go_version"],
        "inventory_sha256": preview["inventory_sha256"], "channel_sequence": preview["sequence"],
        "binding_sha256": binding_sha256, "evidence_sha256": evidence_sha256, "channel_sha256": channel_sha256,
        "stages": [{"stage": row["stage"], "status": row["status"]}
                   for row in campaign["history"]["observations"]],
        "archives_compared": 6, "build_records_compared": 3,
        "historical_filter_samples": len(stages), "packet_records_compared": len(stages) * 6,
        "updater_signature_verified": True, "native_signatures_rechecked": False,
        "live_protection_verified": False, "native_installation_acceptance": False,
        "toolchain_accepted": False, "preview_only": True, "publishing": False,
        "release_acceptance": False,
    }


def review(*, repository: Path, directory: Path, support: Path, origin: Path, evidence: Path,
           evidence_sha256: str, binding_sha256: str, commit: str, channel_sha256: str,
           first: bool = False, previous: Path | None = None, previous_sha256: str | None = None) -> dict:
    try:
        return _review(repository=repository, directory=directory, support=support, origin=origin,
                       evidence=evidence, evidence_sha256=evidence_sha256, binding_sha256=binding_sha256,
                       commit=commit, channel_sha256=channel_sha256, first=first,
                       previous=previous, previous_sha256=previous_sha256)
    except (OSError, RuntimeError, ValueError, TypeError, OverflowError, subprocess.SubprocessError):
        raise ValueError("private migration comparison failed") from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repository", "directory", "support", "origin", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("commit", "binding-sha256", "channel-sha256", "evidence-sha256"):
        parser.add_argument("--" + name, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--first", action="store_true")
    mode.add_argument("--previous", type=Path)
    parser.add_argument("--previous-sha256")
    try:
        report = review(**vars(parser.parse_args()))
    except ValueError:
        print("Private migration comparison failed. No result issued.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
