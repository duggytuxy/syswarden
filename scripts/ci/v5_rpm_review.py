"""Verify a private, independently sealed historical AlmaLinux RPM comparison.

Use a protected reviewer pin and revocation list from outside the campaign.
No network, package execution, host change, signing or release approval.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

if __package__:
    from . import v5_delivery_review as delivery
    from . import v5_migration_build as build
    from . import v5_migration_review as migration
    from . import v5_migration_seal as seal
    from . import v5_origin_review as mirror
    from . import v5_rpm_firewall as firewall
    from . import v5_rpm_history as history
    from . import v5_rpm_records as storage
else:
    import v5_delivery_review as delivery
    import v5_migration_build as build
    import v5_migration_review as migration
    import v5_migration_seal as seal
    import v5_origin_review as mirror
    import v5_rpm_firewall as firewall
    import v5_rpm_history as history
    import v5_rpm_records as storage


SCHEMA = "syswarden.rpm-migration-review.v1"
RESULT = "syswarden.rpm-migration-comparison.v1"


def _separate_reviewer(repository, commit, key):
    # Reject reuse even if this updater key did not sign the current manifest.
    raw = delivery._committed(repository, commit, delivery.ROOTS)
    roots = delivery.gate.decode_json(raw, "updater roots")
    keys = roots["keys"]
    if type(keys) is not list or not keys:
        raise ValueError("unavailable updater identity")
    for item in keys:
        public = base64.b64decode(item["public_key"], validate=True)
        if len(public) != 32 or public == key[-32:]:
            raise ValueError("reviewer key separation required")


def _authorized(records, *, repository, commit, binding_sha256, channel_sha256, evidence_sha256,
                trusted_key_sha256, revoked_key_sha256, now_ms):
    raw = records.read("campaign.json", delivery.gate.MAX_JSON_BYTES, evidence_sha256)
    campaign = delivery.gate.exact_keys(delivery.gate.decode_json(raw, "private campaign"), {
        "schema", "commit", "binding_sha256", "inventory_sha256", "go_version", "host_sha256",
        "baseline_sha256", "source_sha256", "history", "filters", "interop",
    }, "private campaign")
    if (campaign["schema"] != SCHEMA or campaign["commit"] != commit
            or campaign["binding_sha256"] != binding_sha256):
        raise ValueError("unexpected review context")
    document = records.read("review-seal.json", seal.MAX_DOCUMENT_BYTES)
    signature = records.read("review-seal.sig", seal.SIGNATURE_BYTES)
    key = records.read("reviewer.der", seal.KEY_BYTES)
    expires = seal.verify_seal(
        document, signature, key, evidence_sha256=evidence_sha256, binding_sha256=binding_sha256,
        channel_sha256=channel_sha256, commit=commit, trusted_key_sha256=trusted_key_sha256,
        latest_ms=campaign["history"]["observations"][-1]["observed_unix_ms"],
        now_ms=now_ms, revoked_key_sha256=revoked_key_sha256,
    )
    _separate_reviewer(repository, commit, key)
    reserved = {evidence_sha256, binding_sha256, channel_sha256, trusted_key_sha256,
                delivery._require_pin(campaign["inventory_sha256"]),
                hashlib.sha256(document).hexdigest(), hashlib.sha256(signature).hexdigest()}
    if len(reserved) != 7:
        raise ValueError("ambiguous approval role")
    return campaign, json.loads(document)["reviewed_unix_ms"], expires, reserved


def _compare_history(records, campaign, package, now_ms, reserved, cli, reviewer):
    facts = campaign["history"]
    stages = history.check_history(
        facts, source_sha256=campaign["source_sha256"], package_sha256=package,
        baseline_sha256=campaign["baseline_sha256"], host_sha256=campaign["host_sha256"],
        now_ms=now_ms,
    )
    pins = {value for row in (facts, *facts["observations"]) for key, value in row.items()
            if key.endswith("_sha256") and value is not None}
    pins.update((campaign["host_sha256"], campaign["baseline_sha256"], campaign["source_sha256"], package))
    if not pins.isdisjoint(reserved):
        raise ValueError("approval material reused as history")
    interop = firewall.check_firewall(campaign["filters"], campaign["interop"], stages,
                                      reserved=frozenset(pins | reserved))
    return storage.compare(records, campaign, interop, reserved, cli=cli, reviewer=reviewer)


def _review(*, repository, directory, support, origin, evidence, evidence_sha256, binding_sha256,
            channel_sha256, commit, trusted_key_sha256, revoked_key_sha256, first, previous, previous_sha256):
    if any(not isinstance(p, Path) or not p.is_absolute()
           for p in (repository, directory, support, origin, evidence)):
        raise ValueError("absolute input paths required")
    if previous is not None and (not isinstance(previous, Path) or not previous.is_absolute()):
        raise ValueError("absolute checkpoint path required")
    start = time.time_ns()
    now_ms = start // 1_000_000
    observed = delivery.identity._ObservedFiles()
    with delivery.v5_package_payload._private_root(evidence) as (fd, _):
        records = storage.Records(fd)
        campaign, reviewed, expires, reserved = _authorized(
            records, repository=repository, commit=commit, binding_sha256=binding_sha256,
            channel_sha256=channel_sha256, evidence_sha256=evidence_sha256,
            trusted_key_sha256=trusted_key_sha256, revoked_key_sha256=revoked_key_sha256, now_ms=now_ms,
        )
        preview = mirror.rehearse(
            origin=origin, channel_sha256=channel_sha256, first=first,
            previous=previous, previous_sha256=previous_sha256,
            repository=repository, directory=directory, support=support, binding_sha256=binding_sha256,
            release=history.TARGET, commit=commit, family="rpm", installation="syswarden",
            installed_release=history.SOURCE, compare_archives=True,
        )
        package, executables, epoch = migration._bindings(
            observed, directory, support, binding_sha256, campaign, preview, target=storage.TARGET,
        )
        archive = observed.read(directory / "assets" / storage.TARGET, delivery.gate.MAX_PACKAGE_BYTES)
        delivery._match(archive, package)
        storage.check_identity(archive, history.TARGET)
        del archive
        count = _compare_history(records, campaign, package, now_ms, reserved,
                                 executables["syswarden-cli"], trusted_key_sha256)
        approval = campaign["history"]["authorization"]
        build.check_build(repository, commit, directory / "payloads" / storage.TARGET, executables,
                          campaign["go_version"], attempted_ms=approval["approved_unix_ms"],
                          source_date_epoch=epoch)
        expected = {item["filename"]: (item["size"], item["sha256"]) for item in preview["objects"]}
        mirror.files.verify_directory(origin / history.TARGET, expected)
        current = mirror.channel.decode(mirror.files.read_discovery(origin / "latest", channel_sha256))
        prior = None
        if previous is not None:
            prior = mirror.channel.decode(mirror.files.read_discovery(previous, previous_sha256))
        # Historical observations may predate discovery. A reviewer cannot
        # endorse a channel record that had not yet been issued at review.
        mirror.channel.check_transition(prior, current, reviewed // 1000)
        observed.recheck()
        records.recheck()
    end = time.time_ns()
    if (end < start or end // 1_000_000 >= expires
            or end // 1_000_000_000 >= preview["expires_at"]):
        raise ValueError("comparison expired")
    return {
        "schema": RESULT, "commit": commit, "profile": history.PROFILE, "source": history.SOURCE,
        "target": history.TARGET, "package": storage.TARGET, "package_sha256": package,
        "go_version": campaign["go_version"], "inventory_sha256": preview["inventory_sha256"],
        "binding_sha256": binding_sha256, "channel_sha256": channel_sha256,
        "channel_sequence": preview["sequence"], "evidence_sha256": evidence_sha256,
        "stages": [{"stage": row["stage"], "status": row["status"]}
                   for row in campaign["history"]["observations"]],
        "archives_compared": 6, "build_records_compared": len(executables),
        "retained_records_compared": count, "historical_filter_samples": len(history.V5_STAGES),
        "controller_returns_verified": 2, "runtime_activation_verified": False,
        "review_signature_verified": True, "updater_signature_verified": True,
        "native_signatures_rechecked": False, "native_installation_acceptance": False,
        "live_protection_verified": False, "toolchain_accepted": False,
        "preview_only": True, "publishing": False, "release_acceptance": False,
    }


def review(*, repository: Path, directory: Path, support: Path, origin: Path, evidence: Path,
           evidence_sha256: str, binding_sha256: str, channel_sha256: str, commit: str,
           trusted_key_sha256: str, revoked_key_sha256: tuple[str, ...] = (),
           first: bool = False, previous: Path | None = None, previous_sha256: str | None = None) -> dict:
    try:
        return _review(repository=repository, directory=directory, support=support, origin=origin,
                       evidence=evidence, evidence_sha256=evidence_sha256, binding_sha256=binding_sha256,
                       channel_sha256=channel_sha256, commit=commit, trusted_key_sha256=trusted_key_sha256,
                       revoked_key_sha256=revoked_key_sha256, first=first, previous=previous,
                       previous_sha256=previous_sha256)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, OverflowError,
            subprocess.SubprocessError):
        raise ValueError("private RPM comparison rejected") from None


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid RPM review arguments.\n")


def main() -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for name in ("repository", "directory", "support", "origin", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("commit", "binding-sha256", "channel-sha256", "evidence-sha256", "trusted-key-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--revoked-key-sha256", action="append", default=[])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--first", action="store_true")
    mode.add_argument("--previous", type=Path)
    parser.add_argument("--previous-sha256")
    options = vars(parser.parse_args())
    options["revoked_key_sha256"] = tuple(options["revoked_key_sha256"])
    try:
        report = review(**options)
    except ValueError:
        print("Private RPM comparison failed. No result issued.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
