"""Reconcile a private Debian 13 rehearsal with one authenticated v5 mirror.

This is a historical comparison. No package is installed, no command from
the candidate is executed and no host, release or migration is approved.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
import time

if __package__:
    from . import retired_reporting_inventory as retirement
    from . import v5_build_review as rebuild
    from . import v5_deb_identity as deb
    from . import v5_delivery_review as delivery
    from . import v5_migration_build as build
    from . import v5_migration_continuity as continuity
    from . import v5_migration_filter as firewall
    from . import v5_migration_history as history
    from . import v5_migration_records as private
    from . import v5_origin_review as mirror
else:
    import retired_reporting_inventory as retirement
    import v5_build_review as rebuild
    import v5_deb_identity as deb
    import v5_delivery_review as delivery
    import v5_migration_build as build
    import v5_migration_continuity as continuity
    import v5_migration_filter as firewall
    import v5_migration_history as history
    import v5_migration_records as private
    import v5_origin_review as mirror


SCHEMA = "syswarden.migration-review.v1"
SIGNED = "syswarden.migration-review.v2"
PAIRED = "syswarden.deb-rebuild-review.v1"
CONTINUITY_SCHEMAS = (continuity.SCHEMA, PAIRED)
SIGNED_SCHEMAS = (SIGNED, *CONTINUITY_SCHEMAS)
RESULT_SCHEMAS = {
    SCHEMA: "syswarden.migration-comparison.v1",
    SIGNED: "syswarden.migration-comparison.v2",
    continuity.SCHEMA: continuity.RESULT,
    PAIRED: "syswarden.deb-rebuild-comparison.v1",
}
SOURCE = "syswarden_4.10.4_amd64.deb"
TARGET = "syswarden_5.00.0_amd64.deb"
MAX_RECORD_BYTES = 1 << 20
UPGRADE_STAGES = ("interrupted", *history.V5_STAGES)


def _document(observed, path, pin):
    raw = observed.read(path, delivery.gate.MAX_JSON_BYTES)
    delivery._match(raw, pin)
    return delivery.gate.decode_json(raw, "migration input")


def _records(campaign):
    """Use only fixed local names. Never interpret a recorded path or command."""
    facts = campaign["history"]
    pins = {SOURCE: campaign["source_sha256"], "approval.bin": facts["approval_sha256"]}
    if campaign["schema"] not in CONTINUITY_SCHEMAS:
        # The continuity reader opens these four records as structured documents.
        pins.update({
            "baseline.bin": campaign["baseline_sha256"],
            "ssh.bin": facts["independent_ssh_proof_sha256"],
            "backup-manifest.bin": facts["backup_sha256"],
            "restore.bin": facts["restore_proof_sha256"],
        })
    if campaign["schema"] in SIGNED_SCHEMAS:
        pins["repeat-approval.bin"] = campaign["repeat_approval_sha256"]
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


def _approvals(campaign, package, documents):
    """Match two retained decisions. Neither can authorize an operation here."""
    facts = campaign["history"]
    stages = {row["stage"]: row for row in facts["observations"]}
    common = {
        "schema": "syswarden.deb-maintenance-review.v1", "profile": "DEB-13",
        "host_sha256": campaign["host_sha256"], "baseline_sha256": campaign["baseline_sha256"],
        "source_sha256": campaign["source_sha256"], "package_sha256": package,
        "backup_sha256": facts["backup_sha256"], "maintenance_authorized": True,
        "reboot_authorized": True, "restore_authorized": True,
    }
    first, repeat = documents["approval.bin"], documents["repeat-approval.bin"]
    history._record(first, dict(common, scope="interruption-and-recovery",
                                approved_unix_ms=facts["approved_unix_ms"]), "expires_unix_ms")
    history._record(repeat, dict(common, scope="repeat-after-restore",
                                 restored_sha256=stages["restored"]["evidence_sha256"]),
                    "approved_unix_ms", "expires_unix_ms")
    expires, approved, end = first["expires_unix_ms"], repeat["approved_unix_ms"], repeat["expires_unix_ms"]
    if (any(type(t) is not int for t in (expires, approved, end))
            or not stages["restored"]["observed_unix_ms"] < expires <= approved < stages["repeated"]["earliest_unix_ms"]
            or not stages["final_restore"]["observed_unix_ms"] < end <= 253402300799999):
        raise ValueError("uncovered or overlapping maintenance windows")


def _check_records(records, campaign, package, reporting_marker=None):
    approvals = {}
    screened = 0
    for name, pin in _records(campaign).items():
        limit = delivery.gate.MAX_PACKAGE_BYTES if name == SOURCE else MAX_RECORD_BYTES
        raw = records.read(name, limit, pin)
        if name == SOURCE:
            source_members = deb.migration_members(raw, source=True)
        elif name.endswith((".log", ".config")):
            retirement.check_text_export(name, raw)
        elif campaign["schema"] in SIGNED_SCHEMAS and name in ("approval.bin", "repeat-approval.bin"):
            approvals[name] = delivery.gate.decode_json(raw, "maintenance review")
        if reporting_marker is not None and name.endswith((".log", ".config", ".bin")) and name not in approvals:
            retirement.check_fixture_absence(raw, reporting_marker)
            screened += 1
        del raw
    if campaign["schema"] in SIGNED_SCHEMAS:
        _approvals(campaign, package, approvals)
    return source_members, screened


def _rebuild_options(campaign, base, pie_builds, apk_builds, reserved, now_ms):
    """Bind the reviewer to exact plans without taking paths from evidence."""
    roots = rebuild.origin_exports(base, pie_builds, apk_builds)
    if campaign["go_version"] != build.BASELINE:
        raise ValueError("paired migration requires the baseline compiler")
    expected = {"base": base}
    for profile, (_, pin, _, repeat) in roots.items():
        expected[profile] = {"plan_sha256": pin, "rebuild_plan_sha256": repeat}
        history._distinct(pin, reserved)
        history._distinct(repeat, reserved)
    scope = campaign["rebuilds"]
    history._record(scope, expected, "content_sha256", "changes_sha256")
    for field in ("content_sha256", "changes_sha256"):
        history._distinct(scope[field], reserved)
    approved = history._time(campaign["history"]["approved_unix_ms"], 0, now_ms)
    return dict(build_base=base, pie_builds=pie_builds, apk_builds=apk_builds, build_before_ms=approved)


def _rebuild_result(campaign, preview):
    """Compare the reviewed source inventory and expose only impact and counts."""
    result = preview["rebuilds"]
    source = result["source"]
    fields = ("base", "content_sha256", "changes_sha256")
    if source["candidate"] != campaign["commit"] or any(source[key] != campaign["rebuilds"][key] for key in fields):
        raise ValueError("reviewed source differs from the paired build")
    matches = {
        profile: {name: binary["migration_matches"] for name, binary in details["binaries"].items()}
        for profile, details in result["profiles"].items()
    }
    return {
        "source": source, "matching_pairs": result["matching_pairs"],
        "archive_executables_compared": result["archive_executables_compared"],
        "archive_executables_by_family": result["archive_executables_by_family"],
        "migration_matches": matches, "native_lifecycle_verified": False, "provenance_verified": False,
    }


def _bindings(observed, directory, support, binding_sha256, campaign, preview, *, target=TARGET, paired=False):
    binding = _document(observed, support / "binding.json", binding_sha256)
    transition = binding["originating_transition"]
    schema = "syswarden-origin-rebuild-preview/v1" if paired else "syswarden-origin-archive-preview/v1"
    if (transition["prefix"] != "Upgrade" or transition["previous_version"] != history.SOURCE
            or preview["schema"] != schema or not preview["mirror_compared"]
            or campaign["inventory_sha256"] != preview["inventory_sha256"]
            or preview["selected_url"] != mirror.BASE + history.TARGET + "/" + target):
        raise ValueError("wrong migration origin")
    package, = (item for item in preview["objects"] if item["filename"] == target)
    plan = _document(observed, directory / "review.json", binding["plan_sha256"])
    selected = plan["payloads"][target]
    if selected["archive_sha256"] != package["sha256"]:
        raise ValueError("wrong reviewed package")
    # Both standard identities use the same staged executables. A different
    # base payload invalidates the package set even for a full upgrade.
    coordinates = delivery.identity.identity_coordinates(history.TARGET)
    full, = (item for item in coordinates if item.filename == target and item.package_name == "syswarden")
    base, = (item for item in coordinates if item.family == full.family and item.package_name == "syswarden-base")
    if plan["payloads"][base.filename]["executables"] != selected["executables"]:
        raise ValueError("migration package identities disagree on executables")
    # Keep each reviewed executable under observation through the history
    # checks. Paired builds also bind the two unselected package families.
    for package_id in coordinates if paired else (full, base):
        executable_pins = plan["payloads"][package_id.filename]["executables"]
        binaries = directory / "payloads" / package_id.filename / "opt/syswarden/bin"
        observed.directory(binaries, set(build.BINARIES), set())
        for name in build.BINARIES:
            record = observed.record(binaries / name, delivery.v5_package_payload.MAX_BINARY_BYTES)
            if record["sha256"] != executable_pins[name]:
                raise ValueError("migration executable differs from the reviewed export")
    headers = _document(observed, directory / "headers.json", plan["headers_sha256"])
    if "go" + headers["go_version"] != campaign["go_version"]:
        raise ValueError("header toolchain differs from the reviewed build")
    return package["sha256"], selected["executables"], headers["native_signatures"]["source_date_epoch"]


def _stage_exports(stack, paths, stages, campaign, seen, expected, executables=None):
    """Compare independent observations against the already verified signed history."""
    rows = {row["stage"]: row for row in campaign["history"]["observations"]}
    compared = 0
    for path, stage in zip(paths, stages, strict=True):
        directory, _ = stack.enter_context(delivery.v5_package_payload._private_root(path))
        captured = private.Records(directory)
        # Receipts distinguish stages even when configuration and policy
        # exports are identical. Each session was checked against its boot.
        pin = (campaign["history"]["independent_ssh_proof_sha256"] if stage == "preflight"
               else campaign["access_sha256"][stage])
        raw = captured.read("access.bin", delivery.gate.MAX_JSON_BYTES, pin)
        receipt = delivery.gate.decode_json(raw, "stage access")
        captured.read("session.bin", MAX_RECORD_BYTES, receipt["session_sha256"])
        for name, pin in expected.items():
            captured.read(name, MAX_RECORD_BYTES, pin)
        # The preflight session predates the initial package observation.
        if stage in history.V4_STAGES:
            captured.read(SOURCE, deb.archive.SOURCE_SIZE, campaign["source_sha256"])
            compared += 1
        elif stage != "preflight":
            captured.read("stage.log", MAX_RECORD_BYTES, rows[stage]["evidence_sha256"])
            compared += 1
        # Never assign installed bytes or a configuration to the interrupted attempt.
        if stage not in ("preflight", "interrupted"):
            captured.read("config.bin", MAX_RECORD_BYTES, rows[stage]["config_sha256"])
            compared += 1
        if stage in history.V5_STAGES:
            for name in build.BINARIES:
                captured.read(name, delivery.v5_package_payload.MAX_BINARY_BYTES, executables[name])
            compared += len(build.BINARIES)
        captured.claim_files(seen)
        stack.callback(captured.recheck)
        compared += len(expected) + 2
    return compared


def _package_status(stack, directory, campaign, seen, inventory_pin, dpkg_baseline, dpkg_conffiles,
                    dpkg_conffile_metadata, ssh_service, conffile_snapshots):
    """Compare the full package's recorded dpkg fields without querying the local system."""
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(directory))
    records = private.Records(root)
    installed = {}
    for row in campaign["history"]["observations"]:
        stage = row["stage"]
        records.read(stage + ".log", MAX_RECORD_BYTES, row["evidence_sha256"])
        if stage == "interrupted":
            continue
        status = records.read(stage + ".status", 256)
        expected = f'syswarden\t{row["release"][1:]}\tamd64\tinstall ok installed\n'
        if status != expected.encode("ascii"):
            raise ValueError("unexpected Debian installation status")
        installed[stage] = status
    counts = dict(package_statuses_compared=len(installed))
    if ssh_service is not None:
        counts["ssh_service_snapshots_compared"] = continuity.check_ssh_service(records, campaign, ssh_service)
    if inventory_pin is not None:
        compared = 0
        baseline = None
        stages = ("preflight", *history.STAGES)
        if conffile_snapshots is not None:
            private.snapshot_stages(stack, conffile_snapshots, stages)
            counts["conffile_copies_compared"] = 0
        for stage in stages:
            pin = dpkg_baseline if stage == "preflight" else None
            raw = records.read(stage + ".database", deb.MAX_DATABASE_BYTES, pin)
            # The signed inventory check already validates the four fields,
            # architecture and hold state for the approved unrelated rows.
            conffiles = None
            if dpkg_conffiles is not None:
                conffiles = records.read(stage + ".conffiles", deb.MAX_DATABASE_BYTES, dpkg_conffiles)
            details = None
            if dpkg_conffile_metadata is not None:
                details = records.read(stage + ".conffile-metadata", deb.MAX_DATABASE_BYTES, dpkg_conffile_metadata)
            rows, metadata = deb.status_snapshot(raw, installed.get(stage), conffiles=conffiles,
                                                 conffile_metadata=details)
            delivery._match(rows, inventory_pin)
            if conffile_snapshots is not None:
                counts["conffile_copies_compared"] += private.compare_snapshot(
                    stack, conffile_snapshots / stage, seen, conffiles)
            if dpkg_baseline is not None:
                if stage == "preflight":
                    baseline = metadata
                elif metadata != baseline:
                    raise ValueError("unrelated Debian package metadata changed")
            compared += 1
        counts.update(dpkg_databases_compared=compared, dpkg_installations_compared=len(installed))
        if dpkg_baseline is not None:
            counts["dpkg_metadata_snapshots_compared"] = compared
        if dpkg_conffiles is not None:
            counts["conffile_snapshots_compared"] = compared
        if dpkg_conffile_metadata is not None:
            counts["conffile_metadata_snapshots_compared"] = compared
    records.claim_files(seen)
    stack.callback(records.recheck)
    return counts


def _package_owners(stack, directory, campaign, seen, original):
    """Match the owners of the three programs and recover original bytes from the pinned DEB."""
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(directory))
    records = private.Records(root)
    expected = b"".join(f"syswarden: /opt/syswarden/bin/{name}\n".encode("ascii")
                        for name in sorted(build.BINARIES))
    owners = binaries = 0
    for row in campaign["history"]["observations"]:
        stage = row["stage"]
        records.read(stage + ".log", MAX_RECORD_BYTES, row["evidence_sha256"])
        if stage == "interrupted":
            continue
        if records.read(stage + ".owners", 512) != expected:
            raise ValueError("unexpected Debian executable owner")
        owners += len(build.BINARIES)
        # The four v5 exports already compare program bytes to the target.
        if stage in history.V4_STAGES:
            for name in build.BINARIES:
                records.read(stage + "." + name, delivery.v5_package_payload.MAX_BINARY_BYTES, original[name])
                binaries += 1
    records.claim_files(seen)
    stack.callback(records.recheck)
    return dict(package_owners_compared=owners, original_binaries_compared=binaries)


def _package_controls(stack, directory, campaign, seen, original, candidate, package_lists, package_checksums,
                      package_metadata, running_core, package_snapshots):
    """Check separately retained dpkg scripts and catalogs without running any member."""
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(directory))
    records = private.Records(root)
    hooks = catalogs = checksums = metadata = images = 0
    copies = 0
    if package_snapshots is not None:
        private.snapshot_stages(stack, package_snapshots, (*history.V4_STAGES, *history.V5_STAGES))
    for row in campaign["history"]["observations"]:
        stage = row["stage"]
        records.read(stage + ".log", MAX_RECORD_BYTES, row["evidence_sha256"])
        if stage == "interrupted":
            continue
        members = original if stage in history.V4_STAGES else candidate
        if running_core:
            records.read(stage + ".running-core", delivery.v5_package_payload.MAX_BINARY_BYTES,
                         members.programs["syswarden-core"])
            images += 1
        if package_lists:
            limit = (deb.payload.MAX_PATH_BYTES + 2) * deb.payload.MAX_ENTRIES + 3
            members.check_installed_paths(records.read(stage + ".list", limit))
        if package_checksums:
            if records.read(stage + ".sha256", len(members.checksums)) != members.checksums:
                raise ValueError("installed files differ from the Debian archive")
            checksums += members.checksums.count(b"\n")
        if package_metadata:
            if records.read(stage + ".metadata", len(members.metadata)) != members.metadata:
                raise ValueError("installed metadata differs from the Debian archive")
            metadata += members.metadata.count(b"\n")
        if package_snapshots is not None:
            copies += private.compare_snapshot(stack, package_snapshots / stage, seen,
                                               members.checksums, members.metadata)
        # A missing export is never proof of absence. Require the collector
        # to report each hook explicitly, including the retired fourth hook.
        inventory = b"".join(
            f"{name}\t{'present' if name in members.hooks else 'absent'}\n".encode("ascii")
            for name in ("preinst", "postinst", "prerm", "postrm")
        )
        if records.read(stage + ".hooks", 256) != inventory:
            raise ValueError("unexpected Debian maintainer script inventory")
        for name, pin in members.hooks.items():
            records.read(stage + "." + name, 256 << 10, pin)
            hooks += 1
        records.read(stage + ".signatures.json", delivery.v5_package_payload.MAX_FILE_BYTES, members.catalog)
        catalogs += 1
    records.claim_files(seen)
    stack.callback(records.recheck)
    counts = dict(maintainer_scripts_compared=hooks, signature_catalogs_compared=catalogs)
    if package_lists:
        counts["package_lists_compared"] = catalogs
    if package_checksums:
        counts["package_file_checksums_compared"] = checksums
    if package_metadata:
        counts["package_metadata_entries_compared"] = metadata
    if running_core:
        counts["running_core_images_compared"] = images
    if package_snapshots is not None:
        counts["package_copies_compared"] = copies
    return counts


def _review(*, repository, directory, support, origin, evidence, evidence_sha256,
            binding_sha256, commit, channel_sha256, first, previous, previous_sha256,
            trusted_key_sha256, revoked_key_sha256, baseline_sha256, ssh_expectation, recovery_expectation,
            recovery_image, rollback_directory, restore_exports, upgrade_exports, configuration_expectation,
            unrelated_expectation, access_inventory, build_base, pie_builds, apk_builds,
            baseline_exports, package_status, package_owners, package_controls, package_lists,
            package_checksums, package_metadata, debian_inventory, dpkg_database, dpkg_baseline,
            dpkg_conffiles, dpkg_conffile_metadata, ssh_service, running_core, reporting_fixture,
            package_snapshots, conffile_snapshots):
    start = time.time_ns()
    if any(not isinstance(p, Path) or not p.is_absolute()
           for p in (repository, directory, support, origin, evidence)):
        raise ValueError("expected absolute paths")
    if previous is not None and (not isinstance(previous, Path) or not previous.is_absolute()):
        raise ValueError("absolute checkpoint path required")
    signed = trusted_key_sha256 is not None
    hardened = baseline_sha256 is not None
    paired = any(value is not None for value in (build_base, pie_builds, apk_builds))
    if paired and (not signed or not hardened or access_inventory is None or unrelated_expectation is None
                   or build_base is None or type(pie_builds) is not tuple or type(apk_builds) is not tuple):
        raise ValueError("complete signed migration and build evidence required")
    if access_inventory is not None:
        if (ssh_expectation is None or recovery_expectation is None or type(access_inventory) is not tuple
                or len(access_inventory) != 3 or len({delivery._require_pin(pin) for pin in access_inventory}) != 3):
            raise ValueError("complete and distinct access baseline pins required")
    if ssh_expectation is not None:
        if (not hardened or type(ssh_expectation) is not tuple or len(ssh_expectation) != 2
                or type(ssh_expectation[0]) is not str or ssh_expectation[0] not in ("undeclared", "disabled")
                or type(ssh_expectation[1]) is not str):
            raise ValueError("invalid SSH expectation")
        delivery._require_pin(ssh_expectation[1])
    if rollback_directory is not None and (
            not isinstance(rollback_directory, Path) or not rollback_directory.is_absolute()
            or not hardened or recovery_image is None or configuration_expectation is None):
        raise ValueError("signed rollback review requires independent recovery and configuration inputs")
    if restore_exports is not None and (
            rollback_directory is None or access_inventory is None or unrelated_expectation is None
            or type(restore_exports) is not tuple or len(restore_exports) != 2
            or any(not isinstance(path, Path) or not path.is_absolute() for path in restore_exports)):
        raise ValueError("both restore exports and complete rollback and baseline inputs required")
    if upgrade_exports is not None and (
            restore_exports is None or type(upgrade_exports) is not tuple or len(upgrade_exports) != len(UPGRADE_STAGES)
            or any(not isinstance(path, Path) or not path.is_absolute() for path in upgrade_exports)):
        raise ValueError("complete upgrade and restore exports required")
    if baseline_exports is not None and (
            upgrade_exports is None or type(baseline_exports) is not tuple or len(baseline_exports) != 2
            or any(not isinstance(path, Path) or not path.is_absolute() for path in baseline_exports)):
        raise ValueError("preflight and initial exports require the complete upgrade comparison")
    if package_status is not None and (
            upgrade_exports is None or not isinstance(package_status, Path) or not package_status.is_absolute()):
        raise ValueError("package status requires the complete upgrade comparison")
    if package_owners is not None and (
            package_status is None or not isinstance(package_owners, Path) or not package_owners.is_absolute()):
        raise ValueError("package ownership requires status and upgrade comparisons")
    if package_controls is not None and (
            package_owners is None or not isinstance(package_controls, Path) or not package_controls.is_absolute()):
        raise ValueError("package controls require program ownership and status comparisons")
    if type(package_lists) is not bool or package_lists and package_controls is None:
        raise ValueError("installed path lists require package controls")
    if type(package_checksums) is not bool or package_checksums and not package_lists:
        raise ValueError("installed file checksums require package path lists")
    if type(package_metadata) is not bool or package_metadata and not package_checksums:
        raise ValueError("installed metadata requires file checksums")
    if type(running_core) is not bool or running_core and package_controls is None:
        raise ValueError("running images require the installed package controls")
    if type(reporting_fixture) is not bool or reporting_fixture and not hardened:
        raise ValueError("reporting fixture requires the signed original configuration")
    reporting_marker = retirement.fixture_marker(commit) if reporting_fixture else None
    if type(debian_inventory) is not bool or debian_inventory and baseline_exports is None:
        raise ValueError("native inventory requires all signed and independent exports")
    if type(dpkg_database) is not bool or dpkg_database and (not debian_inventory or package_status is None):
        raise ValueError("dpkg database requires the signed Debian inventory and status exports")
    if ssh_service is not None:
        if not dpkg_database:
            raise ValueError("SSH service continuity requires the Debian package database")
        delivery._require_pin(ssh_service)
    if dpkg_baseline is not None:
        if not dpkg_database:
            raise ValueError("a pinned Debian baseline requires the complete database comparison")
        delivery._require_pin(dpkg_baseline)
    if dpkg_conffiles is not None:
        if dpkg_baseline is None or delivery._require_pin(dpkg_conffiles) == dpkg_baseline:
            raise ValueError("conffiles require separate database and installed checksum pins")
    if dpkg_conffile_metadata is not None:
        if dpkg_conffiles is None or delivery._require_pin(dpkg_conffile_metadata) in (dpkg_baseline, dpkg_conffiles):
            raise ValueError("conffile metadata requires a separate baseline and installed checksums")
    for path, enabled in ((package_snapshots, package_metadata),
                          (conffile_snapshots, dpkg_conffile_metadata is not None)):
        if path is not None and (not enabled or not isinstance(path, Path) or not path.is_absolute()):
            raise ValueError("snapshot comparison requires the matching metadata and an absolute directory")
    if recovery_image is not None and recovery_expectation is None:
        raise ValueError("independent image and route pins required")
    for pair in (recovery_expectation, configuration_expectation, unrelated_expectation):
        if pair is None:
            continue
        if (not hardened or type(pair) is not tuple or len(pair) != 2
                or any(type(pin) is not str for pin in pair) or pair[0] == pair[1]):
            raise ValueError("distinct baseline records required")
        for pin in pair:
            delivery._require_pin(pin)
    if not signed and (revoked_key_sha256 != () or hardened):
        raise ValueError("revocation and baseline checks require a reviewer pin")
    observed = delivery.identity._ObservedFiles()
    with (ExitStack() as images, delivery.v5_package_payload._private_root(evidence) as (fd, _),
          ExitStack() as retained):
        records = private.Records(fd)
        raw = records.read("campaign.json", delivery.gate.MAX_JSON_BYTES, evidence_sha256)
        fields = {"schema", "commit", "binding_sha256", "inventory_sha256", "go_version",
                  "host_sha256", "baseline_sha256", "source_sha256", "history", "filters"}
        expected_schema = SCHEMA
        if signed:
            fields.add("repeat_approval_sha256")
            expected_schema = SIGNED
        if hardened:
            fields.add("access_sha256")
            expected_schema = continuity.SCHEMA
        if paired:
            fields.add("rebuilds")
            expected_schema = PAIRED
        campaign = delivery.gate.exact_keys(delivery.gate.decode_json(raw, "campaign"), fields, "migration review")
        if (campaign["schema"] != expected_schema or campaign["commit"] != commit
                or campaign["binding_sha256"] != binding_sha256
                or hardened and campaign["baseline_sha256"] != delivery._require_pin(baseline_sha256)):
            raise ValueError("wrong review scope")
        reserved = {evidence_sha256, binding_sha256, channel_sha256, campaign["inventory_sha256"]}
        if signed:
            reviewed, expires, reserved = private.verify_review(
                records, campaign, repository=repository, commit=commit, binding_sha256=binding_sha256,
                channel_sha256=channel_sha256, evidence_sha256=evidence_sha256,
                trusted_key_sha256=trusted_key_sha256, revoked_key_sha256=revoked_key_sha256,
                now_ms=start // 1_000_000,
            )
        options = {}
        if paired:
            options = _rebuild_options(campaign, build_base, pie_builds, apk_builds, reserved, start // 1_000_000)
            options["retain"] = retained
        # Resolve discovery once. The existing channel and delivery readers
        # verify the source lineage, catalog, SBOM, signatures and six archives.
        preview = mirror.rehearse(
            origin=origin, channel_sha256=channel_sha256, first=first,
            previous=previous, previous_sha256=previous_sha256,
            repository=repository, directory=directory, support=support, binding_sha256=binding_sha256,
            release=history.TARGET, commit=commit, family="deb", installation="syswarden",
            installed_release=history.SOURCE, compare_archives=True, **options,
        )
        package, executables, epoch = _bindings(
            observed, directory, support, binding_sha256, campaign, preview, paired=paired,
        )
        counts = {"rebuilds": _rebuild_result(campaign, preview)} if paired else {}
        archive = observed.read(directory / "assets" / TARGET, delivery.gate.MAX_PACKAGE_BYTES)
        delivery._match(archive, package)
        candidate = deb.migration_members(archive, source=False)
        del archive
        stages = history.check_history(
            campaign["history"], source_sha256=campaign["source_sha256"], package_sha256=package,
            baseline_sha256=campaign["baseline_sha256"], host_sha256=campaign["host_sha256"],
            now_ms=start // 1_000_000,
        )
        # Disallow reuse of any approved history digest as a topology receipt
        # or packet record, including proofs carried only in the stage rows.
        facts = campaign["history"]
        pins = {value for row in (facts, *facts["observations"])
                for key, value in row.items() if key.endswith("_sha256") and value is not None}
        if pins & reserved:
            raise ValueError("review material reused as history")
        if signed:
            history._distinct(campaign["repeat_approval_sha256"], pins)
            if campaign["repeat_approval_sha256"] in reserved:
                raise ValueError("reused repeat approval")
        pins.update(reserved)
        if hardened:
            counts.update(continuity.check_continuity(
                records, campaign, pins, ssh_expectation=ssh_expectation,
                configuration_expectation=configuration_expectation,
                recovery_expectation=recovery_expectation, unrelated_expectation=unrelated_expectation,
                access_inventory=access_inventory, debian_inventory=debian_inventory, reporting_marker=reporting_marker,
            ))
            if recovery_image is not None:
                images.enter_context(private.observe_image(recovery_image, recovery_expectation[0]))
                counts["recovery_image_compared"] = True
        firewall.check_filters(campaign["filters"], stages, reserved=frozenset(pins))
        original, screened = _check_records(records, campaign, package, reporting_marker)
        if reporting_fixture:
            counts["reporting_fixture_exports_screened"] = screened
        rollback = None
        if rollback_directory is not None:
            # Use only independently pinned values or digests already checked
            # against the signed history. Never use a path from the archive.
            copy_fd, _ = images.enter_context(delivery.v5_package_payload._private_root(rollback_directory))
            rollback = private.Records(copy_fd)
            rollback.read(SOURCE, deb.archive.SOURCE_SIZE, campaign["source_sha256"])
            rollback.read("initial.config", MAX_RECORD_BYTES, configuration_expectation[0])
            rollback.read("route.bin", MAX_RECORD_BYTES, recovery_expectation[1])
            rollback.read("backup-manifest.bin", delivery.gate.MAX_JSON_BYTES, facts["backup_sha256"])
            rollback.require_separate_copy(records)
            counts["rollback_files_compared"] = 4
            if restore_exports is not None:
                common = {
                    "route.bin": recovery_expectation[1], "hardening.bin": access_inventory[0],
                    "ssh-policy.bin": ssh_expectation[1], "ssh-keys.bin": access_inventory[1],
                    "ssh-trust.bin": access_inventory[2], "unrelated-packages.bin": unrelated_expectation[0],
                    "unrelated-config.bin": unrelated_expectation[1],
                }
                seen = {stamp[:2] for _, stamp, _ in observed.files.values()}
                records.claim_files(seen)
                rollback.claim_files(seen)
                counts["cold_restore_files_compared"] = _stage_exports(
                    images, restore_exports, ("restored", "final_restore"), campaign, seen, common)
                if upgrade_exports is not None:
                    counts["upgrade_files_compared"] = _stage_exports(
                        images, upgrade_exports, UPGRADE_STAGES, campaign, seen, common, executables)
                    if baseline_exports is not None:
                        counts["baseline_files_compared"] = _stage_exports(
                            images, baseline_exports, ("preflight", "initial"), campaign, seen, common)
                    if package_status is not None:
                        inventory_pin = unrelated_expectation[0] if dpkg_database else None
                        counts.update(_package_status(images, package_status, campaign, seen,
                                                      inventory_pin, dpkg_baseline, dpkg_conffiles,
                                                      dpkg_conffile_metadata, ssh_service, conffile_snapshots))
                    if package_owners is not None:
                        counts.update(_package_owners(images, package_owners, campaign, seen, original.programs))
                    if package_controls is not None:
                        counts.update(_package_controls(images, package_controls, campaign, seen,
                                                        original, candidate, package_lists, package_checksums,
                                                        package_metadata, running_core, package_snapshots))
        attempt, = (row for row in facts["observations"] if row["stage"] == "interrupted")
        build.check_build(repository, commit, directory / "payloads" / TARGET, executables,
                          campaign["go_version"], attempted_ms=(facts["approved_unix_ms"] if signed
                                                                 else attempt["earliest_unix_ms"]),
                          source_date_epoch=epoch)
        expected = {item["filename"]: (item["size"], item["sha256"]) for item in preview["objects"]}
        mirror.files.verify_directory(origin / history.TARGET, expected)
        current = mirror.channel.decode(mirror.files.read_discovery(origin / "latest", channel_sha256))
        prior = None
        if previous is not None:
            prior = mirror.channel.decode(mirror.files.read_discovery(previous, previous_sha256))
        if signed:
            mirror.channel.check_transition(prior, current, reviewed // 1000)
        retained.close()
        observed.recheck()
        records.recheck()
        if rollback is not None:
            rollback.recheck()
    end = time.time_ns()
    if (end < start or end // 1_000_000_000 >= preview["expires_at"]
            or signed and end // 1_000_000 >= expires):
        raise ValueError("channel expired or clock rolled back")
    # Keep private host, configuration, boot and receipt identifiers out of
    # every result. The interrupted attempt remains visible on a full match.
    return {
        "schema": RESULT_SCHEMAS[expected_schema],
        **({"review_signature_verified": True, "reviewed_approvals": 2} if signed else {}),
        **({"access_records_compared": len(history.STAGES) + 1, "cold_restores_compared": 2,
            "ssh_policy_change_authorized": False, "ssh_negotiations_verified": False} if hardened else {}),
        **counts,
        "commit": commit,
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
           trusted_key_sha256: str | None = None, revoked_key_sha256: tuple[str, ...] = (),
           baseline_sha256: str | None = None, ssh_expectation: tuple[str, str] | None = None,
           recovery_expectation: tuple[str, str] | None = None,
           rollback_directory: Path | None = None,
           restore_exports: tuple[Path, Path] | None = None,
           upgrade_exports: tuple[Path, ...] | None = None,
           baseline_exports: tuple[Path, Path] | None = None, package_status: Path | None = None,
           package_owners: Path | None = None, package_controls: Path | None = None,
           package_lists: bool = False, package_checksums: bool = False, package_metadata: bool = False,
           debian_inventory: bool = False, dpkg_database: bool = False,
           dpkg_baseline: str | None = None, dpkg_conffiles: str | None = None,
           dpkg_conffile_metadata: str | None = None, ssh_service: str | None = None,
           package_snapshots: Path | None = None, conffile_snapshots: Path | None = None,
           running_core: bool = False, reporting_fixture: bool = False,
           recovery_image: Path | None = None, configuration_expectation: tuple[str, str] | None = None,
           unrelated_expectation: tuple[str, str] | None = None,
           access_inventory: tuple[str, str, str] | None = None,
           build_base: str | None = None, pie_builds: tuple[str, ...] | None = None,
           apk_builds: tuple[str, ...] | None = None,
           first: bool = False, previous: Path | None = None, previous_sha256: str | None = None) -> dict:
    try:
        return _review(repository=repository, directory=directory, support=support, origin=origin,
                       evidence=evidence, evidence_sha256=evidence_sha256, binding_sha256=binding_sha256,
                       commit=commit, channel_sha256=channel_sha256, first=first,
                       previous=previous, previous_sha256=previous_sha256,
                       trusted_key_sha256=trusted_key_sha256, revoked_key_sha256=revoked_key_sha256,
                       baseline_sha256=baseline_sha256, ssh_expectation=ssh_expectation,
                       rollback_directory=rollback_directory, restore_exports=restore_exports,
                       upgrade_exports=upgrade_exports, baseline_exports=baseline_exports, package_status=package_status,
                       package_owners=package_owners, package_controls=package_controls, debian_inventory=debian_inventory,
                       package_lists=package_lists, package_checksums=package_checksums,
                       package_metadata=package_metadata, running_core=running_core,
                       reporting_fixture=reporting_fixture, ssh_service=ssh_service,
                       dpkg_database=dpkg_database, dpkg_baseline=dpkg_baseline, dpkg_conffiles=dpkg_conffiles,
                       dpkg_conffile_metadata=dpkg_conffile_metadata,
                       package_snapshots=package_snapshots, conffile_snapshots=conffile_snapshots,
                       recovery_image=recovery_image, configuration_expectation=configuration_expectation,
                       recovery_expectation=recovery_expectation, unrelated_expectation=unrelated_expectation,
                       access_inventory=access_inventory, build_base=build_base,
                       pie_builds=pie_builds, apk_builds=apk_builds)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, OverflowError,
            subprocess.SubprocessError):
        raise ValueError("private migration comparison failed") from None


class _Once(argparse.Action):
    """Refuse ambiguous command lines before they can replace an earlier pin."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("repeated review input")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid migration review arguments.\n")


def main() -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False, epilog=(
        "Paired builds require --build-base, --pie-builds, --apk-builds and a signed rebuild campaign "
        "with the baseline, SSH, recovery, unrelated and access inventory checks."))
    for name in ("repository", "directory", "support", "origin", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True, action=_Once)
    for name in ("commit", "binding-sha256", "channel-sha256", "evidence-sha256"):
        parser.add_argument("--" + name, required=True, action=_Once)
    parser.add_argument("--trusted-key-sha256", action=_Once)
    parser.add_argument("--baseline-sha256", action=_Once, help="Require a signed review of this independent baseline.")
    parser.add_argument("--ssh-expectation", nargs=2, action=_Once, metavar=("SELECTION", "SHA256"),
                        help="Require the independent undeclared or disabled choice and SSH policy digest.")
    parser.add_argument("--recovery-expectation", nargs=2, action=_Once, metavar=("IMAGE_SHA256", "ROUTE_SHA256"),
                        help="Require a signed review matching the independent backup image and access route.")
    parser.add_argument("--recovery-image", type=Path, action=_Once,
                        help="Also compare a separate private backup file with the approved image digest.")
    parser.add_argument("--rollback-directory", type=Path, action=_Once,
                        help="Check separate copies of the original DEB, configuration, route and backup manifest.")
    parser.add_argument("--restore-exports", type=Path, action=_Once, nargs=2, metavar=("FIRST", "FINAL"),
                        help="Compare package, configuration and access exports from both cold restores.")
    parser.add_argument("--upgrade-exports", type=Path, action=_Once, nargs=len(UPGRADE_STAGES),
                        metavar=tuple(stage.upper() for stage in UPGRADE_STAGES),
                        help="Also compare the interruption and four installed upgrade observations.")
    parser.add_argument("--baseline-exports", type=Path, action=_Once, nargs=2, metavar=("PREFLIGHT", "INITIAL"),
                        help="Also check independent access and baseline exports before the first upgrade.")
    parser.add_argument("--package-status", type=Path, action=_Once,
                        help="Compare separate dpkg status exports and logs through both restores.")
    parser.add_argument("--package-controls", type=Path, action=_Once,
                        help="Check separate dpkg maintainer script and signature catalog exports.")
    parser.add_argument("--package-lists", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Also match the installed path lists against the corresponding DEB archives.")
    parser.add_argument("--package-checksums", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Also match every regular installed data file against the corresponding DEB.")
    parser.add_argument("--package-metadata", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Also compare installed file types, modes, owners and launcher targets with both DEBs.")
    parser.add_argument("--package-snapshots", type=Path, action=_Once,
                        help="Read private file and launcher copies from the seven installed stages.")
    parser.add_argument("--conffile-snapshots", type=Path, action=_Once,
                        help="Read private copies of active unrelated conffiles at all nine stages.")
    parser.add_argument("--running-core", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Match independent running core images to the original and candidate DEBs.")
    parser.add_argument("--reporting-fixture", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Check a synthetic value across historical settings and subsequent observations.")
    parser.add_argument("--package-owners", type=Path, action=_Once,
                        help="Check dpkg program owners and original program bytes through both restores.")
    parser.add_argument("--debian-inventory", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Require a sorted native dpkg inventory for the signed unrelated package baseline.")
    parser.add_argument("--dpkg-database", nargs=0, action=_Once, default=argparse.SUPPRESS,
                        help="Also compare full status database copies against both Debian inventories.")
    parser.add_argument("--ssh-service", action=_Once, metavar="PREFLIGHT_SHA256",
                        help="Compare the Debian SSH service with a separately approved preflight observation.")
    parser.add_argument("--dpkg-baseline", action=_Once, metavar="PREFLIGHT_SHA256",
                        help="Compare unrelated package metadata with the independently pinned preflight database.")
    parser.add_argument("--dpkg-conffiles", action=_Once, metavar="CHECKSUMS_SHA256",
                        help="Compare active unrelated conffiles with a separately pinned installed inventory.")
    parser.add_argument("--dpkg-conffile-metadata", action=_Once, metavar="METADATA_SHA256",
                        help="Compare installed conffile metadata with the administrator baseline.")
    parser.add_argument("--configuration-expectation", nargs=2, action=_Once, metavar=("V4_SHA256", "V5_SHA256"),
                        help="Require the independent original and migrated configuration digests.")
    parser.add_argument("--unrelated-expectation", nargs=2, action=_Once, metavar=("PACKAGES_SHA256", "CONFIG_SHA256"),
                        help="Compare signed unrelated package and configuration exports at each stage.")
    parser.add_argument("--access-inventory", nargs=3, action=_Once,
                        metavar=("HARDENING_SHA256", "KEYS_SHA256", "TRUST_SHA256"),
                        help="Require SSH and recovery expectations and compare every route export.")
    parser.add_argument("--revoked-key-sha256", action="append", default=[])
    mirror.add_build_options(parser, _Once)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--first", action=_Once, nargs=0, default=argparse.SUPPRESS)
    mode.add_argument("--previous", type=Path, action=_Once)
    parser.add_argument("--previous-sha256", action=_Once)
    options = vars(parser.parse_args())
    for name in ("ssh_expectation", "recovery_expectation", "configuration_expectation",
                 "unrelated_expectation", "access_inventory", "restore_exports", "upgrade_exports",
                 "baseline_exports", "pie_builds", "apk_builds"):
        if options[name] is not None:
            options[name] = tuple(options[name])
    options["revoked_key_sha256"] = tuple(options["revoked_key_sha256"])
    try:
        report = review(**options)
    except ValueError:
        print("Private migration comparison failed. No result issued.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
