"""Reconcile synthetic signed migration records, four exports and six archives."""

import base64
import contextlib
from dataclasses import replace
import io
import json
from pathlib import Path
import shlex
import sys
import unittest
from unittest.mock import patch

if __package__:
    from .v5_archive_members_test import BINARIES
    from . import v5_migration_review_test as signed
    from . import v5_origin_build_test as builds
else:
    from v5_archive_members_test import BINARIES
    import v5_migration_review_test as signed
    import v5_origin_build_test as builds


migration = signed.migration


class MigrationRebuildTests(builds.OriginBuildFixture, signed.SignedFixture, unittest.TestCase):
    @staticmethod
    def executable_bytes(binary, family):
        data = builds.OriginBuildFixture.executable_bytes(binary, family)
        if binary == "syswarden-cli":
            data += b":abuse" + b"ipdb"
        return data

    def setUp(self):
        super().setUp()
        self.inputs.update(self.prepare_access_inventory(), unrelated_expectation=self.prepare_unrelated_exports())
        self.inputs.update(self.builds)
        impact = migration.rebuild.sources.review(self.repository, self.base, self.commit, "1.26.12")
        self.scope = {key: impact[key] for key in ("base", "content_sha256", "changes_sha256")}
        for profile, key in (("pie", "pie_builds"), ("static-apk", "apk_builds")):
            self.scope[profile] = dict(plan_sha256=self.inputs[key][1], rebuild_plan_sha256=self.inputs[key][3])
        self.campaign.update(schema="syswarden.deb-rebuild-review.v1", rebuilds=self.scope)
        self.sign()

    def test_signed_builds_preserve_interruption_and_both_cold_restores(self):
        self.assertEqual(len(list(self.evidence.iterdir())), 131)
        result = self.compare()
        self.assertEqual(len(self.reads), 15)
        self.assertEqual(result["schema"], "syswarden.deb-rebuild-comparison.v1")
        self.assertEqual(result["source"], "v4.10.4")
        self.assertEqual(result["stages"][1], {"stage": "interrupted", "status": "interrupted"})
        self.assertTrue(result["review_signature_verified"])
        self.assertEqual(result["reviewed_approvals"], 2)
        self.assertEqual(result["cold_restores_compared"], 2)
        self.assertEqual(result["route_exports_compared"], 9)
        self.assertEqual(result["unrelated_exports_compared"], 18)
        self.assertEqual(result["rebuilds"]["matching_pairs"], 6)
        self.assertEqual(result["rebuilds"]["archive_executables_compared"], 18)
        self.assertEqual(result["rebuilds"]["archive_executables_by_family"], dict(deb=6, rpm=6, apk=6))
        (self.evidence / "final_restore.unrelated_packages").unlink()
        self.reject()

    def test_signed_rehearsal_checks_an_independent_configuration_transition(self):
        pair = (signed.digest(b"synthetic:original config"), signed.digest(b"synthetic:migrated config"))
        result = self.compare(configuration_expectation=pair)
        self.assertEqual(result["configuration_exports_compared"], 7)
        self.assertEqual(result["stages"][1]["status"], "interrupted")
        for pin in pair:
            self.assertNotIn(pin, json.dumps(result))
        for invalid in (pair[::-1], (pair[0], pair[0]), pair[:1], list(pair), (pair[0], None)):
            self.reject(configuration_expectation=invalid)
        # A fresh seal over mutually consistent exports cannot approve a
        # different conversion on behalf of the independent reviewer.
        for stage in migration.history.V5_STAGES:
            self.rows[stage]["config_sha256"] = self.retain(stage + ".config", b"different conversion")
        self.sign()
        self.assertNotIn("configuration_exports_compared", self.compare())
        self.reject(configuration_expectation=pair)

    def test_synthetic_reporting_value_is_confined_to_original_and_cold_restore_settings(self):
        marker = b"syswarden-retired-fixture-" + self.commit.encode("ascii")
        self.reject(reporting_fixture=True)

        def configure(value):
            self.prepare_continuity(original_config=b"synthetic old setting=" + value)
            self.campaign["schema"] = migration.PAIRED
            self.sign()

        configure(marker + marker)
        self.reject(reporting_fixture=True)
        configure(marker)
        self.reject(reporting_fixture=1)
        report = self.compare(reporting_fixture=True)
        self.assertEqual(report["reporting_fixture_exports_screened"], 36)
        self.assertFalse(report["live_protection_verified"] or report["release_acceptance"])
        self.assertNotIn(marker, signed.encode(report))
        # Reseal each observation so a digest mismatch cannot hide a missing screen.
        bad = marker.replace(b"-", b"%252d")
        sample = self.campaign["filters"][-1]["ipv6"]["blocked"]
        name = "repeated-ipv6-blocked.bin"
        original = (self.evidence / name).read_bytes()
        sample["evidence_sha256"] = self.retain(name, b"\x00\xff" + bad)
        self.sign()
        self.assertNotIn("reporting_fixture_exports_screened", self.compare())
        self.reject(reporting_fixture=True)
        sample["evidence_sha256"] = self.retain(name, original)
        for stage in migration.history.V5_STAGES:
            self.rows[stage]["config_sha256"] = self.retain(stage + ".config", b"other=" + marker)
        self.sign()
        self.assertTrue(self.compare()["review_signature_verified"])
        self.reject(reporting_fixture=True)
        for stage in migration.history.V5_STAGES:
            self.rows[stage]["config_sha256"] = self.retain(stage + ".config", b"synthetic:migrated config")
        self.rows["rebooted"]["evidence_sha256"] = self.retain("rebooted.log", b"event " + bad)
        configure(marker)
        self.assertTrue(self.compare()["review_signature_verified"])
        self.reject(reporting_fixture=True)
        encoded = base64.b64encode(b"event=" + marker + b"\n")
        self.rows["rebooted"]["evidence_sha256"] = self.retain("rebooted.log", b'{"data":"' + encoded + b'"}')
        configure(marker)
        self.assertTrue(self.compare()["review_signature_verified"])
        self.reject(reporting_fixture=True)

    def rollback_copy(self):
        directory = self.evidence.parent / "rollback"
        directory.mkdir(mode=0o700)
        for name in (migration.SOURCE, "initial.config", "route.bin", "backup-manifest.bin"):
            path = directory / name
            path.write_bytes((self.evidence / name).read_bytes())
            path.chmod(0o400)
        return directory

    def restore_copies(self, stages=("restored", "final_restore")):
        copies = []
        for stage in stages:
            directory = self.evidence.parent / stage
            directory.mkdir(mode=0o700)
            copies.append(directory)
            for role in ("config", "route", "hardening", "ssh_policy", "ssh_keys", "ssh_trust",
                         "unrelated_packages", "unrelated_config", "access", "session", migration.SOURCE):
                source, name = stage + "." + role, role.replace("_", "-") + ".bin"
                if stage == "preflight":
                    if role in ("config", migration.SOURCE):
                        continue
                    if role == "access":
                        source = "ssh.bin"
                if role == migration.SOURCE:
                    name = source = role
                path = directory / name
                path.write_bytes((self.evidence / source).read_bytes())
                path.chmod(0o600)
        return tuple(copies)

    def restore_options(self):
        image = self.evidence.parent / "backup" / "recovery.img"
        image.parent.mkdir(mode=0o700)
        image.write_bytes(b"synthetic backup image")
        image.chmod(0o400)
        pair = (signed.digest(b"synthetic:original config"), signed.digest(b"synthetic:migrated config"))
        return dict(rollback_directory=self.rollback_copy(), configuration_expectation=pair,
                    recovery_image=image, restore_exports=self.restore_copies())

    def upgrade_copies(self):
        copies = []
        for stage in ("interrupted", "recovered", "reloaded", "rebooted", "repeated"):
            directory = self.evidence.parent / stage
            directory.mkdir(mode=0o700)
            copies.append(directory)
            files = {"stage.log": self.evidence / (stage + ".log")}
            for role in ("route", "hardening", "ssh_policy", "ssh_keys", "ssh_trust",
                         "unrelated_packages", "unrelated_config", "access", "session"):
                files[role.replace("_", "-") + ".bin"] = self.evidence / (stage + "." + role)
            if stage != "interrupted":
                files["config.bin"] = self.evidence / (stage + ".config")
                binaries = self.directory / "payloads" / migration.TARGET / "opt/syswarden/bin"
                files.update({name: binaries / name for name in builds.NAMES})
            for name, source in files.items():
                path = directory / name
                path.write_bytes(source.read_bytes())
                path.chmod(0o600)
        return tuple(copies)

    def package_status(self):
        directory = self.evidence.parent / "status"
        directory.mkdir(mode=0o700)
        for stage in self.rows:
            log = directory / (stage + ".log")
            log.write_bytes((self.evidence / log.name).read_bytes())
            log.chmod(0o600)
            if stage != "interrupted":
                version = "4.10.4" if stage in ("initial", "restored", "final_restore") else "5.00.0"
                path = directory / (stage + ".status")
                path.write_bytes(f"syswarden\t{version}\tamd64\tinstall ok installed\n".encode())
                path.chmod(0o600)
        return directory

    def ownership_exports(self):
        directory = self.evidence.parent / "owners"
        directory.mkdir(mode=0o700)
        expected = b"".join(f"syswarden: /{path}\n".encode() for path in sorted(BINARIES))

        def capture(name, data):
            output = directory / name
            output.write_bytes(data)
            output.chmod(0o600)

        for stage in self.rows:
            capture(stage + ".log", (self.evidence / (stage + ".log")).read_bytes())
            if stage != "interrupted":
                capture(stage + ".owners", expected)
            if stage in ("initial", "restored", "final_restore"):
                for path, (_, data) in BINARIES.items():
                    capture(stage + "." + Path(path).name, data)
        options = dict(self.restore_options(), upgrade_exports=self.upgrade_copies(),
                       package_status=self.package_status(), package_owners=directory)
        return options, capture, expected

    def test_dpkg_program_owners_and_original_bytes_follow_each_known_installation(self):
        options, capture, expected = self.ownership_exports()
        directory = options["package_owners"]
        result = self.compare(**options)
        self.assertEqual((result["package_owners_compared"], result["original_binaries_compared"]), (21, 9))
        self.assertFalse(result["native_installation_acceptance"])
        self.reject(**(options | dict(package_status=None)))
        for name, data in (("initial.syswarden-cli", b"modified"),
                           ("restored.syswarden-core", self.executable_bytes("syswarden-core", "deb")),
                           ("final_restore.syswarden-tui", b"missing bytes"),
                           ("recovered.owners", expected.replace(b"syswarden:", b"syswarden-base:")),
                           ("reloaded.owners", expected + expected),
                           ("rebooted.owners", expected.replace(b"/bin/", b"/other/")),
                           ("repeated.owners", expected + b"local diversion\n"),
                           ("interrupted.log", b"substitution")):
            original = (directory / name).read_bytes()
            capture(name, data)
            with self.subTest(name=name):
                self.reject(**options)
            capture(name, original)
        capture("interrupted.owners", expected)
        self.reject(**options)

    def control_exports(self):
        options, _, _ = self.ownership_exports()
        directory = self.evidence.parent / "controls"
        directory.mkdir(mode=0o700)

        def capture(name, data):
            output = directory / name
            output.write_bytes(data)
            output.chmod(0o600)

        for stage in self.rows:
            capture(stage + ".log", (self.evidence / (stage + ".log")).read_bytes())
            if stage == "interrupted":
                continue
            original = stage in ("initial", "restored", "final_restore")
            hooks = ("preinst", "postinst", "prerm")
            for hook in hooks:
                capture(stage + "." + hook, hook.encode("ascii"))
            if original:
                capture(stage + ".postrm", b"after removal")
            inventory = b"preinst\tpresent\npostinst\tpresent\nprerm\tpresent\npostrm\t"
            capture(stage + ".hooks", inventory + (b"present\n" if original else b"absent\n"))
            capture(stage + ".signatures.json", b"{}\n" if original else b'{"fixture":true}\n')
        return options | dict(package_controls=directory), capture

    def test_maintainer_scripts_follow_upgrade_and_cold_restores(self):
        options, capture = self.control_exports()
        directory = options["package_controls"]
        report = self.compare(**options)
        self.assertEqual(report["maintainer_scripts_compared"], 24)
        self.assertFalse(report["native_installation_acceptance"])
        self.reject(**(options | dict(package_owners=None)))
        for name in ("initial.preinst", "restored.postrm", "final_restore.postrm",
                     "recovered.hooks", "reloaded.postinst", "rebooted.prerm", "repeated.hooks"):
            with self.subTest(name=name):
                original = (directory / name).read_bytes()
                capture(name, original.replace(b"absent", b"present") if name.endswith(".hooks") else b"changed")
                self.reject(**options)
                capture(name, original)
        capture("recovered.postrm", b"after removal")
        self.reject(**options)

    def test_running_core_matches_the_package_at_upgrade_reload_reboot_and_both_returns(self):
        options, capture = self.control_exports()
        options["running_core"] = True
        original = BINARIES["opt/syswarden/bin/syswarden-core"][1]
        current = self.executable_bytes("syswarden-core", "deb")
        for stage in self.rows:
            if stage != "interrupted":
                capture(stage + ".running-core", original if stage in migration.history.V4_STAGES else current)
        report = self.compare(**options)
        self.assertEqual(report["running_core_images_compared"], 7)
        self.assertFalse(report["native_installation_acceptance"] or report["live_protection_verified"])
        self.reject(**(options | dict(package_controls=None)))
        self.reject(**(options | dict(running_core=1)))
        for stage in (*migration.history.V4_STAGES, *migration.history.V5_STAGES):
            name = stage + ".running-core"
            previous = (options["package_controls"] / name).read_bytes()
            capture(name, current if stage in migration.history.V4_STAGES else original)
            with self.subTest(stage=stage):
                self.reject(**options)
            capture(name, previous)
        capture("interrupted.running-core", current)
        self.reject(**options)

    def list_exports(self):
        options, capture = self.control_exports()
        options["package_lists"] = True
        rows = [b"/opt/syswarden/signatures.json", *(b"/" + name.encode() for name in sorted(BINARIES))]
        current = b"\n".join(rows[::-1]) + b"\n"
        previous = b"/.\n/opt\n" + current
        for stage in self.rows:
            if stage != "interrupted":
                original = stage in ("initial", "restored", "final_restore")
                capture(stage + ".list", previous if original else current)
        return options, capture, rows, current, previous

    def test_dpkg_file_lists_match_original_and_candidate_members_across_both_returns(self):
        options, capture, rows, current, previous = self.list_exports()
        directory = options["package_controls"]
        report = self.compare(**options)
        self.assertEqual(report["package_lists_compared"], 7)
        self.assertNotIn("/opt/", json.dumps(report))
        self.assertFalse(report["native_installation_acceptance"])
        self.reject(**(options | dict(package_controls=None)))
        self.reject(**(options | dict(package_lists=1)))
        for stage, replacement in (
                ("initial", current), ("restored", previous + b"/opt\n"), ("final_restore", previous[:-1]),
                ("recovered", previous), ("reloaded", current + b"/control/postinst\n"),
                ("rebooted", current.replace(rows[0], rows[1])), ("repeated", current + b"/local\n")):
            name = stage + ".list"
            original = (directory / name).read_bytes()
            capture(name, replacement)
            with self.subTest(stage=stage):
                self.reject(**options)
            capture(name, original)
        capture("interrupted.list", current)
        self.reject(**options)

    def checksum_exports(self):
        options, capture, _, _, _ = self.list_exports()
        options["package_checksums"] = True

        def sums(original):
            files = {path: data if original else self.executable_bytes(Path(path).name, "deb")
                     for path, (_, data) in BINARIES.items()}
            files["opt/syswarden/signatures.json"] = b"{}\n" if original else b'{"fixture":true}\n'
            return b"".join(f"{signed.digest(files[path])}  /{path}\n".encode() for path in sorted(files))

        source, target = sums(True), sums(False)
        for stage in self.rows:
            if stage != "interrupted":
                capture(stage + ".sha256", source if stage in migration.history.V4_STAGES else target)
        return options, capture, source, target

    def test_regular_file_checksums_follow_each_deb_through_upgrade_and_restoration(self):
        options, capture, source, target = self.checksum_exports()
        directory = options["package_controls"]
        result = self.compare(**options)
        self.assertEqual(result["package_file_checksums_compared"], 28)
        self.assertFalse(result["native_installation_acceptance"])
        self.assertNotIn(source[:64].decode(), json.dumps(result))
        self.reject(**(options | dict(package_lists=False)))
        self.reject(**(options | dict(package_checksums=1)))
        for stage, replacement in (("initial", target), ("restored", source[:-1]), ("final_restore", target),
                                   ("recovered", source), ("reloaded", target.replace(b"/bin/", b"/etc/")),
                                   ("rebooted", target.replace(target[:64], b"0" * 64)),
                                   ("repeated", target + target)):
            name = stage + ".sha256"
            original = (directory / name).read_bytes()
            capture(name, replacement)
            with self.subTest(stage=stage):
                self.reject(**options)
            capture(name, original)
        capture("interrupted.sha256", source)
        self.reject(**options)

    def metadata_exports(self):
        options, capture, _, _ = self.checksum_exports()
        options["package_metadata"] = True
        original = (b"".join(f"file\t0750\t0\t0\t-\t/{path}\n".encode() for path in sorted(BINARIES))
                    + b"file\t0644\t0\t0\t-\t/opt/syswarden/signatures.json\n")
        for stage in self.rows:
            if stage != "interrupted":
                actual = original if stage in migration.history.V4_STAGES else original.replace(b"0750", b"0755")
                capture(stage + ".metadata", actual)
        return options, capture, original

    def package_copies(self):
        options, _, _ = self.metadata_exports()
        snapshots = self.evidence.parent / "packages"
        snapshots.mkdir(mode=0o700)
        options["package_snapshots"] = snapshots
        for stage in self.rows:
            if stage == "interrupted":
                continue
            copy = snapshots / stage
            copy.mkdir(mode=0o700)
            for subdir in ("opt", "opt/syswarden", "opt/syswarden/bin"):
                (copy / subdir).mkdir(mode=0o700)
            original = stage in migration.history.V4_STAGES
            for path, (_, data) in BINARIES.items():
                (copy / path).write_bytes(data if original else self.executable_bytes(Path(path).name, "deb"))
                (copy / path).chmod(0o600)
            catalog = copy / "opt/syswarden/signatures.json"
            catalog.write_bytes((options["package_controls"] / (stage + ".signatures.json")).read_bytes())
            catalog.chmod(0o400)
        return options, snapshots

    def test_package_snapshots_read_the_original_and_candidate_files_through_both_returns(self):
        options, snapshots = self.package_copies()
        report = self.compare(**options)
        self.assertEqual(report["package_copies_compared"], 28)
        self.assertFalse(report["native_installation_acceptance"])
        self.assertNotIn(str(snapshots), json.dumps(report))
        self.reject(**(options | dict(package_metadata=False)))
        for stage in (*migration.history.V4_STAGES, *migration.history.V5_STAGES):
            image = snapshots / stage / "opt/syswarden/bin/syswarden-core"
            previous = image.read_bytes()
            image.write_bytes(previous + b"alteration")
            with self.subTest(stage=stage):
                self.reject(**options)
            image.write_bytes(previous)
        (snapshots / "interrupted").mkdir(mode=0o700)
        self.reject(**options)

    def test_package_copies_reject_extra_entries_and_late_nested_directory_changes(self):
        options, snapshots = self.package_copies()
        controls = options["package_controls"]

        def compare(stack, stage):
            return migration.private.compare_snapshot(
                stack, snapshots / stage, set(), (controls / (stage + ".sha256")).read_bytes(),
                (controls / (stage + ".metadata")).read_bytes())

        for stage in (*migration.history.V4_STAGES, *migration.history.V5_STAGES):
            extra = snapshots / stage / "opt/syswarden/bin/saved"
            for kind in ("file", "link", "directory"):
                with self.subTest(stage=stage, kind=kind):
                    if kind == "file":
                        extra.write_bytes(b"private-sentinel")
                    elif kind == "link":
                        extra.symlink_to("missing")
                    else:
                        extra.mkdir(mode=0o700)
                    with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
                        compare(stack, stage)
                    if kind == "directory":
                        extra.rmdir()
                    else:
                        extra.unlink()
        report = self.compare(**options)
        self.assertEqual(report["package_copies_compared"], 28)
        self.assertFalse(report["native_installation_acceptance"])
        with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
            compare(stack, "rebooted")
            (snapshots / "rebooted/opt/syswarden/bin/new").mkdir(mode=0o700)

    def test_snapshot_launcher_checks_literal_link_and_rechecks_the_file_binding(self):
        root = self.evidence.parent / "launcher-snapshot"
        root.mkdir(mode=0o700)
        binary = root / "binary"
        binary.write_bytes(b"fixture")
        binary.chmod(0o600)
        sums = signed.digest(b"fixture").encode() + b"  /binary\n"
        launcher = root / "launcher"
        metadata = b"link\t0777\t0\t0\t/binary\t/launcher\n"
        launcher.symlink_to("/binary")
        compare = migration.private.compare_snapshot
        with contextlib.ExitStack() as stack:
            self.assertEqual(compare(stack, root, set(), sums, metadata), 2)
        with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
            compare(stack, root, set(), sums, metadata)
            binary.rename(root / "retained")
            binary.write_bytes(b"fixture")
            binary.chmod(0o600)
        launcher.unlink()
        launcher.symlink_to("binary")
        with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
            compare(stack, root, set(), sums, metadata)

    def test_installed_modes_and_owners_follow_the_correct_archive_through_both_returns(self):
        options, capture, original = self.metadata_exports()
        directory = options["package_controls"]
        result = self.compare(**options)
        self.assertEqual(result["package_metadata_entries_compared"], 28)
        self.assertFalse(result["native_installation_acceptance"])
        self.assertNotIn("/opt/", json.dumps(result))
        self.reject(**(options | dict(package_checksums=False)))
        self.reject(**(options | dict(package_metadata=1)))
        for stage, old, new in (("initial", b"0750", b"0755"), ("recovered", b"0755", b"0750"),
                                ("reloaded", b"\t0\t0", b"\t1\t0"), ("rebooted", b"\t0\t0", b"\t0\t1"),
                                ("restored", b"file", b"link"), ("repeated", b"\t-", b"\t/other"),
                                ("final_restore", b"/bin/", b"/alt/")):
            name = stage + ".metadata"
            actual = (directory / name).read_bytes()
            capture(name, actual.replace(old, new, 1))
            with self.subTest(stage=stage):
                self.reject(**options)
            capture(name, actual)
        capture("interrupted.metadata", original)
        self.reject(**options)

    def test_catalog_exports_require_exact_deb_and_signed_stage(self):
        options, capture = self.control_exports()
        directory = options["package_controls"]
        report = self.compare(**options)
        self.assertEqual(report["signature_catalogs_compared"], 7)
        self.assertFalse(report["release_acceptance"])
        for name, other in (("initial.signatures.json", "recovered.signatures.json"),
                            ("repeated.signatures.json", "restored.signatures.json"),
                            ("interrupted.log", "initial.log")):
            with self.subTest(name=name):
                original = (directory / name).read_bytes()
                capture(name, (directory / other).read_bytes())
                self.reject(**options)
                capture(name, original)
        capture("interrupted.signatures.json", b"{}\n")
        self.reject(**options)

    def debian_exports(self):
        manager = b"dpkg\t1.22.1\tamd64\tinstall ok installed\n"
        held = b"example-data\t2.0~rc1-1+deb13u1\tall\thold ok installed\n"
        server = b"openssh-server\t1:10.0p1-1\tamd64\tinstall ok installed\n"
        raw = manager + held + server
        pin = signed.digest(raw)
        for row in self.rows.values():
            row["unrelated_packages_sha256"] = pin
        self.inputs.update(self.prepare_access_inventory())
        self.campaign["schema"] = migration.PAIRED
        self.inputs["unrelated_expectation"] = (pin, self.inputs["unrelated_expectation"][1])
        for stage in ("preflight", *self.rows):
            self.retain(stage + ".unrelated_packages", raw)
        self.sign()
        options = dict(self.restore_options(), upgrade_exports=self.upgrade_copies(),
                       baseline_exports=self.restore_copies(("preflight", "initial")), debian_inventory=True)
        return options, manager, held, server

    def test_debian_inventory_checks_signed_native_rows_at_all_access_observations(self):
        options, manager, held, server = self.debian_exports()
        raw = manager + held + server
        result = self.compare(**options)
        self.assertEqual(result["debian_inventories_compared"], 9)
        self.assertNotIn("openssh-server", json.dumps(result))
        self.reject(**(options | dict(baseline_exports=None)))
        self.reject(**(options | dict(debian_inventory=1)))
        (options["upgrade_exports"][0] / "unrelated-packages.bin").write_bytes(manager + server)
        self.reject(**options)
        for invalid in (raw[:-1], manager + held, server + manager, manager + manager + server,
                        raw.replace(b"dpkg", b"syswarden"), raw.replace(b"example-data", b"syswarden-base"),
                        raw.replace(b"1.22.1", b"unknown"), raw.replace(b"amd64", b"all"),
                        raw.replace(b"hold ok installed", b"install ok unpacked"), raw + b"\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                migration.continuity._installed_packages(invalid)

    def database_exports(self):
        options, manager, held, server = self.debian_exports()
        directory = self.package_status()

        def paragraph(row):
            name, version, architecture, status = row.rstrip(b"\n").split(b"\t")
            return (b"Package: " + name + b"\nStatus: " + status + b"\nArchitecture: " + architecture
                    + b"\nVersion: " + version + b"\nDescription: fixture\n continued\n\n")

        other = paragraph(server) + paragraph(manager) + paragraph(held)
        for stage in ("preflight", *self.rows):
            if stage == "interrupted":
                package = b"Package: syswarden\nStatus: install ok unpacked\n\n"
            elif stage == "preflight":
                package = b""
            else:
                package = paragraph((directory / (stage + ".status")).read_bytes())
            path = directory / (stage + ".database")
            path.write_bytes(package + other)
            path.chmod(0o600)
        return options | dict(package_status=directory, dpkg_database=True), other

    def ssh_service_exports(self, *, include_restarts=False):
        options, _ = self.database_exports()
        directory = options["package_status"]
        for index, group in enumerate(migration.history.BOOTS, 1):
            data = (b"Id=ssh.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\n"
                    b"SubState=running\nResult=success\nNeedDaemonReload=no\nControlPID=0\n"
                    b"MainPID=101\nInvocationID=" + str(index).encode() * 32 + b"\n")
            if include_restarts:
                data += b"NRestarts=0\nExecMainStartTimestampMonotonic=" + str(500 - index).encode() + b"\n"
            for stage in (("preflight", *group) if index == 1 else group):
                path = directory / (stage + ".ssh-service")
                path.write_bytes(data)
                path.chmod(0o600)
        before = (directory / "preflight.ssh-service").read_bytes()
        options["ssh_service"] = signed.digest(before)
        return options

    def test_ssh_service_is_continuous_on_each_boot_and_fresh_after_each_cold_return(self):
        options = self.ssh_service_exports()
        directory = options["package_status"]
        report = self.compare(**options)
        self.assertEqual(report["ssh_service_snapshots_compared"], 9)
        self.assertNotIn("ssh_restart_snapshots_compared", report)
        self.assertEqual(report["stages"][1]["status"], "interrupted")
        self.assertNotIn("InvocationID", json.dumps(report))
        self.assertFalse(report["native_installation_acceptance"])
        self.reject(**(options | dict(ssh_service="b" * 64)))
        self.reject(**(options | dict(dpkg_database=False)))
        for stage, old, new in (("initial", b"MainPID=101", b"MainPID=102"),
                                ("interrupted", b"1" * 32, b"2" * 32),
                                ("recovered", b"active", b"inactive"),
                                ("reloaded", b"ControlPID=0", b"ControlPID=1"),
                                ("rebooted", b"2" * 32, b"1" * 32),
                                ("restored", b"3" * 32, b"0" * 32),
                                ("repeated", b"enabled", b"disabled"),
                                ("final_restore", b"4" * 32, b"3" * 32),
                                ("final_restore", b"MainPID=101", b"MainPID=0"),
                                ("final_restore", b"MainPID=101", b"MainPID=101\nMainPID=101"),
                                ("final_restore", b"Reload=no", b"Reload=yes")):
            path = directory / (stage + ".ssh-service")
            original = path.read_bytes()
            path.write_bytes(original.replace(old, new))
            with self.subTest(stage=stage, field=old):
                self.reject(**options)
            path.write_bytes(original)
        (directory / "interrupted.ssh-service").unlink()
        self.reject(**options)

    def test_ssh_service_pinned_restart_profile_tracks_each_boot_and_interruption(self):
        options = self.ssh_service_exports(include_restarts=True)
        directory = options["package_status"]
        report = self.compare(**options)
        self.assertEqual(report["ssh_service_snapshots_compared"], 9)
        self.assertEqual(report["ssh_restart_snapshots_compared"], 9)
        self.assertFalse(report["native_installation_acceptance"])
        self.assertNotIn("ExecMainStartTimestampMonotonic", json.dumps(report))
        for stage, old, new in (
                ("preflight", b"NRestarts=0\n", b""),
                ("preflight", b"ExecMainStartTimestampMonotonic=499\n", b""),
                ("initial", b"499", b"0499"),
                ("interrupted", b"499", b"500"),
                ("recovered", b"NRestarts=0", b"NRestarts=1"),
                ("reloaded", b"NRestarts=0\nExecMainStartTimestampMonotonic=499\n", b""),
                ("rebooted", b"498", b"0"),
                ("restored", b"497", b"18446744073709551615"),
                ("repeated", b"497", b"496"),
                ("final_restore", b"NRestarts=0", b"NRestarts=00")):
            path = directory / (stage + ".ssh-service")
            original = path.read_bytes()
            changed = original.replace(old, new)
            self.assertNotEqual(changed, original)
            path.write_bytes(changed)
            with self.subTest(stage=stage, field=old):
                pin = signed.digest(changed) if stage == "preflight" else options["ssh_service"]
                self.reject(**(options | dict(ssh_service=pin)))
            path.write_bytes(original)
        self.assertEqual(self.compare(**options)["ssh_service_snapshots_compared"], 9)

    def test_raw_dpkg_database_matches_the_recovered_and_restored_full_package(self):
        options, other = self.database_exports()
        directory = options["package_status"]
        report = self.compare(**options)
        self.assertEqual(report["dpkg_installations_compared"], 7)
        self.assertEqual(report["stages"][1]["status"], "interrupted")
        self.assertFalse(report["native_installation_acceptance"])
        self.reject(**(options | dict(package_status=None)))
        self.reject(**(options | dict(dpkg_database=1)))
        for stage, before, after in (
                ("initial", b"4.10.4", b"5.00.0"), ("restored", b"4.10.4", b"5.00.0"),
                ("final_restore", b"install ok installed", b"install ok unpacked"),
                ("recovered", b"5.00.0", b"4.10.4"), ("rebooted", b"amd64", b"all"),
                ("reloaded", b"syswarden", b"syswarden-base"), ("repeated", b"5.00.0", b"5.00.0\n continued")):
            path = directory / (stage + ".database")
            original = path.read_bytes()
            path.write_bytes(original.replace(before, after, 1))
            with self.subTest(stage=stage):
                self.reject(**options)
            path.write_bytes(original)
        (directory / "repeated.database").write_bytes(other)
        self.reject(**options)

    def test_raw_dpkg_inventory_preserves_held_and_unrelated_packages_even_at_interruption(self):
        options, other = self.database_exports()
        report = self.compare(**options)
        self.assertEqual(report["dpkg_databases_compared"], 9)
        self.assertNotIn("openssh-server", json.dumps(report))
        self.reject(**(options | dict(debian_inventory=False)))
        directory = options["package_status"]
        for stage in ("preflight", "interrupted", "final_restore"):
            path = directory / (stage + ".database")
            original = path.read_bytes()
            path.write_bytes(original.replace(b"hold ok", b"install ok"))
            with self.subTest(stage=stage):
                self.reject(**options)
            path.write_bytes(original)
        status = migration.deb.status_inventory
        self.assertEqual(status(other, None), status(other[:-1], None))
        for bad in (other[:-2], other + other, other + b"\n", other.replace(b"dpkg", b"syswarden-base"),
                    other.replace(b"dpkg", b"dpkg\npACKAGE: dpkg"), other.replace(b"dpkg", b"dpkg\t1"),
                    other.replace(b"dpkg", b"dpkg\x00"), other.replace(b"Status:", b"Other:")):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                status(bad, None)
        (directory / "interrupted.database").unlink()
        self.reject(**options)

    def test_pinned_debian_baseline_keeps_unrelated_conffiles_and_dependencies_through_recovery(self):
        options, other = self.database_exports()
        directory = options["package_status"]
        fields = b"Depends: fixture\nConffiles:\n /etc/example.conf " + b"a" * 32 + b"\n"
        retained = other.replace(b"Description:", fields + b"Description:", 1)
        for stage in ("preflight", *self.rows):
            path = directory / (stage + ".database")
            path.write_bytes(path.read_bytes().replace(other, retained))
        # Paragraph order can change when dpkg rewrites the database.
        path = directory / "preflight.database"
        reordered = b"\n\n".join(reversed(retained[:-2].split(b"\n\n"))) + b"\n\n"
        path.write_bytes(reordered)
        options["dpkg_baseline"] = signed.digest(reordered)
        report = self.compare(**options)
        self.assertEqual(report["dpkg_metadata_snapshots_compared"], 9)
        self.assertNotIn("example.conf", json.dumps(report))
        self.assertFalse(report["live_protection_verified"])
        self.reject(**(options | dict(dpkg_baseline=signed.digest(retained))))
        self.reject(**(options | dict(dpkg_database=False)))
        for stage, change in (("initial", fields.replace(b"fixture", b"changed")),
                              ("interrupted", fields.replace(b"a" * 32, b"b" * 32)),
                              ("restored", fields.replace(b"conf ", b"conf.old ")), ("final_restore", b"")):
            path = directory / (stage + ".database")
            original = path.read_bytes()
            path.write_bytes(original.replace(fields, change))
            with self.subTest(stage=stage):
                self.reject(**options)
            path.write_bytes(original)

    def conffile_exports(self):
        options, other = self.database_exports()
        directory = options["package_status"]
        default = b"a" * 32
        active = b" /etc/fixture.conf " + default + b"\n"
        fields = (b"Conffiles:\n" + active + b" /etc/former.conf " + default + b" obsolete\n"
                  + b" /etc/another.conf " + default + b"\n")
        database = other.replace(b"Description:", fields + b"Description:", 1)
        first = signed.digest(b"custom administrator settings").encode() + b"  /etc/another.conf\n"
        second = signed.digest(b"actual local settings").encode() + b"  /etc/fixture.conf\n"
        checksums = first + second
        for stage in ("preflight", *self.rows):
            path = directory / (stage + ".database")
            package = path.read_bytes().removesuffix(other)
            if package:
                package = package.replace(b"\n\n", b"\nConffiles:\n /etc/product.conf " + default + b"\n\n")
            path.write_bytes(package + database)
            path = directory / (stage + ".conffiles")
            path.write_bytes(checksums)
            path.chmod(0o600)
        options.update(dpkg_baseline=signed.digest(database), dpkg_conffiles=signed.digest(checksums))
        return options, database, first, second, default, active

    def test_active_unrelated_conffiles_match_the_pinned_installed_inventory_at_every_stage(self):
        options, database, first, second, default, active = self.conffile_exports()
        directory = options["package_status"]
        checksums = first + second
        report = self.compare(**options)
        self.assertEqual(report["conffile_snapshots_compared"], 9)
        self.assertNotIn("fixture.conf", json.dumps(report))
        self.assertFalse(report["live_protection_verified"])
        self.reject(**(options | dict(dpkg_baseline=None)))
        self.reject(**(options | dict(dpkg_conffiles=options["dpkg_baseline"])))
        for stage in ("preflight", *self.rows):
            path = directory / (stage + ".conffiles")
            path.write_bytes(checksums.replace(second[:64], first[:64]))
            with self.subTest(stage=stage):
                self.reject(**options)
            path.write_bytes(checksums)
        for mismatch in (first, second + first, first + first, checksums[:-1], checksums + second,
                         checksums.replace(b"fixture", b"former"), checksums.replace(first[:64], b"0" * 64)):
            with self.assertRaises(ValueError):
                migration.deb.status_snapshot(database, None, conffiles=mismatch)
        for bad in (active * 2, active.replace(default, b"missing"), active.replace(b"/etc/", b"/../"),
                    active.replace(default, default + b" unknown"), active.lstrip(), b""):
            with self.assertRaises(ValueError):
                migration.deb.status_snapshot(database.replace(active, bad), None, conffiles=checksums)

    def conffile_metadata_exports(self):
        options, database, first, second, _, _ = self.conffile_exports()
        directory = options["package_status"]
        one = b"file\t0640\t0\t44\t-\t/etc/another.conf\n"
        two = b"file\t0600\t1000\t1000\t-\t/etc/fixture.conf\n"
        metadata = one + two
        for stage in ("preflight", *self.rows):
            path = directory / (stage + ".conffile-metadata")
            path.write_bytes(metadata)
            path.chmod(0o600)
        options.update(dpkg_conffile_metadata=signed.digest(metadata))
        return options, database, first, second, one, two

    def test_private_conffile_copies_require_the_actual_approved_settings_even_at_interruption(self):
        options, *_ = self.conffile_metadata_exports()
        snapshots = self.evidence.parent / "settings"
        snapshots.mkdir(mode=0o700)
        options["conffile_snapshots"] = snapshots
        for stage in ("preflight", *self.rows):
            copy = snapshots / stage
            copy.mkdir(mode=0o700)
            (copy / "etc").mkdir(mode=0o700)
            (copy / "etc/another.conf").write_bytes(b"custom administrator settings")
            (copy / "etc/another.conf").chmod(0o400)
            (copy / "etc/fixture.conf").write_bytes(b"actual local settings")
            (copy / "etc/fixture.conf").chmod(0o600)
        result = self.compare(**options)
        self.assertEqual(result["conffile_copies_compared"], 18)
        self.assertFalse(result["live_protection_verified"])
        self.assertNotIn("fixture.conf", json.dumps(result))
        self.reject(**(options | dict(dpkg_conffile_metadata=None)))
        path = snapshots / "interrupted/etc/fixture.conf"
        path.write_bytes(b"package default")
        self.reject(**options)
        path.unlink()
        path.symlink_to(snapshots / "initial/etc/fixture.conf")
        self.reject(**options)
        path.unlink()
        path.hardlink_to(snapshots / "initial/etc/fixture.conf")
        self.reject(**options)
        path.unlink()
        path.write_bytes(b"actual local settings")
        path.chmod(0o644)
        self.reject(**options)
        path.chmod(0o600)
        directory = snapshots / "final_restore/etc"
        directory.chmod(0o750)
        self.reject(**options)
        directory.chmod(0o700)
        self.assertEqual(self.compare(**options)["conffile_copies_compared"], 18)
        directory.rename(snapshots / "final_restore/retained")
        directory.symlink_to("retained")
        self.reject(**options)

    def test_conffile_modes_and_numeric_owners_match_the_administrator_baseline_even_on_interruption(self):
        options, database, first, second, one, two = self.conffile_metadata_exports()
        directory = options["package_status"]
        metadata = one + two
        report = self.compare(**options)
        self.assertEqual(report["conffile_metadata_snapshots_compared"], 9)
        self.assertNotIn("fixture.conf", json.dumps(report))
        self.assertFalse(report["live_protection_verified"])
        self.reject(**(options | dict(dpkg_conffiles=None)))
        self.reject(**(options | dict(dpkg_conffile_metadata=options["dpkg_baseline"])))
        for stage in ("preflight", *self.rows):
            path = directory / (stage + ".conffile-metadata")
            path.write_bytes(metadata.replace(b"0640", b"0644"))
            with self.subTest(stage=stage):
                self.reject(**options)
            path.write_bytes(metadata)
        for bad in (one, two + one, one + one, metadata[:-1], metadata.replace(b"file", b"link"),
                    metadata.replace(b"fixture", b"former"), metadata.replace(b"0600", b"8000"),
                    metadata.replace(b"1000", b"01"), metadata.replace(b"44", b"4294967295"),
                    metadata.replace(b"\t-", b"\t/etc/other")):
            with self.assertRaises(ValueError):
                migration.deb.status_snapshot(database, None, conffiles=first + second, conffile_metadata=bad)

    def test_dpkg_status_follows_recovery_repeat_and_both_signed_returns(self):
        directory = self.package_status()
        options = dict(self.restore_options(), upgrade_exports=self.upgrade_copies(), package_status=directory)
        result = self.compare(**options)
        self.assertEqual(result["package_statuses_compared"], 7)
        self.assertFalse(result["native_installation_acceptance"])
        self.reject(**(options | dict(upgrade_exports=None)))
        for name, old, new in (("initial.status", b"4.10.4", b"5.00.0"),
                               ("recovered.status", b"installed", b"half-configured"),
                               ("reloaded.status", b"syswarden", b"syswarden-base"),
                               ("rebooted.status", b"amd64", b"all"),
                               ("restored.status", b"4.10.4", b"5.00.0"),
                               ("repeated.status", b"5.00.0", b"4.10.4"),
                               ("final_restore.status", b"\n", b"\nextra\n"),
                               ("interrupted.log", b"", b"changed")):
            path = directory / name
            original = path.read_bytes()
            path.write_bytes(original.replace(old, new, 1))
            with self.subTest(name=name):
                self.reject(**options)
            path.write_bytes(original)
        extra = directory / "interrupted.status"
        extra.write_bytes((directory / "initial.status").read_bytes())
        extra.chmod(0o600)
        self.reject(**options)
        extra.unlink()
        (directory / "restored.status").unlink()
        self.reject(**options)

    def test_independent_preflight_and_initial_exports_bind_distinct_sessions_and_baseline(self):
        before, initial = self.restore_copies(("preflight", "initial"))
        options = dict(self.restore_options(), upgrade_exports=self.upgrade_copies(),
                       baseline_exports=(before, initial))
        result = self.compare(**options)
        self.assertEqual(result["baseline_files_compared"], 20)
        self.assertFalse(result["ssh_negotiations_verified"])
        for change in (dict(upgrade_exports=None), dict(baseline_exports=(initial, before)),
                       dict(baseline_exports=(before,)), dict(baseline_exports=(before, before))):
            self.reject(**(options | change))
        for path in (before / "hardening.bin", before / "ssh-policy.bin", before / "route.bin",
                     initial / "config.bin", initial / migration.SOURCE, initial / "unrelated-config.bin",
                     initial / "session.bin", initial / "access.bin"):
            original = path.read_bytes()
            path.write_bytes((before / path.name).read_bytes() if path.name in ("session.bin", "access.bin")
                             else b"changed")
            with self.subTest(name=path.name):
                self.reject(**options)
            path.write_bytes(original)
        extra = before / "config.bin"
        extra.write_bytes((initial / extra.name).read_bytes())
        extra.chmod(0o600)
        self.reject(**options)

    def test_interruption_and_installed_exports_follow_the_signed_upgrade_and_repeat(self):
        exports = self.upgrade_copies()
        options = dict(self.restore_options(), upgrade_exports=exports)
        result = self.compare(**options)
        self.assertEqual((result["upgrade_files_compared"], result["cold_restore_files_compared"]), (66, 22))
        self.assertEqual(result["stages"][1], dict(stage="interrupted", status="interrupted"))
        self.assertFalse(result["native_installation_acceptance"] or result["release_acceptance"])
        self.reject(**(options | dict(restore_exports=None)))
        self.reject(**(options | dict(upgrade_exports=exports[:-1])))
        self.reject(**(options | dict(upgrade_exports=exports[::-1])))
        for path in (exports[0] / "stage.log", exports[1] / "config.bin", exports[2] / "syswarden-cli",
                     exports[3] / "syswarden-core", exports[4] / "syswarden-tui"):
            original = path.read_bytes()
            path.write_bytes(b"unexpected installation")
            with self.subTest(stage=path.parent.name, role=path.name):
                self.reject(**options)
            path.write_bytes(original)
        for name in ("config.bin", "syswarden-core"):
            path = exports[0] / name
            path.write_bytes((exports[1] / name).read_bytes())
            path.chmod(0o600)
            self.reject(**options)
            path.unlink()
        # A bind mount can alias the approved archive or another stage's
        # bytes without increasing the link count. Model only the observation.
        stamp = migration.private.files._stamp
        binaries = self.directory / "payloads" / migration.TARGET / "opt/syswarden/bin"
        for earlier, later in ((binaries / "syswarden-core", exports[1] / "syswarden-core"),
                               (exports[1] / "config.bin", exports[4] / "config.bin"),
                               (options["restore_exports"][1] / "route.bin", exports[0] / "route.bin")):
            first, second = stamp(earlier.stat()), stamp(later.stat())
            self.assertEqual(earlier.read_bytes(), later.read_bytes())

            def observed(info):
                current = stamp(info)
                return first[:2] + current[2:] if current == second else current

            with self.subTest(role=later.name), patch.object(migration.private.files, "_stamp", side_effect=observed):
                self.reject(**options)

    def test_access_and_hardening_must_survive_interruption_reload_reboot_and_repeat(self):
        exports = self.upgrade_copies()
        options = dict(self.restore_options(), upgrade_exports=exports)
        for directory, name in zip(exports, ("hardening.bin", "route.bin", "ssh-keys.bin",
                                              "ssh-trust.bin", "ssh-policy.bin"), strict=True):
            path = directory / name
            original = path.read_bytes()
            path.write_bytes(b"policy changed")
            with self.subTest(stage=directory.name, role=name):
                self.reject(**options)
            path.write_bytes(original)
        for name in ("access.bin", "session.bin"):
            path = exports[-1] / name
            original = path.read_bytes()
            path.write_bytes((exports[0] / name).read_bytes())
            self.reject(**options)
            path.write_bytes(original)
        check = migration.build.check_build

        def intervene(*args, **kwargs):
            check(*args, **kwargs)
            if args[2].name == migration.TARGET:
                path = exports[0] / "route.bin"
                path.write_bytes(b"late change")

        with patch.object(migration.build, "check_build", side_effect=intervene) as checked:
            self.reject(**options)
            self.assertEqual(checked.call_count, 5)

    def test_cold_restores_require_original_package_configuration_and_unrelated_exports(self):
        options = self.restore_options()
        result = self.compare(**options)
        self.assertEqual(result["cold_restore_files_compared"], 22)
        self.assertEqual(result["rollback_files_compared"], 4)
        self.assertEqual(result["stages"][1]["status"], "interrupted")
        self.assertFalse(result["native_installation_acceptance"])
        for key in ("rollback_directory", "configuration_expectation", "unrelated_expectation", "access_inventory"):
            self.reject(**(options | {key: None}))
        for directory in options["restore_exports"]:
            for name in (migration.SOURCE, "config.bin", "unrelated-packages.bin", "unrelated-config.bin"):
                path = directory / name
                original = path.read_bytes()
                path.write_bytes(b"different after return")
                with self.subTest(stage=directory.name, file=name):
                    self.reject(**options)
                path.write_bytes(original)
        path = options["restore_exports"][0] / "config.bin"
        path.unlink()
        path.symlink_to(options["rollback_directory"] / "initial.config")
        self.reject(**options)

    def test_cold_restores_require_stage_specific_access_and_approved_hardening(self):
        options = self.restore_options()
        first, final = options["restore_exports"]
        for invalid in ((final, first), (first, first), (first,), (first, Path("final"))):
            self.reject(**(options | dict(restore_exports=invalid)))
        for name in ("route.bin", "hardening.bin", "ssh-keys.bin", "ssh-policy.bin", "ssh-trust.bin",
                     "access.bin", "session.bin"):
            path = final / name
            original = path.read_bytes()
            path.write_bytes((first / name).read_bytes() if name in ("access.bin", "session.bin") else b"changed")
            with self.subTest(name=name):
                self.reject(**options)
            path.write_bytes(original)
        check = migration.build.check_build

        def intervene(*args, **kwargs):
            check(*args, **kwargs)
            if args[2].name == migration.TARGET:
                path = first / "ssh-policy.bin"
                replacement = path.with_suffix(".copy")
                replacement.write_bytes(path.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(path)

        with patch.object(migration.build, "check_build", side_effect=intervene) as checked:
            self.reject(**options)
            self.assertEqual(checked.call_count, 5)
        self.assertEqual(self.compare(**options)["cold_restore_files_compared"], 22)

    def test_rollback_copy_requires_original_bytes_separate_from_the_campaign(self):
        directory = self.rollback_copy()
        image = self.evidence.parent / "backup" / "recovery.img"
        image.parent.mkdir(mode=0o700)
        image.write_bytes(b"synthetic backup image")
        image.chmod(0o400)
        pair = (signed.digest(b"synthetic:original config"), signed.digest(b"synthetic:migrated config"))
        options = dict(rollback_directory=directory, configuration_expectation=pair, recovery_image=image)
        result = self.compare(**options)
        self.assertEqual(result["rollback_files_compared"], 4)
        self.assertTrue(result["recovery_image_compared"])
        self.assertFalse(result["release_acceptance"])
        self.assertNotIn(str(directory), json.dumps(result))
        for key in ("configuration_expectation", "recovery_image", "recovery_expectation"):
            self.reject(**(options | {key: None}))
        for invalid in (self.evidence, Path("rollback"), str(directory)):
            self.reject(**(options | dict(rollback_directory=invalid)))
        for path in sorted(directory.iterdir()):
            with self.subTest(role=path.name):
                original = path.read_bytes()
                path.unlink()
                self.reject(**options)
                path.symlink_to(self.evidence / path.name)
                self.reject(**options)
                path.unlink()
                path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                path.chmod(0o600)
                self.reject(**options)
                path.write_bytes(original)
        extra = directory / "extra"
        extra.write_bytes(b"unexpected")
        extra.chmod(0o600)
        self.reject(**options)
        extra.unlink()
        recheck = migration.private.Records.recheck
        replaced = []

        def replace_copy(records):
            recheck(records)
            if not replaced:
                path = directory / "initial.config"
                extra.write_bytes(path.read_bytes())
                extra.chmod(0o600)
                extra.replace(path)
                replaced.append(True)

        with patch.object(migration.private.Records, "recheck", autospec=True, side_effect=replace_copy):
            self.reject(**options)
            self.assertEqual(replaced, [True])
        self.assertEqual(self.compare(**options)["rollback_files_compared"], 4)

    def test_signed_hardened_baseline_checks_the_retained_recovery_image(self):
        path = self.evidence.parent / "backup" / "recovery.img"
        path.parent.mkdir(mode=0o700)
        original = b"synthetic backup image"
        path.write_bytes(original)
        path.chmod(0o600)
        result = self.compare(recovery_image=path)
        self.assertTrue(result["recovery_image_compared"])
        self.assertEqual(result["cold_restores_compared"], 2)
        self.assertNotIn(str(path), json.dumps(result))
        self.assertNotIn(signed.digest(original), json.dumps(result))
        self.reject(recovery_image=path, recovery_expectation=None)
        path.write_bytes(original[:-1] + b"!")
        self.reject(recovery_image=path)
        path.write_bytes(original)
        recheck = migration.private.Records.recheck

        def substitute(records):
            recheck(records)
            replacement = path.with_suffix(".copy")
            replacement.write_bytes(original)
            replacement.chmod(0o600)
            replacement.replace(path)

        with patch.object(migration.private.Records, "recheck", autospec=True, side_effect=substitute) as final:
            self.reject(recovery_image=path)
            final.assert_called_once()

    def test_recovery_image_reader_bounds_private_regular_files(self):
        path = self.evidence.parent / "backup" / "recovery.img"
        path.parent.mkdir(mode=0o700)
        original = b"x" * ((1 << 20) + 1)
        path.write_bytes(original)
        path.chmod(0o400)
        pin = signed.digest(original)
        observe = migration.private.observe_image
        with observe(path, pin):
            pass
        with patch.object(migration.private, "MAX_IMAGE_BYTES", len(original) - 1), self.assertRaises(ValueError):
            with observe(path, pin):
                self.fail("oversized image accepted")
        with self.assertRaises(ValueError):
            with observe(Path(path.name), pin):
                self.fail("relative image path accepted")
        for mode in (0o644, 0o700):
            path.chmod(mode)
            with self.assertRaises(ValueError):
                with observe(path, pin):
                    self.fail("unsafe mode accepted")
        path.chmod(0o600)
        alias = path.with_suffix(".alias")
        alias.symlink_to(path)
        with self.assertRaises(ValueError):
            with observe(alias, pin):
                self.fail("symbolic link accepted")
        alias.unlink()
        alias.hardlink_to(path)
        with self.assertRaises(ValueError):
            with observe(path, pin):
                self.fail("hard link accepted")

    def test_signed_review_rechecks_direct_parent_and_source_impact(self):
        for field in ("base", "content_sha256", "changes_sha256"):
            original = self.scope[field]
            change = {}
            if field == "base":
                change["build_base"] = self.scope[field] = self.commit
            else:
                self.scope[field] = signed.digest(b"another source tree")
            self.sign()
            with self.subTest(field=field):
                self.reads.clear()
                self.reject(**change)
                self.assertEqual(len(self.reads), 0 if field == "base" else 12)
            self.scope[field] = original

    def test_offline_impact_counts_cannot_authorize_release(self):
        result = self.compare()
        review = result["rebuilds"]
        source = review["source"]
        self.assertEqual(source["purpose"], "impact-review-only")
        self.assertEqual(source["changes_sha256"], self.scope["changes_sha256"])
        self.assertEqual(source["content_sha256"], self.scope["content_sha256"])
        self.assertEqual(source["candidate"], self.commit)
        self.assertTrue(source["changes"])
        self.assertFalse(review["native_lifecycle_verified"] or review["provenance_verified"])
        self.assertTrue(result["preview_only"])
        for field in ("native_installation_acceptance", "release_acceptance", "toolchain_accepted",
                      "native_signatures_rechecked", "publishing", "live_protection_verified"):
            self.assertIs(result[field], False)

    def test_downgrade_and_changed_plan_require_fresh_review(self):
        with patch.object(migration.mirror, "rehearse") as mirror:
            for field in (*self.builds, "trusted_key_sha256", "baseline_sha256", "access_inventory",
                          "ssh_expectation", "recovery_expectation", "unrelated_expectation"):
                with self.subTest(field=field):
                    self.reject(**{field: None})
            self.reject(**dict.fromkeys(self.builds))
            self.reject(revoked_key_sha256=(self.inputs["trusted_key_sha256"],))
            self.reject(pie_builds=self.inputs["apk_builds"], apk_builds=self.inputs["pie_builds"])
            # Updating both the independent pin and campaign cannot reuse an old seal.
            pin = self.scope["pie"]["plan_sha256"] = signed.digest(b"other build")
            self.inputs["evidence_sha256"] = self.repin()
            pie = self.inputs["pie_builds"]
            self.reject(pie_builds=(pie[0], pin, *pie[2:]))
            mirror.assert_not_called()
        self.campaign.pop("rebuilds")
        self.campaign["schema"] = "syswarden.migration-review.v3"
        self.sign()
        self.reject()
        historical = self.compare(**dict.fromkeys(self.builds))
        self.assertEqual(historical["schema"], "syswarden.migration-comparison.v3")
        self.assertNotIn("rebuilds", historical)

    def test_rebuilds_must_predate_first_approved_window(self):
        directory = Path(self.inputs["apk_builds"][2])
        plan = directory / "builds.json"
        report = json.loads(plan.read_bytes())
        stamp = self.approval["approved_unix_ms"]
        for offset in (-1, 0, 1):
            report["stages"]["candidate"]["built_unix_ms"] = stamp + offset
            pin = self.scope["static-apk"]["rebuild_plan_sha256"] = signed.write(plan, signed.encode(report))
            self.inputs["apk_builds"] = (*self.inputs["apk_builds"][:3], pin)
            self.sign()
            with self.subTest(offset=offset):
                self.reads.clear()
                if offset < 0:
                    self.assertEqual(self.compare()["rebuilds"]["matching_pairs"], 6)
                else:
                    self.reject()
                    self.assertEqual(len(self.reads), 6)

    def test_retired_client_in_pinned_static_pair_stops_debian_history(self):
        counts = self.compare()["rebuilds"]["migration_matches"]
        expected = {"syswarden-cli": 1, "syswarden-core": 0, "syswarden-tui": 0}
        self.assertEqual(counts, {"pie": expected, "static-apk": expected})
        self.reads.clear()
        marker = b":Report" + b"AbuseAsync"
        builds_with_marker = self.inputs["apk_builds"] = self.pair("apk", marker)
        self.scope["static-apk"].update(plan_sha256=builds_with_marker[1],
                                        rebuild_plan_sha256=builds_with_marker[3])
        self.sign()
        self.reject()
        # The static reader screens the executable before Go metadata or
        # comparison with signed archives, even with matching plan digests.
        self.assertEqual(len(self.reads), 6)
        self.assertEqual({profile for profile, _ in self.reads}, {"pie"})

    def test_trial_compiler_cannot_enter_baseline_migration(self):
        self.campaign["go_version"] = "go1.27.1"
        self.sign()
        with patch.object(migration.mirror, "rehearse") as mirror:
            self.reject()
            mirror.assert_not_called()
        self.campaign["go_version"] = "go1.26.12"
        path = Path(self.inputs["apk_builds"][2]) / "builds.json"
        plan = json.loads(path.read_bytes())
        plan["stages"]["candidate"]["go_version"] = "go1.27.1"
        pin = self.scope["static-apk"]["rebuild_plan_sha256"] = signed.write(path, signed.encode(plan))
        self.inputs["apk_builds"] = (*self.inputs["apk_builds"][:3], pin)
        self.sign()
        self.reject()
        self.assertEqual(len(self.reads), 6)

    def test_equal_byte_replacement_during_history_invalidates_the_mirror_and_builds(self):
        compare = migration.history.check_history
        apk = Path(self.inputs["apk_builds"][2]) / "candidate/opt/syswarden/bin/syswarden-tui"
        rpm, = self.version.glob("syswarden-base-*.rpm")
        rpm_export = self.directory / "payloads" / rpm.name / "opt/syswarden/bin/syswarden-core"
        for path in (apk, rpm, rpm_export, self.latest / "channel.json", self.support / "track.json"):
            def substitute(*args, **kwargs):
                stages = compare(*args, **kwargs)
                copy = path.with_suffix(".copy")
                copy.write_bytes(path.read_bytes())
                copy.chmod(path.stat().st_mode & 0o777)
                copy.replace(path)
                return stages

            with self.subTest(name=path.name), patch.object(migration.history, "check_history",
                                                           side_effect=substitute) as intervention:
                self.reads.clear()
                self.reject()
                intervention.assert_called_once()
                self.assertEqual(len(self.reads), 15)

    def test_paired_renewal_requires_a_fresh_seal_and_stable_previous_checkpoint(self):
        previous = self.origin.parent / "checkpoint"
        previous.mkdir(mode=0o700)
        renewal = replace(self.first, sequence=2, issued_at=self.first.issued_at + 1)
        self.inputs.update(first=False, previous=previous, previous_sha256=self.issue(self.first, previous),
                           channel_sha256=self.issue(renewal, self.latest))
        self.reject()
        self.sign()
        self.assertEqual(self.compare()["channel_sequence"], 2)
        original = migration.history.check_history

        def intervene(*args, **kwargs):
            stages = original(*args, **kwargs)
            path = previous / "channel.json"
            copy = path.with_suffix(".copy")
            copy.write_bytes(path.read_bytes())
            copy.chmod(0o600)
            copy.replace(path)
            return stages

        with patch.object(migration.history, "check_history", side_effect=intervene) as checked:
            self.reject()
            checked.assert_called_once()

    def documented_args(self):
        document = (builds.fixtures.REPO / "docs/v5/DEBIAN_SIGNED_REVIEW.md").read_text(encoding="utf-8")
        block = document.split("## Bind paired builds to the signed migration\n", 1)[1]
        command = block.split("```bash\n", 1)[1].split("\n```", 1)[0].replace("\\\n", " ")
        words = shlex.split(command)
        self.assertEqual(words[:3], ["python3", "-B", "scripts/ci/v5_migration_review.py"])
        values = dict(CANDIDATE_REPO=self.repository, PRIVATE_SNAPSHOT=self.directory, REVIEW_SUPPORT=self.support,
                      MIRROR=self.origin, MIGRATION_RECORDS=self.evidence, SOURCE_COMMIT=self.commit,
                      EVIDENCE_SHA256=self.inputs["evidence_sha256"], BINDING_SHA256=self.inputs["binding_sha256"],
                      CHANNEL_SHA256=self.channel_pin, REVIEWER_KEY_SHA256=self.inputs["trusted_key_sha256"],
                      BASELINE_SHA256=self.inputs["baseline_sha256"], BUILD_BASE=self.base,
                      EXPECTED_SSH_POLICY_SHA256=self.inputs["ssh_expectation"][1])
        for key, names in (
                ("recovery_expectation", ("IMAGE_SHA256", "ROUTE_SHA256")),
                ("access_inventory", ("HARDENING_SHA256", "SSH_KEYS_SHA256", "SSH_TRUST_SHA256")),
                ("unrelated_expectation", ("UNRELATED_PACKAGES_SHA256", "UNRELATED_CONFIG_SHA256")),
                ("pie_builds", ("PIE_EXPORT", "PIE_SHA256", "PIE_REBUILD", "PIE_REBUILD_SHA256")),
                ("apk_builds", ("APK_EXPORT", "APK_SHA256", "APK_REBUILD", "APK_REBUILD_SHA256")),
        ):
            values.update(zip(names, self.inputs[key], strict=True))
        return [str(values[word[2:-3]]) if word.startswith("${") and word.endswith(":?}") else word
                for word in words[2:]]

    def test_documented_command_withholds_private_selectors_on_success_and_failure(self):
        path = self.evidence.parent / "backup" / "recovery.img"
        path.parent.mkdir(mode=0o700)
        path.write_bytes(b"synthetic backup image")
        path.chmod(0o400)
        image = ["--recovery-image", str(path)]
        rollback = ["--rollback-directory", str(self.rollback_copy())]
        restores = ["--restore-exports", *map(str, self.restore_copies())]
        upgrades = ["--upgrade-exports", *map(str, self.upgrade_copies())]
        baseline = ["--baseline-exports", *map(str, self.restore_copies(("preflight", "initial")))]
        status = ["--package-status", str(self.package_status())]
        configs = ["--configuration-expectation", signed.digest(b"synthetic:original config"),
                   signed.digest(b"synthetic:migrated config")]
        args = self.documented_args()
        private = [str(self.root), str(self.evidence), *configs[1:], self.inputs["trusted_key_sha256"],
                   self.inputs["baseline_sha256"], self.inputs["ssh_expectation"][1],
                   *self.inputs["recovery_expectation"], *self.inputs["access_inventory"],
                   *self.inputs["unrelated_expectation"], *self.inputs["pie_builds"], *self.inputs["apk_builds"],
                   *restores[1:], *upgrades[1:], *baseline[1:], *status[1:]]
        for extra, code in (([], 0), (["--revoked-key-sha256", self.inputs["trusted_key_sha256"]], 1),
                            (image + configs + rollback, 0), (image + rollback, 1),
                            (image + configs + rollback + restores, 0), (image + configs + restores, 1),
                            (image + configs + rollback + restores + upgrades, 0),
                            (image + configs + rollback + restores + upgrades + baseline + status, 0),
                            (["--dpkg-database"] * 2, 2), (["--dpkg-database"], 1),
                            (["--dpkg-baseline", "a" * 64] * 2, 2), (["--dpkg-baseline", "a" * 64], 1),
                            (["--dpkg-conffiles", "b" * 64] * 2, 2), (["--dpkg-conffiles", "b" * 64], 1),
                            (["--dpkg-conffile-metadata", "c" * 64] * 2, 2),
                            (["--dpkg-conffile-metadata", "c" * 64], 1),
                            (["--package-checksums"] * 2, 2), (["--package-checksums"], 1),
                            (["--package-metadata"] * 2, 2), (["--package-metadata"], 1),
                            (["--package-lists"] * 2, 2), (["--package-lists"], 1),
                            (baseline * 2, 2), (status * 2, 2), (status, 1), (baseline, 1),
                            (image + configs + rollback + upgrades, 1), (upgrades * 2, 2),
                            (image + configs + rollback + restores * 2, 2),
                            (image + configs + rollback + rollback, 2),
                            (image + configs, 0), (image * 2, 2), (configs * 2, 2), (configs[:-1], 2),
                            (["--recovery-image", str(path.with_suffix(".missing"))], 1),
                            (["--build-base", self.base], 2), (["--apk-builds", *self.inputs["apk_builds"]], 2),
                            (["--pie-builds", *self.inputs["pie_builds"]], 2), (["--first"], 2)):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(extra=extra[:1]), patch.object(sys, "argv", args + extra), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                if code == 2:
                    with self.assertRaises(SystemExit) as invalid:
                        migration.main()
                    self.assertEqual(invalid.exception.code, 2)
                else:
                    self.assertEqual(migration.main(), code)
                if code:
                    self.assertEqual(out.getvalue(), "")
                    self.assertTrue(err.getvalue())
                else:
                    self.assertEqual(err.getvalue(), "")
                    result = json.loads(out.getvalue())
                    self.assertEqual(result["schema"], "syswarden.deb-rebuild-comparison.v1")
                    self.assertTrue(result["review_signature_verified"])
                    self.assertEqual(result["rebuilds"]["archive_executables_compared"], 18)
                    if "--rollback-directory" in extra:
                        self.assertEqual(result["rollback_files_compared"], 4)
                    else:
                        self.assertNotIn("rollback_files_compared", result)
                    if "--restore-exports" in extra:
                        self.assertEqual(result["cold_restore_files_compared"], 22)
                    else:
                        self.assertNotIn("cold_restore_files_compared", result)
                    if "--upgrade-exports" in extra:
                        self.assertEqual(result["upgrade_files_compared"], 66)
                        if "--baseline-exports" in extra:
                            self.assertEqual(result["baseline_files_compared"], 20)
                            self.assertEqual(result["package_statuses_compared"], 7)
                    else:
                        self.assertNotIn("upgrade_files_compared", result)
                    if extra:
                        self.assertTrue(result["recovery_image_compared"])
                        self.assertEqual(result["configuration_exports_compared"], 7)
                for value in private:
                    self.assertNotIn(value, out.getvalue() + err.getvalue())


if __name__ == "__main__":
    unittest.main()
