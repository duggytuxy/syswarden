"""Reconcile a staged maintenance patch with its restored predecessor and paired builds.

The local Git objects and updater signatures are real. Native signature reports,
Go metadata, executables and installation records are synthetic.
"""

import base64
import contextlib
from dataclasses import replace
from email.utils import formatdate
import io
import json
from pathlib import Path
import shlex
import shutil
import sys
import unittest
from unittest.mock import patch

if __package__:
    from .v5_migration_seal_test import make_seal
    from . import v5_origin_build_test as builds
    from . import v5_source_review as sources
    from .v5_origin_review_test import OriginAuditFixture, digest, encode, origin, write
else:
    from v5_migration_seal_test import make_seal
    import v5_origin_build_test as builds
    import v5_source_review as sources
    from v5_origin_review_test import OriginAuditFixture, digest, encode, origin, write


class RetainedBuildFixture(builds.OriginBuildFixture):
    @staticmethod
    def executable_bytes(binary, family):
        return builds.OriginBuildFixture.executable_bytes(binary, family) + b":earlier"


class PatchRestoreTests(OriginAuditFixture, builds.OriginBuildFixture, unittest.TestCase):
    patch_epoch = builds.EPOCH
    selected = "syswarden-base-5.00.1-1.x86_64.rpm"
    earlier_fixture = RetainedBuildFixture

    @staticmethod
    def executable_bytes(binary, family):
        data = builds.OriginBuildFixture.executable_bytes(binary, family)
        if binary == "syswarden-cli":
            data += b":abuse" + b"ipdb"
        return data

    def setUp(self):
        super().setUp()
        self.transfer = self.stage(self.selected)

    def inspect(self, command, environment):
        if command[0] == "go" and b":earlier" in Path(command[-1]).read_bytes():
            with patch.object(self, "commit", self.prior.commit):
                return super().inspect(command, environment)
        return super().inspect(command, environment)

    def earlier_exports(self):
        previous = self.prior()
        previous.directory = self.directory.parent / "historical" / "review"
        previous.directory.parent.mkdir(mode=0o700)
        previous.base = json.loads((self.support_before / "track.json").read_bytes())["transition_parent"]
        row = [self.previous, previous.base, *previous.pair("pie"), *previous.pair("apk")]
        return previous, row

    def compare(self, **changes):
        return self.audit(**(self.builds | dict(staged=self.transfer) | changes))

    def change_rebuild(self, profile, **changes):
        key = profile + "_builds"
        path = Path(self.builds[key][2]) / "builds.json"
        plan = json.loads(path.read_bytes())
        plan["stages"]["candidate"].update(changes)
        self.builds[key] = (*self.builds[key][:3], write(path, encode(plan)))

    def test_patch_restore_requires_installed_direct_parent(self):
        report = self.compare()
        self.assertEqual(report["schema"], "syswarden-origin-patch-restore-preview/v1")
        self.assertEqual(report["installed_archive"]["filename"], self.installed)
        self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + self.selected)
        self.assertEqual(report["rebuilds"]["source"]["base"], self.prior.commit)
        self.assertEqual(report["rebuilds"]["source"]["candidate"], self.commit)
        with patch.object(origin, "_candidate") as review:
            for change in (dict(build_base=self.commit), dict(installed_release="v4.10.4"),
                           dict(installation="fresh", installed_release=None, installed_sha256=None)):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "direct patch"):
                    self.compare(**change)
            # A matching version string on a later commit cannot make that
            # commit a direct successor of the authenticated installation.
            tree = origin._git(self.repository, "rev-parse", self.commit + "^{tree}").decode().strip()
            later = origin._git(self.repository, "-c", "user.name=Fixture", "-c",
                                "user.email=fixture@example.invalid", "commit-tree", tree,
                                "-p", self.commit, "-m", "Patch: repeated version").decode().strip()
            for record in (replace(self.first, sequence=3, release="v5.00.2"),
                           replace(self.first, sequence=3, commit=later)):
                with self.assertRaisesRegex(ValueError, "direct patch"):
                    self.compare(channel_sha256=self.issue(record, self.latest), commit=record.commit,
                                 release=record.release)
            self.assertEqual(self.issue(replace(self.first, sequence=3), self.latest), self.state["channel_sha256"])
            review.assert_not_called()
        other = self.copy_before / "syswarden-5.00.0-1.x86_64.rpm"
        with self.assertRaisesRegex(ValueError, "installed archive digest mismatch"):
            self.compare(installed_sha256=digest(other.read_bytes()))

    def test_patch_impact_and_exclusions_do_not_grant_release_acceptance(self):
        report = self.compare()
        source = report["rebuilds"]["source"]
        self.assertEqual(source["purpose"], "impact-review-only")
        self.assertEqual(source["changes"], {"modified": 2})
        self.assertEqual(report["track"], "intermediate-validation")
        self.assertIs(report["preview_only"], True)
        self.assertIs(report["rebuilds"]["native_lifecycle_verified"], False)
        self.assertIs(report["rebuilds"]["toolchain_accepted"], False)
        for field in ("historical_builds_compared", "rollback_compatibility_verified", "publishing",
                      "release_acceptance", "native_signatures_rechecked", "native_installation_acceptance",
                      "provenance_verified"):
            self.assertIs(report[field], False)
        ordinary = self.audit(staged=self.transfer)
        self.assertEqual(ordinary["schema"], "syswarden-origin-staged-restore-preview/v1")
        self.assertNotIn("rebuilds", ordinary)

    def native_fixture(self):
        if __package__:
            from . import v5_isolation_review_test as native
        else:
            import v5_isolation_review_test as native
        args = self.documented_args()
        headers = (self.directory / "headers.json").read_bytes()
        gates = (native.isolation.cross, native.isolation.executable)
        prefix = native.frame(headers) + b"".join(native.frame(native.report(gate)) for gate in gates)
        fixture = native.IsolationTests()
        fixture.doc = native.isolation.template(io.BytesIO(prefix), self.release, self.commit, digest(headers),
                                                native=True)
        return native, args, headers, prefix, fixture

    def test_native_roadmap_compares_the_campaign_packages_before_counting_progress(self):
        native, args, headers, prefix, fixture = self.native_fixture()
        failed = fixture.receipt(0, 6, b"private remove", "failed")
        previous = encode(fixture.doc)
        added = fixture.receipt(15, 23, b"private purge")
        current = encode(fixture.doc)
        inventory = json.loads(headers)["native_signatures"]
        rows = inventory["artifacts"] + inventory["deb_signatures"]
        frames = [native.frame((self.assets / row["file"]["name"]).read_bytes()) for row in rows]
        selected = args + ["--native-roadmap", digest(current), "--native-previous-sha256", digest(previous)]
        flag = ["--native-archives"]
        private = ("private", digest(current), digest(previous), self.selected)

        def replay(archives, code, option=flag):
            stream = prefix + native.frame(current) + native.frame(previous) + archives + failed + added
            with patch.object(sys, "stdin", buffer=io.BytesIO(stream)):
                return self.run_documented(selected + option, private, code)

        data = b"".join(frames)
        report = replay(data, 3)
        self.assertNotIn("selected_url", report)
        summary = report["native_roadmap"]
        self.assertEqual(summary["archives_compared"], dict(packages=6, detached_signatures=2,
                                                            signatures_verified=False, installed_bytes_verified=False))
        self.assertEqual(summary["native_by_operation"]["remove"]["failed"], 1)
        self.assertEqual(summary["added_by_operation"]["purge"], 1)
        self.assertFalse(report["release_acceptance"])
        self.run_documented(args + flag, private, 1)
        replay(data, 2, flag * 2)
        replay(data, 1, [])
        replay(b"", 1)
        replay(data[:-1], 1)
        for index in (0, 5, 6, 7):
            changed = frames.copy()
            changed[index] = changed[index][:-1] + bytes([changed[index][-1] ^ 1])
            replay(b"".join(changed), 1)

    def test_native_roadmap_retains_failed_receipts_when_new_operations_are_added(self):
        native, args, headers, prefix, fixture = self.native_fixture()
        failed = fixture.receipt(0, 6, b"private remove", "failed")
        previous = encode(fixture.doc)
        added = fixture.receipt(15, 23, b"private purge")
        option = ["--native-previous-sha256", digest(previous)]

        def replay(records, status, *, prior=previous, extra=option):
            current = encode(fixture.doc)
            private = ("private", digest(current), digest(headers), digest(prior))
            if status:
                private += (self.selected,)
            stream = prefix + native.frame(current) + native.frame(prior) + records
            with patch.object(sys, "stdin", buffer=io.BytesIO(stream)):
                return self.run_documented(args + ["--native-roadmap", digest(current)] + extra, private, status)

        report = replay(failed + added, 3)
        self.assertNotIn("selected_url", report)
        summary = report["native_roadmap"]
        self.assertEqual((summary["retained_receipts"], summary["receipts_compared"]), (1, 2))
        self.assertEqual(summary["added_by_operation"]["purge"], 1)
        self.assertEqual(sum(summary["added_by_operation"].values()), 1)
        self.assertEqual(summary["native_by_operation"]["remove"]["failed"], 1)
        self.assertFalse(summary["execution_verified"] or report["release_acceptance"])
        replay(failed + added, 2, extra=option * 2)
        self.run_documented(args + option, (digest(previous),), 1)
        replay(added, 1)
        replay(failed + added, 1, prior=previous + b"\n")
        with patch.dict(fixture.doc["cells"][15]["rows"][23], checks=None, record_sha256=None):
            replay(failed, 1)
        replacement = fixture.receipt(0, 6, b"private later success")
        replay(replacement + added, 1)
        # A separate, successful campaign can add its final receipt. It
        # still cannot grant release acceptance or replace the failed run.
        completed = b"".join(fixture.receipt(cell, row, f"private {cell} {row}".encode())
                             for cell in range(16) for row in range(24) if (cell, row) != (15, 23))
        with patch.dict(fixture.doc["cells"][15]["rows"][23], checks=None, record_sha256=None):
            prior = encode(fixture.doc)
        full = replay(completed + added, 0, prior=prior, extra=[option[0], digest(prior)])
        self.assertEqual(full["native_roadmap"]["retained_receipts"], 383)
        self.assertEqual(full["native_roadmap"]["open_rows"], 0)
        self.assertFalse(full["release_acceptance"])

    def test_native_roadmap_replays_only_the_archived_candidate_and_withholds_partial_selections(self):
        native, args, headers, prefix, fixture = self.native_fixture()

        def replay(records, status, *, start=prefix):
            index = encode(fixture.doc)
            private = ("private", digest(index), digest(headers), digest(b"private purge"), self.selected)
            with patch.object(sys, "stdin", buffer=io.BytesIO(start + native.frame(index) + records)):
                return self.run_documented(args + ["--native-roadmap", digest(index)],
                                           private if status else private[:-1], status)

        mixed = (fixture.receipt(0, 5, b"private uninstall")
                 + fixture.receipt(0, 6, b"private remove", "timed_out")
                 + fixture.receipt(15, 23, b"private purge", "failed", checks={"recovery": "skipped"}))
        report = replay(mixed, 3)
        self.assertNotIn("selected_url", report)
        self.assertEqual(report["schema"], "syswarden-native-roadmap-gaps/v1")
        self.assertEqual(report["inventory_sha256"], self.first.inventory_sha256)
        summary = report["native_roadmap"]
        self.assertEqual((summary["open_rows"], summary["receipts_compared"]), (383, 3))
        self.assertEqual(summary["native_by_operation"]["remove"]["incomplete"], 1)
        self.assertEqual(summary["checks_by_operation"]["purge"]["recovery"]["skipped"], 1)
        self.assertEqual(summary["checks_by_operation"]["purge"]["integrity"]["failed"], 1)
        self.assertEqual(summary["checks_by_operation"]["purge"]["integrity"]["missing"], 47)
        self.assertFalse(summary["execution_verified"] or report["release_acceptance"])
        replay(mixed[:-1], 1)
        replay(mixed, 1, start=native.frame(headers + b"\n") + prefix[len(native.frame(headers)):])
        with patch.dict(fixture.doc["cells"][0], artifact_sha256="b" * 64):
            replay(mixed, 1)
        others = b"".join(fixture.receipt(cell, row, f"private {cell} {row}".encode())
                          for cell in range(16) for row in range(24) if (cell, row) != (15, 23))
        report = replay(others + fixture.receipt(15, 23, b"private last success"), 0)
        self.assertTrue(report["selected_url"].endswith("/" + self.selected))
        self.assertEqual(report["native_roadmap"]["open_rows"], 0)
        self.assertEqual(report["native_roadmap"]["receipts_compared"], 384)
        self.assertEqual(report["native_roadmap"]["ivv"], "not_assessed")
        self.assertFalse(report["release_acceptance"])
        last = fixture.receipt(15, 23, b"private last failure", "failed")
        failed = replay(others + last, 3)["native_roadmap"]
        self.assertEqual((failed["open_rows"], failed["receipts_compared"]), (1, 384))

    def test_patch_pairs_cover_six_archives_and_reject_repinned_drift(self):
        report = self.compare()
        self.assertEqual([item["release"] for item in report["archive_reviews"]], [self.previous, self.release])
        for item in report["archive_reviews"]:
            self.assertTrue(item["updater_signature_verified"])
            self.assertEqual(item["archives_compared"], 6)
        comparison = report["rebuilds"]
        self.assertEqual(comparison["matching_pairs"], 6)
        self.assertEqual(comparison["archive_executables_compared"], 18)
        self.assertEqual(comparison["archive_executables_by_family"], dict(deb=6, rpm=6, apk=6))
        with patch.object(origin, "_candidate") as review:
            for field in (*self.builds, "staged"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.compare(**{field: None})
            review.assert_not_called()
        # Matching files in two independently repinned exports can still differ
        # from a package outside the operator's selected family.
        with self.assertRaisesRegex(ValueError, "archive differs from paired builds"):
            self.compare(apk_builds=self.pair("apk", b":other"))

    def test_patch_inventory_rejects_retired_client_in_unselected_static_pair(self):
        expected = {"syswarden-cli": 1, "syswarden-core": 0, "syswarden-tui": 0}
        self.assertEqual(self.compare()["rebuilds"]["migration_matches"], {"pie": expected, "static-apk": expected})
        self.reads.clear()
        with self.assertRaises(ValueError):
            self.compare(apk_builds=self.pair("apk", b":Report" + b"AbuseAsync"))
        self.assertEqual(len(self.reads), 6)
        self.assertEqual({profile for profile, _ in self.reads}, {"pie"})

    def test_patch_toolchain_pin_applies_to_both_rebuild_profiles(self):
        self.assertEqual(self.compare()["rebuilds"]["source"]["go_version"], "1.26.12")
        for profile in ("pie", "apk"):
            with self.subTest(profile=profile):
                self.change_rebuild(profile, go_version="go1.27.1")
                with self.assertRaisesRegex(ValueError, "inconsistent build history"):
                    self.compare()
                self.change_rebuild(profile, go_version="go1.26.12")

    def test_patch_renewal_keeps_first_announcement_deadline(self):
        checkpoint = self.origin.parent / "patch"
        checkpoint.mkdir(mode=0o700)
        first = replace(self.first, sequence=3)
        renewal = replace(first, sequence=4, issued_at=first.issued_at + 1)
        self.state["earlier"].append((self.last, self.state["previous_sha256"]))
        self.state.update(previous=checkpoint, previous_sha256=self.issue(first, checkpoint),
                          channel_sha256=self.issue(renewal, self.latest))
        for offset in (-1, 0, 1):
            with self.subTest(offset=offset):
                self.change_rebuild("apk", built_unix_ms=first.issued_at * 1000 + offset)
                if offset < 0:
                    report = self.compare()
                    self.assertEqual(report["sequence"], 4)
                    self.assertEqual(report["first_patch_sequence"], 3)
                    self.assertEqual(report["first_patch_issued_at"], first.issued_at)
                else:
                    with self.assertRaisesRegex(ValueError, "inconsistent build history"):
                        self.compare()

    def test_patch_final_sweep_rechecks_transfer_history_and_rebuilds(self):
        check = origin.delivery._check_payloads
        for path in (self.transfer / self.selected, self.copy_before / self.installed, self.last / "channel.json",
                     Path(self.builds["apk_builds"][2]) / "candidate/opt/syswarden/bin/syswarden-cli"):
            changed = False

            def replace_after_target(files, directory, *args):
                nonlocal changed
                result = check(files, directory, *args)
                if not changed and self.reads and directory == self.snapshot_before / "payloads":
                    copy = path.with_suffix(".copy")
                    shutil.copy2(path, copy)
                    copy.replace(path)
                    changed = True
                return result

            self.reads.clear()
            with self.subTest(name=path.name), patch.object(origin.delivery, "_check_updater"), \
                    patch.object(origin.delivery, "_check_payloads", side_effect=replace_after_target):
                with self.assertRaises((ValueError, origin.delivery.identity.IdentityEvidenceError)):
                    self.compare()
                self.assertTrue(changed)
                self.assertEqual(len(self.reads), 12)

    def test_retained_builds_keep_both_impact_reviews_and_exclusions(self):
        _, row = self.earlier_exports()
        result = self.compare(retained_builds=[row])
        self.assertEqual(result["schema"], "syswarden-origin-history-rebuild-preview/v1")
        self.assertTrue(result["historical_builds_compared"])
        historical, = result["retained_builds"]
        self.assertEqual(historical["release"], self.previous)
        before, after = historical["rebuilds"], result["rebuilds"]
        self.assertEqual(before["source"]["base"], row[1])
        self.assertEqual(before["source"]["candidate"], after["source"]["base"])
        self.assertNotEqual(before["source"]["changes_sha256"], after["source"]["changes_sha256"])
        for review in (before, after):
            self.assertEqual(review["source"]["purpose"], "impact-review-only")
            self.assertFalse(review["native_lifecycle_verified"] or review["toolchain_accepted"])
            self.assertNotIn("profiles", review)
        self.assertEqual(result["track"], "intermediate-validation")
        for key in ("rollback_compatibility_verified", "native_signatures_rechecked", "provenance_verified",
                    "native_installation_acceptance", "release_acceptance", "publishing"):
            self.assertIs(result[key], False)
        with self.assertRaisesRegex(ValueError, "direct main-line successor"):
            self.compare(retained_builds=[[self.previous, self.commit, *row[2:]]])

    def test_retained_unselected_archives_match_paired_executables(self):
        previous, row = self.earlier_exports()
        result = self.compare(retained_builds=[row])
        self.assertEqual(len(self.reads), 24)
        for review in (result["retained_builds"][0]["rebuilds"], result["rebuilds"]):
            self.assertEqual(review["matching_pairs"], 6)
            self.assertEqual(review["archive_executables_by_family"], dict(deb=6, rpm=6, apk=6))
        # A repinned pair can agree internally and still differ from an older
        # archive outside the selected RPM family. Do not review the target.
        self.reads.clear()
        row[6:] = previous.pair("apk", b":other")
        with self.assertRaisesRegex(ValueError, "archive differs from paired builds"):
            self.compare(retained_builds=[row])
        self.assertEqual(len(self.reads), 12)

    def test_retained_compiler_and_revision_must_match_each_profile(self):
        _, row = self.earlier_exports()
        result = self.compare(retained_builds=[row])
        self.assertEqual(result["retained_builds"][0]["rebuilds"]["source"]["go_version"], "1.26.12")
        for index in (4, 8):
            path = Path(row[index]) / "builds.json"
            original = path.read_bytes()
            for key, value in (("go_version", "go1.27.1"), ("commit", self.commit),
                               ("source_date_epoch", builds.EPOCH + 1)):
                plan = json.loads(original)
                plan["stages"]["candidate"][key] = value
                row[index + 1] = write(path, encode(plan))
                with self.subTest(index=index, key=key), self.assertRaisesRegex(ValueError, "build history"):
                    self.compare(retained_builds=[row])
            row[index + 1] = write(path, original)

    def test_retained_build_deadline_survives_renewal(self):
        _, row = self.earlier_exports()
        first = origin.channel.decode((self.earliest / "channel.json").read_bytes())
        path = Path(row[8]) / "builds.json"
        plan = json.loads(path.read_bytes())
        for offset in (-1, 0, 1):
            plan["stages"]["candidate"]["built_unix_ms"] = first.issued_at * 1000 + offset
            row[9] = write(path, encode(plan))
            if offset < 0:
                report = self.compare(retained_builds=[row])
                previous, = report["retained_builds"]
                self.assertEqual(previous["first_sequence"], 1)
                self.assertEqual(previous["first_issued_at"], first.issued_at)
                self.assertEqual(report["first_patch_sequence"], 3)
            else:
                with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "build history"):
                    self.compare(retained_builds=[row])

    def test_retained_builds_stay_bound_until_patch_inspection_finishes(self):
        _, row = self.earlier_exports()
        plan = Path(row[2]) / "builds.json"

        def intervene(assets, roots, release):
            if release == self.release:
                replacement = plan.with_suffix(".copy")
                shutil.copy2(plan, replacement)
                replacement.replace(plan)

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene), \
                self.assertRaises(origin.delivery.identity.IdentityEvidenceError):
            self.compare(retained_builds=[row])
        self.assertEqual(len(self.reads), 24)

    def recovery_fixture(self, family="rpm", installation="syswarden-base", row=None):
        if row is None:
            _, row = self.earlier_exports()
        root = self.origin.parent / ("recovery " + family + " " + installation)
        root.mkdir(mode=0o700)
        assets = root / "assets"
        assets.mkdir(mode=0o700)

        def entry(mirror, base, checkpoint, binding, pie, apk):
            name, = (item.filename for item in origin.delivery.identity.identity_coordinates(mirror.name)
                     if item.family == family and item.package_name == installation)
            channel = origin.channel.decode((checkpoint / "channel.json").read_bytes())
            source = sources.review(self.repository, base, channel.commit, "1.26.12")
            return dict(release=mirror.name, filename=name, sha256=digest((mirror / name).read_bytes()),
                        commit=channel.commit, inventory_sha256=channel.inventory_sha256, binding_sha256=binding,
                        changes_sha256=source["changes_sha256"], go_version="1.26.12",
                        builds={"pie": [pie[1], pie[3]], "static-apk": [apk[1], apk[3]]})

        baseline = entry(self.copy_before, row[1], self.earliest, self.prior_pin, row[2:6], row[6:])
        target = entry(self.version, self.base, self.latest, self.options["binding_sha256"],
                       self.builds["pie_builds"], self.builds["apk_builds"])
        plan = dict(schema="syswarden-patch-recovery/v1", family=family, installation=installation,
                    baseline=baseline, patch=target)
        names = [baseline["filename"], origin.delivery.MANIFEST, origin.delivery.SIGNATURE,
                 origin.delivery.CHECKSUMS, "syswarden-sbom.spdx.json"]
        if family == "deb":
            names.append(baseline["filename"] + ".asc")
        for name in names:
            shutil.copyfile(self.copy_before / name, assets / name)
        pin = write(root / "pair.json", encode(plan))
        (root / "pair.json").chmod(0o600)
        staged = self.transfer if target["filename"] == self.selected else self.stage(target["filename"])
        options = dict(family=family, installation=installation, installed_sha256=baseline["sha256"],
                       retained_builds=[row], staged=staged, recovery_copy=(str(root), pin))
        return root, plan, options

    def test_recovery_pair_keeps_the_patch_as_the_only_target(self):
        root, plan, options = self.recovery_fixture()
        report = self.compare(**options)
        self.assertEqual(report["schema"], "syswarden-origin-recovery-preview/v1")
        self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + self.selected)
        self.assertEqual(report["installed_archive"]["filename"], self.installed)
        self.assertIs(report["rollback_authorized"], False)
        with patch.object(origin, "_candidate") as review:
            for change in (dict(retained_builds=None), dict(staged=None), dict(installation="fresh"),
                           dict(installed_release=self.release), dict(retained_builds=[])):
                with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                    self.compare(**(options | change))
            review.assert_not_called()
        plan["baseline"], plan["patch"] = plan["patch"], plan["baseline"]
        options["recovery_copy"] = (str(root), write(root / "pair.json", encode(plan)))
        with self.assertRaisesRegex(ValueError, "reviewed patch pair"):
            self.compare(**options)

    def test_recovery_binds_both_impact_reviews_without_accepting_claims(self):
        root, plan, options = self.recovery_fixture()
        report = self.compare(**options)
        self.assertTrue(report["historical_builds_compared"] and report["preview_only"])
        for key in ("rollback_compatibility_verified", "configuration_recovery_verified", "data_recovery_verified",
                    "native_installation_acceptance", "native_signatures_rechecked", "release_acceptance",
                    "publishing", "provenance_verified"):
            self.assertIs(report[key], False)
        for role, other in (("baseline", "patch"), ("patch", "baseline")):
            changed = plan | {role: plan[role] | dict(changes_sha256=plan[other]["changes_sha256"])}
            options["recovery_copy"] = (str(root), write(root / "pair.json", encode(changed)))
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "reviewed patch pair"):
                self.compare(**options)

    def test_recovery_requires_an_independent_exact_pair_record(self):
        root, plan, options = self.recovery_fixture()
        path = root / "pair.json"
        with patch.object(origin, "_candidate") as review:
            path.write_bytes(encode(plan) + b"\n")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                self.compare(**options)
            for data in (b'{"family":"rpm",' + encode(plan)[1:], b" " * 8193, encode(plan)):
                options["recovery_copy"] = (str(root), write(path, data))
                if data == encode(plan):
                    path.chmod(0o644)
                with self.assertRaises((ValueError, origin.delivery.identity.IdentityEvidenceError)):
                    self.compare(**options)
            review.assert_not_called()
        path.chmod(0o600)
        for changed in (plan | dict(release_acceptance=True),
                        plan | dict(baseline=plan["baseline"] | dict(inventory_sha256="b" * 64)),
                        plan | dict(patch=plan["patch"] | dict(binding_sha256=self.prior_pin))):
            options["recovery_copy"] = (str(root), write(path, encode(changed)))
            with self.assertRaisesRegex(ValueError, "reviewed patch pair"):
                self.compare(**options)

    def test_recovery_rejects_replaced_compiler_and_rebuild_records(self):
        root, plan, options = self.recovery_fixture()
        for role in ("baseline", "patch"):
            changed = plan | {role: plan[role] | dict(go_version="1.27.1")}
            options["recovery_copy"] = (str(root), write(root / "pair.json", encode(changed)))
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "reviewed patch pair"):
                self.compare(**options)
        options["recovery_copy"] = (str(root), write(root / "pair.json", encode(plan)))
        # A later matching static build can pass ordinary comparison while
        # differing from the build reviewed for this exact RPM recovery pair.
        row, = options["retained_builds"]
        path = Path(row[8]) / "builds.json"
        rebuild = json.loads(path.read_bytes())
        rebuild["stages"]["candidate"]["built_unix_ms"] += 1
        row[9] = write(path, encode(rebuild))
        self.assertTrue(self.compare(retained_builds=[row])["historical_builds_compared"])
        with self.assertRaisesRegex(ValueError, "reviewed patch pair"):
            self.compare(**options)

    def test_recovery_transfer_matches_only_the_installed_package_and_verification_set(self):
        _, row = self.earlier_exports()
        for item in origin.delivery.identity.identity_coordinates(self.previous):
            with self.subTest(name=item.filename):
                root, plan, options = self.recovery_fixture(item.family, item.package_name, row)
                report = self.compare(**options)
                observed = {obj["filename"]: obj["sha256"] for obj in report["recovery_objects"]}
                self.assertEqual(len(observed), 6 if item.family == "deb" else 5)
                self.assertEqual(observed[item.filename], plan["baseline"]["sha256"])
                self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + plan["patch"]["filename"])
                name = item.filename + ".asc" if item.family == "deb" else origin.delivery.SIGNATURE
                (root / "assets" / name).write_bytes(b"partial")
                with self.assertRaisesRegex(ValueError, "recovery copy differs"):
                    self.compare(**options)

    def test_recovery_copy_and_plan_remain_under_observation_during_patch_review(self):
        root, _, options = self.recovery_fixture()
        for path in (root / "pair.json", root / "assets" / self.installed):
            def replace_during_patch(assets, roots, release):
                if release == self.release:
                    replacement = path.with_suffix(".copy")
                    shutil.copy2(path, replacement)
                    replacement.replace(path)

            self.reads.clear()
            with self.subTest(name=path.name), patch.object(origin.delivery, "_check_updater",
                                                            side_effect=replace_during_patch), \
                    self.assertRaises((ValueError, origin.delivery.identity.IdentityEvidenceError)):
                self.compare(**options)
            self.assertEqual(len(self.reads), 24)

    def captures_fixture(self, family="rpm", installation="syswarden-base", row=None):
        _, plan, options = self.recovery_fixture(family, installation, row)
        paths = []
        for stage, source, role in (("baseline", self.snapshot_before, "baseline"),
                                    ("patch", self.directory, "patch"),
                                    ("restored", self.snapshot_before, "baseline")):
            copy = self.origin.parent / f"{family} {installation} {stage}"
            copy.mkdir(mode=0o700)
            tree = source / "payloads" / plan[role]["filename"] / "opt/syswarden"
            for name in builds.NAMES:
                shutil.copyfile(tree / "bin" / name, copy / name)
            shutil.copyfile(tree / "signatures.json", copy / "signatures.json")
            paths.append(copy)
        return options | dict(patch_captures=paths)

    def one_link_alias(self, reader, original, alias):
        # Model the device and inode reported through a single-file bind
        # mount without creating mounts or changing the host namespace.
        stamp = reader._stamp
        first, second = original.stat(), alias.stat()
        self.assertEqual((first.st_nlink, second.st_nlink), (1, 1))
        self.assertEqual(original.read_bytes(), alias.read_bytes())

        def observed(info):
            current = stamp(info)
            if current[:2] == (second.st_dev, second.st_ino):
                return (first.st_dev, first.st_ino, *current[2:])
            return current

        return patch.object(reader, "_stamp", side_effect=observed)

    def patch_state_fixture(self):
        options = self.captures_fixture()
        directory = self.origin.parent / "state"
        directory.mkdir(mode=0o700)
        plan = dict(schema="syswarden-patch-state/v1", pair_sha256=options["recovery_copy"][1])
        for stage in ("baseline", "patch", "restored"):
            role = "baseline" if stage == "restored" else stage
            plan[role] = {}
            for kind in ("config", "data"):
                path = directory / (stage + "." + kind)
                plan[role][kind] = write(path, (role + kind).encode())
                path.chmod(0o400)
        manifest = directory / "state.json"
        pin = write(manifest, encode(plan))
        manifest.chmod(0o600)
        option = ["--patch-state", str(directory), pin]
        args = self.documented_args(options["retained_builds"][0], options["recovery_copy"],
                                    options["patch_captures"]) + option
        private = (str(directory), pin, plan["baseline"]["data"], plan["patch"]["config"])
        return directory, plan, args, private

    def test_patch_return_compares_private_configuration_and_data_for_the_exact_pair(self):
        directory, plan, args, private = self.patch_state_fixture()
        manifest = directory / "state.json"
        option = args[-3:]
        report = self.run_documented(args, private, 0)
        self.assertEqual(report["patch_state_exports_compared"], 6)
        for key in ("configuration_recovery_verified", "data_recovery_verified", "rollback_authorized"):
            self.assertFalse(report[key])
        self.run_documented(args + option, private, 2)
        with patch.object(origin, "_candidate") as review:
            for kind in ("config", "data"):
                with self.one_link_alias(origin.private.files, directory / ("baseline." + kind),
                                         directory / ("restored." + kind)):
                    self.run_documented(args, private, 1)
            for entry in directory.iterdir():
                if entry == manifest:
                    continue
                original = entry.read_bytes()
                entry.chmod(0o600)
                entry.write_bytes(b"partial")
                self.run_documented(args, private, 1)
                entry.write_bytes(original)
            for update in (dict(pair_sha256="b" * 64), dict(restored=plan["patch"])):
                new_pin = write(manifest, encode(plan | update))
                self.run_documented([*args[:-1], new_pin], private, 1)
            review.assert_not_called()
        write(manifest, encode(plan))
        path = directory / "restored.data"

        def intervene(assets, roots, release):
            if release == self.release:
                shutil.copy2(path, path.with_suffix(".copy")).replace(path)

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene) as checked:
            self.run_documented(args, private, 1)
            self.assertEqual(checked.call_count, 2)

    def interruption_fixture(self):
        state_dir, state, args, private = self.patch_state_fixture()
        directory = self.origin.parent / "interruption"
        directory.mkdir(mode=0o700)
        for role in ("config", "data"):
            shutil.copy2(state_dir / ("baseline." + role), directory / ("backup." + role))
        observations = []
        stages = ["baseline", "backup", "interrupted", "patch", "restored"]
        for offset, stage in enumerate(stages):
            path = directory / (stage + ".log")
            pin = write(path, ("synthetic observation " + stage).encode())
            path.chmod(0o600)
            expected = None if stage == "interrupted" else state["patch" if stage == "patch" else "baseline"]
            observations.append(dict(stage=stage, observed_unix_ms=self.first.issued_at * 1000 + offset,
                                     state=expected, log_sha256=pin))
        history = dict(schema="syswarden-patch-interruption/v1", state_sha256=args[-1],
                       channel_sha256=self.state["channel_sha256"], observations=observations)
        manifest = directory / "history.json"

        def option(plan):
            pin = write(manifest, encode(plan))
            manifest.chmod(0o600)
            return ["--patch-interruption", str(directory), pin]

        extra = option(history)
        private += (str(directory), extra[-1], observations[2]["log_sha256"])
        return state_dir, state, args, private, directory, history, option, extra

    def support_fixture(self):
        _, state, args, private, _, history, _, extra = self.interruption_fixture()
        directory = self.origin.parent / "policy"
        directory.mkdir(mode=0o700)
        path = directory / "support.json"
        start = history["observations"][0]["observed_unix_ms"]
        end = self.first.expires_at * 1000 - 1
        plan = dict(schema="syswarden-patch-support/v1", pair_sha256=state["pair_sha256"],
                    state_sha256=args[-1], upgrade="direct-patch", rollback="restore-backup",
                    approved_unix_ms=start - 1, starts_unix_ms=start, ends_unix_ms=end)
        policy = write(path, encode(plan))
        path.chmod(0o600)
        selected = args + extra + ["--patch-support", str(directory), policy]
        review = self.origin.parent / "reviewer"
        review.mkdir(mode=0o700)
        expires = end - 5000
        scope = b"syswarden-patch-support-review/v1\0" + bytes.fromhex(policy + extra[-1])
        doc, signature, key, pin = make_seal(
            evidence_sha256=digest(scope), binding_sha256=self.options["binding_sha256"],
            channel_sha256=self.state["channel_sha256"], commit=self.commit, expires_ms=expires,
            latest_ms=history["observations"][-1]["observed_unix_ms"],
        )
        for name, data in (("review-seal.json", doc), ("review-seal.sig", signature), ("reviewer.der", key)):
            write(review / name, data)
            (review / name).chmod(0o600)
        option = ["--support-review", str(review), pin]
        private += (str(review), pin, policy)
        return selected, option, private, expires

    def issuer_fixture(self):
        directory = self.origin.parent / "issuer"
        directory.mkdir(mode=0o700)

        def signed(channel_pin, policy_pin):
            _, signature, key, pin = make_seal(
                evidence_sha256=policy_pin, binding_sha256=self.options["binding_sha256"],
                channel_sha256=channel_pin, commit=self.commit, latest_ms=self.first.issued_at * 1000,
                _domain=b"syswarden-patch-support/v1\0", _transform=lambda _: bytes.fromhex(channel_pin + policy_pin),
            )
            for name, data in (("issuer.der", key), ("support.sig", signature)):
                write(directory / name, data)
                (directory / name).chmod(0o600)
            return ["--support-issuer", str(directory), pin]

        return directory, signed

    def test_support_issuer_appointment_matches_independent_approval_until_comparison_finishes(self):
        selected, reviewer, private, expires = self.support_fixture()
        _, signed = self.issuer_fixture()
        issuer = signed(self.state["channel_sha256"], selected[-1])
        args = selected + reviewer + issuer
        approval = self.first.issued_at * 1000 - 1
        until = expires - 1

        def window(start=approval, receipt=approval, end=until):
            return ["--issuer-window", str(start), str(receipt), str(end)]

        private += (*issuer[1:], str(approval), str(until))
        report = self.run_documented(args + window(), private, 0)
        self.assertTrue(report["support_policy_authenticated"] and report["issuer_appointment_compared"])
        self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
        self.run_documented(args + window() * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(selected + reviewer + window(), private, 1)
            for bad in (window(start=0), window(start=approval + 1), window(receipt=approval + 1),
                        window(end=approval + 1), window(end=253402300800000)):
                self.run_documented(args + bad, private, 1)
            candidate.assert_not_called()
        finish = origin._finish

        def expire(*values, **kwargs):
            with patch.object(origin.time, "time_ns", return_value=until * 1_000_000):
                return finish(*values, **kwargs)

        with patch.object(origin, "_finish", side_effect=expire) as checked:
            self.run_documented(args + window(), private, 1)
            checked.assert_called_once()

    def appointment_fixture(self):
        selected, reviewer, private, expires = self.support_fixture()
        _, signed = self.issuer_fixture()
        channel, policy = self.state["channel_sha256"], selected[-1]
        issuer = signed(channel, policy)
        approval = self.first.issued_at * 1000 - 1
        times = (approval - 10, approval, expires - 1)
        window = ["--issuer-window", *map(str, times)]
        directory = self.origin.parent / "appointment"
        directory.mkdir(mode=0o700)

        def appointment(*, pins=(channel, policy, issuer[-1]), dates=times):
            payload = bytes.fromhex("".join(pins)) + b"".join(v.to_bytes(8, "big") for v in dates)
            _, signature, key, pin = make_seal(
                evidence_sha256=policy, binding_sha256=self.options["binding_sha256"],
                channel_sha256=channel, commit=self.commit, latest_ms=approval,
                _domain=b"syswarden-patch-appointment/v1\0", _transform=lambda _: payload,
            )
            for name, data in (("authority.der", key), ("appointment.sig", signature)):
                write(directory / name, data)
                (directory / name).chmod(0o600)
            return ["--appointment-authority", str(directory), pin]

        return selected + reviewer + issuer, window, private, appointment, times, directory

    def test_support_calendar_covers_the_full_signed_period_for_both_releases(self):
        base, window, private, appointment, _, _ = self.appointment_fixture()
        args = base + window + appointment()
        start = self.first.issued_at * 1000
        end = self.first.expires_at * 1000 - 1
        periods = [self.previous, str(start - 1), str(end), self.release, str(start), str(end + 1)]
        option = ["--support-calendar", *periods]
        private += (str(start), str(end))
        report = self.run_documented(args + option, private, 0)
        self.assertEqual(report["support_periods_compared"], 2)
        self.assertTrue(report["issuer_appointment_authenticated"])
        self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
        self.assertNotIn("support_periods_compared", self.run_documented(args, private, 0))
        self.run_documented(args + option * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(base + window + option, private, 1)
            for offset in (0, 3):
                # The shorter end still covers the review and the appointment,
                # but would leave part of the signed support promise uncovered.
                for position, replacement in ((0, periods[3 - offset]), (1, str(start + 1)),
                                              (2, str(end - 1)), (1, "0"), (1, "01"),
                                              (2, "253402300800000")):
                    changed = periods.copy()
                    changed[offset + position] = replacement
                    self.run_documented(args + ["--support-calendar", *changed], private, 1)
            candidate.assert_not_called()

    def calendar_fixture(self):
        base, window, private, appointment, _, _ = self.appointment_fixture()
        args = base + window + appointment()
        start = self.first.issued_at * 1000
        end = self.first.expires_at * 1000
        periods = ["--support-calendar", self.previous, str(start - 1), str(end),
                   self.release, str(start), str(end + 1)]
        previous = origin.channel.decode((self.last / "channel.json").read_bytes())
        directory = self.origin.parent / "calendar"
        directory.mkdir(mode=0o700)

        def signed(before=previous, after=self.first, *, dates=periods):
            payload = (before.release.encode() + b"\0" + bytes.fromhex(before.commit + before.inventory_sha256)
                       + int(dates[2]).to_bytes(8, "big") + int(dates[3]).to_bytes(8, "big")
                       + after.release.encode() + b"\0" + bytes.fromhex(after.commit + after.inventory_sha256)
                       + int(dates[5]).to_bytes(8, "big") + int(dates[6]).to_bytes(8, "big"))
            _, signature, key, pin = make_seal(
                evidence_sha256=self.channel_pin, binding_sha256=self.options["binding_sha256"],
                channel_sha256=self.state["channel_sha256"], commit=self.commit, latest_ms=start,
                _domain=b"syswarden-patch-calendar/v1\0", _transform=lambda _: payload,
            )
            for name, data in (("calendar.der", key), ("calendar.sig", signature)):
                write(directory / name, data)
                (directory / name).chmod(0o600)
            return ["--calendar-authority", str(directory), pin]

        return args, private, start, end, periods, signed, previous

    def test_discovery_support_checks_every_renewal_and_the_full_patch_lifetime(self):
        args, private, start, end, periods, signed, previous = self.calendar_fixture()
        initial = origin.channel.decode((self.earliest / "channel.json").read_bytes())
        periods[2] = str(initial.issued_at * 1000)
        periods[-1] = str(end)
        flag = ["--discovery-support"]
        private += (str(start), str(end), periods[2])

        def notices(record):
            pin = self.issue(record, self.last)
            return [pin if value == self.state["previous_sha256"] else value for value in args]

        covered = notices(replace(previous, expires_at=self.first.issued_at))
        selected = covered + periods + signed()
        report = self.run_documented(selected + flag, private, 0)
        self.assertEqual(report["supported_discovery_records"], 3)
        latest = origin.channel.decode((self.latest / "channel.json").read_bytes())
        repeated = [initial, replace(previous, expires_at=self.first.issued_at), latest]
        self.assertEqual(origin._discovery_support(periods[1:], repeated, latest), 3)
        self.assertTrue(report["support_calendar_authenticated"])
        self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
        self.assertNotIn("supported_discovery_records", self.run_documented(selected, private, 0))
        self.run_documented(selected + flag * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(covered + periods + flag, private, 1)
            self.run_documented(notices(previous) + periods + signed() + flag, private, 1)
            gap = replace(previous, issued_at=initial.expires_at + 1, expires_at=self.first.issued_at)
            self.run_documented(notices(gap) + periods + signed() + flag, private, 1)
            notices(replace(previous, expires_at=self.first.issued_at))
            for index, delta in ((2, 1), (6, -1)):
                changed = periods.copy()
                changed[index] = str(int(changed[index]) + delta)
                self.run_documented(covered + changed + signed(dates=changed) + flag, private, 1)
            candidate.assert_not_called()

    def test_recovery_reserve_covers_rehearsal_until_the_first_exclusive_deadline(self):
        args, private, _, _, periods, signed, previous = self.calendar_fixture()
        first = origin.channel.decode((self.earliest / "channel.json").read_bytes())
        periods[2] = str(first.issued_at * 1000)
        pin = self.issue(replace(previous, expires_at=self.first.issued_at), self.last)
        until = int(args[args.index("--issuer-window") + 3])
        selected = [pin if value == self.state["previous_sha256"] else value for value in args] + periods + signed()
        flag = ["--recovery-reserve-ms", "4"]
        self.run_documented(selected + flag, private, 1)
        selected += ["--discovery-support"]
        self.run_documented(selected + flag * 2, private, 2)
        for reserve in ("0", "3", "-1"):
            self.run_documented(selected + [flag[0], reserve], private, 1)
        finish = origin._finish

        def complete(*values, **kwargs):
            with patch.object(origin.time, "time_ns", return_value=completion):
                return finish(*values, **kwargs)

        with patch.object(origin, "_finish", side_effect=complete):
            # The 4 ms reserve must fit strictly before expiry.
            completion = (until - 4) * 1_000_000 - 1
            report = self.run_documented(selected + flag, private, 0)
            self.assertTrue(report["recovery_reserve_compared"])
            self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
            completion += 1
            self.run_documented(selected + flag, private, 1)
            self.assertNotIn("recovery_reserve_compared", self.run_documented(selected, private, 0))

    def test_calendar_authority_binds_both_support_periods_to_exact_inventories(self):
        args, private, start, end, periods, signed, previous = self.calendar_fixture()
        option = signed()
        private += (*option[1:], str(start), str(end))
        report = self.run_documented(args + periods + option, private, 0)
        self.assertTrue(report["support_calendar_authenticated"] and report["issuer_appointment_authenticated"])
        self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
        self.run_documented(args + periods + option * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(args + option, private, 1)
            for extra in ([], option):
                self.run_documented(args + periods + extra + ["--revoked-calendar", option[-1]], private, 1)
            for role in ("--support-review", "--support-issuer", "--appointment-authority"):
                other = args[args.index(role) + 2]
                self.run_documented(args + periods + option[:-1] + [other], private, 1)
            for field in (2, 3, 5, 6):
                changed = periods.copy()
                changed[field] = str(int(changed[field]) + (-1 if field in (2, 5) else 1))
                self.run_documented(args + changed + option, private, 1)
            self.run_documented(args + periods + signed(before=replace(previous, commit=self.commit)), private, 1)
            self.run_documented(args + periods + signed(after=replace(self.first, inventory_sha256="b" * 64)),
                                private, 1)
            candidate.assert_not_called()

    def test_signed_appointment_binds_issuer_receipt_and_policy_to_discovery(self):
        base, window, private, appointment, times, directory = self.appointment_fixture()
        channel, policy = self.state["channel_sha256"], base[-7]
        reviewer, issuer = base[-6:-3], base[-3:]
        option = appointment()
        args = base + window
        private += (*issuer[1:], *option[1:], *window[1:])
        report = self.run_documented(args + option, private, 0)
        self.assertTrue(report["issuer_appointment_authenticated"] and report["issuer_appointment_compared"])
        self.assertTrue(report["support_policy_authenticated"] and report["support_review_signature_verified"])
        self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
        self.assertNotIn("issuer_appointment_authenticated", self.run_documented(args, private, 0))
        self.run_documented(args + option * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(base + option, private, 1)
            for extra in (["--revoked-authority", option[-1]],
                          option + ["--revoked-authority", option[-1]],
                          option[:-1] + [reviewer[-1]], option[:-1] + [issuer[-1]]):
                self.run_documented(args + extra, private, 1)
            for i in range(3):
                pins = [channel, policy, issuer[-1]]
                pins[i] = "c" * 64
                self.run_documented(args + appointment(pins=pins), private, 1)
                shifted = list(times)
                shifted[i] += 1
                self.run_documented(args + appointment(dates=shifted), private, 1)
            option = appointment()
            write(directory / "appointment.sig", bytes(64))
            self.run_documented(args + option, private, 1)
            candidate.assert_not_called()

    def test_support_issuer_authenticates_the_existing_policy_for_one_discovery_record(self):
        selected, reviewer, private, _ = self.support_fixture()
        directory, signed = self.issuer_fixture()
        policy = selected[-1]
        channel = self.state["channel_sha256"]
        issuer = signed(channel, policy)
        args = selected + reviewer
        private += tuple(issuer[1:])
        report = self.run_documented(args + issuer, private, 0)
        self.assertTrue(report["support_policy_authenticated"])
        self.assertTrue(report["support_review_signature_verified"])
        self.assertFalse(report["rollback_authorized"] or report["release_acceptance"])
        self.run_documented(args + issuer * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(selected + issuer, private, 1)
            self.run_documented(args + ["--revoked-issuer", issuer[-1]], private, 1)
            self.run_documented(args + issuer + ["--revoked-issuer", issuer[-1]], private, 1)
            self.run_documented(args + issuer[:-1] + [reviewer[-1]], private, 1)
            self.run_documented(args + issuer[:-1] + ["a" * 64], private, 1)
            self.run_documented(args + signed(self.state["previous_sha256"], policy), private, 1)
            self.run_documented(args + signed(channel, "c" * 64), private, 1)
            issuer = signed(channel, policy)
            write(directory / "support.sig", bytes(64))
            self.run_documented(args + issuer, private, 1)
            candidate.assert_not_called()

    def test_signed_support_review_binds_policy_history_and_reviewer_until_completion(self):
        selected, option, private, expires = self.support_fixture()
        args, extra = selected[:-6], selected[-6:-3]
        path = Path(selected[-2]) / "support.json"
        plan = json.loads(path.read_bytes())
        start = plan["starts_unix_ms"]
        attempt = Path(extra[1])
        history = json.loads((attempt / "history.json").read_bytes())
        review, pin = Path(option[1]), option[2]
        signature = (review / "review-seal.sig").read_bytes()
        with patch.object(origin.private, "_separate_reviewer", wraps=origin.private._separate_reviewer) as keys:
            report = self.run_documented(selected + option, private, 0)
            self.assertEqual([call.args[1] for call in keys.call_args_list], [self.prior.commit, self.commit])
        self.assertTrue(report["support_review_signature_verified"])
        self.assertFalse(report["rollback_authorized"] or report["support_policy_authenticated"])
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(args + extra + option, private, 1)
            self.run_documented(selected + option + ["--revoked-reviewer", pin], private, 1)
            self.run_documented(selected + option[:-1] + ["b" * 64], private, 1)
            changed = write(path, encode(plan | dict(approved_unix_ms=start - 2)))
            self.run_documented(selected[:-1] + [changed] + option, private, 1)
            write(path, encode(plan))
            changed = write(attempt / "history.json", encode(history) + b"\n")
            self.run_documented([changed if word == extra[-1] else word for word in selected] + option, private, 1)
            write(attempt / "history.json", encode(history))
            write(review / "review-seal.sig", bytes(len(signature)))
            self.run_documented(selected + option, private, 1)
            write(review / "review-seal.sig", signature)
            candidate.assert_not_called()
        finish = origin._finish

        def expire(*values, **kwargs):
            with patch.object(origin.time, "time_ns", return_value=expires * 1_000_000):
                return finish(*values, **kwargs)

        with patch.object(origin, "_finish", side_effect=expire) as checked:
            self.run_documented(selected + option, private, 1)
            checked.assert_called_once()

    def test_patch_support_requires_preapproved_backup_return_and_a_current_window(self):
        _, state, args, private, _, history, _, extra = self.interruption_fixture()
        directory = self.origin.parent / "policy"
        directory.mkdir(mode=0o700)
        path = directory / "support.json"
        start = history["observations"][0]["observed_unix_ms"]
        end = self.first.expires_at * 1000 - 1
        plan = dict(schema="syswarden-patch-support/v1", pair_sha256=state["pair_sha256"],
                    state_sha256=args[-1], upgrade="direct-patch", rollback="restore-backup",
                    approved_unix_ms=start - 1, starts_unix_ms=start, ends_unix_ms=end)

        def option(data):
            pin = write(path, encode(data))
            path.chmod(0o600)
            return ["--patch-support", str(directory), pin]

        selected = option(plan)
        private += tuple(selected[1:])
        report = self.run_documented(args + extra + selected, private, 0)
        self.assertTrue(report["patch_support_compared"])
        self.assertFalse(report["rollback_authorized"] or report["support_policy_authenticated"])
        self.run_documented(args + extra + selected * 2, private, 2)
        with patch.object(origin, "_candidate") as review:
            self.run_documented(args + selected, private, 1)
            for change in (dict(starts_unix_ms=start + 1), dict(ends_unix_ms=start + 5),
                           dict(approved_unix_ms=start), dict(starts_unix_ms=True),
                           dict(rollback="any-signed-package"), dict(upgrade="latest"),
                           dict(pair_sha256=args[-1]), dict(state_sha256=state["pair_sha256"]),
                           dict(authorized=True)):
                self.run_documented(args + extra + option(plan | change), private, 1)
            self.run_documented(args + extra + selected, private, 1)
            review.assert_not_called()
        option(plan)
        finish = origin._finish

        def expire(*values, **kwargs):
            with patch.object(origin.time, "time_ns", return_value=end * 1_000_000):
                return finish(*values, **kwargs)

        with patch.object(origin, "_finish", side_effect=expire) as checked:
            self.run_documented(args + extra + selected, private, 1)
            checked.assert_called_once()

    def test_patch_interruption_requires_original_backup_and_ordered_distinct_observations(self):
        state_dir, state, args, private, directory, history, option, extra = self.interruption_fixture()
        observations = history["observations"]
        stages = ["baseline", "backup", "interrupted", "patch", "restored"]
        result = self.run_documented(args + extra, private, 0)
        self.assertEqual((result["patch_observations"], result["backup_exports_compared"]), (stages, 2))
        self.assertFalse(result["interrupted_recovery_verified"] or result["rollback_authorized"])
        self.run_documented(args + extra * 2, private, 2)
        with patch.object(origin, "_candidate") as review:
            self.run_documented(args[:-3] + extra, private, 1)
            for update in (dict(state_sha256="b" * 64), dict(channel_sha256=self.state["previous_sha256"]),
                           dict(observations=observations[:2] + observations[3:]),
                           dict(observations=observations[::-1])):
                self.run_documented(args + option(history | update), private, 1)
            for invalid in (dict(state=state["patch"]), dict(observed_unix_ms=True),
                            dict(observed_unix_ms=observations[1]["observed_unix_ms"]),
                            dict(observed_unix_ms=253402300799999), dict(log_sha256=observations[1]["log_sha256"])):
                with patch.dict(observations[2], invalid):
                    self.run_documented(args + option(history), private, 1)
            option(history)
            for filename in ("backup.config", "backup.data", "interrupted.log"):
                path = directory / filename
                original = path.read_bytes()
                path.chmod(0o600)
                path.write_bytes(b"partial")
                self.run_documented(args + extra, private, 1)
                path.write_bytes(original)
            with self.one_link_alias(origin.private.files, state_dir / "baseline.data", directory / "backup.data"):
                self.run_documented(args + extra, private, 1)
            review.assert_not_called()
        interrupted = directory / "interrupted.log"

        def intervene(assets, roots, release):
            if release == self.release:
                shutil.copy2(interrupted, interrupted.with_suffix(".new")).replace(interrupted)

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene) as checked:
            self.run_documented(args + extra, private, 1)
            self.assertEqual(checked.call_count, 2)

    def promotion_fixture(self):
        before = shutil.copytree(self.origin, self.origin.parent / "before")
        after = shutil.copytree(self.origin, self.origin.parent / "after")
        previous = origin.channel.decode((self.last / "channel.json").read_bytes())
        self.state["previous_sha256"] = self.issue(replace(previous, expires_at=self.first.issued_at), self.last)
        shutil.copyfile(self.last / "channel.json", before / "latest/channel.json")
        args = self.documented_args() + ["--cache-copy", str(after), "--before-promotion", str(before)]
        directory = self.origin.parent / "readers"
        directory.mkdir(mode=0o700)
        path = directory / "readers.json"
        switch = self.first.issued_at * 1000
        plan = dict(schema="syswarden-promotion-readers/v1")
        for role, cache, version, name, offset in (("before", before, self.previous, self.installed, -1),
                                                   ("after", after, self.release, self.selected, 0)):
            reader = directory / role
            reader.mkdir(mode=0o700)
            shutil.copyfile(cache / "latest/channel.json", reader / "channel.json")
            urls = {}
            for item in (name, origin.delivery.MANIFEST, origin.delivery.SIGNATURE,
                         origin.delivery.CHECKSUMS, "syswarden-sbom.spdx.json"):
                shutil.copyfile(cache / version / item, reader / item)
                urls[item] = origin.BASE + version + "/" + item
            plan[role] = dict(resolved_unix_ms=switch + offset, completed_unix_ms=switch + 10, urls=urls)

        def option():
            pin = write(path, encode(plan))
            path.chmod(0o600)
            return ["--promotion-readers", str(directory), pin]

        extra = option()
        private = (str(directory), extra[-1])
        return before, args, directory, switch, plan, option, extra, private

    def response_fixture(self, *, headers=False, dates=False, digests=False, sequential=False, finish_ms=10):
        _, args, readers, switch, plan, reader_option, _, private = self.promotion_fixture()
        for role in ("before", "after"):
            plan[role]["completed_unix_ms"] = switch + finish_ms
        extra = reader_option()
        directory = self.origin.parent / "responses"
        directory.mkdir(mode=0o700)
        schema = "syswarden-reader-responses/v2" if headers else "syswarden-reader-responses/v1"
        if dates:
            schema = "syswarden-reader-responses/v3"
        if digests:
            schema = "syswarden-reader-responses/v4"
        if sequential:
            schema = "syswarden-reader-responses/v5"
        responses = dict(schema=schema, readers_sha256=extra[-1])
        data = {}

        def line(role, name, url):
            size = (readers / role / name).stat().st_size
            summary = f"{url}\t200\t0\t{size}"
            if headers:
                policy = "no-store" if name == "channel.json" else "public, max-age=60, immutable"
                fields = {"content-length": [str(size)], "cache-control": [policy]}
                if name != "channel.json":
                    fields["age"] = ["59"]
                if dates:
                    stamp = (plan[role]["resolved_unix_ms"] // 1000 if name == "channel.json"
                             else plan[role]["completed_unix_ms"] // 1000 - 59)
                    fields["date"] = [formatdate(stamp, usegmt=True)]
                if digests:
                    body = (readers / role / name).read_bytes()
                    value = base64.b64encode(bytes.fromhex(digest(body))).decode()
                    fields["content-digest"] = [f"sha-256=:{value}:"]
                transfer = "GET\t0.002000\t" if sequential else ""
                summary += "\t0\t0\t" + transfer + json.dumps(fields, indent=1)
            return (summary + "\n").encode()

        for role in ("before", "after"):
            urls = {"channel.json": origin.BASE + "latest/channel.json", **plan[role]["urls"]}
            data[role] = b"".join(line(role, name, url) for name, url in urls.items())

        def option(**changes):
            for role, wire in (data | changes).items():
                path = directory / (role + ".tsv")
                responses[role] = write(path, wire)
                path.chmod(0o600)
            path = directory / "responses.json"
            pin = write(path, encode(responses))
            path.chmod(0o600)
            return ["--reader-responses", str(directory), pin]

        return args, extra, private, responses, data, option

    def request_fixture(self):
        args, extra, private, responses, data, option = self.response_fixture(
            headers=True, dates=True, digests=True, sequential=True)
        root = self.origin.parent / "requests"
        root.mkdir(mode=0o700)

        def requests(release, selected):
            names = (selected, origin.delivery.MANIFEST, origin.delivery.SIGNATURE,
                     origin.delivery.CHECKSUMS, "syswarden-sbom.spdx.json")
            targets = ["latest/channel.json", *(release + "/" + name for name in names)]
            return [f"GET /prod/linux/releases/{target} HTTP/1.1\r\nHost: syswarden.io\r\nAccept: */*\r\n\r\n".encode()
                    for target in targets]

        def inputs(before, after):
            pins = []
            for name, rows in (("before.http", before), ("after.http", after)):
                path = root / name
                pins.append(write(path, b"".join(rows)))
                path.chmod(0o600)
            return ["--reader-requests", str(root), *pins]

        before, after = requests(self.previous, self.installed), requests(self.release, self.selected)
        return args, extra, private, responses, data, option, inputs, before, after

    def reader_sequence(self, channel, requests):
        targets = b"".join(b"https://syswarden.io" + row.split()[1] + b"\n" for row in requests)
        return digest(b"syswarden.promotion-requests.v1\0" + bytes.fromhex(channel) + targets)

    def reader_approval(self, before, after):
        return ["--approved-reader-sequences", self.reader_sequence(self.state["previous_sha256"], before),
                self.reader_sequence(self.state["channel_sha256"], after)]

    def test_signed_reader_approval_covers_discovery_start_and_both_completions(self):
        args, extra, private, _, data, option, inputs, before, after = self.request_fixture()
        approval = self.reader_approval(before, after)
        directory = self.origin.parent / "operator"
        directory.mkdir(mode=0o700)
        switch = self.first.issued_at * 1000
        start, end = switch - 3, switch + 11

        def signed(lower=start, upper=end, sequences=approval[1:]):
            message = bytes.fromhex("".join(sequences)) + lower.to_bytes(8, "big") + upper.to_bytes(8, "big")
            _, signature, key, pin = make_seal(
                evidence_sha256=approval[1], binding_sha256=self.options["binding_sha256"],
                channel_sha256=self.state["channel_sha256"], commit=self.commit, latest_ms=lower,
                _domain=b"syswarden-promotion-consent/v1\0", _transform=lambda _: message,
            )
            for name, content in (("operator.der", key), ("consent.sig", signature)):
                write(directory / name, content)
                (directory / name).chmod(0o600)
            return ["--reader-consent", str(directory), pin, str(lower), str(upper)]

        consent = signed()
        private += (*consent[1:], "GET /")
        requests = inputs(before, after)
        selected = args + extra + option() + requests
        report = self.run_documented(selected + approval + consent, private, 0)
        self.assertTrue(report["reader_approval_signature_verified"])
        self.assertEqual(report["reader_approval_windows_compared"], 2)
        self.assertFalse(report["consent_verified"] or report["capture_completeness_verified"])
        self.run_documented(selected + approval + consent * 2, private, 2)
        self.run_documented(selected + consent, private, 1)
        revoked = ["--revoked-operator", consent[2]]
        self.run_documented(selected + approval + revoked, private, 1)
        self.run_documented(selected + approval + consent + revoked, private, 1)
        self.run_documented(selected + approval + consent[:-1] + [str(end + 1)], private, 1)
        self.run_documented(selected + approval + consent[:2] + ["f" * 64] + consent[3:], private, 1)
        # Resolution alone falls within each shortened interval.
        # The first request began earlier and the end is exclusive.
        for limits in (dict(lower=start + 1), dict(upper=end - 1), dict(sequences=approval[:0:-1])):
            self.run_documented(selected + approval + signed(**limits), private, 1)
        consent = signed()
        for role, elapsed in (("before", b"0.002001"), ("after", b"0.003001")):
            changed = data[role].replace(b"0.002000", elapsed, 1)
            self.run_documented(args + extra + option(**{role: changed}) + requests + approval + consent, private, 1)

    def test_prior_reader_approval_rejects_reordered_requests_even_with_matching_responses(self):
        args, extra, private, _, data, option, inputs, before, after = self.request_fixture()
        approval = self.reader_approval(before, after)
        selected = args + extra + option()
        requests = inputs(before, after)
        private += (*requests[1:], "GET /")
        report = self.run_documented(selected + requests + approval, private, 0)
        self.assertEqual(report["approved_reader_sequences_compared"], 2)
        self.assertEqual(report["minimal_requests_compared"], 12)
        self.assertFalse(report["consent_verified"] or report["capture_completeness_verified"])
        self.run_documented(selected + requests + approval * 2, private, 2)
        self.run_documented(selected + approval, private, 1)
        self.run_documented(selected + requests + [approval[0], approval[2], approval[1]], private, 1)
        other = self.reader_sequence(self.state["previous_sha256"], after)
        self.run_documented(selected + requests + approval[:2] + [other], private, 1)
        reordered = [after[0], after[2], after[1], *after[3:]]
        first, second, third, rest = data["after"].split(b"}\n", 3)
        transfer = b"}\n".join((first, third, second, rest))
        observed = args + extra + option(after=transfer) + inputs(before, reordered)
        self.assertEqual(self.run_documented(observed, private, 0)["minimal_requests_compared"], 12)
        self.run_documented(observed + approval, private, 1)

    def test_minimal_reader_requests_preserve_disclosure_boundaries_and_transfer_order(self):
        args, extra, private, responses, _, option, inputs, before, after = self.request_fixture()
        requests_option = inputs(before, after)
        private += (*requests_option[1:], "GET /", "private-value")
        selected = args + extra + option()
        report = self.run_documented(selected + requests_option, private, 0)
        self.assertEqual(report["minimal_requests_compared"], 12)
        self.assertFalse(report["capture_completeness_verified"] or report["live_routing_verified"])
        self.run_documented(selected + requests_option * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(args + extra + requests_option, private, 1)
            for change in (b"Cookie: private-value\r\n", b"Authorization: private-value\r\n",
                           b"X-Node: private-value\r\n"):
                altered = [before[0].replace(b"Accept:", change + b"Accept:"), *before[1:]]
                self.run_documented(selected + inputs(altered, after), private, 1)
            for changed in (after[:-1], after + [b"x"], after[::-1], [after[0], before[1], *after[2:]],
                            [after[0].replace(b".json ", b".json?private-value "), *after[1:]]):
                self.run_documented(selected + inputs(before, changed), private, 1)
            responses["schema"] = "syswarden-reader-responses/v4"
            self.run_documented(args + extra + option() + inputs(before, after), private, 1)
            candidate.assert_not_called()

    def test_reader_headers_check_transport_and_cache_lifetime_on_both_sides(self):
        args, extra, private, responses, data, option = self.response_fixture(headers=True)
        selected = option()
        private += tuple(selected[1:])
        report = self.run_documented(args + extra + selected, private, 0)
        self.assertEqual(report["reader_headers_compared"], 12)
        self.assertEqual(report["reader_responses_compared"], 12)
        self.assertFalse(report["live_cache_verified"] or report["live_routing_verified"])
        with patch.object(origin, "_candidate") as candidate:
            for role, wire in data.items():
                for before, after in (
                        (b"\t0\t0\t{", b"\t1\t0\t{"), (b"\t0\t0\t{", b"\t0\t1\t{"),
                        (b"no-store", b"public"), (b"no-store", b'no-store", "private'),
                        (b"immutable", b"must-revalidate"), (b'"59"', b'"60"'), (b'"59"', b'"-1"'),
                        (b"max-age=60", b"max-age=0"), (b"content-length", b"content-range"),
                        (b"{", b'{"location":["private"],'), (b"{", b'{"age":["1"],'),
                        (b"{", b'{"content-length":["1"],'), (b"{", b'{"Age":["1"],')):
                    changed = wire.replace(before, after, 1)
                    self.assertNotEqual(changed, wire)
                    with self.subTest(role=role, value=after):
                        self.run_documented(args + extra + option(**{role: changed}), private, 1)
            responses["schema"] = "syswarden-reader-responses/v1"
            self.run_documented(args + extra + option(), private, 1)
            candidate.assert_not_called()

    def test_reader_dates_keep_discovery_current_and_objects_fresh_through_completion(self):
        args, extra, private, _, data, option = self.response_fixture(headers=True, dates=True)
        selected = option()
        private += tuple(selected[1:])
        report = self.run_documented(args + extra + selected, private, 0)
        self.assertEqual(report["reader_dates_compared"], 12)
        self.assertFalse(report["live_cache_verified"] or report["live_routing_verified"])

        def date(offset):
            return formatdate(self.first.issued_at + offset, usegmt=True).encode("ascii")

        with patch.object(origin, "_candidate") as candidate:
            for role, wire in data.items():
                discovery = date(-1 if role == "before" else 0)
                for before, after in (
                        (discovery, date(0 if role == "before" else -1)),
                        (date(-59), date(-60)), (date(-59), date(1)),
                        (date(-59), date(-59).replace(b"GMT", b"UTC")),
                        (date(-59), b"Mon, 32 Jan 2022 00:00:00 GMT"),
                        (date(-59), b"Xxx" + date(-59)[3:]),
                        (b'"date"', b'"not-date"'), (discovery, discovery + b'", "' + discovery)):
                    changed = wire.replace(before, after, 1)
                    self.assertNotEqual(changed, wire)
                    with self.subTest(role=role, value=after):
                        self.run_documented(args + extra + option(**{role: changed}), private, 1)
            candidate.assert_not_called()

    def test_reader_content_digests_bind_discovery_and_each_object_to_its_own_transfer(self):
        args, extra, private, _, data, option = self.response_fixture(headers=True, dates=True, digests=True)
        selected = option()
        private += tuple(selected[1:])
        report = self.run_documented(args + extra + selected, private, 0)
        for field in ("responses", "headers", "dates", "content_digests"):
            self.assertEqual(report[f"reader_{field}_compared"], 12)
        self.assertFalse(report["live_cache_verified"] or report["live_routing_verified"])

        def hashes(wire):
            return [line.strip().strip(b'"') for line in wire.splitlines() if b"sha-256=:" in line]

        with patch.object(origin, "_candidate") as candidate:
            for role, wire in data.items():
                values = hashes(wire)
                self.assertEqual(len(values), 6)
                other = hashes(data["before" if role == "after" else "after"])
                for source, replacement in (
                        (values[0], other[0]), (values[1], other[1]), (values[2], values[3]),
                        (values[-1], values[0]), (b"content-digest", b"unrelated"),
                        (values[0], values[0] + b'", "' + values[0]),
                        (b"sha-256=:", b"sha-512=:"), (b"sha-256=:", b"sha-256=")):
                    changed = wire.replace(source, replacement, 1)
                    self.assertNotEqual(changed, wire)
                    with self.subTest(role=role):
                        self.run_documented(args + extra + option(**{role: changed}), private, 1)
            candidate.assert_not_called()

    def test_first_byte_times_leave_room_for_the_current_body_and_later_downloads(self):
        args, extra, private, plan, data, option = self.response_fixture(
            headers=True, dates=True, digests=True, sequential=True, finish_ms=1009)
        plan["schema"] = "syswarden-reader-responses/v6"
        original = formatdate(self.first.issued_at - 58, usegmt=True).encode()
        boundary = formatdate(self.first.issued_at + 1, usegmt=True).encode()
        for role, wire in data.items():
            # The first immutable response leaves one millisecond for
            # its own body, then four complete two millisecond transfers.
            rows = wire.replace(original, boundary, 1).split(b"GET\t0.002000\t")
            self.assertEqual(len(rows), 7)
            data[role] = (rows[0] + b"GET\t0.002000\t0.002000\t" + b"GET\t0.002000\t0.001000\t".join(rows[1:]))
        report = self.run_documented(args + extra + option(), private, 0)
        self.assertEqual(report["reader_first_byte_times_compared"], 12)
        self.assertEqual(report["reader_object_deadlines_compared"], 10)
        self.assertFalse(report["live_routing_verified"] or report["concurrent_downloads_verified"])
        for role, wire in data.items():
            for value in (b"0.000999", b"0.002001", b"0.000000", b"0.001", b""):
                changed = wire.replace(b"0.001000", value, 1)
                self.run_documented(args + extra + option(**{role: changed}), private, 1)
        # Discovery resolved at the start of the Date second, so it
        # cannot have received the first byte a microsecond earlier.
        early = data["after"].replace(b"0.002000\t0.002000", b"0.002000\t0.001999", 1)
        self.run_documented(args + extra + option(after=early), private, 1)

    def test_object_dates_leave_room_for_every_later_sequential_download(self):
        args, extra, private, _, data, option = self.response_fixture(
            headers=True, dates=True, digests=True, sequential=True, finish_ms=1008)
        # A first object dated one second after promotion leaves exactly
        # eight milliseconds for the remaining four sequential transfers.
        original = formatdate(self.first.issued_at - 58, usegmt=True).encode()
        boundary = formatdate(self.first.issued_at + 1, usegmt=True).encode()
        for role, wire in data.items():
            changed = wire.replace(original, boundary, 1)
            self.assertNotEqual(wire, changed)
            report = self.run_documented(args + extra + option(**{role: changed}), private, 0)
            self.assertEqual(report["reader_object_deadlines_compared"], 10)
            self.assertFalse(report["live_routing_verified"] or report["concurrent_downloads_verified"])
            late = b"0.002001".join(changed.rsplit(b"0.002000", 1))
            self.run_documented(args + extra + option(**{role: late}), private, 1)

    def test_sequential_gets_fit_the_reader_interval_and_bind_request_order_to_discovery(self):
        args, extra, private, _, data, option = self.response_fixture(
            headers=True, dates=True, digests=True, sequential=True)
        report = self.run_documented(args + extra + option(), private, 0)
        self.assertEqual(report["reader_sequential_gets_compared"], 12)
        self.assertFalse(report["live_routing_verified"] or report["concurrent_downloads_verified"])
        sequences = report["reader_request_sha256"]
        for role, wire in data.items():
            lines = [line.split(b"\t", 1)[0] + b"\n" for line in wire.splitlines() if line.startswith(b"https:")]
            channel = self.state["previous_sha256" if role == "before" else "channel_sha256"]
            expected = digest(b"syswarden.promotion-requests.v1\0" + bytes.fromhex(channel) + b"".join(lines))
            self.assertEqual(sequences[role], expected)
            for bad in (b"HEAD\t0.002000", b"GET\t0.000000", b"GET\t0.0020", b"GET\t2e-3",
                        b"GET\t0.002001", b"GET\t0.003001", b"GET\t-0.000001", b"GET\t00.002000"):
                if role == "before" and bad == b"GET\t0.002001":
                    continue  # This reader has an extra millisecond.
                changed = wire.replace(b"GET\t0.002000", bad)
                with self.subTest(role=role, value=bad):
                    self.run_documented(args + extra + option(**{role: changed}), private, 1)
        entries = data["after"].split(b"\n}\n")
        entries[1], entries[2] = entries[2], entries[1]
        changed = self.run_documented(args + extra + option(after=b"\n}\n".join(entries)), private, 0)
        self.assertEqual(changed["reader_request_sha256"]["before"], sequences["before"])
        self.assertNotEqual(changed["reader_request_sha256"]["after"], sequences["after"])

    def test_reader_freshness_accounts_for_transfer_time_and_cache_age_through_completion(self):
        args, extra, private, responses, data, option = self.response_fixture(
            headers=True, dates=True, digests=True, sequential=True)
        args += extra
        reserve = ["--reader-freshness-ms", "989"]
        report = self.run_documented(args + option() + reserve, private, 0)
        self.assertEqual(report["reader_freshness_compared"], 10)
        self.assertEqual(report["reader_sequential_gets_compared"], 12)
        self.assertFalse(report["live_cache_verified"] or report["live_routing_verified"])
        self.assertNotIn("reader_freshness_compared", self.run_documented(args + option(), private, 0))
        # The earlier reader has 11 ms left for five 2 ms transfers. All
        # unassigned time counts against the first object's Age.
        early = data["before"].replace(b'"59"', b'"58"', 1)
        self.run_documented(args + option(before=early) + ["--reader-freshness-ms", "990"], private, 0)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(args + reserve, private, 1)
            self.run_documented(args + option() + reserve * 2, private, 2)
            for value in ("0", "-1", "990"):
                self.run_documented(args + option() + ["--reader-freshness-ms", value], private, 1)
            # Even with a younger Age, the recorded Date leaves only 990 ms.
            young = {role: wire.replace(b'"59"', b'"58"') for role, wire in data.items()}
            self.run_documented(args + option(**young) + ["--reader-freshness-ms", "991"], private, 1)
            for role, wire in data.items():
                missing = wire.replace(b'"age"', b'"other"', 1)
                self.run_documented(args + option(**{role: missing}) + reserve, private, 1)
            responses["schema"] = "syswarden-reader-responses/v4"
            older = {role: wire.replace(b"GET\t0.002000\t", b"") for role, wire in data.items()}
            self.run_documented(args + option(**older) + reserve, private, 1)
            candidate.assert_not_called()

    def test_reader_response_summaries_bind_direct_complete_transfers_on_both_sides(self):
        args, extra, private, responses, data, option = self.response_fixture()
        selected = option()
        private += tuple(selected[1:])
        report = self.run_documented(args + extra + selected, private, 0)
        self.assertEqual(report["reader_responses_compared"], 12)
        self.assertFalse(report["live_routing_verified"] or report["concurrent_downloads_verified"])
        self.run_documented(args + selected, private, 1)
        with patch.object(origin, "_candidate") as candidate:
            for role, raw in data.items():
                first, rest = raw.split(b"\n", 1)
                for bad in (raw.replace(b"\t0\t", b"\t1\t", 1), raw.replace(b"\t200\t", b"\t206\t"),
                            raw.replace(b"\t0\t", b"\t0\t1"), rest, rest + first + b"\n",
                            raw + first + b"\n", raw.replace(b"latest/", b"stale/"), raw[:-1],
                            data["after" if role == "before" else "before"]):
                    self.run_documented(args + extra + option(**{role: bad}), private, 1)
            responses["readers_sha256"] = "b" * 64
            self.run_documented(args + extra + option(), private, 1)
            candidate.assert_not_called()

    def test_overlapping_readers_keep_their_own_channel_package_and_verification_set(self):
        before, args, directory, switch, plan, option, extra, private = self.promotion_fixture()
        report = self.run_documented(args + extra, private, 0)
        self.assertEqual(report["reader_exports_compared"], 2)
        self.assertFalse(report["concurrent_downloads_verified"] or report["atomic_promotion_verified"])
        self.run_documented(args + extra * 2, private, 2)
        with patch.object(origin, "_candidate") as check:
            self.run_documented(args[:-2] + extra, private, 1)
            for role, field, value in (("before", "resolved_unix_ms", switch),
                                       ("before", "completed_unix_ms", switch),
                                       ("after", "resolved_unix_ms", switch - 1),
                                       ("after", "completed_unix_ms", True),
                                       ("after", "urls", plan["before"]["urls"])):
                with patch.dict(plan[role], {field: value}):
                    self.run_documented(args + option(), private, 1)
            with patch.dict(plan["after"]["urls"], {self.selected: origin.BASE + "latest/" + self.selected}):
                self.run_documented(args + option(), private, 1)
            option()
            for item in ("channel.json", origin.delivery.SIGNATURE, origin.delivery.MANIFEST):
                target = directory / "after" / item
                original = target.read_bytes()
                target.write_bytes((directory / "before" / item).read_bytes())
                self.run_documented(args + extra, private, 1)
                target.write_bytes(original)
            target = directory / "before" / self.installed
            with self.one_link_alias(origin.files, before / self.previous / self.installed, target):
                self.run_documented(args + extra, private, 1)
            target.unlink()
            self.run_documented(args + extra, private, 1)
            check.assert_not_called()

    def test_interrupted_upload_preserves_old_discovery_and_completed_objects(self):
        before, args, _, _, _, _, _, private = self.promotion_fixture()
        directory = self.origin.parent / "interrupted"
        directory.mkdir(mode=0o700)
        mirror = directory / "mirror"
        uploaded = [self.selected, origin.delivery.MANIFEST]
        shutil.copytree(before, mirror, ignore=lambda path, names:
                        set(names) - set(uploaded) if Path(path) == before / self.release else set())
        plan = dict(schema="syswarden-interrupted-upload/v1", previous_sha256=self.state["previous_sha256"],
                    inventory_sha256=self.first.inventory_sha256, uploaded=uploaded)

        def option(**changes):
            pin = write(directory / "upload.json", encode(plan | changes))
            (directory / "upload.json").chmod(0o600)
            return ["--interrupted-upload", str(directory), pin]

        extra = option()
        private += tuple(extra[1:])
        report = self.run_documented(args + extra, private, 0)
        self.assertEqual((report["uploaded_objects_compared"], report["outstanding_uploads"]), (2, 10))
        self.assertFalse(report["upload_recovery_verified"] or report["atomic_promotion_verified"])
        self.run_documented(args + extra * 2, private, 2)
        with patch.object(origin, "_candidate") as candidate:
            self.run_documented(args[:-2] + extra, private, 1)
            for change in (dict(uploaded=[]), dict(uploaded=uploaded * 2), dict(uploaded=[self.selected]),
                           dict(uploaded=["other"]), dict(uploaded=sorted(origin._object_names(self.release))),
                           dict(previous_sha256=self.state["channel_sha256"]), dict(inventory_sha256="b" * 64)):
                self.run_documented(args + option(**change), private, 1)
            extra = option()
            for path, replacement in ((mirror / self.release / self.selected, b"changed"),
                                      (mirror / self.previous / self.installed, b"changed"),
                                      (mirror / "latest/channel.json", (self.latest / "channel.json").read_bytes())):
                original = path.read_bytes()
                path.write_bytes(replacement)
                self.run_documented(args + extra, private, 1)
                path.write_bytes(original)
            candidate.assert_not_called()
        original = mirror / self.release / self.selected

        def intervene(assets, roots, release):
            if release == self.release:
                shutil.copy2(original, original.with_suffix(".new")).replace(original)

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene) as checked:
            self.run_documented(args + extra, private, 1)
            self.assertEqual(checked.call_count, 2)

    def test_cache_promotion_requires_full_upload_before_discovery_switches(self):
        before = shutil.copytree(self.origin, self.origin.parent / "before")
        after = shutil.copytree(self.origin, self.origin.parent / "after")
        previous = origin.channel.decode((self.last / "channel.json").read_bytes())
        old_pointer = before / "latest/channel.json"
        shutil.copyfile(self.last / "channel.json", old_pointer)
        copies = ["--cache-copy", str(after), "--before-promotion", str(before)]
        private = (str(before), str(after))
        # A previous record that expired before the switch leaves a gap.
        self.run_documented(self.documented_args() + copies, private, 1)
        self.state["previous_sha256"] = self.issue(replace(previous, expires_at=self.first.issued_at), self.last)
        shutil.copyfile(self.last / "channel.json", old_pointer)
        args = self.documented_args()
        result = self.run_documented(args + copies, private, 0)
        self.assertEqual((result["prepromotion_sequence"], result["sequence"]), (2, 3))
        self.assertEqual((result["prepromotion_releases_compared"], result["cache_releases_compared"]), (2, 2))
        self.assertFalse(result["atomic_promotion_verified"] or result["release_acceptance"])
        self.run_documented(args + copies + copies[2:], private, 2)
        with patch.object(origin, "_candidate") as review:
            self.run_documented(args + copies[2:], private, 1)
            for source in (self.earliest, self.latest):
                shutil.copyfile(source / "channel.json", old_pointer)
                self.run_documented(args + copies, private, 1)
            shutil.copyfile(self.last / "channel.json", old_pointer)
            for release in (self.previous, self.release):
                path = before / release / origin.delivery.SIGNATURE
                with self.one_link_alias(origin.files, after / release / path.name, path):
                    self.run_documented(args + copies, private, 1)
                path.unlink()
                self.run_documented(args + copies, private, 1)
                shutil.copy2(after / release / path.name, path)
            review.assert_not_called()

        def intervene(assets, roots, release):
            if release == self.release:
                shutil.copyfile(self.latest / "channel.json", old_pointer)

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene) as checked:
            self.run_documented(args + copies, private, 1)
            self.assertEqual(checked.call_count, 2)

    def test_cache_copy_must_preserve_discovery_and_every_retained_object(self):
        directory = shutil.copytree(self.origin, self.origin.parent / "cache")
        option = ["--cache-copy", str(directory)]
        args = self.documented_args() + option
        private = (str(directory),)
        report = self.run_documented(args, private, 0)
        self.assertEqual(report["cache_releases_compared"], 2)
        self.assertFalse(report["live_cache_verified"] or report["release_acceptance"])
        self.run_documented(args + option, private, 2)
        with patch.object(origin, "_candidate") as review:
            self.run_documented([*args[:-1], str(self.origin)], private, 1)
            for relative in ("latest/channel.json", self.previous + "/" + self.installed,
                             self.release + "/" + self.selected):
                with self.one_link_alias(origin.files, self.origin / relative, directory / relative):
                    self.run_documented(args, private, 1)
            current = directory / "latest/channel.json"
            shutil.copyfile(self.last / "channel.json", current)
            self.run_documented(args, private, 1)
            shutil.copyfile(self.latest / "channel.json", current)
            for version in (self.previous, self.release):
                package = next((directory / version).glob("*.apk"))
                package.write_bytes(b"partial")
                self.run_documented(args, private, 1)
                package.unlink()
                self.run_documented(args, private, 1)
                shutil.copyfile(self.origin / version / package.name, package)
            review.assert_not_called()
        path = directory / self.previous / origin.delivery.SIGNATURE

        def intervene(assets, roots, release):
            if release == self.release:
                shutil.copy2(path, path.with_suffix(".copy")).replace(path)

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene) as checked:
            self.run_documented(args, private, 1)
            self.assertEqual(checked.call_count, 2)

    def test_patch_captures_require_original_bytes_after_return(self):
        options = self.captures_fixture()
        before, applied, restored = options["patch_captures"]
        with patch.object(origin, "_candidate") as review:
            for change in (dict(recovery_copy=None), dict(patch_captures=[before, applied]),
                           dict(patch_captures=[before, applied, before])):
                with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                    self.compare(**(options | change))
            review.assert_not_called()
        with self.assertRaisesRegex(ValueError, "patch capture differs"):
            self.compare(**(options | dict(patch_captures=[applied, before, restored])))
        # A partial return left one of the patched executables in place.
        shutil.copyfile(applied / "syswarden-core", restored / "syswarden-core")
        with self.assertRaisesRegex(ValueError, "patch capture differs"):
            self.compare(**options)

    def test_capture_report_keeps_observations_separate_from_acceptance(self):
        options = self.captures_fixture()
        result = self.compare(**options)
        self.assertEqual(result["schema"], "syswarden-origin-patch-captures-preview/v1")
        self.assertEqual(result["selected_url"], origin.BASE + self.release + "/" + self.selected)
        stages = result["patch_captures"]
        self.assertEqual([(r["stage"], r["release"], r["commit"]) for r in stages],
                         [("baseline", self.previous, self.prior.commit), ("patch", self.release, self.commit),
                          ("restored", self.previous, self.prior.commit)])
        for stage, path in zip(stages, options["patch_captures"], strict=True):
            self.assertEqual(stage["files_compared"], 4)
            self.assertEqual(stage["bytes_compared"], sum(p.stat().st_size for p in path.iterdir()))
        for key in ("capture_origin_verified", "rollback_authorized", "rollback_compatibility_verified",
                    "configuration_recovery_verified", "data_recovery_verified", "native_installation_acceptance",
                    "native_signatures_rechecked", "release_acceptance", "publishing", "provenance_verified"):
            self.assertIs(result[key], False)

    def test_capture_replacement_after_comparison_invalidates_the_result(self):
        options = self.captures_fixture()
        early = options["patch_captures"][0] / "syswarden-cli"
        compare = origin._check_captures

        def intervene(*args):
            result = compare(*args)
            other = early.with_suffix(".copy")
            shutil.copy2(early, other)
            other.replace(early)
            return result

        with patch.object(origin, "_check_captures", side_effect=intervene) as checked, self.assertRaises(ValueError):
            self.compare(**options)
        checked.assert_called_once()
        self.assertEqual(len(self.reads), 24)

    def test_capture_profile_must_match_reviewed_pie_or_static_rebuild(self):
        _, row = self.earlier_exports()
        for family, wrong in (("rpm", "apk"), ("apk", "pie")):
            options = self.captures_fixture(family, row=row)
            applied = options["patch_captures"][1]
            binary = "syswarden-tui"
            (applied / binary).write_bytes(self.executable_bytes(binary, wrong))
            with self.subTest(family=family), self.assertRaisesRegex(ValueError, "patch capture differs"):
                self.compare(**options)

    def test_captures_bind_all_six_selections_to_packaged_binaries_and_catalog(self):
        _, row = self.earlier_exports()
        for item in origin.delivery.identity.identity_coordinates(self.previous):
            with self.subTest(name=item.filename):
                options = self.captures_fixture(item.family, item.package_name, row)
                report = self.compare(**options)
                self.assertEqual(report["installed_archive"]["filename"], item.filename)
                for stage in report["patch_captures"]:
                    self.assertEqual(stage["profile"], "static-apk" if item.family == "apk" else "pie")
                    self.assertEqual(stage["go_version"], "1.26.12")
                if item.package_name == "syswarden-base":
                    catalog = options["patch_captures"][2] / "signatures.json"
                    catalog.write_bytes(catalog.read_bytes().replace(b"true", b"null"))
                    with self.assertRaisesRegex(ValueError, "patch capture differs"):
                        self.compare(**options)

    def test_capture_reader_rejects_links_extra_files_and_shared_directories(self):
        options = self.captures_fixture()
        before, _, restored = options["patch_captures"]
        target = restored / "signatures.json"
        with patch.object(origin, "_candidate") as review:
            restored.chmod(0o750)
            with self.assertRaises(ValueError):
                self.compare(**options)
            restored.chmod(0o700)
            target.unlink()
            for link in (target.symlink_to, target.hardlink_to):
                link(before / "signatures.json")
                with self.assertRaises(ValueError):
                    self.compare(**options)
                target.unlink()
            shutil.copyfile(before / "signatures.json", target)
            (restored / "extra").write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                self.compare(**options)
            review.assert_not_called()

    def documented_args(self, earlier=None, recovery=None, captures=None):
        guide = builds.fixtures.REPO / "docs/v5/PACKAGE_ARCHIVE_RESTORE.md"
        heading = "## Check a staged maintenance patch against paired builds\n"
        if earlier is not None:
            heading = "## Compare archived builds for every retained version\n"
        if recovery is not None:
            heading = "## Compare a separate recovery copy before a maintenance patch\n"
        if captures is not None:
            heading = "## Check the files captured during a patch and return\n"
        block = guide.read_text(encoding="utf-8").split(heading, 1)[1]
        command = block.split("```bash\n", 1)[1].split("\n```", 1)[0].replace("\\\n", " ")
        words = shlex.split(command)
        self.assertEqual(words[:6], ["umask", "077", "python3", "-B",
                                     "scripts/ci/v5_origin_review.py", "audit-restore"])
        self.assertEqual(words[-3:], ["||", "exit", "1"])
        values = dict(CANDIDATE_REPO=self.repository, SOURCE_COMMIT=self.commit, RELEASE_TAG=self.release,
                      PRIVATE_SNAPSHOT=self.directory, REVIEW_SUPPORT=self.support,
                      BINDING_SHA256=self.options["binding_sha256"], RESTORED_MIRROR=self.origin,
                      CHANNEL_SHA256=self.state["channel_sha256"], FIRST_CHECKPOINT=self.earliest,
                      FIRST_SHA256=self.state["earlier"][0][1], CHECKPOINT=self.last,
                      PREVIOUS_SHA256=self.state["previous_sha256"], PRIOR_SNAPSHOT=self.snapshot_before,
                      PRIOR_SUPPORT=self.support_before, PRIOR_BINDING_SHA256=self.prior_pin,
                      INSTALLED_SHA256=self.options["installed_sha256"], STAGED_COPY=self.transfer,
                      BUILD_BASE=self.base)
        if earlier is not None:
            values["PRIOR_BASE"] = earlier[1]
        if recovery is not None:
            values["RECOVERY_COPY"], values["PAIR_SHA256"] = recovery
        if captures is not None:
            values["BASELINE_CAPTURE"], values["PATCH_CAPTURE"], values["RESTORED_CAPTURE"] = captures
        for profile in ("pie", "apk"):
            for index, suffix in enumerate(("EXPORT", "SHA256", "REBUILD", "REBUILD_SHA256")):
                name = profile.upper() + "_" + suffix
                values[name] = self.builds[profile + "_builds"][index]
                if earlier is not None:
                    values["PRIOR_" + name] = earlier[(2 if profile == "pie" else 6) + index]
        return [str(values[word[2:-3]]) if word.startswith("${") and word.endswith(":?}") else word
                for word in words[4:-3]]

    def run_documented(self, args, private, code):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if code == 2:
                with self.assertRaises(SystemExit) as invalid:
                    origin.main()
                self.assertEqual(invalid.exception.code, 2)
            else:
                self.assertEqual(origin.main(), code)
        for value in private:
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        if code not in (0, 3):
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())
            return None
        self.assertEqual(err.getvalue(), "")
        return json.loads(out.getvalue())

    def test_documented_patch_command_redacts_private_build_inputs(self):
        args = self.documented_args()
        private = (str(self.root), *self.builds["pie_builds"], *self.builds["apk_builds"])
        for extra, code in (([], 0), (["--build-base", self.base], 2),
                            (["--apk-builds", *self.builds["apk_builds"]], 2),
                            (["--pie-builds", *self.builds["pie_builds"]], 2),
                            (["--staged", str(self.transfer)], 2), ([], 1)):
            if code == 1:
                (self.transfer / self.selected).write_bytes(b"partial")
            with self.subTest(extra=extra[:1], code=code):
                result = self.run_documented(args + extra, private, code)
                if not code:
                    self.assertEqual(result["schema"], "syswarden-origin-patch-restore-preview/v1")
                    self.assertEqual(len(result["staged_objects"]), 5)
                    self.assertEqual(result["first_patch_sequence"], 3)

    def test_documented_history_builds_command_redacts_both_versions(self):
        _, row = self.earlier_exports()
        args = self.documented_args(row)
        private = (str(self.root), *row[2:], *self.builds["pie_builds"], *self.builds["apk_builds"])
        for extra, code in (([], 0), (["--retained-builds", *row], 1),
                            (["--retained-builds", *row[:-1]], 2), ([], 1)):
            if code == 1 and not extra:
                (Path(row[8]) / "builds.json").write_bytes(b"partial")
            with self.subTest(extra=len(extra), code=code):
                report = self.run_documented(args + extra, private, code)
                if not code:
                    self.assertEqual(report["schema"], "syswarden-origin-history-rebuild-preview/v1")
                    self.assertEqual(report["installed_archive"]["filename"], self.installed)
                    self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + self.selected)

    def size_fixture(self):
        _, _, options = self.recovery_fixture()
        row, = options["retained_builds"]
        args = self.documented_args(row, options["recovery_copy"])
        directory = self.origin.parent / "budget"
        directory.mkdir(mode=0o700)
        items = origin.delivery.identity.identity_coordinates(self.release)
        limits = {item.filename: dict(max_bytes=(self.version / item.filename).stat().st_size,
                                      max_growth_bps=10000) for item in items}
        plan = dict(schema="syswarden-archive-size-plan/v1", baseline=self.prior.commit,
                    patch=self.release, approved_unix_ms=builds.EPOCH * 1000 - 1, go_version="1.26.12",
                    limits=limits)

        def option(data):
            path = directory / "sizes.json"
            pin = write(path, encode(data))
            path.chmod(0o600)
            return ["--archive-size-plan", str(directory), pin]

        return args, row, plan, items, option

    def binary_size_fixture(self):
        args, _, plan, _, option = self.size_fixture()
        binaries = {}
        growth = {}
        for profile, family in (("pie", "rpm"), ("static-apk", "apk")):
            binaries[profile] = {}
            growth[profile] = {}
            for name in builds.NAMES:
                before = len(RetainedBuildFixture.executable_bytes(name, family))
                after = len(self.executable_bytes(name, family))
                binaries[profile][name] = dict(max_bytes=after, max_growth_bps=10000)
                growth[profile][name] = after - before
        plan.update(schema="syswarden-archive-size-plan/v2", binary_limits=binaries)
        return args, plan, option, growth

    def test_paired_build_growth_checks_both_profiles_before_patch_selection(self):
        args, plan, option, growth = self.binary_size_fixture()
        binaries = plan["binary_limits"]
        selected = option(plan)
        private = tuple(selected[1:])
        report = self.run_documented(args + selected, private, 0)
        self.assertEqual(report["archive_sizes_compared"], 6)
        self.assertEqual(report["binary_growth_bytes"], growth)
        self.assertFalse(report["rebuilds"]["toolchain_accepted"])
        for change in (dict(schema="syswarden-archive-size-plan/v1"), dict(binary_limits=None),
                       dict(binary_limits={"pie": binaries["pie"]})):
            self.run_documented(args + option(plan | change), private, 1)
        for profile, changes in (("static-apk", dict(max_bytes=1)), ("pie", dict(max_growth_bps=0)),
                                 ("pie", dict(max_bytes=True))):
            with patch.dict(binaries[profile]["syswarden-cli"], changes):
                self.run_documented(args + option(plan), private, 1)

    def test_go_trial_compares_every_raw_benchmark_sample_with_prior_growth_limits(self):
        args, plan, option, growth = self.binary_size_fixture()
        budget = dict(trial="1.27.1", package="fixture/core", name="BenchmarkRecord-2", samples=3,
                      max_growth_bps={"ns/op": 100, "B/op": 0, "allocs/op": 0})
        plan.update(schema="syswarden-archive-size-plan/v3", benchmark=budget)
        directory = self.origin.parent / "benchmarks"
        directory.mkdir(mode=0o700)

        def transcript(version, timings):
            header = (f"{self.commit}\ngo version go{version} linux/amd64\ngoos: linux\ngoarch: amd64\n"
                      "pkg: fixture/core\ncpu: Synthetic processor\n")
            rows = "".join(f"BenchmarkRecord-2 \t 12345 \t {elapsed} ns/op\t 128 B/op\t 0 allocs/op\n"
                           for elapsed in timings)
            return (header + rows + "PASS\nok  \tfixture/core\t1.200s\n").encode()

        control = transcript(plan["go_version"], ("11.0", "9.0", "10.0"))
        trial = transcript(budget["trial"], ("9.9", "10.1", "10.0"))

        def exports(raw):
            pins = []
            for name, data in (("control", control), ("trial", raw)):
                path = directory / (name + ".bench")
                pins.append(write(path, data))
                path.chmod(0o600)
            return ["--go-benchmarks", str(directory), *pins]

        selected, records = option(plan), exports(trial)
        private = (*selected[1:], *records[1:], "fixture/core", "Synthetic processor", "BenchmarkRecord")
        report = self.run_documented(args + selected + records, private, 0)
        self.assertEqual(report["benchmark_samples_compared"], 6)
        self.assertEqual(report["benchmark_metrics_compared"], 3)
        self.assertEqual(report["binary_growth_bytes"], growth)
        self.assertFalse(report["rebuilds"]["toolchain_accepted"])
        self.run_documented(args + selected + records * 2, private, 2)
        self.run_documented(args + selected, private, 1)
        self.run_documented(args + records, private, 1)
        self.run_documented(args + selected + records[:-1] + ["f" * 64], private, 1)
        for before, after in (
                (b"10.1", b"10.100000001"), (b"128 B/op", b"129 B/op"), (b"0 allocs", b"1 allocs"),
                (b"12345", b"0"), (b"10.1", b"NaN"), (b"PASS", b"FAIL"),
                (b"1.27.1", b"1.27.2"), (b"fixture/core", b"another"), (b"Record-2", b"Other-2"),
                (b"Synthetic", b"Another"), (self.commit.encode(), self.prior.commit.encode())):
            with self.subTest(field=before):
                self.run_documented(args + selected + exports(trial.replace(before, after, 1)), private, 1)
        self.run_documented(args + selected + exports(trial[:-1]), private, 1)
        records = exports(trial)
        for change in (dict(samples=True), dict(samples=2), dict(samples=5), dict(max_growth_bps={"ns/op": 0})):
            self.run_documented(args + option(plan | dict(benchmark=budget | change)) + records, private, 1)

    def test_go_trial_checks_absolute_and_relative_operation_throughput_without_rounding(self):
        args, plan, option, _ = self.binary_size_fixture()
        budget = dict(trial="1.27.1", package="fixture/core", name="BenchmarkRecord", samples=3,
                      max_growth_bps={"ns/op": 2000, "B/op": 0, "allocs/op": 0})
        plan.update(schema="syswarden-archive-size-plan/v3", benchmark=budget)
        directory = self.origin.parent / "benchmarks"
        directory.mkdir(mode=0o700)

        def capture(role, version, timings):
            header = (f"{self.commit}\ngo version go{version} linux/amd64\ngoos: linux\ngoarch: amd64\n"
                      "pkg: fixture/core\ncpu: Synthetic processor\n")
            rows = "".join(f"BenchmarkRecord 12345 {t} ns/op 128 B/op 0 allocs/op\n" for t in timings)
            path = directory / (role + ".bench")
            pin = write(path, (header + rows + "PASS\nok  fixture/core 1.200s\n").encode())
            path.chmod(0o600)
            return pin

        control = capture("control", plan["go_version"], (8, 11, 9))
        trial = capture("trial", budget["trial"], (9, 10, 8))
        selected = args + option(plan)
        records = ["--go-benchmarks", str(directory), control, trial]
        limits = ["--go-throughput", "100000000", "1000"]
        private = tuple(records[1:]) + ("Synthetic processor", "fixture/core")
        report = self.run_documented(selected + records + limits, private, 0)
        self.assertEqual(report["benchmark_throughput_samples_compared"], 3)
        self.assertFalse(report["rebuilds"]["toolchain_accepted"] or report["release_acceptance"])
        self.run_documented(selected + records + limits * 2, private, 2)
        self.run_documented(args + limits, private, 1)
        for floor, loss in ((100000001, 1000), (1, 999), (0, 0), (1, -1), (1, 10000)):
            self.run_documented(selected + records + ["--go-throughput", str(floor), str(loss)], private, 1)
        records[-1] = capture("trial", budget["trial"], (9, "10.000000001", 8))
        self.run_documented(selected + records + ["--go-throughput", "1", "1000"], private, 1)
        self.run_documented(selected + records + ["--go-throughput", "100000000", "2000"], private, 1)
        self.assertNotIn("benchmark_throughput_samples_compared",
                         self.run_documented(selected + records, private, 0))

    def go_return_fixture(self):
        args, plan, option, _ = self.binary_size_fixture()
        drift = {"ns/op": 1000, "B/op": 0, "allocs/op": 0}
        budget = dict(trial="1.27.1", package="fixture/core", name="BenchmarkRecord", samples=3,
                      max_growth_bps=drift.copy(), max_return_drift_bps=drift)
        plan.update(schema="syswarden-archive-size-plan/v4", benchmark=budget)
        directory = self.origin.parent / "benchmarks"
        directory.mkdir(mode=0o700)

        def capture(role, version, timings, *, cpu="Synthetic processor", allocations=0):
            header = (f"{self.commit}\ngo version go{version} linux/amd64\ngoos: linux\ngoarch: amd64\n"
                      f"pkg: fixture/core\ncpu: {cpu}\n")
            rows = "".join(f"BenchmarkRecord 12345 {t} ns/op 128 B/op {allocations} allocs/op\n" for t in timings)
            path = directory / (role + ".bench")
            pin = write(path, (header + rows + "PASS\nok  fixture/core 1.200s\n").encode())
            path.chmod(0o600)
            return pin

        control = capture("control", plan["go_version"], (8, 11, 10))
        trial = capture("trial", budget["trial"], (9, 10, 8))
        records = ["--go-benchmarks", str(directory), control, trial]

        def restored(timings=(9, 10, 11), version=plan["go_version"], **options):
            return ["--go-return-sha256", capture("restored", version, timings, **options)]

        return args, plan, option, records, restored

    def test_go_trial_compares_both_original_compiler_archives_with_the_prior_plan(self):
        args, plan, option, records, restored = self.go_return_fixture()
        directory = self.origin.parent / "compilers"
        directory.mkdir(mode=0o700)
        toolchains = {}
        for version in (plan["go_version"], plan["benchmark"]["trial"]):
            name = f"go{version}.linux-amd64.tar.gz"
            data = b"synthetic archive " + version.encode()
            toolchains[name] = dict(url="https://go.dev/dl/" + name, size=len(data),
                                    sha256=write(directory / name, data))
        control, trial = toolchains.values()
        inputs = args + records + restored()
        flag = ["--go-toolchains", str(directory)]
        private = (str(directory), control["sha256"], trial["sha256"], "Synthetic processor")
        self.run_documented(inputs + option(plan) + flag, private, 1)
        plan.update(schema="syswarden-archive-size-plan/v5", toolchains=toolchains)
        selected = inputs + option(plan)
        report = self.run_documented(selected + flag, private, 0)
        self.assertEqual(report["compiler_archives_compared"], 2)
        self.assertEqual(report["benchmark_return_samples_compared"], 3)
        self.assertFalse(report["compiler_selection_verified"] or report["compiler_rollback_verified"]
                         or report["rebuilds"]["toolchain_accepted"])
        self.run_documented(selected, private, 1)
        self.run_documented(selected + flag * 2, private, 2)
        self.run_documented(args + records + option(plan) + flag, private, 1)
        for changed in (dict(size=True), dict(size=trial["size"] + 1), dict(url=control["url"]),
                        dict(sha256=control["sha256"]), dict(sha256="7" * 64)):
            with patch.dict(trial, changed):
                self.run_documented(inputs + option(plan) + flag, private, 1)
        for name in toolchains:
            path = directory / name
            data = path.read_bytes()
            path.write_bytes(data[:-1] + b"X")
            self.run_documented(inputs + option(plan) + flag, private, 1)
            path.write_bytes(data)
        write(directory / "unapproved", b"extra")
        self.run_documented(inputs + option(plan) + flag, private, 1)

    def test_go_trial_return_bounds_each_sample_on_both_sides_of_the_control_median(self):
        args, plan, option, records, restored = self.go_return_fixture()
        budget = plan["benchmark"]
        drift = budget["max_return_drift_bps"]
        selected = args + option(plan) + records
        extra = restored()
        private = (*records[1:], extra[-1], "Synthetic processor", "fixture/core")
        report = self.run_documented(selected + extra + ["--go-throughput", "100000000", "0"], private, 0)
        self.assertEqual(report["benchmark_return_samples_compared"], 3)
        self.assertEqual(report["benchmark_samples_compared"], 6)
        self.assertFalse(report["compiler_rollback_verified"] or report["rebuilds"]["toolchain_accepted"])
        self.run_documented(selected + extra * 2, private, 2)
        self.run_documented(selected, private, 1)
        self.run_documented(args + extra, private, 1)
        for change in (dict(timings=("8.999999999", 10, 11)), dict(timings=(9, 10, "11.000000001")),
                       dict(timings=(8, 11, 10)), dict(version=budget["trial"]), dict(cpu="Other processor"),
                       dict(allocations=1), dict(timings=(9, 11))):
            self.run_documented(selected + restored(**change), private, 1)
        extra = restored()
        for value in (True, -1, 10000):
            with patch.dict(drift, {"ns/op": value}):
                self.run_documented(args + option(plan) + records + extra, private, 1)
        legacy = plan | {"schema": "syswarden-archive-size-plan/v3"}
        self.run_documented(args + option(legacy) + records + extra, private, 1)

    def test_go_trial_binds_notice_delivery_counts_and_timings_to_each_burst_size(self):
        args, plan, option, _ = self.binary_size_fixture()
        limits = {"ns/op": 2000, "ns/delivery": 1000, "B/op": 0, "allocs/op": 0}
        package = "syswarden-core/engine"
        budget = dict(trial="1.27.1", package=package, name="BenchmarkNoticeBurst-2", samples=3,
                      max_growth_bps=limits, max_return_drift_bps=limits)
        plan.update(schema="syswarden-archive-size-plan/v4", benchmark=budget)
        directory = self.origin.parent / "benchmarks"
        directory.mkdir(mode=0o700)

        def capture(role, elapsed, *, change=None):
            version = budget["trial"] if role == "trial" else plan["go_version"]
            header = (f"{self.commit}\ngo version go{version} linux/amd64\ngoos: linux\ngoarch: amd64\n"
                      f"pkg: {package}\ncpu: Synthetic processor\n")
            rows = []
            for size, deliveries in ((32, "64.00"), (256, "512.0"), (2048, "4096")):
                total = size * 2 * elapsed
                # Whole nanoseconds per delivery are rounded separately.
                rows.append((f"BenchmarkNoticeBurst/{size}-2 \t 500 \t {total + 1} ns/op\t "
                             f"{deliveries} deliveries/op\t {elapsed} ns/delivery\t 16 B/op\t 1 allocs/op\n") * 3)
            raw = header + "".join(rows) + f"PASS\nok  \t{package}\t1.200s\n"
            if change:
                self.assertIn(change[0], raw)
                raw = raw.replace(*change, 1)
            path = directory / (role + ".bench")
            pin = write(path, raw.encode())
            path.chmod(0o600)
            return pin

        def inputs(**changes):
            pins = [capture(role, elapsed, change=changes.get(role))
                    for role, elapsed in (("control", 1000), ("trial", 1100), ("restored", 1001))]
            return ["--go-benchmarks", str(directory), *pins[:2], "--go-return-sha256", pins[2]]

        selected = args + option(plan)
        records = inputs()
        private = (str(directory), records[-1], "Synthetic processor", package, "BenchmarkNoticeBurst")
        report = self.run_documented(selected + records, private, 0)
        self.assertEqual((report["benchmark_cases_compared"], report["benchmark_metrics_compared"]), (3, 4))
        self.assertEqual((report["benchmark_samples_compared"], report["benchmark_return_samples_compared"]), (18, 9))
        self.assertFalse(report["compiler_rollback_verified"] or report["release_acceptance"])
        for change in (dict(control=("64.00 deliveries/op", "63.99 deliveries/op")),
                       dict(trial=("512.0 deliveries/op", "511.0 deliveries/op")),
                       dict(restored=("4096 deliveries/op", "2048 deliveries/op")),
                       dict(trial=("70401 ns/op", "70500 ns/op")),
                       dict(trial=("/256-2", "/32-2")),
                       dict(trial=("4505601 ns/op\t 4096 deliveries/op\t 1100 ns/delivery",
                                   "4509697 ns/op\t 4096 deliveries/op\t 1101 ns/delivery"))):
            self.run_documented(selected + inputs(**change), private, 1)

    def test_go_trial_checks_tui_tail_latency_for_each_grouping_and_terminal_size(self):
        args, plan, option, _ = self.binary_size_fixture()
        limits = {"ns/op": 0, "us/p95": 1000, "B/op": 0, "allocs/op": 0}
        package = "syswarden-tui/pkg/investigation"
        budget = dict(trial="1.27.1", package=package, name="BenchmarkTriageCoverageFilters-2",
                      samples=3, max_growth_bps=limits)
        plan.update(schema="syswarden-archive-size-plan/v3", benchmark=budget)
        directory = self.origin.parent / "benchmarks"
        directory.mkdir(mode=0o700)

        def transcript(version, trial):
            header = (f"{self.commit}\ngo version go{version} linux/amd64\ngoos: linux\ngoarch: amd64\n"
                      f"pkg: {package}\ncpu: Synthetic processor\n")
            rows = []
            base = budget["name"].removesuffix("-2")
            for shape in (("separate/", "grouped/") if "Triage" in base else ("",)):
                for size in ("80x24", "120x40", "180x60"):
                    fast = shape == "grouped/" and size == "80x24"
                    p95 = (11 if trial else 10) if fast else 100
                    label = f"{base}/{shape}{size}-2"
                    rows.append(f"{label} \t 500 \t 9999 ns/op\t {p95}.00 us/p95\t 16 B/op\t 1 allocs/op\n" * 3)
            return (header + "".join(rows) + f"PASS\nok  \t{package}\t1.200s\n").encode()

        def exports(source, trial):
            pins = []
            for name, raw in (("control", source), ("trial", trial)):
                path = directory / (name + ".bench")
                pins.append(write(path, raw))
                path.chmod(0o600)
            return ["--go-benchmarks", str(directory), *pins]

        before, after = transcript(plan["go_version"], False), transcript(budget["trial"], True)
        selected, records = option(plan), exports(before, after)
        private = (*selected[1:], *records[1:], package, "Synthetic processor", "BenchmarkTriage")
        report = self.run_documented(args + selected + records, private, 0)
        self.assertEqual(report["benchmark_cases_compared"], 6)
        self.assertEqual(report["benchmark_samples_compared"], 36)
        self.assertEqual(report["benchmark_metrics_compared"], 4)
        self.assertFalse(report["rebuilds"]["toolchain_accepted"])
        for old, new in ((b"11.00", b"11.00001"), (b"11.00", b"0"), (b"us/p95", b"ms/p95"),
                         (b"80x24", b"120x40"), (b"grouped", b"separate"), (b"180x60-2", b"180x60")):
            with self.subTest(field=old):
                self.run_documented(args + selected + exports(before, after.replace(old, new, 1)), private, 1)
        budget["name"] = "BenchmarkIntegrityNavigation-2"
        both = exports(transcript(plan["go_version"], False), transcript(budget["trial"], True))
        report = self.run_documented(args + option(plan) + both, private, 0)
        self.assertEqual(report["benchmark_cases_compared"], 3)
        self.assertEqual(report["benchmark_samples_compared"], 18)
        del limits["us/p95"]
        self.run_documented(args + option(plan) + both, private, 1)

    def test_archive_size_plan_covers_all_paired_package_variants_before_selection(self):
        args, row, plan, items, option = self.size_fixture()
        limits = plan["limits"]
        selected = option(plan)
        private = tuple(selected[1:])
        report = self.run_documented(args + selected, private, 0)
        self.assertEqual(report["archive_sizes_compared"], 6)
        self.assertFalse(report["rebuilds"]["toolchain_accepted"])
        self.run_documented(self.documented_args(row) + selected, private, 1)
        for change in (dict(approved_unix_ms=builds.EPOCH * 1000), dict(go_version="1.27.1"),
                       dict(baseline=self.commit), dict(limits={self.selected: limits[self.selected]})):
            self.run_documented(args + option(plan | change), private, 1)
        unselected, = (item.filename for item in items if item.family == "apk" and item.package_name == "syswarden")
        for change in (dict(max_bytes=limits[unselected]["max_bytes"] - 1), dict(max_growth_bps=True)):
            with patch.dict(limits[unselected], change):
                self.run_documented(args + option(plan), private, 1)

        # A one-byte increase over 300 bytes exceeds 33 basis points.
        prior = origin.delivery.identity.identity_coordinates(self.previous)
        before = dict(release=self.previous, commit=self.prior.commit,
                      objects=[dict(filename=item.filename, size=300) for item in prior])
        after = dict(release=self.release, rebuilds=dict(source_date_epoch=builds.EPOCH,
                                                       source=dict(go_version="1.26.12")),
                     objects=[dict(filename=item.filename, size=301) for item in items])
        for limit in limits.values():
            limit.update(max_bytes=301, max_growth_bps=34)
        self.assertEqual(origin._archive_sizes(plan.copy(), before, after), {"archive_sizes_compared": 6})
        limits[unselected]["max_growth_bps"] = 33
        with self.assertRaisesRegex(ValueError, "declared limits"):
            origin._archive_sizes(plan.copy(), before, after)

    def test_documented_recovery_comparison_stops_without_disclosing_private_pins(self):
        root, _, options = self.recovery_fixture()
        row, = options["retained_builds"]
        recovery = options["recovery_copy"]
        args = self.documented_args(row, recovery)
        private = (str(self.root), *recovery, *row[2:], *self.builds["pie_builds"], *self.builds["apk_builds"])
        report = self.run_documented(args, private, 0)
        self.assertEqual(report["schema"], "syswarden-origin-recovery-preview/v1")
        self.assertEqual(len(report["recovery_objects"]), 5)
        self.run_documented(args + ["--recovery-copy", *recovery], private, 2)
        (root / "assets" / self.installed).unlink()
        self.run_documented(args, private, 1)

    def test_documented_capture_command_stops_on_missing_inputs_without_private_output(self):
        options = self.captures_fixture()
        row, = options["retained_builds"]
        recovery, captures = options["recovery_copy"], options["patch_captures"]
        args = self.documented_args(row, recovery, captures)
        private = (str(self.root), *recovery, *row[2:], *self.builds["pie_builds"], *self.builds["apk_builds"])
        report = self.run_documented(args, private, 0)
        self.assertEqual(report["schema"], "syswarden-origin-patch-captures-preview/v1")
        self.assertEqual([r["stage"] for r in report["patch_captures"]], ["baseline", "patch", "restored"])
        self.run_documented(args + ["--patch-captures", *map(str, captures)], private, 2)
        self.run_documented(args[:-1], private, 2)
        (captures[2] / "signatures.json").unlink()
        self.run_documented(args, private, 1)


if __name__ == "__main__":
    unittest.main()
