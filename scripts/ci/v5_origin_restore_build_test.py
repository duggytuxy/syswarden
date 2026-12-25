"""Reconcile a staged maintenance patch with its restored predecessor and paired builds.

The local Git objects and updater signatures are real. Native signature reports,
Go metadata, executables and installation records are synthetic.
"""

import contextlib
from dataclasses import replace
import io
import json
from pathlib import Path
import shlex
import shutil
import sys
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_origin_build_test as builds
    from .v5_origin_review_test import OriginAuditFixture, digest, encode, origin, write
else:
    import v5_origin_build_test as builds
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

    def documented_args(self, earlier=None):
        guide = builds.fixtures.REPO / "docs/v5/PACKAGE_ARCHIVE_RESTORE.md"
        heading = "## Check a staged maintenance patch against paired builds\n"
        if earlier is not None:
            heading = "## Compare archived builds for every retained version\n"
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
        if code:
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


if __name__ == "__main__":
    unittest.main()
