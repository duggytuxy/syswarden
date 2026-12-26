"""Reconcile private build pairs with six synthetic archives without executing a package."""

import contextlib
from dataclasses import replace
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import shlex
import stat
import sys
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_archive_review_test as archive
    from . import v5_build_review_test as builds
    from . import v5_delivery_review_test as fixtures
    from . import v5_migration_review as migration
    from .v5_origin_review_test import OriginFixture, origin
else:
    import v5_archive_review_test as archive
    import v5_build_review_test as builds
    import v5_delivery_review_test as fixtures
    import v5_migration_review as migration
    from v5_origin_review_test import OriginFixture, origin


EPOCH = archive.fixtures.SOURCE_DATE_EPOCH
NAMES = builds.fixtures.NAMES


def _source(root):
    source = builds.BuildReviewTests()
    source.repo = root
    source.pins(b"1.26.12")


class OriginBuildFixture(archive.ArchiveFixture, OriginFixture):
    @staticmethod
    def make_source(*args):
        return fixtures.source(*args, prepare=_source, commit_time=f"@{EPOCH} +0000")

    @staticmethod
    def executable_bytes(binary, family):
        profile = "apk" if family == "apk" else "pie"
        return builds.fixtures.elf(profile + "/" + binary, static_apk=profile == "apk")

    @classmethod
    def entries(cls, coordinate):
        return archive._entries(coordinate.family)[:1] + [
            ("opt/syswarden/bin/" + name, stat.S_IFREG | 0o755, cls.package_binary(name, coordinate))
            for name in NAMES]

    @classmethod
    def bundle(cls):
        return fixtures.synthetic_bundle(
            cls.release, cls.commit, prepare=lambda case: archive._containers(case, coordinate_entries=cls.entries),
        )

    @classmethod
    def controls(cls, tree, coordinate):
        if coordinate.family != "apk":
            return super().controls(tree, coordinate)
        controls = archive.tar.apk_controls(cls.entries(coordinate), coordinate.package_name, coordinate.version)
        (tree / "control").mkdir(mode=0o700)
        for path, mode, content in controls:
            target = tree / "control" / path
            fixtures.write(target, content)
            target.chmod(stat.S_IMODE(mode))

    def export(self, profile, repeat, suffix=b""):
        root = self.directory.parent / (profile + str(repeat))
        root.mkdir(mode=0o700, exist_ok=True)
        stage = root / "candidate"
        stage.mkdir(mode=0o700, exist_ok=True)
        pins = {}
        for name in NAMES:
            binary = stage / "opt/syswarden/bin" / name
            data = self.executable_bytes(name, profile) + (suffix if name == NAMES[-1] else b"")
            pins[name] = fixtures.write(binary, data)
            binary.chmod(0o755)
        row = dict(commit=self.commit, go_version="go1.26.12", source_date_epoch=EPOCH,
                   built_unix_ms=EPOCH * 1000 + repeat, executables=pins)
        plan = dict(schema="syswarden.build-plan.v1", base=self.base, stages=dict(candidate=row))
        pin = fixtures.write(root / "builds.json", fixtures.encode(plan))
        (root / "builds.json").chmod(0o600)
        return str(root), pin

    def pair(self, profile, suffix=b""):
        return self.export(profile, 1, suffix) + self.export(profile, 2, suffix)

    def setUp(self):
        super().setUp()
        self.base = self.track["transition_parent"]
        self.builds = dict(build_base=self.base, pie_builds=self.pair("pie"), apk_builds=self.pair("apk"))
        self.reads = []
        self.output = migration.build._output
        reader = patch.object(migration.build, "_output", side_effect=self.inspect)
        reader.start()
        self.addCleanup(reader.stop)

    def inspect(self, command, environment):
        if command[0] == "git":
            return self.output(command, environment)
        self.assertEqual(command[:-1], ["go", "version", "-m", "-json"])
        profile, binary = Path(command[-1]).read_bytes()[120:].decode().split("/")
        name = binary.split(":")[0]
        self.reads.append((profile, name))
        stamp = datetime.fromtimestamp(EPOCH, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        settings = {**builds.fixtures.SETTINGS, "-buildmode": "exe" if profile == "apk" else "pie",
                    "vcs.revision": self.commit, "vcs.time": stamp}
        return fixtures.encode({"Path": name, "Main": {"Path": name}, "GoVersion": "go1.26.12",
                                "Settings": [{"Key": key, "Value": value} for key, value in settings.items()]})

    def migration_pins(self, family, observed):
        preview = self.rehearse(family=family, installation="syswarden", installed_release=self.previous,
                                 compare_archives=True)
        campaign = dict(go_version="go1.26.12", inventory_sha256=preview["inventory_sha256"])
        coordinates = origin.delivery.identity.identity_coordinates(self.release)
        full, = (c.filename for c in coordinates if c.family == family and c.package_name == "syswarden")
        return migration._bindings(observed, self.directory, self.support,
                                   self.options["binding_sha256"], campaign, preview, target=full)


class SingleChangedPackageTests(OriginBuildFixture, unittest.TestCase):
    @classmethod
    def package_binary(cls, binary, coordinate):
        data = super().package_binary(binary, coordinate)
        if (coordinate.family, coordinate.package_name, binary) == ("rpm", "syswarden-base", NAMES[0]):
            return data + b":other"
        return data

    def test_independently_reviewed_unselected_base_rpm_blocks_debian_selection(self):
        # All six archives match their own exports and the signed updater manifest.
        preview = self.rehearse(compare_archives=True)
        self.assertTrue(preview["selected_url"].endswith("syswarden-base_5.00.0_amd64.deb"))
        with self.assertRaisesRegex(ValueError, "archive differs from paired builds"):
            self.rehearse(**self.builds)
        self.assertEqual(len(self.reads), 12)
        with self.assertRaisesRegex(ValueError, "identities disagree"):
            self.migration_pins("rpm", origin.delivery.identity._ObservedFiles())


class OriginBuildTests(OriginBuildFixture, unittest.TestCase):
    def test_rebuild_must_predate_discovery_even_after_renewal(self):
        checkpoint = self.origin.parent / "checkpoint"
        checkpoint.mkdir(mode=0o700)
        previous = self.issue(self.first, checkpoint)
        renewal = replace(self.first, sequence=2, issued_at=self.first.issued_at + 10)
        pin = self.issue(renewal, self.latest)
        plan = Path(self.builds["apk_builds"][2]) / "builds.json"
        data = json.loads(plan.read_bytes())
        boundary = self.first.issued_at * 1000
        for offset in (-1, 0, 1):
            data["stages"]["candidate"]["built_unix_ms"] = boundary + offset
            digest = fixtures.write(plan, fixtures.encode(data))
            self.builds["apk_builds"] = (*self.builds["apk_builds"][:3], digest)
            with self.subTest(offset=offset):
                options = dict(first=False, previous=checkpoint, previous_sha256=previous,
                               channel_sha256=pin, **self.builds)
                if offset < 0:
                    self.assertEqual(self.rehearse(**options)["rebuilds"]["matching_pairs"], 6)
                else:
                    with self.assertRaisesRegex(ValueError, "inconsistent build history"):
                        self.rehearse(**options)
        self.issue(self.first, self.latest)
        with self.assertRaisesRegex(ValueError, "inconsistent build history"):
            self.rehearse(**self.builds)
        with self.assertRaisesRegex(ValueError, "explicit paired build selections"):
            self.rehearse(compare_archives=True, build_exports=tuple(self.builds.values()))

    def test_exact_parent_and_all_four_plan_pins_required(self):
        for key in self.builds:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.rehearse(**{k: v for k, v in self.builds.items() if k != key})
        for change in (dict(build_base=self.commit), dict(apk_builds=self.builds["pie_builds"]),
                       dict(pie_builds=(".", *self.builds["pie_builds"][1:]))):
            with self.subTest(key=next(iter(change))), self.assertRaises(ValueError):
                self.rehearse(**(self.builds | change))
        self.assertEqual(self.reads, [])

    def test_archive_review_rejects_consistently_rebuilt_wrong_bytes(self):
        for profile in ("apk", "pie"):
            self.builds[profile + "_builds"] = self.pair(profile, b":other")
            self.reads.clear()
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "archive differs"):
                self.rehearse(**self.builds)
            self.assertEqual(len(self.reads), 12)
            self.builds[profile + "_builds"] = self.pair(profile)

    def test_build_epochs_and_compilers_must_match_native_headers(self):
        headers = json.loads((self.directory / "headers.json").read_bytes())
        payloads = json.loads(self.plan.read_bytes())["payloads"]
        for field in ("go_version", "source_date_epoch"):
            record = json.loads(json.dumps(headers))
            if field == "go_version":
                record[field] = "1.27.1"
            else:
                record["native_signatures"][field] -= 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "archive"):
                builds.review.compare_origin(self.repository, record, payloads, self.base,
                                             self.builds["pie_builds"], self.builds["apk_builds"], rechecks=[])
        self.assertEqual(self.reads, [])

    def test_inventory_preserves_scope_across_fresh_and_full_upgrade(self):
        fresh = self.rehearse(**self.builds)
        upgrade = self.rehearse(**self.builds, family="rpm", installation="syswarden",
                                installed_release=self.previous)
        self.assertNotEqual(fresh["selected_url"], upgrade["selected_url"])
        self.assertTrue(upgrade["selected_url"].endswith("syswarden-5.00.0-1.x86_64.rpm"))
        self.assertEqual(fresh["inventory_sha256"], upgrade["inventory_sha256"])
        self.assertEqual(fresh["rebuilds"], upgrade["rebuilds"])
        self.assertEqual(upgrade["rebuilds"]["archive_executables_by_family"], {"deb": 6, "rpm": 6, "apk": 6})
        self.assertEqual(upgrade["track"], "intermediate-validation")
        for key in ("native_installation_acceptance", "release_acceptance", "publishing"):
            self.assertIs(upgrade[key], False)

    def test_replacement_during_mirror_check_invalidates_earlier_builds(self):
        verify = origin.files.verify_directory

        def substitute(*args):
            verify(*args)
            path = Path(self.builds["pie_builds"][0]) / "candidate/opt/syswarden/bin" / NAMES[0]
            other = path.with_suffix(".copy")
            other.write_bytes(path.read_bytes())
            other.chmod(0o755)
            other.replace(path)

        with patch.object(origin.files, "verify_directory", side_effect=substitute), \
                self.assertRaises(origin.delivery.identity.IdentityEvidenceError):
            self.rehearse(**self.builds)
        self.assertEqual(len(self.reads), 12)

    def test_migration_binds_both_package_identities_per_family(self):
        coordinates = origin.delivery.identity.identity_coordinates(self.release)
        original = json.loads(self.plan.read_bytes())
        for family in ("deb", "rpm"):
            full, = (c.filename for c in coordinates if c.family == family and c.package_name == "syswarden")
            base, = (c.filename for c in coordinates if c.family == family and c.package_name == "syswarden-base")
            observed = origin.delivery.identity._ObservedFiles()
            self.assertEqual(self.migration_pins(family, observed)[1], original["payloads"][full]["executables"])
            observed.recheck()
            for package in (full, base):
                for name in NAMES:
                    self.assertIn(self.directory / "payloads" / package / "opt/syswarden/bin" / name, observed.files)
            binary = self.directory / "payloads" / base / "opt/syswarden/bin" / NAMES[-1]
            copy = binary.with_suffix(".copy")
            copy.write_bytes(binary.read_bytes())
            copy.chmod(0o755)
            copy.replace(binary)
            with self.subTest(family=family), self.assertRaises(origin.delivery.identity.IdentityEvidenceError):
                observed.recheck()

    def documented_args(self):
        document = (fixtures.REPO / "docs/v5/PACKAGE_ORIGIN_REHEARSAL.md").read_text(encoding="utf-8")
        block = document.split("## Compare the mirror with two builds\n", 1)[1].split("```bash\n", 1)[1]
        words = shlex.split(block.split("\n```", 1)[0].replace("\\\n", " "))
        self.assertEqual(words[:3], ["python3", "-B", "scripts/ci/v5_origin_review.py"])
        values = dict(CANDIDATE_REPO=self.repository, SOURCE_COMMIT=self.commit, PRIVATE_SNAPSHOT=self.directory,
                      REVIEW_SUPPORT=self.support, BINDING_SHA256=self.options["binding_sha256"],
                      RELEASE_TAG=self.release, MIRROR=self.origin, CHANNEL_SHA256=self.channel_pin,
                      BUILD_BASE=self.base)
        for profile in ("pie", "apk"):
            for suffix, value in zip(("EXPORT", "SHA256", "REBUILD", "REBUILD_SHA256"),
                                     self.builds[profile + "_builds"], strict=True):
                values[profile.upper() + "_" + suffix] = value
        return [str(values[word[2:-3]]) if word.startswith("${") and word.endswith(":?}") else word
                for word in words[2:]]

    def test_documented_command_binds_six_archives_and_keeps_paths_private(self):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", self.documented_args()), contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(errors):
            self.assertEqual(origin.main(), 0)
        self.assertEqual(errors.getvalue(), "")
        self.assertNotIn(str(self.root), output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report["schema"], "syswarden-origin-rebuild-preview/v1")
        self.assertTrue(report["selected_url"].endswith("syswarden-base_5.00.0_amd64.deb"))
        self.assertTrue(report["updater_signature_verified"] and report["mirror_compared"])
        record = report["rebuilds"]
        self.assertEqual(record["source"]["base"], self.base)
        self.assertEqual(record["source"]["candidate"], self.commit)
        self.assertEqual(record["source_date_epoch"], EPOCH)
        self.assertEqual((record["archive_executables_compared"], record["matching_pairs"]), (18, 6))
        for profile, key in (("pie", "pie_builds"), ("static-apk", "apk_builds")):
            result = record["profiles"][profile]
            self.assertEqual((result["plan_sha256"], result["rebuild_plan_sha256"]), self.builds[key][1::2])
            self.assertEqual(set(result["binaries"]), set(NAMES))
        self.assertFalse(any(report[key] for key in ("native_signatures_rechecked", "provenance_verified",
                                                     "native_installation_acceptance", "release_acceptance",
                                                     "publishing")))
        self.assertFalse(record["toolchain_accepted"] or record["native_lifecycle_verified"])

    def test_malformed_command_withholds_private_selectors(self):
        args = self.documented_args()
        duplicate = "Rejected duplicate review option.\n"
        invalid = "Invalid offline package review arguments.\n"
        for extra, expected in (
                (["--build-base", self.base], duplicate),
                (["--pie-builds", *map(str, self.builds["pie_builds"])], duplicate),
                (["--apk-builds", *map(str, self.builds["apk_builds"])], duplicate),
                (["--private", str(self.support)], invalid),
                (["--apk-builds", str(self.support)], invalid),
        ):
            output, errors = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", args + extra), contextlib.redirect_stdout(output), \
                    contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as failure:
                origin.main()
            self.assertEqual(failure.exception.code, 2)
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(errors.getvalue(), expected)


if __name__ == "__main__":
    unittest.main()
