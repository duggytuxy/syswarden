"""Exercise candidate, mirror and backup comparisons with synthetic release inputs."""

from __future__ import annotations

import contextlib
from dataclasses import replace
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_origin_review as origin
    from .v5_delivery_review_test import DeliveryFixture, RELEASE, digest, encode, write
else:
    import v5_origin_review as origin
    from v5_delivery_review_test import DeliveryFixture, RELEASE, digest, encode, write


SBOM = origin.release_gate.SBOM_NAME


class OriginFixture(DeliveryFixture):
    def setUp(self):
        super().setUp()
        root = self.directory.parent
        self.support = root / "support"
        self.support.mkdir(mode=0o700)
        self.origin = root / "mirror"
        self.version = self.origin / self.release
        self.latest = self.origin / "latest"
        self.latest.mkdir(mode=0o700, parents=True)
        shutil.copytree(self.assets, self.version)
        self.version.chmod(0o700)
        parent = subprocess.check_output(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "rev-parse", self.commit + "^"],
            cwd=self.repository, text=True,
        ).strip()
        self.transition = dict(commit=self.commit, prefix=self.prefix, previous_version=self.previous)
        self.track = dict(schema="syswarden-release-track/v1", release=self.release,
                          candidate_commit=self.commit, previous_version=self.previous,
                          transition_commit=self.commit, transition_parent=parent, prefix=self.prefix,
                          followup_commits=0, track="intermediate-validation",
                          qualification_passed=False, publication_authorized=False)
        self.sbom = dict(spdxVersion="SPDX-2.3", SPDXID="SPDXRef-DOCUMENT",
                         creationInfo=dict(creators=["Tool: trivy-0.70.0"]),
                         packages=[dict(name=name, primaryPackagePurpose="APPLICATION")
                                   for name in sorted(origin.release_gate.EXPECTED_SBOM_APPLICATIONS)])
        write(self.version / SBOM, encode(self.sbom))
        self.options = dict(repository=self.repository, directory=self.directory, support=self.support,
                            binding_sha256=self.bind(), commit=self.commit, release=self.release,
                            family="deb", installation="fresh")
        # Construct the expected wire independently from the copied fixture files.
        entries = [dict(filename=p.name, size=p.stat().st_size, sha256=digest(p.read_bytes()),
                        url=f"https://syswarden.io/prod/linux/releases/{self.release}/" + p.name)
                   for p in sorted(self.version.iterdir())]
        inventory = digest(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())
        now = int(time.time())
        self.first = origin.channel.Channel(self.release, self.commit, inventory, 1, now - 60, now + 600)
        self.channel_pin = self.issue(self.first, self.latest)
        self.state = dict(first=True, channel_sha256=self.channel_pin, origin=self.origin)

    def bind(self, **changes):
        support = dict(schema=origin.SCHEMA, commit=self.commit, release=self.release,
                       plan_sha256=digest(self.plan.read_bytes()),
                       track_sha256=write(self.support / "track.json", encode(self.track)),
                       sbom_sha256=write(self.support / SBOM, encode(self.sbom)),
                       originating_transition=self.transition)
        return write(self.support / "binding.json", encode(support | changes))

    def issue(self, record, directory):
        return write(directory / "channel.json", origin.channel.canonical(record))

    def rehearse(self, **changes):
        return origin.rehearse(**(self.options | self.state | changes))


class OriginUpgradeTests(OriginFixture, unittest.TestCase):
    release = "v5.00.1"
    previous = RELEASE
    prefix = "Patch"

    def test_advance_one_patch_without_changing_identity(self):
        history = self.origin.parent / "checkpoint"
        history.mkdir(mode=0o700)
        prior = replace(self.first, release=self.previous, commit=self.track["transition_parent"],
                        inventory_sha256="b" * 64, issued_at=self.first.issued_at - 1200,
                        expires_at=self.first.issued_at - 1)
        self.state.update(first=False, previous=history, previous_sha256=self.issue(prior, history),
                          channel_sha256=self.issue(replace(self.first, sequence=2), self.latest))
        for coordinate in origin.delivery.identity.identity_coordinates(self.release):
            with self.subTest(family=coordinate.family, installation=coordinate.package_name):
                report = self.rehearse(family=coordinate.family, installation=coordinate.package_name,
                                       installed_release=self.previous)
                self.assertEqual(report["sequence"], 2)
                self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + coordinate.filename)
                self.assertEqual(report["inventory_sha256"], self.first.inventory_sha256)
                self.assertFalse(report["native_installation_acceptance"])


class OriginReviewTests(OriginFixture, unittest.TestCase):
    def test_exact_inventory_for_every_upgrade_and_install(self):
        for family in ("deb", "rpm", "apk"):
            for installation in ("fresh", "syswarden", "syswarden-base"):
                with self.subTest(family=family, installation=installation):
                    if installation == "syswarden-base":
                        # The first v5 release has no earlier standard v5 base version.
                        with self.assertRaises(ValueError):
                            self.rehearse(family=family, installation=installation, installed_release="v4.10.4")
                        continue
                    report = self.rehearse(family=family, installation=installation,
                                           installed_release=None if installation == "fresh" else "v4.10.4")
                    expected = "syswarden-base" if installation == "fresh" else installation
                    coordinate, = (c for c in origin.delivery.identity.identity_coordinates(RELEASE)
                                   if c.family == family and c.package_name == expected)
                    self.assertEqual(report["selected_url"], origin.BASE + RELEASE + "/" + coordinate.filename)
                    self.assertEqual(report["inventory_sha256"], self.first.inventory_sha256)
                    self.assertEqual(len(report["objects"]), 12)
                    self.assertEqual(report["catalog_copies_checked"], 6)
                    self.assertEqual(len(report["verification_urls"]), 5 if family == "deb" else 4)
                    self.assertTrue(report["updater_signature_verified"] and report["mirror_compared"])
                    self.assertFalse(any(report[k] for k in ("release_acceptance", "publishing",
                                                             "native_installation_acceptance",
                                                             "native_signatures_rechecked", "provenance_verified")))
                    self.assertNotIn("/latest/", json.dumps(report))
                    self.assertNotIn(str(self.directory.parent), json.dumps(report))

    def test_version_selection(self):
        for version in (None, "v5.00.0", "v5.00.1", "v5.00.10", "v4.10.04", "latest"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                self.rehearse(installation="syswarden", installed_release=version)
        with self.assertRaises(ValueError):
            self.rehearse(installed_release="v4.10.4")
        with self.assertRaises(ValueError):
            self.rehearse(installation="legacy", installed_release="v4.10.4")

    def test_incomplete_upload_and_restore(self):
        backup = self.origin.parent / "backup"
        shutil.copytree(self.version, backup)
        other = self.version / "syswarden_5.00.0_x86_64.apk"
        other.rename(self.origin / "interrupted")
        with self.assertRaises(ValueError):
            self.rehearse()
        other.write_bytes(b"partial")
        with self.assertRaises(ValueError):
            self.rehearse()
        other.unlink()
        shutil.copyfile(backup / other.name, other)
        self.assertTrue(self.rehearse()["mirror_compared"])
        (self.version / SBOM).write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.rehearse()
        self.version.rename(self.origin / "incomplete")
        shutil.copytree(backup, self.version)
        self.assertEqual(self.rehearse()["inventory_sha256"], self.first.inventory_sha256)

    def test_all_object_classes_and_unexpected_file(self):
        for name in (origin.delivery.SIGNATURE, origin.delivery.MANIFEST, origin.delivery.CHECKSUMS,
                     "syswarden_5.00.0_amd64.deb.asc", "syswarden-base-5.00.0-1.x86_64.rpm"):
            path = self.version / name
            original = path.read_bytes()
            path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.rehearse()
            path.write_bytes(original)
        (self.version / "unexpected").write_bytes(b"unreviewed")
        with self.assertRaises(ValueError):
            self.rehearse()

    def test_resolve_once_even_when_latest_changes(self):
        original = origin.files.verify_directory

        def move(path, expected):
            self.assertEqual(path, self.version)
            self.issue(replace(self.first, release="v5.00.1", sequence=2), self.latest)
            original(path, expected)

        with patch.object(origin.files, "read_discovery", wraps=origin.files.read_discovery) as read, \
                patch.object(origin.files, "verify_directory", side_effect=move):
            self.assertEqual(self.rehearse()["channel_sha256"], self.channel_pin)
            read.assert_called_once_with(self.latest, self.channel_pin)
        with self.assertRaises(ValueError):
            self.rehearse()

    def test_previous_pin_outage_and_expiry(self):
        history = self.origin.parent / "checkpoint"
        history.mkdir(mode=0o700)
        old = self.issue(self.first, history)
        next_record = replace(self.first, sequence=2, issued_at=self.first.issued_at + 1)
        self.state.update(first=False, previous=history, previous_sha256=old,
                          channel_sha256=self.issue(next_record, self.latest))
        self.assertEqual(self.rehearse()["sequence"], 2)
        alias = Path("/" + str(self.latest))
        self.assertNotEqual(alias, self.latest)
        self.assertTrue(alias.samefile(self.latest))
        with self.assertRaises(ValueError):
            self.rehearse(previous=alias, previous_sha256=self.state["channel_sha256"])
        for changes in (dict(first=True), dict(previous=None), dict(previous_sha256="b" * 64),
                        dict(previous=self.latest, previous_sha256=self.state["channel_sha256"])):
            with self.subTest(keys=changes.keys()), self.assertRaises(ValueError):
                self.rehearse(**changes)
        now = next_record.expires_at * 1_000_000_000
        for times in ([now - 1, now], [now - 1, now - 2]):
            with patch.object(origin.time, "time_ns", side_effect=times), self.assertRaises(ValueError):
                self.rehearse()
        self.latest.rename(self.origin / "unavailable")
        with self.assertRaises(ValueError):
            self.rehearse()

    def test_repinning_does_not_authorize_wrong_inventory(self):
        for field, value in (("commit", "a" * 40), ("release", "v5.01.0"),
                             ("inventory_sha256", "d" * 64), ("sequence", 2)):
            pin = self.issue(replace(self.first, **{field: value}), self.latest)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.rehearse(channel_sha256=pin)

    def test_source_history_and_approval_flags(self):
        original = self.track
        for field, value in (("publication_authorized", True), ("qualification_passed", 0),
                             ("followup_commits", True), ("followup_commits", 1),
                             ("track", "production"), ("candidate_commit", "a" * 40),
                             ("transition_parent", "b" * 40), ("transition_commit", "a" * 40)):
            self.track = original | {field: value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.rehearse(binding_sha256=self.bind())
        self.track = original | {"prefix": "Patch"}
        self.transition["prefix"] = "Patch"
        with self.assertRaises(ValueError):
            self.rehearse(binding_sha256=self.bind())

    def test_reject_unreviewed_or_incomplete_bill_of_materials(self):
        (self.support / SBOM).write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.rehearse()
        valid = encode(self.sbom)
        self.sbom["packages"].pop()
        with self.assertRaises(ValueError):
            self.rehearse(binding_sha256=self.bind())
        # Keep a complete, otherwise valid SPDX file and refresh both pins.
        raw = valid.replace(b'{"spdxVersion"', b'{"dup":1,"dup":2,"spdxVersion"')
        pin = self.bind(sbom_sha256=digest(raw))
        write(self.support / SBOM, raw)
        with self.assertRaises(ValueError):
            origin.inventory(**(self.options | {"binding_sha256": pin}))

    def test_commit_headers_and_intermediate_versions(self):
        def git(*args):
            return origin._git(self.repository, "-c", "user.name=Fixture",
                               "-c", "user.email=fixture@example.invalid", *args).decode().strip()

        previous = self.track["transition_parent"]
        tree = git("rev-parse", self.commit + "^{tree}")
        prior_tree = git("rev-parse", previous + "^{tree}")
        follow = git("commit-tree", tree, "-p", self.commit, "-m", "Review documents")
        track = self.track | {"candidate_commit": follow, "followup_commits": 1}
        scope = dict(commit=follow, release=RELEASE, originating_transition=self.transition)
        origin._lineage(self.repository, track, scope)
        for args in ((tree, "-p", self.commit, "-p", previous, "-m", "Merge"),
                     (tree, "-p", self.commit, "-m", "Patch: misleading"),
                     (prior_tree, "-p", self.commit, "-m", "Restore old version")):
            head = git("commit-tree", *args)
            with self.subTest(subject=args[-1]), self.assertRaises(ValueError):
                origin._lineage(self.repository, track | {"candidate_commit": head}, scope | {"commit": head})
        wrong = git("commit-tree", tree, "-p", previous, "-m", "Review only")
        with self.assertRaises(ValueError):
            origin._lineage(self.repository, self.track | {"candidate_commit": wrong, "transition_commit": wrong},
                            dict(commit=wrong, release=RELEASE, originating_transition=self.transition | {"commit": wrong}))

    def test_unlisted_source_module(self):
        # Use a private clone so the subsequent source tests retain the original commit.
        copy = self.origin.parent / "other-source"
        shutil.copytree(self.repository, copy)
        write(copy / "extra/go.mod", b"module extra\n")
        origin._git(copy, "add", "extra/go.mod")
        tree = origin._git(copy, "write-tree").decode().strip()
        head = origin._git(copy, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                           "commit-tree", tree, "-p", self.commit, "-m", "Extra module").decode().strip()
        with self.assertRaises(ValueError):
            origin._modules(copy, head)

    def test_catalog_must_match_source_even_after_tree_review(self):
        name = "syswarden_5.00.0_x86_64.apk"
        tree = self.directory / "payloads" / name
        (tree / "opt/syswarden/signatures.json").write_bytes(b"{}")
        plan = json.loads(self.plan.read_bytes())
        expected = plan["payloads"][name]
        observed = origin.delivery.v5_package_payload.review_payload(tree, expected["executables"])
        expected["tree_sha256"] = observed["tree_sha256"]
        write(self.plan, encode(plan))
        with self.assertRaises(ValueError):
            self.rehearse(binding_sha256=self.bind())

    def test_cli_and_sanitized_failure(self):
        args = ["origin", "rehearse", "--first"]
        for key, value in (self.options | self.state).items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(origin.main(), 0)
        self.assertTrue(json.loads(out.getvalue())["mirror_compared"])
        self.assertEqual(err.getvalue(), "")
        (self.version / "private-name").write_bytes(b"private-data")
        out = io.StringIO()
        with patch.object(sys, "argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(origin.main(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "Offline package review failed. No release selected.\n")


if __name__ == "__main__":
    unittest.main()
