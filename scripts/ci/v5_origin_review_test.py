"""Exercise candidate, mirror and backup comparisons with synthetic release inputs."""

from __future__ import annotations

import contextlib
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_origin_review as origin
    from .v5_archive_review_test import ArchiveFixture
    from .v5_delivery_review_test import DeliveryFixture, RELEASE, digest, encode, write
else:
    import v5_origin_review as origin
    from v5_archive_review_test import ArchiveFixture
    from v5_delivery_review_test import DeliveryFixture, RELEASE, digest, encode, write


SBOM = origin.release_gate.SBOM_NAME


def copied_inventory(directory):
    # Construct the expected wire independently from the copied fixture files.
    entries = [dict(filename=p.name, size=p.stat().st_size, sha256=digest(p.read_bytes()),
                    url=f"https://syswarden.io/prod/linux/releases/{directory.name}/" + p.name)
               for p in sorted(directory.iterdir())]
    return digest(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())


def patch_source(root, commit, prior, version, *, epoch=None):
    write(root / origin.UPDATER, f'var Version = "{version}"\n'.encode())
    readme = root / "README.md"
    write(readme, readme.read_bytes().replace(prior.encode(), version.encode()))
    origin._git(root, "add", "README.md", origin.UPDATER)
    tree = origin._git(root, "write-tree").decode().strip()
    args = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit-tree", tree, "-p", commit, "-m", f"Patch: {version}")
    if epoch is None:
        return origin._git(root, *args).decode().strip()
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=root, text=True,
        env=dict(PATH="/usr/bin:/bin", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                 GIT_AUTHOR_DATE=f"@{epoch} +0000", GIT_COMMITTER_DATE=f"@{epoch} +0000"),
    ).strip()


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
        inventory = copied_inventory(self.version)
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

    def setUp(self):
        super().setUp()
        history = self.origin.parent / "checkpoint"
        history.mkdir(mode=0o700)
        prior = replace(self.first, release=self.previous, commit=self.track["transition_parent"],
                        inventory_sha256="b" * 64, issued_at=self.first.issued_at - 1200,
                        expires_at=self.first.issued_at - 1)
        self.state.update(first=False, previous=history, previous_sha256=self.issue(prior, history),
                          channel_sha256=self.issue(replace(self.first, sequence=2), self.latest))
        self.prior = prior

    def test_advance_one_patch_without_changing_identity(self):
        for coordinate in origin.delivery.identity.identity_coordinates(self.release):
            with self.subTest(family=coordinate.family, installation=coordinate.package_name):
                report = self.rehearse(family=coordinate.family, installation=coordinate.package_name,
                                       installed_release=self.previous)
                self.assertEqual(report["sequence"], 2)
                self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + coordinate.filename)
                self.assertEqual(report["inventory_sha256"], self.first.inventory_sha256)
                self.assertFalse(report["native_installation_acceptance"])

    def test_rehearsal_checks_previous_source_and_keeps_checkpoint_bound(self):
        previous = self.state["previous"]
        tree = origin._git(self.repository, "rev-parse", self.prior.commit + "^{tree}").decode().strip()
        sibling = origin._git(self.repository, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                              "commit-tree", tree, "-m", "Unrelated source").decode().strip()
        pin = self.issue(replace(self.prior, commit=sibling), previous)
        with self.assertRaisesRegex(ValueError, "first-parent"):
            self.rehearse(previous_sha256=pin)
        self.assertEqual(self.issue(self.prior, previous), self.state["previous_sha256"])
        verify = origin.files.verify_directory
        for path in (previous / "channel.json", self.plan, self.support / "binding.json"):
            def replace_copy(*args):
                verify(*args)
                replacement = path.with_suffix(".replacement")
                shutil.copy2(path, replacement)
                replacement.replace(path)

            with self.subTest(path=path.name), \
                    patch.object(origin.files, "verify_directory", side_effect=replace_copy) as check:
                with self.assertRaises((ValueError, RuntimeError)):
                    self.rehearse()
                check.assert_called_once()
        self.assertEqual(self.rehearse()["sequence"], 2)

    def test_inventory_requires_the_reviewed_upgrade_predecessor(self):
        # A patch cannot stand in for the missed generation transition.
        with patch.object(origin.delivery, "_review") as delivery:
            for version in ("v4.10.3", "v4.10.4", "v4.99.0"):
                with self.subTest(version=version), self.assertRaisesRegex(ValueError, "reviewed predecessor"):
                    self.rehearse(installation="syswarden", installed_release=version)
            delivery.assert_not_called()
        self.assertTrue(self.rehearse(installation="syswarden", installed_release=self.previous)["mirror_compared"])
        self.assertTrue(self.rehearse()["mirror_compared"])

    def test_documented_patch_preview_pins_all_verification_urls(self):
        checkout = Path(__file__).resolve().parents[2]
        guide = (checkout / "docs/v5/PACKAGE_ORIGIN_REHEARSAL.md").read_text(encoding="utf-8")
        procedure = r"""umask 077
python3 -B scripts/ci/v5_origin_review.py rehearse \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release v5.00.1 --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family "${FAMILY:?}" --installation "${INSTALLATION:?}" --installed-release v5.00.0 \
  --origin "${MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" || exit 1
"""
        self.assertIn("```bash\n" + procedure + "```", guide)
        env = {key: os.environ[key] for key in ("HOME", "PATH", "GOCACHE", "TMPDIR") if key in os.environ}
        env.update(CANDIDATE_REPO=str(self.repository), SOURCE_COMMIT=self.commit, PRIVATE_SNAPSHOT=str(self.directory),
                   REVIEW_SUPPORT=str(self.support), BINDING_SHA256=self.options["binding_sha256"],
                   MIRROR=str(self.origin), CHANNEL_SHA256=self.state["channel_sha256"],
                   CHECKPOINT=str(self.state["previous"]), PREVIOUS_SHA256=self.state["previous_sha256"])

        def run(**selection):
            return subprocess.run(["bash", "--noprofile", "--norc", "-eu", "-c", procedure],
                                  cwd=checkout, env=env | selection, capture_output=True, text=True, timeout=240)

        root = origin.BASE + self.release + "/"
        for family, installation, filename in (
            ("deb", "syswarden", "syswarden_5.00.1_amd64.deb"),
            ("rpm", "syswarden-base", "syswarden-base-5.00.1-1.x86_64.rpm"),
            ("apk", "syswarden", "syswarden_5.00.1_x86_64.apk"),
        ):
            with self.subTest(family=family):
                result = run(FAMILY=family, INSTALLATION=installation)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                report = json.loads(result.stdout)
                self.assertEqual(report["selected_url"], root + filename)
                expected = [origin.delivery.MANIFEST, origin.delivery.SIGNATURE, origin.delivery.CHECKSUMS, SBOM]
                if family == "deb":
                    expected.append(filename + ".asc")
                self.assertEqual(report["verification_urls"], [root + name for name in expected])
                self.assertEqual(report["sequence"], 2)
                self.assertTrue(report["updater_signature_verified"] and report["mirror_compared"])
                self.assertFalse(report["release_acceptance"])
        (self.state["previous"] / "channel.json").write_bytes(b"partial")
        result = run(FAMILY="deb", INSTALLATION="syswarden")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "Offline package review failed. No release selected.\n")

    def test_inventory_and_rehearsal_reject_repeated_options(self):
        for mode, extra in (("inventory", {}), ("rehearse", self.state),
                            ("rehearse", {"first": True, "channel_sha256": self.channel_pin, "origin": self.origin})):
            args = ["origin", mode]
            flags = []
            for name, value in (self.options | extra).items():
                if name == "first" and not value:
                    continue
                option = ["--" + name.replace("_", "-")]
                if name != "first":
                    option.append(str(value))
                args.extend(option)
                flags.append(option)
            for flag in flags:
                with self.subTest(mode=mode, option=flag[0]), patch.object(sys, "argv", args + flag), \
                        contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
                    origin.main()
                self.assertEqual(exc.exception.code, 2)
                self.assertIn("duplicate review option", err.getvalue())
                self.assertNotIn(str(self.directory), err.getvalue())


class OriginRestoreTests(OriginFixture, unittest.TestCase):
    release = "v5.00.2"
    previous = "v5.00.1"
    prefix = "Patch"

    @classmethod
    def make_source(cls, root, key, release, previous, prefix):
        commit, trust = DeliveryFixture.make_source(root, key, RELEASE, "v4.10.4", "Upgrade")
        cls.commits = [commit]
        for prior, version in ((RELEASE, previous), (previous, release)):
            commit = patch_source(root, commit, prior, version)
            cls.commits.append(commit)
        return commit, trust

    def setUp(self):
        super().setUp()
        self.origin.chmod(0o700)
        self.history = []
        self.records = []
        for index, version in enumerate((RELEASE, self.previous)):
            directory = self.origin / version
            directory.mkdir(mode=0o700)
            # Retained bytes are opaque. Only the current release is authenticated anew.
            names = [c.filename for c in origin.delivery.identity.identity_coordinates(version)]
            names += [name + ".asc" for name in names if name.endswith(".deb")]
            names += [SBOM, origin.delivery.MANIFEST, origin.delivery.SIGNATURE, origin.delivery.CHECKSUMS]
            for name in names:
                write(directory / name, f"fixture {version} {name}\n".encode())
            issued = self.first.issued_at - (2 - index) * 3600
            record = origin.channel.Channel(version, self.commits[index], copied_inventory(directory),
                                            index + 1, issued, issued + 600)
            self.records.append(record)
            checkpoint = self.origin.parent / f"checkpoint-{index + 1}"
            checkpoint.mkdir(mode=0o700)
            self.history.append((checkpoint, self.issue(record, checkpoint)))
        self.current = replace(self.first, sequence=3)
        self.state = dict(origin=self.origin, channel_sha256=self.issue(self.current, self.latest),
                          earlier=self.history[:-1], previous=self.history[-1][0], previous_sha256=self.history[-1][1])
        self.options.update(installation="syswarden", installed_release=self.previous)

    def restore(self, **changes):
        return origin.restore(**(self.options | self.state | changes))

    def test_retained_builds_require_an_exact_history_in_release_order(self):
        first, prior = self.records
        renewal = replace(first, sequence=2, issued_at=first.issued_at + 1)
        history = [first, renewal, replace(prior, sequence=3)]
        current = replace(self.current, sequence=4)
        releases = origin.channel.retained(history, current, int(time.time()))
        builds = (prior.commit, ("pie",) * 4, ("apk",) * 4)
        rows = [(record.release, base, *builds[1], *builds[2])
                for record, base in ((first, "f" * 40), (prior, first.commit))]
        actual = origin._patch_builds(releases, history, self.options, builds, rows)
        self.assertEqual(actual[first.release][0], first)
        self.assertEqual(actual[prior.release], (history[-1], (first.commit, *builds[1:])))
        self.assertEqual(actual[current.release], (current, builds))
        for invalid in ([], rows[:1], rows[::-1], rows * 2, [rows[0]] * 2,
                        [rows[0], rows[1][:-1]], [rows[0], (prior.release, None, *rows[1][2:])]):
            with self.subTest(rows=invalid), self.assertRaises(ValueError):
                origin._patch_builds(releases, history, self.options, builds, invalid)
        with self.assertRaisesRegex(ValueError, "require paired patch builds"):
            origin._patch_builds(releases, history, self.options, None, rows)

    def test_only_earlier_repeats_and_no_option_can_be_abbreviated(self):
        args = ["origin", "restore"]
        pins = self.options | self.state
        pins.update(previous=shutil.copytree(self.latest, self.origin.parent / "checkpoint-3"),
                    previous_sha256=self.state["channel_sha256"])
        earlier = [[str(directory), pin] for directory, pin in self.history]
        for pair in earlier:
            args.extend(["--earlier", *pair])
        options = {"--" + key.replace("_", "-"): str(value) for key, value in pins.items() if key != "earlier"}
        for option, value in options.items():
            args.extend([option, value])
        with patch.object(origin, "restore", return_value={}) as check, patch.object(sys, "argv", args), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(origin.main(), 0)
            self.assertEqual(check.call_args.kwargs["earlier"], earlier)
        for option, value in options.items():
            with self.subTest(option=option), patch.object(sys, "argv", [*args, option + "=" + value]), \
                    contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
                origin.main()
            self.assertEqual(exc.exception.code, 2)
            self.assertIn("duplicate review option", err.getvalue())
        shortened = ["--channel-sha" if word == "--channel-sha256" else word for word in args]
        with patch.object(sys, "argv", shortened), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as exc:
            origin.main()
        self.assertEqual(exc.exception.code, 2)

    def test_documented_restore_compares_all_versions_and_fails_closed(self):
        checkout = Path(__file__).resolve().parents[2]
        guide = (checkout / "docs/v5/PACKAGE_ORIGIN_REHEARSAL.md").read_text(encoding="utf-8")
        # Compare the example literally and execute only the test's own command.
        procedure = r"""umask 077
python3 -B scripts/ci/v5_origin_review.py restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family deb --installation syswarden --installed-release v5.00.1 \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" || exit 1
"""
        self.assertIn("```bash\n" + procedure + "```", guide)
        inherit = {key: os.environ[key] for key in ("HOME", "PATH", "GOCACHE", "TMPDIR") if key in os.environ}
        env = dict(inherit, CANDIDATE_REPO=str(self.repository), SOURCE_COMMIT=self.commit,
                   RELEASE_TAG=self.release, PRIVATE_SNAPSHOT=str(self.directory), REVIEW_SUPPORT=str(self.support),
                   BINDING_SHA256=self.options["binding_sha256"], RESTORED_MIRROR=str(self.origin),
                   CHANNEL_SHA256=self.state["channel_sha256"], FIRST_CHECKPOINT=str(self.history[0][0]),
                   FIRST_SHA256=self.history[0][1], CHECKPOINT=str(self.history[1][0]),
                   PREVIOUS_SHA256=self.history[1][1])

        def run():
            return subprocess.run(["bash", "--noprofile", "--norc", "-eu", "-c", procedure],
                                  cwd=checkout, env=env, capture_output=True, text=True, timeout=240)

        result = run()
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "syswarden-origin-restore-preview/v1")
        self.assertEqual(report["checkpoint_sha256"], [pin for _, pin in self.history])
        self.assertEqual(report["restored_releases"], [dict(release=item.release, commit=item.commit,
                                                            inventory_sha256=item.inventory_sha256)
                                                       for item in [*self.records, self.current]])
        self.assertEqual(report["selected_url"], origin.BASE + self.release + "/syswarden_5.00.2_amd64.deb")
        self.assertTrue(report["updater_signature_verified"] and report["mirror_compared"])
        self.assertFalse(any(report[key] for key in ("historical_signatures_rechecked", "release_acceptance",
                                                    "publishing", "native_installation_acceptance")))
        self.assertNotIn(str(self.root), result.stdout)
        (self.origin / RELEASE / "syswarden-base_5.00.0_x86_64.apk").write_bytes(b"partial")
        result = run()
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "Offline package review failed. No release selected.\n")

    def test_interrupted_restore_and_repeat_from_last_accepted_checkpoint(self):
        previous = shutil.copytree(self.latest, self.origin.parent / "checkpoint-3")
        self.state.update(earlier=self.history, previous=previous, previous_sha256=self.state["channel_sha256"])
        backup = self.origin.parent / "saved"
        (self.origin / self.previous).rename(backup)
        with self.assertRaises((ValueError, RuntimeError)):
            self.restore()
        shutil.copytree(backup, self.origin / self.previous)
        path = self.origin / RELEASE / SBOM
        original = path.read_bytes()
        path.write_bytes(b"!" + original[1:])
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.restore()
        path.write_bytes(original)
        self.assertEqual(self.restore()["sequence"], 3)
        self.assertEqual(digest((previous / "channel.json").read_bytes()), self.state["channel_sha256"])
        with self.assertRaises(ValueError):
            self.restore(previous=self.latest)

    def test_missing_reordered_stale_or_unrelated_history(self):
        for earlier in ([], self.history, self.history[::-1], [(self.history[0][0], "b" * 64)]):
            with self.subTest(earlier=earlier), self.assertRaises(ValueError):
                self.restore(earlier=earlier)
        with self.assertRaises(ValueError):
            self.restore(channel_sha256=self.issue(self.records[0], self.latest))
        self.issue(self.current, self.latest)
        first = self.history[0][0]
        wrong = replace(self.records[0], commit="a" * 40)
        with self.assertRaisesRegex(ValueError, "first-parent"):
            self.restore(earlier=[(first, self.issue(wrong, first))])

    def test_each_checkpoint_stays_bound_during_the_current_review(self):
        for directory, _ in self.history:
            path = directory / "channel.json"
            original = path.read_bytes()
            for operation in ("rewrite", "remove"):
                with self.subTest(checkpoint=directory.name, operation=operation):
                    def change(**options):
                        if operation == "rewrite":
                            path.write_bytes(b"!" + original[1:])
                        else:
                            path.unlink()
                        return {"inventory_sha256": self.current.inventory_sha256}

                    with patch.object(origin, "inventory", side_effect=change) as review, \
                            self.assertRaises(ValueError):
                        self.restore()
                    review.assert_called_once()
                    path.write_bytes(original)
        alias = Path("/" + str(self.history[0][0]))
        with self.assertRaisesRegex(ValueError, "separate directory"):
            self.restore(previous=alias, previous_sha256=self.history[0][1])

    def test_changes_during_current_review_and_elapsed_validity(self):
        for path in (self.origin / RELEASE / SBOM, self.latest / "channel.json"):
            raw = path.read_bytes()

            def change(**options):
                path.write_bytes(raw + b"!")
                return {"inventory_sha256": self.current.inventory_sha256}

            with self.subTest(name=path.name), patch.object(origin, "inventory", side_effect=change), \
                    self.assertRaises(ValueError):
                self.restore()
            path.write_bytes(raw)
        end = self.current.expires_at * 1_000_000_000
        with patch.object(origin.time, "time_ns", side_effect=[end - 1, end]), \
                patch.object(origin, "inventory", return_value={"inventory_sha256": self.current.inventory_sha256}), \
                self.assertRaisesRegex(ValueError, "not current"):
            self.restore()


class OriginAuditFixture(ArchiveFixture, OriginFixture):
    """Two linked versions, twelve containers and an intervening renewal."""

    release = "v5.00.1"
    previous = RELEASE
    prefix = "Patch"
    installed = "syswarden-base-5.00.0-1.x86_64.rpm"
    patch_epoch = None
    earlier_fixture = ArchiveFixture

    @classmethod
    def make_source(cls, root, key, release, previous, prefix):
        baseline, trust = super().make_source(root, key, previous, "v4.10.4", "Upgrade")

        class Earlier(cls.earlier_fixture):
            commit = baseline
            snapshot = cls.root / "baseline"
            key = cls.key

        Earlier.write_snapshot(trust)
        cls.prior = Earlier
        return patch_source(root, baseline, previous, release, epoch=cls.patch_epoch), trust

    def setUp(self):
        super().setUp()
        self.origin.chmod(0o700)
        work = self.origin.parent
        self.snapshot_before = shutil.copytree(self.prior.snapshot, work / "earlier snapshot")
        self.support_before = work / "earlier support"
        self.support_before.mkdir(mode=0o700)
        self.copy_before = shutil.copytree(self.snapshot_before / "assets", self.origin / RELEASE)
        self.copy_before.chmod(0o700)
        write(self.copy_before / SBOM, encode(self.sbom))
        commit = self.prior.commit
        track = self.track | dict(release=RELEASE, candidate_commit=commit, previous_version="v4.10.4",
                                  transition_commit=commit, prefix="Upgrade",
                                  transition_parent=origin._parent(self.repository, commit, "Upgrade"))
        self.binding = dict(schema=origin.SCHEMA, commit=commit, release=RELEASE,
                            track_sha256=write(self.support_before / "track.json", encode(track)),
                            sbom_sha256=write(self.support_before / SBOM, encode(self.sbom)),
                            plan_sha256=self.prior.pin,
                            originating_transition=dict(commit=commit, prefix="Upgrade", previous_version="v4.10.4"))
        self.prior_pin = write(self.support_before / "binding.json", encode(self.binding))
        self.earliest = work / "first"
        self.last = work / "renewal"
        self.earliest.mkdir(mode=0o700)
        self.last.mkdir(mode=0o700)
        current = replace(self.first, sequence=3)
        self.state = dict(origin=self.origin, channel_sha256=self.issue(current, self.latest), previous=self.last)
        self.checkpoints()
        self.options.update(family="rpm", installation="syswarden-base", installed_release=RELEASE,
                            installed_sha256=digest((self.copy_before / self.installed).read_bytes()))

    def checkpoints(self):
        issued = self.first.issued_at - 1200
        prior = origin.channel.Channel(RELEASE, self.prior.commit, copied_inventory(self.copy_before),
                                       1, issued, issued + 300)
        renewal = replace(prior, sequence=2, issued_at=issued + 300, expires_at=issued + 900)
        self.state.update(earlier=[(self.earliest, self.issue(prior, self.earliest))],
                          previous_sha256=self.issue(renewal, self.last))

    def audit(self, **changes):
        reviews = [(self.snapshot_before, self.support_before, self.prior_pin)]
        return origin.audit_restore(**(self.options | self.state | dict(retained=reviews) | changes))

    def stage(self, name):
        staged = self.origin.parent / ("copy of " + name)
        staged.mkdir(mode=0o700)
        files = [name, origin.delivery.MANIFEST, origin.delivery.SIGNATURE, origin.delivery.CHECKSUMS, SBOM]
        if name.endswith(".deb"):
            files.append(name + ".asc")
        for item in files:
            shutil.copyfile(self.version / item, staged / item)
        return staged


class OriginAuditTests(OriginAuditFixture, unittest.TestCase):
    def run_documented(self, procedure, **inputs):
        checkout = Path(__file__).resolve().parents[2]
        guide = (checkout / "docs/v5/PACKAGE_ARCHIVE_RESTORE.md").read_text(encoding="utf-8")
        self.assertIn("```bash\n" + procedure + "```", guide)
        env = {key: os.environ[key] for key in ("HOME", "PATH", "GOCACHE", "TMPDIR") if key in os.environ}
        env.update(CANDIDATE_REPO=str(self.repository), SOURCE_COMMIT=self.commit,
                   RELEASE_TAG=self.release, PRIVATE_SNAPSHOT=str(self.directory), REVIEW_SUPPORT=str(self.support),
                   BINDING_SHA256=self.options["binding_sha256"], RESTORED_MIRROR=str(self.origin),
                   CHANNEL_SHA256=self.state["channel_sha256"], FIRST_CHECKPOINT=str(self.earliest),
                   FIRST_SHA256=self.state["earlier"][0][1], CHECKPOINT=str(self.last),
                   PREVIOUS_SHA256=self.state["previous_sha256"], PRIOR_SNAPSHOT=str(self.snapshot_before),
                   PRIOR_SUPPORT=str(self.support_before), PRIOR_BINDING_SHA256=self.prior_pin,
                   INSTALLED_SHA256=self.options["installed_sha256"])
        env.update(inputs)
        return subprocess.run(["bash", "--noprofile", "--norc", "-eu", "-c", procedure],
                              cwd=checkout, env=env, capture_output=True, text=True, timeout=420)

    def test_documented_audit_rechecks_archives_once_per_release(self):
        procedure = r"""umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family rpm --installation syswarden-base --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" || exit 1
"""
        result = self.run_documented(procedure)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "syswarden-origin-archive-restore-preview/v1")
        self.assertEqual(report["sequence"], 3)
        self.assertEqual(report["installed_archive"], dict(release=RELEASE, filename=self.installed,
                                                           sha256=self.options["installed_sha256"]))
        self.assertEqual(report["selected_url"], origin.BASE + self.release + "/syswarden-base-5.00.1-1.x86_64.rpm")
        expected = []
        for directory, pin in ((self.copy_before, self.prior_pin), (self.version, self.options["binding_sha256"])):
            expected.append(dict(release=directory.name, binding_sha256=pin, archives_compared=6,
                                 manifest_sha256=digest((directory / origin.delivery.MANIFEST).read_bytes()),
                                 signature_sha256=digest((directory / origin.delivery.SIGNATURE).read_bytes()),
                                 updater_signature_verified=True))
        self.assertEqual(report["archive_reviews"], expected)
        self.assertFalse(any(report[key] for key in ("publishing", "release_acceptance", "provenance_verified",
                                                    "native_installation_acceptance", "native_signatures_rechecked")))
        self.assertNotIn(str(self.root), result.stdout)
        wrong = digest((self.copy_before / "syswarden-5.00.0-1.x86_64.rpm").read_bytes())
        result = self.run_documented(procedure, INSTALLED_SHA256=wrong)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "Offline package review failed. No release selected.\n")

    def test_documented_staged_restore_checks_selected_copy_in_all_formats(self):
        procedure = r"""umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family "${FAMILY:?}" --installation "${INSTALLATION:?}" --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" \
  --staged "${STAGED_COPY:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" || exit 1
"""
        for family, identity, selected in (
            ("deb", "syswarden", "syswarden_5.00.1_amd64.deb"),
            ("rpm", "syswarden-base", "syswarden-base-5.00.1-1.x86_64.rpm"),
            ("apk", "syswarden", "syswarden_5.00.1_x86_64.apk"),
        ):
            with self.subTest(family=family):
                staged = self.stage(selected)
                source = selected.replace("5.00.1", "5.00.0")
                inputs = dict(FAMILY=family, INSTALLATION=identity, STAGED_COPY=str(staged),
                              INSTALLED_SHA256=digest((self.copy_before / source).read_bytes()))
                result = self.run_documented(procedure, **inputs)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                report = json.loads(result.stdout)
                self.assertEqual(report["schema"], "syswarden-origin-staged-restore-preview/v1")
                self.assertEqual(report["installed_archive"]["filename"], source)
                self.assertEqual(report["selected_url"], origin.BASE + self.release + "/" + selected)
                self.assertEqual(report["staged_objects"], [
                    dict(filename=p.name, size=p.stat().st_size, sha256=digest(p.read_bytes()))
                    for p in sorted(staged.iterdir())])
                self.assertEqual(len(report["staged_objects"]), 6 if family == "deb" else 5)
                self.assertTrue(report["preview_only"] and report["mirror_compared"])
                self.assertFalse(report["native_signatures_rechecked"] or report["release_acceptance"])
                self.assertNotIn(str(staged), result.stdout)

        # The mirror and snapshots still agree. Only the transfer is stale.
        shutil.copyfile(self.copy_before / source, staged / selected)
        result = self.run_documented(procedure, **inputs)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "Offline package review failed. No release selected.\n")

    def test_staged_copy_requires_exact_files_and_continuous_custody(self):
        selected = "syswarden-base_5.00.1_amd64.deb"
        staged = self.stage(selected)
        fresh = dict(family="deb", installation="fresh", installed_release=None, installed_sha256=None)
        ordinary = self.options | self.state
        ordinary.pop("installed_sha256")
        with self.assertRaisesRegex(ValueError, "complete archive review"):
            origin.restore(staged=staged, **ordinary)
        staged.chmod(0o750)
        with self.assertRaises(ValueError):
            self.audit(staged=staged, **fresh)
        staged.chmod(0o700)
        signature = staged / (selected + ".asc")
        signature.unlink()
        with self.assertRaises(ValueError):
            self.audit(staged=staged, **fresh)
        shutil.copyfile(self.version / signature.name, signature)
        extra = staged / "channel.json"
        extra.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            self.audit(staged=staged, **fresh)
        extra.unlink()
        with patch.object(origin.delivery, "_check_updater"):
            self.assertIsNone(self.audit(staged=staged, **fresh)["installed_archive"])
            for name in (selected, signature.name, origin.delivery.MANIFEST, origin.delivery.SIGNATURE,
                         origin.delivery.CHECKSUMS, SBOM):
                with self.subTest(name=name):
                    path = staged / name
                    original = path.read_bytes()
                    path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                    with self.assertRaisesRegex(ValueError, "staged copy differs"):
                        self.audit(staged=staged, **fresh)
                    path.write_bytes(original)

        def replace_copy(assets, roots, release):
            if release == self.release:
                replacement = self.origin.parent / "other"
                shutil.copyfile(signature, replacement)
                replacement.replace(signature)

        before = signature.stat()
        with patch.object(origin.delivery, "_check_updater", side_effect=replace_copy), \
                self.assertRaises(ValueError):
            self.audit(staged=staged, **fresh)
        self.assertNotEqual(before.st_ino, signature.stat().st_ino)
        self.assertEqual(signature.read_bytes(), (self.version / signature.name).read_bytes())

    def test_an_independently_repinned_history_still_requires_the_old_updater_signature(self):
        for path in (self.snapshot_before / "assets", self.copy_before):
            write(path / origin.delivery.SIGNATURE, b"A" * 86 + b"==\n")
        self.checkpoints()
        with self.assertRaises(subprocess.CalledProcessError):
            self.audit()

    def test_omitted_unselected_hook_remains_fatal_after_independent_export_approval(self):
        name = "syswarden_5.00.0_x86_64.apk"
        tree = self.snapshot_before / "payloads" / name
        (tree / "control/.post-upgrade").unlink()
        plan = self.snapshot_before / "review.json"
        data = json.loads(plan.read_bytes())
        item = data["payloads"][name]
        reviewed = origin.delivery.v5_package_payload.review_payload(tree, item["executables"])
        item["tree_sha256"] = reviewed["tree_sha256"]
        self.binding["plan_sha256"] = write(plan, encode(data))
        self.prior_pin = write(self.support_before / "binding.json", encode(self.binding))
        with self.assertRaisesRegex(ValueError, "archive comparison failed"):
            self.audit()

    def test_refuse_gaps_ambiguous_installed_package_and_reused_reviews(self):
        row = (self.snapshot_before, self.support_before, self.prior_pin)
        for changes in (dict(retained=[]), dict(retained=None), dict(retained=[row] * 2),
                        dict(retained=[(self.snapshot_before, self.snapshot_before, self.prior_pin)]),
                        dict(retained=[(self.snapshot_before, self.support_before, self.options["binding_sha256"])]),
                        dict(installed_release="v4.10.4", installation="syswarden"), dict(installed_sha256=None),
                        dict(installation="fresh", installed_release=None)):
            with self.subTest(fields=changes.keys()), self.assertRaises(ValueError):
                self.audit(**changes)

    def test_change_in_an_earlier_export_during_target_review_invalidates_the_result(self):
        hook = self.snapshot_before / "payloads/syswarden_5.00.0_amd64.deb/control/prerm"
        original = hook.read_bytes()

        def intervene(assets, roots, release):
            if release == self.release:
                hook.write_bytes(original + b"\n# intervening edit\n")

        with patch.object(origin.delivery, "_check_updater", side_effect=intervene), \
                self.assertRaisesRegex(ValueError, "changed payload"):
            self.audit()
        self.assertNotEqual(hook.read_bytes(), original)

    def test_target_change_during_final_recheck_of_an_earlier_release(self):
        inspect = origin.delivery._check_payloads
        hook = self.directory / "payloads/syswarden_5.00.1_amd64.deb/control/prerm"
        track = self.support / "track.json"
        for path, error in ((hook, ValueError), (track, origin.delivery.identity.IdentityEvidenceError)):
            with self.subTest(target=path.name):
                original = path.read_bytes()
                target_seen = False

                def intervene(files, directory, *args):
                    nonlocal target_seen
                    result = inspect(files, directory, *args)
                    if directory == self.directory / "payloads":
                        target_seen = True
                    elif target_seen and directory == self.snapshot_before / "payloads":
                        path.write_bytes(original + b"\n")
                    return result

                with patch.object(origin.delivery, "_check_updater"), \
                        patch.object(origin.delivery, "_check_payloads", side_effect=intervene), \
                        self.assertRaises(error):
                    self.audit()
                self.assertNotEqual(path.read_bytes(), original)
                path.write_bytes(original)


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

    def test_origin_requires_committed_fpm_pair(self):
        tree = self.origin.parent / "package-source"
        shutil.copytree(self.repository, tree)
        pins = tree / "scripts/ci/fpm/archives.sha256"
        original = pins.read_bytes()
        write(pins, original.replace(b"fpm-1.17.0.gem", b"fpm-0.0.0.gem"))
        origin._modules(tree, self.commit)
        origin._git(tree, "add", "scripts/ci/fpm/archives.sha256")
        changed = origin._git(tree, "write-tree").decode().strip()
        head = origin._git(tree, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                           "commit-tree", changed, "-p", self.commit, "-m", "Changed archive set").decode().strip()
        write(pins, original)
        with self.assertRaisesRegex(ValueError, "Bundler inventory"):
            origin._modules(tree, head)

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
