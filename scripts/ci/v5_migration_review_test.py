"""Offline Debian migration comparison with a real ephemeral updater signature.

Build three inert programs from a local synthetic commit. Never run them.
The package containers, native signature evidence and host reports are fixtures.
"""

from __future__ import annotations

import contextlib
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_archive_review_test as archive
    from . import v5_migration_review as migration
    from .v5_deb_identity_test import source_fixture
    from .v5_delivery_review_test import digest, encode, source, synthetic_bundle, write
    from .v5_migration_filter_test import filter_fixture
    from .v5_migration_history_test import synthetic_history
    from .v5_migration_seal_test import make_seal
    from .v5_origin_review_test import OriginFixture
else:
    import v5_archive_review_test as archive
    import v5_migration_review as migration
    from v5_deb_identity_test import source_fixture
    from v5_delivery_review_test import digest, encode, source, synthetic_bundle, write
    from v5_migration_filter_test import filter_fixture
    from v5_migration_history_test import synthetic_history
    from v5_migration_seal_test import make_seal
    from v5_origin_review_test import OriginFixture


NAMES = ("syswarden-cli", "syswarden-core", "syswarden-tui")


def _source(root):
    for name in NAMES:
        module = root / "src/core" / name
        write(module / "main.go", b"package main\nfunc main() {}\n")
        write(module / "go.mod", f"module {name}\n\ngo 1.26.12\n".encode())
    write(root / "go.work", ("go 1.26.12\n\nuse (\n" + "".join(
        f"\t./src/core/{name}\n" for name in NAMES) + ")\n").encode())
    write(root / "scripts/gosecscan/go.mod", b"module syswarden-gosecscan\n\ngo 1.26.12\n")
    write(root / "scripts/versionctl/go.mod", b"module syswarden.local/versionctl\n\ngo 1.26.12\n")


class CandidateFixture(archive.ArchiveFixture, OriginFixture):
    binary_family = "deb"

    @staticmethod
    def make_source(*args):
        return source(*args, prepare=_source, commit_time=f"@{archive.fixtures.SOURCE_DATE_EPOCH} +0000")

    @classmethod
    def bundle(cls):
        env = {k: os.environ[k] for k in ("PATH", "HOME", "GOCACHE", "TMPDIR") if k in os.environ}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GOWORK=str(cls.repository / "go.work"),
                   GOENV="off", GOTOOLCHAIN="local", GOTELEMETRY="off", GOPROXY="off",
                   GOMAXPROCS="2", CGO_ENABLED="0", GOAMD64="v1")
        subprocess.run(["git", "update-ref", "HEAD", cls.commit], cwd=cls.repository, env=env, check=True)
        for name in NAMES:
            subprocess.run(["go", "build", "-mod=readonly", "-p=1", "-buildvcs=true", "-trimpath",
                            "-buildmode=pie", "-o", cls.root / name, "./src/core/" + name],
                           cwd=cls.repository, env=env, timeout=180, check=True)

        def entries(family):
            if family != cls.binary_family:
                return archive._entries(family)
            return [("opt/syswarden/signatures.json", stat.S_IFREG | 0o644, b'{"fixture":true}\n')] + [
                ("opt/syswarden/bin/" + name, stat.S_IFREG | 0o755, (cls.root / name).read_bytes())
                for name in NAMES]

        return synthetic_bundle(cls.release, cls.commit, prepare=lambda case: archive._containers(case, entries))

    @classmethod
    def executable_bytes(cls, binary, family):
        if family == cls.binary_family:
            return (cls.root / binary).read_bytes()
        return super().executable_bytes(binary, family)


class MigrationFixture(CandidateFixture):
    def setUp(self):
        super().setUp()
        root = self.directory.parent / "history"
        root.mkdir(mode=0o700)
        self.evidence = root

        def retain(name, label):
            path = root / name
            pin = write(path, ("synthetic:" + label).encode())
            path.chmod(0o600)
            return pin

        package = digest((self.assets / migration.TARGET).read_bytes())
        now = time.time_ns() // 1_000_000
        predecessor = source_fixture()
        pin = write(root / migration.SOURCE, predecessor)
        (root / migration.SOURCE).chmod(0o600)
        self.enterContext(patch.multiple(migration.deb.archive, SOURCE_SIZE=len(predecessor), SOURCE_SHA256=pin))
        pins = dict(source_sha256=pin,
                    host_sha256=digest(b"host"), baseline_sha256=retain("baseline.bin", "baseline"))
        timeline = synthetic_history(**pins, package_sha256=package, now_ms=now)
        for name, label in (("approval", "approval"), ("ssh", "access"), ("backup-manifest", "backup"),
                            ("restore", "proof")):
            retain(name + ".bin", label)
        windows = []
        for record in timeline["observations"]:
            stage = record["stage"]
            retain(stage + ".log", stage)
            if record["release"] == self.release:
                retain(stage + ".config", "migrated config")
                windows.append((stage, record["earliest_unix_ms"], record["observed_unix_ms"]))
        filters = filter_fixture(windows)
        for item in filters:
            for family in ("ipv4", "ipv6"):
                for kind in ("allowed", "blocked", "administrator"):
                    label = f'{item["stage"]} {family} {kind}'
                    path = root / (label.replace(" ", "-") + ".bin")
                    write(path, ("synthetic filter " + label).encode())
                    path.chmod(0o600)
        self.campaign = dict(schema=migration.SCHEMA, commit=self.commit, binding_sha256=self.options["binding_sha256"],
                             inventory_sha256=self.first.inventory_sha256, go_version="go1.26.12",
                             history=timeline, filters=filters, **pins)
        self.inputs = dict(repository=self.repository, directory=self.directory, support=self.support,
                           origin=self.origin, evidence=root, evidence_sha256=self.repin(),
                           commit=self.commit, binding_sha256=self.options["binding_sha256"],
                           channel_sha256=self.channel_pin, first=True)

    def repin(self, raw=None):
        path = self.evidence / "campaign.json"
        pin = write(path, encode(self.campaign) if raw is None else raw)
        path.chmod(0o600)
        return pin

    def compare(self, **edits):
        return migration.review(**(self.inputs | edits))


class MigrationReviewTests(MigrationFixture, unittest.TestCase):
    def test_bound_build_and_historical_scope(self):
        report = self.compare()
        self.assertEqual(report["schema"], "syswarden.migration-comparison.v1")
        self.assertEqual(report["package_sha256"], digest((self.assets / migration.TARGET).read_bytes()))
        self.assertEqual(report["inventory_sha256"], self.first.inventory_sha256)
        for name in ("binding_sha256", "channel_sha256", "evidence_sha256"):
            self.assertEqual(report[name], self.inputs[name])
        self.assertEqual(report["archives_compared"], 6)
        self.assertEqual(report["build_records_compared"], 3)
        self.assertEqual(report["historical_filter_samples"], 4)
        self.assertEqual(report["packet_records_compared"], 24)
        self.assertEqual([x["stage"] for x in report["stages"] if x["status"] == "interrupted"], ["interrupted"])
        self.assertTrue(report["updater_signature_verified"] and report["preview_only"])
        for flag in ("native_signatures_rechecked", "toolchain_accepted", "live_protection_verified",
                     "native_installation_acceptance", "release_acceptance", "publishing"):
            self.assertIs(report[flag], False)
        text = encode(report)
        for secret in (self.campaign["host_sha256"], self.campaign["baseline_sha256"], str(self.evidence),
                       self.campaign["filters"][0]["receipt"], self.campaign["history"]["backup_sha256"]):
            self.assertNotIn(secret.encode(), text)

    def test_wrong_context_and_duplicate_fields(self):
        with patch.object(migration.mirror, "rehearse") as origin:
            for field in ("evidence_sha256", "binding_sha256", "commit"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.compare(**{field: "c" * len(self.inputs[field])})
            malformed = encode(self.campaign).replace(b'{"schema":', b'{"schema":"other","schema":', 1)
            with self.assertRaises(ValueError):
                self.compare(evidence_sha256=self.repin(malformed))
            origin.assert_not_called()

    def test_mirror_loss_and_recovery(self):
        path = self.version / "syswarden-base_5.00.0_x86_64.apk"
        original = path.read_bytes()
        path.write_bytes(original[:-1])
        with self.assertRaises(ValueError):
            self.compare()
        path.write_bytes(original)
        self.assertTrue(self.compare()["preview_only"])

    def test_refuse_changed_records_and_aliases(self):
        for name in ("approval.bin", "initial.log", "reloaded.config", "rebooted-ipv6-blocked.bin",
                     "repeated-ipv4-administrator.bin", "final_restore.log", migration.SOURCE):
            path = self.evidence / name
            original = path.read_bytes()
            path.write_bytes(original + b"!")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.compare()
            path.write_bytes(original)
        os.link(path, self.evidence.parent / "alias")
        with self.assertRaises(ValueError):
            self.compare()

    def test_repinned_log_cannot_restore_retired_behavior(self):
        path = self.evidence / "rebooted.log"
        pin = write(path, b"/api/v" + b"2/re" + b"port")
        self.campaign["history"]["observations"][4]["evidence_sha256"] = pin
        with self.assertRaises(ValueError):
            self.compare(evidence_sha256=self.repin())

    def test_toolchain_and_inventory_must_match_even_after_reapproval(self):
        for key, value in (("go_version", "go1.27.1"), ("inventory_sha256", "f" * 64)):
            old = self.campaign[key]
            self.campaign[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.compare(evidence_sha256=self.repin())
            self.campaign[key] = old

    def test_repinned_topology_cannot_double_as_approval(self):
        wire = self.campaign["filters"][0]["receipt"].encode("ascii")
        self.campaign["history"]["approval_sha256"] = write(self.evidence / "approval.bin", wire)
        with self.assertRaises(ValueError):
            self.compare(evidence_sha256=self.repin())

    def test_reapproved_header_cannot_contradict_source(self):
        for field in ("version", "epoch"):
            headers = json.loads((self.snapshot / "headers.json").read_bytes())
            if field == "version":
                headers["go_version"] = "1.26.11"
            else:
                headers["native_signatures"]["source_date_epoch"] += 1
            plan = json.loads(self.plan.read_bytes())
            plan["headers_sha256"] = write(self.directory / "headers.json", encode(headers))
            write(self.plan, encode(plan))
            self.campaign["binding_sha256"] = pin = self.bind()
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.compare(binding_sha256=pin, evidence_sha256=self.repin())

    def test_changed_mirror_during_build_comparison(self):
        check = migration.build.check_build
        for path in (self.version / migration.TARGET, self.latest / "channel.json"):
            original = path.read_bytes()

            def change(*args, **kwargs):
                check(*args, **kwargs)
                path.write_bytes(b"changed")

            with self.subTest(path=path.name), patch.object(migration.build, "check_build", side_effect=change):
                with self.assertRaises(ValueError):
                    self.compare()
            path.write_bytes(original)

    def test_final_observation_and_channel_deadline(self):
        check = migration.build.check_build

        def change(*args, **kwargs):
            check(*args, **kwargs)
            (self.evidence / "restored.log").write_bytes(b"later")

        with patch.object(migration.build, "check_build", side_effect=change), self.assertRaises(ValueError):
            self.compare()
        (self.evidence / "restored.log").write_bytes(b"synthetic:restored")
        start = time.time_ns()
        for end in (start - 1, self.first.expires_at * 1_000_000_000):
            with patch.object(migration.time, "time_ns", side_effect=[start, start, start, end]), self.assertRaises(ValueError):
                self.compare()

    def test_cli_and_sanitized_refusal(self):
        args = ["migration", "--first"]
        for key, value in self.inputs.items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        for expected in (0, 1):
            if expected:
                (self.evidence / "private-extra").write_bytes(b"private-input")
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(migration.main(), expected)
            if expected:
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "Private migration comparison failed. No result issued.\n")
            else:
                self.assertEqual(json.loads(stdout.getvalue())["schema"], "syswarden.migration-comparison.v1")
                self.assertEqual(stderr.getvalue(), "")


class SignedFixture(MigrationFixture):
    def setUp(self):
        super().setUp()
        self.campaign["schema"] = "syswarden.migration-review.v2"
        facts = self.campaign["history"]
        self.rows = {row["stage"]: row for row in facts["observations"]}
        common = dict(
            schema="syswarden.deb-maintenance-review.v1", profile="DEB-13",
            host_sha256=self.campaign["host_sha256"], baseline_sha256=self.campaign["baseline_sha256"],
            source_sha256=self.campaign["source_sha256"], backup_sha256=facts["backup_sha256"],
            package_sha256=digest((self.assets / migration.TARGET).read_bytes()),
            maintenance_authorized=True, reboot_authorized=True, restore_authorized=True,
        )
        self.latest = self.origin / "latest"
        split = self.rows["restored"]["observed_unix_ms"] + 1
        self.approval = dict(common, scope="interruption-and-recovery",
                             approved_unix_ms=facts["approved_unix_ms"], expires_unix_ms=split)
        self.repeat = dict(common, scope="repeat-after-restore", approved_unix_ms=split,
                           restored_sha256=self.rows["restored"]["evidence_sha256"],
                           expires_unix_ms=self.rows["final_restore"]["observed_unix_ms"] + 1)
        self.sign()

    def retain(self, name, data):
        path = self.evidence / name
        pin = write(path, data)
        path.chmod(0o600)
        return pin

    def sign(self, **options):
        self.campaign["history"]["approval_sha256"] = self.retain("approval.bin", encode(self.approval))
        self.campaign["repeat_approval_sha256"] = self.retain("repeat-approval.bin", encode(self.repeat))
        self.inputs["evidence_sha256"] = self.repin()
        document, signature, key, pin = make_seal(
            evidence_sha256=self.inputs["evidence_sha256"], binding_sha256=self.inputs["binding_sha256"],
            commit=self.commit, channel_sha256=self.inputs["channel_sha256"],
            latest_ms=self.rows["final_restore"]["observed_unix_ms"], **options,
        )
        self.inputs["trusted_key_sha256"] = pin
        self.retain("review-seal.json", document)
        self.retain("review-seal.sig", signature)
        self.retain("reviewer.der", key)

    def reject(self, **changes):
        with self.assertRaisesRegex(ValueError, "^private migration comparison failed$"):
            self.compare(**changes)

    def prepare_continuity(self, *, declared=False, original_config=b"synthetic:original config"):
        """Create a fresh synthetic v3 campaign with separate per-stage exports."""
        self.campaign.update(schema="syswarden.migration-review.v3", access_sha256={})
        for stage in migration.history.V4_STAGES:
            self.rows[stage]["config_sha256"] = self.retain(stage + ".config", original_config)
        facts = self.campaign["history"]
        initial = self.rows["initial"]
        exports = {
            "hardening": b"synthetic system hardening",
            "ssh_policy": b"synthetic administrator policy with hybrid defaults",
            "ssh_keys": b"synthetic public key inventory",
            "ssh_trust": b"synthetic trust inventory",
        }
        selection = dict(ssh_selection_declared=declared, ssh_hardening="disabled", hybrid_policy="disabled")
        route = self.retain("route.bin", b"synthetic independent route")
        original = dict(source_sha256=initial["deb_sha256"], config_sha256=initial["config_sha256"],
                        image_sha256=digest(b"synthetic backup image"))
        baseline = dict(
            original, **selection, schema="syswarden.deb-hardening.v1", profile="DEB-13", platform="linux/amd64",
            route_sha256=route, host_sha256=self.campaign["host_sha256"],
            unrelated_config_sha256=initial["unrelated_config_sha256"],
            unrelated_packages_sha256=initial["unrelated_packages_sha256"],
            **{name + "_sha256": digest(data) for name, data in exports.items()},
        )
        pin = self.retain("baseline.bin", encode(baseline))
        self.inputs["baseline_sha256"] = self.campaign["baseline_sha256"] = pin
        scope = dict(baseline_sha256=pin, host_sha256=self.campaign["host_sha256"])
        manifest = dict(original, **scope, schema="syswarden.deb-backup.v1")
        backup = facts["backup_sha256"] = self.retain("backup-manifest.bin", encode(manifest))
        proof = dict(original, **scope, schema="syswarden.deb-restore-test.v1", backup_sha256=backup,
                     backup_verified_unix_ms=facts["backup_verified_unix_ms"],
                     restore_verified_unix_ms=facts["restore_verified_unix_ms"], restore_verified=True)
        facts["restore_proof_sha256"] = self.retain("restore.bin", encode(proof))
        for approval in (self.approval, self.repeat):
            approval.update(baseline_sha256=pin, backup_sha256=backup)
        for stage, row in (("preflight", initial), *self.rows.items()):
            row["baseline_sha256"] = pin
            for name, data in exports.items():
                self.retain(stage + "." + name, data)
            session = self.retain(stage + ".session", ("synthetic session " + stage).encode())
            access = dict(scope, **selection, schema="syswarden.deb-access.v1", stage=stage, route_sha256=route,
                          boot_sha256=row["boot_sha256"], fresh_authenticated=True, independent=True,
                          session_sha256=session)
            if stage == "preflight":
                access["verified_unix_ms"] = facts["independent_ssh_verified_unix_ms"]
                facts["independent_ssh_proof_sha256"] = self.retain("ssh.bin", encode(access))
                continue
            access.update(evidence_sha256=row["evidence_sha256"], verified_unix_ms=row["earliest_unix_ms"])
            if stage in ("restored", "final_restore"):
                row["restored_from_sha256"] = backup
                access["restored_image_sha256"] = original["image_sha256"]
            self.campaign["access_sha256"][stage] = self.retain(stage + ".access", encode(access))
        self.sign()

    def prepare_access_inventory(self):
        self.prepare_continuity()
        route = b"synthetic independent route"
        for stage in ("preflight", *self.rows):
            self.retain(stage + ".route", route)
        return dict(
            access_inventory=(digest(b"synthetic system hardening"), digest(b"synthetic public key inventory"),
                              digest(b"synthetic trust inventory")),
            recovery_expectation=(digest(b"synthetic backup image"), digest(route)),
            ssh_expectation=("undeclared", digest(b"synthetic administrator policy with hybrid defaults")),
        )

    def prepare_unrelated_exports(self):
        packages = b"synthetic:other packages"
        config = b"synthetic:other config"
        for stage in ("preflight", *self.rows):
            self.retain(stage + ".unrelated_packages", packages)
            self.retain(stage + ".unrelated_config", config)
        return digest(packages), digest(config)


class SignedReviewTests(SignedFixture, unittest.TestCase):
    def test_continuity_requires_independent_baseline_and_reviewer(self):
        self.reject(baseline_sha256=self.campaign["baseline_sha256"])
        self.prepare_continuity()
        self.assertEqual(len(list(self.evidence.iterdir())), 104)
        report = self.compare()
        self.assertEqual(report["schema"], "syswarden.migration-comparison.v3")
        self.assertEqual(report["access_records_compared"], 9)
        self.assertEqual(report["cold_restores_compared"], 2)
        self.assertTrue(report["review_signature_verified"] and report["preview_only"])
        self.assertEqual(report["stages"][1], {"stage": "interrupted", "status": "interrupted"})
        for key in ("ssh_policy_change_authorized", "ssh_negotiations_verified",
                    "native_installation_acceptance", "release_acceptance"):
            self.assertIs(report[key], False)
        for name in ("baseline.bin", "route.bin", "recovered.session", "initial.ssh_policy", "restore.bin"):
            self.assertNotIn(digest((self.evidence / name).read_bytes()).encode(), encode(report))
        self.reject(baseline_sha256=None)
        self.reject(trusted_key_sha256=None)
        self.reject(baseline_sha256="b" * 64)
        self.reject(revoked_key_sha256=(self.inputs["trusted_key_sha256"],))

    def test_continuity_requires_independent_ssh_selection_and_policy_together(self):
        pin = digest(b"synthetic administrator policy with hybrid defaults")
        self.reject(ssh_expectation=("disabled", pin))
        self.prepare_continuity(declared=True)
        self.assertEqual(self.compare(ssh_expectation=("disabled", pin)), self.compare())
        for invalid in (("undeclared", pin), ("disabled", digest(b"other")), ("disabled", "bad"),
                        ("enabled", pin), ("disabled",), ("disabled", pin, pin), (), False, (False, pin)):
            with self.subTest(value=invalid):
                self.reject(ssh_expectation=invalid)

    def test_continuity_cli_keeps_ssh_expectation_private(self):
        self.prepare_continuity()
        pin = digest(b"synthetic administrator policy with hybrid defaults")
        args = ["migration", "--first"]
        for key, value in self.inputs.items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        option = ["--ssh-expectation", "undeclared", pin]
        for extra, code in ((option, 0), (["--ssh-expectation", "disabled", pin], 1),
                            (option + option, 2), (option[:-1], 2)):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", args + extra), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                if code == 2:
                    with self.assertRaises(SystemExit) as refused:
                        migration.main()
                    self.assertEqual(refused.exception.code, 2)
                else:
                    self.assertEqual(migration.main(), code)
            self.assertNotIn(pin, out.getvalue() + err.getvalue())
            if code:
                self.assertEqual(out.getvalue(), "")
            else:
                report = json.loads(out.getvalue())
                self.assertEqual(report["access_records_compared"], 9)
                self.assertIs(report["ssh_policy_change_authorized"], False)
                self.assertIs(report["ssh_negotiations_verified"], False)

    def test_independent_recovery_inputs_bind_image_and_route(self):
        image = digest(b"synthetic backup image")
        route = digest(b"synthetic independent route")
        pair = (image, route)
        self.reject(recovery_expectation=pair)
        self.prepare_continuity()
        ssh = ("undeclared", digest(b"synthetic administrator policy with hybrid defaults"))
        before = self.compare()
        self.assertEqual(self.compare(recovery_expectation=pair, ssh_expectation=ssh), before)
        for pin in pair:
            self.assertNotIn(pin, json.dumps(before))
        for bad in ((route, image), (image, image), (image, digest(b"alternate route")),
                    (digest(b"unrelated disk"), route), (image,), (image, False),
                    [image, route], ("bad", route), False):
            with self.subTest(case=bad):
                self.reject(recovery_expectation=bad)
        self.reject(recovery_expectation=pair, baseline_sha256=None)
        self.reject(recovery_expectation=pair, trusted_key_sha256=None)
        self.reject(recovery_expectation=pair, ssh_expectation=("disabled", ssh[1]))

    def test_access_inventory_binds_hardening_and_every_recovery_route(self):
        expected = self.prepare_access_inventory()
        self.reject()  # Extra records cannot opt in or be silently ignored.
        report = self.compare(**expected)
        self.assertEqual(report["route_exports_compared"], 9)
        self.assertEqual(report["access_records_compared"], 9)
        self.assertEqual(report["cold_restores_compared"], 2)
        for key in ("ssh_negotiations_verified", "ssh_policy_change_authorized",
                    "native_installation_acceptance", "release_acceptance"):
            self.assertIs(report[key], False)
        for stage in ("preflight", *self.rows):
            with self.subTest(stage=stage):
                path = self.evidence / (stage + ".route")
                original = path.read_bytes()
                self.retain(path.name, original + b"changed")
                self.reject(**expected)
                self.retain(path.name, original)
        both = self.compare(**expected, unrelated_expectation=self.prepare_unrelated_exports())
        self.assertEqual((both["route_exports_compared"], both["unrelated_exports_compared"]), (9, 18))

    def test_access_inventory_requires_independent_approval_and_originals(self):
        expected = self.prepare_access_inventory()
        values = expected["access_inventory"]
        for missing in ("baseline_sha256", "trusted_key_sha256", "ssh_expectation", "recovery_expectation"):
            with self.subTest(missing=missing):
                self.reject(**(expected | {missing: None}))
        for bad in (values[::-1], values[:2], (values[0], values[0], values[2]), list(values),
                    (values[0], digest(b"other key inventory"), values[2]), (None, *values[1:])):
            with self.subTest(pins=bad):
                self.reject(**(expected | {"access_inventory": bad}))
        path = self.evidence / "final_restore.route"
        data = path.read_bytes()
        check = migration.build.check_build

        def substitute(*args, **kwargs):
            check(*args, **kwargs)
            path.unlink()
            self.retain(path.name, data)

        with patch.object(migration.build, "check_build", side_effect=substitute) as checked:
            self.reject(**expected)
            checked.assert_called_once()
        path.unlink()
        self.reject(**expected)
        path.symlink_to("initial.route")
        self.reject(**expected)

    def test_access_inventory_cli_withholds_private_inputs(self):
        expected = self.prepare_access_inventory()
        args = ["migration", "--first"]
        for key, value in self.inputs.items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        args.extend(["--ssh-expectation", *expected["ssh_expectation"],
                     "--recovery-expectation", *expected["recovery_expectation"]])
        values = expected["access_inventory"]
        option = ["--access-inventory", *values]
        private = (*values, *expected["recovery_expectation"], expected["ssh_expectation"][1],
                   "synthetic independent route", "final_restore.route")
        for extra, code in ((option, 0), (option[:-1], 2), (option + option, 2),
                            (["--access-inventory", *values[::-1]], 1)):
            self.check_private_cli(args + extra, code, private)

    def test_unrelated_exports_cover_interruption_and_both_restores(self):
        self.prepare_continuity()
        self.assertNotIn("unrelated_exports_compared", self.compare())
        pair = self.prepare_unrelated_exports()
        self.assertEqual(len(list(self.evidence.iterdir())), 122)
        self.reject()  # Extra evidence cannot silently select a stronger profile.
        report = self.compare(unrelated_expectation=pair,
                              recovery_expectation=(digest(b"synthetic backup image"),
                                                    digest(b"synthetic independent route")),
                              ssh_expectation=("undeclared", digest(b"synthetic administrator policy with hybrid defaults")))
        self.assertEqual(report["unrelated_exports_compared"], 18)
        self.assertEqual(report["cold_restores_compared"], 2)
        self.assertEqual(report["stages"][1]["status"], "interrupted")
        for key in ("native_installation_acceptance", "release_acceptance", "live_protection_verified"):
            self.assertIs(report[key], False)
        for pin in pair:
            self.assertNotIn(pin, json.dumps(report))
        for name in ("preflight.unrelated_config", "interrupted.unrelated_packages", "reloaded.unrelated_config",
                     "rebooted.unrelated_packages", "restored.unrelated_config", "final_restore.unrelated_packages"):
            with self.subTest(name=name):
                original = (self.evidence / name).read_bytes()
                self.retain(name, original + b"!")
                self.reject(unrelated_expectation=pair)
                self.retain(name, original)
        (self.evidence / "repeated.unrelated_config").unlink()
        self.reject(unrelated_expectation=pair)

    def test_unrelated_exports_require_signed_baseline_and_original_files(self):
        self.reject(unrelated_expectation=(digest(b"p"), digest(b"c")))
        self.prepare_continuity()
        pair = self.prepare_unrelated_exports()
        self.reject(unrelated_expectation=pair, baseline_sha256=None)
        self.reject(unrelated_expectation=pair, trusted_key_sha256=None)
        for bad in (pair[::-1], (pair[0], pair[0]), (digest(b"other"), pair[1]), (pair[0],), list(pair), False):
            with self.subTest(pair=bad):
                self.reject(unrelated_expectation=bad)
        path = self.evidence / "recovered.unrelated_packages"
        data = path.read_bytes()
        check = migration.build.check_build

        def substitute(*args, **kwargs):
            check(*args, **kwargs)
            path.unlink()
            self.retain(path.name, data)

        with patch.object(migration.build, "check_build", side_effect=substitute) as checked:
            self.reject(unrelated_expectation=pair)
            checked.assert_called_once()
        path.unlink()
        path.hardlink_to(self.evidence / "initial.unrelated_packages")
        self.reject(unrelated_expectation=pair)
        path.unlink()
        path.symlink_to("initial.unrelated_packages")
        self.reject(unrelated_expectation=pair)

    def test_unrelated_exports_cli_withholds_private_inventory(self):
        self.prepare_continuity()
        pins = self.prepare_unrelated_exports()
        args = ["migration", "--first"]
        for key, value in self.inputs.items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        option = ["--unrelated-expectation", *pins]
        for extra, code in ((option, 0), (option[:-1], 2), (option + option, 2),
                            (["--unrelated-expectation", *pins[::-1]], 1)):
            self.check_private_cli(args + extra, code, (*pins, "synthetic:other", "unrelated_packages"))

    def test_review_cli_refuses_ambiguous_evidence_inputs(self):
        self.prepare_continuity()
        image = digest(b"synthetic backup image")
        route = digest(b"synthetic independent route")
        args = ["migration", "--first"]
        for key, value in self.inputs.items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        option = ["--recovery-expectation", image, route]
        for extra, code in ((option, 0), (option[:-1], 2), (option + option, 2),
                            (["--recovery-expectation", route, image], 1),
                            (option + ["--revoked-key-sha256", digest(b"another key"),
                                       "--revoked-key-sha256", digest(b"third key")], 0)):
            self.check_private_cli(args + extra, code, (image, route))
        for name, value in self.inputs.items():
            if name != "first":
                key = "--" + name.replace("_", "-")
                with self.subTest(option=key):
                    self.check_private_cli(args + [key + "=" + str(value)], 2, (str(value),))

    def check_private_cli(self, args, code, private):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if code == 2:
                with self.assertRaises(SystemExit) as refused:
                    migration.main()
                self.assertEqual(refused.exception.code, 2)
            else:
                self.assertEqual(migration.main(), code)
        for value in private:
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        if code:
            self.assertEqual(out.getvalue(), "")
        else:
            report = json.loads(out.getvalue())
            self.assertEqual(report["cold_restores_compared"], 2)
            self.assertFalse(report["release_acceptance"])

    def test_continuity_rejects_resigned_drift_and_replay(self):
        self.prepare_continuity(declared=True)
        self.assertEqual(self.compare()["reviewed_approvals"], 2)
        for stage, key, value in (
            ("initial", "ssh_selection_declared", False),
            ("interrupted", "hybrid_policy", "prefer"),
            ("recovered", "ssh_hardening", "cis"),
            ("reloaded", "boot_sha256", self.rows["rebooted"]["boot_sha256"]),
            ("rebooted", "fresh_authenticated", 1),
            ("restored", "verified_unix_ms", self.rows["restored"]["observed_unix_ms"] + 1),
            ("repeated", "evidence_sha256", self.rows["recovered"]["evidence_sha256"]),
            ("final_restore", "restored_image_sha256", digest(b"other image")),
        ):
            with self.subTest(stage=stage, field=key):
                name = stage + ".access"
                raw = (self.evidence / name).read_bytes()
                changed = json.loads(raw) | {key: value}
                self.campaign["access_sha256"][stage] = self.retain(name, encode(changed))
                self.sign()
                self.reject()
                self.campaign["access_sha256"][stage] = self.retain(name, raw)
        for other in ("initial.session", "rebooted-ipv6-administrator.bin"):
            with self.subTest(other=other):
                replay = self.retain("repeated.session", (self.evidence / other).read_bytes())
                receipt = json.loads((self.evidence / "repeated.access").read_bytes())
                receipt["session_sha256"] = replay
                self.campaign["access_sha256"]["repeated"] = self.retain("repeated.access", encode(receipt))
                self.sign()
                self.reject()

    def test_continuity_requires_restore_proof_and_unchanged_exports(self):
        self.prepare_continuity()
        for name in ("preflight.ssh_trust", "interrupted.hardening", "rebooted.ssh_keys",
                     "reloaded.ssh_policy", "final_restore.config"):
            with self.subTest(name=name):
                raw = (self.evidence / name).read_bytes()
                self.retain(name, raw + b"!")
                self.reject()
                self.retain(name, raw)
        proof = json.loads((self.evidence / "restore.bin").read_bytes())
        for changes in (dict(restore_verified=False), dict(image_sha256=digest(b"other image")),
                        dict(backup_verified_unix_ms=proof["restore_verified_unix_ms"])):
            with self.subTest(field=next(iter(changes))):
                pin = self.retain("restore.bin", encode(proof | changes))
                self.campaign["history"]["restore_proof_sha256"] = pin
                self.sign()
                self.reject()

    def test_continuity_rechecks_private_inputs_after_capture(self):
        self.prepare_continuity()
        path = self.evidence / "final_restore.ssh_policy"
        data = path.read_bytes()
        check = migration.build.check_build

        def substitute(*args, **kwargs):
            check(*args, **kwargs)
            path.unlink()
            self.retain(path.name, data)

        with patch.object(migration.build, "check_build", side_effect=substitute) as checked:
            self.reject()
            checked.assert_called_once()
        path.unlink()
        path.symlink_to("initial.ssh_policy")
        self.reject()

    def test_signed_review_and_redaction(self):
        report = self.compare()
        self.assertEqual(report["schema"], "syswarden.migration-comparison.v2")
        self.assertTrue(report["review_signature_verified"] and report["preview_only"])
        self.assertEqual(report["reviewed_approvals"], 2)
        self.assertFalse(report["native_installation_acceptance"] or report["release_acceptance"])
        for secret in (self.inputs["trusted_key_sha256"], self.campaign["repeat_approval_sha256"],
                       self.approval["host_sha256"], str(self.evidence), self.repeat["restored_sha256"]):
            self.assertNotIn(secret.encode(), encode(report))

    def test_external_trust_required_and_no_fallback(self):
        self.reject(trusted_key_sha256=None)
        self.reject(trusted_key_sha256="b" * 64)
        self.reject(revoked_key_sha256=(self.inputs["trusted_key_sha256"],))
        self.reject(revoked_key_sha256=("malformed",))
        self.campaign["schema"] = migration.SCHEMA
        del self.campaign["repeat_approval_sha256"]
        self.reject(evidence_sha256=self.repin())
        self.reject(evidence_sha256=self.repin(), trusted_key_sha256=None, revoked_key_sha256=("a" * 64,))
        self.reject(evidence_sha256=self.repin(), trusted_key_sha256=None)

    def test_renewal_binds_both_channel_and_review_time(self):
        previous = self.origin.parent / "checkpoint"
        previous.mkdir(mode=0o700)
        prior_pin = self.issue(self.first, previous)
        newer = replace(self.first, sequence=2, issued_at=int(time.time()) - 1)
        self.inputs.update(first=False, previous=previous, previous_sha256=prior_pin,
                           channel_sha256=self.issue(newer, self.latest))
        self.reject()
        self.sign()
        self.reject()
        self.sign(reviewed_ms=time.time_ns() // 1_000_000)
        self.reject(previous=Path("relative"))
        self.reject(previous_sha256="d" * 64)
        self.assertEqual(self.compare()["channel_sequence"], 2)

    def test_reviewer_does_not_replace_operator_approval(self):
        for record, key, value in (
            (self.approval, "scope", "repeat-after-restore"),
            (self.approval, "maintenance_authorized", 1),
            (self.approval, "host_sha256", "e" * 64),
            (self.approval, "approved_unix_ms", self.approval["approved_unix_ms"] - 1),
            (self.approval, "expires_unix_ms", self.rows["restored"]["observed_unix_ms"]),
            (self.repeat, "restored_sha256", self.rows["initial"]["evidence_sha256"]),
            (self.repeat, "approved_unix_ms", self.approval["expires_unix_ms"] - 1),
            (self.repeat, "approved_unix_ms", self.rows["repeated"]["earliest_unix_ms"]),
            (self.repeat, "expires_unix_ms", self.rows["final_restore"]["observed_unix_ms"]),
            (self.repeat, "reboot_authorized", False),
            (self.repeat, "restore_authorized", False),
            (self.repeat, "package_sha256", self.approval["source_sha256"]),
            (self.repeat, "backup_sha256", "b" * 64),
        ):
            with self.subTest(scope=record["scope"], field=key):
                original = record[key]
                record[key] = value
                self.sign()
                self.reject()
                record[key] = original

    def test_cannot_repin_substitute_predecessor_or_reuse_receipts(self):
        pin = self.retain(migration.SOURCE, b"other predecessor")
        self.campaign["source_sha256"] = self.approval["source_sha256"] = self.repeat["source_sha256"] = pin
        for stage in ("initial", "restored", "final_restore"):
            self.rows[stage]["deb_sha256"] = pin
        self.sign()
        self.reject()
        data = source_fixture()
        pin = self.retain(migration.SOURCE, data)
        self.campaign["source_sha256"] = self.approval["source_sha256"] = self.repeat["source_sha256"] = pin
        for stage in ("initial", "restored", "final_restore"):
            self.rows[stage]["deb_sha256"] = pin
        self.rows["rebooted"]["evidence_sha256"] = self.retain("rebooted.log", encode(self.repeat))
        self.sign()
        self.reject()

    def test_changes_after_open_and_exclusive_expiry(self):
        check = migration.build.check_build
        path = self.evidence / "repeat-approval.bin"
        before = path.read_bytes()

        def change(*args, **kwargs):
            check(*args, **kwargs)
            path.unlink()
            self.retain(path.name, before)

        with patch.object(migration.build, "check_build", side_effect=change) as checked:
            self.reject()
            checked.assert_called_once()
        start = time.time_ns()
        expiry = start // 1_000_000 + 30000
        self.sign(expires_ms=expiry)
        with patch.object(migration.time, "time_ns", side_effect=[start, start, start, expiry * 1_000_000]):
            self.reject()

    def test_cli_trust_revocation_and_usage_privacy(self):
        args = ["migration", "--first"]
        for key, value in self.inputs.items():
            if key != "first":
                args.extend(["--" + key.replace("_", "-"), str(value)])
        for expected in (0, 1):
            if expected:
                args.extend(["--revoked-key-sha256", self.inputs["trusted_key_sha256"]])
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(migration.main(), expected)
            if expected:
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(err.getvalue(), "Private migration comparison failed. No result issued.\n")
            else:
                self.assertTrue(json.loads(out.getvalue())["review_signature_verified"])
        err = io.StringIO()
        with patch.object(sys, "argv", args + ["private-value"]), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as refused:
                migration.main()
        self.assertEqual(refused.exception.code, 2)
        self.assertEqual(err.getvalue(), "Invalid migration review arguments.\n")


if __name__ == "__main__":
    unittest.main()
