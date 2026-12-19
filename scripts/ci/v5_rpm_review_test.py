"""A signed synthetic migration record with genuine, inert Go executables.

The updater and historical reviewer each use their own ephemeral Ed25519
key. The native package signatures and all host observations are fixtures.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_rpm_review as review
    from .v5_archive_review_test import _entries
    from .v5_archive_rpm_test import rpm_fixture
    from .v5_delivery_review_test import digest, encode, write
    from .v5_migration_filter_test import filter_fixture
    from .v5_migration_review_test import CandidateFixture
    from .v5_migration_seal_test import make_seal
    from .v5_rpm_firewall_test import interop_fixture
    from .v5_rpm_history_test import PREREQUISITE_LABELS, synthetic_history
else:
    import v5_rpm_review as review
    from v5_archive_review_test import _entries
    from v5_archive_rpm_test import rpm_fixture
    from v5_delivery_review_test import digest, encode, write
    from v5_migration_filter_test import filter_fixture
    from v5_migration_review_test import CandidateFixture
    from v5_migration_seal_test import make_seal
    from v5_rpm_firewall_test import interop_fixture
    from v5_rpm_history_test import PREREQUISITE_LABELS, synthetic_history


def original():
    return rpm_fixture(_entries("rpm")).replace(b"5.00.0\0", b"4.10.4\0", 1)


class RPMFixture(CandidateFixture):
    binary_family = "rpm"

    def retain(self, name, data):
        file = self.evidence / name
        pin = write(file, data)
        file.chmod(0o600)
        return pin

    def sign(self, raw=None, **options):
        inputs = self.inputs
        inputs["evidence_sha256"] = self.retain("campaign.json", encode(self.campaign) if raw is None else raw)
        latest = self.campaign["history"]["observations"][-1]["observed_unix_ms"]
        doc, signature, key, pin = make_seal(
            evidence_sha256=inputs["evidence_sha256"], binding_sha256=inputs["binding_sha256"],
            channel_sha256=inputs["channel_sha256"], commit=self.commit, latest_ms=latest, **options,
        )
        self.retain("review-seal.json", doc)
        self.retain("review-seal.sig", signature)
        self.retain("reviewer.der", key)
        inputs["trusted_key_sha256"] = pin

    def native_return(self, timeline, prefix, before, stopped, returned):
        """Generate the selected native fields and sign the controller challenge."""
        def keep(key, document):
            data = encode(document)
            pin = self.retain(prefix + key + ".bin", data)
            column = key.replace("-", "_") + "_sha256"
            history_key = prefix.replace("-", "_") + column
            old = timeline[history_key]
            timeline[history_key] = pin
            for row in timeline["observations"]:
                if row.get(column) == old:
                    row[column] = pin
            return data

        def openssl(*args):
            return subprocess.check_output(
                ["/usr/bin/openssl", *args], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
            )

        def artifact(row):
            return dict(version=row["release"], artifact=dict(
                package_name="syswarden", format="rpm", os="linux", architecture="amd64",
                filename="syswarden-" + row["release"][1:] + "-1.x86_64.rpm", sha256=row["rpm_sha256"],
            ))

        cli = digest((self.root / "syswarden-cli").read_bytes())
        cold = digest(b"synthetic protection")
        with tempfile.TemporaryDirectory() as work:
            private = Path(work) / "controller"
            message = Path(work) / "challenge"
            openssl("genpkey", "-algorithm", "Ed25519", "-out", private)
            key = openssl("pkey", "-in", private, "-pubout", "-outform", "DER")[-32:]
            ordinary = keep("ordinary", dict(
                schema="syswarden-rpm-rescue-preparation/v5", source_runtime_mode="inactive",
                execution_authorized=False, runtime_activation_pending=True, cold_protection_sha256=cold,
                controller_session_sha256=digest(key), required_boot_sequence=["ordinary", "stopped-target-rescue",
                                                                             "cold-return"],
                machine=dict(machine_sha256=before["host_sha256"], root_filesystem_sha256=before["root_filesystem_sha256"],
                             boot_sha256=before["boot_sha256"]),
                native=dict(source=artifact(before), candidate=artifact(returned), candidate_cli_sha256=cli),
            ))
            phases = (("candidate", "pre-install"), ("candidate", "post-install"),
                      ("source", "pre-remove"), ("source", "post-remove"))
            keep("stopped-scope", dict(
                schema="syswarden-rpm-rescue-scope-check/v3", execution_authorized=False,
                ordinary_sha256=digest(ordinary), rescue_boot_sha256=stopped["boot_sha256"],
                scriptlets=[dict(role=r, phase=p, sha256=digest(p.encode())) for r, p in phases],
            ))
            execution = keep("execution", dict(
                schema="syswarden-native-update-execution/v1", mode="stopped-target", package_name="syswarden",
                format="rpm", source_artifact_sha256=before["rpm_sha256"], candidate_artifact_sha256=returned["rpm_sha256"],
                candidate_cli_sha256=cli, runtime_activation_pending=True, preparation_sha256=digest(ordinary),
            ))
            files = {f: digest(f.encode()) for f in sorted(review.storage.native._JOURNAL)}
            files["execution-plan.json"] = digest(execution)
            pending = keep("pending", dict(
                candidate_sha256=returned["rpm_sha256"], execution=digest(execution), files=files,
                ordinary_sha256=digest(ordinary), rescue_boot_sha256=stopped["boot_sha256"],
                schema="syswarden-rpm-rescue-pending/v1", scope_sha256=stopped["stopped_scope_sha256"],
            ))
            request = ":".join((
                "syswarden-local-rpm-rescue-return/v1", "return", before["host_sha256"],
                before["root_filesystem_sha256"], returned["boot_sha256"], before["rpm_sha256"],
                returned["rpm_sha256"], stopped["stopped_scope_sha256"], digest(execution),
                digest(pending), cold, digest(b"synthetic nonce"),
            )) + "\n"
            message.write_bytes(request.encode())
            signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", message)
            keep("closure", dict(
                schema="syswarden-rpm-rescue-return-closed/v1", execution_sha256=digest(execution),
                mode="stopped-target", runtime_activation_pending=True, pending_sha256=digest(pending),
                ordinary_review=base64.b64encode(ordinary).decode(), cold_protection_sha256=cold,
                controller_request=request, controller_response=key.hex() + " " + signature.hex() + "\n",
            ))

    def setUp(self):
        super().setUp()
        self.published = (review.storage.SOURCE_BYTES, review.storage.SOURCE_SHA256)
        self.enterContext(patch.multiple(review.storage, SOURCE_BYTES=len(original()), SOURCE_SHA256=digest(original())))
        self.evidence = self.directory.parent / "rpm-history"
        self.evidence.mkdir(mode=0o700)
        package = digest((self.assets / review.storage.TARGET).read_bytes())
        pins = dict(source_sha256=self.retain(review.storage.SOURCE, original()),
                    host_sha256=digest(b"host"), baseline_sha256=self.retain("baseline.bin", b"synthetic:baseline"))
        timeline = synthetic_history(**pins, package_sha256=package, now_ms=time.time_ns() // 1_000_000)
        for name, label in PREREQUISITE_LABELS.items():
            self.retain(name, ("synthetic:" + label).encode())
        rows = timeline["observations"]
        self.native_return(timeline, "", rows[0], rows[2], rows[3])
        self.native_return(timeline, "repeat-", rows[6], rows[7], rows[8])
        windows = []
        for record in timeline["observations"]:
            stage = record["stage"]
            self.retain(stage + ".log", ("synthetic:" + stage).encode())
            if stage in review.history.V5_STAGES:
                self.retain(stage + ".config", b"synthetic:migrated config")
                windows.append((stage, record["earliest_unix_ms"], record["observed_unix_ms"]))
        filters = filter_fixture(windows)
        for item in filters:
            for family in ("ipv4", "ipv6"):
                for kind in ("allowed", "blocked", "administrator"):
                    label = f'{item["stage"]} {family} {kind}'
                    self.retain(label.replace(" ", "-") + ".bin", ("synthetic filter " + label).encode())
        interop, files = interop_fixture(windows, filters)
        for name, data in files.items():
            self.retain(name, data)
        self.campaign = dict(schema=review.SCHEMA, commit=self.commit, binding_sha256=self.options["binding_sha256"],
                             inventory_sha256=self.first.inventory_sha256, go_version="go1.26.12",
                             history=timeline, filters=filters, interop=interop, **pins)
        self.inputs = dict(repository=self.repository, directory=self.directory, support=self.support,
                           origin=self.origin, evidence=self.evidence, commit=self.commit,
                           binding_sha256=self.options["binding_sha256"], channel_sha256=self.channel_pin, first=True)
        self.sign()

    def compare(self, **edits):
        return review.review(**(self.inputs | edits))

    def reject(self, **edits):
        with self.assertRaisesRegex(ValueError, "^private RPM comparison rejected$"):
            self.compare(**edits)


class RPMReviewTests(RPMFixture, unittest.TestCase):
    def test_signed_comparison_retains_gaps_and_limits_disclosure(self):
        report = self.compare()
        self.assertEqual(report["schema"], "syswarden.rpm-migration-comparison.v1")
        self.assertEqual(report["package"], "syswarden-5.00.0-1.x86_64.rpm")
        self.assertEqual(report["retained_records_compared"], 147)
        self.assertEqual(len(list(self.evidence.iterdir())), 151)
        self.assertEqual(report["controller_returns_verified"], 2)
        self.assertIs(report["runtime_activation_verified"], False)
        self.assertEqual(report["archives_compared"], 6)
        self.assertEqual(report["build_records_compared"], 3)
        self.assertEqual(report["historical_filter_samples"], 4)
        self.assertEqual([x["stage"] for x in report["stages"] if x["status"] != "verified"],
                         ["interrupted", "offline_recovery", "repeat_rescue"])
        for flag in ("review_signature_verified", "updater_signature_verified", "preview_only"):
            self.assertIs(report[flag], True)
        for flag in ("native_signatures_rechecked", "toolchain_accepted", "live_protection_verified",
                     "native_installation_acceptance", "release_acceptance", "publishing"):
            self.assertIs(report[flag], False)
        text = encode(report)
        for secret in (self.campaign["host_sha256"], self.campaign["baseline_sha256"], str(self.evidence),
                       self.inputs["trusted_key_sha256"], self.campaign["history"]["backup_sha256"],
                       self.campaign["filters"][0]["receipt"], "reviewer.der", "synthetic:"):
            self.assertNotIn(secret.encode(), text)

    def test_reviewer_cannot_use_an_updater_key(self):
        public = subprocess.check_output(["openssl", "pkey", "-in", self.key, "-pubout", "-outform", "DER"])
        self.assertRaises(ValueError, review.private._separate_reviewer, self.repository, self.commit, public)
        self.assertNotEqual(public, (self.evidence / "reviewer.der").read_bytes())

    def test_history_can_be_reviewed_against_a_renewed_channel(self):
        previous = self.origin.parent / "checkpoint"
        previous.mkdir(mode=0o700)
        prior_pin = self.issue(self.first, previous)
        newer = replace(self.first, sequence=2, issued_at=self.first.issued_at + 1)
        self.inputs.update(first=False, previous=previous, previous_sha256=prior_pin,
                           channel_sha256=self.issue(newer, self.latest))
        self.reject()
        self.sign()
        self.reject(previous_sha256="b" * 64)
        self.reject(previous=str(previous))
        self.reject(previous=Path("relative"))
        self.assertEqual(self.compare()["channel_sequence"], 2)

    def test_review_cannot_predate_channel_issue(self):
        newer = replace(self.first, issued_at=int(time.time()) - 1)
        self.inputs.update(channel_sha256=self.issue(newer, self.latest))
        self.sign()
        self.reject()
        self.sign(reviewed_ms=time.time_ns() // 1_000_000)
        self.assertTrue(self.compare()["preview_only"])

    def test_require_independent_approval_before_archive_review(self):
        with patch.object(review.mirror, "rehearse") as origin:
            self.reject(revoked_key_sha256=(self.inputs["trusted_key_sha256"],))
            for field in ("trusted_key_sha256", "channel_sha256", "binding_sha256", "evidence_sha256", "commit"):
                self.reject(**{field: "c" * len(self.inputs[field])})
            path = self.evidence / "review-seal.sig"
            signature = path.read_bytes()
            path.write_bytes(bytes(len(signature)))
            self.reject()
            path.write_bytes(signature)
            malformed = encode(self.campaign).replace(b'{"schema":', b'{"schema":"other","schema":', 1)
            self.sign(malformed)
            self.reject()
            origin.assert_not_called()

    def test_retained_bytes_are_indispensable(self):
        for name in ("repeat-execution.bin", "offline_recovery.log", "recovered.config", "initial-runtime.bin",
                     "rebooted-ipv6-backend-reply.bin", "repeated-ipv4-destination-ban.bin",
                     "reloaded-ipv4-administrator.bin", "final_restore.log", review.storage.SOURCE):
            with self.subTest(name=name):
                path = self.evidence / name
                original_bytes = path.read_bytes()
                path.write_bytes(original_bytes + b"!")
                self.reject()
                path.write_bytes(original_bytes)

    def test_new_signature_cannot_cover_a_contradiction(self):
        data = encode(self.campaign)
        for key, value in (("go_version", "go1.27.1"), ("inventory_sha256", "f" * 64)):
            self.campaign[key] = value
            self.sign()
            self.reject()
            self.campaign = json.loads(data)
        self.campaign["interop"]["observations"][1]["ipv6"]["private-source"]["result"] = "delivered"
        self.sign()
        self.reject()
        self.campaign = json.loads(data)
        self.campaign["history"]["repeat_authorization"]["reboot_authorized"] = False
        self.sign()
        self.reject()

    def test_legacy_reporting_cannot_return_in_text_exports(self):
        row = self.campaign["history"]["observations"][-1]
        row["evidence_sha256"] = self.retain("final_restore.log", b"/api/v" + b"2/re" + b"port")
        self.sign()
        self.reject()

    def test_late_substitution_revokes_comparison(self):
        check = review.build.check_build
        for path in (self.version / review.storage.TARGET, self.latest / "channel.json",
                     self.evidence / "reviewer.der", self.evidence / "initial-bindings.bin"):
            with self.subTest(name=path.name):
                saved = path.read_bytes()

                def change(*args, **kwargs):
                    check(*args, **kwargs)
                    path.write_bytes(b"replaced")

                with patch.object(review.build, "check_build", side_effect=change):
                    self.reject()
                path.write_bytes(saved)

    def test_return_links_signatures_and_activation_boundary(self):
        rows = self.campaign["history"]["observations"]
        for prefix, before, stopped, returned in (("", 0, 2, 3), ("repeat-", 6, 7, 8)):
            data = {key: (self.evidence / (prefix + key + ".bin")).read_bytes()
                    for key in ("ordinary", "stopped-scope", "execution", "pending", "closure")}
            controller = json.loads(data["closure"])["controller_response"]
            checks = dict(cli=digest((self.root / "syswarden-cli").read_bytes()),
                          reviewer=self.inputs["trusted_key_sha256"])

            def verify(**changes):
                review.storage.native.check_return(data | changes, rows[before], rows[stopped],
                                                   rows[returned], **checks)

            verify()
            for key, field, invalid in (
                ("ordinary", "execution_authorized", True),
                ("stopped-scope", "rescue_boot_sha256", rows[before]["boot_sha256"]),
                ("stopped-scope", "scriptlets", []),
                ("execution", "mode", "active"),
                ("pending", "files", {}),
                ("pending", "execution", "c" * 64),
                ("pending", "scope_sha256", "d" * 64),
                ("closure", "pending_sha256", "c" * 64),
                ("closure", "runtime_activation_pending", False),
                ("closure", "ordinary_review", ""),
                ("closure", "controller_request", "unknown\n"),
            ):
                with self.subTest(prefix=prefix, field=field), self.assertRaises(ValueError):
                    verify(**{key: encode(json.loads(data[key]) | {field: invalid})})
            # A signed review of a modified transcript cannot replace the controller signature.
            altered = json.loads(data["closure"])
            altered["controller_response"] = controller[:65] + "0" * 128 + "\n"
            new = self.retain(prefix + "closure.bin", encode(altered))
            self.campaign["history"][prefix.replace("-", "_") + "closure_sha256"] = new
            rows[returned]["closure_sha256"] = new
            self.sign()
            self.reject()
            pin = self.retain(prefix + "closure.bin", data["closure"])
            self.campaign["history"][prefix.replace("-", "_") + "closure_sha256"] = pin
            rows[returned]["closure_sha256"] = pin
            self.sign()
            self.assertTrue(self.compare()["preview_only"])

    def test_source_pins_match_the_published_manifest(self):
        sums = Path(__file__).resolve().parents[2] / "docs/releases/v4.10.4/RELEASE_SHA256SUMS.txt"
        self.assertIn(self.published[1] + "  " + review.storage.SOURCE, sums.read_text().splitlines())
        self.assertEqual(self.published[0], 17_303_647)
        with patch.object(review.storage, "SOURCE_BYTES", len(original()) + 1):
            self.reject()

    def test_reapproved_reference_cannot_hide_a_different_rpm(self):
        alternate = original().replace(b"exit 0", b"exit 1", 1)
        self.assertNotEqual(alternate, original())
        self.assertEqual(len(alternate), len(original()))
        review.storage.check_identity(alternate, "v4.10.4")
        bad = self.retain(review.storage.SOURCE, alternate)
        self.campaign["source_sha256"] = bad
        facts = self.campaign["history"]
        for name in ("authorization", "repeat_authorization"):
            facts[name]["source_sha256"] = bad
        for row in facts["observations"]:
            if row["stage"] in review.history.V4_STAGES:
                row["rpm_sha256"] = bad
        rows = facts["observations"]
        self.native_return(facts, "", rows[0], rows[2], rows[3])
        self.native_return(facts, "repeat-", rows[6], rows[7], rows[8])
        self.sign()
        self.reject()
        with patch.object(review.storage, "SOURCE_SHA256", bad):
            self.assertTrue(self.compare()["preview_only"])

    def test_no_result_after_expiry_or_clock_rollback(self):
        start = time.time_ns() // 1_000_000
        self.sign(reviewed_ms=start - 1, expires_ms=start + 100)
        clock = type("Clock", (), {})()
        for end in (start - 1, start + 100):
            times = iter((start, end))
            clock.time_ns = lambda: next(times) * 1_000_000
            with patch.object(review, "time", clock):
                self.reject()

    def test_command_has_one_report_or_a_fixed_refusal(self):
        args = ["rpm-review", "--first"]
        for name, value in self.inputs.items():
            if name != "first":
                args.extend(["--" + name.replace("_", "-"), str(value)])
        for expected in (0, 1):
            if expected:
                self.retain("extra-private-record", b"extra")
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(review.main(), expected)
            if expected:
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "Private RPM comparison failed. No result issued.\n")
            else:
                self.assertEqual(json.loads(stdout.getvalue())["schema"], review.RESULT)
                self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
