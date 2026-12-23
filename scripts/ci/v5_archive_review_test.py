"""Exercise signed updater verification and six synthetic container/export pairs.

Native cryptographic and header verifiers are test doubles. Only the ephemeral
updater signature is real. No member is installed and no hook is run.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import unittest
from unittest.mock import patch

if __package__:
    from . import native_package_identity_evidence_test as fixtures
    from . import v5_archive_review as archives
    from . import v5_archive_rpm_test as rpm
    from . import v5_archive_tar_test as tar
    from .v5_delivery_review_test import DeliveryFixture, delivery, encode, synthetic_bundle, write
else:
    import native_package_identity_evidence_test as fixtures
    import v5_archive_review as archives
    import v5_archive_rpm_test as rpm
    import v5_archive_tar_test as tar
    from v5_delivery_review_test import DeliveryFixture, delivery, encode, synthetic_bundle, write


def _entries(family):
    elf = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"
    entries = [("opt/syswarden/signatures.json", stat.S_IFREG | 0o644, b'{"fixture":true}\n')]
    for binary in ("syswarden-cli", "syswarden-core", "syswarden-tui"):
        entries.append(("opt/syswarden/bin/" + binary, stat.S_IFREG | 0o755,
                        elf + binary.encode() + family.encode()))
    return entries


def _containers(case, entries_for=_entries, *, coordinate_entries=None):
    for coordinate in case.coordinates:
        name = coordinate.package_name
        version = coordinate.version
        entries = coordinate_entries(coordinate) if coordinate_entries else entries_for(coordinate.family)
        if coordinate.family == "deb":
            signed = unsigned = tar.deb(entries, name, version)
        elif coordinate.family == "rpm":
            unsigned = rpm.rpm_fixture(entries, name=name, version=version, signature=b"before")
            signed = rpm.rpm_fixture(entries, name=name, version=version, signature=b"after")
        else:
            key = Path(case.keys["apk"]["public_key"]).name
            epoch = fixtures.SOURCE_DATE_EPOCH
            signed = tar.apk(entries, name, version, key=key, epoch=epoch)
            prefix = tar.apk_prefix(key, epoch, b"s" * 512)
            case.assertTrue(signed.startswith(prefix))
            unsigned = signed[len(prefix):]
        original = case.unsigned / coordinate.filename
        package = case.packages / coordinate.filename
        original.write_bytes(unsigned)
        package.write_bytes(signed)
        path = case.proofs / coordinate.verification_name
        proof = json.loads(path.read_bytes())
        proof["package"] = fixtures.record(package)
        fixtures.write_json(path, proof)
        if coordinate.family == "rpm":
            path = case.proofs / coordinate.rpm_proof_name
            proof = json.loads(path.read_bytes())
            proof["unsigned"]["file"] = fixtures.record(original)
            proof["signed"]["file"] = fixtures.record(package)
            fixtures.write_json(path, proof)
    case.refresh_checksums()
    case.reseal()


class ArchiveFixture(DeliveryFixture):
    @classmethod
    def bundle(cls):
        return synthetic_bundle(cls.release, cls.commit, prepare=_containers)

    @classmethod
    def controls(cls, tree, coordinate):
        name = coordinate.package_name
        version = coordinate.version
        if coordinate.family == "deb":
            entries = tar.deb_controls(name, version)
        elif coordinate.family == "rpm":
            entries = [("rpm-header", stat.S_IFREG | 0o600, rpm.rpm_header(name=name, version=version))]
        else:
            entries = tar.apk_controls(_entries("apk"), name, version)
        (tree / "control").mkdir(mode=0o700)
        for path, mode, content in entries:
            target = tree / "control" / path
            target.write_bytes(content)
            target.chmod(stat.S_IMODE(mode))


class ArchiveReviewTests(ArchiveFixture, unittest.TestCase):
    def test_explicit_mode_checks_every_package_and_preserves_selection(self):
        for family, installation, selected in (
            ("deb", "fresh", "syswarden-base_5.00.0_amd64.deb"),
            ("rpm", "syswarden", "syswarden-5.00.0-1.x86_64.rpm"),
            ("apk", "syswarden-base", "syswarden-base_5.00.0_x86_64.apk"),
        ):
            with self.subTest(family=family):
                baseline = self.review(family=family, installation=installation)
                actual = self.review(family=family, installation=installation, compare_archives=True)
                self.assertEqual(actual, baseline | {"schema": archives.SCHEMA})
                self.assertNotEqual(baseline["schema"], actual["schema"])
                self.assertEqual(actual["selected"], selected)
                self.assertEqual(len(actual["packages"]), 6)
                self.assertTrue(actual["updater_signature_verified"] and actual["preview_only"])
                for key in ("native_signatures_rechecked", "publishing", "native_installation_acceptance",
                            "release_acceptance"):
                    self.assertFalse(actual[key])
        with self.assertRaises(ValueError):
            self.review(compare_archives=1)

    def test_independently_repinned_incomplete_or_divergent_exports(self):
        for filename, member, change in (
            ("syswarden_5.00.0_amd64.deb", "control/prerm", "omit"),
            ("syswarden-base_5.00.0_amd64.deb", "control/postinst", "bytes"),
            ("syswarden-5.00.0-1.x86_64.rpm", "control/rpm-header", "bytes"),
            ("syswarden-base-5.00.0-1.x86_64.rpm", "opt/syswarden/extra", "extra"),
            ("syswarden_5.00.0_x86_64.apk", "opt/syswarden/signatures.json", "mode"),
            ("syswarden-base_5.00.0_x86_64.apk", "control/.post-upgrade", "omit"),
        ):
            with self.subTest(filename=filename):
                tree = self.directory / "payloads" / filename
                path = tree / member
                before = path.read_bytes() if path.exists() else None
                mode = stat.S_IMODE(path.stat().st_mode) if before else None
                if change == "omit":
                    path.unlink()
                elif change == "mode":
                    path.chmod(0o600)
                else:
                    path.write_bytes(b"fixture")
                plan = json.loads(self.plan.read_bytes())
                payload = plan["payloads"][filename]
                payload["tree_sha256"] = delivery.v5_package_payload.review_payload(
                    tree, payload["executables"])["tree_sha256"]
                pin = write(self.plan, encode(plan))
                # Both the archive pin and the export pin are individually
                # valid. The selected package may be completely unaffected.
                self.assertTrue(self.review(plan_sha256=pin)["updater_signature_verified"])
                with self.assertRaisesRegex(ValueError, "archive comparison failed"):
                    self.review(plan_sha256=pin, compare_archives=True)
                if before is None:
                    path.unlink()
                else:
                    path.write_bytes(before)
                    path.chmod(mode)
                self.plan.write_bytes((self.snapshot / "review.json").read_bytes())

    def test_transformation_claims_recomputed_from_bytes(self):
        headers = self.directory / "headers.json"
        for field, attr, subkey in (
            ("rpm_transformations", "preserved_content", "main_header_sha256"),
            ("apk_transformations", "signature_prefix", "sha256"),
            ("apk_transformations", "unsigned", "sha256"),
            ("apk_transformations", "signature_sha256", None),
        ):
            with self.subTest(attribute=attr):
                evidence = json.loads((self.snapshot / "headers.json").read_bytes())
                row = evidence["native_signatures"][field][-1]
                if subkey:
                    row[attr][subkey] = "d" * 64
                else:
                    row[attr] = "d" * 64
                plan = json.loads(self.plan.read_bytes())
                plan["headers_sha256"] = write(headers, encode(evidence))
                pin = write(self.plan, encode(plan))
                with self.assertRaisesRegex(ValueError, "archive comparison failed"):
                    self.review(plan_sha256=pin, compare_archives=True)

    def test_updater_refusal_precedes_parsing_and_late_asset_change_stops_review(self):
        signature = self.assets / delivery.SIGNATURE
        original = signature.read_bytes()
        signature.write_bytes(b"A" * 86 + b"==\n")
        with patch.object(archives, "compare") as compare, self.assertRaises(subprocess.SubprocessError):
            self.review(compare_archives=True)
        compare.assert_not_called()
        signature.write_bytes(original)
        check = archives.compare

        def replace(*args):
            check(*args)
            signature.write_bytes(original + b" ")

        with patch.object(archives, "compare", side_effect=replace), self.assertRaises(RuntimeError):
            self.review(compare_archives=True)

    def test_late_control_edit_and_interrupted_copy_require_a_complete_retry(self):
        check = archives.compare
        control = self.directory / "payloads/syswarden_5.00.0_amd64.deb/control/prerm"
        original = control.read_bytes()

        def change(*args):
            check(*args)
            control.write_bytes(b"changed")

        with patch.object(archives, "compare", side_effect=change), self.assertRaises(ValueError):
            self.review(compare_archives=True)
        control.write_bytes(original)
        unselected = self.assets / "syswarden-base_5.00.0_x86_64.apk"
        data = unselected.read_bytes()
        unselected.write_bytes(data[:-1])
        with patch.object(archives, "compare") as compare, self.assertRaises(ValueError):
            self.review(compare_archives=True)
        compare.assert_not_called()
        unselected.write_bytes(data)
        self.assertEqual(self.review(compare_archives=True)["schema"], archives.SCHEMA)

    def test_retired_destination_stops_review_before_decoding(self):
        hook = self.directory / "payloads/syswarden-base_5.00.0_x86_64.apk/control/.pre-install"
        hook.write_bytes(b"/api/v" + b"2/re" + b"port")
        with patch.object(archives, "compare") as compare, self.assertRaisesRegex(ValueError, "inventory rejected"):
            self.review(compare_archives=True)
        compare.assert_not_called()

    def test_cli_success_and_private_failure(self):
        args = ["review", "--compare-archives", "--repository", str(self.repository),
                "--directory", str(self.directory), "--release", self.release, "--commit", self.commit,
                "--plan-sha256", self.pin, "--family", "deb", "--installation", "fresh"]
        for status in (0, 1):
            if status:
                (self.assets / "syswarden_5.00.0_x86_64.apk").write_bytes(b"private-input")
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(delivery.main(), status)
            if status:
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(err.getvalue(), "Package review failed. No delivery inventory was authorized.\n")
            else:
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(json.loads(out.getvalue())["schema"], archives.SCHEMA)


if __name__ == "__main__":
    unittest.main()
