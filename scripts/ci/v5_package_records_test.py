"""Exercise the actual combined writer with synthetic package and verifier fixtures."""

from __future__ import annotations

import hashlib
import json
import unittest
from unittest import mock

try:
    from scripts.ci import native_package_identity_evidence_test as fixtures
    from scripts.ci import v5_package_records as records
except ModuleNotFoundError:
    import native_package_identity_evidence_test as fixtures
    import v5_package_records as records


def synthetic_bundle(release: str = fixtures.RELEASE, commit: str = fixtures.RELEASE_SHA,
                     *, prepare=None) -> tuple[bytes, dict[str, bytes]]:
    """Return exact writer output and six synthetic packages plus two detached fixtures."""
    with mock.patch.multiple(fixtures, RELEASE=release, RELEASE_SHA=commit):
        case = fixtures.IdentityEvidenceTests()
        try:
            case.setUp()
            if prepare is not None:
                prepare(case)
            report = case.header_report(case.packages)
            output = case.root / "combined.json"
            with mock.patch.object(fixtures.evidence, "_signed_header_report", return_value=(report, "1.26.12")):
                case.write_combined(output)
            names = [c.filename for c in case.coordinates]
            names.extend(c.filename + ".asc" for c in case.coordinates if c.family == "deb")
            return output.read_bytes(), {name: (case.packages / name).read_bytes() for name in names}
        finally:
            case.doCleanups()


def synthetic_summary(release: str = fixtures.RELEASE, commit: str = fixtures.RELEASE_SHA) -> bytes:
    return synthetic_bundle(release, commit)[0]


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class PackageRecordsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.files = synthetic_bundle()

    def review(self, raw):
        # Re-pin mutations so each structural refusal is exercised independently.
        return records.review_records(raw, digest(raw), fixtures.RELEASE, fixtures.RELEASE_SHA)

    def test_exact_writer_and_original_package_order(self):
        got = self.review(self.raw)
        expected = [{"filename": name, "size": len(data), "sha256": digest(data)}
                    for name, data in self.files.items() if not name.endswith(".asc")]
        self.assertEqual(len(expected), 6)
        self.assertEqual(got, expected)
        self.assertEqual(len(self.files), 8)
        for item in json.loads(self.raw)["native_signatures"]["deb_signatures"]:
            signature = item["file"]
            original = self.files[signature["name"]]
            self.assertEqual((signature["size"], signature["sha256"]), (len(original), digest(original)))
        other = synthetic_summary("v5.02.17", "b" * 40)
        self.assertEqual(records.review_records(other, digest(other), "v5.02.17", "b" * 40)[0]["filename"],
                         "syswarden_5.02.17_amd64.deb")

    def test_external_pins_and_bounds(self):
        pin = digest(self.raw)
        for key, value in (
            ("raw", self.raw + b" "), ("raw", bytearray(self.raw)), ("raw", None),
            ("expected_sha256", None), ("expected_sha256", pin.upper()), ("expected_sha256", "0" * 64),
            ("commit", "b" * 40), ("commit", "0" * 40), ("commit", False),
            ("release", "v5.00.1"), ("release", "v5.00.2147483648"), ("release", None),
        ):
            arguments = dict(raw=self.raw, expected_sha256=pin, release=fixtures.RELEASE, commit=fixtures.RELEASE_SHA)
            arguments[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                records.review_records(**arguments)
        for raw in (b"", b"\xff", b"[]", b'{"value":NaN}', b"[" * 2000 + b"]" * 2000,
                    b'{"schema_version":1,' + self.raw[1:],
                    self.raw.replace(b'"artifacts": [', b'"artifacts":[],"artifacts": [', 1),
                    self.raw.ljust(records.gate.MAX_JSON_BYTES + 1)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                self.review(raw)

    def test_reject_inconsistent_pinned_claims(self):
        for path, replacement in (
            ("schema_version", True), ("publishing", 0), ("release_acceptance", True),
            ("go_version", "go1.26.12"), ("profile", "other"), ("header_report_sha256", "0" * 64),
            ("native_headers.schema_version", 1.0), ("native_headers.signature_acceptance", True),
            ("native_headers.native_installation_acceptance", True), ("native_headers.release_acceptance", 0),
            ("native_headers.artifacts.5.sha256", "b" * 64), ("native_headers.artifacts.1.size", True),
            ("native_signatures.release_sha", "c" * 40), ("native_signatures.release", "v5.00.1"),
            ("native_signatures.status", "verified"), ("native_signatures.publishing", True),
            ("native_signatures.native_metadata", None), ("native_signatures.rpm_preservation", False),
            ("native_signatures.seal_sha256", "0" * 64), ("native_signatures.policy_sha256", None),
            ("native_signatures.as_of", "2026-02-31"), ("native_signatures.source_date_epoch", True),
            ("native_signatures.source_date_epoch", 2**40), ("native_signatures.artifacts.0.file.size", 0),
            ("native_signatures.artifacts.0.coordinate.package_role", "other"),
            ("native_signatures.artifacts.3.coordinate.package_name", "syswarden"),
            ("native_signatures.deb_signatures.1.file.name", "unrelated.asc"),
            ("native_signatures.deb_signatures.0.file.size", records.gate.MAX_DEB_SIGNATURE_BYTES + 1),
            ("native_signatures.deb_signatures.1.file.sha256", "A" * 64),
            ("native_signatures.deb_signatures.1.coordinate.family", "rpm"),
            ("native_signatures.rpm_transformations.1.signed.sha256", "1" * 64),
            ("native_signatures.rpm_transformations.1.preserved_content.compressed_payload_size", 0),
            ("native_signatures.rpm_transformations.0.unsigned.size", 4),
            ("native_signatures.apk_transformations.0.key.fingerprint", "1" * 64),
            ("native_signatures.apk_transformations.0.key.public_key", "native-package-keys/../file.rsa.pub"),
            ("native_signatures.apk_transformations.1.key.id", "unrelated"),
            ("native_signatures.apk_transformations.1.signature_entry", "another"),
            ("native_signatures.apk_transformations.0.signature_prefix.size", 1),
            ("native_signatures.apk_transformations.0.exact_unsigned_suffix", 1),
        ):
            doc = json.loads(self.raw)
            target = doc
            *parents, field = path.split(".")
            for key in parents:
                target = target[int(key) if key.isdigit() else key]
            self.assertIn(field, target)
            target[field] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.review(json.dumps(doc).encode())

    def test_reject_incomplete_reordered_or_repeated_records(self):
        for field in ("artifacts", "rpm_transformations", "apk_transformations", "deb_signatures"):
            for operation in ("remove", "reverse", "repeat"):
                doc = json.loads(self.raw)
                rows = doc["native_signatures"][field]
                if operation == "remove":
                    del doc["native_signatures"][field]
                elif operation == "reverse":
                    rows.reverse()
                    if field == "artifacts":
                        doc["native_headers"]["artifacts"].reverse()
                else:
                    rows[-1] = rows[0]
                with self.subTest(field=field, operation=operation), self.assertRaises(ValueError):
                    self.review(json.dumps(doc).encode())
        doc = json.loads(self.raw)
        signatures = doc["native_signatures"]["deb_signatures"]
        signatures[1]["file"]["sha256"] = signatures[0]["file"]["sha256"]
        with self.assertRaises(ValueError):
            self.review(json.dumps(doc).encode())


if __name__ == "__main__":
    unittest.main()
