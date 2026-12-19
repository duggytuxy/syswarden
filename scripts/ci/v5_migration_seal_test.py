"""Synthetic historical review seals with ephemeral Ed25519 keys only."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_migration_seal as seal
else:
    import v5_migration_seal as seal


_DOMAIN = b"syswarden.migration-review-seal.v1\0"


def make_seal(*, evidence_sha256, binding_sha256, channel_sha256, commit, latest_ms,
              reviewed_ms=None, expires_ms=None, _transform=None, _domain=_DOMAIN):
    """Return document, detached signature, DER public key and external pin."""
    if reviewed_ms is None:
        reviewed_ms = latest_ms + 1
    if expires_ms is None:
        expires_ms = reviewed_ms + 86400000

    def openssl(*args):
        return subprocess.check_output(
            ["/usr/bin/openssl", *args], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
        )

    with tempfile.TemporaryDirectory() as work:
        private = Path(work) / "ephemeral"
        message = Path(work) / "message"
        openssl("genpkey", "-algorithm", "Ed25519", "-out", private)
        key = openssl("pkey", "-in", private, "-pubout", "-outform", "DER")
        pin = hashlib.sha256(key).hexdigest()
        record = {
            "schema": "syswarden.migration-review-seal.v1", "scope": "historical-comparison-only",
            "evidence_sha256": evidence_sha256, "binding_sha256": binding_sha256,
            "channel_sha256": channel_sha256, "commit": commit, "reviewer_key_sha256": pin,
            "latest_observed_unix_ms": latest_ms, "reviewed_unix_ms": reviewed_ms, "expires_unix_ms": expires_ms,
        }
        document = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
        if _transform:
            document = _transform(document)
        message.write_bytes(_domain + document)
        signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", message)
        return document, signature, key, pin


class ReviewSealTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = dict(evidence_sha256="a" * 64, binding_sha256="b" * 64, channel_sha256="c" * 64,
                           commit="d" * 40, latest_ms=1800000000000)
        cls.reviewed = cls.context["latest_ms"] + 1
        cls.expires = cls.reviewed + 86400000
        cls.sample = make_seal(**cls.context)
        cls.rotated = make_seal(**cls.context)

    def verify(self, sample=None, **changes):
        document, signature, key, pin = self.sample if sample is None else sample
        inputs = dict(document=document, signature=signature, key=key, trusted_key_sha256=pin,
                      now_ms=self.reviewed, **self.context)
        return seal.verify_seal(**(inputs | changes))

    def test_exact_signature_and_validity_boundaries(self):
        for now in (self.reviewed, self.expires - 1):
            self.assertEqual(self.verify(now_ms=now), self.expires)
        for now in (self.reviewed - 1, self.expires, self.expires + 1, float(self.reviewed), True):
            with self.subTest(now=now), self.assertRaises(ValueError):
                self.verify(now_ms=now)

    def test_rotation_requires_an_independent_current_pin_and_honors_revocation(self):
        old = self.sample[3]
        current = self.rotated[3]
        self.assertEqual(self.verify(self.rotated, revoked_key_sha256=(old,)), self.expires)
        with self.assertRaises(ValueError):
            self.verify(self.rotated, trusted_key_sha256=old)
        with self.assertRaises(ValueError):
            self.verify(trusted_key_sha256=current)
        for denied in ((old,), (current, old), ("",), ("0" * 64,), (current.upper(),), None, old):
            with self.subTest(denied=denied), self.assertRaises(ValueError):
                self.verify(revoked_key_sha256=denied)

    def test_changed_bindings_and_substituted_signature(self):
        for field in ("evidence_sha256", "binding_sha256", "channel_sha256", "commit"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(**{field: "e" * len(self.context[field])})
        with self.assertRaises(ValueError):
            self.verify(latest_ms=self.context["latest_ms"] - 1)
        with self.assertRaises(ValueError):
            self.verify(signature=self.rotated[1])
        # A new digest and document agree, but the original signature does not.
        changed = self.sample[0].replace(b"a" * 64, b"e" * 64)
        with self.assertRaises(ValueError):
            self.verify(document=changed, evidence_sha256="e" * 64)
        for domain in (b"", b"syswarden.migration-review-seal.v2\0", _DOMAIN[:-1]):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                self.verify(make_seal(**self.context, _domain=domain))

    def test_authenticated_bad_timestamps(self):
        for options in (dict(reviewed_ms=self.reviewed - 1), dict(reviewed_ms=self.reviewed + 1),
                        dict(reviewed_ms=float(self.reviewed)), dict(reviewed_ms=True),
                        dict(expires_ms=self.reviewed), dict(expires_ms=self.expires + 1),
                        dict(expires_ms=float(self.expires))):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.verify(make_seal(**self.context, **options))

    def test_signed_noncanonical_or_wrong_scope_documents(self):
        for change in (lambda d: d + b"\n", lambda d: d.replace(b":", b": ", 1),
                       lambda d: d.replace(b"scope", b"sc\\u006fpe"),
                       lambda d: b'{"commit":"' + b"d" * 40 + b'",' + d[1:],
                       lambda d: d.replace(b"historical-comparison-only", b"release"),
                       lambda d: d.replace(b"seal.v1", b"seal.v2"),
                       lambda d: d[:-1] + b',"trusted_key":"injected"}'):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(make_seal(**self.context, _transform=change))

    def test_invalid_inputs_rejected_before_invoking_openssl(self):
        document, signature, key, _ = self.sample
        invalid = {
            "document": (b"", b"[" * 1024, document + bytes(1024), b"\xff", b"[]", b"{}", bytearray(document)),
            "signature": (signature[:-1], signature + b"\n", bytearray(signature)),
            "key": (key[:-1], key + b"\n", key[-32:], bytearray(key)),
            "latest_ms": (True, 0, float(self.context["latest_ms"])),
            "commit": ("0" * 40, "D" * 40, "d" * 39, None),
            "evidence_sha256": ("0" * 64, "A" * 64, "a" * 63, 1),
        }
        with patch.object(seal.subprocess, "run") as verify:
            for field, variants in invalid.items():
                for variant in variants:
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        self.verify(**{field: variant})
            # Even an independently pinned key must have the Ed25519 algorithm identifier.
            wrong = key.replace(bytes.fromhex("2b6570"), bytes.fromhex("2b656e"), 1)
            pin = hashlib.sha256(wrong).hexdigest()
            with self.assertRaises(ValueError):
                self.verify(key=wrong, trusted_key_sha256=pin,
                            document=document.replace(self.sample[3].encode(), pin.encode()))
            verify.assert_not_called()

    def test_verifier_unavailable_or_timed_out_fails_privately(self):
        for error in (OSError("private"), subprocess.TimeoutExpired("private", 5)):
            with patch.object(seal.subprocess, "run", side_effect=error):
                with self.assertRaisesRegex(ValueError, "^review seal verification failed$"):
                    self.verify()


if __name__ == "__main__":
    unittest.main()
