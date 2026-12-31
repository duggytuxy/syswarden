"""Synthetic offline provenance cases. No external verifier or package is executed."""

import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.ci import wazuh_agent_provenance as gate


class ApprovedInventoryTests(unittest.TestCase):
    def test_go_inventory_matches_reviewed_signature_results(self):
        # Record public artifact pins only. A matching inventory does not replace
        # running the offline verifier on both archives when reviewing a change.
        source = (Path(__file__).resolve().parents[2] /
                  "src/core/syswarden-cli/pkg/wazuhagent/archive_linux_amd64.go").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'\bnativeVersion\s*=\s*"([^"]+)"', source), [gate.VERSION])
        self.assertEqual(re.findall(r'\bvendor\s*=\s*"([^"]+)"', source),
                         ["https://packages.wazuh.com/production/5.x/"])
        records = re.findall(
            r'\bcase\s*"([^"]+)"\s*:\s*const\s+name\s*=\s*"([^"]+)"\s*'
            r'return\s+artifact\s*\{\s*name\s*,\s*vendor\s*\+\s*"([^"]+)"\s*\+\s*name\s*,\s*'
            r'"([^"]+)"\s*,\s*(\d+)\s*,\s*"([a-f0-9]{128})"\s*,?\s*\}\s*,\s*nil\b', source)
        self.assertEqual(set(gate.APPROVED), {gate.DEB, gate.RPM})
        self.assertCountEqual(records, [
            ("deb", gate.DEB, "apt/pool/main/w/wazuh-agent/", "amd64", *map(str, gate.APPROVED[gate.DEB])),
            ("rpm", gate.RPM, "yum/", "x86_64", *map(str, gate.APPROVED[gate.RPM])),
        ])


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        (self.directory / "unrelated").write_bytes(b"untouched")
        (self.directory / "vendor.asc").write_bytes(
            b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----\n")
        (self.directory / "InRelease").write_bytes(b"-----BEGIN PGP SIGNED MESSAGE-----\nunsigned decoy")
        (self.directory / gate.DEB).write_bytes(b"deb")
        (self.directory / gate.RPM).write_bytes(b"rpm")
        approved = patch.dict(gate.APPROVED, {gate.DEB: (3, hashlib.sha512(b"deb").hexdigest()),
                                              gate.RPM: (3, hashlib.sha512(b"rpm").hexdigest())})
        approved.start()
        self.addCleanup(approved.stop)
        self.package = ("Package: wazuh-agent\nArchitecture: amd64\nVersion: 5.0.0-1\n"
                        f"Filename: {gate.DEB_PATH}\nSize: 3\nSHA256: {hashlib.sha256(b'deb').hexdigest()}\n"
                        "Description: Synthetic\n continuation\n\n")
        self.index(self.package)
        pin = gate.FINGERPRINT
        self.listing = f"pub:-:4096:1:\nfpr:::::::::{pin}:\n"
        self.status = (f"[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG {pin[-16:]} Fixture\n"
                       f"[GNUPG:] VALIDSIG {pin} 2026-01-01 1767225600 0 4 0 1 8 01 {pin}\n")
        self.deb_identity = "wazuh-agent\tamd64\t5.0.0-1\n"
        self.rpm_identity = "wazuh-agent\tx86_64\t0\t5.0.0-1\n"
        self.signature = f"OpenPGP V3 RSA/SHA256 signature, key fingerprint: {pin.lower()}: OK\n"
        self.rpm_status = f"{gate.RPM}:\n Header {self.signature} Payload SHA256 digest: OK\n Legacy {self.signature}"
        self.tools = []
        mocked = patch.object(gate.subprocess, "run", side_effect=self.native)
        mocked.start()
        self.addCleanup(mocked.stop)

    def index(self, body):
        raw = gzip.compress(body.encode(), mtime=0)
        (self.directory / "Packages.gz").write_bytes(raw)
        self.release = f"Suite: stable\nSHA256:\n {hashlib.sha256(raw).hexdigest()} {len(raw)} {gate.INDEX}\n"

    def native(self, args, *, cwd, stdout, env, **options):
        self.tools.append(args)
        self.assertEqual(env["HOME"], str(cwd))
        self.assertEqual(env["GNUPGHOME"], str(cwd))
        self.assertNotIn("HTTPS_PROXY", env)
        self.assertEqual(cwd.stat().st_mode & 0o777, 0o700)
        self.assertTrue(options["check"])
        self.assertGreater(options["timeout"], 0)
        self.assertTrue({"--install", "--upgrade", "--erase", "--scripts"}.isdisjoint(args))
        if args[0] == "/usr/bin/gpg":
            self.assertIn("--no-auto-key-retrieve", args)
            result = self.listing if "--show-keys" in args else ""
        elif args[0] == "/usr/bin/gpgv":
            self.assertEqual(args[args.index("--keyring") + 1], str(cwd / "vendor.gpg"))
            if "--output" in args:
                (cwd / "Release").write_text(self.release, encoding="utf-8")
            else:
                self.assertEqual(args[-2:], ["InRelease.gpg", "InRelease"])
            result = self.status
        elif args[0] == "/usr/bin/dpkg-deb":
            self.assertIn("--show", args)
            result = self.deb_identity
        else:
            self.assertIn("--noplugins", args)
            self.assertEqual(args[args.index("--dbpath") + 1], str(cwd / "rpmdb"))
            if args[0] == "/usr/bin/rpm":
                self.assertIn("--nomanifest", args)
                self.assertIn("--query", args)
                result = self.rpm_identity
            else:
                self.assertEqual(args[0], "/usr/bin/rpmkeys")
                result = "" if "--import" in args else self.rpm_status
        stdout.write(result.encode())

    def test_isolated_tools_and_exact_redacted_report(self):
        output = io.StringIO()
        with patch.dict(os.environ, {"HTTPS_PROXY": "unused"}), contextlib.redirect_stdout(output):
            self.assertEqual(gate.main(["--directory", str(self.directory)]), 0)
        report = json.loads(output.getvalue())
        self.assertNotIn(str(self.directory), output.getvalue())
        self.assertEqual(report["vendor_fingerprint"], gate.FINGERPRINT)
        for key, name in (("rpm", gate.RPM), ("deb", gate.DEB)):
            data = key.encode()
            self.assertEqual(report[key], {"filename": name, "bytes": 3,
                                           "sha256": hashlib.sha256(data).hexdigest(),
                                           "sha512": hashlib.sha512(data).hexdigest()})
        self.assertIn("--checksig", self.tools[-1])
        self.assertFalse(Path(self.tools[-1][self.tools[-1].index("--dbpath") + 1]).exists())
        self.assertEqual((self.directory / "unrelated").read_bytes(), b"untouched")

    def test_agent_archives_must_match_reviewed_bytes_before_native_tools_run(self):
        for name in (gate.DEB, gate.RPM):
            path = self.directory / name
            original = path.read_bytes()
            for changed in (original.upper(), original + b"x"):
                with self.subTest(name=name, length=len(changed)):
                    path.write_bytes(changed)
                    if name == gate.DEB:
                        # Even a corresponding package index cannot change the approved bytes.
                        self.index(self.package.replace(hashlib.sha256(original).hexdigest(),
                                                        hashlib.sha256(changed).hexdigest())
                                   .replace("Size: 3", f"Size: {len(changed)}"))
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        self.assertEqual(gate.main(["--directory", str(self.directory)]), 1)
                    self.assertEqual(out.getvalue(), "")
                    self.assertEqual(err.getvalue(),
                                     "Verification refused. Package differs from the reviewed agent inventory\n")
                    self.assertEqual(self.tools, [])
                    self.assertEqual(path.read_bytes(), changed)
            path.write_bytes(original)
            self.index(self.package)
            with patch.dict(gate.APPROVED, {name: (4, hashlib.sha512(original).hexdigest())}):
                with self.assertRaises(gate.Refused):
                    gate.verify(self.directory)
            self.assertEqual(self.tools, [])
        self.assertEqual(gate.verify(self.directory)["version"], gate.VERSION)
        self.assertIn("--checksig", self.tools[-1])

    def test_detached_release_needs_signature(self):
        (self.directory / "InRelease").write_text(self.release, encoding="utf-8")
        self.status = self.status.replace(" 01 ", " 00 ")
        with self.assertRaises(FileNotFoundError):
            gate.verify(self.directory)
        (self.directory / "InRelease.gpg").write_bytes(b"detached")
        self.assertEqual(gate.verify(self.directory)["version"], "5.0.0-1")

    def test_untrusted_or_ambiguous_evidence(self):
        for field, invalid in {
            "listing": [self.listing * 2, self.listing.replace("pub:-", "pub:r"),
                        self.listing.replace(gate.FINGERPRINT, "1" * 40)],
            "status": ["", self.status * 2, self.status + "[GNUPG:] BADSIG\n",
                       self.status.replace(" 8 ", " 2 "), self.status.replace(gate.FINGERPRINT, "2" * 40)],
            "release": [self.release.replace("SHA256:", "MD5Sum:"), self.release.replace(gate.INDEX, "other"),
                        self.release + self.release.splitlines()[-1], self.release + "SHA256:\n"],
            "deb_identity": [self.deb_identity.replace("amd64", "other")],
            "rpm_identity": [self.rpm_identity.replace(part, "wrong") for part in
                             ("wazuh-agent", "x86_64", "5.0.0-1")],
            "rpm_status": ["", "Header " + self.signature, "Legacy " + self.signature,
                           "Payload SHA256 digest: OK", self.rpm_status + "Header " + self.signature,
                           self.rpm_status.replace(gate.FINGERPRINT.lower(), "0" * 40, 1),
                           self.rpm_status.replace("fingerprint: " + gate.FINGERPRINT.lower(), "ID 29111145"),
                           self.rpm_status.replace("OK", "BAD"), self.rpm_status.replace("SHA256", "SHA1")],
        }.items():
            for value in invalid:
                with self.subTest(field=field, value=value), patch.object(self, field, value):
                    with self.assertRaises(gate.Refused):
                        gate.verify(self.directory)

    def test_index_substitution_duplicates_and_bounds(self):
        for token in ("wazuh-agent", "amd64", "5.0.0-1", "Size: 3", gate.DEB_PATH, "SHA256"):
            self.index(self.package.replace(token, "changed", 1))
            with self.subTest(token=token), self.assertRaises(gate.Refused):
                gate.verify(self.directory)
        for body in (self.package.replace(hashlib.sha256(b"deb").hexdigest(), "0" * 64),
                     self.package * 2, "package: changed\n" + self.package):
            self.index(body)
            with self.assertRaises(gate.Refused):
                gate.verify(self.directory)
        self.index(self.package)
        with patch.object(gate, "MAX_INDEX", 1), self.assertRaises(gate.Refused):
            gate.verify(self.directory)
        (self.directory / "Packages.gz").write_bytes(b"changed")
        with self.assertRaisesRegex(gate.Refused, "binding"):
            gate.verify(self.directory)

    def test_private_regular_input_boundary(self):
        with patch.dict(gate.LIMITS, {gate.RPM: 1}), self.assertRaises(gate.Refused):
            gate.verify(self.directory)
        self.directory.chmod(0o755)
        with self.assertRaises(gate.Refused):
            gate.verify(self.directory)
        self.directory.chmod(0o700)
        source = self.directory / gate.DEB
        source.unlink()
        source.symlink_to(gate.RPM)
        with self.assertRaises(gate.Refused):
            gate.verify(self.directory)
        self.assertEqual(self.tools, [])

    def test_native_failure_emits_no_pins_or_private_diagnostics(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(gate.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "private")):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(gate.main(["--directory", str(self.directory)]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private", err.getvalue())
        self.assertNotIn(str(self.directory), err.getvalue())
