"""Offline release rehearsal with an ephemeral updater key and synthetic native evidence."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_delivery_review as delivery
    from .v5_package_records_test import synthetic_bundle
else:
    import v5_delivery_review as delivery
    from v5_package_records_test import synthetic_bundle


RELEASE = "v5.00.0"
REPO = Path(__file__).resolve().parents[2]


def encode(data):
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return digest(data)


def source(root, key, release, previous, prefix, *, prepare=None, commit_time=None):
    dates = {} if commit_time is None else dict(GIT_AUTHOR_DATE=commit_time, GIT_COMMITTER_DATE=commit_time)

    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "core.fsmonitor=false", "-c", "user.name=Fixture",
             "-c", "user.email=fixture@example.invalid", *args], cwd=root,
            env={**dates, "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"},
        ).decode().strip()

    docs = delivery.v5_package_guidance
    for name in (docs.NATIVE, docs.CONTRACT, docs.OPERATOR):
        write(root / name, (REPO / name).read_bytes())
    original = (REPO / docs.README).read_text(encoding="utf-8")
    readme = "\n".join(f"Current source version: **{release}**."
                       if line.startswith("Current source version: ") else line
                       for line in original.splitlines()) + "\n"
    write(root / docs.README, readme.encode())
    write(root / "build_packages.sh", b"# synthetic builder\n")
    write(root / "scripts/ci/package_variant_metadata.sh", b"# synthetic identity selector\n")
    write(root / "src/core/syswarden-cli/pkg/system/upgrade.go", f'var Version = "{release}"\n'.encode())
    trust = write(root / delivery.ROOTS, encode({
        "schema": "syswarden-release-trust-roots/v1",
        "keys": [{"id": "test-key", "public_key": base64.b64encode(key).decode()}],
    }))
    write(root / "src/core/syswarden-core/signatures.json", b'{"fixture":true}\n')
    for module in ("src/core/syswarden-cli", "src/core/syswarden-core", "src/core/syswarden-tui",
                   "scripts/versionctl", "scripts/gosecscan"):
        write(root / module / "go.mod", ("module " + module.split("/")[-1] + "\n").encode())
    for filename in ("Gemfile.lock", "archives.sha256"):
        path = Path("scripts/ci/fpm") / filename
        write(root / path, (REPO / path).read_bytes())
    if prepare is not None:
        prepare(root)
    git("init", "--quiet", "--object-format=sha1")
    updater = root / "src/core/syswarden-cli/pkg/system/upgrade.go"
    current = updater.read_bytes()
    write(updater, f'var Version = "{previous}"\n'.encode())
    git("add", str(updater))
    parent = git("commit-tree", git("write-tree"), "-m", "Synthetic predecessor")
    write(updater, current)
    git("add", "--all")
    return git("commit-tree", git("write-tree"), "-p", parent, "-m", f"{prefix}: Synthetic delivery"), trust


class DeliveryFixture:
    release = RELEASE
    previous = "v4.10.4"
    prefix = "Upgrade"

    make_source = staticmethod(source)

    @staticmethod
    def executable_bytes(binary, family):
        return b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + binary.encode() + family.encode()

    @classmethod
    def package_binary(cls, binary, coordinate):
        return cls.executable_bytes(binary, coordinate.family)

    @classmethod
    def bundle(cls):
        return synthetic_bundle(cls.release, cls.commit)

    @classmethod
    def controls(cls, tree, coordinate):
        write(tree / "control" / "metadata", coordinate.filename.encode())

    @staticmethod
    def finish_tree(tree):
        for parent in ("opt", "opt/syswarden", "opt/syswarden/bin"):
            (tree / parent).chmod(0o755)
        (tree / "opt/syswarden/signatures.json").chmod(0o644)

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.repository = cls.root / "source"
        cls.snapshot = cls.root / "review"
        cls.key = cls.root / "fixture-key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", cls.key], check=True)
        public = subprocess.check_output(["openssl", "pkey", "-in", cls.key, "-pubout", "-outform", "DER"])
        cls.commit, trust = cls.make_source(cls.repository, public[-32:], cls.release, cls.previous, cls.prefix)
        cls.write_snapshot(trust)
        # A local worktree edit must never replace a committed source input.
        (cls.repository / delivery.ROOTS).write_bytes(b"{}\n")

    @classmethod
    def write_snapshot(cls, trust):
        summary, packages = cls.bundle()
        headers = write(cls.snapshot / "headers.json", summary)
        assets = cls.snapshot / "assets"
        for name, data in packages.items():
            write(assets / name, data)
        coordinates = delivery.identity.identity_coordinates(cls.release)
        cls.snapshot.chmod(0o700)
        payloads = {}
        artifacts = []
        checksums = []
        for coordinate in coordinates:
            name = coordinate.filename
            tree = cls.snapshot / "payloads" / name
            tree.mkdir(mode=0o700, parents=True)
            cls.controls(tree, coordinate)
            write(tree / "opt/syswarden/signatures.json", b'{"fixture":true}\n')
            binaries = {}
            for binary in ("syswarden-cli", "syswarden-core", "syswarden-tui"):
                contents = cls.package_binary(binary, coordinate)
                executable = tree / "opt/syswarden/bin" / binary
                binaries[binary] = write(executable, contents)
                executable.chmod(0o755)
            cls.finish_tree(tree)
            report = delivery.v5_package_payload.review_payload(tree, binaries)
            fingerprint = digest(packages[name])
            checksums.append(f"{fingerprint}  {name}\n")
            artifacts.append(dict(package_name=coordinate.package_name, os="linux", architecture="amd64",
                                  format=coordinate.family, filename=name, size=len(packages[name]),
                                  sha256=fingerprint))
            payloads[name] = dict(archive_sha256=fingerprint, tree_sha256=report["tree_sha256"],
                                  executables=binaries)
        write(assets / delivery.CHECKSUMS, "".join(checksums).encode())
        manifest = write(assets / delivery.MANIFEST, encode(dict(
            schema="syswarden-update-manifest/v3", key_id="test-key", version=cls.release,
            native_transition="syswarden-native-dependency-retention/v1", artifacts=artifacts)))
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", cls.key,
                                             "-in", assets / delivery.MANIFEST])
        write(assets / delivery.SIGNATURE, base64.b64encode(signature) + b"\n")
        cls.pin = write(cls.snapshot / "review.json", encode(dict(
            schema=delivery.SCHEMA, release=cls.release, commit=cls.commit,
            headers_sha256=headers, trust_sha256=trust, manifest_sha256=manifest,
            payloads=payloads)))

    def setUp(self):
        private = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(private.cleanup)
        self.directory = shutil.copytree(self.snapshot, Path(private.name) / "copy")
        self.assets = self.directory / "assets"
        self.plan = self.directory / "review.json"
        self.parameters = dict(release=self.release, commit=self.commit, plan_sha256=self.pin,
                               family="deb", installation="fresh")

    def review(self, **changes):
        return delivery.review(self.repository, self.directory, **(self.parameters | changes))


class DeliveryTests(DeliveryFixture, unittest.TestCase):
    def test_signed_review_and_identity_retention(self):
        for installation, family, name in (
            ("fresh", "deb", "syswarden-base_5.00.0_amd64.deb"),
            ("syswarden", "rpm", "syswarden-5.00.0-1.x86_64.rpm"),
            ("syswarden-base", "apk", "syswarden-base_5.00.0_x86_64.apk"),
        ):
            report = self.review(installation=installation, family=family)
            self.assertEqual(report["selected"], name)
            self.assertTrue(report["updater_signature_verified"])
            self.assertFalse(any(report[k] for k in ("native_signatures_rechecked", "publishing",
                                                    "release_acceptance", "native_installation_acceptance")))
            self.assertEqual(len(report["packages"]), 6)
            for record in report["packages"]:
                self.assertEqual(record["url"], "https://syswarden.io/prod/linux/releases/v5.00.0/" + record["filename"])
            self.assertNotIn(str(self.root), json.dumps(report))

    def test_invalid_selection_or_external_pin(self):
        for changes in (dict(installation="other"), dict(family="other"), dict(release="latest"),
                        dict(commit="0" * 40), dict(release="v5.00.1"), dict(plan_sha256="1" * 64)):
            with self.subTest(changes=changes), self.assertRaises((ValueError, RuntimeError)):
                self.review(**changes)

    def test_source_version_and_trust_must_match(self):
        plan = json.loads(self.plan.read_bytes())
        plan["trust_sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            self.review(plan_sha256=write(self.plan, encode(plan)))
        with self.assertRaises(ValueError):
            delivery._check_sources(self.repository, self.commit, "v5.00.1",
                                    json.loads((self.snapshot / "review.json").read_bytes())["trust_sha256"])

    def test_snapshot_requires_private_custody_and_exact_plan(self):
        self.directory.chmod(0o755)
        with self.assertRaises((ValueError, RuntimeError)):
            self.review()
        self.directory.chmod(0o700)
        invalid = b'{"commit":"bad",' + self.plan.read_bytes()[1:]
        with self.assertRaises(RuntimeError):
            self.review(plan_sha256=write(self.plan, invalid))

    def test_signature_verification_is_mandatory(self):
        signature = self.assets / delivery.SIGNATURE
        signature.write_bytes(base64.b64encode(bytes(64)) + b"\n")
        with self.assertRaises(subprocess.CalledProcessError):
            self.review()

    def test_one_changed_input_blocks_every_selection(self):
        for name in ("headers.json", "assets/" + delivery.CHECKSUMS, "assets/" + delivery.MANIFEST,
                     "assets/syswarden_5.00.0_amd64.deb.asc", "assets/syswarden_5.00.0_x86_64.apk",
                     "payloads/syswarden-5.00.0-1.x86_64.rpm/control/metadata"):
            path = self.directory / name
            original = path.read_bytes()
            path.write_bytes(original + b"changed")
            with self.subTest(name=name), self.assertRaises((ValueError, RuntimeError)):
                self.review()
            path.write_bytes(original)

    def test_invalid_archive_to_payload_binding(self):
        plan = json.loads(self.plan.read_bytes())
        name = "syswarden_5.00.0_x86_64.apk"
        plan["payloads"][name]["archive_sha256"] = plan["payloads"]["syswarden-base_5.00.0_x86_64.apk"]["archive_sha256"]
        with self.assertRaises(ValueError):
            self.review(plan_sha256=write(self.plan, encode(plan)))

    def test_different_builds_cannot_supply_each_others_executable_pins(self):
        plan = json.loads(self.plan.read_bytes())
        pins = plan["payloads"]
        pins["syswarden_5.00.0_x86_64.apk"]["executables"] = pins["syswarden_5.00.0_amd64.deb"]["executables"]
        with self.assertRaises(ValueError):
            self.review(plan_sha256=write(self.plan, encode(plan)))

    def test_control_files_are_required_even_with_a_new_tree_pin(self):
        plan = json.loads(self.plan.read_bytes())
        name = "syswarden_5.00.0_amd64.deb"
        tree = self.directory / "payloads" / name
        (tree / "control/metadata").write_bytes(b"")
        updated = delivery.v5_package_payload.review_payload(tree, plan["payloads"][name]["executables"])
        plan["payloads"][name]["tree_sha256"] = updated["tree_sha256"]
        with self.assertRaises(ValueError):
            self.review(plan_sha256=write(self.plan, encode(plan)))

    def test_final_recheck_and_closed_directory(self):
        def modify(*_):
            (self.assets / delivery.MANIFEST).write_bytes(b"changed")
        with patch.object(delivery, "_check_updater", side_effect=modify), self.assertRaises(RuntimeError):
            self.review()
        write(self.assets / delivery.MANIFEST, (self.snapshot / "assets" / delivery.MANIFEST).read_bytes())
        write(self.assets / "extra", b"unreviewed")
        with self.assertRaises(RuntimeError):
            self.review()

    def test_failure_prints_no_private_data(self):
        options = dict(self.parameters, directory=self.directory, repository=self.repository)
        argv = ["review"] + [arg for k, v in options.items() for arg in ("--" + k.replace("_", "-"), str(v))]
        self.plan.write_bytes(b'{"private-value":1}\n')
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(delivery.main(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private-value", err.getvalue())
        self.assertNotIn(os.fspath(self.directory), err.getvalue())
