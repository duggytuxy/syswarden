"""Synthetic, offline checks of the unpacked package inventory."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    from scripts.ci import v5_package_payload as payload
except ModuleNotFoundError:
    import v5_package_payload as payload


BIN = "opt/syswarden/bin/"
ELF = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"
SETTING = b"Enable" + b"Ab" + b"use"
DESTINATION = b"/api/v" + b"2/re" + b"port"


class PackagePayloadTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name) / "tree"
        self.root.mkdir(mode=0o700)
        self.expected = {}
        for name in ("syswarden-cli", "syswarden-core", "syswarden-tui"):
            self.binary(name, ELF + name.encode())

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def binary(self, name, data):
        self.write(BIN + name, data).chmod(0o750)
        self.expected[name] = hashlib.sha256(data).hexdigest()

    def review(self):
        return payload.review_payload(self.root, self.expected)

    def reject(self, root=None, expected=None):
        with self.assertRaisesRegex(ValueError, "^unpacked package inventory rejected$"):
            payload.review_payload(self.root if root is None else root,
                                   self.expected if expected is None else expected)

    def test_exact_tree_digest_and_counts(self):
        self.assertEqual(self.review()["control_files"], 0)
        hook = self.write("control/postinst", b"private fixture")
        hook.chmod(0o750)
        empty = self.write("control/.empty", b"")
        empty.chmod(0o600)
        records = {name: ("040755", "-") for name in
                   ("control", "opt", "opt/syswarden", "opt/syswarden/bin")}
        for name in records:
            (self.root / name).chmod(0o755)
        for name, digest in self.expected.items():
            records[BIN + name] = ("100750", digest)
        records["control/postinst"] = ("100750", hashlib.sha256(b"private fixture").hexdigest())
        records["control/.empty"] = ("100600", hashlib.sha256(b"").hexdigest())
        fields = ["syswarden/package-payload/v1"]
        for name, (mode, content) in sorted(records.items()):
            fields.extend((name, mode, content))
        tree = hashlib.sha256(("\0".join(fields) + "\0").encode()).hexdigest()
        report = {"tree_sha256": tree, "files": 5, "control_files": 1}
        self.assertEqual(self.review(), report)
        empty.unlink()
        self.write("control/.empty", b"").chmod(0o600)
        self.assertEqual(self.review(), report)
        hook.chmod(0o700)
        self.assertNotEqual(self.review()["tree_sha256"], tree)
        hook.chmod(0o750)
        hook.write_bytes(b"changed fixture")
        self.assertNotEqual(self.review()["tree_sha256"], tree)
        hook.write_bytes(b"private fixture")
        hook.rename(hook.with_name("preinst"))
        self.assertNotEqual(self.review()["tree_sha256"], tree)

    def test_required_pins_and_amd64_headers(self):
        for pins in ({}, dict(self.expected, extra="0" * 64),
                     {**self.expected, "syswarden-cli": "A" * 64},
                     {**self.expected, "syswarden-core": self.expected["syswarden-tui"]}):
            self.reject(expected=pins)
        for data in (b"", ELF[:18], b"bad" + ELF, ELF[:-2] + b"\x00\x00"):
            self.binary("syswarden-core", data)
            self.reject()
        self.binary("syswarden-core", ELF)
        (self.root / BIN / "syswarden-core").rename(self.root / "misplaced")
        self.reject()

    def test_every_regular_file_and_directory_name_is_reviewed(self):
        for name in ("control/postinst", "control/nested/.hook", "etc/default/syswarden",
                     "etc/syswarden/config/probe.toml", "usr/share/doc/asset.bin"):
            with self.subTest(name=name):
                path = self.write(name, b"private fixture\0" + SETTING)
                self.reject()
                path.write_bytes(DESTINATION)
                self.reject()
                path.unlink()
        (self.root / SETTING.decode()).mkdir()
        self.reject()

    def test_binary_recognition_limited_to_migration(self):
        for name in ("syswarden-cli", "syswarden-core"):
            self.binary(name, ELF + SETTING)
        self.assertEqual(self.review()["files"], 3)
        self.binary("syswarden-tui", ELF + SETTING)
        self.reject()
        self.binary("syswarden-tui", ELF)
        for name in self.expected:
            self.binary(name, ELF + DESTINATION)
            self.reject()
            self.binary(name, ELF)

    def test_controls_screen_escaped_markers_including_binary_rpm_headers(self):
        for name, value in (("postinst", rb"\x2Fapi\x2Fv2\x2Freport"),
                            (".pre-upgrade", b"%2fapi%2fv2%2freport"),
                            ("rpm-header", b"\xff\0" + rb"\/api\/v2\/report" + b"\0\xff"),
                            ("control", rb"Enable\u0041b" + b"use"),
                            (".PKGINFO", b"".join(b"%%%02x" % char for char in SETTING))):
            with self.subTest(name=name):
                path = self.write("control/" + name, value)
                self.reject()
                path.write_bytes(b"\xff\0" + rb"\/api\/v2\/reporting" + b"\0\xff")
                self.assertEqual(self.review()["control_files"], 1)
                path.unlink()

    def test_packaged_link_targets_are_literal(self):
        launcher = self.root / "usr/local/bin/syswarden"
        launcher.parent.mkdir(parents=True)
        launcher.symlink_to("/" + BIN + "syswarden-cli")
        build_id = self.root / "usr/lib/.build-id/ab" / ("d" * 38)
        build_id.parent.mkdir(parents=True)
        build_id.symlink_to("../../../../" + BIN + "syswarden-core")
        initial = self.review()
        self.assertEqual(initial["files"], 3)
        build_id.unlink()
        build_id.symlink_to("../../../../" + BIN + "syswarden-tui")
        self.assertNotEqual(initial, self.review())
        launcher.unlink()
        launcher.symlink_to("/" + BIN + "syswarden-core")
        self.reject()

    def test_noncontrol_exports_screen_quoted_settings_without_changing_pins(self):
        for name, value in (("etc/syswarden/config/default.toml", rb"Enable\u0041b" + b"use"),
                            ("usr/lib/syswarden/install", b"%2fapi%2fv2%2freport"),
                            ("usr/share/doc/extra.bin", b"\xff\0" + rb"\/api\/v2\/report")):
            with self.subTest(name=name):
                path = self.write(name, value)
                self.reject()
                path.write_bytes(rb"\/api\/v2\/reporting")
                literal = self.review()
                path.write_bytes(b"/api/v2/reporting")
                self.assertNotEqual(literal["tree_sha256"], self.review()["tree_sha256"])
                path.unlink()

    def test_private_root_and_unsafe_entries(self):
        self.root.chmod(0o755)
        self.reject()
        self.root.chmod(0o700)
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root.parent)
        self.reject(root=alias / self.root.name)
        self.reject(root=self.root / "missing")
        extra = self.root / "extra"
        extra.symlink_to(self.root / "opt")
        self.reject()
        extra.unlink()
        os.mkfifo(extra)
        self.reject()
        extra.unlink()
        os.link(self.root / BIN / "syswarden-cli", self.root.parent / "other")
        self.reject()

    def test_limits_refuse_the_entire_tree(self):
        self.write("control/nested/member", b"12345")
        for name, maximum in (("MAX_ENTRIES", 6), ("MAX_DEPTH", 3), ("MAX_PATH_BYTES", 8),
                              ("MAX_BINARY_BYTES", 20), ("MAX_FILE_BYTES", 4),
                              ("MAX_TOTAL_BYTES", 60)):
            with self.subTest(name=name), patch.object(payload, name, maximum):
                self.reject()

    def test_changes_during_and_between_reads(self):
        target = self.write("control/postinst", b"first")
        original = payload.inventory.inventory_entry

        def mutate(name, data, *, payload):
            if name == "control/postinst":
                target.write_bytes(b"other")
            return original(name, data, payload=payload)

        with patch.object(payload.inventory, "inventory_entry", side_effect=mutate):
            self.reject()
        capture = payload._capture

        def replace(*args, **kwargs):
            result = capture(*args, **kwargs)
            if kwargs["inspect"]:
                self.write("control/stage", target.read_bytes()).replace(target)
            return result

        with patch.object(payload, "_capture", side_effect=replace):
            self.reject()


if __name__ == "__main__":
    unittest.main()
