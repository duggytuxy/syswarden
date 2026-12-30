"""Offline comparisons of synthetic DEBs with inert hooks and ELF prefixes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_archive_tar_test as tar
    from . import v5_deb_identity as identity
    from .v5_archive_members_test import BINARIES
else:
    import v5_archive_tar_test as tar
    import v5_deb_identity as identity
    from v5_archive_members_test import BINARIES


def _controls(source):
    entries = tar.deb_controls(version="4.10.4" if source else "5.00.0")
    if source:
        entries.extend([("md5sums", tar.FILE, b"checksums"), ("postrm", tar.HOOK, b"after removal")])
    return entries


def _payload(source):
    entries = [(".", tar.DIR, b""), ("opt", tar.DIR, b"")] if source else []
    entries.append(("opt/syswarden/signatures.json", tar.FILE, b"{}\n"))
    entries.extend((name, mode, data) for name, (mode, data) in BINARIES.items())
    return entries


def _package(controls, payload):
    return tar._deb(tar._gzip(tar._tar(controls) + tar.END), tar._gzip(tar._tar(payload) + tar.END))


def source_fixture():
    """Use only with test-local publication pins. Never run the contents."""
    return _package(_controls(True), _payload(True))


def _pins(data):
    return patch.multiple(identity.archive, SOURCE_SIZE=len(data), SOURCE_SHA256=hashlib.sha256(data).hexdigest())


def _check(source, data):
    if source:
        # Force structural negatives past the digest check, even for truncation.
        with _pins(data):
            identity.check_source(data)
    else:
        identity.check_target(data)


class DebIdentityTests(unittest.TestCase):
    def test_pins_match_published_release_records(self):
        directory = Path(__file__).resolve().parents[2] / "docs/releases/v4.10.4"
        published = json.loads((directory / "PUBLIC_RELEASE_VERIFICATION.json").read_bytes())
        name = "syswarden_4.10.4_amd64.deb"
        asset, = (item for item in published["assets"] if item["name"] == name)
        self.assertEqual(identity.archive.SOURCE_SIZE, asset["size"])
        self.assertEqual(identity.archive.SOURCE_SHA256, asset["sha256"])
        self.assertIn(asset["sha256"] + "  " + name, (directory / "RELEASE_SHA256SUMS.txt").read_text().splitlines())

    def test_original_only_even_when_repack_decodes_identically(self):
        original = source_fixture()
        # A different ar timestamp changes neither the size nor any member.
        repack = original[:24] + b"1" + original[25:]
        self.assertNotEqual(original, repack)
        _check(True, repack)
        with _pins(original):
            identity.check_source(original)
            for data in (repack, bytearray(original), None, original[:-1]):
                with self.assertRaises(ValueError):
                    identity.check_source(data)
            with patch.object(identity.archive, "SOURCE_SIZE", len(original) + 1), self.assertRaises(ValueError):
                identity.check_source(original)

    def test_scalar_identity_in_one_paragraph(self):
        for source in (False, True):
            controls = _controls(source)
            payload = _payload(source)
            metadata = controls[0][2]
            extra = b"Description: package\n continued description\n\n"
            _check(source, _package([("control", tar.FILE, metadata + extra), *controls[1:]], payload))
            for bad in (
                metadata.replace(b"syswarden", b"syswarden-base"),
                metadata.replace(b"amd64", b"all"),
                metadata.replace(b"Version: ", b"Version: 1:"),
                _controls(not source)[0][2],
                metadata.split(b"Architecture:")[0],
                metadata + b"pACkage: syswarden\n",
                metadata + b"Description: a\ndescription: b\n",
                metadata + b" continued\n",
                b"\tcontinued\n" + metadata,
                metadata + b"\nDescription: other paragraph\n",
                metadata + b"Malformed field: invalid\n",
                metadata + b"Description: a\x00b\n",
                metadata + b"Description: \xff\n",
                metadata + b"Description: " + b"x" * 65536 + b"\n",
                metadata[:-1],
            ):
                changed = [("control", tar.FILE, bad), *controls[1:]]
                with self.subTest(source=source, sample=bad[:96]), self.assertRaises(ValueError):
                    _check(source, _package(changed, payload))

    def test_required_members_and_historical_exceptions(self):
        for source in (False, True):
            controls = _controls(source)
            payload = _payload(source)
            _check(source, _package(controls, payload))
            for name, _, _ in controls:
                if name != "md5sums":
                    with self.subTest(source=source, missing=name), self.assertRaises(ValueError):
                        _check(source, _package([row for row in controls if row[0] != name], payload))
            for name, mode, _ in payload:
                if name.startswith("opt/"):
                    rest = [row for row in payload if row[0] != name]
                    with self.subTest(source=source, missing=name), self.assertRaises(ValueError):
                        _check(source, _package(controls, rest))
                    with self.subTest(source=source, empty=name), self.assertRaises(ValueError):
                        _check(source, _package(controls, [*rest, (name, mode, b"")]))
        with self.assertRaises(ValueError):
            _check(True, _package([*_controls(True)[:-1], ("postrm", tar.FILE, b"wrong mode")], _payload(True)))
        with self.assertRaises(ValueError):
            identity.check_target(_package(_controls(False), _payload(True)))
        with self.assertRaises(ValueError):
            identity.check_target(_package([*_controls(False), ("postrm", tar.HOOK, b"extra")], _payload(False)))

    def test_checksums_cover_all_regular_data_including_empty_files_and_exclude_links(self):
        extra = [("opt/syswarden/state", tar.DIR, b""),
                 ("usr/local/bin/syswarden", tar.LINK, b"/opt/syswarden/bin/syswarden-cli"),
                 ("opt/syswarden/state/empty", tar.FILE, b""),
                 ("etc/syswarden/example.toml", tar.FILE, b"enabled = false\n")]
        data = _package(_controls(False), [*_payload(False), *extra])
        members = identity.migration_members(data, source=False)
        for path, _, content in extra:
            self.assertIn(b"/" + path.encode(), members.paths)
            line = f"{hashlib.sha256(content).hexdigest()}  /{path}\n".encode()
            self.assertEqual(line in members.checksums, path.endswith(("empty", ".toml")))
        self.assertEqual(members.checksums.count(b"\n"), 6)
        self.assertNotIn(b"/control/", members.checksums)
        self.assertIn(b"link\t0777\t0\t0\t/opt/syswarden/bin/syswarden-cli\t/usr/local/bin/syswarden\n",
                      members.metadata)
        self.assertIn(b"file\t0644\t0\t0\t-\t/opt/syswarden/state/empty\n", members.metadata)
        self.assertEqual(members.metadata.count(b"\n"), 7)
        self.assertNotIn(b"/control/", members.metadata)

    def test_truncation_trailing_bytes_and_expansion_limits(self):
        for source in (False, True):
            control = tar._gzip(tar._tar(_controls(source)) + tar.END)
            raw = tar._tar(_payload(source))
            payload = tar._gzip(raw + tar.END)
            package = tar._deb(control, payload)
            for index, bad in enumerate((
                package[:-1], package + b"!",
                tar._deb(control[:-1], payload),
                tar._deb(control, payload[:-1]),
                tar._deb(control, tar._gzip(raw + tar.END[:512])),
                tar._deb(control, payload + tar._gzip(b"")),
            )):
                with self.subTest(source=source, case=index), self.assertRaises(ValueError):
                    _check(source, bad)
            with patch.object(identity.archive, "MAX_EXPANDED_BYTES", len(raw)), self.assertRaises(ValueError):
                _check(source, package)


if __name__ == "__main__":
    unittest.main()
