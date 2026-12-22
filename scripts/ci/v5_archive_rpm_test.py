"""Synthetic RPM framing and payloads, with no signature or native package claims."""

from __future__ import annotations

import gzip
import hashlib
import stat
import struct
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_archive_rpm as reader
else:
    import v5_archive_rpm as reader


FILE = stat.S_IFREG | 0o644
DIR = stat.S_IFDIR | 0o755
LINK = stat.S_IFLNK | 0o777


def _header(region, values):
    index = data = b""
    for tag, value in values:
        index += struct.pack(">IIII", tag, 6, len(data), 1)
        data += value + b"\0"
    count = len(values) + 1
    return (reader.rpm.HEADER_MAGIC + struct.pack(">II", count, len(data) + 16)
            + struct.pack(">IIII", region, 7, len(data), 16) + index + data
            + struct.pack(">IIiI", region, 7, -16 * count, 16))


def rpm_header(*, scriptlet=b"exit 0", compressor="gzip", name="syswarden", version="5.00.0"):
    """Build the exact main header to include in a synthetic private tree."""
    return _header(63, [
        (1000, name.encode()), (1001, version.encode()), (1002, b"1"), (1021, b"linux"),
        (1022, b"x86_64"), (1023, scriptlet), (1124, b"cpio"), (1125, compressor.encode()),
    ])


def _entry(path, mode, content, inode=1, links=1):
    name = path.encode() + b"\0"
    fields = (inode, mode, 0, 0, links, 0, len(content), 0, 0, 0, 0, len(name), 0)
    header = b"070701" + b"".join(b"%08x" % value for value in fields) + name
    return header + bytes(-len(header) % 4) + content + bytes(-len(content) % 4)


TRAILER = _entry("TRAILER!!!", 0, b"", inode=0)
RECORD = _entry("usr/probe", FILE, b"x")


def _package(cpio, *, signature=b"fixture", **options):
    lead = bytearray(96)
    lead[:6], lead[78:80] = bytes.fromhex("edabeedb0300"), b"\0\5"
    signature = _header(62, [(269, signature)])
    return (bytes(lead) + signature + bytes(-len(signature) % 8)
            + rpm_header(**options) + gzip.compress(cpio, mtime=0))


def rpm_fixture(entries, *, scriptlet=b"exit 0", compressor="gzip", name="syswarden", signature=b"fixture",
                version="5.00.0"):
    """Accept an iterable of (relative path, full mode, literal bytes) records."""
    archive = b"".join(_entry(*entry, inode=i) for i, entry in enumerate(entries, 1))
    return _package(archive + TRAILER, scriptlet=scriptlet, compressor=compressor, name=name,
                    signature=signature, version=version)


def _read(wire):
    entries = []
    reader.read_rpm(wire, lambda *entry: entries.append(entry))
    return entries


class RPMArchiveTests(unittest.TestCase):
    def test_exact_main_header_and_literal_members(self):
        members = [
            ("usr/share/doc", DIR, b""), ("usr/share/doc/file", FILE, b""),
            ("usr/share/doc/large", FILE, b"a" * ((1 << 20) + 1)),
            ("usr/local/bin/syswarden", LINK, b"/opt/syswarden/bin/syswarden-cli"),
            ("usr/lib/.build-id/ab/" + "f" * 38, LINK, b"../../../../opt/syswarden/bin/syswarden-core"),
            ("opt/syswarden/bin/syswarden-cli", stat.S_IFREG | 0o750, hashlib.shake_256(b"fixture").digest(130000)),
        ]
        for name in ("syswarden", "syswarden-base"):
            options = {"name": name, "scriptlet": b"exit 1\n# inert scriptlet with literal %s"}
            package = rpm_fixture([("./" + p, m, c) for p, m, c in members], **options)
            header = ("control/rpm-header", stat.S_IFREG | 0o600, rpm_header(**options))
            self.assertEqual(_read(package), [header, *members])

    def test_optional_root_is_omitted_and_unique(self):
        for path in (".", "./"):
            root = _entry(path, DIR, b"")
            self.assertEqual(_read(_package(root + RECORD + TRAILER)), _read(_package(RECORD + TRAILER)))
            for extra in (b"", _entry(".", DIR, b"") + RECORD):
                with self.assertRaises(ValueError):
                    _read(_package(root + extra + TRAILER))

    def test_only_the_signature_region_may_change_outside_review(self):
        members = [("usr/probe", FILE, b"x")]
        original = rpm_fixture(members)
        resigned = rpm_fixture(members, signature=b"another synthetic signature")
        self.assertNotEqual(original, resigned)
        self.assertEqual(_read(original), _read(resigned))
        regions = reader.read_rpm(resigned, lambda *args: None)
        self.assertEqual(regions, reader.rpm.inspect_content(original))

    def test_every_truncation_and_trailing_stream_refused(self):
        package = _package(RECORD + TRAILER)
        for size in range(len(package)):
            with self.subTest(size=size), self.assertRaises(ValueError):
                _read(package[:size])
        for extra in (b"\0", b"extra", gzip.compress(b""), gzip.compress(RECORD + TRAILER)):
            with self.assertRaises(ValueError):
                _read(package + extra)
        broken = bytearray(package)
        broken[-8] ^= 1
        with self.assertRaises(ValueError):
            _read(bytes(broken))

    def test_malformed_header_or_payload_profile_refused(self):
        wire = _package(RECORD + TRAILER)
        duplicate = _header(63, [(1124, b"cpio"), (1124, b"cpio"), (1125, b"gzip")])
        with self.assertRaises(ValueError):
            reader._check_profile(duplicate)
        for original, replacement in (
            (b"cpio\0", b"tar\0\0"), (b"gzip\0", b"gzip!"),
            (struct.pack(">II", 1124, 6), struct.pack(">II", 1124, 7)),
            (struct.pack(">II", 1125, 6), struct.pack(">II", 1126, 6)),
            (b"\x1f\x8b\x08", b"\x1f\x8b\0"),
        ):
            self.assertIn(original, wire)
            with self.assertRaises(ValueError):
                _read(wire.replace(original, replacement, 1))
        with self.assertRaises(ValueError):
            _read(_package(RECORD + TRAILER, compressor="xz"))

    def test_cpio_header_name_content_and_trailer_integrity(self):
        padded = _entry("ab", FILE, b"a")
        for record in (
            RECORD.replace(b"070701", b"070702"), RECORD.replace(b"00000001", b"000000+1", 1),
            RECORD.replace(b"usr/probe\0", b"usr/probe!"), RECORD.replace(b"usr", b"u\0r"),
            RECORD.replace(b"usr", b"\xffsr"), padded[:113] + b"!" + padded[114:],
            RECORD[:-1] + b"!", RECORD[:-1], RECORD[:110], RECORD[:109],
        ):
            with self.subTest(record=record), self.assertRaises(ValueError):
                _read(_package(record + TRAILER))
        for index in (2, 3, 9, 10, 11, 12):
            start = 6 + 8 * index
            with self.subTest(index=index), self.assertRaises(ValueError):
                _read(_package(RECORD[:start] + b"ffffffff" + RECORD[start + 8:] + TRAILER))
        for malformed in (TRAILER, RECORD, RECORD + _entry("TRAILER!!!", 0, b"x"),
                          RECORD + TRAILER + RECORD, RECORD + TRAILER + bytes(4097)):
            with self.assertRaises(ValueError):
                _read(_package(malformed))
        self.assertEqual(_read(_package(RECORD + TRAILER + bytes(4096))), _read(_package(RECORD + TRAILER)))

    def test_duplicate_aliased_reserved_and_special_members(self):
        for path in ("usr/probe", "./usr/probe", "././other", "/abs", "../escape", "usr/../x",
                     "usr//x", "control", "./control/rpm-header", "control/other"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                _read(_package(RECORD + _entry(path, FILE, b"file") + TRAILER))
        for mode, content, links in (
            (FILE, b"", 2), (FILE, b"x", 0), (LINK, b"bad\0link", 1), (LINK, b"", 1),
            (LINK, b"x" * 4097, 1), (LINK, b"link", 2), (DIR, b"x", 1),
            (stat.S_IFIFO, b"", 1), (stat.S_IFBLK, b"", 1), (stat.S_IFCHR, b"", 1),
            (FILE | stat.S_ISUID, b"x", 1), (stat.S_IFSOCK, b"", 1), (0x10000 | FILE, b"x", 1),
        ):
            with self.subTest(mode=mode, links=links), self.assertRaises(ValueError):
                _read(_package(_entry("entry", mode, content, links=links) + TRAILER))

    def test_resource_limits_include_exact_header_and_full_cpio(self):
        cpio = RECORD + TRAILER
        wire = _package(cpio)
        expanded = len(rpm_header()) + len(cpio)
        with patch.object(reader, "MAX_EXPANDED_BYTES", expanded):
            self.assertEqual(len(_read(wire)), 2)
            with self.assertRaises(ValueError):
                _read(_package(cpio + b"\0"))
        for module, attribute, limit in (
            (reader, "MAX_EXPANDED_BYTES", expanded - 1),
            (reader.rpm, "MAX_PACKAGE_BYTES", len(wire) - 1),
            (reader.limits, "MAX_FILE_BYTES", len(rpm_header()) - 1),
            (reader.limits, "MAX_ENTRIES", 1),
            (reader.limits, "MAX_BINARY_BYTES", 0),
        ):
            with self.subTest(limit=attribute), patch.object(module, attribute, limit), self.assertRaises(ValueError):
                _read(wire)


if __name__ == "__main__":
    unittest.main()
