"""Safety checks for private migration files and RPM identities."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest

if __package__:
    from . import v5_rpm_records as storage
    from .v5_archive_review_test import _entries
    from .v5_archive_rpm_test import rpm_fixture
else:
    import v5_rpm_records as storage
    from v5_archive_review_test import _entries
    from v5_archive_rpm_test import rpm_fixture


class RPMIdentityTests(unittest.TestCase):
    def test_require_the_exact_standard_pair(self):
        new = rpm_fixture(_entries("rpm"))
        old = new.replace(b"5.00.0\0", b"4.10.4\0")
        storage.check_identity(new, "v5.00.0")
        storage.check_identity(old, "v4.10.4")
        for raw in (old, rpm_fixture([]), rpm_fixture(_entries("rpm"), name="syswarden-base"),
                    rpm_fixture(_entries("rpm")[:-1]), new[:-40], new[:-1], new + b"trailing",
                    new.replace(b"x86_64", b"i686  "), new.replace(b"linux", b"other"),
                    new.replace(b"5.00.0\0" + b"1\0", b"5.00.0\0" + b"2\0")):
            with self.assertRaises(ValueError):
                storage.check_identity(raw, "v5.00.0")
        with self.assertRaises(ValueError):
            storage.check_identity(new, "v4.10.4")
        with self.assertRaises(ValueError):
            storage.check_identity(new, "v5.00.1")

    def test_require_typed_unique_labels_with_bounded_offsets(self):
        data = rpm_fixture(_entries("rpm"))
        index = data.index(struct.pack(">IIII", 1000, 6, 0, 1))
        for change in ((1000, 6, 0, 2), (1000, 7, 0, 1), (1000, 6, 1, 1),
                       (1001, 6, 0, 1), (998, 6, 0, 1), (1000, 6, 0xffffffff, 1)):
            altered = bytearray(data)
            struct.pack_into(">IIII", altered, index, *change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                storage.check_identity(bytes(altered), "v5.00.0")


class PrivateRecordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.item = self.root / "probe.bin"
        self.item.write_bytes(b"record")
        self.item.chmod(0o600)
        directory = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, directory)
        self.records = storage.Records(directory)

    def test_exact_inventory_and_read_budget(self):
        for name in (".", "..", "", "./probe.bin", str(self.item)):
            with self.assertRaises(ValueError):
                self.records.read(name, 6)
        with self.assertRaises(ValueError):
            self.records.read("probe.bin", 5)
        with self.assertRaises(ValueError):
            self.records.read("probe.bin", 6, "a" * 64)
        self.item.chmod(0o400)
        pin = hashlib.sha256(b"record").hexdigest()
        self.assertEqual(self.records.read("probe.bin", 6, pin), b"record")
        self.records.recheck()
        with self.assertRaises(ValueError):
            self.records.read("probe.bin", 6, pin)
        (self.root / "extra").write_bytes(b"record")
        with self.assertRaises(ValueError):
            self.records.recheck()

    def test_reject_aliases_permissions_and_special_files(self):
        self.item.chmod(0o640)
        with self.assertRaises(ValueError):
            self.records.read("probe.bin", 6)
        self.item.chmod(0o600)
        os.link(self.item, self.root / "alias")
        with self.assertRaises(ValueError):
            self.records.read("probe.bin", 6)
        (self.root / "link").symlink_to(self.item)
        os.mkfifo(self.root / "fifo", 0o600)
        for name in ("link", "fifo"):
            with self.assertRaises(ValueError):
                self.records.read(name, 6)

    def test_recheck_rejects_replaced_even_with_identical_bytes(self):
        self.records.read("probe.bin", 6)
        other = self.root / "next"
        other.write_bytes(b"record")
        other.chmod(stat.S_IMODE(self.item.stat().st_mode))
        other.replace(self.item)
        with self.assertRaises(ValueError):
            self.records.recheck()

    def test_missing_after_read_is_not_a_pass(self):
        self.records.read("probe.bin", 6)
        self.item.unlink()
        with self.assertRaises(ValueError):
            self.records.recheck()


if __name__ == "__main__":
    unittest.main()
