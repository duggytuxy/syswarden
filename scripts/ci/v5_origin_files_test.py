"""Synthetic, offline checks for the origin rehearsal file reader."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_origin_files as files
else:
    import v5_origin_files as files


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


class OriginFilesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "origin"
        self.root.mkdir(mode=0o700)
        self.entry = self.root / "V5_test-1.deb"
        self.entry.write_bytes(b"x")
        self.entry.chmod(0o644)
        self.expected = {self.entry.name: pin(b"x")}

    def reject(self, *args, reader=files.verify_directory):
        with self.assertRaisesRegex(ValueError, "^origin inventory rejected$"):
            reader(*args)

    def test_exact_bounded_inventory_and_streamed_content(self):
        data = b"x" * ((1 << 20) + 1)
        for index in range(15):
            name = str(index).zfill(160)
            content = data if index == 0 else name.encode()
            (self.root / name).write_bytes(content)
            (self.root / name).chmod(0o600)
            self.expected[name] = pin(content)
        self.assertIsNone(files.verify_directory(self.root, self.expected))
        extra = self.root / "extra"
        extra.write_bytes(b"x")
        self.reject(self.root, self.expected)
        self.reject(self.root, {**self.expected, extra.name: pin(b"x")})
        extra.unlink()
        self.entry.unlink()
        self.reject(self.root, self.expected)

    def test_malformed_pins_wrong_bytes_and_bounds(self):
        size, digest = pin(b"x")
        for value in (None, (size,), [size, digest], (True, digest), (0, digest),
                      (2, digest), (size, None), (size, digest.upper()), (size, "0" * 64),
                      (size, digest + "\n"), pin(b"y")):
            with self.subTest(value=value):
                self.reject(self.root, {self.entry.name: value})
        self.reject(self.root, [])
        with patch.object(files, "MAX_FILE_BYTES", 1):
            self.entry.write_bytes(b"xx")
            self.reject(self.root, {self.entry.name: pin(b"xx")})
        self.entry.write_bytes(b"")
        self.reject(self.root, {self.entry.name: pin(b"")})
        self.entry.unlink()
        self.reject(self.root, {})
        for name in (".hidden", "-option", "_name", "a" * 161, "a b", "a\n", "a\u00e9"):
            with self.subTest(name=name):
                (self.root / name).write_bytes(b"x")
                self.reject(self.root, {name: pin(b"x")})
                (self.root / name).unlink()

    def test_private_absolute_directory_and_no_linked_ancestors(self):
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root.parent)
        for path in (str(self.root), Path("."), self.root / ".." / self.root.name,
                     alias / self.root.name, self.root.parent / "absent"):
            self.reject(path, self.expected)
        self.root.chmod(0o750)
        self.reject(self.root, self.expected)

    def test_regular_single_link_files_with_safe_modes_only(self):
        for mode in (0o4644, 0o2644, 0o1644, 0o664, 0o646):
            self.entry.chmod(mode)
            self.reject(self.root, self.expected)
        self.entry.chmod(0o644)
        other = self.root.parent / "other"
        os.link(self.entry, other)
        self.reject(self.root, self.expected)
        self.entry.unlink()
        self.entry.symlink_to(other)
        self.reject(self.root, self.expected)
        self.entry.unlink()
        os.mkfifo(self.entry)
        self.reject(self.root, self.expected)
        self.entry.unlink()
        self.entry.mkdir()
        self.reject(self.root, self.expected)

    def test_metadata_changes_during_and_after_read(self):
        read = os.read

        def mutate(*args):
            data = read(*args)
            self.entry.chmod(0o600)
            return data

        with patch.object(os, "read", side_effect=mutate):
            self.reject(self.root, self.expected)
        inventory = files._inventory
        passes = 0

        def change_before_recheck(*args):
            nonlocal passes
            passes += 1
            if passes == 2:
                self.entry.chmod(0o644)
            return inventory(*args)

        with patch.object(files, "_inventory", side_effect=change_before_recheck):
            self.reject(self.root, self.expected)

    def test_dedicated_discovery_directory_and_exact_single_open(self):
        channel = self.root / "channel.json"
        data = b"{}\r\n" + b" " * 4092
        digest = pin(data)[1]
        self.reject(self.root, digest, reader=files.read_discovery)
        channel.write_bytes(data)
        channel.chmod(0o600)
        self.reject(self.root, digest, reader=files.read_discovery)
        self.entry.unlink()
        with patch.object(os, "open", wraps=os.open) as opened:
            self.assertEqual(files.read_discovery(self.root, digest), data)
            self.assertEqual(sum(call.args[0] == channel.name for call in opened.call_args_list), 1)
        self.reject(self.root, pin(data.strip())[1], reader=files.read_discovery)
        for invalid in (b"", data + b" "):
            channel.write_bytes(invalid)
            self.reject(self.root, pin(invalid)[1], reader=files.read_discovery)


if __name__ == "__main__":
    unittest.main()
