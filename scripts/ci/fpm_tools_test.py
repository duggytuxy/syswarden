"""Offline regression checks for the package assembly dependency boundary."""

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import fpm_tools as tools
else:
    import fpm_tools as tools


class PackageToolTests(unittest.TestCase):
    def setUp(self):
        self.checksums = tools.LOCK.read_text(encoding="ascii")
        self.graph = tools.LOCK.with_name("Gemfile.lock").read_text(encoding="ascii")
        self.repo = tools.LOCK.parents[3]
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)

    def test_locked_inventory_rejects_drift(self):
        pins = tools.parse_lock(self.checksums, self.graph)
        self.assertEqual(len(pins), 11)
        self.assertIn("fpm-1.17.0.gem", pins)
        for change in (
            self.checksums.replace("rexml-", "../rexml-"),
            self.checksums.replace("fpm-1.17.0", "fpm-1.18.0"),
            self.checksums.replace("rexml-", "stud-"),
            self.checksums.replace("cabin-", "missing-"),
            self.checksums.split("\n", 1)[1],
            self.checksums + self.checksums,
        ):
            with self.subTest(change=change[:12]), self.assertRaises(ValueError):
                tools.parse_lock(change, self.graph)
        with self.assertRaises(ValueError):
            tools.parse_lock(self.checksums, self.graph + "    extra (1.0.0)\n")

    def test_verify_every_archive_before_running_ruby(self):
        pins = tools.parse_lock(self.checksums, self.graph)
        payload = b"fixture"
        fake = dict.fromkeys(pins, hashlib.sha256(payload).hexdigest())
        with (mock.patch.object(tools, "parse_lock", return_value=fake),
              mock.patch.object(tools, "fetch", side_effect=[payload] * 10 + [b"changed"]),
              mock.patch.object(tools.subprocess, "run") as run,
              self.assertRaisesRegex(ValueError, "integrity check")):
            tools.install(self.root, None)
        run.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_private_cache_never_falls_back_to_downloads(self):
        cache = self.root / "source"
        cache.mkdir()
        name = "fpm-1.17.0.gem"
        original = cache / name
        payload = b"fixture"
        pins = {name: hashlib.sha256(payload).hexdigest()}
        verified = self.root / "verified"
        verified.mkdir()
        with mock.patch.object(tools, "fetch", side_effect=AssertionError("unexpected network")):
            with self.assertRaises(FileNotFoundError):
                tools.stage(verified, cache, pins)
            original.symlink_to(tools.LOCK)
            with self.assertRaises(OSError):
                tools.stage(verified, cache, pins)
            original.unlink()
            original.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                tools.stage(verified, cache, pins)
            original.write_bytes(payload)
            tools.stage(verified, cache, pins)
            original.write_bytes(b"changed")
            self.assertEqual((verified / name).read_bytes(), payload)

    def test_package_comparison_uses_identical_pinned_tools(self):
        for name in ("package", "go-127-evaluation"):
            workflow = (self.repo / ".github/workflows" / (name + ".yml")).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertNotIn("ruby/setup-ruby@", workflow)
                self.assertNotIn("gem install", workflow)
                self.assertIn("ruby3.2", workflow)
                self.assertEqual(workflow.count("python3 -I scripts/ci/fpm_tools.py"), 1)
                self.assertIn('test "$("${fpm_bin}" --version)" = "1.17.0"', workflow)
                self.assertIn('"${fpm_bin%/*}" >> "${GITHUB_PATH}"', workflow)
                if name == "go-127-evaluation":
                    self.assertLess(workflow.index("go 1.26.6"), workflow.index("fpm_tools.py"))
