"""Exercise the Debian maintainer helper with only disposable filesystem and dpkg roots."""

import fcntl
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest


HELPER = Path(__file__).resolve().with_name("package_deb_shared_parent_custody.sh")
PACKAGES = ("syswarden", "syswarden-base")
ATTR = "user.syswarden.deb.shared-parent.v1"


class SharedParentCustodyTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "host"
        self.root.mkdir()
        self.db = self.root / "var/lib/dpkg"
        (self.db / "info").mkdir(parents=True)
        (self.db / "status").write_text("")
        self.package = PACKAGES[0]
        self.paths = subprocess.check_output(
            ["sh", "-c", '. "$1"; syswarden_deb_shared_parents', "sh", str(HELPER)],
            text=True,
        ).splitlines()

    def path(self, absolute):
        return self.root / absolute.lstrip("/")

    def baseline(self, *absent):
        for path in self.paths:
            if not any(path == prefix or path.startswith(prefix + "/") for prefix in absent):
                self.path(path).mkdir(exist_ok=True)

    @property
    def ledger(self):
        return self.root / "var/lib" / ("syswarden-deb-shared-parents-v1-" + self.package)

    def invoke(self, op, *, helper=HELPER, rc=0):
        result = subprocess.run(
            ["sh", "-c", '. "$1"; "syswarden_deb_${2}_shared_parents" "$3" "$4"',
             "sh", str(helper), op, str(self.root), self.package],
            capture_output=True, text=True, timeout=15,
        )
        if rc is None:
            self.assertNotEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, rc, result.stderr)
        return result

    def with_cut(self, original, replacement):
        source = HELPER.read_text()
        self.assertEqual(source.count(original), 1)
        helper = self.root.parent / "cut.sh"
        helper.write_text(source.replace(original, replacement))
        return helper

    def cut_after_row(self, prefix):
        line = "    sync_fd($ledger, 'ledger');"
        return self.with_cut(line, line + f'\n    exit 73 if index($line, "{prefix}") == 0;')

    def test_preexisting_directories_never_acquire_custody(self):
        self.baseline()
        custom = self.path("/usr/local/bin")
        custom.chmod(0o751)
        before = (custom.stat(), os.listxattr(custom))
        for package in PACKAGES:
            self.package = package
            self.invoke("prepare")
            self.assertFalse(self.ledger.exists())
            self.invoke("retire")
            self.assertEqual(before, (custom.stat(), os.listxattr(custom)))

    def test_absent_nested_and_independent_for_both_packages(self):
        self.baseline("/usr/local", "/opt", "/usr/lib/systemd/system/syswarden-core.service.d")
        for package in PACKAGES:
            with self.subTest(package=package):
                self.package = package
                self.invoke("prepare")
                self.assertEqual(stat.S_IMODE(self.ledger.stat().st_mode), 0o600)
                self.invoke("prepare")
                for path in ("/usr/local/bin", "/opt", "/usr/lib/systemd/system/syswarden-core.service.d"):
                    self.assertTrue(self.path(path).is_dir())
                    self.assertIn(ATTR, os.listxattr(self.path(path)))
                    self.assertEqual(list(self.path(path).iterdir()), [])
                self.invoke("retire")
                self.invoke("retire")
                self.assertFalse(self.ledger.exists())
                self.assertFalse(self.path("/usr/local").exists())
                self.assertFalse(self.path("/opt").exists())
                self.assertFalse(self.path("/usr/lib/systemd/system/syswarden-core.service.d").exists())
                self.assertTrue(self.path("/usr/lib/systemd/system/syswarden-firewall.service.d").is_dir())
                self.assertEqual(list(self.root.rglob(".syswarden-deb-parent-*")), [])

    def test_administrator_contents_and_metadata_are_released(self):
        self.baseline("/usr/local", "/opt", "/usr/share/doc")
        self.invoke("prepare")
        local_bin = self.path("/usr/local/bin")
        (local_bin / "admin").write_bytes(b"administrator\n")
        self.path("/opt").chmod(0o711)
        doc = self.path("/usr/share/doc")
        os.setxattr(doc, "user.administrator", b"site")
        self.invoke("retire")
        for path in (local_bin, local_bin.parent, self.path("/opt"), doc):
            self.assertTrue(path.is_dir())
            self.assertNotIn(ATTR, os.listxattr(path))
        self.assertEqual((local_bin / "admin").read_bytes(), b"administrator\n")
        self.assertEqual(stat.S_IMODE(self.path("/opt").stat().st_mode), 0o711)
        self.assertEqual(os.getxattr(doc, "user.administrator"), b"site")
        self.assertFalse(self.ledger.exists())

    def test_dpkg_registered_directory_is_released(self):
        self.baseline("/opt")
        self.invoke("prepare")
        (self.db / "status").write_text(
            "Package: independent\nStatus: install ok installed\nArchitecture: amd64\n"
            "Version: 1\nMaintainer: Fixture <fixture@invalid>\nDescription: Test fixture\n\n"
        )
        (self.db / "info/independent.list").write_text("/opt\n")
        self.invoke("retire")
        self.assertTrue(self.path("/opt").is_dir())
        self.assertNotIn(ATTR, os.listxattr(self.path("/opt")))

    def test_replaced_or_unmarked_final_name_refuses_and_preserves(self):
        self.baseline("/opt")
        self.invoke("prepare")
        path = self.path("/opt")
        original = self.root / "held-original"
        path.rename(original)
        path.mkdir()
        self.invoke("retire", rc=None)
        self.assertTrue(path.is_dir())
        self.assertTrue(self.ledger.is_file())
        path.rmdir()
        original.rename(path)
        token = os.getxattr(path, ATTR)
        os.removexattr(path, ATTR)
        self.invoke("retire", rc=None)
        os.setxattr(path, ATTR, token)
        self.invoke("retire")
        self.assertFalse(path.exists())

    def test_administrator_wins_publication_race(self):
        self.baseline("/opt")
        cut = self.cut_after_row("staged /opt ")
        self.invoke("prepare", helper=cut, rc=73)
        opt = self.path("/opt")
        self.assertFalse(opt.exists())
        opt.mkdir()
        (opt / "admin").write_bytes(b"keep")
        before = self.ledger.read_bytes()
        self.invoke("prepare", rc=None)
        self.invoke("retire", rc=None)
        self.assertEqual(self.ledger.read_bytes(), before)
        self.assertEqual((opt / "admin").read_bytes(), b"keep")
        self.assertNotIn(ATTR, os.listxattr(opt))
        self.assertEqual(len(list(self.root.glob(".syswarden-deb-parent-*"))), 1)

    def test_retry_staged_directory_publish_and_discard(self):
        self.baseline("/opt")
        cut = self.cut_after_row("staged /opt ")
        for action in ("prepare", "retire"):
            self.invoke("prepare", helper=cut, rc=73)
            self.assertFalse(self.path("/opt").exists())
            self.invoke(action)
            if action == "prepare":
                self.assertTrue(self.path("/opt").is_dir())
                self.invoke("retire")
            self.assertFalse(self.ledger.exists())
            self.assertFalse(self.path("/opt").exists())
            self.assertEqual(list(self.root.glob(".syswarden-deb-parent-*")), [])

    def test_resume_after_publication_before_created_row(self):
        self.baseline("/opt")
        line = '    append_line("created $path");'
        cut = self.with_cut(line, '    exit 73;\n' + line)
        self.invoke("prepare", helper=cut, rc=73)
        inode = self.path("/opt").stat().st_ino
        self.invoke("prepare")
        self.assertEqual(self.path("/opt").stat().st_ino, inode)
        self.invoke("retire")
        self.assertFalse(self.path("/opt").exists())

    def test_resume_after_rmdir_or_release_before_final_row(self):
        self.baseline("/opt")
        line = "    sync_fd($parent, 'retired directory parent');"
        cut = self.with_cut(line, line + "\n    exit 73;")
        for adopted in (False, True):
            self.invoke("prepare")
            opt = self.path("/opt")
            if adopted:
                (opt / "admin").write_text("keep")
            self.invoke("retire", helper=cut, rc=73)
            if adopted:
                self.assertNotIn(ATTR, os.listxattr(opt))
            else:
                self.assertFalse(opt.exists())
            self.assertTrue(self.ledger.exists())
            self.invoke("retire")
            self.assertFalse(self.ledger.exists())
            if adopted:
                self.assertEqual((opt / "admin").read_text(), "keep")

    def test_cut_after_quarantine_and_admin_adoption(self):
        self.baseline("/opt")
        self.invoke("prepare")
        move = "        move_exclusively($parent, $base, $stage, 'retiring');"
        cut = self.with_cut(move, move + "\n        exit 73;")
        self.invoke("retire", helper=cut, rc=73)
        opt = self.path("/opt")
        self.assertFalse(opt.exists())
        (quarantine,) = self.root.glob(".syswarden-deb-parent-*/retiring")
        original_inode = quarantine.stat().st_ino
        (quarantine / "admin").write_text("keep")
        self.invoke("retire")
        self.assertEqual(opt.stat().st_ino, original_inode)
        self.assertEqual((opt / "admin").read_text(), "keep")
        self.assertNotIn(ATTR, os.listxattr(opt))
        self.assertFalse(self.ledger.exists())

    def test_replacement_immediately_before_quarantine_is_restored(self):
        self.baseline("/opt")
        self.invoke("prepare")
        move = "        move_exclusively($parent, $base, $stage, 'retiring');"
        race = self.with_cut(move,
            """        rename($public, child($parent, 'original')) or die;
        mkdir($public, 0711) or die;
""" + move)
        self.invoke("retire", helper=race, rc=None)
        opt = self.path("/opt")
        self.assertTrue(opt.is_dir())
        self.assertEqual(stat.S_IMODE(opt.stat().st_mode), 0o711)
        self.assertNotIn(ATTR, os.listxattr(opt))
        self.assertIn(ATTR, os.listxattr(self.path("/original")))
        self.assertTrue(self.ledger.exists())

    def test_unmarked_private_stage_refuses(self):
        self.baseline("/opt")
        stage_token = '        my $value = "$prefix " . metadata($dir) . " " . other_attrs($dir);'
        cut = self.with_cut(stage_token, "        exit 73;\n" + stage_token)
        self.invoke("prepare", helper=cut, rc=73)
        self.invoke("prepare", rc=None)
        self.invoke("retire", rc=None)
        self.assertFalse(self.path("/opt").exists())
        self.assertTrue(self.ledger.exists())

    def test_published_token_requires_ledger(self):
        self.baseline("/opt")
        self.invoke("prepare")
        self.ledger.rename(self.root / "original-ledger")
        self.invoke("prepare", rc=None)
        self.invoke("retire", rc=None)
        self.assertIn(ATTR, os.listxattr(self.path("/opt")))

    def test_mount_and_parent_substitutions_refuse(self):
        self.baseline("/usr/local/bin")
        self.invoke("prepare")
        bin_path = self.path("/usr/local/bin")
        local = bin_path.parent
        original = self.root / "original-local"
        local.rename(original)
        local.mkdir()
        (original / "bin").rename(bin_path)
        self.invoke("retire", rc=None)
        bin_path.rename(original / "bin")
        local.rmdir()
        original.rename(local)
        data = self.ledger.read_text()
        rows = data.splitlines()
        intent = next(row for row in rows if row.startswith("intent "))
        prefix, stamp = intent.rsplit(" ", 1)
        boot, mount, topology = stamp.split(":")
        for wrong in (f"{boot}:{int(mount) + 1}:{topology}", f"{boot}:{mount}:ff"):
            self.ledger.write_text(data.replace(intent, prefix + " " + wrong))
            self.invoke("retire", rc=None)
            self.assertTrue(bin_path.is_dir())
        self.ledger.write_text(data)
        self.invoke("retire")

    def test_ledger_lock_invalid_tail_and_foreign_inode(self):
        self.baseline("/opt")
        self.invoke("prepare")
        data = self.ledger.read_bytes()
        with self.ledger.open("ab") as out:
            fcntl.flock(out, fcntl.LOCK_EX)
            self.invoke("retire", rc=None)
            out.write(b"partial")
        self.invoke("retire", rc=None)
        self.assertTrue(self.path("/opt").is_dir())
        original = self.ledger.with_name("held-original")
        self.ledger.rename(original)
        self.ledger.write_bytes(data)
        self.ledger.chmod(0o600)
        self.invoke("retire", rc=None)
        self.assertEqual(self.ledger.read_bytes(), data)
        self.assertTrue(self.path("/opt").is_dir())

    def test_symlink_and_untrusted_parent_refuse(self):
        self.baseline("/usr/local")
        foreign = self.root / "foreign"
        foreign.mkdir()
        local = self.path("/usr/local")
        local.symlink_to(foreign, target_is_directory=True)
        self.invoke("prepare", rc=None)
        self.assertEqual(list(foreign.iterdir()), [])
        local.unlink()
        local.mkdir()
        local.chmod(0o777)
        self.invoke("prepare", rc=None)
        self.assertFalse((local / "bin").exists())


if __name__ == "__main__":
    unittest.main()
