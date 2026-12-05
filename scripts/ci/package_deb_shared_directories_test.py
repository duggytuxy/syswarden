#!/usr/bin/env python3
"""Verify the shared-directory boundary with tiny script-free Debian packages."""

import gzip
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

try:
    from scripts.ci import package_deb_shared_directories as deb
    from scripts.ci import package_lifecycle_contract_test as contract
except ModuleNotFoundError:
    import package_deb_shared_directories as deb
    import package_lifecycle_contract_test as contract


class DebianSharedDirectoryTests(unittest.TestCase):
    def package(self, root, name, version, missing=None):
        directory = root / (name + "-" + version)
        directory.mkdir()
        (directory / "debian-binary").write_bytes(b"2.0\n")
        with tarfile.open(directory / "control.tar.gz", "w:gz") as archive:
            row = tarfile.TarInfo("./control")
            data = f"Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: Fixture <fixture@example.invalid>\nDescription: private path fixture\n".encode()
            row.size = len(data)
            archive.addfile(row, io.BytesIO(data))
        with tarfile.open(directory / "data.tar.gz", "w:gz") as archive:
            shared = deb.shared_paths()
            # Every shared ancestor still has a real package leaf after upgrade.
            terminal = [path for path in shared if not any(other.startswith(path + "/") for other in shared)]
            for path in (".", *shared, "opt/syswarden"):
                if path == missing:
                    continue
                row = tarfile.TarInfo("." if path == "." else "./" + path)
                row.type, row.mode = tarfile.DIRTYPE, 0o755
                row.uid, row.gid = os.getuid(), os.getgid()
                archive.addfile(row)
            for parent in terminal:
                directory_name = "opt/syswarden" if parent == "opt" else parent
                row = tarfile.TarInfo("./" + directory_name + "/sw-directory-fixture")
                row.uid, row.gid = os.getuid(), os.getgid()
                if parent == "usr/local/bin":
                    row.type, row.linkname = tarfile.SYMTYPE, "/opt/syswarden/sw-directory-fixture"
                    archive.addfile(row)
                else:
                    body = (directory_name + "\n").encode()
                    row.mode, row.size = 0o640, len(body)
                    archive.addfile(row, io.BytesIO(body))
        package = directory / (name + ".deb")
        subprocess.run(["ar", "rcD", package, *deb.AR_MEMBERS], cwd=directory, check=True)
        return package

    def test_unsigned_archive_preserves_control_leaves_and_original_on_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package = self.package(root, "syswarden", "1")
            control = subprocess.check_output(["ar", "p", package, "control.tar.gz"])
            deb.normalize(package)
            self.assertEqual(subprocess.check_output(["ar", "p", package, "control.tar.gz"]), control)
            data = gzip.decompress(subprocess.check_output(["ar", "p", package, "data.tar.gz"]))
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual([m.name for m in archive if m.isdir()], ["./opt/syswarden"])
                self.assertEqual(archive.getmember("./usr/local/bin/sw-directory-fixture").linkname, "/opt/syswarden/sw-directory-fixture")
                self.assertEqual(archive.extractfile("./opt/syswarden/sw-directory-fixture").read(), b"opt/syswarden\n")
            malformed = self.package(root, "syswarden-base", "1", missing="usr/local/bin")
            before = malformed.read_bytes()
            with self.assertRaises(ValueError):
                deb.normalize(malformed)
            self.assertEqual(malformed.read_bytes(), before)
            (root / "_gpgorigin").write_bytes(b"fixture signature member\n")
            subprocess.run(["ar", "rD", package, "_gpgorigin"], cwd=root, check=True)
            signed = package.read_bytes()
            with self.assertRaises(ValueError):
                deb.normalize(package)
            self.assertEqual(package.read_bytes(), signed)

    def test_generated_hooks_bind_fresh_and_terminal_boundaries_for_each_builder_and_identity(self):
        contract.PackageLifecycleContractTests.setUpClass()
        recipes = contract.PackageLifecycleContractTests()
        for builder in (recipes.script, recipes.local_build_script):
            for name in ("syswarden", "syswarden-base"):
                with self.subTest(builder=builder.__name__, package=name), tempfile.TemporaryDirectory() as td:
                    source = Path(td)
                    hooks = ("preinst", "postinst", "prerm", "postrm")
                    for hook in hooks:
                        (source / (hook + ".sh")).write_text(builder(hook + ".sh"))
                    output = source / "deb"
                    deb.prepare_hooks(source, output, name)
                    for hook in hooks:
                        path = output / (hook + ".sh")
                        subprocess.run(["/bin/sh", "-n", path], check=True)
                        if hook in ("prerm", "postinst"):
                            self.assertEqual(path.read_bytes(), (source / path.name).read_bytes())
                    pre = (output / "preinst.sh").read_text()
                    fresh = pre.index("    for launcher in /usr/local/bin/syswarden /usr/local/bin/syswarden-tui; do")
                    prepare = pre.index(f"    syswarden_deb_prepare_shared_parents / {name} || exit 1")
                    self.assertLess(pre.index("Fresh installation refuses retained package-removal barriers."), fresh)
                    self.assertLess(fresh, prepare)
                    # The package must never adopt an already-present same-target
                    # alias, even when its target is missing before unpack.
                    private_bin = source / "ambient"
                    private_bin.mkdir()
                    (private_bin / "syswarden").symlink_to("/opt/syswarden/bin/syswarden-cli")
                    check = pre[fresh:prepare].replace("/usr/local/bin/", str(private_bin) + "/")
                    result = subprocess.run(["/bin/sh", "-c", check], capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue((private_bin / "syswarden").is_symlink())
                    post = (output / "postrm.sh").read_text()
                    self.assertEqual(post.count(f"syswarden_deb_retire_shared_parents / {name} || "), 3)
                    for function in ("syswarden_finalize_removal_state_root", "syswarden_resume_external_finalization"):
                        block = post.split(function + "() {\n", 1)[1].split("\n}\n", 1)[0]
                        self.assertLess(block.index("syswarden_assert_external_removal_terminal"), block.index("syswarden_deb_retire_shared_parents"))
                        self.assertLess(block.index("syswarden_deb_retire_shared_parents"), block.index('rm -f -- "${syswarden_finalizing_barrier}"'))

    @unittest.skipUnless(shutil.which("dpkg") and shutil.which("perl"), "requires Debian dpkg and perl-base")
    def test_real_dpkg_missing_parent_without_and_with_proven_creation(self):
        for package_name, adopted in (("syswarden", False), ("syswarden-base", True)):
            with self.subTest(package=package_name), tempfile.TemporaryDirectory() as td:
                workspace = Path(td)
                package = self.package(workspace, package_name, "1")
                deb.normalize(package)
                for prepared in (False, True):
                    root = workspace / ("prepared" if prepared else "unprepared")
                    database = root / "var/lib/dpkg"
                    (database / "info").mkdir(parents=True)
                    (database / "updates").mkdir()
                    (database / "status").touch()
                    for path in deb.shared_paths():
                        if path != "usr/local/bin":
                            (root / path).mkdir(parents=True, exist_ok=True)
                    parent = root / "usr/local/bin"
                    def custody(operation):
                        subprocess.run(["/bin/sh", "-c", '. "$1"; "syswarden_deb_${2}_shared_parents" "$3" "$4"',
                                        "fixture", deb.POLICY, operation, str(root), package_name],
                                       check=True, capture_output=True, timeout=10)
                    base = ["dpkg", "--force-not-root", "--root=" + str(root),
                            "--admindir=" + str(database), "--log=" + str(workspace / "dpkg.log")]
                    if prepared:
                        custody("prepare")
                    run = subprocess.run([*base, "--install", package], capture_output=True, timeout=10)
                    if not prepared:
                        self.assertNotEqual(run.returncode, 0)
                        self.assertFalse(parent.exists())
                        continue
                    self.assertEqual(run.returncode, 0, run.stderr)
                    before = parent.stat()
                    if adopted:
                        (parent / "operator").write_bytes(b"operator launcher\n")
                    subprocess.run([*base, "--remove", package_name], check=True, capture_output=True, timeout=10)
                    custody("retire")
                    custody("retire")
                    if adopted:
                        self.assertEqual(parent.stat().st_ino, before.st_ino)
                        self.assertEqual((parent / "operator").read_bytes(), b"operator launcher\n")
                    else:
                        self.assertFalse(parent.exists())
                    self.assertFalse((root / "var/lib" / ("syswarden-deb-shared-parents-v1-" + package_name)).exists())

    @unittest.skipUnless(shutil.which("dpkg"), "requires Debian dpkg")
    def test_real_dpkg_preserves_existing_shared_directories_on_remove_purge_and_upgrade(self):
        for name in ("syswarden", "syswarden-base"):
            for upgrade, action in ((False, "--remove"), (False, "--purge"), (True, "--purge")):
                with self.subTest(package=name, upgrade=upgrade, action=action), tempfile.TemporaryDirectory() as td:
                    workspace = Path(td)
                    root = workspace / "host"
                    database = root / "var/lib/dpkg"
                    (database / "info").mkdir(parents=True)
                    (database / "updates").mkdir()
                    (database / "status").touch()
                    parents = [root / path for path in deb.shared_paths()]
                    for parent in parents:
                        parent.mkdir(mode=0o751, exist_ok=True)
                    sentinel = root / "usr/share/doc/administrator"
                    sentinel.write_bytes(b"administrator\n")
                    before = {path: path.stat() for path in [*parents, sentinel]}
                    def dpkg(*arguments):
                        result = subprocess.run(["dpkg", "--force-not-root", "--root=" + str(root),
                                                 "--admindir=" + str(database), "--log=" + str(workspace / "dpkg.log"), *arguments],
                                                capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, 0, result.stderr)
                    if upgrade:
                        dpkg("--install", str(self.package(workspace, name, "1")))
                    package = self.package(workspace, name, "2")
                    deb.normalize(package)
                    dpkg("--install", str(package))
                    owned = (database / "info" / (name + ".list")).read_text().splitlines()
                    self.assertTrue(set("/" + path for path in deb.shared_paths()).isdisjoint(owned))
                    dpkg(action, name)
                    for path, old in before.items():
                        current = path.stat()
                        self.assertEqual((old.st_dev, old.st_ino, old.st_mode, old.st_uid, old.st_gid),
                                         (current.st_dev, current.st_ino, current.st_mode, current.st_uid, current.st_gid), path)
                    self.assertEqual(sentinel.read_bytes(), b"administrator\n")
                    self.assertFalse((root / "usr/local/bin/sw-directory-fixture").is_symlink())


if __name__ == "__main__":
    unittest.main()
