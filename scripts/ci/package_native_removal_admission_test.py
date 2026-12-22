#!/usr/bin/env python3
"""Verify the early native refusal policy without using the host package DB."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.ci import package_lifecycle_contract_test as contracts

ROOT = Path(__file__).resolve().parents[2]
CFG = ROOT / "scripts/ci/package_native_removal_admission.cfg"
HELPER = ROOT / "scripts/ci/package_native_removal_admission.sh"


def policy_snapshot(directory):
    # Reading the fixture can itself update atime, including across a second
    # boundary. Compare identity and write-related metadata at full precision.
    records = []
    for path in sorted(directory.iterdir()):
        info = path.lstat()
        records.append((path.name, info.st_dev, info.st_ino, info.st_nlink, info.st_mode,
                        info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns,
                        info.st_ctime_ns, path.read_bytes()))
    return records


class NativeRemovalAdmissionTests(unittest.TestCase):
    def test_policy_snapshot_detects_same_second_timestamp_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "policy"
            path.write_bytes(CFG.read_bytes())
            start = 1_700_000_000_000_000_000
            os.utime(path, ns=(start, start))
            before = policy_snapshot(directory)
            # The first snapshot read may have changed the access time.
            self.assertEqual(before, policy_snapshot(directory))
            os.utime(path, ns=(start, start + 100_000_000))
            self.assertNotEqual(before, policy_snapshot(directory))


    def test_exact_guard_is_read_only_and_modified_policy_is_preserved(self):
        for condition in ("absent", "exact", "changed", "symlink", "hardlink", "unsafe-mode"):
            with self.subTest(condition=condition), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                directory = root / "etc/dpkg/dpkg.cfg.d"
                directory.mkdir(parents=True)
                name = directory / "70-syswarden-removal-admission"
                if condition != "absent":
                    name.write_bytes(CFG.read_bytes())
                    name.chmod(0o644)
                if condition == "changed":
                    name.write_bytes(CFG.read_bytes() + b"log /var/log/administrator.log\n")
                elif condition == "symlink":
                    name.rename(directory / "administrator")
                    name.symlink_to("administrator")
                elif condition == "hardlink":
                    os.link(name, directory / "administrator")
                elif condition == "unsafe-mode":
                    name.chmod(0o666)
                before = policy_snapshot(directory)
                helper = HELPER.read_text().replace("/etc", str(root / "etc"))
                helper = helper.replace("= 0:0", f"= {os.getuid()}:{os.getgid()}")
                for phase in ("before", "remove"):
                    result = subprocess.run(
                        ["/bin/sh", "-eu", "-c", helper + '\nsyswarden_preflight_native_removal_admission "$1"', "guard-contract", phase],
                        capture_output=True, timeout=5,
                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                    )
                    self.assertEqual(result.returncode == 0, condition == "exact" or condition == "absent" and phase == "before", result.stderr)
                    after = policy_snapshot(directory)
                    self.assertEqual(before, after)

    def test_both_builders_install_only_deb_payload_and_guard_before_effects(self):
        contracts.PackageLifecycleContractTests.setUpClass()
        contract = contracts.PackageLifecycleContractTests()
        for loader in (contract.script, contract.local_build_script):
            before = loader("preinst.sh")
            remove = loader("prerm.sh")
            self.assertLess(before.index("syswarden_preflight_native_removal_admission before || exit 1"), before.index('syswarden_dispatch_native_payload_upgrade pre-install "$@"'))
            self.assertLess(remove.index("syswarden_preflight_native_removal_admission remove || exit 1"), remove.index("/opt/syswarden/bin/syswarden-cli prepare-package-removal"))
        metadata = (ROOT / "scripts/ci/package_variant_metadata.sh").read_text()
        self.assertIn('install -m 0644 "${source}/scripts/ci/package_native_removal_admission.cfg"', metadata)
        for path in (ROOT / "build_packages.sh", ROOT / ".github/workflows/package.yml"):
            source = path.read_text()
            self.assertEqual(source.count("--deb-no-default-config-files"), 1)
            self.assertIn("rmdir --", source)
            marker = 'syswarden_stage_deb_removal_policy "${VERSION}"'
            start = source.index(marker)
            packaging = source.index("fpm ", start)
            normalization = "normalize_package_mtimes staging" if path.name == "build_packages.sh" else 'find "${STAGING_AMD64}" -depth -exec touch -h --date="@${SOURCE_DATE_EPOCH}"'
            self.assertIn(normalization, source[start:packaging])
        go = (ROOT / "src/core/syswarden-cli/pkg/system/native_removal_admission_linux.go").read_text()
        self.assertIn(CFG.read_text().strip(), go)
        self.assertNotIn("SYSWARDEN_", CFG.read_text())


if __name__ == "__main__":
    unittest.main()
