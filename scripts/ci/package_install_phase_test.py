#!/usr/bin/env python3
"""Test native phase transport without package installation or service commands."""

from __future__ import annotations

import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import textwrap
import unittest

from scripts.ci import package_lifecycle_contract_test as contracts


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/ci/package_install_phase.sh"
LOCAL = ROOT / "build_packages.sh"
WORKFLOW = ROOT / ".github/workflows/package.yml"
INSTALL_CALL = 'syswarden_set_native_install_phase postinstall "$@"'
PREINSTALL_CALL = 'syswarden_set_native_install_phase preinstall "$@"'
PREUPGRADE_CALL = 'syswarden_set_native_install_phase preupgrade "$@"'
UPGRADE_CALL = 'syswarden_set_native_install_phase postupgrade "$@"'
REFUSAL_CALL = 'syswarden_require_fresh_native_install || exit 1'
WRAPPER_MARKER = "# Upgrade hooks require the separately approved live native dispatcher.\n"


class PackageInstallPhaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        contracts.PackageLifecycleContractTests.setUpClass()
        cls.contract = contracts.PackageLifecycleContractTests()

    def run_phase(self, alpine: bool, call: str, arguments: tuple[str, ...], inherited: str) -> str:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "alpine-release"
            if alpine:
                marker.write_text("3.24.0\n")
            helper = HELPER.read_text().replace("/etc/alpine-release", str(marker))
            result = subprocess.run(
                ["/bin/sh", "-eu", "-c", helper + "\n" + call +
                 '\n/bin/sh -c \'printf "%s\\n" "$SYSWARDEN_NATIVE_INSTALL_PHASE"\'',
                 "phase-contract", *arguments],
                env={"PATH": os.environ["PATH"], "LC_ALL": "C",
                     "SYSWARDEN_NATIVE_INSTALL_PHASE": inherited,
                     "APK_PACKAGE": "unrelated", "APK_SCRIPT": "post-install",
                     "syswarden_install_hook": "postinstall"},
                capture_output=True, text=True, check=False, timeout=5,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return result.stdout.strip()

    def test_actual_deb_rpm_arguments_override_inherited_phase(self) -> None:
        cases = (
            (("configure",), "fresh"), (("configure", ""), "fresh"),
            (("configure", "4.10.4"), "upgrade"), (("configure", "1:4.10.4-1+b1"), "upgrade"),
            (("1",), "fresh"), (("2",), "upgrade"), (("23",), "upgrade"),
            (("999999999999999999999999999999",), "upgrade"),
            ((), "unknown"), (("",), "unknown"), (("0",), "unknown"),
            (("01",), "unknown"), (("-1",), "unknown"), (("1x",), "unknown"),
            (("1", "2"), "unknown"), (("configure", "4.10.4", "extra"), "unknown"),
            (("configure", "invalid version"), "unknown"), (("configure", "bad"), "unknown"),
            (("abort-upgrade", "4.10.4"), "unknown"), (("abort-remove",), "unknown"),
            (("abort-remove", "in-favour", "foreign", "5.00.0"), "unknown"), (("2\n",), "unknown"),
        )
        for inherited in ("fresh", "upgrade", "unknown", "spoofed"):
            for arguments, expected in cases:
                with self.subTest(inherited=inherited, arguments=arguments):
                    self.assertEqual(self.run_phase(False, INSTALL_CALL, arguments, inherited), expected)

    def test_apk_phase_comes_from_separate_fixed_call_not_environment(self) -> None:
        for inherited in ("fresh", "upgrade", "unknown", "spoofed"):
            for arguments in ((), ("5.00.0",), ("5.00.0", "4.10.4")):
                self.assertEqual(self.run_phase(True, INSTALL_CALL, arguments, inherited), "fresh")
                self.assertEqual(self.run_phase(True, UPGRADE_CALL, arguments, inherited), "upgrade")
                self.assertEqual(self.run_phase(True, PREINSTALL_CALL, arguments, inherited), "fresh")
                self.assertEqual(self.run_phase(True, PREUPGRADE_CALL, arguments, inherited), "upgrade")
        for alpine in (False, True):
            for call in ('syswarden_set_native_install_phase', 'syswarden_set_native_install_phase invalid "$@"'):
                self.assertEqual(self.run_phase(alpine, call, (), "fresh"), "unknown")
        self.assertEqual(self.run_phase(False, UPGRADE_CALL, ("1",), "fresh"), "unknown")

    def test_preinstall_deb_rpm_arguments_are_closed_and_do_not_trust_inheritance(self) -> None:
        cases = (
            (("install",), "fresh"), (("install", ""), "fresh"), (("install", "", "5.00.0"), "fresh"),
            (("install", "4.10.4"), "unknown"), (("install", "4.10.4", "5.00.0"), "unknown"),
            (("upgrade", "4.10.4"), "upgrade"), (("upgrade", "4.10.4", "5.00.0"), "upgrade"),
            (("1",), "fresh"), (("2",), "upgrade"), (("23",), "upgrade"),
            ((), "unknown"), (("install", "", "bad version"), "unknown"),
            (("install", "", "bad"), "unknown"), (("install", "", "5.00.0", "extra"), "unknown"),
            (("upgrade",), "unknown"), (("upgrade", ""), "unknown"), (("upgrade", "bad version"), "unknown"),
            (("configure",), "unknown"), (("01",), "unknown"), (("1", "2"), "unknown"),
        )
        for inherited in ("fresh", "upgrade", "spoofed"):
            for arguments, expected in cases:
                with self.subTest(inherited=inherited, arguments=arguments):
                    self.assertEqual(self.run_phase(False, PREINSTALL_CALL, arguments, inherited), expected)

    def test_nonfresh_gate_ignores_inherited_phase_and_qualification_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "alpine-release"
            for alpine, call, arguments in (
                (False, PREINSTALL_CALL, ("upgrade", "4.10.4")),
                (False, INSTALL_CALL, ("configure", "4.10.4")),
                (False, PREINSTALL_CALL, ("2",)),
                (False, INSTALL_CALL, ("2",)),
                (False, PREINSTALL_CALL, ("ambiguous",)),
                (False, INSTALL_CALL, ()),
                (True, PREUPGRADE_CALL, ("5.00.0-r0", "4.10.4")),
                (True, UPGRADE_CALL, ("5.00.0-r0", "4.10.4")),
            ):
                if alpine:
                    marker.write_text("3.24.0\n")
                elif marker.exists():
                    marker.unlink()
                helper = HELPER.read_text().replace("/etc/alpine-release", str(marker))
                for inherited in ("fresh", "upgrade", "unknown"):
                    with self.subTest(alpine=alpine, call=call, arguments=arguments, inherited=inherited):
                        script = helper + "\n" + call + "\n" + REFUSAL_CALL + "\nprintf 'EFFECT-SENTINEL\\n'\n"
                        result = subprocess.run(
                            ["/bin/sh", "-eu", "-c", script, "phase-refusal", *arguments],
                            env={"PATH": os.environ["PATH"], "LC_ALL": "C",
                                 "SYSWARDEN_NATIVE_INSTALL_PHASE": inherited,
                                 "SYSWARDEN_PKG_INSTALL": "1", "SYSWARDEN_OFFLINE_QUALIFICATION": "1",
                                 "APK_SCRIPT": "post-install", "APK_PACKAGE": "syswarden-base"},
                            capture_output=True, text=True, check=False, timeout=5,
                        )
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertNotIn("EFFECT-SENTINEL", result.stdout)
                        self.assertIn("separately approved coordinated native transaction", result.stderr)

    def test_both_builders_gate_every_install_hook_immediately_after_phase(self) -> None:
        for name, phase in (("preinst.sh", PREINSTALL_CALL), ("postinst.sh", INSTALL_CALL)):
            local, public = self.contract.local_build_script(name), self.contract.script(name)
            self.assertEqual(local, public)
            body = local[local.rindex("\nset -e\nexport SYSWARDEN_PKG_INSTALL=1") + 1:]
            dispatch = "pre-install" if name == "preinst.sh" else "post-install"
            expected = [phase]
            if name == "preinst.sh":
                expected.append('case "${1:-}" in install|upgrade) syswarden_preflight_native_removal_admission before || exit 1 ;; esac')
            expected += [f'syswarden_dispatch_native_payload_upgrade {dispatch} "$@" || exit 1', REFUSAL_CALL]
            self.assertEqual(body.splitlines()[2:2 + len(expected)], expected)
            for sentinel in ("secure_private_directory", "migrate_legacy_configuration", "syswarden_retire_legacy_webtui /", "/opt/syswarden/bin/syswarden-cli install"):
                if sentinel in body:
                    self.assertLess(body.index(REFUSAL_CALL), body.index(sentinel))

    def generated_upgrade(self, source: str, installed: str, directory: Path, preinstalled: str) -> subprocess.CompletedProcess[str]:
        block = source.split(WRAPPER_MARKER, 1)[1].split("chmod ", 1)[0]
        block = textwrap.dedent(block)
        (directory / "postinst.sh").write_text(installed)
        (directory / "preinst.sh").write_text(preinstalled)
        return subprocess.run(
            ["/bin/bash", "-eu", "-c", 'PACKAGE_SCRIPTS="$1"\nSOURCE_ROOT="$2"\nEXACT_SOURCE_ROOT="$2"\n' + block,
             "wrapper-contract", str(directory), str(ROOT)],
            cwd=directory, env={"PATH": os.environ["PATH"], "LC_ALL": "C"},
            capture_output=True, text=True, check=False, timeout=5,
        )

    def test_real_local_and_public_upgrade_generation_uses_only_fixed_dispatcher(self) -> None:
        for source, loader in ((LOCAL.read_text(), self.contract.local_build_script),
                               (WORKFLOW.read_text(), self.contract.script)):
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                # Incoming fresh script content cannot become upgrade authority.
                result = self.generated_upgrade(source, "untrusted postinstall\n", directory, "untrusted preinstall\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                for name, phase in (("preupgrade.sh", "pre-upgrade"), ("postupgrade.sh", "post-upgrade")):
                    expected = (ROOT / "scripts/ci" / ("package_apk_" + name)).read_text()
                    self.assertEqual((directory / name).read_text(), expected)
                    self.assertEqual(loader(name), expected)
                    self.assertEqual(expected, '#!/bin/sh\nset -eu\nexec /var/backups/syswarden-apk-transitions-v1/active-hook ' + phase + '\n')
                    for forbidden in ("SYSWARDEN_NATIVE_INSTALL_PHASE", "SYSWARDEN_OFFLINE_QUALIFICATION", "syswarden-cli install", "syswarden-cli reload"):
                        self.assertNotIn(forbidden, expected)

    def test_packagers_bind_permission_timestamp_and_integrity_to_upgrade_wrapper(self) -> None:
        local, workflow = LOCAL.read_text(), WORKFLOW.read_text()
        self.assertIn('preupgrade: "./preupgrade.sh"', local)
        self.assertIn('preupgrade: "${SELECTED_PACKAGE_SCRIPTS}/preupgrade.sh"', workflow)
        self.assertIn('postupgrade: "./postupgrade.sh"', local)
        self.assertIn('postupgrade: "${SELECTED_PACKAGE_SCRIPTS}/postupgrade.sh"', workflow)
        self.assertIn("chmod 0755 preinst.sh preupgrade.sh postinst.sh postupgrade.sh postrm.sh prerm.sh", local)
        self.assertRegex(workflow, r'chmod 0755 \\\n(?:.*\\\n)*\s*"\$\{PACKAGE_SCRIPTS\}/postupgrade.sh"')
        self.assertIn("    postupgrade.sh \\\n", local)
        for source in (local, workflow):
            self.assertIn("package_install_phase.sh", source)
        self.assertIn('"${SELECTED_PACKAGE_SCRIPTS}/postupgrade.sh" \\\n              <(tar --extract', workflow)
        self.assertIn('if ! validate_local_apk_install_hooks \\\n', local)
        self.assertIn('scripts/ci/package_install_phase_test.py \\\n', workflow)
        variants = contracts.variant_contracts
        for version in ("4.10.4", "5.00.0"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temporary:
                environment = variants.workflow_fixture(Path(temporary), version)
                result = variants.bash(
                    variants.fixture_shell(environment)
                    + variants.workflow_step("Prepare Linux Maintainer Scripts")
                    + variants.workflow_step("Normalize Package Input Timestamps")
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                names = ("",) if version.startswith("4.") else ("syswarden", "syswarden-base")
                for name in names:
                    scripts = Path(environment["PACKAGE_SCRIPTS"]) / name
                    installed = (scripts / "postinst.sh").read_bytes()
                    upgraded = scripts / "postupgrade.sh"
                    self.assertEqual(installed.count(INSTALL_CALL.encode()), 1)
                    self.assertEqual(upgraded.read_bytes(), (ROOT / "scripts/ci/package_apk_postupgrade.sh").read_bytes())
                    self.assertEqual(upgraded.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(int(upgraded.stat().st_mtime), int(environment["SOURCE_DATE_EPOCH"]))
                    preinstalled = (scripts / "preinst.sh").read_bytes()
                    preupgraded = scripts / "preupgrade.sh"
                    self.assertEqual(preinstalled.count(PREINSTALL_CALL.encode()), 1)
                    self.assertEqual(preupgraded.read_bytes(), (ROOT / "scripts/ci/package_apk_preupgrade.sh").read_bytes())
                    self.assertEqual(preupgraded.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(int(preupgraded.stat().st_mtime), int(environment["SOURCE_DATE_EPOCH"]))

    def test_local_archive_validation_rejects_fresh_upgrade_missing_and_duplicate_hooks(self) -> None:
        function = "validate_local_apk_install_hooks() {" + LOCAL.read_text().split("validate_local_apk_install_hooks() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "preinst.sh").write_bytes(b"pre-fresh\n")
            (directory / "preupgrade.sh").write_bytes(b"pre-upgrade\n")
            (directory / "postinst.sh").write_bytes(b"fresh\n")
            (directory / "postupgrade.sh").write_bytes(b"upgrade\n")
            for members, accepted in (
                (((".post-install", b"fresh\n"), (".post-upgrade", b"upgrade\n")), True),
                (((".post-install", b"fresh\n"), (".post-upgrade", b"fresh\n")), False),
                (((".post-install", b"fresh\n"),), False),
                (((".post-install", b"fresh\n"), (".post-upgrade", b"upgrade\n"), ("./.post-upgrade", b"upgrade\n")), False),
            ):
                archive = directory / "fixture.apk"
                with tarfile.open(archive, "w:gz") as output:
                    for name, content in ((".pre-install", b"pre-fresh\n"), (".pre-upgrade", b"pre-upgrade\n")) + members:
                        member = tarfile.TarInfo(name)
                        member.size = len(content)
                        output.addfile(member, io.BytesIO(content))
                result = subprocess.run(
                    ["/bin/bash", "-eu", "-c", 'PACKAGE_WORKSPACE="$1"\n' + function + '\nvalidate_local_apk_install_hooks "$2"',
                     "archive-contract", str(directory), str(archive)],
                    env={"PATH": os.environ["PATH"], "LC_ALL": "C"},
                    capture_output=True, check=False, timeout=5,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

class NativePayloadDispatchTests(unittest.TestCase):
    def test_upgrade_dispatch_cannot_fall_through_into_fresh_effects(self):
        helper = (ROOT / "scripts/ci/package_native_update_hook.sh").read_text()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dispatcher = root / "dispatcher"
            dispatcher.write_text('#!/bin/sh\nprintf "authenticated-dispatch:%s\\n" "$1"\nexit 23\n')
            dispatcher.chmod(0o700)
            helper = helper.replace("/var/backups/syswarden-native-updates-v1/active-hook", str(dispatcher))
            helper = helper.replace("/etc/alpine-release", str(root / "alpine-release"))
            for phase, arguments, dispatched in (
                ("pre-remove", ("upgrade", "4.10.4"), True),
                ("post-remove", ("upgrade", "5.00.0"), True),
                ("pre-remove", ("1",), True), ("post-remove", ("1",), True),
                ("pre-remove", ("remove",), False), ("post-remove", ("purge",), False),
                ("pre-remove", ("0",), False), ("post-remove", ("0",), False),
            ):
                result = subprocess.run(["/bin/sh", "-eu", "-c", helper +
                    '\nsyswarden_dispatch_native_payload_upgrade "$@"\nprintf "ordinary-lifecycle\\n"\n',
                    "dispatch-test", phase, *arguments], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 23 if dispatched else 0, result.stderr)
                self.assertEqual("ordinary-lifecycle" in result.stdout, not dispatched)
            for phase, arguments in (("pre-remove", ("upgrade",)), ("post-remove", ("upgrade", "bad")),
                                      ("post-remove", ("1", "extra")), ("install", ("2",)),
                                      ("pre-remove", ("failed-upgrade", "5.00.0", "5.00.1")),
                                      ("post-remove", ("failed-upgrade", "5.00.0", "5.00.1")),
                                      ("post-remove", ("abort-upgrade", "5.00.0", "5.00.1")),
                                      ("post-install", ("abort-remove",)),
                                      ("post-install", ("abort-upgrade", "5.00.1")),
                                      ("pre-install", ("abort-upgrade", "5.00.1"))):
                result = subprocess.run(["/bin/sh", "-eu", "-c", helper +
                    '\nsyswarden_dispatch_native_payload_upgrade "$@"\n',
                    "dispatch-test", phase, *arguments], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("authenticated-dispatch", result.stdout)
            (root / "alpine-release").write_text("3.24\n")
            result = subprocess.run(["/bin/sh", "-eu", "-c", helper +
                '\nsyswarden_dispatch_native_payload_upgrade post-remove 1\n'],
                capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("authenticated-dispatch", result.stdout)

class PackageLauncherPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="sw-launcher-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.helper = HELPER.read_text().replace("!= 0:0", f"!= {os.getuid()}:{os.getgid()}")
        self.bin = self.root / "usr/local/bin"
        self.bin.mkdir(parents=True, mode=0o755)

    def run_gate(self, phase: str, helper: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", (helper or self.helper) +
             '\nsyswarden_preflight_launchers "$1" "$2"',
             "launcher-contract", str(self.root), phase],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            capture_output=True, text=True, check=False, timeout=5,
        )

    def links(self) -> None:
        for name, target in (("syswarden", "syswarden-cli"), ("syswarden-tui", "syswarden-tui")):
            (self.bin / name).symlink_to("/opt/syswarden/bin/" + target)

    def snapshot(self) -> list[tuple]:
        rows = []
        for path in sorted(self.root.rglob("*")):
            item = path.lstat()
            content = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
            rows.append((str(path.relative_to(self.root)), item.st_dev, item.st_ino, item.st_mode,
                         item.st_uid, item.st_gid, item.st_nlink, item.st_size,
                         item.st_mtime_ns, item.st_ctime_ns, content))
        return rows

    def test_absent_before_unpack_and_exact_payload_after_unpack(self) -> None:
        before = self.snapshot()
        self.assertEqual(self.run_gate("before").returncode, 0)
        self.assertNotEqual(self.run_gate("after").returncode, 0)
        self.assertEqual(self.snapshot(), before)
        self.links()
        before = self.snapshot()
        for phase in ("before", "after"):
            result = self.run_gate(phase)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout + result.stderr, "")
            self.assertEqual(self.snapshot(), before)

    def test_missing_parents_are_not_created(self) -> None:
        self.bin.rmdir()
        self.bin.parent.rmdir()
        self.bin.parent.parent.rmdir()
        before = self.snapshot()
        self.assertEqual(self.run_gate("before").returncode, 0)
        self.assertNotEqual(self.run_gate("after").returncode, 0)
        self.assertEqual(self.snapshot(), before)

    def test_each_administrator_collision_is_preserved_without_disclosure(self) -> None:
        for name in ("syswarden", "syswarden-tui"):
            for kind in ("wrapper", "directory", "fifo", "redirect", "broken", "newline"):
                with self.subTest(name=name, kind=kind):
                    path = self.bin / name
                    if kind == "wrapper":
                        path.write_bytes(b"PRIVATE-OPERATOR-FIXTURE\n")
                        path.chmod(0o755)
                    elif kind == "directory":
                        path.mkdir()
                    elif kind == "fifo":
                        os.mkfifo(path)
                    else:
                        target = "/opt/syswarden/bin/" + ("syswarden-cli" if name == "syswarden" else name)
                        path.symlink_to(target + "\n" if kind == "newline" else "/PRIVATE-OPERATOR-FIXTURE/" + kind)
                    before = self.snapshot()
                    for phase in ("before", "after"):
                        result = self.run_gate(phase)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("PRIVATE-OPERATOR-FIXTURE", result.stdout + result.stderr)
                        self.assertEqual(self.snapshot(), before)
                    path.rmdir() if kind == "directory" else path.unlink()

    def test_unsafe_parent_and_link_metadata_refuse(self) -> None:
        self.links()
        for parent in (self.root / "usr", self.bin.parent, self.bin):
            previous = parent.stat().st_mode & 0o777
            parent.chmod(0o777)
            before = self.snapshot()
            self.assertNotEqual(self.run_gate("before").returncode, 0)
            self.assertEqual(self.snapshot(), before)
            parent.chmod(previous)
        path = self.bin / "syswarden"
        os.link(path, self.bin / "operator-hardlink", follow_symlinks=False)
        before = self.snapshot()
        self.assertNotEqual(self.run_gate("before").returncode, 0)
        self.assertEqual(self.snapshot(), before)
        (self.bin / "operator-hardlink").unlink()
        helper = self.helper.replace(f"!= {os.getuid()}:{os.getgid()}:1", "!= 4294967294:4294967294:1")
        self.assertNotEqual(self.run_gate("before", helper).returncode, 0)

    def test_symlink_parent_refuses_without_following_it(self) -> None:
        self.bin.rmdir()
        alternate = self.root / "PRIVATE-OPERATOR-FIXTURE"
        alternate.mkdir()
        self.bin.symlink_to(alternate, target_is_directory=True)
        before = self.snapshot()
        result = self.run_gate("before")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("PRIVATE-OPERATOR-FIXTURE", result.stdout + result.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_actual_generated_hooks_screen_before_payload_and_host_actions(self) -> None:
        contracts.PackageLifecycleContractTests.setUpClass()
        contract = contracts.PackageLifecycleContractTests()
        for loader in (contract.local_build_script, contract.script):
            for hook, phase in (("preinst.sh", "before"), ("postinst.sh", "after")):
                with self.subTest(loader=loader.__name__, hook=hook):
                    source = loader(hook)
                    call = f"\n    syswarden_preflight_launchers / {phase}\n"
                    self.assertEqual(source.count(call), 1)
                    self.assertLess(source.index(call), source.index("\nsyswarden_preflight_install_barriers\n"))
                    self.assertNotIn("ln -sf /opt/syswarden/bin/", source)
                    branch = source.rindex('if [ -f /etc/alpine-release ]; then', 0, source.index(call))
                    end = source.index("\nfi\n", branch) + 4
                    prefix = source[:end].replace("syswarden_preflight_launchers / ", f'syswarden_preflight_launchers "{self.root}" ')
                    prefix = prefix.replace("/etc/alpine-release", str(self.root / "not-alpine"))
                    self.assertIn("syswarden_preflight_apk_launchers /", source[branch:end])
                    prefix = prefix.replace("!= 0:0", f"!= {os.getuid()}:{os.getgid()}")
                    path = self.bin / "syswarden"
                    path.write_bytes(b"PRIVATE-OPERATOR-FIXTURE\n")
                    before = self.snapshot()
                    result = subprocess.run(
                        ["/bin/sh", "-eu", "-c", prefix, "hook-contract", "1"],
                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                        capture_output=True, text=True, timeout=5, check=False,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("command launcher", result.stderr)
                    self.assertEqual(self.snapshot(), before)
                    path.unlink()

    def test_apk_gate_preserves_regular_wrappers_and_literal_symlinks_without_execution(self) -> None:
        helper = self.helper.replace("= 0:0 ]", f"= {os.getuid()}:{os.getgid()} ]").replace("= 0:0:1 ]", f"= {os.getuid()}:{os.getgid()}:1 ]")
        identity_fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                           "st_size", "st_mtime_ns", "st_ctime_ns")
        for kind in ("wrapper", "symlink", "writable", "fifo"):
            with self.subTest(kind=kind):
                path = self.bin / "syswarden"
                try:
                    if kind == "symlink":
                        expected_content = "/opt/syswarden/bin/syswarden-cli"
                        path.symlink_to(expected_content)
                        # A readlink may refresh atime under relatime. Make that
                        # condition deterministic without weakening identity checks.
                        os.utime(path, ns=(1_000_000_000, path.lstat().st_mtime_ns), follow_symlinks=False)
                    elif kind == "fifo":
                        expected_content = None
                        os.mkfifo(path, 0o600)
                    else:
                        expected_content = b"#!/bin/sh\nprintf unexpected > should-not-exist\nexit 97\n"
                        path.write_bytes(expected_content)
                        path.chmod(0o777 if kind == "writable" else 0o700)
                    before = path.lstat()
                    result = subprocess.run(["/bin/sh", "-eu", "-c", helper + '\nsyswarden_preflight_apk_launchers "$1"', "apk-launcher-contract", str(self.root)],
                                            cwd=self.root, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, capture_output=True, text=True, timeout=5, check=False)
                    self.assertEqual(result.returncode == 0, kind in ("wrapper", "symlink"), result.stderr)
                    after = path.lstat()
                    self.assertEqual(tuple(getattr(after, field) for field in identity_fields),
                                     tuple(getattr(before, field) for field in identity_fields))
                    if kind == "symlink":
                        self.assertEqual(os.readlink(path), expected_content)
                    elif kind != "fifo":
                        self.assertEqual(path.read_bytes(), expected_content)
                    self.assertFalse((self.root / "should-not-exist").exists())
                finally:
                    path.unlink(missing_ok=True)

    def test_unknown_phase_refuses(self) -> None:
        for phase in ("", "upgrade", "fresh", "after\n"):
            self.assertNotEqual(self.run_gate(phase).returncode, 0)


if __name__ == "__main__":
    unittest.main()
