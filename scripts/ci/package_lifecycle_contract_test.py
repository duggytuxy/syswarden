#!/usr/bin/env python3
"""Characterize package lifecycle scripts without mutating a host."""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

try:
    from scripts.ci import package_lifecycle_lab
    from scripts.ci import package_variant_metadata_test as variant_contracts
except ModuleNotFoundError:  # Direct execution from scripts/ci.
    import package_lifecycle_lab
    import package_variant_metadata_test as variant_contracts


REPOSITORY = Path(__file__).resolve().parents[2]
PACKAGE_WORKFLOW = REPOSITORY / ".github" / "workflows" / "package.yml"
BUILD_SCRIPT = REPOSITORY / "build.ps1"
LOCAL_BUILD_SCRIPT = REPOSITORY / "build_packages.sh"
WEBTUI_RETIREMENT_HELPER = REPOSITORY / "scripts" / "ci" / "package_webtui_retirement.sh"
DEFERRED_PURGE_POSTINSTALL_HELPER = (
    REPOSITORY / "scripts" / "ci" / "package_deferred_purge_postinstall.sh"
)
ALPINE_CRONIE_PREFLIGHT_HELPER = (
    REPOSITORY / "scripts" / "ci" / "package_alpine_cronie_preflight.sh"
)
INSTALL_PHASE_HELPER = REPOSITORY / "scripts" / "ci" / "package_install_phase.sh"
SYSTEMD_ORDERING_PREFLIGHT_HELPER = (
    REPOSITORY / "scripts" / "ci" / "package_systemd_ordering_preflight.sh"
)
WIREGUARD_PREFLIGHT_HELPER = REPOSITORY / "scripts" / "ci" / "package_wireguard_preflight.sh"
REMOVAL_STATE_HELPER = REPOSITORY / "scripts" / "ci" / "package_removal_state.sh"
SERVICE_SOURCE = REPOSITORY / "src" / "core" / "syswarden-cli" / "pkg" / "system" / "service_linux.go"
DEPENDENCIES_SOURCE = (
    REPOSITORY / "src" / "core" / "syswarden-cli" / "pkg" / "system" / "dependencies.go"
)
INSTALL_COMMAND_SOURCE = (
    REPOSITORY / "src" / "core" / "syswarden-cli" / "cmd" / "install.go"
)


def workflow_step_script(workflow: str, step_name: str) -> str:
    marker = f"      - name: {step_name}\n"
    if workflow.count(marker) != 1:
        raise AssertionError(f"expected exactly one workflow step named {step_name}")
    step = workflow.split(marker, 1)[1].split("\n      - name:", 1)[0]
    run_marker = "        run: |\n"
    if step.count(run_marker) != 1:
        raise AssertionError(f"expected one shell body for workflow step {step_name}")
    return textwrap.dedent(step.split(run_marker, 1)[1])


def workflow_run_commands(workflow: str) -> tuple[tuple[str, str], ...]:
    lines = workflow.splitlines()
    commands: list[tuple[str, str]] = []
    step_name = ""
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("      - name: "):
            step_name = line.removeprefix("      - name: ")
        if line.startswith("        run: "):
            value = line.removeprefix("        run: ")
            if value == "|":
                body: list[str] = []
                index += 1
                while index < len(lines):
                    candidate = lines[index]
                    if candidate and len(candidate) - len(candidate.lstrip()) <= 8:
                        index -= 1
                        break
                    body.append(candidate)
                    index += 1
                value = textwrap.dedent("\n".join(body))
            commands.append((step_name, value))
        index += 1
    return tuple(commands)


def stop_test_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.kill()
    process.wait(timeout=2)


def generated_workflow_packages(version: str) -> list[dict]:
    """Run the real build blocks with inert native-tool argument recorders."""
    records: list[dict] = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        environment = variant_contracts.workflow_fixture(root, version, prepare_deb=True)
        shell = variant_contracts.fixture_shell(environment)
        for family, step in (
            ("deb", "Build Debian Package (.deb)"),
            ("rpm", "Build RHEL Family Package (.rpm)"),
        ):
            result = variant_contracts.bash(
                shell + variant_contracts.DEB_ARCHIVE_PROCESSOR_STUB + "fpm() { printf '%s\\0' \"$@\"; printf '\\0'; }\n"
                + variant_contracts.workflow_step(step)
            )
            if result.returncode:
                raise AssertionError(result.stderr.decode())
            for arguments in variant_contracts.nul_calls(result.stdout):
                def value(flag: str) -> str:
                    if arguments.count(flag) != 1:
                        raise AssertionError(f"expected one {flag} in {arguments}")
                    return arguments[arguments.index(flag) + 1]

                records.append({
                    "family": family, "name": value("-n"), "version": value("-v"),
                    "architecture": value("--architecture"), "path": value("-p"),
                    "dependencies": [arguments[i + 1] for i, arg in enumerate(arguments) if arg == "-d"],
                    "arguments": arguments, "environment": environment,
                })
        tools = root / "tools"
        tools.mkdir()
        nfpm = tools / "nfpm"
        nfpm.write_text("#!/bin/bash\nprintf '%s\\0' \"$@\"\nprintf '\\0'\n")
        nfpm.chmod(0o755)
        result = variant_contracts.bash(
            shell
            + variant_contracts.apk_argument_recorders(version)
            + variant_contracts.workflow_step("Build Alpine Package (.apk)")
        )
        if result.returncode:
            raise AssertionError(result.stderr.decode())
        for arguments in variant_contracts.nul_calls(result.stdout):
            if arguments.count("--config") != 1 or arguments.count("--target") != 1:
                raise AssertionError(f"ambiguous nfpm invocation: {arguments}")
            config = Path(arguments[arguments.index("--config") + 1]).read_text()

            def field(name: str) -> str:
                values = re.findall(rf'^{name}: "([^"\n]+)"$', config, re.MULTILINE)
                if len(values) != 1:
                    raise AssertionError(f"expected one nfpm {name}")
                return values[0]

            dependencies = config.split("depends:\n", 1)[1].split("contents:\n", 1)[0].split("conflicts:\n", 1)[0]
            records.append({
                "family": "apk", "name": field("name"), "version": field("version"),
                "architecture": field("arch"),
                "path": arguments[arguments.index("--target") + 1],
                "dependencies": re.findall(r'^  - ([A-Za-z0-9+_.-]+)$', dependencies, re.MULTILINE),
                "config": config, "arguments": arguments, "environment": environment,
            })
    return records


class PackageLifecycleContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._package_install_marker = os.environ.get("SYSWARDEN_PKG_INSTALL")
        os.environ["SYSWARDEN_PKG_INSTALL"] = "1"

    def tearDown(self) -> None:
        if self._package_install_marker is None:
            os.environ.pop("SYSWARDEN_PKG_INSTALL", None)
        else:
            os.environ["SYSWARDEN_PKG_INSTALL"] = self._package_install_marker

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = PACKAGE_WORKFLOW.read_text(encoding="utf-8")

    def script(self, name: str) -> str:
        if name in ("preupgrade.sh", "postupgrade.sh"):
            return (REPOSITORY / "scripts/ci" / ("package_apk_" + name)).read_text(encoding="utf-8")
        destination = f"${{PACKAGE_SCRIPTS}}/{name}"
        opener = re.compile(
            rf"^\s*cat\s+<<\s*'(?P<delimiter>[A-Z][A-Z0-9_]*)'\s+>>?\s+"
            rf'"{re.escape(destination)}"\s*$'
        )
        lines = self.workflow.splitlines()
        bodies: list[str] = []
        for index, line in enumerate(lines):
            match = opener.match(line)
            if match is None:
                continue
            delimiter = match.group("delimiter")
            body: list[str] = []
            for candidate in lines[index + 1 :]:
                if candidate.strip() == delimiter:
                    bodies.append(textwrap.dedent("\n".join(body)))
                    break
                body.append(candidate)
            else:
                self.fail(f"package script {name} has no heredoc terminator")
        self.assertEqual(
            len(bodies),
            1,
            f"package script {name} must have exactly one isolated heredoc",
        )
        body = bodies[0]
        if name in {"preinst.sh", "postinst.sh", "prerm.sh", "postrm.sh"}:
            prefix = WEBTUI_RETIREMENT_HELPER.read_text(encoding="utf-8")
            if name in {"preinst.sh", "postinst.sh"}:
                prefix += DEFERRED_PURGE_POSTINSTALL_HELPER.read_text(encoding="utf-8")
            if name in {"preinst.sh", "postinst.sh"}:
                prefix += ALPINE_CRONIE_PREFLIGHT_HELPER.read_text(encoding="utf-8")
            if name == "postinst.sh":
                prefix += INSTALL_PHASE_HELPER.read_text(encoding="utf-8")
            if name == "preinst.sh":
                prefix += SYSTEMD_ORDERING_PREFLIGHT_HELPER.read_text(encoding="utf-8")
                prefix += WIREGUARD_PREFLIGHT_HELPER.read_text(encoding="utf-8").replace(
                    "!= 0:0", f"!= {os.getuid()}:{os.getgid()}"
                )
                prefix += INSTALL_PHASE_HELPER.read_text(encoding="utf-8")
            if name == "postrm.sh":
                prefix += REMOVAL_STATE_HELPER.read_text(encoding="utf-8")
            prefix += (REPOSITORY / "scripts/ci/package_native_update_hook.sh").read_text(encoding="utf-8")
            if name in {"preinst.sh", "prerm.sh"}:
                prefix += (REPOSITORY / "scripts/ci/package_native_removal_admission.sh").read_text(encoding="utf-8")
            body = prefix + body
        return body

    def test_legacy_rhel_profile_is_separate_from_unsigned_v5_variants(self) -> None:
        profile = REPOSITORY / "scripts/ci/package_rhel_image_rpm.sh"
        local = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("1:--rhel-package-owned-profile)", local)
        self.assertIn('bash "${SOURCE_ROOT}/scripts/ci/package_rhel_image_rpm.sh"', local)
        build = workflow_step_script(self.workflow, "Build and verify the optional v4.10.4 RHEL image RPM")
        self.assertIn('bash "${EXACT_SOURCE_ROOT}/scripts/ci/package_rhel_image_rpm.sh"', build)
        for name in (
            "Build and verify the optional v4.10.4 RHEL image RPM",
            "Upload Opt-in RHEL Package-owned Artifact",
            "Upload Opt-in RHEL Package-owned Artifact with Act-compatible protocol",
        ):
            with self.subTest(step=name):
                declaration = self.workflow.split(f"      - name: {name}\n", 1)[1].splitlines()[0]
                self.assertIn("env.VERSION == '4.10.4'", declaration)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = subprocess.run(
                ["bash", str(profile), str(root), str(root / "work"), str(root / "build.rpm"), "5.00.1"],
                env={**os.environ, "SOURCE_DATE_EPOCH": "1"},
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(list(root.iterdir()), [])

    def test_package_service_cleanup_hashes_match_runtime_service_sources(self) -> None:
        source = SERVICE_SOURCE.read_text(encoding="utf-8")
        helper = WEBTUI_RETIREMENT_HELPER.read_text(encoding="utf-8")
        joined = helper.replace("\\\n", " ")
        for constant, path, mode in (
            ("systemdCoreService", "/etc/systemd/system/syswarden-core.service", "600"),
            ("systemdFirewallService", "/etc/systemd/system/syswarden-firewall.service", "600"),
            ("openRCCoreService", "/etc/init.d/syswarden-core", "755"),
            ("historicalV4104OpenRCCoreService", "/etc/init.d/syswarden-core", "755"),
            ("openRCFirewallService", "/etc/init.d/syswarden-firewall", "755"),
            ("historicalV4104OpenRCFirewallService", "/etc/init.d/syswarden-firewall", "755"),
        ):
            match = re.search(rf"\b{constant}\s*=\s*`(?P<body>.*?)`", source, re.DOTALL)
            self.assertIsNotNone(match, constant)
            digest = hashlib.sha256(match.group("body").encode("utf-8")).hexdigest()
            call = re.search(
                rf"syswarden_remove_exact_service_file\s+{re.escape(path)}\s+"
                rf"([0-9a-f]{{64}})\s+{mode}((?:\s+[0-9a-f]{{64}})*)\s+\|\| return 1",
                joined,
            )
            self.assertIsNotNone(call, constant)
            self.assertIn(digest, [call[1], *call[2].split()], constant)

    def test_exact_service_removal_preserves_modified_and_linked_files(self) -> None:
        source = SERVICE_SOURCE.read_text(encoding="utf-8")
        helper = WEBTUI_RETIREMENT_HELPER.read_text(encoding="utf-8").replace(
            '"0:0:${syswarden_service_mode}:1"',
            f'"{os.getuid()}:{os.getgid()}:${{syswarden_service_mode}}:1"',
        )
        for service in ("Core", "Firewall"):
            bodies = [
                re.search(rf"\b{name}\s*=\s*`(.*?)`", source, re.DOTALL)[1]
                for name in (f"openRC{service}Service", f"historicalV4104OpenRC{service}Service")
            ]
            hashes = [hashlib.sha256(body.encode()).hexdigest() for body in bodies]
            for variant in ("current", "historical", "modified", "mode", "symlink", "hardlink", "fifo"):
                with self.subTest(service=service, variant=variant), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    target = root / "service"
                    body = bodies[1] if variant == "historical" else bodies[0]
                    if variant == "modified":
                        body += "# Administrator configuration\n"
                    target.write_text(body, encoding="utf-8")
                    target.chmod(0o700 if variant == "mode" else 0o755)
                    if variant in ("symlink", "hardlink"):
                        protected = root / "administrator-service"
                        target.rename(protected)
                        if variant == "symlink":
                            target.symlink_to(protected)
                        else:
                            os.link(protected, target)
                    if variant == "fifo":
                        target.unlink()
                        os.mkfifo(target, 0o700)
                    result = subprocess.run(
                        ["/bin/sh", "-c", helper + '\nsyswarden_remove_exact_service_file "$1" "$2" 755 "$3"',
                         "service-removal-fixture", str(target), *hashes],
                        capture_output=True, text=True, check=False, timeout=10,
                    )
                    accepted = variant in ("current", "historical")
                    self.assertEqual(result.returncode == 0, accepted, result)
                    if accepted:
                        self.assertFalse(target.exists())
                    elif variant == "fifo":
                        self.assertTrue(stat.S_ISFIFO(target.lstat().st_mode))
                    else:
                        self.assertEqual(target.read_text(encoding="utf-8"), body)
                        if variant in ("symlink", "hardlink"):
                            self.assertEqual(protected.read_text(encoding="utf-8"), body)

    def test_every_package_workflow_run_command_fits_github_limit(self) -> None:
        commands = workflow_run_commands(self.workflow)
        self.assertGreater(len(commands), 0)
        for step_name, script in commands:
            with self.subTest(step=step_name):
                encoded_size = len(json.dumps(script, ensure_ascii=False))
                self.assertLessEqual(
                    encoded_size,
                    21_000,
                    f"GitHub rejects {step_name!r} above 21,000 encoded characters",
                )

    def local_build_script(self, name: str) -> str:
        if name in ("preupgrade.sh", "postupgrade.sh"):
            return (REPOSITORY / "scripts/ci" / ("package_apk_" + name)).read_text(encoding="utf-8")
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        opener = re.compile(
            rf"^\s*cat\s+<<\s*'(?P<delimiter>[A-Z][A-Z0-9_]*)'\s+>>?\s+"
            rf"{re.escape(name)}\s*$"
        )
        lines = source.splitlines()
        bodies: list[str] = []
        for index, line in enumerate(lines):
            match = opener.match(line)
            if match is None:
                continue
            delimiter = match.group("delimiter")
            body: list[str] = []
            for candidate in lines[index + 1 :]:
                if candidate.strip() == delimiter:
                    bodies.append(textwrap.dedent("\n".join(body)))
                    break
                body.append(candidate)
            else:
                self.fail(f"local package script {name} has no heredoc terminator")
        self.assertEqual(
            len(bodies),
            1,
            f"local package script {name} must have exactly one isolated heredoc",
        )
        body = bodies[0]
        if name in {"preinst.sh", "postinst.sh", "prerm.sh", "postrm.sh"}:
            prefix = WEBTUI_RETIREMENT_HELPER.read_text(encoding="utf-8")
            if name in {"preinst.sh", "postinst.sh"}:
                prefix += DEFERRED_PURGE_POSTINSTALL_HELPER.read_text(encoding="utf-8")
            if name in {"preinst.sh", "postinst.sh"}:
                prefix += ALPINE_CRONIE_PREFLIGHT_HELPER.read_text(encoding="utf-8")
            if name == "postinst.sh":
                prefix += INSTALL_PHASE_HELPER.read_text(encoding="utf-8")
            if name == "preinst.sh":
                prefix += SYSTEMD_ORDERING_PREFLIGHT_HELPER.read_text(encoding="utf-8")
                prefix += WIREGUARD_PREFLIGHT_HELPER.read_text(encoding="utf-8").replace(
                    "!= 0:0", f"!= {os.getuid()}:{os.getgid()}"
                )
                prefix += INSTALL_PHASE_HELPER.read_text(encoding="utf-8")
            if name == "postrm.sh":
                prefix += REMOVAL_STATE_HELPER.read_text(encoding="utf-8")
            prefix += (REPOSITORY / "scripts/ci/package_native_update_hook.sh").read_text(encoding="utf-8")
            if name in {"preinst.sh", "prerm.sh"}:
                prefix += (REPOSITORY / "scripts/ci/package_native_removal_admission.sh").read_text(encoding="utf-8")
            body = prefix + body
        return body

    def seed_systemd_runtime(self, root: Path) -> None:
        (root / "run/systemd/system").mkdir(parents=True, exist_ok=True)
        comm = root / "proc/1/comm"
        comm.parent.mkdir(parents=True, exist_ok=True)
        comm.write_text("systemd\n", encoding="ascii")
        executable = root / "proc/1/exe"
        if executable.exists() or executable.is_symlink():
            executable.unlink()
        executable.symlink_to("/usr/lib/systemd/systemd")

    def migration_state_machine(self, script_name: str) -> str:
        script = self.script(script_name)
        start = script.index("modular_config_complete() {")
        invocation = "\nmigrate_legacy_configuration\n"
        end = script.index(invocation, start) + len(invocation)
        return script[start:end]

    def secure_directory_function(self, script_name: str) -> str:
        script = self.script(script_name)
        start = script.index("secure_private_directory() {")
        end = script.index("\n}\n", start) + len("\n}\n")
        return script[start:end]

    def test_linux_package_family_and_architecture_matrix(self) -> None:
        required_assets = {
            '${PACKAGE_NAME}_${VERSION}_amd64.deb',
            "${PACKAGE_NAME}-${VERSION}-1.x86_64.rpm",
            '${PACKAGE_NAME}_${VERSION}_x86_64.apk',
        }
        for asset in required_assets:
            with self.subTest(asset=asset):
                self.assertIn(asset, self.workflow)
        for version, names in (("4.10.4", ("syswarden",)), ("5.00.0", ("syswarden", "syswarden-base"))):
            records = generated_workflow_packages(version)
            self.assertCountEqual(
                [(record["name"], record["family"]) for record in records],
                [(name, family) for name in names for family in ("deb", "rpm", "apk")],
            )
            self.assertCountEqual(
                [Path(record["path"]).name for record in records],
                variant_contracts.workflow_assets(version),
            )
            for record in records:
                self.assertEqual(record["version"], version)
                self.assertEqual(record["architecture"], "x86_64" if record["family"] == "rpm" else "amd64")

    def test_packaging_workspace_is_isolated_and_fail_closed(self) -> None:
        self.assertIn(
            'PACKAGE_WORKSPACE="$(mktemp -d '
            '"${RUNNER_TEMP%/}/syswarden-package.XXXXXX")"',
            self.workflow,
        )
        for variable, suffix in (
            ("STAGING_AMD64", "staging-amd64"),
            ("STAGING_APK_AMD64", "staging-apk-amd64"),
            ("PACKAGE_ASSETS", "assets"),
            ("PACKAGE_SCRIPTS", "scripts"),
            ("PACKAGE_RPM_SCRIPTS", "rpm-scripts"),
            ("PACKAGE_CONFIGS", "configs"),
        ):
            with self.subTest(variable=variable):
                self.assertIn(
                    f'{variable}="${{PACKAGE_WORKSPACE}}/{suffix}"',
                    self.workflow,
                )

        self.assertEqual(
            self.workflow.count("scripts/ci/package_stage_gate.py"),
            2,
        )
        for platform, root in (
            ("linux", "STAGING_AMD64"),
            ("linux", "STAGING_APK_AMD64"),
        ):
            with self.subTest(platform=platform, root=root):
                self.assertIn(
                    f'{platform} --root "${{{root}}}"',
                    self.workflow,
                )

        self.assertEqual(
            self.workflow.count("scripts/ci/repository_state.py"),
            2,
        )
        self.assertIn("capture \\\n            --output", self.workflow)
        self.assertIn("verify \\\n            --snapshot", self.workflow)
        capture = self.workflow.index("Capture Candidate Repository State")
        compile_step = self.workflow.index("Compile AMD64 Release Binaries")
        workspace = self.workflow.index("Create Isolated Packaging Workspace")
        first_stage = self.workflow.index("Prepare Staging Environment (AMD64)")
        verify = self.workflow.index("Prove Packaging Did Not Mutate Source")
        upload = self.workflow.index("Upload Package Artifacts")
        self.assertLess(capture, compile_step)
        self.assertLess(compile_step, workspace)
        self.assertLess(workspace, first_stage)
        self.assertLess(first_stage, verify)
        self.assertLess(verify, upload)
        self.assertIn("if: always()", self.workflow[verify:upload])
        self.assertNotIn("package_assets", self.workflow)

    def test_packaged_binary_provenance_is_bound_to_the_uploaded_bytes(self) -> None:
        stage = workflow_step_script(
            self.workflow, "Validate Exact Linux Staging Inventories"
        )
        packaged = workflow_step_script(
            self.workflow, "Validate Packaged Binary Provenance"
        )
        final_artifact = self.workflow.index("Validate Exact Package Artifact")
        provenance = self.workflow.index("Validate Packaged Binary Provenance")
        source_state = self.workflow.index("Prove Packaging Did Not Mutate Source")
        upload = self.workflow.index("Upload Package Artifacts")
        self.assertLess(final_artifact, provenance)
        self.assertLess(provenance, source_state)
        self.assertLess(source_state, upload)
        self.assertEqual(stage.count("package_binary_provenance_gate.py"), 2)
        self.assertEqual(packaged.count("package_binary_provenance_gate.py"), 3)
        self.assertEqual(stage.count("--print-digest-contract"), 2)
        self.assertIn("amd64_digest_contract", stage)
        self.assertIn("apk_amd64_digest_contract", stage)
        self.assertEqual(packaged.count("--expected-digest-contract"), 3)
        self.assertEqual(
            packaged.count('"${VALIDATED_AMD64_DIGEST_CONTRACT}"'), 3
        )
        self.assertEqual(
            packaged.count('"${VALIDATED_APK_AMD64_DIGEST_CONTRACT}"'), 2
        )
        self.assertIn('extract_exact_member() {', packaged)
        self.assertIn('dpkg-deb --fsys-tarfile', packaged)
        self.assertIn('rpm2cpio "${package}"', packaged)
        self.assertIn(
            '"${PACKAGE_ASSETS}/${PACKAGE_NAME}-${VERSION}-1.x86_64.rpm" "${relative}"',
            packaged,
        )
        self.assertIn('cpio --extract --to-stdout --quiet', packaged)
        self.assertNotIn('cpio --extract --make-directories', packaged)
        self.assertNotIn('dpkg-deb --extract', packaged)
        self.assertIn('tar --extract --to-stdout', packaged)
        self.assertIn('${PACKAGE_NAME}_${VERSION}_x86_64.apk', packaged)
        self.assertEqual(packaged.count('--reference-root "${STAGING_AMD64}"'), 2)
        self.assertEqual(packaged.count('--reference-root "${STAGING_APK_AMD64}"'), 1)
        self.assertIn("sha256sum --check --strict SHA256SUMS.txt", packaged)
        self.assertIn('-exec chmod 0444 -- {} +', packaged)


    def test_local_builder_is_pinned_readonly_and_source_immutable(self) -> None:
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", source)
        self.assertIn("GOTOOLCHAIN=go1.26.12 GOPROXY=off go env GOROOT", source)
        self.assertIn("go version go1.26.12 linux/amd64", source)
        self.assertIn(
            'SOURCE_TAG="$(PATH="${GO_TOOLCHAIN_ROOT}/bin:${PATH}" \\\n'
            '    GIT_COMMON_DIR="${SOURCE_GIT_COMMON_DIR}" \\\n'
            '    GIT_DIR="${SOURCE_GIT_DIR}" GIT_WORK_TREE="${SOURCE_ROOT}" \\\n'
            '    "${SOURCE_ROOT}/scripts/versioning.sh" inspect '
            '--repo "${SOURCE_ROOT}")"',
            source,
        )
        self.assertIn('"$(fpm --version)" = "1.17.0"', source)
        self.assertIn('github.com/goreleaser/nfpm/v2" && $3 == "v2.47.0"', source)
        self.assertNotIn("go mod tidy", source)
        self.assertNotIn("go install", source)
        self.assertNotIn("go1.26.4", source)
        self.assertNotIn("v2.43.0", source)
        self.assertNotIn("sudo ", source)
        self.assertNotIn("https://go.dev/dl/", source)
        self.assertEqual(source.count('"${GO_BIN}" -C'), 4)
        self.assertIn("export GOWORK=off", source)
        self.assertEqual(source.count('GOWORK="${SOURCE_ROOT}/go.work"'), 2)
        self.assertEqual(
            source.count('"${GO_BIN}" -C "${SOURCE_ROOT}" build'), 2
        )
        self.assertEqual(source.count('"./src/core/${module}"'), 2)
        self.assertIn("mod download", source)
        self.assertIn("-mod=readonly -trimpath -buildmode=pie", source)
        self.assertIn("staging/usr/local/bin", source)
        self.assertIn("install -d -m 0755", source)
        self.assertIn(
            "ln -s /opt/syswarden/bin/syswarden-cli "
            "staging/usr/local/bin/syswarden",
            source,
        )
        self.assertIn("scripts/ci/package_stage_gate.py", source)
        self.assertIn(
            'find "${module_cache}" -type d -exec chmod u+w -- {} +',
            source,
        )
        self.assertIn("publish_local_package()", source)
        self.assertIn("publish_local_checksums()", source)
        self.assertIn("publish_local_artifacts() (", source)
        self.assertIn('temporary="$(mktemp "${LOCAL_PACKAGE_OUTPUT}/', source)
        self.assertIn('sync -f "${LOCAL_PACKAGE_OUTPUT}"', source)
        self.assertIn('! cmp -s -- "${source_path}" "${destination}"', source)
        self.assertIn(
            'temporary="$(mktemp "${PACKAGE_WORKSPACE}/.SHA256SUMS.txt.XXXXXX")"',
            source,
        )
        self.assertEqual(source.count("sha256sum --check --strict SHA256SUMS.txt"), 1)
        self.assertIn('flock --exclusive "${publication_lock_fd}"', source)
        self.assertIn('mv -fT -- "${temporary}" "${destination}"', source)
        self.assertIn("publish_local_artifacts\n\n", source)
        required_commands = source.split("for required_command in ", 1)[1].split(
            "; do", 1
        )[0]
        self.assertIn("sha256sum", required_commands.split())
        self.assertIn("flock", required_commands.split())
        for variable in ("GOCACHE", "GOTMPDIR", "GOMODCACHE", "GOPATH"):
            with self.subTest(variable=variable):
                self.assertIn(f'export {variable}="${{PACKAGE_WORKSPACE}}/', source)
        self.assertIn("export GOCACHEPROG=", source)
        self.assertIn("mod verify", source)
        self.assertIn("/tmp/syswarden-local-package.XXXXXX", source)
        self.assertIn("scripts/ci/repository_state.py", source)
        capture = source.index(" capture \\\n")
        compile_loop = source.index("for module in syswarden-core syswarden-tui syswarden-cli")
        verify = source.rindex(" verify \\\n")
        publication = source.rindex("publish_local_artifacts\n")
        self.assertLess(capture, compile_loop)
        self.assertLess(verify, publication)
        self.assertIn("trap cleanup_package_workspace EXIT", source)
        self.assertIn("PACKAGE_STATE_VERIFIED=1", source)
        for variable in (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_NAMESPACE",
            "GIT_REPLACE_REF_BASE",
        ):
            with self.subTest(git_environment_variable=variable):
                self.assertIn(variable, source)
        self.assertIn(
            'SOURCE_GIT_DIR="$(git -c core.fsmonitor=false -C "${REPOSITORY_ROOT}" '
            'rev-parse --absolute-git-dir)"',
            source,
        )
        self.assertIn(
            'SOURCE_GIT_COMMON_DIR="$(git -c core.fsmonitor=false -C '
            '"${REPOSITORY_ROOT}" \\\n'
            '    rev-parse --path-format=absolute --git-common-dir)"',
            source,
        )
        self.assertIn(
            'status --porcelain=v1 --untracked-files=normal',
            source,
        )
        self.assertGreaterEqual(
            source.count(
                'GIT_DIR="${SOURCE_GIT_DIR}" '
                'GIT_WORK_TREE="${SOURCE_ROOT}"'
            ),
            3,
        )
        self.assertGreaterEqual(
            source.count('GIT_COMMON_DIR="${SOURCE_GIT_COMMON_DIR}"'),
            4,
        )
        self.assertIn('SOURCE_ROOT="${PACKAGE_WORKSPACE}/source"', source)
        self.assertIn('mkdir -- "${SOURCE_ROOT}/.git"', source)
        self.assertIn('chmod 0500 "${SOURCE_ROOT}/.git"', source)
        self.assertIn(
            'find "${SOURCE_ROOT}/.git" -mindepth 1 -print -quit',
            source,
        )
        self.assertIn('git -c core.fsmonitor=false -C "${REPOSITORY_ROOT}" archive', source)
        self.assertIn('--untracked-files=all', source)
        self.assertIn("export GOENV=off", source)
        self.assertIn("export GOAMD64=v1", source)
        self.assertIn("export GIT_NO_REPLACE_OBJECTS=1", source)
        self.assertIn("validate_vcs_binary()", source)
        self.assertEqual(source.count("-buildvcs=true"), 2)
        for provenance in (
            'vcs=git',
            'vcs.revision=',
            'vcs.time=',
            'vcs.modified=false',
            'vcs_total == 4',
        ):
            with self.subTest(provenance=provenance):
                self.assertIn(provenance, source)

    def local_publication_functions(self) -> str:
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        start = source.index("publish_local_package() {")
        end = source.index('\ncd "${REPOSITORY_ROOT}"\n', start)
        return source[start:end]

    def run_local_publication(
        self,
        workspace: Path,
        output: Path,
        *,
        environment: dict[str, str] | None = None,
        wait: bool = True,
    ) -> subprocess.CompletedProcess[str] | subprocess.Popen[str]:
        script = (
            "set -euo pipefail\n"
            + self.local_publication_functions()
            + '\nVERSION="$1"\n'
            + 'PACKAGE_WORKSPACE="$2"\n'
            + 'LOCAL_PACKAGE_OUTPUT="$3"\n'
            + 'DEB_PACKAGE_FILENAME="syswarden_${VERSION}_amd64.deb"\n'
            + 'RPM_PACKAGE_FILENAME="syswarden-${VERSION}-1.x86_64.rpm"\n'
            + 'APK_PACKAGE_FILENAME="syswarden_${VERSION}_x86_64.apk"\n'
            + "publish_local_artifacts\n"
        )
        command = [
            "/bin/bash",
            "-c",
            script,
            "local-publication-test",
            "4.04.3",
            str(workspace),
            str(output),
        ]
        if not wait:
            return subprocess.Popen(
                command,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        return subprocess.run(
            command,
            check=False,
            capture_output=True,
            env=environment,
            text=True,
        )

    @staticmethod
    def seed_local_packages(workspace: Path, marker: bytes = b"candidate\n") -> None:
        for name in (
            "syswarden_4.04.3_amd64.deb",
            "syswarden-4.04.3-1.x86_64.rpm",
            "syswarden_4.04.3_x86_64.apk",
        ):
            (workspace / name).write_bytes(marker + name.encode("ascii") + b"\n")

    def test_local_checksum_publication_replaces_stale_manifest_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            output = root / "packages"
            workspace.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            self.seed_local_packages(workspace)
            manifest = output / "SHA256SUMS.txt"
            manifest.write_text("stale manifest\n", encoding="ascii")

            result = self.run_local_publication(workspace, output)
            self.assertEqual(result.returncode, 0, result)
            expected = "".join(
                f"{hashlib.sha256((workspace / name).read_bytes()).hexdigest()}  {name}\n"
                for name in (
                    "syswarden_4.04.3_amd64.deb",
                    "syswarden-4.04.3-1.x86_64.rpm",
                    "syswarden_4.04.3_x86_64.apk",
                )
            )
            self.assertEqual(manifest.read_text(encoding="ascii"), expected)
            metadata = manifest.lstat()
            self.assertTrue(stat.S_ISREG(metadata.st_mode))
            self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o644)
            self.assertEqual(metadata.st_nlink, 1)

    def test_local_checksum_publication_invalidates_stale_manifest_on_partial_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            output = root / "packages"
            workspace.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            self.seed_local_packages(workspace)
            missing = workspace / "syswarden-4.04.3-1.x86_64.rpm"
            missing.unlink()
            manifest = output / "SHA256SUMS.txt"
            manifest.write_text("stale manifest\n", encoding="ascii")

            result = self.run_local_publication(workspace, output)
            self.assertNotEqual(result.returncode, 0, result)
            self.assertFalse(manifest.exists() or manifest.is_symlink())
            self.assertEqual(
                (output / "syswarden_4.04.3_amd64.deb").read_bytes(),
                (workspace / "syswarden_4.04.3_amd64.deb").read_bytes(),
            )
            self.assertFalse((output / missing.name).exists())

    def test_local_checksum_publication_rejects_unsafe_manifest_before_packages(
        self,
    ) -> None:
        for kind in ("symlink", "directory"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                workspace = root / "workspace"
                output = root / "packages"
                workspace.mkdir(mode=0o700)
                output.mkdir(mode=0o700)
                self.seed_local_packages(workspace)
                manifest = output / "SHA256SUMS.txt"
                sentinel = root / "sentinel"
                sentinel.write_text("operator-owned\n", encoding="ascii")
                if kind == "symlink":
                    manifest.symlink_to(sentinel)
                else:
                    manifest.mkdir()

                result = self.run_local_publication(workspace, output)
                self.assertNotEqual(result.returncode, 0, result)
                self.assertEqual(sentinel.read_text(encoding="ascii"), "operator-owned\n")
                self.assertFalse((output / "syswarden_4.04.3_amd64.deb").exists())
                if kind == "symlink":
                    self.assertTrue(manifest.is_symlink())
                else:
                    self.assertTrue(manifest.is_dir())

    def test_local_checksum_publication_rejects_unsafe_private_package(self) -> None:
        for kind in ("symlink", "directory", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                workspace = root / "workspace"
                output = root / "packages"
                workspace.mkdir(mode=0o700)
                output.mkdir(mode=0o700)
                self.seed_local_packages(workspace)
                package = workspace / "syswarden_4.04.3_amd64.deb"
                package.unlink()
                sentinel = root / "sentinel"
                sentinel.write_text("operator-owned\n", encoding="ascii")
                if kind == "symlink":
                    package.symlink_to(sentinel)
                elif kind == "directory":
                    package.mkdir()
                else:
                    os.link(sentinel, package)
                manifest = output / "SHA256SUMS.txt"
                manifest.write_text("stale manifest\n", encoding="ascii")

                result = self.run_local_publication(workspace, output)
                self.assertNotEqual(result.returncode, 0, result)
                self.assertFalse(manifest.exists() or manifest.is_symlink())
                self.assertEqual(sentinel.read_text(encoding="ascii"), "operator-owned\n")
                self.assertFalse((output / package.name).exists())

    def test_local_checksum_publication_removes_manifest_after_final_check_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            output = root / "packages"
            commands = root / "commands"
            workspace.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            commands.mkdir(mode=0o700)
            self.seed_local_packages(workspace)
            real_sha256sum = shutil.which("sha256sum")
            self.assertIsNotNone(real_sha256sum)
            shim = commands / "sha256sum"
            shim.write_text(
                "#!/bin/sh\n"
                'if [ "$PWD" = "$SYSWARDEN_TEST_FAIL_SHA_DIRECTORY" ] && '
                '[ "${1:-}" = --check ]; then\n'
                "    exit 73\n"
                "fi\n"
                'exec "$SYSWARDEN_TEST_REAL_SHA256SUM" "$@"\n',
                encoding="ascii",
            )
            shim.chmod(0o700)
            environment = os.environ.copy()
            environment.update(
                {
                    "PATH": f"{commands}:{environment['PATH']}",
                    "SYSWARDEN_TEST_FAIL_SHA_DIRECTORY": str(output),
                    "SYSWARDEN_TEST_REAL_SHA256SUM": str(real_sha256sum),
                }
            )

            result = self.run_local_publication(
                workspace,
                output,
                environment=environment,
            )
            self.assertNotEqual(result.returncode, 0, result)
            manifest = output / "SHA256SUMS.txt"
            self.assertFalse(manifest.exists() or manifest.is_symlink())

    def test_local_checksum_publication_waits_for_exclusive_directory_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            output = root / "packages"
            workspace.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            self.seed_local_packages(workspace)
            manifest = output / "SHA256SUMS.txt"
            manifest.write_text("stale manifest\n", encoding="ascii")
            directory_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
            process: subprocess.Popen[str] | None = None
            try:
                fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                spawned = self.run_local_publication(workspace, output, wait=False)
                self.assertIsInstance(spawned, subprocess.Popen)
                process = spawned
                time.sleep(0.2)
                self.assertIsNone(process.poll(), "publisher did not wait for the lock")
                self.assertEqual(manifest.read_text(encoding="ascii"), "stale manifest\n")
                self.assertFalse((output / "syswarden_4.04.3_amd64.deb").exists())
                fcntl.flock(directory_fd, fcntl.LOCK_UN)
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0, (stdout, stderr))
            finally:
                fcntl.flock(directory_fd, fcntl.LOCK_UN)
                os.close(directory_fd)
                if process is not None and process.poll() is None:
                    stop_test_process(process)

    def test_local_builder_vcs_provenance_gate_is_exact(self) -> None:
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        start = source.index("validate_vcs_binary() {")
        end = source.index("\n}\n\nfor artifact", start) + len("\n}\n")
        function = source[start:end]
        revision = "a" * 40
        commit_time = "2026-09-04T20:03:22Z"
        valid = [
            "/tmp/artifact: go1.26.12",
            "\tbuild\tvcs=git",
            f"\tbuild\tvcs.revision={revision}",
            f"\tbuild\tvcs.time={commit_time}",
            "\tbuild\tvcs.modified=false",
        ]
        cases = {
            "valid": (valid, True),
            "wrong revision": (
                [line.replace(revision, "b" * 40) for line in valid],
                False,
            ),
            "wrong time": (
                [line.replace(commit_time, "2026-09-04T20:03:23Z") for line in valid],
                False,
            ),
            "modified": (
                [line.replace("vcs.modified=false", "vcs.modified=true") for line in valid],
                False,
            ),
            "missing": (valid[:-1], False),
            "duplicate": (valid + [f"\tbuild\tvcs.revision={revision}"], False),
            "extra": (valid + ["\tbuild\tvcs.extra=unexpected"], False),
        }
        with tempfile.TemporaryDirectory(prefix="sw-vcs-gate-", dir="/tmp") as temporary:
            root = Path(temporary)
            fixture = root / "build-info.txt"
            fake_go = root / "go"
            fake_go.write_text(
                "#!/bin/sh\n"
                "[ \"$1\" = version ] && [ \"$2\" = -m ] || exit 2\n"
                "cat \"${VCS_BUILD_INFO}\"\n",
                encoding="utf-8",
            )
            fake_go.chmod(0o700)
            environment = {
                **os.environ,
                "GO_BIN": str(fake_go),
                "SOURCE_COMMIT": revision,
                "SOURCE_VCS_TIME": commit_time,
                "VCS_BUILD_INFO": str(fixture),
            }
            for name, (lines, accepted) in cases.items():
                with self.subTest(name=name):
                    fixture.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    result = subprocess.run(
                        (
                            "/bin/bash",
                            "-c",
                            function + "\nvalidate_vcs_binary /tmp/artifact\n",
                        ),
                        check=False,
                        capture_output=True,
                        text=True,
                        env=environment,
                    )
                    self.assertEqual(result.returncode == 0, accepted, result)

    def test_linked_worktree_build_uses_exact_candidate_provenance(self) -> None:
        git = shutil.which("git")
        go = shutil.which("go")
        if git is None or go is None:
            self.skipTest("git and go are required for the linked-worktree regression")

        with tempfile.TemporaryDirectory(
            prefix="sw-linked-worktree-", dir="/tmp"
        ) as temporary:
            root = Path(temporary)
            primary = root / "primary"
            candidate = root / "candidate"

            def run_git(
                repository: Path,
                *arguments: str,
                environment: dict[str, str] | None = None,
            ) -> str:
                return subprocess.run(
                    (
                        git,
                        "-c",
                        "core.fsmonitor=false",
                        "-C",
                        str(repository),
                        *arguments,
                    ),
                    check=True,
                    capture_output=True,
                    text=True,
                    env=environment,
                ).stdout.strip()

            def commit(repository: Path, message: str, timestamp: str) -> str:
                environment = {
                    **os.environ,
                    "GIT_AUTHOR_DATE": timestamp,
                    "GIT_COMMITTER_DATE": timestamp,
                }
                run_git(repository, "add", ".", environment=environment)
                run_git(
                    repository,
                    "commit",
                    "-m",
                    message,
                    environment=environment,
                )
                return run_git(repository, "rev-parse", "HEAD")

            subprocess.run(
                (git, "init", "--initial-branch=main", str(primary)),
                check=True,
                capture_output=True,
                text=True,
            )
            run_git(primary, "config", "user.name", "SysWarden CI")
            run_git(primary, "config", "user.email", "ci@syswarden.invalid")
            component = primary / "src/core/component"
            component.mkdir(parents=True)
            (primary / "go.work").write_text(
                "go 1.26\n\nuse ./src/core/component\n",
                encoding="utf-8",
            )
            (component / "go.mod").write_text(
                "module example.invalid/syswarden-worktree\n\ngo 1.26\n",
                encoding="utf-8",
            )
            (component / "main.go").write_text(
                'package main\n\nfunc main() { println("base") }\n',
                encoding="utf-8",
            )
            base_revision = commit(primary, "base", "2026-09-04T20:02:22Z")
            run_git(primary, "worktree", "add", "-b", "candidate", str(candidate))
            (candidate / "src/core/component/main.go").write_text(
                'package main\n\nfunc main() { println("candidate") }\n',
                encoding="utf-8",
            )
            candidate_revision = commit(
                candidate,
                "candidate",
                "2026-09-04T20:03:22Z",
            )
            exclude_file = primary / ".git" / "info" / "exclude"
            exclude_file.write_text(
                exclude_file.read_text(encoding="utf-8") + "\nignored.go\n",
                encoding="utf-8",
            )
            (candidate / "src/core/component/ignored.go").write_text(
                'package main\n\nfunc init() { println("ignored injection") }\n',
                encoding="utf-8",
            )
            self.assertNotEqual(candidate_revision, base_revision)
            self.assertEqual(run_git(primary, "rev-parse", "HEAD"), base_revision)
            self.assertEqual(
                run_git(
                    candidate,
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                ),
                "",
            )
            git_directory = run_git(candidate, "rev-parse", "--absolute-git-dir")
            git_common_directory = run_git(
                candidate,
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            )
            exact_source = root / "exact-source"
            exact_source.mkdir(mode=0o700)
            source_archive = root / "exact-source.tar"
            run_git(
                candidate,
                "archive",
                "--format=tar",
                f"--output={source_archive}",
                candidate_revision,
            )
            with tarfile.open(source_archive, mode="r:") as archive:
                archive.extractall(exact_source, filter="data")
            self.assertFalse(
                (exact_source / "src/core/component/ignored.go").exists()
            )
            vcs_sentinel = exact_source / ".git"
            vcs_sentinel.mkdir(mode=0o500)
            self.assertEqual(list(vcs_sentinel.iterdir()), [])
            cache = Path(os.environ["GOCACHE"]) if os.environ.get("GOCACHE") else root / "go-cache"
            go_temporary = root / "go-tmp"
            cache.mkdir(mode=0o700, exist_ok=True)
            go_temporary.mkdir(mode=0o700)
            binary = root / "candidate-binary"
            build_environment = {
                **os.environ,
                "GIT_COMMON_DIR": git_common_directory,
                "GIT_DIR": git_directory,
                "GIT_WORK_TREE": str(exact_source),
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "core.fsmonitor",
                "GIT_CONFIG_VALUE_0": "false",
                "GOCACHE": str(cache),
                "GOCACHEPROG": "",
                "GOMODCACHE": str(root / "go-module-cache"),
                "GOPATH": str(root / "go-path"),
                "GOTMPDIR": str(go_temporary),
                "GOAMD64": "v1",
                "GOENV": "off",
                "GOEXPERIMENT": "",
                "GOFLAGS": "-mod=readonly",
                "GOTOOLCHAIN": "local",
                "GOWORK": str(exact_source / "go.work"),
            }
            build = subprocess.run(
                (
                    go,
                    "build",
                    "-buildvcs=true",
                    "-trimpath",
                    "-o",
                    str(binary),
                    "./src/core/component",
                ),
                cwd=exact_source,
                check=False,
                capture_output=True,
                text=True,
                env=build_environment,
            )
            self.assertEqual(build.returncode, 0, build)
            metadata = subprocess.run(
                (go, "version", "-m", str(binary)),
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.assertIn("\tbuild\tvcs=git\n", metadata)
            self.assertIn(
                f"\tbuild\tvcs.revision={candidate_revision}\n",
                metadata,
            )
            self.assertIn("\tbuild\tvcs.time=2026-09-04T20:03:22Z\n", metadata)
            self.assertIn("\tbuild\tvcs.modified=false\n", metadata)
            self.assertNotIn(f"\tbuild\tvcs.revision={base_revision}\n", metadata)

    def test_workflow_and_local_packages_have_exact_reproducibility_contract(self) -> None:
        local = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        version_step = workflow_step_script(
            self.workflow, "Validate and Export Version Contract"
        )
        normalization_step = workflow_step_script(
            self.workflow, "Normalize Package Input Timestamps"
        )
        workflow_deb = workflow_step_script(
            self.workflow, "Build Debian Package (.deb)"
        )
        workflow_rpm = workflow_step_script(
            self.workflow, "Build RHEL Family Package (.rpm)"
        )
        workflow_apk = workflow_step_script(
            self.workflow, "Build Alpine Package (.apk)"
        )
        workflow_validation = workflow_step_script(
            self.workflow, "Validate Package Metadata"
        )
        workflow_script_preparation = workflow_step_script(
            self.workflow, "Prepare Linux Maintainer Scripts"
        )
        local_deb = local.split("# Generate DEB", 1)[1].split(
            "# Generate RPM", 1
        )[0]
        local_rpm = local.split("# Generate RPM", 1)[1].split(
            "# Generate Alpine APK", 1
        )[0]
        local_apk = local.split("# Generate Alpine APK", 1)[1]

        self.assertIn(
            'SOURCE_DATE_EPOCH="$(git -c core.fsmonitor=false log -1 '
            '--format=%ct HEAD)"',
            version_step,
        )
        self.assertIn(
            'SOURCE_DATE_EPOCH="$(git -c core.fsmonitor=false -C "${REPOSITORY_ROOT}" log -1 '
            '--format=%ct HEAD)"',
            local,
        )
        self.assertIn(
            'if [[ ! "${SOURCE_DATE_EPOCH}" =~ ^[1-9][0-9]*$ ]]; then',
            version_step,
        )
        self.assertIn('echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"', version_step)
        for assignment in ("LC_ALL=C", "LANG=C", "TZ=UTC"):
            with self.subTest(environment=assignment):
                self.assertIn(f'echo "{assignment}" >> "${{GITHUB_ENV}}"', version_step)
                self.assertIn(f"export {assignment}", local)

        workflow_changelog_start = normalization_step.index(
            "prepare_rpm_changelog() {"
        )
        workflow_changelog_end = normalization_step.index(
            "\n}\n", workflow_changelog_start
        ) + len("\n}\n")
        workflow_changelog = normalization_step[
            workflow_changelog_start:workflow_changelog_end
        ]
        local_changelog_start = local.index("prepare_rpm_changelog() {")
        local_changelog_end = local.index("\n}\n", local_changelog_start) + len(
            "\n}\n"
        )
        local_changelog = local[local_changelog_start:local_changelog_end]
        for changelog in (workflow_changelog, local_changelog):
            self.assertIn('date --utc --date="@${SOURCE_DATE_EPOCH}"', changelog)
            self.assertIn('date --utc --date="${changelog_day} 12:00:00"', changelog)
            self.assertIn("SYSwarden Engineering - %s-%s", changelog)
            self.assertIn('chmod 0600 "${destination}"', changelog)
        self.assertIn('local package_release="$2"', workflow_changelog)
        self.assertIn('"${package_release}"', workflow_changelog)
        self.assertIn('local package_release="$2"', local_changelog)
        self.assertIn('"${package_release}"', local_changelog)

        workflow_normalizer_start = normalization_step.index(
            "normalize_package_mtimes() {"
        )
        workflow_normalizer_end = normalization_step.index(
            "\n}\n", workflow_normalizer_start
        ) + len("\n}\n")
        workflow_normalizer = normalization_step[
            workflow_normalizer_start:workflow_normalizer_end
        ]
        local_normalizer_start = local.index("normalize_package_mtimes() {")
        local_normalizer_end = local.index("\n}\n", local_normalizer_start) + len(
            "\n}\n"
        )
        local_normalizer = local[local_normalizer_start:local_normalizer_end]
        for normalizer in (workflow_normalizer, local_normalizer):
            self.assertIn('find "${target}" -depth -exec', normalizer)
            self.assertIn(
                'touch -h --date="@${SOURCE_DATE_EPOCH}" -- {} +', normalizer
            )
            self.assertIn('[ ! -e "${target}" ] && [ ! -L "${target}" ]', normalizer)

        for target in (
            "STAGING_AMD64",
            "STAGING_APK_AMD64",
            "PACKAGE_SCRIPTS",
            "PACKAGE_RPM_SCRIPTS",
        ):
            self.assertEqual(normalization_step.count(f'"${{{target}}}"'), 1, target)
        self.assertIn('  "${RPM_CHANGELOG}"\n', normalization_step)
        self.assertIn('  "${RPM_CHANGELOG}"\n', normalization_step)
        self.assertIn('  "${RPM_CHANGELOG}"\n', normalization_step)
        self.assertIn(
            'echo "RPM_CHANGELOG_EPOCH=${RPM_CHANGELOG_EPOCH}"',
            normalization_step,
        )
        local_targets = (
            "staging",
            "staging-rpm",
            "staging-apk",
            "preinst.sh",
            "postinst.sh",
            "prerm.sh",
            "postrm.sh",
            '"${RPM_SCRIPTS}"',
            '"${RPM_CHANGELOG}"',
        )
        local_normalization_call = local[
            local_normalizer_end : local.index("# 4. Generate Packages")
        ]
        for index, target in enumerate(local_targets):
            suffix = " \\" if index < len(local_targets) - 1 else ""
            self.assertIn(f"    {target}{suffix}\n", local_normalization_call)
        self.assertLess(
            self.workflow.index("Normalize Package Input Timestamps"),
            self.workflow.index("Build Debian Package (.deb)"),
        )
        self.assertLess(local_normalizer_end, local.index("# Generate DEB"))

        workflow_homepage = '--url "https://github.com/${{ github.repository }}"'
        local_homepage = '--url "https://github.com/duggytuxy/syswarden"'
        for block in (workflow_deb, workflow_rpm):
            self.assertEqual(block.count(workflow_homepage), 1)
        for block in (local_deb, local_rpm):
            self.assertEqual(block.count(local_homepage), 1)
        self.assertEqual(
            workflow_apk.count(
                'homepage: "https://github.com/${{ github.repository }}"'
            ),
            1,
        )
        self.assertEqual(
            local_apk.count('homepage: "https://github.com/duggytuxy/syswarden"'),
            1,
        )
        self.assertIn(
            '[[ "$(dpkg-deb --field "${path}" Homepage)" == '
            '"https://github.com/${{ github.repository }}" ]]',
            workflow_validation,
        )
        self.assertIn(
            "actual_url=\"$(rpm --query --package --queryformat '%{URL}'",
            workflow_validation,
        )
        self.assertIn(
            '[[ "${actual_url}" == '
            '"https://github.com/${{ github.repository }}" ]]',
            workflow_validation,
        )
        self.assertIn(
            "grep --fixed-strings --line-regexp --count -- "
            "'url = https://github.com/${{ github.repository }}'",
            workflow_validation,
        )
        self.assertEqual(local.count("validate_local_deb_homepage"), 2)
        self.assertIn(
            '[ "${homepage_lines}" = '
            'https://github.com/duggytuxy/syswarden ]',
            local,
        )
        self.assertIn(
            "[ \"$(rpm -qp --qf '%{URL}' \"${rpm_path}\")\" = "
            "https://github.com/duggytuxy/syswarden ] || return 1",
            local,
        )
        self.assertEqual(local.count("validate_local_apk_homepage"), 2)
        self.assertIn(
            "grep -Fxc 'url = https://github.com/duggytuxy/syswarden'",
            local,
        )

        for block, count in (
            (workflow_deb, 1),
            (workflow_rpm, 1),
            (local_deb, 1),
            (local_rpm, 1),
        ):
            self.assertEqual(
                block.count('--source-date-epoch-default "${SOURCE_DATE_EPOCH}"'),
                count,
            )
        rpm_defines = (
            "_binary_filedigest_algorithm 8",
            "_source_filedigest_algorithm 8",
            "use_source_date_epoch_as_buildtime 1",
            "clamp_mtime_to_source_date_epoch 1",
            "_buildhost syswarden-build.invalid",
        )
        for definition in rpm_defines:
            with self.subTest(rpm_definition=definition):
                flag = f'--rpm-rpmbuild-define "{definition}"'
                self.assertEqual(workflow_rpm.count(flag), 1)
                self.assertEqual(local_rpm.count(flag), 1)
        self.assertEqual(workflow_rpm.count("--rpm-digest sha256"), 1)
        self.assertEqual(local_rpm.count("--rpm-digest sha256"), 1)
        self.assertEqual(workflow_rpm.count('--rpm-changelog "${RPM_CHANGELOG}"'), 1)
        self.assertEqual(local_rpm.count('--rpm-changelog "${RPM_CHANGELOG}"'), 1)
        for rpm_block in (workflow_rpm, local_rpm):
            self.assertEqual(
                rpm_block.count("--directories /usr/share/doc/syswarden"), 1
            )
            self.assertEqual(
                rpm_block.count("--directories /usr/lib/systemd/system/syswarden-firewall.service.d"),
                1,
            )
        self.assertIn("prepare_rpm_scriptlet() {", workflow_script_preparation)
        self.assertIn("prepare_rpm_scriptlet() {", local)
        for source in (workflow_script_preparation, local):
            self.assertIn("sed 's/%/%%/g'", source)
        for script_name in ("preinst.sh", "postinst.sh", "prerm.sh", "postrm.sh"):
            with self.subTest(rpm_scriptlet=script_name):
                self.assertIn(
                    f'"${{SELECTED_PACKAGE_RPM_SCRIPTS}}/{script_name}"', workflow_rpm
                )
                self.assertNotIn(
                    f'"${{SELECTED_PACKAGE_RPM_SCRIPTS}}/{script_name}"', workflow_deb
                )
                self.assertNotIn(
                    f'"${{SELECTED_PACKAGE_RPM_SCRIPTS}}/{script_name}"', workflow_apk
                )
                if script_name == "postrm.sh":
                    self.assertIn('"${DEB_POST_REMOVE_OPTIONS[@]}"', workflow_deb)
                else:
                    self.assertIn(f'"${{DEB_SCRIPTS}}/{script_name}"', workflow_deb)
                self.assertIn(
                    f'"${{SELECTED_PACKAGE_SCRIPTS}}/{script_name}"', workflow_apk
                )
                self.assertIn(f'"${{RPM_SCRIPTS}}/{script_name}"', local_rpm)
                self.assertNotIn(f'"${{RPM_SCRIPTS}}/{script_name}"', local_deb)
                self.assertNotIn(f'"${{RPM_SCRIPTS}}/{script_name}"', local_apk)
                self.assertIn(
                    f'"${{SELECTED_PACKAGE_SCRIPTS}}/{script_name}"', workflow_validation
                )
                self.assertIn(
                    f"validate_local_rpm_scriptlet \"${{rpm_path}}\" ", local
                )
        for version in ("4.10.4", "5.00.0"):
            for record in generated_workflow_packages(version):
                if record["family"] == "apk":
                    variant_contracts.PackageVariantMetadataTests.assert_exact_nfpm_version(
                        self, record["config"], version, revision=version.startswith("5.")
                    )
                    continue
                arguments, environment = record["arguments"], record["environment"]
                self.assertEqual(arguments.count("--source-date-epoch-default"), 1)
                self.assertEqual(arguments[arguments.index("--source-date-epoch-default") + 1], environment["SOURCE_DATE_EPOCH"])
                rpm = record["family"] == "rpm"
                script_root = environment["PACKAGE_RPM_SCRIPTS" if rpm else "PACKAGE_SCRIPTS"]
                if version.startswith("5."):
                    script_root += "/" + record["name"]
                if not rpm:
                    script_root = str(Path(environment["PACKAGE_WORKSPACE"]) / ("deb-scripts-" + record["name"]))
                for flag, hook in (("--before-install", "preinst"), ("--after-install", "postinst"), ("--before-remove", "prerm"), ("--after-remove", "postrm")):
                    if not rpm and version.startswith("5.") and hook == "postrm":
                        self.assertNotIn(flag, arguments)
                    else:
                        self.assertEqual(arguments.count(flag), 1)
                        self.assertEqual(arguments[arguments.index(flag) + 1], f"{script_root}/{hook}.sh")
                if rpm:
                    definitions = [arguments[i + 1] for i, flag in enumerate(arguments) if flag == "--rpm-rpmbuild-define"]
                    self.assertCountEqual(definitions, rpm_defines)
                    self.assertEqual(arguments[arguments.index("--rpm-changelog") + 1], environment["RPM_CHANGELOG"])
        for query, expected in (
            ("%{BUILDTIME}", "${SOURCE_DATE_EPOCH}"),
            ("%{BUILDHOST}", "syswarden-build.invalid"),
            ("%{CHANGELOGTIME}", "${RPM_CHANGELOG_EPOCH}"),
        ):
            self.assertIn(query, workflow_validation)
            self.assertIn(expected, workflow_validation)
            self.assertIn(query, local)
            self.assertIn(expected, local)

        with tempfile.TemporaryDirectory() as temporary:
            root_path = Path(temporary)
            changelog_epochs: list[int] = []
            for index, (epoch, expected_date) in enumerate(
                (
                    (946684800, "Sat Jan  1 2000"),
                    (946771200, "Sun Jan  2 2000"),
                )
            ):
                destination = root_path / f"rpm-changelog-{index}"
                generated = subprocess.run(
                    [
                        "/bin/bash",
                        "-c",
                        local_changelog
                        + '\nprepare_rpm_changelog "$1" 1\n'
                        + 'printf "%s" "${RPM_CHANGELOG_EPOCH}"',
                        "rpm-changelog-cross-day-contract",
                        str(destination),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "LC_ALL": "C",
                        "SOURCE_DATE_EPOCH": str(epoch),
                        "TZ": "UTC",
                        "VERSION": "4.03.2",
                    },
                )
                self.assertEqual(generated.returncode, 0, generated)
                changelog_epochs.append(int(generated.stdout))
                self.assertEqual(
                    destination.read_text(encoding="utf-8"),
                    f"* {expected_date} SYSwarden Engineering - 4.03.2-1\n"
                    "- Package created with FPM\n",
                )
                self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            self.assertEqual(changelog_epochs[1] - changelog_epochs[0], 86400)

            epoch = 946684800
            root = Path(temporary) / "random workspace\nwith spaces"
            nested = root / "nested"
            nested.mkdir(parents=True)
            payload = nested / "payload\nname"
            payload.write_bytes(b"deterministic")
            dangling = root / "dangling link"
            dangling.symlink_to("missing-target")
            result = subprocess.run(
                [
                    "/bin/bash",
                    "-c",
                    local_normalizer + '\nnormalize_package_mtimes "$1"',
                    "package-mtime-contract",
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)},
            )
            self.assertEqual(result.returncode, 0, result)
            for path in (root, nested, payload, dangling):
                with self.subTest(normalized_path=path):
                    self.assertEqual(path.lstat().st_mtime_ns, epoch * 1_000_000_000)

            missing = subprocess.run(
                [
                    "/bin/bash",
                    "-c",
                    local_normalizer + '\nnormalize_package_mtimes "$1"',
                    "package-mtime-missing-contract",
                    str(root / "missing"),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)},
            )
            self.assertNotEqual(missing.returncode, 0, missing)
            self.assertIn("package timestamp target is missing", missing.stderr)

    def test_workflow_build_environment_and_static_source_are_exact(self) -> None:
        rejection = workflow_step_script(
            self.workflow, "Reject Redirected Git Environment"
        )
        go_validation = workflow_step_script(
            self.workflow, "Validate Hermetic Go Environment"
        )
        version = workflow_step_script(
            self.workflow, "Validate and Export Version Contract"
        )
        workspace = workflow_step_script(
            self.workflow, "Create Isolated Packaging Workspace"
        )
        static_build = workflow_step_script(
            self.workflow, "Build and Stage Static Alpine Binaries"
        )

        self.assertLess(
            self.workflow.index("Reject Redirected Git Environment"),
            self.workflow.index("Checkout Source Code"),
        )
        for assignment in (
            "GOAMD64: 'v1'",
            "GOCACHEPROG: ''",
            "GOENV: 'off'",
            "GOEXPERIMENT: ''",
            "GOFLAGS: '-mod=readonly'",
            "GOTOOLCHAIN: 'local'",
            "GOWORK: 'off'",
            "GIT_NO_REPLACE_OBJECTS: '1'",
        ):
            with self.subTest(workflow_environment=assignment):
                self.assertEqual(self.workflow.count(assignment), 1)

        redirected = (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_ATTR_SOURCE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GIT_EXEC_PATH",
            "GIT_NAMESPACE",
            "GIT_REPLACE_REF_BASE",
            "GIT_SHALLOW_FILE",
            "GIT_GRAFT_FILE",
            "GIT_QUARANTINE_PATH",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
        )
        for variable in redirected:
            with self.subTest(rejected_git_environment=variable):
                self.assertIn(f"  {variable}\n", rejection)
        self.assertIn('if [[ -v "${variable}" ]]', rejection)
        self.assertIn('[[ "${GIT_NO_REPLACE_OBJECTS}" == "1" ]]', rejection)
        guarded_environment = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith("GIT_")
        }
        guarded_environment["GIT_NO_REPLACE_OBJECTS"] = "1"
        accepted = subprocess.run(
            ("/bin/bash", "-c", rejection),
            check=False,
            capture_output=True,
            text=True,
            env=guarded_environment,
        )
        self.assertEqual(accepted.returncode, 0, accepted)
        for variable in (
            "GIT_COMMON_DIR",
            "GIT_NAMESPACE",
            "GIT_REPLACE_REF_BASE",
        ):
            with self.subTest(functional_git_environment_rejection=variable):
                rejected = subprocess.run(
                    ("/bin/bash", "-c", rejection),
                    check=False,
                    capture_output=True,
                    text=True,
                    env={**guarded_environment, variable: "/tmp/redirected"},
                )
                self.assertNotEqual(rejected.returncode, 0, rejected)
                self.assertIn(f"inherited {variable}", rejected.stderr)

        for check in (
            '[[ "$(go env GOVERSION)" == "go1.26.12" ]]',
            '[[ "${GOWORK}" == "off" ]]',
            '[[ "${GOENV}" == "off" ]]',
            '[[ "${GOAMD64}" == "v1" ]]',
            '[[ -z "${GOCACHEPROG}" ]]',
            '[[ "${GOTOOLCHAIN}" == "local" ]]',
            '[[ "${GOFLAGS}" == "-mod=readonly" ]]',
            '[[ -z "${GOEXPERIMENT}" ]]',
        ):
            with self.subTest(go_environment_check=check):
                self.assertIn(check, go_validation)

        self.assertIn("rev-parse --show-toplevel", version)
        self.assertIn("rev-parse --absolute-git-dir", version)
        self.assertIn(
            "rev-parse --path-format=absolute --git-common-dir", version
        )
        self.assertIn(
            '[[ "${SOURCE_GIT_COMMON_DIR}" != "${SOURCE_GIT_DIR}" ]]', version
        )
        self.assertIn("status --porcelain=v1 --untracked-files=all", version)
        self.assertIn('echo "SOURCE_GIT_DIR=${SOURCE_GIT_DIR}"', version)
        self.assertIn(
            'echo "SOURCE_GIT_COMMON_DIR=${SOURCE_GIT_COMMON_DIR}"', version
        )

        self.assertIn('EXACT_SOURCE_ROOT="${PACKAGE_WORKSPACE}/source-exact"', workspace)
        self.assertIn("git -c core.fsmonitor=false archive", workspace)
        self.assertIn('"${SOURCE_COMMIT_SHA}"', workspace)
        self.assertIn('GIT_WORK_TREE="${EXACT_SOURCE_ROOT}"', workspace)
        self.assertIn("--untracked-files=all", workspace)
        self.assertIn(
            "the source snapshot differs from the exact source commit",
            workspace,
        )

        for assignment in (
            'GIT_COMMON_DIR="${SOURCE_GIT_COMMON_DIR}"',
            'GIT_DIR="${SOURCE_GIT_DIR}"',
            'GIT_NO_REPLACE_OBJECTS=1',
            'GIT_WORK_TREE="${EXACT_SOURCE_ROOT}"',
            "GOAMD64=v1",
            "GOCACHEPROG=",
            'GOMODCACHE="${GOMODCACHE}"',
            'GOPATH="${GOPATH}"',
            'GOTMPDIR="${GOTMPDIR}"',
            "GOENV=off",
            "GOEXPERIMENT=",
            "GOFLAGS=-mod=readonly",
            "GOTOOLCHAIN=local",
            "GOWORK=off",
        ):
            with self.subTest(static_build_environment=assignment):
                self.assertIn(assignment, static_build)
        self.assertIn('GOWORK="${EXACT_SOURCE_ROOT}/go.work"', static_build)
        self.assertIn('go -C "${EXACT_SOURCE_ROOT}" build', static_build)
        self.assertIn('"./src/core/${component}"', static_build)
        self.assertIn(
            'go -C "${EXACT_SOURCE_ROOT}/src/core/${component}" mod download',
            static_build,
        )
        self.assertIn(
            'go -C "${EXACT_SOURCE_ROOT}/src/core/${component}" mod verify',
            static_build,
        )
        self.assertNotIn('go -C "src/core/${component}" build', static_build)
        self.assertIn(
            '"${EXACT_SOURCE_ROOT}/src/core/syswarden-core/signatures.json"',
            static_build,
        )
        self.assertIn('"${EXACT_SOURCE_ROOT}/LICENSE"', static_build)
        self.assertIn("GOAMD64=v1", static_build)
        self.assertIn("baseline AMD64 level", static_build)
        self.assertIn("chmod -R u+w -- $ResolvedGoModuleCache", BUILD_SCRIPT.read_text(encoding="utf-8"))

    def test_local_builder_closes_deb_mode_and_rpm_build_id_parity(self) -> None:
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        deb_block = source.split("# Generate DEB", 1)[1].split(
            "# Generate RPM", 1
        )[0]
        rpm_block = source.split("# Generate RPM", 1)[1].split(
            "# Generate Alpine APK", 1
        )[0]

        self.assertEqual(deb_block.count("umask 022"), 1)
        self.assertIn("(\n", deb_block)
        self.assertIn("\n    umask 022\n", deb_block)
        self.assertIn("\n    fpm -f -s dir -t deb", deb_block)
        self.assertTrue(deb_block.rstrip().endswith(")"))
        self.assertIn("validate_local_deb_changelog()", source)
        self.assertIn(
            '$1 == "-rw-r--r--" && $2 == "0/0"', source
        )
        self.assertIn(
            'local changelog_path="./usr/share/doc/${PACKAGE_NAME}/changelog.gz"',
            source,
        )
        self.assertIn('$6 == expected', source)

        self.assertIn("prepare_rpm_build_id_links()", source)
        self.assertIn("LC_ALL=C readelf --notes", source)
        self.assertIn("^[0-9a-f]{40}$", source)
        self.assertIn(
            '"../../../../opt/syswarden/bin/$(basename -- "${rpm_binary}")"',
            source,
        )
        self.assertEqual(
            source.count('--rpm-rpmbuild-define "_build_id_links none"'), 1
        )
        self.assertEqual(rpm_block.count("umask 022"), 1)
        self.assertIn("\n    fpm -f -s dir -t rpm", rpm_block)
        self.assertTrue(rpm_block.rstrip().endswith(")"))
        self.assertIn(
            "RPM_BUILD_ID_FPM_OPTIONS=(--directories /usr/lib/.build-id)", source
        )
        self.assertIn('"${RPM_BUILD_ID_FPM_OPTIONS[@]}"', rpm_block)
        self.assertIn("--directories /usr/share/doc/syswarden", rpm_block)
        self.assertIn("-C staging-rpm .", rpm_block)
        self.assertNotIn("-C staging .", rpm_block)
        self.assertIn("validate_local_rpm_build_ids()", source)
        for target in (
            "../../../../opt/syswarden/bin/syswarden-cli",
            "../../../../opt/syswarden/bin/syswarden-core",
            "../../../../opt/syswarden/bin/syswarden-tui",
        ):
            self.assertEqual(source.count(target), 1, target)

    def test_local_builder_rpm_build_id_preparation_is_exact_and_fail_closed(
        self,
    ) -> None:
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        start = source.index("prepare_rpm_build_id_links() {")
        end = source.index("\ninstall -d -m 0755 staging-rpm", start)
        function = source[start:end]
        build_ids = {
            "syswarden-cli": "11" + "1" * 38,
            "syswarden-core": "22" + "2" * 38,
            "syswarden-tui": "33" + "3" * 38,
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            readelf = fake_bin / "readelf"
            readelf.write_text(
                "#!/bin/sh\n"
                "name=${2##*/}\n"
                "if [ \"${COLLIDE:-0}\" = 1 ]; then\n"
                f"  id={'4' * 40}\n"
                "else\n"
                "  case \"${name}\" in\n"
                + "".join(
                    f"    {name}) id={build_id} ;;\n"
                    for name, build_id in build_ids.items()
                )
                + "    *) exit 1 ;;\n"
                "  esac\n"
                "fi\n"
                "printf '  Build ID: %s\\n' \"${id}\"\n",
                encoding="utf-8",
            )
            readelf.chmod(0o700)
            artifacts = []
            for name in build_ids:
                artifact = root / name
                artifact.write_bytes(b"fixture")
                artifacts.append(artifact)
            environment = {
                **os.environ,
                "PATH": f"{fake_bin}:/usr/bin:/bin",
            }

            staging = root / "staging"
            result = subprocess.run(
                [
                    "/bin/bash",
                    "-c",
                    function
                    + '\nprepare_rpm_build_id_links "$1" "$2" "$3" "$4"',
                    "rpm-build-id-contract",
                    str(staging),
                    *(str(path) for path in artifacts),
                ],
                check=False,
                capture_output=True,
                text=True,
                env=environment,
            )
            self.assertEqual(result.returncode, 0, result)
            build_id_root = staging / "usr/lib/.build-id"
            self.assertEqual(build_id_root.stat().st_mode & 0o777, 0o755)
            for name, build_id in build_ids.items():
                link = build_id_root / build_id[:2] / build_id[2:]
                self.assertTrue(link.is_symlink(), link)
                self.assertEqual(
                    os.readlink(link),
                    f"../../../../opt/syswarden/bin/{name}",
                )
                self.assertEqual(link.parent.stat().st_mode & 0o777, 0o755)

            collision = subprocess.run(
                [
                    "/bin/bash",
                    "-c",
                    function
                    + '\nprepare_rpm_build_id_links "$1" "$2" "$3" "$4"',
                    "rpm-build-id-collision",
                    str(root / "collision"),
                    *(str(path) for path in artifacts),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**environment, "COLLIDE": "1"},
            )
            self.assertNotEqual(collision.returncode, 0, collision)
            self.assertIn("share a GNU build-id", collision.stderr)

    def test_local_builder_exit_guard_detects_repository_mutation(self) -> None:
        source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        marker = "PACKAGE_STATE_CAPTURED=1\n"
        self.assertEqual(source.count(marker), 1)
        prelude = source.split(marker, 1)[0] + marker
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "repository"
            (repository / "scripts/ci").mkdir(parents=True)
            shutil.copy2(
                REPOSITORY / "scripts/ci/repository_state.py",
                repository / "scripts/ci/repository_state.py",
            )
            probe = repository / "probe-builder.sh"
            probe.write_text(
                prelude
                + 'printf "%s\\n" "mutated" >> "${REPOSITORY_ROOT}/tracked.txt"\n'
                + "exit 0\n",
                encoding="utf-8",
            )
            probe.chmod(0o700)
            (repository / "tracked.txt").write_text("baseline\n", encoding="utf-8")
            git_environment = {
                **os.environ,
                "GIT_AUTHOR_NAME": "SysWarden Test",
                "GIT_AUTHOR_EMAIL": "test@syswarden.invalid",
                "GIT_COMMITTER_NAME": "SysWarden Test",
                "GIT_COMMITTER_EMAIL": "test@syswarden.invalid",
            }
            subprocess.run(["git", "init", "-q", str(repository)], check=True, env=git_environment)
            subprocess.run(["git", "-C", str(repository), "add", "."], check=True, env=git_environment)
            subprocess.run(
                ["git", "-C", str(repository), "commit", "-q", "-m", "fixture"],
                check=True,
                env=git_environment,
            )
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            for name in ("go", "fpm", "nfpm"):
                command = mock_bin / name
                command.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                command.chmod(0o700)
            result = subprocess.run(
                [str(probe)],
                cwd=repository,
                check=False,
                capture_output=True,
                text=True,
                env={**git_environment, "PATH": f"{mock_bin}:{os.environ['PATH']}"},
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertIn("repository state changed during validation", result.stderr)
            self.assertEqual(
                (repository / "tracked.txt").read_text(encoding="utf-8"),
                "baseline\nmutated\n",
            )

    def test_all_package_outputs_use_the_isolated_asset_directory(self) -> None:
        assets = (
            '${PACKAGE_NAME}_${VERSION}_amd64.deb',
            "${PACKAGE_NAME}-${VERSION}-1.x86_64.rpm",
            '${PACKAGE_NAME}_${VERSION}_x86_64.apk',
        )
        for asset in assets:
            with self.subTest(asset=asset):
                self.assertIn(f'"${{PACKAGE_ASSETS}}/{asset}"', self.workflow)
        for version in ("4.10.4", "5.00.0"):
            for record in generated_workflow_packages(version):
                with self.subTest(version=version, package=record["path"]):
                    self.assertEqual(Path(record["path"]).parent, Path(record["environment"]["PACKAGE_ASSETS"]))
        self.assertIn('cd "${PACKAGE_ASSETS}"', self.workflow)
        self.assertIn('--packages "${PACKAGE_ASSETS}"', self.workflow)
        self.assertIn(
            "name: syswarden-packages-${{ env.VERSION }}",
            self.workflow,
        )
        self.assertIn(
            "path: ${{ steps.package_workspace.outputs.assets }}",
            self.workflow,
        )

    def test_linux_install_and_upgrade_preservation_contract(self) -> None:
        preinstall = self.script("preinst.sh")
        postinstall = self.script("postinst.sh")
        self.assertIn(
            "mv /opt/syswarden/syswarden-auto.conf "
            "/opt/syswarden/syswarden-auto.conf.migration_backup",
            preinstall,
        )
        self.assertIn(
            "[ ! -e /opt/syswarden/syswarden-auto.conf.migration_backup ]",
            preinstall,
        )
        self.assertIn("set -e", preinstall)
        self.assertIn('export SYSWARDEN_PKG_INSTALL=1', preinstall)
        self.assertIn("syswarden_preflight_alpine_cronie", preinstall)
        self.assertLess(
            preinstall.index("syswarden_preflight_install_barriers\n"),
            preinstall.index("syswarden_preflight_alpine_cronie\n"),
        )
        self.assertLess(
            preinstall.index("syswarden_preflight_install_barriers\n"),
            preinstall.index("syswarden_preflight_systemd_ordering_dropin\n"),
        )
        self.assertLess(
            preinstall.index("syswarden_preflight_systemd_ordering_dropin\n"),
            preinstall.index("secure_private_directory() {"),
        )
        self.assertLess(
            preinstall.index('export SYSWARDEN_PKG_INSTALL=1'),
            preinstall.index("syswarden_retire_legacy_webtui / || exit 1"),
        )
        self.assertIn('export SYSWARDEN_PKG_INSTALL=1', postinstall)
        self.assertIn("set -e", postinstall)
        self.assertIn("syswarden_preflight_alpine_cronie", postinstall)
        self.assertLess(
            postinstall.index("syswarden_preflight_install_barriers\n"),
            postinstall.index("syswarden_preflight_alpine_cronie\n"),
        )
        self.assertIn('[ "$1" = "2" ]', postinstall)
        self.assertIn('[ "$1" = "configure" ]', postinstall)
        self.assertIn("syswarden_classify_service_manager", postinstall)
        self.assertNotIn("/opt/syswarden/bin/syswarden-cli reload", postinstall)
        self.assertIn(
            "Service-manager runtime is offline; host configuration is deferred until an explicit online install.",
            postinstall,
        )
        self.assertIn('! modular_config_complete', postinstall)
        self.assertIn('marker=/etc/syswarden/config/.migration-in-progress', postinstall)
        self.assertIn('archive=/opt/syswarden/syswarden-auto.conf.bak', postinstall)
        self.assertIn('[ ! -e "${archive}" ] && [ ! -L "${archive}" ]', postinstall)
        self.assertIn('mv "${source}.migrated" "${archive}"', postinstall)
        self.assertIn("Refusing a symlinked legacy configuration path", preinstall)
        self.assertLess(
            postinstall.index("migrate_legacy_configuration\n"),
            postinstall.index('if [ "$1" = "2" ]'),
        )
        self.assertNotRegex(postinstall, r"migrate-config[^\n]*\|\|\s*true")
        self.assertIn('/opt/syswarden/bin/syswarden-cli install', postinstall)
        self.assertIn('[ -f /etc/alpine-release ]', postinstall)

    def test_offline_qualification_flag_cannot_bypass_nonfresh_hook_refusal(self) -> None:
        guard = 'if [ "${SYSWARDEN_OFFLINE_QUALIFICATION:-}" = 1 ]; then'
        for source_name, loader in (
            ("workflow", self.script),
            ("local", self.local_build_script),
        ):
            for script_name, mutation_tokens in (
                (
                    "preinst.sh",
                    (
                        "secure_private_directory() {",
                        "syswarden_retire_legacy_webtui / || exit 1",
                        "mv /opt/syswarden/syswarden-auto.conf",
                    ),
                ),
                (
                    "postinst.sh",
                    (
                        "migrate_legacy_configuration\n",
                        "/opt/syswarden/bin/syswarden-cli install",
                        "syswarden_consume_deferred_purge_marker",
                    ),
                ),
            ):
                with self.subTest(source=source_name, script=script_name):
                    script = loader(script_name)
                    body = script[script.rindex("set -e\nexport SYSWARDEN_PKG_INSTALL=1\n") :]
                    self.assertEqual(body.count(guard), 1)
                    guard_index = body.index(guard)
                    self.assertLess(body.index("syswarden_require_fresh_native_install || exit 1"), guard_index)
                    if script_name == "preinst.sh":
                        self.assertLess(body.index("syswarden_preflight_alpine_cronie\n"), guard_index)
                    else:
                        self.assertLess(guard_index, body.index("syswarden_preflight_alpine_cronie\n"))
                    self.assertLess(
                        body.index("syswarden_preflight_install_barriers\n"),
                        guard_index,
                    )
                    guard_body = body[guard_index : body.index("\nfi\n", guard_index)]
                    self.assertIn("exit 0", guard_body)
                    self.assertIn("syswarden_deferred_present", guard_body)
                    self.assertIn("syswarden_finalizing_present", guard_body)
                    for token in mutation_tokens:
                        self.assertLess(guard_index, body.index(token), token)

        install_source = INSTALL_COMMAND_SOURCE.read_text(encoding="utf-8")
        activation = install_source.index("if system.OfflineQualificationActivation()")
        migration = install_source.index(
            "prepareOfflineQualificationActivationConfiguration(", activation
        )
        defaults = install_source.index("preflightConfiguredCronScheduling()", migration)
        self.assertLess(activation, migration)
        self.assertLess(migration, defaults)

    def test_alpine_cronie_runlevel_parser_matches_openrc_verbose_output(self) -> None:
        node04_runlevels = (
            "                crond |                                        \n"
            "               cronie |      default                           \n"
        )
        crond_enabled = (
            "                crond |      default                           \n"
            "               cronie |      default                           \n"
        )

        def validate(runlevels: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; printf "%s" "$2" | '
                    "syswarden_validate_alpine_cronie_runlevels",
                    "probe",
                    str(ALPINE_CRONIE_PREFLIGHT_HELPER),
                    runlevels,
                ],
                check=False,
                capture_output=True,
                text=True,
            )

        accepted = validate(node04_runlevels)
        self.assertEqual(accepted.returncode, 0, accepted)
        rejected = validate(crond_enabled)
        self.assertNotEqual(rejected.returncode, 0, rejected)

    def test_alpine_cronie_helper_retains_historical_deferred_activation_contract(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            mock_bin = Path(temporary)
            (mock_bin / "apk").write_text(
                "#!/bin/sh\n"
                "[ \"${SYSWARDEN_TEST_APK_READY:-0}\" = 1 ] || exit 1\n"
                "case \"$*\" in\n"
                "  'info --installed cronie'|'info --installed cronie-openrc') exit 0 ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (mock_bin / "rc-service").write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  '--exists cronie') exit 0 ;;\n"
                "  'cronie status') [ \"${SYSWARDEN_TEST_CRONIE_ACTIVE:-0}\" = 1 ] ;;\n"
                "  '--exists crond') exit 0 ;;\n"
                "  'crond status') [ \"${SYSWARDEN_TEST_CROND_ACTIVE:-0}\" = 1 ] ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (mock_bin / "rc-update").write_text(
                "#!/bin/sh\n"
                "[ \"$*\" = 'show -v' ] || exit 1\n"
                "printf '%s\\n' \"${SYSWARDEN_TEST_RUNLEVELS:-}\"\n",
                encoding="utf-8",
            )
            for command in ("apk", "rc-service", "rc-update"):
                (mock_bin / command).chmod(0o700)

            def run_hook(
                script_name: str,
                apk_script: str,
                *,
                packages_ready: bool,
                cronie_active: bool,
            ) -> subprocess.CompletedProcess[str]:
                script = self.script(script_name)
                invocation = "\nsyswarden_preflight_alpine_cronie\n"
                if script_name in ("preupgrade.sh", "postupgrade.sh"):
                    self.assertEqual(script, (REPOSITORY / "scripts/ci" / ("package_apk_" + script_name)).read_text())
                else:
                    self.assertIn(invocation, script)
                # Fresh hooks now exit before this historical activation helper.
                # Exercise its preserved behavior independently; whole-hook fresh
                # non-activation is covered by package_fresh_configuration_test.
                if script_name not in ("preupgrade.sh", "postupgrade.sh"):
                    self.assertIn("set -e\nexport SYSWARDEN_PKG_INSTALL=1", script)
                prefix = ("set -e\n" + ALPINE_CRONIE_PREFLIGHT_HELPER.read_text(encoding="utf-8") + invocation).replace(
                    "[ -f /etc/alpine-release ] || return 0",
                    '[ "${SYSWARDEN_TEST_ALPINE:-}" = 1 ] || return 0',
                ).replace(
                    "syswarden_classify_service_manager / openrc",
                    "printf '%s\\n' ACTIVE",
                )
                prefix = prefix.replace(
                    "syswarden_preflight_wireguard /\n",
                    f"syswarden_preflight_wireguard '{mock_bin}'\n",
                )
                probe = prefix + "printf '%s\\n' partial-configuration-reached; exit 97\n"
                return subprocess.run(
                    ["/bin/sh", "-c", probe, f"{apk_script}-contract", "4.3.3"],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": f"{mock_bin}:{os.environ['PATH']}",
                        "APK_PACKAGE": "syswarden",
                        "APK_SCRIPT": apk_script,
                        "SYSWARDEN_TEST_ALPINE": "1",
                        "SYSWARDEN_TEST_APK_READY": "1" if packages_ready else "0",
                        "SYSWARDEN_TEST_CRONIE_ACTIVE": "1" if cronie_active else "0",
                        "SYSWARDEN_TEST_CROND_ACTIVE": "0",
                        "SYSWARDEN_TEST_RUNLEVELS": "crond |\ncronie | default",
                    },
                )

            deferred = (
                ("preinst.sh", "pre-install", False, False),
                # Dependencies can be visible later in the fresh transaction,
                # while Cronie still is not enabled or started.
                ("postinst.sh", "post-install", True, False),
            )
            for script_name, apk_script, packages_ready, cronie_active in deferred:
                with self.subTest(hook=apk_script, state="deferred"):
                    result = run_hook(
                        script_name,
                        apk_script,
                        packages_ready=packages_ready,
                        cronie_active=cronie_active,
                    )
                    self.assertEqual(result.returncode, 0, result)
                    self.assertNotIn("partial-configuration-reached", result.stdout)
                    self.assertIn("activation is deferred", result.stderr)
                    self.assertIn(
                        "SYSWARDEN_PKG_INSTALL=1 /opt/syswarden/bin/syswarden-cli install",
                        result.stderr,
                    )
                    self.assertNotIn("ln -sf", result.stderr)
                    self.assertIn(
                        "syswarden_remove_openrc_runlevels crond",
                        result.stderr,
                    )
                    self.assertIn(
                        "syswarden_remove_openrc_runlevels cronie",
                        result.stderr,
                    )
                    self.assertNotIn("rc-update del crond 2>/dev/null", result.stderr)

            strict_upgrades = (
                ("preupgrade.sh", "pre-upgrade", False, False),
                ("postupgrade.sh", "post-upgrade", True, False),
            )
            for script_name, apk_script, packages_ready, cronie_active in strict_upgrades:
                with self.subTest(hook=apk_script, state="strict"):
                    result = run_hook(
                        script_name,
                        apk_script,
                        packages_ready=packages_ready,
                        cronie_active=cronie_active,
                    )
                    self.assertNotEqual(result.returncode, 0, result)
                    self.assertNotIn("partial-configuration-reached", result.stdout)
                    self.assertNotIn("activation is deferred", result.stderr)

            for script_name, apk_script in (
                ("preinst.sh", "pre-install"),
                ("postinst.sh", "post-install"),
                ("preupgrade.sh", "pre-upgrade"),
                ("postupgrade.sh", "post-upgrade"),
            ):
                with self.subTest(hook=apk_script, state="ready"):
                    result = run_hook(
                        script_name,
                        apk_script,
                        packages_ready=True,
                        cronie_active=True,
                    )
                    self.assertEqual(result.returncode, 97, result)
                    self.assertEqual(result.stdout, "partial-configuration-reached\n")

    def test_alpine_deferred_activation_removes_every_bounded_openrc_runlevel(
        self,
    ) -> None:
        helper = ALPINE_CRONIE_PREFLIGHT_HELPER.read_text(encoding="utf-8")
        activation = helper.split(
            "/bin/sh -eu <<'SYSWARDEN_ACTIVATE'\n", 1
        )[1].split("\nSYSWARDEN_ACTIVATE\n", 1)[0]
        activation = activation.replace(
            "SYSWARDEN_PKG_INSTALL=1 /opt/syswarden/bin/syswarden-cli install",
            "SYSWARDEN_PKG_INSTALL=1 syswarden-test-install",
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            mock_bin = root / "bin"
            mock_bin.mkdir(mode=0o700)
            log = root / "calls"
            crond_state = root / "crond-state"
            cronie_state = root / "cronie-state"
            crond_runlevels = root / "crond-runlevels"
            cronie_runlevels = root / "cronie-runlevels"
            (mock_bin / "rc-update").write_text(
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                "  show)\n"
                "    [ \"${2:-}\" = -v ] || exit 1\n"
                "    printf 'crond | %s\\ncronie | %s\\n' \\\n"
                "      \"$(cat \"${SYSWARDEN_TEST_CROND_RUNLEVELS}\")\" \\\n"
                "      \"$(cat \"${SYSWARDEN_TEST_CRONIE_RUNLEVELS}\")\"\n"
                "    ;;\n"
                "  del)\n"
                "    [ \"$#\" -eq 3 ] || exit 1\n"
                "    printf 'rc-update:%s\\n' \"$*\" >> \"${SYSWARDEN_TEST_LOG}\"\n"
                "    case \"$2\" in\n"
                "      crond) state=${SYSWARDEN_TEST_CROND_RUNLEVELS} ;;\n"
                "      cronie) state=${SYSWARDEN_TEST_CRONIE_RUNLEVELS} ;;\n"
                "      *) exit 1 ;;\n"
                "    esac\n"
                "    next=\n"
                "    for candidate in $(cat \"${state}\"); do\n"
                "      [ \"${candidate}\" = \"$3\" ] || next=\"${next}${next:+ }${candidate}\"\n"
                "    done\n"
                "    printf '%s\\n' \"${next}\" > \"${state}\"\n"
                "    ;;\n"
                "  add)\n"
                "    [ \"$#\" -eq 3 ] && [ \"$2\" = cronie ] || exit 1\n"
                "    printf 'rc-update:%s\\n' \"$*\" >> \"${SYSWARDEN_TEST_LOG}\"\n"
                "    state=${SYSWARDEN_TEST_CRONIE_RUNLEVELS}\n"
                "    current=$(cat \"${state}\")\n"
                "    case \" ${current} \" in\n"
                "      *\" $3 \"*) ;;\n"
                "      *) printf '%s\\n' \"${current}${current:+ }$3\" > \"${state}\" ;;\n"
                "    esac\n"
                "    ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (mock_bin / "rc-service").write_text(
                "#!/bin/sh\n"
                "printf 'rc-service:%s\\n' \"$*\" >> \"${SYSWARDEN_TEST_LOG}\"\n"
                "case \"$*\" in\n"
                "  '--exists crond'|'--exists cronie') exit 0 ;;\n"
                "  'crond status')\n"
                "    [ \"$(cat \"${SYSWARDEN_TEST_CROND_STATE}\")\" = active ] && exit 0\n"
                "    exit 3\n"
                "    ;;\n"
                "  'crond stop')\n"
                "    [ \"$(cat \"${SYSWARDEN_TEST_CROND_STATE}\")\" = active ] || exit 1\n"
                "    [ \"${SYSWARDEN_TEST_CROND_STOP_FAIL:-0}\" != 1 ] || exit 41\n"
                "    printf '%s\\n' inactive > \"${SYSWARDEN_TEST_CROND_STATE}\"\n"
                "    ;;\n"
                "  'cronie status')\n"
                "    [ \"$(cat \"${SYSWARDEN_TEST_CRONIE_STATE}\")\" = active ] && exit 0\n"
                "    exit 3\n"
                "    ;;\n"
                "  'cronie start')\n"
                "    printf '%s\\n' active > \"${SYSWARDEN_TEST_CRONIE_STATE}\"\n"
                "    ;;\n"
                "  'cronie stop') exit 42 ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (mock_bin / "syswarden-test-install").write_text(
                "#!/bin/sh\n"
                "printf 'install:%s\\n' \"${SYSWARDEN_PKG_INSTALL:-unset}\" >> \"${SYSWARDEN_TEST_LOG}\"\n",
                encoding="utf-8",
            )
            for command in (
                "rc-update",
                "rc-service",
                "syswarden-test-install",
            ):
                (mock_bin / command).chmod(0o700)

            def run_activation(
                crond_levels: str,
                cronie_levels: str,
                *,
                crond_active: bool,
                cronie_active: bool,
                crond_stop_fails: bool = False,
            ) -> subprocess.CompletedProcess[str]:
                log.unlink(missing_ok=True)
                crond_state.write_text(
                    "active\n" if crond_active else "inactive\n", encoding="ascii"
                )
                cronie_state.write_text(
                    "active\n" if cronie_active else "inactive\n", encoding="ascii"
                )
                crond_runlevels.write_text(f"{crond_levels}\n", encoding="ascii")
                cronie_runlevels.write_text(f"{cronie_levels}\n", encoding="ascii")
                return subprocess.run(
                    ["/bin/sh", "-eu", "-c", activation],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": f"{mock_bin}:{os.environ['PATH']}",
                        "SYSWARDEN_TEST_LOG": str(log),
                        "SYSWARDEN_TEST_CROND_STATE": str(crond_state),
                        "SYSWARDEN_TEST_CRONIE_STATE": str(cronie_state),
                        "SYSWARDEN_TEST_CROND_RUNLEVELS": str(crond_runlevels),
                        "SYSWARDEN_TEST_CRONIE_RUNLEVELS": str(cronie_runlevels),
                        "SYSWARDEN_TEST_CROND_STOP_FAIL": (
                            "1" if crond_stop_fails else "0"
                        ),
                    },
                )

            accepted = run_activation(
                "boot default custom-runlevel",
                "boot default",
                crond_active=True,
                cronie_active=False,
            )
            self.assertEqual(accepted.returncode, 0, accepted)
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                [
                    "rc-service:--exists cronie",
                    "rc-service:cronie status",
                    "rc-service:--exists crond",
                    "rc-service:crond status",
                    "rc-service:crond stop",
                    "rc-update:del crond boot",
                    "rc-update:del crond default",
                    "rc-update:del crond custom-runlevel",
                    "rc-update:del cronie boot",
                    "rc-update:del cronie default",
                    "rc-update:add cronie default",
                    "rc-service:cronie start",
                    "rc-service:--exists crond",
                    "rc-service:crond status",
                    "rc-service:--exists cronie",
                    "rc-service:cronie status",
                    "install:1",
                ],
            )
            self.assertEqual(crond_state.read_text(encoding="ascii"), "inactive\n")
            self.assertEqual(cronie_state.read_text(encoding="ascii"), "active\n")
            self.assertEqual(crond_runlevels.read_text(encoding="ascii"), "\n")
            self.assertEqual(cronie_runlevels.read_text(encoding="ascii"), "default\n")

            failed_stop = run_activation(
                "default",
                "",
                crond_active=True,
                cronie_active=False,
                crond_stop_fails=True,
            )
            self.assertEqual(failed_stop.returncode, 41, failed_stop)
            failed_stop_calls = log.read_text(encoding="utf-8")
            self.assertIn("rc-service:crond stop", failed_stop_calls)
            self.assertNotIn("rc-update:del", failed_stop_calls)
            self.assertNotIn("install:1", failed_stop_calls)

            too_many_cronie = " ".join(
                f"cronie-level{index}" for index in range(33)
            )
            for case_name, invalid_cronie in (
                ("malformed", "default invalid/runlevel"),
                ("over-bound", too_many_cronie),
            ):
                with self.subTest(cronie_preflight=case_name):
                    rejected_cronie = run_activation(
                        "default",
                        invalid_cronie,
                        crond_active=True,
                        cronie_active=True,
                    )
                    self.assertNotEqual(
                        rejected_cronie.returncode, 0, rejected_cronie
                    )
                    preflight_calls = (
                        log.read_text(encoding="utf-8") if log.exists() else ""
                    )
                    self.assertEqual(preflight_calls, "")

            already_active = run_activation(
                "boot",
                "boot",
                crond_active=False,
                cronie_active=True,
            )
            self.assertEqual(already_active.returncode, 0, already_active)
            active_calls = log.read_text(encoding="utf-8")
            self.assertNotIn("rc-service:crond stop", active_calls)
            self.assertNotIn("rc-service:cronie stop", active_calls)
            self.assertNotIn("rc-service:cronie start", active_calls)
            self.assertEqual(crond_runlevels.read_text(encoding="ascii"), "\n")
            self.assertEqual(cronie_runlevels.read_text(encoding="ascii"), "default\n")

            too_many = " ".join(f"level{index}" for index in range(33))
            rejected = run_activation(
                too_many,
                "default",
                crond_active=False,
                cronie_active=True,
            )
            self.assertNotEqual(rejected.returncode, 0, rejected)
            bounded_calls = log.read_text(encoding="utf-8") if log.exists() else ""
            self.assertNotIn("rc-service:", bounded_calls)
            self.assertNotIn("rc-update:del", bounded_calls)
            self.assertNotIn("rc-update:add", bounded_calls)

    def test_package_preinstall_tightens_directories_and_rejects_links(self) -> None:
        for script_name in ("preinst.sh",):
            with self.subTest(script=script_name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                private = root / "private"
                private.mkdir(mode=0o755)
                private.chmod(0o755)
                function = self.secure_directory_function(script_name)
                self.assertIn("find", function)
                self.assertIn("-user", function)
                self.assertIn("-group", function)
                self.assertIn("identity changed while securing", function)

                tightened = subprocess.run(
                    ["/bin/sh", "-c", function + '\nsecure_private_directory "$1"', "probe", str(private)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(tightened.returncode, 0, tightened)
                self.assertEqual(private.stat().st_mode & 0o777, 0o750)

                target = root / "target"
                target.mkdir(mode=0o700)
                link = root / "link"
                link.symlink_to(target, target_is_directory=True)
                rejected = subprocess.run(
                    ["/bin/sh", "-c", function + '\nsecure_private_directory "$1"', "probe", str(link)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(rejected.returncode, 0, rejected)
                self.assertIn("Refusing unsafe SYSwarden directory", rejected.stderr)
                self.assertEqual(target.stat().st_mode & 0o777, 0o700)

    def test_install_barrier_preflight_precedes_mutation_and_is_read_only(self) -> None:
        owner = f"{os.getuid()}:{os.getgid()}"
        scripts = {
            "preinst": self.script("preinst.sh"),
            "postinst": self.script("postinst.sh"),
        }
        invocation = "\nsyswarden_preflight_install_barriers\n"
        prefixes: dict[str, str] = {}
        for name, script in scripts.items():
            start = script.index("syswarden_install_path_absent() {")
            end = script.index(invocation, start) + len(invocation)
            prefixes[name] = script[start:end]
        self.assertLess(
            scripts["preinst"].index(invocation),
            scripts["preinst"].index("secure_private_directory() {"),
        )
        install_calls = list(re.finditer(
            r"(?m)^[ \t]+/opt/syswarden/bin/syswarden-cli install$",
            scripts["postinst"],
        ))
        self.assertEqual(len(install_calls), 2)
        for call in install_calls:
            self.assertLess(scripts["postinst"].index(invocation), call.start())

        with tempfile.TemporaryDirectory(prefix="sw-install-barrier-", dir="/tmp") as temporary:
            root = Path(temporary)
            launcher_bin = root / "usr/local/bin"
            launcher_bin.mkdir(parents=True, mode=0o755)
            (launcher_bin / "syswarden").symlink_to("/opt/syswarden/bin/syswarden-cli")
            (launcher_bin / "syswarden-tui").symlink_to("/opt/syswarden/bin/syswarden-tui")
            state_root = root / "var/lib/syswarden"
            state_root.mkdir(parents=True, mode=0o750)
            state_root.chmod(0o750)
            parent = root / "var/lib"
            parent.chmod(0o755)
            active = state_root / "removal-in-progress-v1"
            deferred = state_root / "removed-awaiting-purge-v1"
            finalizing = parent / ".syswarden-removal-finalizing-v1"
            payload = b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n"
            operator = state_root / "operator.json"
            operator.write_bytes(b"operator\n")
            operator.chmod(0o600)

            def prepare(script: str) -> str:
                # Admission has its own protected-path tests. This fixture
                # isolates the removal-barrier ordering and preservation.
                script = script.replace("syswarden_preflight_native_removal_admission before", ":")
                script = script.replace("/etc/alpine-release", str(root / "alpine-release"))
                script = script.replace("syswarden_preflight_launchers / ", f'syswarden_preflight_launchers "{root}" ')
                script = script.replace("!= 0:0", f"!= {owner}")
                executable = script.replace(
                    "/var/lib/.syswarden-removal-finalizing-v1", str(finalizing)
                ).replace("/var/lib/syswarden", str(state_root))
                executable = executable.replace(
                    "syswarden_preflight_wireguard /\n",
                    f"syswarden_preflight_wireguard '{root}'\n",
                )
                executable = executable.replace(
                    "[ ! -L /var/lib ] && [ -d /var/lib ]",
                    f"[ ! -L {parent} ] && [ -d {parent} ]",
                ).replace(
                    '"$(stat -c \'%u:%g:%a\' /var/lib)"',
                    f'"$(stat -c \'%u:%g:%a\' {parent})"',
                )
                return executable.replace(
                    "0:0:700|0:0:710|0:0:711|0:0:750|0:0:751|0:0:755",
                    f"{owner}:700|{owner}:710|{owner}:711|{owner}:750|{owner}:751|{owner}:755",
                ).replace(
                    "0:0:700|0:0:750|0:0:755",
                    f"{owner}:700|{owner}:750|{owner}:755",
                ).replace("'0:0:600:1'", f"'{owner}:600:1'")

            executables = {name: prepare(script) for name, script in prefixes.items()}

            def snapshot() -> tuple[tuple[str, int, bytes | None], ...]:
                observed = []
                for path in sorted(root.rglob("*")):
                    metadata = path.lstat()
                    observed.append(
                        (
                            str(path.relative_to(root)),
                            stat.S_IMODE(metadata.st_mode),
                            path.read_bytes() if path.is_file() else None,
                        )
                    )
                return tuple(observed)

            def run(name: str) -> subprocess.CompletedProcess[str]:
                # Exercise the barrier with actual fresh dpkg arguments. Empty
                # arguments are an unknown phase and must be refused earlier.
                arguments = ("install",) if name == "preinst" else ("configure",)
                return subprocess.run(
                    ("/bin/sh", "-c", executables[name], f"{name}-barrier", *arguments),
                    check=False,
                    capture_output=True,
                    text=True,
                )

            active.write_bytes(payload)
            active.chmod(0o600)
            active_snapshot = snapshot()
            for name in executables:
                with self.subTest(script=name, barrier="active"):
                    refused = run(name)
                    self.assertNotEqual(refused.returncode, 0, refused)
                    self.assertIn("active package-removal barrier", refused.stderr)
                    self.assertEqual(snapshot(), active_snapshot)

            active.unlink()
            deferred.write_bytes(payload)
            deferred.chmod(0o600)
            deferred_snapshot = snapshot()
            for name in executables:
                with self.subTest(script=name, barrier="deferred"):
                    accepted = run(name)
                    self.assertEqual(accepted.returncode, 0, accepted)
                    self.assertEqual(snapshot(), deferred_snapshot)

            deferred.unlink()
            finalizing.write_bytes(payload)
            finalizing.chmod(0o600)
            finalizing_snapshot = snapshot()
            for name in executables:
                with self.subTest(script=name, barrier="finalizing"):
                    accepted = run(name)
                    self.assertEqual(accepted.returncode, 0, accepted)
                    self.assertEqual(snapshot(), finalizing_snapshot)

    def test_product_service_enablement_cleanup_accepts_only_exact_release_targets(self) -> None:
        allowed_targets = (
            "../syswarden-core.service",
            "/etc/systemd/system/syswarden-core.service",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, target in enumerate((*allowed_targets, "../operator.service")):
                link = root / f"syswarden-core-{index}.service"
                link.symlink_to(target)
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; shift; syswarden_remove_exact_service_enablement "$@"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(link),
                        *allowed_targets,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if target in allowed_targets:
                    self.assertEqual(result.returncode, 0, result)
                    self.assertFalse(link.exists() or link.is_symlink())
                else:
                    self.assertNotEqual(result.returncode, 0, result)
                    self.assertTrue(link.is_symlink())
                    self.assertEqual(os.readlink(link), target)

    def test_legacy_webtui_package_retirement_is_exact_and_fail_closed(self) -> None:
        helper = WEBTUI_RETIREMENT_HELPER.read_text(encoding="utf-8")
        self.assertNotIn("pkill", helper)
        self.assertNotIn("killall", helper)
        self.assertNotIn("62027", helper)
        self.assertNotIn('${syswarden_retire_process%%:*}', helper)
        self.assertIn('kill -0 "${syswarden_retire_pid}"', helper)
        self.assertIn(
            "LC_ALL=C awk -F ':' 'NR == 1 { print $1; exit }'", helper
        )
        self.assertIn(
            ')" || return 1\n        syswarden_retire_starttime=', helper
        )
        self.assertIn("Description=SYSWARDEN Web-TUI (WebTTY)", helper)
        self.assertIn("ExecStart=/opt/syswarden/bin/syswarden-cli web-tui", helper)
        self.assertIn('command_args="web-tui"', helper)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            unit = root / "etc/systemd/system/syswarden-webtui.service"
            wants = root / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
            pid = root / "run/syswarden-webtui.pid"
            module = root / "etc/syswarden/config/modules/99-user.toml"
            manager = root / "run/systemd/system"
            for directory in (unit.parent, wants.parent, pid.parent, module.parent, manager):
                directory.mkdir(parents=True, exist_ok=True)
            self.seed_systemd_runtime(root)
            unit.write_text(
                "[Unit]\n"
                "Description=SYSWARDEN Web-TUI (WebTTY)\n"
                "After=network-online.target\n"
                "Wants=network-online.target\n\n"
                "[Service]\n"
                "Type=simple\n"
                "User=root\n"
                "ExecStart=/opt/syswarden/bin/syswarden-cli web-tui\n"
                "Restart=on-failure\n"
                "RestartSec=5s\n\n"
                "# Security Hardening\n"
                "ProtectSystem=full\n"
                "ProtectHome=yes\n"
                "NoNewPrivileges=true\n"
                "PrivateTmp=true\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n",
                encoding="utf-8",
            )
            unit.chmod(0o600)
            wants.symlink_to("../syswarden-webtui.service")
            pid.write_text("4194303\n", encoding="ascii")
            module.write_text(
                "# preserve operator bytes\n[user]\n"
                'webtui_password = "retire-without-reporting"\n'
                'profile_name = "operator"\n',
                encoding="utf-8",
            )
            module.chmod(0o640)
            unrelated = root / "operator-owned-62027"
            unrelated.write_text("preserve-exactly\n", encoding="utf-8")

            commands = Path(temporary) / "commands"
            state = Path(temporary) / "state"
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            state.write_text("active\n", encoding="ascii")
            systemctl = mock_bin / "systemctl"
            systemctl.write_text(
                "#!/bin/sh\n"
                'if [ "$1" != show ]; then printf "%s\\n" "$*" >> "$TEST_COMMANDS"; fi\n'
                'case "$1" in\n'
                '  show)\n'
                '    case "$3" in\n'
                '      --property=LoadState) [ -f "$TEST_ROOT/etc/systemd/system/syswarden-webtui.service" ] && printf "loaded\\n" || printf "not-found\\n" ;;\n'
                '      --property=ActiveState) cat "$TEST_STATE" ;;\n'
                '      --property=FragmentPath) printf "%s\\n" "$TEST_ROOT/etc/systemd/system/syswarden-webtui.service" ;;\n'
                '      --property=DropInPaths) printf "\\n" ;;\n'
                '      --property=ExecStart) printf "%s\\n" "{ path=/opt/syswarden/bin/syswarden-cli ; argv[]=/opt/syswarden/bin/syswarden-cli web-tui ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" ;;\n'
                '      *) exit 9 ;;\n'
                '    esac ;;\n'
                '  is-active) [ "$(cat "$TEST_STATE")" = active ] && exit 0; exit 3 ;;\n'
                '  stop) printf "%s\\n" inactive > "$TEST_STATE" ;;\n'
                '  disable) rm -f "$TEST_ROOT/etc/systemd/system/multi-user.target.wants/syswarden-webtui.service" ;;\n'
                '  daemon-reload) : ;;\n'
                '  *) exit 9 ;;\n'
                "esac\n",
                encoding="utf-8",
            )
            systemctl.chmod(0o700)
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_COMMANDS": str(commands),
                    "TEST_STATE": str(state),
                    "TEST_ROOT": str(root),
                },
            )
            self.assertEqual(result.returncode, 0, result)
            retry = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_COMMANDS": str(commands),
                    "TEST_STATE": str(state),
                    "TEST_ROOT": str(root),
                },
            )
            self.assertEqual(retry.returncode, 0, retry)
            for retired in (unit, wants, pid):
                self.assertFalse(retired.exists() or retired.is_symlink(), retired)
            self.assertEqual(
                module.read_text(encoding="utf-8"),
                '# preserve operator bytes\n[user]\nprofile_name = "operator"\n',
            )
            self.assertEqual(module.stat().st_mode & 0o777, 0o640)
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "preserve-exactly\n")
            self.assertEqual(
                commands.read_text(encoding="utf-8").splitlines(),
                [
                    "is-active --quiet syswarden-webtui.service",
                    "stop syswarden-webtui.service",
                    "is-active --quiet syswarden-webtui.service",
                    "disable syswarden-webtui.service",
                    "daemon-reload",
                ],
            )

    def test_service_manager_classifier_requires_package_marker_for_offline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            (root / "run").mkdir(parents=True)

            def classify(marker: str | None) -> str:
                environment = dict(os.environ)
                if marker is None:
                    environment.pop("SYSWARDEN_PKG_INSTALL", None)
                else:
                    environment["SYSWARDEN_PKG_INSTALL"] = marker
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_classify_service_manager "$2" systemd',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=environment,
                )
                self.assertEqual(result.returncode, 0, result)
                return result.stdout.strip()

            self.assertEqual(classify(None), "AMBIGUOUS")
            self.assertEqual(classify("true"), "AMBIGUOUS")
            self.assertEqual(classify("1"), "OFFLINE")
            (root / "run/systemd/system").mkdir(parents=True)
            self.assertEqual(classify("1"), "AMBIGUOUS")
            self.seed_systemd_runtime(root)
            self.assertEqual(classify(None), "ACTIVE")

            shutil.rmtree(root / "run/systemd")
            openrc = root / "run/openrc"
            openrc.mkdir()
            openrc.chmod(0o755)
            self.assertEqual(classify("1"), "AMBIGUOUS")

            (openrc / "softlevel").write_text("default\n", encoding="ascii")
            comm = root / "proc/1/comm"
            comm.parent.mkdir(parents=True, exist_ok=True)
            comm.write_text("init\n", encoding="ascii")
            openrc_result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_classify_service_manager "$2" openrc',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "SYSWARDEN_PKG_INSTALL": "1"},
            )
            self.assertEqual(openrc_result.returncode, 0, openrc_result)
            self.assertEqual(openrc_result.stdout.strip(), "ACTIVE")

            openrc.chmod(0o775)
            standard_mode_result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_classify_service_manager "$2" openrc',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "SYSWARDEN_PKG_INSTALL": "1"},
            )
            self.assertEqual(standard_mode_result.returncode, 0, standard_mode_result)
            self.assertEqual(standard_mode_result.stdout.strip(), "ACTIVE")

    def test_openrc_softlevel_encoding_and_metadata_are_fail_closed(self) -> None:
        def seed_runtime(root: Path, content: bytes) -> tuple[Path, Path, str]:
            runtime = root / "run/openrc"
            runtime.mkdir(parents=True)
            runtime.chmod(0o755)
            softlevel = runtime / "softlevel"
            softlevel.write_bytes(content)
            comm = root / "proc/1/comm"
            comm.parent.mkdir(parents=True)
            comm.write_text("openrc-init\n", encoding="ascii")
            owner = f"{root.stat().st_uid}:{root.stat().st_gid}"
            return runtime, softlevel, owner

        def attest(
            root: Path,
            runtime: Path,
            owner: str,
            *,
            environment: dict[str, str] | None = None,
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_attest_openrc_runtime "$2" "$3" "$4"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                    str(runtime),
                    owner,
                ],
                check=False,
                capture_output=True,
                text=True,
                env=environment,
            )

        for label, content in (
            ("no-terminal-newline", b"default"),
            ("one-terminal-newline", b"default\n"),
            ("maximum-size-without-newline", b"a" * 64),
            ("maximum-token-with-newline", b"a" * 63 + b"\n"),
        ):
            with self.subTest(accepted=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                runtime, _, owner = seed_runtime(root, content)
                result = attest(root, runtime, owner)
                self.assertEqual(result.returncode, 0, result)

        with self.subTest(
            runtime_mode="openrc-standard-0775"
        ), tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            runtime, _, owner = seed_runtime(root, b"default")
            runtime.chmod(0o775)
            result = attest(root, runtime, owner)
            self.assertEqual(result.returncode, 0, result)

        for mode in (0o770, 0o777, 0o1775):
            with self.subTest(
                rejected_runtime_mode=oct(mode)
            ), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                runtime, _, owner = seed_runtime(root, b"default")
                runtime.chmod(mode)
                result = attest(root, runtime, owner)
                self.assertNotEqual(result.returncode, 0, result)

        rejected = (
            ("empty", b""),
            ("newline-only", b"\n"),
            ("carriage-return", b"default\r"),
            ("carriage-return-newline", b"default\r\n"),
            ("embedded-newline", b"de\nfault"),
            ("double-newline", b"default\n\n"),
            ("newline-suffix", b"default\nsuffix"),
            ("nul", b"default\x00"),
            ("nul-only", b"\x00"),
            ("space", b"default "),
            ("oversized", b"a" * 65),
            ("oversized-with-newline", b"a" * 64 + b"\n"),
        )
        for label, content in rejected:
            with self.subTest(rejected=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                runtime, _, owner = seed_runtime(root, content)
                result = attest(root, runtime, owner)
                self.assertNotEqual(result.returncode, 0, result)

        for metadata in ("writable", "symlink", "owner"):
            with self.subTest(metadata=metadata), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                runtime, softlevel, owner = seed_runtime(root, b"default")
                if metadata == "writable":
                    softlevel.chmod(0o666)
                elif metadata == "symlink":
                    target = runtime / "operator-softlevel"
                    target.write_bytes(b"default")
                    softlevel.unlink()
                    softlevel.symlink_to(target)
                else:
                    owner = "4294967294:4294967294"
                result = attest(root, runtime, owner)
                self.assertNotEqual(result.returncode, 0, result)

        with self.subTest(metadata="replacement-race"), tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            runtime, softlevel, owner = seed_runtime(root, b"default")
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            stat_probe = mock_bin / "stat"
            stat_probe.write_text(
                "#!/bin/sh\n"
                "last=\n"
                "for last do :; done\n"
                "if [ \"${last}\" = \"${TEST_SOFTLEVEL}\" ]; then\n"
                "  count=$(cat \"${TEST_STAT_COUNT}\" 2>/dev/null || printf 0)\n"
                "  count=$((count + 1))\n"
                "  printf '%s\\n' \"${count}\" > \"${TEST_STAT_COUNT}\"\n"
                "  \"${REAL_STAT}\" \"$@\"\n"
                "  status=$?\n"
                "  if [ \"${count}\" -eq 3 ]; then\n"
                "    mv -- \"${TEST_SOFTLEVEL}\" \"${TEST_SOFTLEVEL}.before\" || exit 97\n"
                "    printf '%s' changed > \"${TEST_SOFTLEVEL}\" || exit 97\n"
                "    chmod 0644 \"${TEST_SOFTLEVEL}\" || exit 97\n"
                "  fi\n"
                "  exit \"${status}\"\n"
                "fi\n"
                "exec \"${REAL_STAT}\" \"$@\"\n",
                encoding="ascii",
            )
            stat_probe.chmod(0o700)
            real_stat = shutil.which("stat")
            self.assertIsNotNone(real_stat)
            stat_count = Path(temporary) / "stat-count"
            environment = {
                **os.environ,
                "PATH": f"{mock_bin}:{os.environ['PATH']}",
                "REAL_STAT": str(real_stat),
                "TEST_SOFTLEVEL": str(softlevel),
                "TEST_STAT_COUNT": str(stat_count),
            }
            result = attest(root, runtime, owner, environment=environment)
            self.assertNotEqual(result.returncode, 0, result)
            self.assertTrue(Path(f"{softlevel}.before").is_file())
            self.assertGreaterEqual(
                int(stat_count.read_text(encoding="ascii").strip()), 3
            )

    def test_service_manager_classifier_rejects_dangling_runtime_links(self) -> None:
        for relative in ("run/systemd", "run/systemd/system", "run/openrc"):
            with self.subTest(path=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                (root / "run").mkdir(parents=True)
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(root / "missing", target_is_directory=True)
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_classify_service_manager "$2" systemd',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={**os.environ, "SYSWARDEN_PKG_INSTALL": "1"},
                )
                self.assertEqual(result.returncode, 0, result)
                self.assertEqual(result.stdout.strip(), "AMBIGUOUS")

    def test_legacy_webtui_openrc_offline_retirement_never_calls_manager(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            unit = root / "etc/init.d/syswarden-webtui"
            enablement = root / "etc/runlevels/default/syswarden-webtui"
            pid = root / "run/syswarden-webtui.pid"
            for directory in (unit.parent, enablement.parent, pid.parent):
                directory.mkdir(parents=True, exist_ok=True)
            unit.write_text(
                "#!/sbin/openrc-run\n\n"
                'name="syswarden-webtui"\n'
                'description="SYSWARDEN Web-TUI (WebTTY)"\n'
                'command="/opt/syswarden/bin/syswarden-cli"\n'
                'command_args="web-tui"\n'
                "command_background=true\n"
                'pidfile="/run/syswarden-webtui.pid"\n'
                'retry="TERM/5/KILL/5"\n\n'
                "depend() {\n\tneed net\n}\n",
                encoding="utf-8",
            )
            enablement.symlink_to("/etc/init.d/syswarden-webtui")
            pid.write_text("4194303\n", encoding="ascii")
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            calls = Path(temporary) / "calls"
            for name in ("rc-service", "rc-update"):
                manager = mock_bin / name
                manager.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$TEST_CALLS"\nexit 99\n',
                    encoding="utf-8",
                )
                manager.chmod(0o700)

            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_CALLS": str(calls),
                },
            )
            self.assertEqual(result.returncode, 0, result)
            self.assertFalse(calls.exists(), "offline retirement invoked an OpenRC manager")
            for retired in (unit, enablement, pid):
                self.assertFalse(retired.exists() or retired.is_symlink(), retired)

    def test_legacy_webtui_active_openrc_runtime_is_stopped_and_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            unit = root / "etc/init.d/syswarden-webtui"
            enablement = root / "etc/runlevels/default/syswarden-webtui"
            runtime = root / "run/openrc"
            pid = root / "run/syswarden-webtui.pid"
            for directory in (unit.parent, enablement.parent, runtime, pid.parent):
                directory.mkdir(parents=True, exist_ok=True)
            runtime.chmod(0o755)
            (runtime / "softlevel").write_text("default\n", encoding="ascii")
            comm = root / "proc/1/comm"
            comm.parent.mkdir(parents=True)
            comm.write_text("init\n", encoding="ascii")
            unit.write_text(
                "#!/sbin/openrc-run\n\n"
                'name="syswarden-webtui"\n'
                'description="SYSWARDEN Web-TUI (WebTTY)"\n'
                'command="/opt/syswarden/bin/syswarden-cli"\n'
                'command_args="web-tui"\ncommand_background=true\n'
                'pidfile="/run/syswarden-webtui.pid"\n'
                'retry="TERM/5/KILL/5"\n\ndepend() {\n\tneed net\n}\n',
                encoding="utf-8",
            )
            enablement.symlink_to("/etc/init.d/syswarden-webtui")
            pid.write_text("4194303\n", encoding="ascii")
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            calls = Path(temporary) / "calls"
            state = Path(temporary) / "state"
            state.write_text("active\n", encoding="ascii")
            rc_service = mock_bin / "rc-service"
            rc_service.write_text(
                "#!/bin/sh\n"
                'printf "rc-service %s\\n" "$*" >> "$TEST_CALLS"\n'
                'case "$2" in\n'
                '  status) [ "$(cat "$TEST_STATE")" = active ] && exit 0; exit 3 ;;\n'
                '  stop) printf "%s\\n" inactive > "$TEST_STATE" ;;\n'
                "  *) exit 9 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            rc_service.chmod(0o700)
            rc_update = mock_bin / "rc-update"
            rc_update.write_text(
                "#!/bin/sh\n"
                'printf "rc-update %s\\n" "$*" >> "$TEST_CALLS"\n'
                '[ "$*" = "del syswarden-webtui default" ] || exit 9\n'
                'rm -f "$TEST_ROOT/etc/runlevels/default/syswarden-webtui"\n',
                encoding="utf-8",
            )
            rc_update.chmod(0o700)

            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_CALLS": str(calls),
                    "TEST_ROOT": str(root),
                    "TEST_STATE": str(state),
                },
            )
            self.assertEqual(result.returncode, 0, result)
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                [
                    "rc-service syswarden-webtui status",
                    "rc-service syswarden-webtui stop",
                    "rc-service syswarden-webtui status",
                    "rc-update del syswarden-webtui default",
                ],
            )
            for retired in (unit, enablement, pid):
                self.assertFalse(retired.exists() or retired.is_symlink(), retired)

    def test_legacy_webtui_openrc_runtime_path_is_fail_closed(self) -> None:
        for runtime_kind in ("file", "symlink"):
            with self.subTest(runtime=runtime_kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                unit = root / "etc/init.d/syswarden-webtui"
                enablement = root / "etc/runlevels/default/syswarden-webtui"
                runtime = root / "run/openrc"
                for directory in (unit.parent, enablement.parent, runtime.parent):
                    directory.mkdir(parents=True, exist_ok=True)
                unit.write_text(
                    "#!/sbin/openrc-run\n\n"
                    'name="syswarden-webtui"\n'
                    'description="SYSWARDEN Web-TUI (WebTTY)"\n'
                    'command="/opt/syswarden/bin/syswarden-cli"\n'
                    'command_args="web-tui"\ncommand_background=true\n'
                    'pidfile="/run/syswarden-webtui.pid"\n'
                    'retry="TERM/5/KILL/5"\n\ndepend() {\n\tneed net\n}\n',
                    encoding="utf-8",
                )
                enablement.symlink_to("/etc/init.d/syswarden-webtui")
                if runtime_kind == "file":
                    runtime.write_text("ambiguous\n", encoding="ascii")
                else:
                    target = runtime.parent / "operator-runtime"
                    target.mkdir()
                    runtime.symlink_to(target, target_is_directory=True)

                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_retire_legacy_webtui "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertTrue(unit.exists())
                self.assertTrue(enablement.is_symlink())
                self.assertIn("OpenRC runtime", result.stderr)

    def test_legacy_webtui_package_retirement_rejects_manager_overrides_before_mutation(self) -> None:
        systemd_template = (
            "[Unit]\nDescription=SYSWARDEN Web-TUI (WebTTY)\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=simple\nUser=root\n"
            "ExecStart=/opt/syswarden/bin/syswarden-cli web-tui\n"
            "Restart=on-failure\nRestartSec=5s\n\n# Security Hardening\n"
            "ProtectSystem=full\nProtectHome=yes\nNoNewPrivileges=true\n"
            "PrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n"
        )
        openrc_template = (
            "#!/sbin/openrc-run\n\nname=\"syswarden-webtui\"\n"
            "description=\"SYSWARDEN Web-TUI (WebTTY)\"\n"
            "command=\"/opt/syswarden/bin/syswarden-cli\"\n"
            "command_args=\"web-tui\"\ncommand_background=true\n"
            "pidfile=\"/run/syswarden-webtui.pid\"\n"
            "retry=\"TERM/5/KILL/5\"\n\ndepend() {\n\tneed net\n}\n"
        )
        cases = (
            ("etc/systemd/system/syswarden-webtui.service.d", False, True),
            ("run/systemd/system/syswarden-webtui.service", False, False),
            ("run/systemd/system/syswarden-webtui.service.d", False, True),
            ("etc/conf.d/syswarden-webtui", True, False),
        )
        for relative, alpine, directory in cases:
            with self.subTest(path=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                if alpine:
                    unit = root / "etc/init.d/syswarden-webtui"
                    enablement = root / "etc/runlevels/default/syswarden-webtui"
                    template = openrc_template
                    target = "/etc/init.d/syswarden-webtui"
                else:
                    unit = root / "etc/systemd/system/syswarden-webtui.service"
                    enablement = root / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
                    template = systemd_template
                    target = "../syswarden-webtui.service"
                unit.parent.mkdir(parents=True)
                enablement.parent.mkdir(parents=True)
                unit.write_text(template, encoding="utf-8")
                enablement.symlink_to(target)
                override = root / relative
                override.parent.mkdir(parents=True, exist_ok=True)
                if directory:
                    override.mkdir()
                    (override / "operator.conf").write_text(
                        "ExecStart=/srv/operator/listener\n", encoding="utf-8"
                    )
                else:
                    override.write_text("operator-owned override\n", encoding="utf-8")
                mock_bin = Path(temporary) / "bin"
                mock_bin.mkdir()
                calls = Path(temporary) / "calls"
                manager_name = "rc-service" if alpine else "systemctl"
                manager = mock_bin / manager_name
                manager.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_CALLS"\n',
                    encoding="utf-8",
                )
                manager.chmod(0o700)

                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_retire_legacy_webtui "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": f"{mock_bin}:{os.environ['PATH']}",
                        "TEST_CALLS": str(calls),
                    },
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertTrue(unit.exists())
                self.assertTrue(enablement.is_symlink())
                self.assertTrue(override.exists() or override.is_symlink())
                self.assertFalse(calls.exists(), "manager was called before override rejection")
                self.assertNotIn("/srv/operator/listener", result.stderr)

    def test_legacy_webtui_package_retirement_attests_loaded_systemd_identity(self) -> None:
        template = (
            "[Unit]\nDescription=SYSWARDEN Web-TUI (WebTTY)\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=simple\nUser=root\n"
            "ExecStart=/opt/syswarden/bin/syswarden-cli web-tui\n"
            "Restart=on-failure\nRestartSec=5s\n\n# Security Hardening\n"
            "ProtectSystem=full\nProtectHome=yes\nNoNewPrivileges=true\n"
            "PrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n"
        )
        exact_exec = (
            "{ path=/opt/syswarden/bin/syswarden-cli ; "
            "argv[]=/opt/syswarden/bin/syswarden-cli web-tui ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; "
            "pid=0 ; code=(null) ; status=0/0 }"
        )
        for bad_property, bad_value in (
            ("FragmentPath", "/run/systemd/system/operator.service"),
            ("DropInPaths", "/etc/systemd/system/operator.conf"),
            ("ExecStart", exact_exec.replace(" web-tui ;", " web-tui --operator ;")),
        ):
            with self.subTest(property=bad_property), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                unit = root / "etc/systemd/system/syswarden-webtui.service"
                wants = root / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
                manager_root = root / "run/systemd/system"
                for directory in (unit.parent, wants.parent, manager_root):
                    directory.mkdir(parents=True, exist_ok=True)
                self.seed_systemd_runtime(root)
                unit.write_text(template, encoding="utf-8")
                wants.symlink_to("../syswarden-webtui.service")
                mock_bin = Path(temporary) / "bin"
                mock_bin.mkdir()
                calls = Path(temporary) / "calls"
                systemctl = mock_bin / "systemctl"
                systemctl.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" != show ]; then printf "%s\\n" "$*" >> "$TEST_CALLS"; fi\n'
                    'case "$3" in\n'
                    '  --property=FragmentPath) value="$TEST_ROOT/etc/systemd/system/syswarden-webtui.service" ;;\n'
                    '  --property=DropInPaths) value= ;;\n'
                    '  --property=ExecStart) value="$EXACT_EXEC" ;;\n'
                    '  *) exit 9 ;;\n'
                    'esac\n'
                    '[ "$3" != "--property=$BAD_PROPERTY" ] || value="$BAD_VALUE"\n'
                    'printf "%s\\n" "$value"\n',
                    encoding="utf-8",
                )
                systemctl.chmod(0o700)
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_retire_legacy_webtui "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": f"{mock_bin}:{os.environ['PATH']}",
                        "TEST_ROOT": str(root),
                        "TEST_CALLS": str(calls),
                        "BAD_PROPERTY": bad_property,
                        "BAD_VALUE": bad_value,
                        "EXACT_EXEC": exact_exec,
                    },
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertTrue(unit.exists())
                self.assertTrue(wants.is_symlink())
                self.assertFalse(calls.exists(), "unsafe loaded unit triggered mutation")
                self.assertNotIn("--operator", result.stderr)

    def test_legacy_webtui_accepts_only_exact_vendor_systemd_dropin(self) -> None:
        vendor_content = (
            "# This file is part of the systemd package.\n"
            "# See https://fedoraproject.org/wiki/Changes/Shorter_Shutdown_Timer.\n"
            "#\n"
            "# To facilitate debugging when a service fails to stop cleanly,\n"
            '# TimeoutStopFailureMode=abort is set to "crash" services that fail to stop in\n'
            "# the time allotted. This will cause the service to be terminated with SIGABRT\n"
            "# and a coredump to be generated.\n"
            "#\n"
            "# To undo this configuration change, create a mask file:\n"
            "#   sudo mkdir -p /etc/systemd/system/service.d\n"
            "#   sudo ln -sv /dev/null /etc/systemd/system/service.d/10-timeout-abort.conf\n"
            "\n"
            "[Service]\n"
            "TimeoutStopFailureMode=abort\n"
        )
        expected_digest = (
            "ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37"
        )
        self.assertEqual(
            hashlib.sha256(vendor_content.encode("ascii")).hexdigest(),
            expected_digest,
        )
        exact_exec = (
            "{ path=/opt/syswarden/bin/syswarden-cli ; "
            "argv[]=/opt/syswarden/bin/syswarden-cli web-tui ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; "
            "pid=0 ; code=(null) ; status=0/0 }"
        )
        cases = (
            "exact",
            "merged-usr",
            "operator-path",
            "second-path",
            "content",
            "mode",
            "nlink",
            "parent-mode",
            "parent-symlink",
            "package",
            "owner-fields",
            "owner-lines",
            "digest",
            "drift",
            "late-drift",
            "rpm-path",
            "rpm-outside-alias",
            "rpm-mode",
            "rpm-nlink",
            "rpm-drift",
            "temp-mode",
            "temp-symlink",
            "temp-nlink",
        )
        real_mktemp = shutil.which("mktemp")
        self.assertIsNotNone(real_mktemp)
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                root.mkdir(mode=0o755)
                self.seed_systemd_runtime(root)
                fragment = root / "etc/systemd/system/syswarden-webtui.service"
                fragment.parent.mkdir(parents=True, exist_ok=True)
                fragment.write_text("legacy unit fixture\n", encoding="ascii")
                dropin = (
                    root
                    / "usr/lib/systemd/system/service.d/10-timeout-abort.conf"
                )
                dropin.parent.mkdir(parents=True)
                dropin.write_text(vendor_content, encoding="ascii")
                dropin.chmod(0o644)
                if case == "content":
                    dropin.write_text(
                        vendor_content.replace(
                            "TimeoutStopFailureMode=abort\n",
                            "TimeoutStopFailureMode=terminate\n",
                        ),
                        encoding="ascii",
                    )
                elif case == "mode":
                    dropin.chmod(0o664)
                elif case == "nlink":
                    os.link(dropin, dropin.with_suffix(".operator"))
                elif case == "parent-mode":
                    dropin.parent.chmod(0o775)
                elif case == "parent-symlink":
                    real_parent = dropin.parent.with_name("service.d.real")
                    dropin.parent.rename(real_parent)
                    dropin.parent.symlink_to(real_parent.name, target_is_directory=True)

                rooted_bin = root / "usr/bin"
                rooted_bin.mkdir(parents=True, exist_ok=True)
                rpm = rooted_bin / "rpm"
                rpm.write_text(
                    "#!/bin/sh\n"
                    'printf "%s\\n" "$*" >> "$TEST_RPM_CALLS"\n'
                    'call_count="$(wc -l < "$TEST_RPM_CALLS" | tr -d " ")"\n'
                    'case "$5" in\n'
                    "  '%{NAME}\\t%{EVR}\\t%{ARCH}\\t%{FILEDIGESTALGO}\\n')\n"
                    '    if [ "$TEST_CASE" = package ]; then name=operator-package; else name=systemd; fi\n'
                    '    if [ "$TEST_CASE" = owner-fields ]; then\n'
                    '      printf "%s\\t259.5-1.fc44\\t%s\\n" "$name" "$(uname -m)"\n'
                    '    elif [ "$TEST_CASE" = owner-lines ]; then\n'
                    '      printf "%s\\t259.5-1.fc44\\t%s\\t8\\n" "$name" "$(uname -m)"\n'
                    '      printf "%s\\t259.5-1.fc44\\t%s\\t8\\n" "$name" "$(uname -m)"\n'
                    "    else\n"
                    '      printf "%s\\t259.5-1.fc44\\t%s\\t8\\n" "$name" "$(uname -m)"\n'
                    "    fi\n"
                    "    ;;\n"
                    "  '[%{FILENAMES}\\n]') printf '%s\\n' \"$TEST_DROPIN\" ;;\n"
                    "  '[%{FILEDIGESTS}\\n]')\n"
                    '    if [ "$TEST_CASE" = digest ]; then\n'
                    "      printf '%064d\\n' 0\n"
                    "    else\n"
                    '      printf "%s\\n" "$TEST_DIGEST"\n'
                    "    fi\n"
                    '    if [ "$TEST_CASE" = drift ] && [ ! -e "$TEST_DRIFTED" ]; then\n'
                    '      : > "$TEST_DRIFTED"\n'
                    '      printf x >> "$TEST_DROPIN"\n'
                    "    fi\n"
                    '    if [ "$TEST_CASE" = late-drift ] && [ "$call_count" -eq 6 ]; then\n'
                    '      printf x >> "$TEST_DROPIN"\n'
                    "    fi\n"
                    "    ;;\n"
                    "  *) exit 91 ;;\n"
                    "esac\n"
                    'if [ "$TEST_CASE" = rpm-drift ] && [ "$call_count" -eq 6 ]; then\n'
                    '  chmod 0775 "$0"\n'
                    "fi\n",
                    encoding="ascii",
                )
                rpm.chmod(0o755)
                if case == "rpm-mode":
                    rpm.chmod(0o775)
                elif case == "rpm-nlink":
                    os.link(rpm, rpm.with_suffix(".linked"))
                mock_bin = Path(temporary) / "mock-bin"
                mock_bin.mkdir()
                systemctl = mock_bin / "systemctl"
                systemctl.write_text(
                    "#!/bin/sh\n"
                    'case "$3" in\n'
                    "  --property=LoadState) printf 'loaded\\n' ;;\n"
                    '  --property=FragmentPath) printf "%s\\n" "$TEST_FRAGMENT" ;;\n'
                    '  --property=DropInPaths) printf "%s\\n" "$TEST_DROPINS" ;;\n'
                    '  --property=ExecStart) printf "%s\\n" "$TEST_EXEC" ;;\n'
                    "  *) exit 92 ;;\n"
                    "esac\n",
                    encoding="ascii",
                )
                systemctl.chmod(0o755)
                temporary_link_record = Path(temporary) / "temporary-link-record"
                if case.startswith("temp-"):
                    mock_mktemp = mock_bin / "mktemp"
                    mock_mktemp.write_text(
                        "#!/bin/sh\n"
                        f'result="$("{real_mktemp}" "$@")" || exit 1\n'
                        'case "$result" in\n'
                        '  /tmp/syswarden-webtui-rpm-*)\n'
                        '    case "$TEST_CASE" in\n'
                        '      temp-mode) chmod 0644 "$result" ;;\n'
                        '      temp-symlink) rm -f "$result"; ln -s "$TEST_DROPIN" "$result" ;;\n'
                        '      temp-nlink)\n'
                        '        if [ ! -e "$TEST_TEMP_LINK_RECORD" ]; then\n'
                        '          link="${result}.operator-link"\n'
                        '          ln "$result" "$link" || { rm -f -- "$result"; exit 1; }\n'
                        '          printf "%s\\n" "$link" > "$TEST_TEMP_LINK_RECORD"\n'
                        "        fi\n"
                        "        ;;\n"
                        "    esac\n"
                        "    ;;\n"
                        "esac\n"
                        'printf "%s\\n" "$result"\n',
                        encoding="ascii",
                    )
                    mock_mktemp.chmod(0o755)
                rpm_calls = Path(temporary) / "rpm-calls"
                dropins = str(dropin)
                if case == "operator-path":
                    dropins = str(
                        root
                        / "etc/systemd/system/syswarden-webtui.service.d/operator.conf"
                    )
                elif case == "second-path":
                    dropins += " " + str(root / "etc/systemd/system/operator.conf")
                path_entries = [str(mock_bin), str(rooted_bin), os.environ["PATH"]]
                if case == "merged-usr":
                    merged_bin = root / "bin"
                    merged_bin.symlink_to("usr/bin", target_is_directory=True)
                    path_entries = [
                        str(mock_bin),
                        str(merged_bin),
                        str(rooted_bin),
                        os.environ["PATH"],
                    ]
                elif case == "rpm-path":
                    fake_rpm = mock_bin / "rpm"
                    fake_rpm.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                    fake_rpm.chmod(0o755)
                    path_entries = [str(mock_bin), str(rooted_bin), os.environ["PATH"]]
                elif case == "rpm-outside-alias":
                    foreign_rpm = mock_bin / "rpm-foreign"
                    foreign_rpm.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                    foreign_rpm.chmod(0o755)
                    (mock_bin / "rpm").symlink_to(foreign_rpm)
                    path_entries = [str(mock_bin), str(rooted_bin), os.environ["PATH"]]
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_attest_systemd_webtui_runtime "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": ":".join(path_entries),
                        "TEST_CASE": case,
                        "TEST_DIGEST": expected_digest,
                        "TEST_DRIFTED": str(Path(temporary) / "drifted"),
                        "TEST_DROPIN": str(dropin),
                        "TEST_DROPINS": dropins,
                        "TEST_EXEC": exact_exec,
                        "TEST_FRAGMENT": str(fragment),
                        "TEST_RPM_CALLS": str(rpm_calls),
                        "TEST_TEMP_LINK_RECORD": str(temporary_link_record),
                    },
                )
                if temporary_link_record.exists():
                    temporary_link = Path(
                        temporary_link_record.read_text(encoding="ascii").strip()
                    )
                    self.assertEqual(temporary_link.parent, Path("/tmp"))
                    self.assertTrue(
                        temporary_link.name.startswith("syswarden-webtui-rpm-")
                    )
                    self.assertTrue(temporary_link.name.endswith(".operator-link"))
                    temporary_link.unlink(missing_ok=False)
                if case in ("exact", "merged-usr"):
                    self.assertEqual(result.returncode, 0, result)
                    self.assertEqual(
                        len(rpm_calls.read_text(encoding="ascii").splitlines()),
                        6,
                    )
                else:
                    self.assertNotEqual(result.returncode, 0, result)

    def test_legacy_webtui_systemd_root_normalization_is_exact_and_fail_closed(self) -> None:
        exact_exec = (
            "{ path=/opt/syswarden/bin/syswarden-cli ; "
            "argv[]=/opt/syswarden/bin/syswarden-cli web-tui ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; "
            "pid=0 ; code=(null) ; status=0/0 }"
        )
        probe = (
            '. "$1"\n'
            "syswarden_assert_no_webtui_manager_overrides() { return 0; }\n"
            "syswarden_read_systemd_webtui_property() {\n"
            '    printf "%s\\n" "$1" >> "$TEST_CALLS"\n'
            '    if [ "$1" = LoadState ] && [ "${TEST_MUTATE_ROOT:-}" = 1 ] && '
            '[ ! -e "${TEST_ROOT}.before" ]; then\n'
            '        mv -- "$TEST_ROOT" "${TEST_ROOT}.before" || return 1\n'
            '        mkdir -- "$TEST_ROOT" || return 1\n'
            "    fi\n"
            '    case "$1" in\n'
            '        LoadState) printf "%s\\n" loaded ;;\n'
            '        FragmentPath) printf "%s\\n" "$TEST_FRAGMENT" ;;\n'
            '        DropInPaths) printf "\\n" ;;\n'
            '        ExecStart) printf "%s\\n" "$TEST_EXEC" ;;\n'
            "        *) return 1 ;;\n"
            "    esac\n"
            "}\n"
            'syswarden_attest_systemd_webtui_runtime "$2"\n'
        )

        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)

            def invoke(
                root_argument: str,
                fragment: str,
                *,
                root_path: Path,
                mutate_root: bool = False,
            ) -> tuple[subprocess.CompletedProcess[str], Path]:
                calls = temporary_root / f"calls-{len(tuple(temporary_root.glob('calls-*')))}"
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        probe,
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        root_argument,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "TEST_CALLS": str(calls),
                        "TEST_EXEC": exact_exec,
                        "TEST_FRAGMENT": fragment,
                        "TEST_MUTATE_ROOT": "1" if mutate_root else "0",
                        "TEST_ROOT": str(root_path),
                    },
                )
                return result, calls

            live_root = temporary_root / "root"
            live_root.mkdir()
            system_fragment = "/etc/systemd/system/syswarden-webtui.service"
            rooted_fragment = str(
                live_root / "etc/systemd/system/syswarden-webtui.service"
            )

            for root_argument, fragment, root_path in (
                ("/", system_fragment, Path("/")),
                (str(live_root), rooted_fragment, live_root),
                (f"{live_root}/", rooted_fragment, live_root),
            ):
                with self.subTest(root=root_argument, outcome="exact"):
                    result, calls = invoke(
                        root_argument,
                        fragment,
                        root_path=root_path,
                    )
                    self.assertEqual(result.returncode, 0, result)
                    self.assertEqual(
                        calls.read_text(encoding="utf-8").splitlines(),
                        ["LoadState", "FragmentPath", "DropInPaths", "ExecStart"],
                    )

            unexpected, _ = invoke(
                str(live_root),
                "/run/systemd/system/operator.service",
                root_path=live_root,
            )
            self.assertNotEqual(unexpected.returncode, 0, unexpected)
            self.assertIn("unexpected fragment", unexpected.stderr)

            symlink_target = temporary_root / "symlink-target"
            symlink_target.mkdir()
            symlink_root = temporary_root / "symlink-root"
            symlink_root.symlink_to(symlink_target, target_is_directory=True)
            symlink_result, symlink_calls = invoke(
                str(symlink_root),
                str(symlink_root / "etc/systemd/system/syswarden-webtui.service"),
                root_path=symlink_root,
            )
            self.assertNotEqual(symlink_result.returncode, 0, symlink_result)
            self.assertFalse(symlink_calls.exists())

            mutation_root = temporary_root / "mutation-root"
            mutation_root.mkdir()
            mutation_result, _ = invoke(
                str(mutation_root),
                str(mutation_root / "etc/systemd/system/syswarden-webtui.service"),
                root_path=mutation_root,
                mutate_root=True,
            )
            self.assertNotEqual(mutation_result.returncode, 0, mutation_result)
            self.assertIn("root changed", mutation_result.stderr)

            for unsafe_root in (
                "relative/root",
                f"{live_root}/../root",
                f"{live_root}//",
            ):
                with self.subTest(root=unsafe_root, outcome="unsafe"):
                    unsafe, unsafe_calls = invoke(
                        unsafe_root,
                        rooted_fragment,
                        root_path=live_root,
                    )
                    self.assertNotEqual(unsafe.returncode, 0, unsafe)
                    self.assertFalse(unsafe_calls.exists())

    def test_legacy_webtui_package_retirement_stops_cached_unit_before_reload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            wants = root / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
            manager_root = root / "run/systemd/system"
            pid = root / "run/syswarden-webtui.pid"
            wants.parent.mkdir(parents=True)
            manager_root.mkdir(parents=True)
            self.seed_systemd_runtime(root)
            wants.symlink_to("../syswarden-webtui.service")
            pid.write_text("4194303\n", encoding="ascii")
            load_state = Path(temporary) / "load-state"
            service_state = Path(temporary) / "service-state"
            load_state.write_text("loaded\n", encoding="ascii")
            service_state.write_text("active\n", encoding="ascii")
            commands = Path(temporary) / "commands"
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            systemctl = mock_bin / "systemctl"
            systemctl.write_text(
                "#!/bin/sh\n"
                'if [ "$1" != show ]; then printf "%s\\n" "$*" >> "$TEST_COMMANDS"; fi\n'
                'case "$1" in\n'
                '  show)\n'
                '    case "$3" in\n'
                '      --property=LoadState) cat "$TEST_LOAD_STATE" ;;\n'
                '      --property=ActiveState) cat "$TEST_SERVICE_STATE" ;;\n'
                '      --property=FragmentPath) printf "%s\\n" "$TEST_ROOT/etc/systemd/system/syswarden-webtui.service" ;;\n'
                '      --property=DropInPaths) printf "\\n" ;;\n'
                '      --property=ExecStart) printf "%s\\n" "{ path=/opt/syswarden/bin/syswarden-cli ; argv[]=/opt/syswarden/bin/syswarden-cli web-tui ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=900 ; code=(null) ; status=0/0 }" ;;\n'
                '      *) exit 9 ;;\n'
                '    esac ;;\n'
                '  is-active) [ "$(cat "$TEST_SERVICE_STATE")" = active ] && exit 0; exit 3 ;;\n'
                '  stop) printf "inactive\\n" > "$TEST_SERVICE_STATE" ;;\n'
                '  daemon-reload)\n'
                '    [ "$(cat "$TEST_SERVICE_STATE")" = inactive ] || exit 8\n'
                '    printf "not-found\\n" > "$TEST_LOAD_STATE" ;;\n'
                '  *) exit 9 ;;\n'
                "esac\n",
                encoding="utf-8",
            )
            systemctl.chmod(0o700)
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_ROOT": str(root),
                    "TEST_COMMANDS": str(commands),
                    "TEST_LOAD_STATE": str(load_state),
                    "TEST_SERVICE_STATE": str(service_state),
                },
            )
            self.assertEqual(result.returncode, 0, result)
            self.assertEqual(load_state.read_text(encoding="ascii"), "not-found\n")
            self.assertEqual(service_state.read_text(encoding="ascii"), "inactive\n")
            self.assertFalse(wants.exists() or wants.is_symlink())
            self.assertFalse(pid.exists())
            self.assertEqual(
                commands.read_text(encoding="utf-8").splitlines(),
                [
                    "stop syswarden-webtui.service",
                    "daemon-reload",
                ],
            )

    def test_legacy_webtui_package_retirement_never_stops_ambiguous_cached_unit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            wants = root / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
            (root / "run/systemd/system").mkdir(parents=True)
            self.seed_systemd_runtime(root)
            wants.parent.mkdir(parents=True)
            wants.symlink_to("../syswarden-webtui.service")
            calls = Path(temporary) / "calls"
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            systemctl = mock_bin / "systemctl"
            systemctl.write_text(
                "#!/bin/sh\n"
                'if [ "$1" != show ]; then printf "%s\\n" "$*" >> "$TEST_CALLS"; fi\n'
                'case "$3" in\n'
                '  --property=LoadState) printf "loaded\\n" ;;\n'
                '  --property=FragmentPath) printf "%s\\n" "$TEST_ROOT/etc/systemd/system/syswarden-webtui.service" ;;\n'
                '  --property=DropInPaths) printf "\\n" ;;\n'
                '  --property=ExecStart) printf "%s\\n" "{ path=/srv/operator/listener ; argv[]=/srv/operator/listener serve ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=900 ; code=(null) ; status=0/0 }" ;;\n'
                '  *) exit 9 ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            systemctl.chmod(0o700)
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_ROOT": str(root),
                    "TEST_CALLS": str(calls),
                },
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertTrue(wants.is_symlink())
            self.assertFalse(calls.exists(), "ambiguous cached unit was stopped")
            self.assertNotIn("/srv/operator/listener", result.stderr)

    def test_legacy_webtui_manager_errors_fail_closed_and_reload_is_retryable(self) -> None:
        template = (
            "[Unit]\n"
            "Description=SYSWARDEN Web-TUI (WebTTY)\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n\n"
            "[Service]\nType=simple\nUser=root\n"
            "ExecStart=/opt/syswarden/bin/syswarden-cli web-tui\n"
            "Restart=on-failure\nRestartSec=5s\n\n"
            "# Security Hardening\nProtectSystem=full\nProtectHome=yes\n"
            "NoNewPrivileges=true\nPrivateTmp=true\n\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        for failure in ("status", "disable", "reload"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "root"
                unit = root / "etc/systemd/system/syswarden-webtui.service"
                wants = root / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
                manager = root / "run/systemd/system"
                for directory in (unit.parent, wants.parent, manager):
                    directory.mkdir(parents=True, exist_ok=True)
                self.seed_systemd_runtime(root)
                unit.write_text(template, encoding="utf-8")
                unit.chmod(0o600)
                wants.symlink_to("../syswarden-webtui.service")
                mock_bin = Path(temporary) / "bin"
                mock_bin.mkdir()
                systemctl = mock_bin / "systemctl"
                systemctl.write_text(
                    "#!/bin/sh\n"
                    'case "$1:$FAIL_STEP" in\n'
                    '  show:*)\n'
                    '    case "$3" in\n'
                    '      --property=LoadState) printf "loaded\\n" ;;\n'
                    '      --property=FragmentPath) printf "%s\\n" "$TEST_ROOT/etc/systemd/system/syswarden-webtui.service" ;;\n'
                    '      --property=DropInPaths) printf "\\n" ;;\n'
                    '      --property=ExecStart) printf "%s\\n" "{ path=/opt/syswarden/bin/syswarden-cli ; argv[]=/opt/syswarden/bin/syswarden-cli web-tui ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" ;;\n'
                    '      *) exit 9 ;;\n'
                    '    esac ;;\n'
                    '  is-active:status) exit 7 ;;\n'
                    '  is-active:*) exit 3 ;;\n'
                    '  disable:disable) exit 9 ;;\n'
                    '  disable:*) rm -f "$TEST_ROOT/etc/systemd/system/multi-user.target.wants/syswarden-webtui.service" ;;\n'
                    '  daemon-reload:reload) exit 9 ;;\n'
                    '  daemon-reload:*) : ;;\n'
                    '  *) exit 9 ;;\n'
                    "esac\n",
                    encoding="utf-8",
                )
                systemctl.chmod(0o700)

                def invoke(fail_step: str) -> subprocess.CompletedProcess[str]:
                    return subprocess.run(
                        [
                            "/bin/sh",
                            "-c",
                            '. "$1"; syswarden_retire_legacy_webtui "$2"',
                            "probe",
                            str(WEBTUI_RETIREMENT_HELPER),
                            str(root),
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        env={
                            **os.environ,
                            "PATH": f"{mock_bin}:{os.environ['PATH']}",
                            "FAIL_STEP": fail_step,
                            "TEST_ROOT": str(root),
                        },
                    )

                failed = invoke(failure)
                self.assertNotEqual(failed.returncode, 0, failed)
                self.assertTrue(unit.exists(), "failed retirement did not restore the exact unit")
                self.assertEqual(unit.read_text(encoding="utf-8"), template)
                if failure == "reload":
                    recovered = invoke("")
                    self.assertEqual(recovered.returncode, 0, recovered)
                    self.assertFalse(unit.exists())
                    self.assertFalse((unit.parent / f"{unit.name}.syswarden-retiring").exists())

    def test_legacy_webtui_package_retirement_rejects_ambiguous_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            unit = root / "etc/systemd/system/syswarden-webtui.service"
            unit.parent.mkdir(parents=True)
            unit.write_text(
                "[Unit]\n"
                "Description=SYSWARDEN Web-TUI (WebTTY)\n"
                "After=network-online.target\n"
                "Wants=network-online.target\n\n"
                "[Service]\n"
                "Type=simple\n"
                "User=root\n"
                "ExecStart=/opt/syswarden/bin/syswarden-cli web-tui\n"
                "ExecStart=/srv/operator/bin/listener\n"
                "Restart=on-failure\n"
                "RestartSec=5s\n\n"
                "# Security Hardening\n"
                "ProtectSystem=full\n"
                "ProtectHome=yes\n"
                "NoNewPrivileges=true\n"
                "PrivateTmp=true\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n",
                encoding="utf-8",
            )
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            calls = Path(temporary) / "calls"
            systemctl = mock_bin / "systemctl"
            systemctl.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_CALLS"\n',
                encoding="utf-8",
            )
            systemctl.chmod(0o700)
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": f"{mock_bin}:{os.environ['PATH']}",
                    "TEST_CALLS": str(calls),
                },
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertTrue(unit.exists())
            self.assertFalse(calls.exists())
            self.assertNotIn("/srv/operator/bin/listener", result.stderr)

    def test_legacy_webtui_package_retirement_preserves_reused_live_pid(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pid = root / "run/syswarden-webtui.pid"
            pid.parent.mkdir()
            pid.write_text(f"{os.getpid()}\n", encoding="ascii")
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result)
            self.assertFalse(pid.exists())
            self.assertIsNone(os.kill(os.getpid(), 0))
            self.assertNotIn(str(os.getpid()), result.stderr)

    def test_legacy_webtui_package_retirement_recovers_exact_dangling_enablement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            systemd = (
                root
                / "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service"
            )
            openrc = root / "etc/runlevels/default/syswarden-webtui"
            systemd.parent.mkdir(parents=True)
            openrc.parent.mkdir(parents=True)
            (root / "run").mkdir()
            systemd.symlink_to("../syswarden-webtui.service")
            openrc.symlink_to("/etc/init.d/syswarden-webtui")
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result)
            self.assertFalse(systemd.exists() or systemd.is_symlink())
            self.assertFalse(openrc.exists() or openrc.is_symlink())

    def test_legacy_webtui_package_retirement_rejects_modified_dangling_enablement(self) -> None:
        for relative in (
            "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service",
            "etc/runlevels/default/syswarden-webtui",
        ):
            with self.subTest(path=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                link = root / relative
                link.parent.mkdir(parents=True)
                link.symlink_to("/srv/operator/service")
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_retire_legacy_webtui "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertTrue(link.is_symlink())
                self.assertNotIn("/srv/operator/service", result.stderr)

    def test_legacy_webtui_verifier_rejects_enablement_residue_and_unsafe_cli(self) -> None:
        for residue in (
            "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service",
            "etc/runlevels/default/syswarden-webtui",
        ):
            with self.subTest(residue=residue), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                tui = root / "opt/syswarden/bin/syswarden-tui"
                link = root / "usr/local/bin/syswarden-tui"
                retired = root / residue
                tui.parent.mkdir(parents=True)
                link.parent.mkdir(parents=True)
                retired.parent.mkdir(parents=True)
                tui.write_bytes(b"")
                tui.chmod(0o750)
                link.symlink_to("/opt/syswarden/bin/syswarden-tui")
                retired.symlink_to("/srv/operator/service")
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_verify_webtui_retirement "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertIn("runtime path remains", result.stderr)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "opt/syswarden/bin/syswarden-cli"
            executable.parent.mkdir(parents=True)
            executable.symlink_to(Path(os.sys.executable).resolve())
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_verify_no_exact_webtui_process "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertIn("symlinked SYSwarden CLI", result.stderr)

    def test_active_openrc_root_is_canonical_for_preinstall_retirement(self) -> None:
        for name, preinstall in (
            ("workflow", self.script("preinst.sh")),
            ("local", self.local_build_script("preinst.sh")),
        ):
            with self.subTest(script=name):
                self.assertEqual(
                    preinstall.count("syswarden_retire_legacy_webtui / || exit 1"),
                    1,
                )

        helper = WEBTUI_RETIREMENT_HELPER.read_text(encoding="utf-8")
        function_start = helper.index("syswarden_openrc_runtime_available() {")
        function_end = helper.index(
            "\n}\n\nsyswarden_read_exact_webtui_unit()", function_start
        ) + 2
        openrc_function = helper[function_start:function_end]
        absence_guard = (
            'if [ ! -e "${syswarden_retire_runtime}" ] && '
            '[ ! -L "${syswarden_retire_runtime}" ]; then'
        )
        self.assertEqual(openrc_function.count(absence_guard), 1)
        openrc_function = openrc_function.replace(absence_guard, "if false; then")

        probe = subprocess.run(
            [
                "/bin/sh",
                "-c",
                openrc_function
                + "\n"
                "stat() {\n"
                "  case \"$*\" in\n"
                "    '-c %u:%g /') printf '%s\\n' '0:0' ;;\n"
                "    *) return 97 ;;\n"
                "  esac\n"
                "}\n"
                "syswarden_safe_runtime_object() {\n"
                "  printf 'safe:%s:%s:%s\\n' \"$1\" \"$2\" \"$3\"\n"
                "}\n"
                "syswarden_attest_openrc_runtime() {\n"
                "  printf 'attest:%s:%s:%s\\n' \"$1\" \"$2\" \"$3\"\n"
                "}\n"
                'syswarden_openrc_runtime_available ""\n',
                "active-openrc-root-probe",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(probe.returncode, 0, probe)
        self.assertEqual(
            probe.stdout,
            "safe:/run:directory:0:0\nattest::/run/openrc:0:0\n",
        )

    def test_legacy_webtui_runtime_absence_verifier_accepts_removed_native_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            absence = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_verify_legacy_webtui_runtime_absent "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(absence.returncode, 0, absence)

            complete = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_verify_webtui_retirement "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(complete.returncode, 0, complete)
            self.assertIn("Native SYSwarden TUI payload is missing", complete.stderr)

            tui = root / "opt/syswarden/bin/syswarden-tui"
            launcher = root / "usr/local/bin/syswarden-tui"
            tui.parent.mkdir(parents=True)
            launcher.parent.mkdir(parents=True)
            tui.write_bytes(b"native-tui\n")
            tui.chmod(0o750)
            launcher.symlink_to("/opt/syswarden/bin/syswarden-tui")
            complete = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_verify_webtui_retirement "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(complete.returncode, 0, complete)

    def test_legacy_webtui_runtime_absence_verifier_rejects_every_residue(self) -> None:
        residues = (
            "etc/systemd/system/syswarden-webtui.service",
            "etc/systemd/system/syswarden-webtui.service.syswarden-retiring",
            "etc/systemd/system/syswarden-webtui.service.d",
            "etc/systemd/system/multi-user.target.wants/syswarden-webtui.service",
            "run/systemd/system/syswarden-webtui.service",
            "run/systemd/system/syswarden-webtui.service.d",
            "etc/init.d/syswarden-webtui",
            "etc/conf.d/syswarden-webtui",
            "etc/runlevels/default/syswarden-webtui",
            "run/syswarden-webtui.pid",
        )
        for residue in residues:
            with self.subTest(residue=residue), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = root / residue
                path.parent.mkdir(parents=True)
                path.write_bytes(b"legacy-runtime\n")
                result = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_verify_legacy_webtui_runtime_absent "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertIn("runtime path remains", result.stderr)

    def test_legacy_webtui_runtime_absence_verifier_rejects_deleted_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "opt/syswarden/bin/syswarden-cli"
            executable.parent.mkdir(parents=True)
            shutil.copy2(os.sys.executable, executable)
            (root / "web-tui").write_text(
                "import time\nwhile True: time.sleep(1)\n",
                encoding="utf-8",
            )
            legacy = subprocess.Popen(
                [str(executable), "web-tui"],
                cwd=root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.addCleanup(stop_test_process, legacy)
            executable.unlink()
            deleted_link = f"{executable} (deleted)"
            deadline = time.monotonic() + 2
            observed = ""
            while time.monotonic() < deadline:
                try:
                    observed = os.readlink(f"/proc/{legacy.pid}/exe")
                except OSError:
                    observed = ""
                if observed == deleted_link:
                    break
                time.sleep(0.02)
            self.assertEqual(observed, deleted_link)

            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_verify_legacy_webtui_runtime_absent "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertIsNone(legacy.poll(), "unattested deleted process was killed")
            self.assertIn("cannot be identity-attested", result.stderr)

    def test_legacy_webtui_package_retirement_rejects_inline_toml_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "etc/syswarden/config/modules/99-user.toml"
            module.parent.mkdir(parents=True)
            content = 'user = { profile_name = "operator", webtui_password = "never-report-this" }\n'
            module.write_text(content, encoding="utf-8")
            module.chmod(0o640)
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertEqual(module.read_text(encoding="utf-8"), content)
            self.assertNotIn("never-report-this", result.stderr)
            self.assertFalse(list(module.parent.glob("*.webtui-retire.*")))

    def test_legacy_webtui_cleanup_preserves_v4028_no_final_newline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "etc/syswarden/config/modules/99-user.toml"
            module.parent.mkdir(parents=True)
            preserved = b'[user]\nprofile_name = "operator"'
            module.write_bytes(preserved + b'\nwebtui_password = "retired-token"')
            module.chmod(0o640)
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_retire_legacy_webtui "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(root),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result)
            self.assertEqual(module.read_bytes(), preserved)
            self.assertEqual(module.stat().st_mode & 0o777, 0o640)

    def test_configuration_parent_sync_failure_is_retryable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            module = root / "etc/syswarden/config/modules/99-user.toml"
            module.parent.mkdir(parents=True)
            module.write_text(
                '[user]\nwebtui_password = "retire"\nprofile_name = "operator"\n',
                encoding="utf-8",
            )
            module.chmod(0o640)
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            marker = Path(temporary) / "parent-sync-failed"
            sync = mock_bin / "sync"
            sync.write_text(
                "#!/bin/sh\n"
                'if [ -d "$2" ] && [ ! -f "$SYNC_MARKER" ]; then\n'
                '  : > "$SYNC_MARKER"\n'
                "  exit 9\n"
                "fi\n"
                'exec /usr/bin/sync "$@"\n',
                encoding="utf-8",
            )
            sync.chmod(0o700)

            def invoke() -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        '. "$1"; syswarden_retire_legacy_webtui "$2"',
                        "probe",
                        str(WEBTUI_RETIREMENT_HELPER),
                        str(root),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": f"{mock_bin}:{os.environ['PATH']}",
                        "SYNC_MARKER": str(marker),
                    },
                )

            failed = invoke()
            self.assertNotEqual(failed.returncode, 0, failed)
            self.assertNotIn("webtui_password", module.read_text(encoding="utf-8"))
            recovered = invoke()
            self.assertEqual(recovered.returncode, 0, recovered)
            self.assertEqual(
                module.read_text(encoding="utf-8"),
                '[user]\nprofile_name = "operator"\n',
            )

    def test_process_retirement_matches_executable_and_subcommand_not_port(self) -> None:
        legacy_directory = tempfile.TemporaryDirectory()
        self.addCleanup(legacy_directory.cleanup)
        legacy_script = Path(legacy_directory.name) / "web-tui"
        legacy_script.write_text(
            "import time\nwhile True: time.sleep(1)\n",
            encoding="utf-8",
        )
        listener_code = (
            "import socket\n"
            "s=socket.socket()\n"
            "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            "s.bind(('127.0.0.1',62027))\n"
            "s.listen()\n"
            "while True:\n"
            " c,_=s.accept(); c.sendall(b'operator-62027'); c.close()\n"
        )
        try:
            listener = subprocess.Popen(
                [os.sys.executable, "-c", listener_code],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            self.fail(f"start operator listener: {exc}")
        legacy = subprocess.Popen(
            [os.sys.executable, "web-tui", "--bind=0.0.0.0:62027", "--token=legacy"],
            cwd=legacy_directory.name,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(stop_test_process, listener)
        self.addCleanup(stop_test_process, legacy)
        ready = False
        for _ in range(30):
            try:
                with socket.create_connection(("127.0.0.1", 62027), timeout=0.1) as connection:
                    ready = connection.recv(32) == b"operator-62027"
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            listener_error = listener.stderr.read().decode("utf-8", errors="replace") if listener.poll() is not None else ""
            if "PermissionError" in listener_error and "Operation not permitted" in listener_error:
                listener_supported = False
            else:
                self.fail(f"operator listener did not start: {listener_error}")
        else:
            listener_supported = True

        result = subprocess.run(
            [
                "/bin/sh",
                "-c",
                '. "$1"; syswarden_retire_exact_webtui_processes "" /proc "$2"',
                "probe",
                str(WEBTUI_RETIREMENT_HELPER),
                str(Path(os.sys.executable).resolve()),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result)
        legacy.wait(timeout=2)
        if listener_supported:
            self.assertIsNone(listener.poll(), "third-party listener was terminated")
            with socket.create_connection(("127.0.0.1", 62027), timeout=1) as connection:
                self.assertEqual(connection.recv(32), b"operator-62027")
        if listener.stderr is not None:
            listener.stderr.close()

    def test_process_match_distinguishes_vanished_from_unreadable_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "syswarden-cli"
            shutil.copy2("/bin/true", executable)
            identity = executable.stat()
            expected_identity = f"{identity.st_dev}:{identity.st_ino}"

            for mode, expected_status in (("vanish", 1), ("unreadable", 2)):
                with self.subTest(mode=mode):
                    process_root = root / f"proc-{mode}" / "4242"
                    process_root.mkdir(parents=True)
                    (process_root / "exe").symlink_to(executable)
                    result = subprocess.run(
                        [
                            "/bin/sh",
                            "-c",
                            '. "$1"; '
                            'syswarden_test_process_root="$3/$4"; '
                            'syswarden_test_mode="$6"; '
                            "syswarden_webtui_process_starttime() { "
                            'if [ "${syswarden_test_mode}" = vanish ]; then '
                            'mv -- "${syswarden_test_process_root}" '
                            '"${syswarden_test_process_root}.gone" || return 2; '
                            "fi; return 1; }; "
                            'syswarden_webtui_process_matches "$4" "$3" "$2" "$5"',
                            "probe",
                            str(WEBTUI_RETIREMENT_HELPER),
                            str(executable),
                            str(process_root.parent),
                            process_root.name,
                            expected_identity,
                            mode,
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, expected_status, result)

    def test_process_match_retries_only_bounded_indeterminate_state(self) -> None:
        cases = (
            ("immediate-nonmatch", (1,), 1, 1),
            ("immediate-webtui", (0,), 0, 1),
            ("exiting-audit", (2, 1), 1, 2),
            ("delayed-webtui", (2, 0), 0, 2),
            ("stable-unreadable", (2, 2, 2, 0), 2, 3),
        )
        wrappers = (
            (
                "current",
                "syswarden_webtui_process_matches",
                "syswarden_webtui_process_matches_bounded 4242 /proc "
                '"/opt/syswarden/bin/syswarden-cli" "1:2"',
            ),
            (
                "deleted",
                "syswarden_webtui_cmdline_matches",
                "syswarden_deleted_webtui_process_matches_bounded "
                '"$2" "$3"',
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            process_root = Path(temporary) / "proc/4242"
            process_root.mkdir(parents=True)
            deleted_link = "/opt/syswarden/bin/syswarden-cli (deleted)"
            (process_root / "exe").symlink_to(deleted_link)

            for wrapper, matcher, invocation in wrappers:
                for name, statuses, expected_status, expected_calls in cases:
                    branches = " ".join(
                        f"{index}) return {status} ;;"
                        for index, status in enumerate(statuses, start=1)
                    )
                    command = (
                        '. "$1"; '
                        "syswarden_test_calls=0; "
                        f"{matcher}() {{ "
                        "syswarden_test_calls=$((syswarden_test_calls + 1)); "
                        f'case "${{syswarden_test_calls}}" in {branches} '
                        "*) return 99 ;; esac; }; "
                        "sleep() { :; }; "
                        f"{invocation}; "
                        "syswarden_test_status=$?; "
                        "printf '%s\\n' \"${syswarden_test_calls}\"; "
                        'exit "${syswarden_test_status}"'
                    )
                    with self.subTest(wrapper=wrapper, case=name):
                        result = subprocess.run(
                            [
                                "/bin/sh",
                                "-c",
                                command,
                                "probe",
                                str(WEBTUI_RETIREMENT_HELPER),
                                str(process_root),
                                deleted_link,
                            ],
                            check=False,
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(result.returncode, expected_status, result)
                        self.assertEqual(result.stdout, f"{expected_calls}\n")

    def test_process_retirement_tolerates_exit_during_revalidation(self) -> None:
        command = (
            '. "$1"; '
            "syswarden_test_find_calls=0; "
            "syswarden_test_match_calls=0; "
            "syswarden_find_exact_webtui_processes() { "
            "syswarden_test_find_calls=$((syswarden_test_find_calls + 1)); "
            'if [ "${syswarden_test_find_calls}" -eq 1 ]; then '
            'SYSWARDEN_MATCHED_WEBTUI_PROCESSES="4242:17"; else '
            "SYSWARDEN_MATCHED_WEBTUI_PROCESSES=; fi; }; "
            "syswarden_webtui_process_matches() { "
            "syswarden_test_match_calls=$((syswarden_test_match_calls + 1)); "
            'case "${syswarden_test_match_calls}" in '
            "1) SYSWARDEN_MATCHED_WEBTUI_STARTTIME=17; return 0 ;; "
            "2) return 2 ;; *) return 1 ;; esac; }; "
            "stat() { printf '%s\\n' '1:2'; }; "
            "sleep() { :; }; "
            "kill() { printf 'signal:%s\\n' \"$1\"; }; "
            'syswarden_retire_exact_webtui_processes "" /proc /fake/syswarden-cli; '
            "syswarden_test_status=$?; "
            "printf 'matches:%s finds:%s\\n' "
            '"${syswarden_test_match_calls}" "${syswarden_test_find_calls}"; '
            'exit "${syswarden_test_status}"'
        )
        result = subprocess.run(
            [
                "/bin/sh",
                "-c",
                command,
                "probe",
                str(WEBTUI_RETIREMENT_HELPER),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(result.stdout, "signal:-TERM\nmatches:4 finds:2\n")

    def test_deleted_old_process_with_replaced_binary_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "syswarden-cli"
            shutil.copy2(os.sys.executable, executable)
            (Path(temporary) / "web-tui").write_text(
                "import time\nwhile True: time.sleep(1)\n",
                encoding="utf-8",
            )
            legacy = subprocess.Popen(
                [str(executable), "web-tui", "--bind=0.0.0.0:62027"],
                cwd=temporary,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.addCleanup(stop_test_process, legacy)
            deadline = time.monotonic() + 2
            deleted_link = f"{executable} (deleted)"
            executable.unlink()
            shutil.copy2("/bin/true", executable)
            while time.monotonic() < deadline:
                try:
                    observed = os.readlink(f"/proc/{legacy.pid}/exe")
                except OSError:
                    observed = ""
                if observed == deleted_link:
                    break
                time.sleep(0.02)
            self.assertEqual(observed, deleted_link)

            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    '. "$1"; syswarden_verify_no_exact_webtui_process "" /proc "$2"',
                    "probe",
                    str(WEBTUI_RETIREMENT_HELPER),
                    str(executable),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0, result)
            self.assertIsNone(legacy.poll(), "unattested deleted process was killed")
            self.assertIn("cannot be identity-attested", result.stderr)

    def test_package_hooks_publish_removal_barrier_before_retirement(self) -> None:
        workflow_preinstall = self.script("preinst.sh")
        workflow_preremove = self.script("prerm.sh")
        local_preinstall = self.local_build_script("preinst.sh")
        local_preremove = self.local_build_script("prerm.sh")
        for name, script in (
            ("workflow-preinstall", workflow_preinstall),
            ("workflow-preremove", workflow_preremove),
            ("local-preinstall", local_preinstall),
            ("local-preremove", local_preremove),
        ):
            with self.subTest(script=name):
                self.assertEqual(script.count("syswarden_retire_legacy_webtui / || exit 1"), 1)
                self.assertIn("syswarden_retire_stale_webtui_pid", script)
                if name.endswith("preremove"):
                    self.assertEqual(
                        script.count(
                            "/opt/syswarden/bin/syswarden-cli "
                            "prepare-package-removal || exit 1"
                        ),
                        1,
                    )
                    self.assertNotIn("nft delete table", script)
                    self.assertNotIn("syswarden_cleanup_crontab", script)
                    self.assertNotIn("syswarden_read_crontab", script)
                    self.assertLess(
                        script.index(
                            "/opt/syswarden/bin/syswarden-cli "
                            "prepare-package-removal || exit 1"
                        ),
                        script.index("syswarden_retire_legacy_webtui / || exit 1"),
                    )
        self.assertLess(
            workflow_preinstall.index("syswarden_retire_legacy_webtui / || exit 1"),
            workflow_preinstall.index("mv /opt/syswarden/syswarden-auto.conf"),
        )
        self.assertLess(
            workflow_preremove.index(
                "/opt/syswarden/bin/syswarden-cli prepare-package-removal || exit 1"
            ),
            workflow_preremove.index("syswarden_retire_legacy_webtui / || exit 1"),
        )
        self.assertLess(
            workflow_preremove.index(
                'case "${APK_PACKAGE:-}:${APK_SCRIPT:-}:${1:-}" in'
            ),
            workflow_preremove.index("syswarden_retire_legacy_webtui / || exit 1"),
        )
        for source in (self.workflow, LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")):
            self.assertIn("scripts/ci/package_webtui_retirement.sh", source)

    def test_preremove_argument_matrix_runs_barrier_before_retirement(self) -> None:
        scripts = (
            ("workflow", self.script("prerm.sh")),
            ("local", self.local_build_script("prerm.sh")),
        )
        matrix = (
            ("rpm-final-erase", "0", None, None, 0, "barrier\nretired\n"),
            ("rpm-upgrade", "1", None, None, 0, ""),
            ("rpm-downgrade", "1", None, None, 0, ""),
            ("rpm-multiple-installed", "2", None, None, 0, ""),
            ("rpm-malformed-count", "1x", None, None, 1, ""),
            ("rpm-negative-count", "-1", None, None, 1, ""),
            ("rpm-missing-count", "", None, None, 1, ""),
            ("deb-remove", "remove", None, None, 0, "barrier\nretired\n"),
            ("deb-purge", "purge", None, None, 0, "barrier\nretired\n"),
            ("deb-upgrade", "upgrade", None, None, 1, ""),
            ("deb-downgrade", "downgrade", None, None, 1, ""),
            ("deb-failed-upgrade", "failed-upgrade", None, None, 1, ""),
            ("deb-reinstall", "reinstall", None, None, 1, ""),
            ("deb-deconfigure", "deconfigure", None, None, 1, ""),
            ("deb-ambiguous", "ambiguous", None, None, 1, ""),
            ("ambiguous-canonical-version", "4.3.0", None, None, 1, ""),
            (
                "apk-legacy-pre-deinstall-version",
                "4.3.0",
                None,
                None,
                0,
                "barrier\nretired\n",
            ),
            (
                "apk-pre-deinstall-version",
                "4.3.0",
                "syswarden",
                "pre-deinstall",
                0,
                "barrier\nretired\n",
            ),
            (
                "apk-pre-deinstall-later-version",
                "10.0.14",
                "syswarden",
                "pre-deinstall",
                0,
                "barrier\nretired\n",
            ),
            ("apk-v5-canonical", "5.00.3-r0", "syswarden", "pre-deinstall", 0, "barrier\nretired\n"),
            ("apk-v5-canonical-unversioned-release", "5.01.9", "syswarden", "pre-deinstall", 0, "barrier\nretired\n"),
            ("apk-legacy-v5-release", "5.00.3-r0", None, None, 0, "barrier\nretired\n"),
            ("apk-legacy-native-release", "4.3.0-r0", None, None, 0, "barrier\nretired\n"),
            ("ambiguous-v5-release", "5.00.3-r0", None, None, 1, ""),
            ("apk-invalid-release", "5.00.3-r00", "syswarden", "pre-deinstall", 1, ""),
            ("apk-unsupported-release", "5.00.3-r1", "syswarden", "pre-deinstall", 1, ""),
            ("apk-extra-minor-padding", "5.000.3-r0", "syswarden", "pre-deinstall", 1, ""),
            ("apk-extra-patch-padding", "5.00.03-r0", "syswarden", "pre-deinstall", 1, ""),
            ("apk-release-injection", "5.00.3-r0;false", "syswarden", "pre-deinstall", 1, ""),
            ("apk-missing-version", "", "syswarden", "pre-deinstall", 1, ""),
            (
                "apk-leading-zero-version",
                "4.03.0",
                "syswarden",
                "pre-deinstall",
                1,
                "",
            ),
            (
                "apk-release-suffix",
                "4.3.0-r0",
                "syswarden",
                "pre-deinstall",
                0,
                "barrier\nretired\n",
            ),
            (
                "apk-multiline-version",
                "4.3.0\nambiguous",
                "syswarden",
                "pre-deinstall",
                1,
                "",
            ),
            (
                "apk-wrong-package",
                "4.3.0",
                "not-syswarden",
                "pre-deinstall",
                1,
                "",
            ),
            (
                "apk-pre-upgrade-is-preinstall",
                "4.2.8",
                "syswarden",
                "pre-upgrade",
                1,
                "",
            ),
            (
                "apk-unknown-hook",
                "4.2.8",
                "syswarden",
                "post-upgrade",
                1,
                "",
            ),
        )
        for source_name, script in scripts:
            start = script.index(
                'case "${APK_PACKAGE:-}:${APK_SCRIPT:-}:${1:-}" in'
            )
            retirement = "\nsyswarden_retire_legacy_webtui / || exit 1"
            end = script.index(retirement, start) + len(retirement)
            gate = script[start:end].replace(
                "[ -f /etc/alpine-release ]",
                '[ "${SYSWARDEN_TEST_ALPINE:-}" = 1 ]',
            ).replace(
                "/opt/syswarden/bin/syswarden-cli prepare-package-removal",
                "syswarden_prepare_removal_barrier",
            )
            for case_name, action, apk_package, apk_script, returncode, stdout in matrix:
                with self.subTest(source=source_name, case=case_name):
                    environment = {**os.environ}
                    environment.pop("APK_PACKAGE", None)
                    environment.pop("APK_SCRIPT", None)
                    if apk_package is not None:
                        environment["APK_PACKAGE"] = apk_package
                    if apk_script is not None:
                        environment["APK_SCRIPT"] = apk_script
                    if case_name.startswith("apk-legacy-"):
                        environment["SYSWARDEN_TEST_ALPINE"] = "1"
                    else:
                        environment.pop("SYSWARDEN_TEST_ALPINE", None)
                    result = subprocess.run(
                        [
                            "/bin/sh",
                            "-c",
                            "set -u\n"
                            "syswarden_prepare_removal_barrier() { "
                            "printf '%s\\n' barrier; }\n"
                            "syswarden_retire_legacy_webtui() { "
                            "printf '%s\\n' retired; }\n"
                            + gate,
                            "prerm-argument-contract",
                            action,
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        env=environment,
                    )
                    self.assertEqual(result.returncode, returncode, result)
                    self.assertEqual(result.stdout, stdout, result)

    def test_workflow_and_local_maintainer_hooks_are_byte_and_order_identical(self) -> None:
        local_source = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(
            self.workflow.count(
                'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                'package_deferred_purge_postinstall.sh" >> '
                '"${PACKAGE_SCRIPTS}/postinst.sh"'
            ),
            1,
        )
        self.assertEqual(
            self.workflow.count(
                'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                'package_deferred_purge_postinstall.sh" >> '
                '"${PACKAGE_SCRIPTS}/preinst.sh"'
            ),
            1,
        )
        self.assertEqual(
            local_source.count(
                'cat "${SOURCE_ROOT}/scripts/ci/'
                'package_deferred_purge_postinstall.sh" >> preinst.sh'
            ),
            1,
        )
        self.assertEqual(
            local_source.count(
                'cat "${SOURCE_ROOT}/scripts/ci/'
                'package_deferred_purge_postinstall.sh" >> postinst.sh'
            ),
            1,
        )
        self.assertEqual(
            self.workflow.count(
                'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                'package_alpine_cronie_preflight.sh" >> '
                '"${PACKAGE_SCRIPTS}/preinst.sh"'
            ),
            1,
        )
        self.assertEqual(
            self.workflow.count(
                'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                'package_alpine_cronie_preflight.sh" >> '
                '"${PACKAGE_SCRIPTS}/postinst.sh"'
            ),
            1,
        )
        self.assertEqual(
            local_source.count(
                'cat "${SOURCE_ROOT}/scripts/ci/'
                'package_alpine_cronie_preflight.sh" >> preinst.sh'
            ),
            1,
        )
        self.assertEqual(
            local_source.count(
                'cat "${SOURCE_ROOT}/scripts/ci/'
                'package_alpine_cronie_preflight.sh" >> postinst.sh'
            ),
            1,
        )
        self.assertEqual(
            self.workflow.count(
                'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                'package_systemd_ordering_preflight.sh" >> '
                '"${PACKAGE_SCRIPTS}/preinst.sh"'
            ),
            1,
        )
        self.assertEqual(
            local_source.count(
                'cat "${SOURCE_ROOT}/scripts/ci/'
                'package_systemd_ordering_preflight.sh" >> preinst.sh'
            ),
            1,
        )
        self.assertEqual(
            self.workflow.count(
                'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                'package_removal_state.sh" >> '
                '"${PACKAGE_SCRIPTS}/postrm.sh"'
            ),
            1,
        )
        self.assertEqual(
            local_source.count(
                'cat "${SOURCE_ROOT}/scripts/ci/'
                'package_removal_state.sh" >> postrm.sh'
            ),
            1,
        )
        for name in ("preinst.sh", "postinst.sh", "prerm.sh", "postrm.sh"):
            with self.subTest(script=name):
                self.assertEqual(
                    self.workflow.count(
                        'cat "${EXACT_SOURCE_ROOT}/scripts/ci/'
                        'package_webtui_retirement.sh" > '
                        f'"${{PACKAGE_SCRIPTS}}/{name}"'
                    ),
                    1,
                )
                self.assertEqual(
                    local_source.count(
                        'cat "${SOURCE_ROOT}/scripts/ci/'
                        f'package_webtui_retirement.sh" > {name}'
                    ),
                    1,
                )
                workflow = self.script(name).encode("utf-8")
                local = self.local_build_script(name).encode("utf-8")
                self.assertEqual(local, workflow)
                self.assertTrue(workflow.startswith(b"#!/bin/sh\n"))
                if name in {"preinst.sh", "postinst.sh", "prerm.sh"}:
                    self.assertEqual(
                        workflow.count(b"syswarden_retire_legacy_webtui / || exit 1"),
                        1 if name != "postinst.sh" else 0,
                    )

    def test_postremove_uses_runtime_absence_verifier_without_native_payload(self) -> None:
        for name, postremove in (
            ("workflow", self.script("postrm.sh")),
            ("local", self.local_build_script("postrm.sh")),
        ):
            with self.subTest(script=name):
                tail = postremove[postremove.index("syswarden_attest_state_root() {") :]
                self.assertEqual(
                    tail.count(
                        "syswarden_verify_legacy_webtui_runtime_absent / || return 1"
                    ),
                    1,
                )
                self.assertNotIn("syswarden_verify_webtui_retirement /", tail)

        for name, postinstall in (
            ("workflow", self.script("postinst.sh")),
            ("local", self.local_build_script("postinst.sh")),
        ):
            with self.subTest(script=name):
                tail = postinstall[postinstall.rindex("export SYSWARDEN_PKG_INSTALL=1") :]
                self.assertEqual(tail.count("syswarden_verify_webtui_retirement /"), 1)

    def test_postremove_payload_absent_reaches_socket_and_tombstone_matrix(self) -> None:
        matrix = (
            ("deb-remove", "remove", False, False),
            ("deb-purge", "purge", False, False),
            ("rpm-final-erase", "0", False, False),
            ("apk-post-deinstall", "4.3.2", True, False),
        )
        owner = f"{os.getuid()}:{os.getgid()}"
        for source_name, postremove in (
            ("workflow", self.script("postrm.sh")),
            ("local", self.local_build_script("postrm.sh")),
        ):
            for case_name, argument, alpine, preserve_roots in matrix:
                with (
                    self.subTest(source=source_name, case=case_name),
                    tempfile.TemporaryDirectory() as temporary,
                    tempfile.TemporaryDirectory(
                        prefix="sw-postrm-", dir="/tmp"
                    ) as socket_temporary,
                ):
                    root = Path(temporary)
                    opt_root = root / "opt/syswarden"
                    etc_root = root / "etc/syswarden"
                    local_bin = root / "usr/local/bin"
                    runtime_socket = Path(socket_temporary) / "syswarden.sock"
                    self.assertLess(len(os.fsencode(runtime_socket)), 108)
                    state_root = root / "var/lib/syswarden"
                    log_root = root / "var/log/syswarden"
                    tombstone = state_root / "removal-in-progress-v1"
                    deferred = state_root / "removed-awaiting-purge-v1"
                    finalizing = root / "var/lib/.syswarden-removal-finalizing-v1"
                    for path in (
                        opt_root,
                        etc_root,
                        local_bin,
                        runtime_socket.parent,
                        log_root,
                    ):
                        path.mkdir(parents=True, mode=0o755, exist_ok=True)
                    state_root.mkdir(parents=True, mode=0o750)
                    state_root.chmod(0o750)
                    tombstone.write_bytes(
                        b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n"
                    )
                    tombstone.chmod(0o600)

                    tail = postremove[
                        postremove.index("syswarden_attest_state_root() {") :
                    ]
                    tail = tail.replace(
                        "[ -f /etc/alpine-release ]",
                        '[ "${SYSWARDEN_TEST_ALPINE:-}" = 1 ]',
                    )
                    tail = tail.replace(
                        "[ ! -L /var/lib ] && [ -d /var/lib ]",
                        f"[ ! -L {root / 'var/lib'} ] && [ -d {root / 'var/lib'} ]",
                    ).replace(
                        '"$(stat -c \'%u:%g:%a\' /var/lib)"',
                        f'"$(stat -c \'%u:%g:%a\' {root / "var/lib"})"',
                    ).replace(
                        "0:0:700|0:0:710|0:0:711|0:0:750|0:0:751|0:0:755",
                        f"{owner}:700|{owner}:710|{owner}:711|{owner}:750|{owner}:751|{owner}:755",
                    )
                    for source, destination in sorted(
                        (
                            (
                                "/var/lib/.syswarden-removal-finalizing-v1",
                                str(finalizing),
                            ),
                            ("/var/lib/syswarden", str(state_root)),
                            ("/var/log/syswarden", str(log_root)),
                            ("/usr/local/bin", str(local_bin)),
                            ("/opt/syswarden", str(opt_root)),
                            ("/etc/syswarden", str(etc_root)),
                            ("/run/syswarden.sock", str(runtime_socket)),
                            (
                                "/run/syswarden-control.sock",
                                str(runtime_socket.with_name("syswarden-control.sock")),
                            ),
                        ),
                        key=lambda item: len(item[0]),
                        reverse=True,
                    ):
                        tail = tail.replace(source, destination)
                    tail = tail.replace(
                        "0:0:700|0:0:750|0:0:755",
                        f"{owner}:700|{owner}:750|{owner}:755",
                    )
                    tail = tail.replace("'0:0:600:1'", f"'{owner}:600:1'")
                    tail = tail.replace("'0:0:1'", f"'{owner}:1'")

                    environment = {**os.environ}
                    for key in ("APK_PACKAGE", "APK_SCRIPT", "SYSWARDEN_TEST_ALPINE"):
                        environment.pop(key, None)
                    if alpine:
                        environment.update(
                            APK_PACKAGE="syswarden",
                            APK_SCRIPT="post-deinstall",
                            SYSWARDEN_TEST_ALPINE="1",
                        )

                    def run_hook() -> subprocess.CompletedProcess[str]:
                        return subprocess.run(
                            ["/bin/sh", "-c", "syswarden_verify_legacy_webtui_runtime_absent() { "
                             "printf 'verified:%s\\n' \"$1\"; }\n" + tail,
                             "postremove-payload-absent", argument],
                            check=False, capture_output=True, text=True,
                            timeout=10, env=environment,
                        )

                    for alias, target in (("syswarden", "syswarden-cli"), ("syswarden-tui", "syswarden-tui")):
                        path = local_bin / alias
                        path.symlink_to(opt_root / "bin" / target)
                        original = path.lstat()
                        refused = run_hook()
                        self.assertNotEqual(refused.returncode, 0, refused)
                        self.assertEqual(path.lstat().st_ino, original.st_ino)
                        self.assertEqual(os.readlink(path), str(opt_root / "bin" / target))
                        self.assertTrue(tombstone.exists())
                        path.unlink()  # Independent fixture owner relinquishes the name.

                    paths = (runtime_socket, runtime_socket.with_name("syswarden-control.sock"))
                    for path in paths:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                            try:
                                listener.bind(str(path))
                            except PermissionError as exc:
                                self.skipTest(f"UNIX socket binding is unavailable: {exc}")
                            listener.listen(1)
                            original = path.lstat()
                            refused = run_hook()
                            self.assertNotEqual(refused.returncode, 0, refused)
                            self.assertEqual(path.lstat().st_ino, original.st_ino)
                            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                                client.settimeout(1)
                                client.connect(str(path))
                                accepted, _ = listener.accept()
                                accepted.close()
                            self.assertTrue(tombstone.exists())
                        path.unlink()
                    result = run_hook()
                    self.assertEqual(result.returncode, 0, result)
                    self.assertEqual(result.stdout, "verified:/\n", result)
                    self.assertIn("Preserving root crontab", result.stderr)
                    self.assertFalse(runtime_socket.exists())
                    self.assertFalse(runtime_socket.is_symlink())
                    self.assertFalse(tombstone.exists())
                    self.assertFalse(tombstone.is_symlink())
                    self.assertFalse(finalizing.exists())
                    self.assertEqual(deferred.exists(), preserve_roots)
                    if preserve_roots:
                        self.assertEqual(
                            deferred.read_bytes(),
                            b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
                        )
                        self.assertEqual(deferred.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(opt_root.exists(), preserve_roots)
                    self.assertEqual(etc_root.exists(), preserve_roots)
                    self.assertEqual(log_root.exists(), preserve_roots)
                    self.assertEqual(state_root.exists(), preserve_roots)

    def test_linux_remove_and_purge_contract(self) -> None:
        preremove = self.script("prerm.sh")
        for forbidden in (
            "syswarden_cleanup_crontab",
            "syswarden_filter_crontab",
            "syswarden_read_crontab",
            "crontab -l",
            "crontab -r",
            "crontab - <",
        ):
            self.assertNotIn(forbidden, preremove)
        self.assertIn(
            "/opt/syswarden/bin/syswarden-cli prepare-package-removal || exit 1",
            preremove,
        )
        self.assertIn("Root crontab bytes", preremove)
        postremove = self.script("postrm.sh")
        self.assertIn("syswarden_remove_dedicated_root /opt/syswarden", postremove)
        self.assertIn("syswarden_finalize_retained_operator_configuration", postremove)
        self.assertIn("syswarden_assert_retired_runtime_paths || exit 1", postremove)
        self.assertNotIn("syswarden_remove_exact_product_link", postremove)
        self.assertNotIn("syswarden_remove_exact_runtime_socket", postremove)
        self.assertIn("/var/lib/syswarden/removal-in-progress-v1", postremove)
        self.assertIn("/var/lib/syswarden/removed-awaiting-purge-v1", postremove)
        self.assertIn("SYSWARDEN_REMOVAL_V1\\nstate=in-progress\\n", postremove)
        self.assertIn("syswarden_transition_to_deferred_purge", postremove)
        self.assertIn("syswarden_finalize_removal_state_root", postremove)
        self.assertIn('cmp - "${syswarden_marker_path}"', postremove)
        self.assertNotIn('$(cat "${syswarden_tombstone}")', postremove)
        self.assertIn("0:0:600:1", postremove)
        removal_tail = postremove[postremove.rindex("export SYSWARDEN_PKG_INSTALL=1") :]
        refresh_start = removal_tail.index(
            "syswarden_refresh_systemd_after_rpm_payload_transition() {"
        )
        refresh_end = removal_tail.index(
            "\n}\n\ncleanup_generated_runtime_artifacts() {", refresh_start
        ) + len("\n}")
        refresh = removal_tail[refresh_start:refresh_end]
        outside_refresh = removal_tail[:refresh_start] + removal_tail[refresh_end:]
        self.assertIn('[ "${1:-}" = 1 ] || return 0', refresh)
        self.assertIn('[ ! -f /etc/alpine-release ] || return 1', refresh)
        self.assertIn(
            "syswarden_classify_service_manager / systemd isolated", refresh
        )
        self.assertEqual(refresh.count("systemctl "), 2)
        self.assertEqual(refresh.count("command -v systemctl"), 1)
        self.assertEqual(refresh.count("systemctl daemon-reload || return 1"), 1)
        self.assertNotIn("systemctl ", outside_refresh)
        self.assertEqual(
            removal_tail.count(
                'syswarden_refresh_systemd_after_rpm_payload_transition '
                '"${1:-}" || exit 1'
            ),
            1,
        )
        for forbidden in (
            "crontab -l",
            "crontab -r",
            "crontab - <",
            "rc-service ",
            "try-restart rsyslog",
            "/etc/rsyslog.d/99-syswarden",
        ):
            self.assertNotIn(forbidden, removal_tail)

    def test_rpm_postremove_systemd_refresh_is_exact_and_fail_closed(self) -> None:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        test_root = Path(temporary_directory.name)
        postremove = self.script("postrm.sh")
        helper_start = postremove.index(
            "syswarden_refresh_systemd_after_rpm_payload_transition() {"
        )
        helper_end = postremove.index(
            "\n}\n\ncleanup_generated_runtime_artifacts() {", helper_start
        ) + len("\n}")
        helper = postremove[helper_start:helper_end].replace(
            "/etc/alpine-release", '"${ALPINE_MARKER}"'
        )
        shell = test_root / "rpm-postremove-systemd-refresh.sh"
        shell.write_text(
            """
CALL_LOG="$1"
CLASSIFIER_MODE="$2"
SYSTEMCTL_MODE="$3"
ALPINE_MARKER="$4"
REFRESH_ARGUMENT="$5"
syswarden_classify_service_manager() {
    [ "$*" = '/ systemd isolated' ] || return 98
    printf 'classify:%s\\n' "$*" >> "${CALL_LOG}"
    classify_count="$(awk '/^classify:/ { count++ } END { print count + 0 }' \
        "${CALL_LOG}")" || return 97
    case "${CLASSIFIER_MODE}" in
        ACTIVE) printf '%s\\n' ACTIVE ;;
        ACTIVE_THEN_OFFLINE)
            if [ "${classify_count}" -eq 1 ]; then
                printf '%s\\n' ACTIVE
            else
                printf '%s\\n' OFFLINE
            fi
            ;;
        OFFLINE) printf '%s\\n' OFFLINE ;;
        AMBIGUOUS) printf '%s\\n' AMBIGUOUS ;;
        ERROR) return 71 ;;
        *) return 99 ;;
    esac
}
systemctl() {
    [ "$*" = daemon-reload ] || return 96
    printf 'systemctl:%s\\n' "$*" >> "${CALL_LOG}"
    [ "${SYSTEMCTL_MODE}" = success ]
}
"""
            + helper
            + '\nsyswarden_refresh_systemd_after_rpm_payload_transition '
            '"${REFRESH_ARGUMENT}"\n',
            encoding="utf-8",
        )
        shell.chmod(0o700)
        call_log = test_root / "rpm-postremove-refresh-calls.log"
        alpine_marker = test_root / "alpine-release"

        def run_refresh(
            argument: str,
            classifier_mode: str,
            systemctl_mode: str,
            *,
            alpine: bool = False,
        ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
            call_log.write_text("", encoding="utf-8")
            alpine_marker.unlink(missing_ok=True)
            if alpine:
                alpine_marker.write_text("3.24.0\n", encoding="ascii")
            result = subprocess.run(
                (
                    shutil.which("dash") or "/bin/sh",
                    str(shell),
                    str(call_log),
                    classifier_mode,
                    systemctl_mode,
                    str(alpine_marker),
                    argument,
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            return result, call_log.read_text(encoding="utf-8").splitlines()

        for argument in ("", "0", "remove", "purge", "4.04.3"):
            with self.subTest(non_rpm_upgrade_argument=argument):
                result, calls = run_refresh(argument, "ERROR", "failure")
                self.assertEqual(result.returncode, 0, result)
                self.assertEqual(calls, [])

        result, calls = run_refresh("1", "OFFLINE", "failure")
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(calls, ["classify:/ systemd isolated"])

        result, calls = run_refresh("1", "ACTIVE", "success")
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(
            calls,
            [
                "classify:/ systemd isolated",
                "systemctl:daemon-reload",
                "classify:/ systemd isolated",
            ],
        )

        for label, classifier_mode, systemctl_mode, expected_calls in (
            (
                "runtime-changed-after-reload",
                "ACTIVE_THEN_OFFLINE",
                "success",
                [
                    "classify:/ systemd isolated",
                    "systemctl:daemon-reload",
                    "classify:/ systemd isolated",
                ],
            ),
            (
                "daemon-reload-failed",
                "ACTIVE",
                "failure",
                [
                    "classify:/ systemd isolated",
                    "systemctl:daemon-reload",
                ],
            ),
            (
                "ambiguous-runtime",
                "AMBIGUOUS",
                "success",
                ["classify:/ systemd isolated"],
            ),
            (
                "classifier-failed",
                "ERROR",
                "success",
                ["classify:/ systemd isolated"],
            ),
        ):
            with self.subTest(failure=label):
                result, calls = run_refresh(
                    "1", classifier_mode, systemctl_mode
                )
                self.assertNotEqual(result.returncode, 0, result)
                self.assertEqual(calls, expected_calls)

        result, calls = run_refresh(
            "1", "ACTIVE", "success", alpine=True
        )
        self.assertNotEqual(result.returncode, 0, result)
        self.assertEqual(calls, [])

    def test_package_removal_never_reads_filters_or_writes_root_crontab(self) -> None:
        scripts = (
            ("workflow-prerm", self.script("prerm.sh")),
            ("workflow-postrm", self.script("postrm.sh")),
            ("local-prerm", self.local_build_script("prerm.sh")),
            ("local-postrm", self.local_build_script("postrm.sh")),
        )
        for name, script in scripts:
            with self.subTest(script=name):
                for forbidden in (
                    "syswarden_managed_cron_line",
                    "syswarden_filter_crontab",
                    "syswarden_read_crontab",
                    "syswarden_cleanup_crontab",
                    "crontab -l",
                    "crontab -r",
                    "crontab - <",
                ):
                    self.assertNotIn(forbidden, script)
                self.assertIn("root crontab", script.lower())

    def test_removal_tombstone_contract_is_identical_in_package_generators(self) -> None:
        workflow = self.script("postrm.sh")
        local = self.local_build_script("postrm.sh")
        self.assertEqual(workflow, local)
        self.assertNotIn("syswarden_transition_to_deferred_purge || exit 1", workflow)
        for required in (
            "/var/lib/syswarden/removal-in-progress-v1",
            "/var/lib/syswarden/removed-awaiting-purge-v1",
            "SYSWARDEN_REMOVAL_V1\\nstate=in-progress\\n",
            'cmp - "${syswarden_marker_path}"',
            "syswarden_refuse_mounted_path_tree",
            "syswarden_empty_removal_state || exit 1",
            "syswarden_finalize_removal_state_root || exit 1",
            "syswarden_resume_unmarked_terminal_state || exit 1",
            "0:0:600:1",
            "= '39'",
        ):
            self.assertIn(required, workflow)
        main = workflow[
            workflow.rindex(
                'if [ -f /etc/alpine-release ] || [ "$1" = "0" ] || '
                '[ "$1" = "remove" ] || [ "$1" = "purge" ]; then'
            ) :
        ]
        self.assertLess(
            main.index("for syswarden_purge_root in"),
            main.index("syswarden_remove_dedicated_root /opt/syswarden"),
        )
        self.assertLess(
            main.index("syswarden_remove_dedicated_root /var/log/syswarden"),
            main.index("syswarden_empty_removal_state || exit 1"),
        )
        self.assertLess(
            main.index("syswarden_empty_removal_state || exit 1"),
            main.index("syswarden_finalize_removal_state_root || exit 1"),
        )
        finalizer_start = workflow.index("syswarden_finalize_removal_state_root() {")
        finalizer_end = workflow.index(
            "\nsyswarden_resume_unmarked_terminal_state() {", finalizer_start
        )
        finalizer = workflow[finalizer_start:finalizer_end]
        rename = finalizer.index(
            'mv -- "${syswarden_active_barrier}" "${syswarden_finalizing_barrier}"'
        )
        rmdir = finalizer.index("rmdir -- /var/lib/syswarden")
        unlink = finalizer.index('rm -f -- "${syswarden_finalizing_barrier}"')
        self.assertLess(
            rename,
            rmdir,
        )
        self.assertLess(rmdir, unlink)
        self.assertGreaterEqual(finalizer.count("sync || return 1"), 3)

    def test_postremove_barrier_is_crash_retryable_and_precedes_deletion(self) -> None:
        owner = f"{os.getuid()}:{os.getgid()}"
        postremove = self.script("postrm.sh")
        tail = postremove[postremove.index("syswarden_attest_state_root() {") :]

        with tempfile.TemporaryDirectory(prefix="sw-postrm-order-", dir="/tmp") as temporary:
            root = Path(temporary)
            opt_root = root / "opt/syswarden"
            etc_root = root / "etc/syswarden"
            log_root = root / "var/log/syswarden"
            state_root = root / "var/lib/syswarden"
            local_bin = root / "usr/local/bin"
            completion = root / "usr/share/bash-completion/completions/syswarden"
            runtime_socket = root / "run/syswarden.sock"
            mountinfo = root / "mountinfo"
            tombstone = state_root / "removal-in-progress-v1"
            finalizing = root / "var/lib/.syswarden-removal-finalizing-v1"

            def populate() -> None:
                for path in (
                    opt_root,
                    etc_root,
                    log_root,
                    state_root,
                    local_bin,
                    runtime_socket.parent,
                ):
                    path.mkdir(parents=True, mode=0o750, exist_ok=True)
                    path.chmod(0o750)
                (opt_root / "operator.bin").write_bytes(b"opt\n")
                (etc_root / "operator.conf").write_bytes(b"etc\n")
                (log_root / "security.log").write_bytes(b"log\n")
                (state_root / "operator.json").write_bytes(b"state\n")
                tombstone.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
                tombstone.chmod(0o600)

            def retain_fixture_files_outside_product_roots() -> None:
                # This models a separately completed file phase. The
                # finalizer must never claim these administrator fixtures.
                backup = Path(tempfile.mkdtemp(prefix="retained-", dir=root))
                for directory, name in (
                    (opt_root, "operator.bin"),
                    (etc_root, "operator.conf"),
                    (log_root, "security.log"),
                    (state_root, "operator.json"),
                ):
                    (directory / name).rename(backup / name)

            replacements = sorted(
                (
                    ("/var/lib/.syswarden-removal-finalizing-v1", str(finalizing)),
                    ("/usr/share/bash-completion/completions/syswarden", str(completion)),
                    ("/proc/self/mountinfo", str(mountinfo)),
                    ("/var/lib/syswarden", str(state_root)),
                    ("/var/log/syswarden", str(log_root)),
                    ("/usr/local/bin", str(local_bin)),
                    ("/opt/syswarden", str(opt_root)),
                    ("/etc/syswarden", str(etc_root)),
                    ("/run/syswarden.sock", str(runtime_socket)),
                    (
                        "/run/syswarden-control.sock",
                        str(runtime_socket.with_name("syswarden-control.sock")),
                    ),
                ),
                key=lambda item: len(item[0]),
                reverse=True,
            )
            executable = tail.replace(
                "[ -f /etc/alpine-release ]",
                '[ "${SYSWARDEN_TEST_ALPINE:-}" = 1 ]',
            )
            executable = executable.replace(
                "[ ! -L /var/lib ] && [ -d /var/lib ]",
                f"[ ! -L {root / 'var/lib'} ] && [ -d {root / 'var/lib'} ]",
            ).replace(
                '"$(stat -c \'%u:%g:%a\' /var/lib)"',
                f'"$(stat -c \'%u:%g:%a\' {root / "var/lib"})"',
            ).replace(
                "0:0:700|0:0:710|0:0:711|0:0:750|0:0:751|0:0:755",
                f"{owner}:700|{owner}:710|{owner}:711|{owner}:750|{owner}:751|{owner}:755",
            )
            for source, destination in replacements:
                executable = executable.replace(source, destination)
            executable = executable.replace(
                "0:0:700|0:0:750|0:0:755",
                f"{owner}:700|{owner}:750|{owner}:755",
            )
            executable = executable.replace("'0:0:600:1'", f"'{owner}:600:1'")
            executable = executable.replace("'0:0:1'", f"'{owner}:1'")
            executable = executable.replace(
                "        syswarden_finalize_removal_state_root || exit 1\n",
                "        if [ \"${SYSWARDEN_TEST_FAIL_FINALIZE:-0}\" = 1 ]; then exit 97; fi\n"
                "        syswarden_finalize_removal_state_root || exit 1\n",
            )
            executable = executable.replace(
                "    syswarden_attest_finalizing_marker || return 1\n"
                "    syswarden_state_root_is_empty || return 1\n",
                "    syswarden_attest_finalizing_marker || return 1\n"
                '    if [ "${SYSWARDEN_TEST_CRASH_AFTER_UNLINK:-0}" = 1 ]; then exit 98; fi\n'
                "    syswarden_state_root_is_empty || return 1\n",
            )
            executable = (
                "syswarden_verify_legacy_webtui_runtime_absent() { :; }\n" + executable
            )

            def run(
                argument: str,
                *,
                alpine: bool = False,
                fail_finalize: bool = False,
                crash_after_unlink: bool = False,
            ) -> subprocess.CompletedProcess[str]:
                environment = {
                    **os.environ,
                    "SYSWARDEN_TEST_ALPINE": "1" if alpine else "0",
                    "SYSWARDEN_TEST_FAIL_FINALIZE": "1" if fail_finalize else "0",
                    "SYSWARDEN_TEST_CRASH_AFTER_UNLINK": (
                        "1" if crash_after_unlink else "0"
                    ),
                }
                return subprocess.run(
                    ("/bin/sh", "-c", executable, "postrm-order", argument),
                    check=False,
                    capture_output=True,
                    text=True,
                    env=environment,
                )

            mountinfo.write_text(
                "36 25 0:32 / / rw,relatime - ext4 /dev/root rw\n",
                encoding="ascii",
            )
            populate()
            refused = run("purge")
            self.assertNotEqual(refused.returncode, 0, refused.stderr)
            self.assertEqual((opt_root / "operator.bin").read_bytes(), b"opt\n")
            self.assertEqual((etc_root / "operator.conf").read_bytes(), b"etc\n")
            self.assertEqual((log_root / "security.log").read_bytes(), b"log\n")
            self.assertEqual((state_root / "operator.json").read_bytes(), b"state\n")
            self.assertTrue(tombstone.is_file())
            retain_fixture_files_outside_product_roots()
            interrupted = run("purge", fail_finalize=True)
            self.assertEqual(interrupted.returncode, 97, interrupted)
            self.assertFalse(opt_root.exists())
            self.assertFalse(etc_root.exists())
            self.assertFalse(log_root.exists())
            self.assertTrue(tombstone.is_file())
            self.assertEqual(tuple(path.name for path in state_root.iterdir()), (tombstone.name,))
            retried = run("purge")
            self.assertEqual(retried.returncode, 0, retried)
            self.assertFalse(state_root.exists())

            for case_name, argument, alpine in (
                ("deb-remove", "remove", False),
                ("deb-purge", "purge", False),
                ("rpm", "0", False),
                ("apk", "4.03.3", True),
            ):
                with self.subTest(crash_retry=case_name):
                    populate()
                    retain_fixture_files_outside_product_roots()
                    crashed = run(
                        argument,
                        alpine=alpine,
                        crash_after_unlink=True,
                    )
                    self.assertEqual(crashed.returncode, 98, crashed)
                    self.assertTrue(state_root.is_dir())
                    self.assertEqual(tuple(state_root.iterdir()), ())
                    self.assertEqual(
                        finalizing.read_bytes(),
                        b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
                    )
                    retried = run(argument, alpine=alpine)
                    self.assertEqual(retried.returncode, 0, retried)
                    self.assertFalse(state_root.exists())
                    self.assertFalse(finalizing.exists())

            populate()
            mounted_child = state_root / "operator-volume"
            mounted_child.mkdir(mode=0o750)
            mountinfo.write_text(
                f"37 36 0:33 / {mounted_child} rw,relatime - ext4 /dev/loop0 rw\n",
                encoding="ascii",
            )
            refused = run("purge")
            self.assertNotEqual(refused.returncode, 0, refused)
            self.assertIn("Refusing removal across a mounted product path", refused.stderr)
            self.assertEqual((opt_root / "operator.bin").read_bytes(), b"opt\n")
            self.assertEqual((etc_root / "operator.conf").read_bytes(), b"etc\n")
            self.assertEqual((log_root / "security.log").read_bytes(), b"log\n")
            self.assertEqual((state_root / "operator.json").read_bytes(), b"state\n")
            self.assertTrue(tombstone.is_file())

    def test_legacy_deferred_purge_or_reinstall_is_retry_safe(self) -> None:
        owner = f"{os.getuid()}:{os.getgid()}"
        postremove = self.script("postrm.sh")
        tail = postremove[postremove.index("syswarden_attest_state_root() {") :]
        postinstall = self.script("postinst.sh")
        consumer_start = postinstall.index("syswarden_install_path_absent() {")
        # This fixture isolates the deferred-removal state machine. Payload
        # launcher and phase checks are exercised by the generated-hook tests.
        consumer_end = postinstall.index("\nset -e\nexport SYSWARDEN_PKG_INSTALL=1\n", consumer_start)
        consumer = postinstall[consumer_start:consumer_end] + "\nset -e\nsyswarden_preflight_install_barriers\n"

        with tempfile.TemporaryDirectory(prefix="sw-deb-deferred-", dir="/tmp") as temporary:
            root = Path(temporary)
            opt_root = root / "opt/syswarden"
            etc_root = root / "etc/syswarden"
            log_root = root / "var/log/syswarden"
            state_root = root / "var/lib/syswarden"
            local_bin = root / "usr/local/bin"
            completion = root / "usr/share/bash-completion/completions/syswarden"
            runtime_socket = root / "run/syswarden.sock"
            mountinfo = root / "mountinfo"
            active = state_root / "removal-in-progress-v1"
            deferred = state_root / "removed-awaiting-purge-v1"
            finalizing = root / "var/lib/.syswarden-removal-finalizing-v1"

            def populate() -> None:
                for path in (opt_root, etc_root, log_root, state_root, local_bin):
                    path.mkdir(parents=True, mode=0o750, exist_ok=True)
                    path.chmod(0o750)
                (opt_root / "operator.bin").write_bytes(b"opt\n")
                (etc_root / "operator.conf").write_bytes(b"etc\n")
                (log_root / "security.log").write_bytes(b"log\n")
                (state_root / "operator.json").write_bytes(b"state\n")
                active.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
                active.chmod(0o600)

            def retain_fixture_files_outside_product_roots() -> None:
                # Only the already-empty finalization phase is under test.
                # Keep the administrator canaries in a private fixture backup.
                backup = Path(tempfile.mkdtemp(prefix="retained-", dir=root))
                for directory, name in (
                    (opt_root, "operator.bin"),
                    (etc_root, "operator.conf"),
                    (log_root, "security.log"),
                    (state_root, "operator.json"),
                ):
                    (directory / name).rename(backup / name)

            replacements = sorted(
                (
                    ("/var/lib/.syswarden-removal-finalizing-v1", str(finalizing)),
                    ("/usr/share/bash-completion/completions/syswarden", str(completion)),
                    ("/proc/self/mountinfo", str(mountinfo)),
                    ("/var/lib/syswarden", str(state_root)),
                    ("/var/log/syswarden", str(log_root)),
                    ("/usr/local/bin", str(local_bin)),
                    ("/opt/syswarden", str(opt_root)),
                    ("/etc/syswarden", str(etc_root)),
                    ("/run/syswarden.sock", str(runtime_socket)),
                    (
                        "/run/syswarden-control.sock",
                        str(runtime_socket.with_name("syswarden-control.sock")),
                    ),
                ),
                key=lambda item: len(item[0]),
                reverse=True,
            )
            executable = tail.replace(
                "[ -f /etc/alpine-release ]",
                '[ "${SYSWARDEN_TEST_ALPINE:-0}" = 1 ]',
            )
            executable = executable.replace(
                "[ ! -L /var/lib ] && [ -d /var/lib ]",
                f"[ ! -L {root / 'var/lib'} ] && [ -d {root / 'var/lib'} ]",
            ).replace(
                '"$(stat -c \'%u:%g:%a\' /var/lib)"',
                f'"$(stat -c \'%u:%g:%a\' {root / "var/lib"})"',
            ).replace(
                "0:0:700|0:0:710|0:0:711|0:0:750|0:0:751|0:0:755",
                f"{owner}:700|{owner}:710|{owner}:711|{owner}:750|{owner}:751|{owner}:755",
            )
            install_consumer = consumer
            for source, destination in replacements:
                executable = executable.replace(source, destination)
                install_consumer = install_consumer.replace(source, destination)
            install_consumer = install_consumer.replace(
                "[ ! -L /var/lib ] && [ -d /var/lib ]",
                f"[ ! -L {root / 'var/lib'} ] && [ -d {root / 'var/lib'} ]",
            ).replace(
                '"$(stat -c \'%u:%g:%a\' /var/lib)"',
                f'"$(stat -c \'%u:%g:%a\' {root / "var/lib"})"',
            ).replace(
                "0:0:700|0:0:710|0:0:711|0:0:750|0:0:751|0:0:755",
                f"{owner}:700|{owner}:710|{owner}:711|{owner}:750|{owner}:751|{owner}:755",
            )
            for metadata in ("0:0:700|0:0:750|0:0:755",):
                executable = executable.replace(
                    metadata,
                    f"{owner}:700|{owner}:750|{owner}:755",
                )
                install_consumer = install_consumer.replace(
                    metadata,
                    f"{owner}:700|{owner}:750|{owner}:755",
                )
            executable = executable.replace("'0:0:600:1'", f"'{owner}:600:1'")
            executable = executable.replace("'0:0:1'", f"'{owner}:1'")
            install_consumer = install_consumer.replace(
                "'0:0:600:1'", f"'{owner}:600:1'"
            )
            executable = executable.replace(
                "    syswarden_attest_finalizing_marker || return 1\n"
                "    syswarden_state_root_is_empty || return 1\n",
                "    syswarden_attest_finalizing_marker || return 1\n"
                '    if [ "${SYSWARDEN_TEST_CRASH_AFTER_FINALIZING_MOVE:-0}" = 1 ]; then exit 98; fi\n'
                "    syswarden_state_root_is_empty || return 1\n",
            )
            executable = (
                "syswarden_verify_legacy_webtui_runtime_absent() { :; }\n" + executable
            )

            def run_postremove(
                argument: str, *, crash_after_finalizing_move: bool = False
            ) -> subprocess.CompletedProcess[str]:
                # Exercise the old transition as a legacy fixture only.
                # Current remove uses the same complete finalizer as purge.
                program = executable
                if argument == "legacy-remove":
                    boundary = '\nif [ "${SYSWARDEN_TEST_ALPINE:-0}" = 1 ] || [ "$1" = "0" ] || [ "$1" = "remove" ] || [ "$1" = "purge" ]; then'
                    program = executable[:executable.index(boundary)] + "\nsyswarden_transition_to_deferred_purge\n"
                return subprocess.run(
                    ("/bin/sh", "-c", program, "deb-deferred", argument),
                    check=False,
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "SYSWARDEN_TEST_ALPINE": "0",
                        "SYSWARDEN_TEST_CRASH_AFTER_FINALIZING_MOVE": (
                            "1" if crash_after_finalizing_move else "0"
                        ),
                    },
                )

            mountinfo.write_text(
                "36 25 0:32 / / rw,relatime - ext4 /dev/root rw\n",
                encoding="ascii",
            )
            populate()
            removed = run_postremove("legacy-remove")
            self.assertEqual(removed.returncode, 0, removed)
            self.assertFalse(active.exists())
            self.assertEqual(
                deferred.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            self.assertEqual((etc_root / "operator.conf").read_bytes(), b"etc\n")
            self.assertEqual((state_root / "operator.json").read_bytes(), b"state\n")
            self.assertEqual((log_root / "security.log").read_bytes(), b"log\n")
            removed_retry = run_postremove("legacy-remove")
            self.assertEqual(removed_retry.returncode, 0, removed_retry)
            refused_purge = run_postremove("purge")
            self.assertNotEqual(refused_purge.returncode, 0, refused_purge.stderr)
            self.assertEqual((opt_root / "operator.bin").read_bytes(), b"opt\n")
            self.assertEqual((etc_root / "operator.conf").read_bytes(), b"etc\n")
            self.assertEqual((log_root / "security.log").read_bytes(), b"log\n")
            self.assertEqual((state_root / "operator.json").read_bytes(), b"state\n")
            self.assertTrue(deferred.is_file())
            retain_fixture_files_outside_product_roots()
            purged = run_postremove("purge")
            self.assertEqual(purged.returncode, 0, purged)
            for product_root in (opt_root, etc_root, log_root, state_root):
                self.assertFalse(product_root.exists(), product_root)

            populate()
            removed = run_postremove("legacy-remove")
            self.assertEqual(removed.returncode, 0, removed)
            consumed = subprocess.run(
                (
                    "/bin/sh",
                    "-c",
                    install_consumer + "\nsyswarden_consume_deferred_purge_marker\n",
                    "deb-reinstall-consumer",
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(consumed.returncode, 0, consumed)
            self.assertFalse(deferred.exists())
            self.assertEqual((state_root / "operator.json").read_bytes(), b"state\n")
            self.assertEqual((etc_root / "operator.conf").read_bytes(), b"etc\n")

            active.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
            active.chmod(0o600)
            refused_active = subprocess.run(
                (
                    "/bin/sh",
                    "-c",
                    install_consumer + "\nsyswarden_consume_deferred_purge_marker\n",
                    "deb-reinstall-active-consumer",
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(refused_active.returncode, 0, refused_active)
            self.assertIn("active package-removal barrier", refused_active.stderr)
            self.assertEqual(
                active.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            active.unlink()

            deferred.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
            deferred.chmod(0o600)
            active.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
            active.chmod(0o600)
            mounted_reconciliation_child = state_root / "operator-volume"
            mounted_reconciliation_child.mkdir(mode=0o750)
            (mounted_reconciliation_child / "operator.bin").write_bytes(b"mounted\n")
            mountinfo.write_text(
                f"37 36 0:33 / {mounted_reconciliation_child} rw,relatime - ext4 /dev/loop0 rw\n",
                encoding="ascii",
            )
            refused_mounted_reconciliation = run_postremove("legacy-remove")
            self.assertNotEqual(
                refused_mounted_reconciliation.returncode,
                0,
                refused_mounted_reconciliation,
            )
            self.assertEqual(
                active.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            self.assertEqual(
                deferred.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            self.assertEqual(
                (mounted_reconciliation_child / "operator.bin").read_bytes(),
                b"mounted\n",
            )
            mountinfo.write_text(
                "36 25 0:32 / / rw,relatime - ext4 /dev/root rw\n",
                encoding="ascii",
            )
            (mounted_reconciliation_child / "operator.bin").unlink()
            mounted_reconciliation_child.rmdir()
            removed_after_stale_reappearance = run_postremove("legacy-remove")
            self.assertEqual(
                removed_after_stale_reappearance.returncode,
                0,
                removed_after_stale_reappearance,
            )
            self.assertFalse(active.exists())
            self.assertEqual(
                deferred.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            retain_fixture_files_outside_product_roots()
            final_purge = run_postremove("purge")
            self.assertEqual(final_purge.returncode, 0, final_purge)

            populate()
            retain_fixture_files_outside_product_roots()
            crashed_purge = run_postremove(
                "purge", crash_after_finalizing_move=True
            )
            self.assertEqual(crashed_purge.returncode, 98, crashed_purge)
            self.assertTrue(state_root.is_dir())
            self.assertEqual(tuple(state_root.iterdir()), ())
            self.assertEqual(
                finalizing.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            reinstalled = subprocess.run(
                (
                    "/bin/sh",
                    "-c",
                    install_consumer + "\nsyswarden_consume_deferred_purge_marker\n",
                    "deb-reinstall-finalizing-consumer",
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(reinstalled.returncode, 0, reinstalled)
            self.assertFalse(finalizing.exists())
            populate()
            removed_after_reinstall = run_postremove("legacy-remove")
            self.assertEqual(
                removed_after_reinstall.returncode, 0, removed_after_reinstall
            )
            retain_fixture_files_outside_product_roots()
            purged_after_reinstall = run_postremove("purge")
            self.assertEqual(
                purged_after_reinstall.returncode, 0, purged_after_reinstall
            )

            populate()
            retain_fixture_files_outside_product_roots()
            crashed_before_failed_reinstall = run_postremove(
                "purge", crash_after_finalizing_move=True
            )
            self.assertEqual(
                crashed_before_failed_reinstall.returncode,
                98,
                crashed_before_failed_reinstall,
            )
            self.assertTrue(finalizing.is_file())
            populate()
            partial_reinstall_mount = state_root / "partial-reinstall-volume"
            partial_reinstall_mount.mkdir(mode=0o750)
            (partial_reinstall_mount / "operator.bin").write_bytes(b"mounted\n")
            mountinfo.write_text(
                f"37 36 0:33 / {partial_reinstall_mount} rw,relatime - ext4 /dev/loop0 rw\n",
                encoding="ascii",
            )
            refused_partial_reinstall_purge = run_postremove("purge")
            self.assertNotEqual(
                refused_partial_reinstall_purge.returncode,
                0,
                refused_partial_reinstall_purge,
            )
            self.assertEqual(
                active.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            self.assertEqual(
                finalizing.read_bytes(),
                b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n",
            )
            self.assertEqual(
                (partial_reinstall_mount / "operator.bin").read_bytes(),
                b"mounted\n",
            )
            mountinfo.write_text(
                "36 25 0:32 / / rw,relatime - ext4 /dev/root rw\n",
                encoding="ascii",
            )
            (partial_reinstall_mount / "operator.bin").unlink()
            partial_reinstall_mount.rmdir()
            retain_fixture_files_outside_product_roots()
            resumed_partial_reinstall_purge = run_postremove("purge")
            self.assertEqual(
                resumed_partial_reinstall_purge.returncode,
                0,
                resumed_partial_reinstall_purge,
            )
            self.assertFalse(finalizing.exists())
            for product_root in (opt_root, etc_root, log_root, state_root):
                self.assertFalse(product_root.exists(), product_root)

    def test_removal_marker_rejects_same_size_nul_substitution(self) -> None:
        owner = f"{os.getuid()}:{os.getgid()}"
        postremove = self.script("postrm.sh")
        tail = postremove[postremove.index("syswarden_attest_state_root() {") :]
        start = tail.index("syswarden_attest_state_root() {")
        end = tail.index("\nsyswarden_assert_product_binaries_absent() {", start)
        attestation = tail[start:end]
        with tempfile.TemporaryDirectory(prefix="sw-marker-nul-", dir="/tmp") as temporary:
            state_root = Path(temporary) / "var/lib/syswarden"
            state_root.mkdir(parents=True, mode=0o750)
            state_root.chmod(0o750)
            marker = state_root / "removal-in-progress-v1"
            attestation = attestation.replace("/var/lib/syswarden", str(state_root))
            attestation = attestation.replace(
                "0:0:700|0:0:750|0:0:755",
                f"{owner}:700|{owner}:750|{owner}:755",
            ).replace("'0:0:600:1'", f"'{owner}:600:1'")

            marker.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\x00")
            self.assertEqual(marker.stat().st_size, 39)
            marker.chmod(0o600)
            refused = subprocess.run(
                ("/bin/sh", "-c", attestation + "\nsyswarden_attest_removal_tombstone\n"),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(refused.returncode, 0, refused)

            marker.write_bytes(b"SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
            marker.chmod(0o600)
            accepted = subprocess.run(
                ("/bin/sh", "-c", attestation + "\nsyswarden_attest_removal_tombstone\n"),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(accepted.returncode, 0, accepted)

    def test_rpm_artifact_gate_requires_exact_scriptlet_bodies(self) -> None:
        validation_step = workflow_step_script(
            self.workflow, "Validate Package Metadata"
        )
        function_start = validation_step.index("validate_rpm_scriptlet() {")
        function_end = validation_step.index("\nvalidate_apk() {", function_start)
        validate_rpm = validation_step[function_start:function_end].replace(
            "${{ github.repository }}", "duggytuxy/syswarden"
        )
        for required in (
            'actual="$(rpm --query --package --queryformat "%{${tag}}"',
            'expected="$(cat "${expected_path}")"',
            '"%{${tag}PROG}"',
            '== "/bin/sh"',
            'validate_rpm_scriptlet "${path}" PREIN "${SELECTED_PACKAGE_SCRIPTS}/preinst.sh"',
            'validate_rpm_scriptlet "${path}" POSTIN "${SELECTED_PACKAGE_SCRIPTS}/postinst.sh"',
            'validate_rpm_scriptlet "${path}" PREUN "${SELECTED_PACKAGE_SCRIPTS}/prerm.sh"',
            'validate_rpm_scriptlet "${path}" POSTUN "${SELECTED_PACKAGE_SCRIPTS}/postrm.sh"',
        ):
            self.assertIn(required, validate_rpm)
        forbidden_tokens = (
            "syswarden_cron_candidate",
            "syswarden_cron_minute",
            "syswarden_managed_cron_line",
            "syswarden_filter_crontab",
            "syswarden_read_crontab",
            "syswarden_cleanup_crontab",
            "crontab -l",
            "crontab -r",
            "crontab - <",
        )
        for forbidden in forbidden_tokens:
            self.assertIn(forbidden, validate_rpm)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            package_scripts = root / "package-scripts"
            package_scripts.mkdir()
            artifact_scripts = root / "artifact-scripts"
            artifact_scripts.mkdir()
            scriptlets = root / "scriptlets"
            fake_rpm = fake_bin / "rpm"
            fake_rpm.write_text(
                "#!/bin/sh\n"
                "if [ \"$3\" = --scripts ]; then\n"
                "  cat \"${RPM_SCRIPTLETS_FILE}\"\n"
                "  exit 0\n"
                "fi\n"
                "[ \"$3\" = --queryformat ] || exit 90\n"
                "case \"$4\" in\n"
                "  '%{VERSION}') printf 4.02.14; exit \"${RPM_VERSION_EXIT}\" ;;\n"
                "  '%{ARCH}') printf x86_64; exit \"${RPM_ARCH_EXIT}\" ;;\n"
                "  '%{BUILDTIME}') printf '%s' \"${SOURCE_DATE_EPOCH}\"; exit \"${RPM_BUILDTIME_EXIT}\" ;;\n"
                "  '%{BUILDHOST}') printf syswarden-build.invalid; exit \"${RPM_BUILDHOST_EXIT}\" ;;\n"
                "  '%{CHANGELOGTIME}') printf '%s' \"${RPM_CHANGELOG_EPOCH}\"; exit \"${RPM_CHANGELOGTIME_EXIT}\" ;;\n"
                "  '%{LICENSE}') printf '%s' \"${RPM_LICENSE}\"; exit \"${RPM_LICENSE_EXIT}\" ;;\n"
                "  '%{URL}') printf '%s' \"${RPM_URL}\"; exit \"${RPM_URL_EXIT}\" ;;\n"
                "  '%{PREIN}') cat \"${RPM_PREIN_FILE}\" ;;\n"
                "  '%{POSTIN}') cat \"${RPM_POSTIN_FILE}\" ;;\n"
                "  '%{PREUN}') cat \"${RPM_PREUN_FILE}\" ;;\n"
                "  '%{POSTUN}') cat \"${RPM_POSTUN_FILE}\" ;;\n"
                "  '%{PREINPROG}') printf '%s' \"${RPM_PREIN_PROG}\"; exit \"${RPM_PREIN_PROG_EXIT}\" ;;\n"
                "  '%{POSTINPROG}') printf '%s' \"${RPM_POSTIN_PROG}\"; exit \"${RPM_POSTIN_PROG_EXIT}\" ;;\n"
                "  '%{PREUNPROG}') printf '%s' \"${RPM_PREUN_PROG}\"; exit \"${RPM_PREUN_PROG_EXIT}\" ;;\n"
                "  '%{POSTUNPROG}') printf '%s' \"${RPM_POSTUN_PROG}\"; exit \"${RPM_POSTUN_PROG_EXIT}\" ;;\n"
                "  *) exit 91 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_rpm.chmod(0o700)
            environment = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "RPM_SCRIPTLETS_FILE": str(scriptlets),
                "SOURCE_DATE_EPOCH": "946684800",
                "RPM_CHANGELOG_EPOCH": "946728000",
                "RPM_VERSION_EXIT": "0",
                "RPM_ARCH_EXIT": "0",
                "RPM_BUILDTIME_EXIT": "0",
                "RPM_BUILDHOST_EXIT": "0",
                "RPM_CHANGELOGTIME_EXIT": "0",
                "RPM_LICENSE": "GPL-3.0-or-later",
                "RPM_LICENSE_EXIT": "0",
                "RPM_URL": "https://github.com/duggytuxy/syswarden",
                "RPM_URL_EXIT": "0",
            }
            tag_to_name = {
                "PREIN": "preinst.sh",
                "POSTIN": "postinst.sh",
                "PREUN": "prerm.sh",
                "POSTUN": "postrm.sh",
            }
            canonical_bodies = {
                "PREIN": (
                    "#!/bin/sh\n"
                    "set -eu\n"
                    'record="123:456"\n'
                    'pid="${record%%:*}"\n'
                    "printf '%s\\n' \"${pid}\""
                ),
                "POSTIN": "#!/bin/sh\nset -eu\nprintf '%s\\n' postinst",
                "PREUN": "#!/bin/sh\nset -eu\nprintf '%s\\n' prerm",
                "POSTUN": "#!/bin/sh\nset -eu\nprintf '%s\\n' postrm",
            }

            def validate(
                artifact_bodies: dict[str, str],
                *,
                source_bodies: dict[str, str] | None = None,
                programs: dict[str, str] | None = None,
                program_statuses: dict[str, str] | None = None,
                metadata_statuses: dict[str, str] | None = None,
                license_value: str = "GPL-3.0-or-later",
                url_value: str = "https://github.com/duggytuxy/syswarden",
                scriptlet_payload: str | None = None,
            ) -> subprocess.CompletedProcess[bytes]:
                sources = source_bodies or canonical_bodies
                interpreters = programs or {tag: "/bin/sh" for tag in tag_to_name}
                interpreter_statuses = program_statuses or {
                    tag: "0" for tag in tag_to_name
                }
                case_environment = dict(environment)
                case_environment["RPM_LICENSE"] = license_value
                case_environment["RPM_URL"] = url_value
                for field, status in (metadata_statuses or {}).items():
                    case_environment[f"RPM_{field}_EXIT"] = status
                for tag, name in tag_to_name.items():
                    (package_scripts / name).write_text(sources[tag], encoding="utf-8")
                    artifact_path = artifact_scripts / name
                    if tag in artifact_bodies:
                        artifact_path.write_text(artifact_bodies[tag], encoding="utf-8")
                    else:
                        artifact_path.unlink(missing_ok=True)
                    case_environment[f"RPM_{tag}_FILE"] = str(artifact_path)
                    case_environment[f"RPM_{tag}_PROG"] = interpreters[tag]
                    case_environment[f"RPM_{tag}_PROG_EXIT"] = interpreter_statuses[
                        tag
                    ]
                if scriptlet_payload is None:
                    scriptlet_payload = "\n".join(artifact_bodies.values())
                scriptlets.write_text(scriptlet_payload, encoding="utf-8")
                return subprocess.run(
                    [
                        "/bin/bash",
                        "-c",
                        "set -euo pipefail\nVERSION=4.02.14\nSELECTED_PACKAGE_SCRIPTS=\"$2\"\n"
                        + validate_rpm
                        + '\nvalidate_rpm "$1" x86_64',
                        "rpm-artifact-contract",
                        str(root / "candidate.rpm"),
                        str(package_scripts),
                    ],
                    check=False,
                    capture_output=True,
                    env=case_environment,
                )

            accepted = validate(dict(canonical_bodies))
            self.assertEqual(accepted.returncode, 0, accepted.stderr)

            trailing_newlines = {
                tag: f"{body}\n\n" for tag, body in canonical_bodies.items()
            }
            accepted = validate(
                trailing_newlines,
                source_bodies=trailing_newlines,
            )
            self.assertEqual(accepted.returncode, 0, accepted.stderr)

            for tag in tag_to_name:
                with self.subTest(mutation="one-byte-drift", tag=tag):
                    mutated = dict(canonical_bodies)
                    mutated[tag] += "x"
                    rejected = validate(mutated)
                    self.assertNotEqual(rejected.returncode, 0, rejected)
                with self.subTest(mutation="missing-body", tag=tag):
                    missing = dict(canonical_bodies)
                    del missing[tag]
                    rejected = validate(missing)
                    self.assertNotEqual(rejected.returncode, 0, rejected)
                with self.subTest(mutation="empty-body", tag=tag):
                    empty = dict(canonical_bodies)
                    empty[tag] = ""
                    rejected = validate(empty)
                    self.assertNotEqual(rejected.returncode, 0, rejected)

            transformed = dict(canonical_bodies)
            transformed["PREIN"] = transformed["PREIN"].replace("%%:*", "%:*")
            rejected = validate(transformed)
            self.assertNotEqual(rejected.returncode, 0, rejected)

            for tag in tag_to_name:
                with self.subTest(mutation="wrong-interpreter", tag=tag):
                    wrong_programs = {name: "/bin/sh" for name in tag_to_name}
                    wrong_programs[tag] = "/bin/bash"
                    rejected = validate(
                        dict(canonical_bodies), programs=wrong_programs
                    )
                    self.assertNotEqual(rejected.returncode, 0, rejected)
                with self.subTest(mutation="interpreter-query-failure", tag=tag):
                    failing_statuses = {name: "0" for name in tag_to_name}
                    failing_statuses[tag] = "92"
                    rejected = validate(
                        dict(canonical_bodies),
                        program_statuses=failing_statuses,
                    )
                    self.assertNotEqual(rejected.returncode, 0, rejected)

            for field in (
                "VERSION",
                "ARCH",
                "BUILDTIME",
                "BUILDHOST",
                "CHANGELOGTIME",
                "LICENSE",
                "URL",
            ):
                with self.subTest(mutation="metadata-query-failure", field=field):
                    rejected = validate(
                        dict(canonical_bodies),
                        metadata_statuses={field: "92"},
                    )
                    self.assertNotEqual(rejected.returncode, 0, rejected)

            wrong_license = validate(
                dict(canonical_bodies), license_value="unknown"
            )
            self.assertNotEqual(wrong_license.returncode, 0, wrong_license)

            wrong_url = validate(
                dict(canonical_bodies), url_value="http://example.com/no-uri-given"
            )
            self.assertNotEqual(wrong_url.returncode, 0, wrong_url)

            for forbidden in forbidden_tokens:
                with self.subTest(forbidden=forbidden):
                    bodies = dict(canonical_bodies)
                    bodies["POSTIN"] += f"\n{forbidden}"
                    rejected = validate(
                        bodies,
                        source_bodies=bodies,
                        scriptlet_payload="\n".join(bodies.values()),
                    )
                    self.assertNotEqual(rejected.returncode, 0, rejected)

    def test_package_removal_executes_barrier_without_touching_operator_cron(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            calls = root / "cli-calls"
            fake_cli = fake_bin / "syswarden-cli"
            fake_cli.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSWARDEN_TEST_CLI_CALLS\"\n",
                encoding="ascii",
            )
            fake_cli.chmod(0o700)
            cron_called = root / "crontab-called"
            fake_crontab = fake_bin / "crontab"
            fake_crontab.write_text(
                "#!/bin/sh\n: > \"$SYSWARDEN_TEST_CRONTAB_CALLED\"\nexit 99\n",
                encoding="ascii",
            )
            fake_crontab.chmod(0o700)
            operator_cron = root / "operator-cron"
            operator_bytes = b"19 4 * * * /usr/local/bin/operator --exact  value\n"
            operator_cron.write_bytes(operator_bytes)
            for name, source in (
                ("workflow", self.script("prerm.sh")),
                ("local", self.local_build_script("prerm.sh")),
            ):
                with self.subTest(script=name):
                    calls.unlink(missing_ok=True)
                    cron_called.unlink(missing_ok=True)
                    tail = source[source.rindex("export SYSWARDEN_PKG_INSTALL=1") :]
                    tail = tail.replace(
                        "/opt/syswarden/bin/syswarden-cli",
                        str(fake_cli),
                    )
                    environment = {
                        **os.environ,
                        "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                        "SYSWARDEN_TEST_CLI_CALLS": str(calls),
                        "SYSWARDEN_TEST_CRONTAB_CALLED": str(cron_called),
                    }
                    result = subprocess.run(
                        [
                            "/bin/sh",
                            "-c",
                            (REPOSITORY / "scripts/ci/package_native_update_hook.sh").read_text() + "\nsyswarden_retire_legacy_webtui() { :; }\nsyswarden_preflight_native_removal_admission() { :; }\n" + tail,
                            "package-removal-cron-preservation",
                            "remove",
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        env=environment,
                    )
                    self.assertEqual(result.returncode, 0, result)
                    self.assertEqual(calls.read_text(encoding="ascii"), "prepare-package-removal\n")
                    self.assertFalse(cron_called.exists())
                    self.assertEqual(operator_cron.read_bytes(), operator_bytes)

    def test_active_package_builders_use_the_hidden_removal_barrier(self) -> None:
        for name, preremove in (
            ("workflow", self.script("prerm.sh")),
            ("local", self.local_build_script("prerm.sh")),
        ):
            with self.subTest(script=name):
                self.assertIn(
                    "/opt/syswarden/bin/syswarden-cli prepare-package-removal || exit 1",
                    preremove,
                )
                self.assertNotIn("syswarden_cleanup_crontab", preremove)
                self.assertNotIn("syswarden_read_crontab", preremove)
                self.assertNotIn("LC_ALL=C crontab", preremove)
                self.assertNotIn("grep -v 'syswarden-cli'", preremove)
                self.assertNotIn(
                    "grep -F -v '/opt/syswarden/bin/syswarden-cli'",
                    preremove,
                )

    def test_package_postremove_finalizes_the_exact_tombstone_last(self) -> None:
        for name, postremove in (
            ("workflow", self.script("postrm.sh")),
            ("local", self.local_build_script("postrm.sh")),
        ):
            with self.subTest(script=name):
                tail = postremove[postremove.index("syswarden_attest_state_root() {") :]
                self.assertIn(
                    "syswarden_finalize_removal_state_root || exit 1",
                    tail,
                )
                self.assertIn(
                    "SYSWARDEN_REMOVAL_V1\\nstate=in-progress\\n",
                    tail,
                )
                self.assertIn(
                    "Preserving root crontab and every modified or ambiguous legacy host artifact for manual recovery.",
                    tail,
                )
                self.assertNotIn("Removal completed", tail)
                self.assertNotIn("SUCCESS", tail)
                self.assertNotIn("syswarden_cleanup_crontab", tail)
                self.assertNotIn("syswarden_read_crontab", tail)
                self.assertNotIn("LC_ALL=C crontab", tail)
                executable_check = tail.index(
                    "for syswarden_binary in \\\n        /opt/syswarden/bin/syswarden-cli"
                )
                finalization_function = tail.index(
                    "syswarden_finalize_removal_state_root() {"
                )
                finalization_call = tail.index(
                    "syswarden_finalize_removal_state_root || exit 1"
                )
                self.assertLess(executable_check, finalization_function)
                self.assertLess(finalization_function, finalization_call)
                self.assertEqual(
                    tail.count(
                        "syswarden_finalize_removal_state_root || exit 1"
                    ),
                    1,
                )
                rename = tail.index(
                    'mv -- "${syswarden_active_barrier}" '
                    '"${syswarden_finalizing_barrier}"',
                    finalization_function,
                )
                rmdir = tail.index("rmdir -- /var/lib/syswarden", rename)
                unlink = tail.index(
                    'rm -f -- "${syswarden_finalizing_barrier}"', rmdir
                )
                recovery = tail.index("syswarden_resume_unmarked_terminal_state", rmdir)
                self.assertLess(rename, rmdir)
                self.assertLess(rmdir, unlink)
                self.assertLess(unlink, recovery)

    def test_linux_postinstall_does_not_treat_systemctl_presence_as_active_systemd(self) -> None:
        postinstall = self.script("postinst.sh")
        self.assertNotIn("systemd_running()", postinstall)
        self.assertIn("syswarden_classify_service_manager", postinstall)
        self.assertIn("AMBIGUOUS", postinstall)
        self.assertIn("OFFLINE", postinstall)
        self.assertNotIn("/opt/syswarden/bin/syswarden-cli reload", postinstall)
        active_branch = postinstall.index("ACTIVE)")
        offline_branch = postinstall.index("OFFLINE)", active_branch)
        install = postinstall.index("/opt/syswarden/bin/syswarden-cli install", active_branch)
        revalidate = postinstall.index(
            '[ "$(syswarden_classify_service_manager / "${manager}")" = ACTIVE ]',
            install,
        )
        self.assertLess(active_branch, install)
        self.assertLess(install, revalidate)
        self.assertLess(revalidate, offline_branch)

    def test_linux_packages_declare_every_runtime_dependency(self) -> None:
        required = {
            "deb": {"wireguard-tools", "jq", "qrencode", "unattended-upgrades", "apt-listchanges", "procps"},
            "rpm": {"wireguard-tools", "jq", "checkpolicy", "policycoreutils-python-utils", "dnf-automatic", "procps-ng"},
            "apk": {"wireguard-tools", "libqrencode-tools", "jq", "openrc", "cronie", "cronie-openrc", "procps-ng", "shadow"},
        }
        local = self.local_compatibility_dependencies()
        for family, dependencies in required.items():
            for dependency in dependencies:
                self.assertEqual(local[family].count(dependency), 1, (family, dependency))
        for version in ("4.10.4", "5.00.0"):
            for record in generated_workflow_packages(version):
                with self.subTest(version=version, name=record["name"], family=record["family"]):
                    family = record["family"]
                    expected = local[family] if record["name"] == "syswarden" else variant_contracts.BASE_DEPENDENCIES[family]
                    self.assertCountEqual(record["dependencies"], expected)
                    self.assertEqual(len(record["dependencies"]), len(set(record["dependencies"])))
                    if record["name"] == "syswarden":
                        for dependency in required[family]:
                            self.assertEqual(record["dependencies"].count(dependency), 1)

    def test_manual_dependency_resolution_excludes_optional_packages(self) -> None:
        source = DEPENDENCIES_SOURCE.read_text(encoding="utf-8")
        plan = source.split("func baseDependencyArguments(", 1)[1].split("\nfunc ", 1)[0]
        for dependency in (
            "wireguard-tools", "qrencode", "libqrencode-tools", "rsyslog", "rsyslog-uxsock",
            "wazuh-agent", "checkpolicy", "policycoreutils-python-utils", "epel-release",
            "unattended-upgrades", "dnf-automatic",
        ):
            self.assertNotIn(f'"{dependency}"', plan)
        for dependency in ("nftables", "cronie", "cronie-openrc", "openrc", "shadow"):
            self.assertIn(f'"{dependency}"', plan)
        self.assertIn("operator-approved repositories", source)

    def assert_packaged_install_recovery_order(self, source: str) -> None:
        self.assertIn("var installDependenciesForInstall = system.InstallDependencies", source)
        for retired in ("configureSSHForInstall", "system.ConfigureSSH", "ApplyCIS", "ApplyOS"):
            self.assertNotIn(retired, source)
        # Inspect the actual command body so a retained helper declaration cannot
        # satisfy a missing call or change the apparent installation order.
        opener = "RunE: func(cmd *cobra.Command, args []string) (result error) {"
        self.assertEqual(source.count(opener), 1)
        pipeline = source.split(opener, 1)[1].split("\n\t},\n}", 1)[0]
        self.assertIn("defer func() { result = closeConfigurationActivation(cmd, result) }()", pipeline)
        self.assertEqual(pipeline.count("beginConfigurationActivationApplication(cmd)"), 1)
        stages = (
            "prepareDependenciesForInstall(cmd)",
            "recoverPendingWireGuardForInstall()",
            "preflightWireGuardForInstall()",
            "preflightModuleDependencies()",
            'os.Getenv("SYSWARDEN_PKG_INSTALL") == "1"',
            "preparePackagedLegacyDynamicBanUpgradeWithRestart(restart)",
            "prepareNetworkIntelligenceForInstall()",
        )
        for stage in stages:
            self.assertIn(stage, pipeline)
        dependency_check = pipeline.rindex(stages[0])
        self.assertLess(pipeline.index("beginConfigurationActivationApplication(cmd)"), dependency_check)
        wireguard_recovery, wireguard_preflight, module_preflight, package_guard, quarantine, feeds = (
            pipeline.index(stage) for stage in stages[1:]
        )
        self.assertLess(dependency_check, wireguard_recovery)
        self.assertLess(wireguard_recovery, wireguard_preflight)
        self.assertLess(wireguard_preflight, module_preflight)
        self.assertLess(module_preflight, package_guard)
        self.assertLess(package_guard, quarantine)
        self.assertLess(quarantine, feeds)
        guarded_recovery = pipeline[package_guard:quarantine]
        revalidation = "if err := plan.Revalidate(); err != nil {"
        conditional_restart = "if plan != nil {\n\t\t\t\trestart = plan.RestartExistingCore\n\t\t\t}"
        self.assertIn(revalidation, guarded_recovery)
        self.assertIn(conditional_restart, guarded_recovery)
        self.assertLess(guarded_recovery.index(revalidation), guarded_recovery.index(conditional_restart))
        self.assertNotIn("preparePackagedLegacyDynamicBanUpgrade()", pipeline)

    def test_packaged_legacy_dynamic_quarantine_precedes_network_without_implicit_hardening(self) -> None:
        self.assert_packaged_install_recovery_order(INSTALL_COMMAND_SOURCE.read_text(encoding="utf-8"))

    def test_packaged_legacy_dynamic_recovery_contract_rejects_missing_reordered_or_unguarded_calls(self) -> None:
        source = INSTALL_COMMAND_SOURCE.read_text(encoding="utf-8")
        recovery = "preparePackagedLegacyDynamicBanUpgradeWithRestart(restart)"
        feeds = "prepareNetworkIntelligenceForInstall()"
        marker = "CONTRACT_REORDER_PLACEHOLDER"
        self.assertNotIn(marker, source)
        mutations = {
            "missing-failure-boundary": source.replace("defer func() { result = closeConfigurationActivation(cmd, result) }()", "", 1),
            "missing-application-boundary": source.replace("beginConfigurationActivationApplication(cmd)", "removedApplicationBoundary(cmd)", 1),
            "missing-dependency-dispatch": source.replace("prepareDependenciesForInstall(cmd)", "removedDependencyDispatch(cmd)", 1),
            "dependencies-before-approval": source.replace("beginConfigurationActivationApplication(cmd)", marker, 1).replace("prepareDependenciesForInstall(cmd)", "beginConfigurationActivationApplication(cmd)", 1).replace(marker, "prepareDependenciesForInstall(cmd)", 1),
            "missing-call-with-helper-retained": source.replace(recovery, "removedRecoveryCall()", 1),
            "feeds-before-recovery": source.replace(recovery, marker, 1).replace(feeds, recovery, 1).replace(marker, feeds, 1),
            "unconditional-helper": source.replace(recovery, "preparePackagedLegacyDynamicBanUpgrade()", 1),
            "unconditional-restart-callback": source.replace("restart = plan.RestartExistingCore", "restart = restartCoreServiceForInstall", 1),
            "missing-pair-revalidation": source.replace(
                'if os.Getenv("SYSWARDEN_PKG_INSTALL") == "1" {\n\t\t\tif err := plan.Revalidate(); err != nil {',
                'if os.Getenv("SYSWARDEN_PKG_INSTALL") == "1" {\n\t\t\tif err := skippedRevalidation(); err != nil {',
                1,
            ),
        }
        for name, mutated in mutations.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(mutated, source)
                with self.assertRaises(AssertionError):
                    self.assert_packaged_install_recovery_order(mutated)

    def local_compatibility_dependencies(self) -> dict[str, list[str]]:
        metadata = subprocess.run(
            [
                "/bin/bash", "-eu", "-c",
                'source "$1"\n'
                'syswarden_select_local_package_variant compatibility\n'
                'printf "deb=%s\\n" "${DEB_PACKAGE_DEPENDENCIES[@]}"\n'
                'printf "rpm=%s\\n" "${RPM_PACKAGE_DEPENDENCIES[@]}"\n'
                'printf "apk=%s\\n" "${APK_PACKAGE_DEPENDENCIES[@]}"\n',
                "package-metadata-test",
                str(REPOSITORY / "scripts/ci/package_variant_metadata.sh"),
            ],
            check=True, capture_output=True, text=True, timeout=5,
        )
        dependencies: dict[str, list[str]] = {family: [] for family in ("deb", "rpm", "apk")}
        for line in metadata.stdout.splitlines():
            family, dependency = line.split("=", 1)
            dependencies[family].append(dependency)
        return dependencies

    def test_runtime_dependency_sets_match_all_package_generators_and_lab(self) -> None:
        local_sets = {family: set(values) for family, values in self.local_compatibility_dependencies().items()}
        dependency_contract = package_lifecycle_lab.LIFECYCLE_SCRIPT.split(
            "expected_runtime_dependencies() {", 1
        )[1].split("\n}\n\npackage_runtime_dependencies() {", 1)[0]
        lab_sets: dict[str, set[str]] = {}
        for family in ("deb", "rpm", "apk"):
            case = dependency_contract.split(f"        {family})", 1)[1].split("            ;;", 1)[0]
            values = re.search(r"printf '%s\\n' ([^\n]+)", case)
            self.assertIsNotNone(values, family)
            lab_sets[family] = set(values.group(1).split())

        self.assertEqual(lab_sets, local_sets)
        for version in ("4.10.4", "5.00.0"):
            records = generated_workflow_packages(version)
            for record in records:
                expected = local_sets if record["name"] == "syswarden" else variant_contracts.BASE_DEPENDENCIES
                self.assertCountEqual(record["dependencies"], expected[record["family"]])

    def test_apk_upgrade_hook_keeps_pre_contract_and_distinct_post_phase(self) -> None:
        workflow_preinstall = 'preinstall: "${SELECTED_PACKAGE_SCRIPTS}/preinst.sh"'
        workflow_preupgrade = 'preupgrade: "${SELECTED_PACKAGE_SCRIPTS}/preupgrade.sh"'
        workflow_postinstall = 'postinstall: "${SELECTED_PACKAGE_SCRIPTS}/postinst.sh"'
        workflow_postupgrade = 'postupgrade: "${SELECTED_PACKAGE_SCRIPTS}/postupgrade.sh"'
        workflow_apk_hook = (
            "          apk:\n"
            "            scripts:\n"
            '              preupgrade: "${SELECTED_PACKAGE_SCRIPTS}/preupgrade.sh"\n'
            '              postupgrade: "${SELECTED_PACKAGE_SCRIPTS}/postupgrade.sh"\n'
        )
        self.assertEqual(self.workflow.count(workflow_preinstall), 1)
        self.assertEqual(self.workflow.count(workflow_preupgrade), 1)
        self.assertEqual(self.workflow.count(workflow_postinstall), 1)
        self.assertEqual(self.workflow.count(workflow_postupgrade), 1)
        self.assertEqual(self.workflow.count(workflow_apk_hook), 1)
        for version in ("4.10.4", "5.00.0"):
            for record in generated_workflow_packages(version):
                if record["family"] != "apk":
                    continue
                for dependency in ("openrc", "cronie", "cronie-openrc"):
                    self.assertEqual(record["dependencies"].count(dependency), 1)
                scripts = record["environment"]["PACKAGE_SCRIPTS"]
                if version.startswith("5."):
                    scripts += "/" + record["name"]
                for selector, hook in (("preinstall", "preinst"), ("preupgrade", "preupgrade"), ("postinstall", "postinst"), ("postupgrade", "postupgrade")):
                    self.assertEqual(record["config"].count(f'{selector}: "{scripts}/{hook}.sh"\n'), 1)
        self.assertIn(".pre-install$/", self.workflow)
        self.assertIn(".pre-upgrade$/", self.workflow)
        self.assertIn(".post-install$/", self.workflow)
        self.assertIn(".post-upgrade$/", self.workflow)
        self.assertIn("^depend = openrc$", self.workflow)
        self.assertIn("^depend = cronie$", self.workflow)
        self.assertIn("^depend = cronie-openrc$", self.workflow)
        self.assertIn('"${preinstall_members[0]}"', self.workflow)
        self.assertIn('"${preupgrade_members[0]}"', self.workflow)
        self.assertIn('"${postinstall_members[0]}"', self.workflow)
        self.assertIn('"${postupgrade_members[0]}"', self.workflow)

        local = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(local.count('preinstall: "./preinst.sh"'), 1)
        self.assertEqual(local.count('preupgrade: "./preupgrade.sh"'), 1)
        self.assertEqual(local.count('postinstall: "./postinst.sh"'), 1)
        self.assertEqual(local.count('postupgrade: "./postupgrade.sh"'), 1)
        self.assertEqual(
            local.count(
                'apk:\n  scripts:\n    preupgrade: "./preupgrade.sh"\n'
                '    postupgrade: "./postupgrade.sh"\n'
            ),
            1,
        )
        self.assertEqual(local.count("depends:\n${APK_PACKAGE_DEPENDENCIES_YAML}\n"), 1)

    def test_apk_archive_hook_validation_rejects_missing_drift_and_arch_mismatch(
        self,
    ) -> None:
        validation_step = workflow_step_script(
            self.workflow, "Validate Package Metadata"
        )
        validate_start = validation_step.index("validate_apk() {")
        invocation_start = validation_step.index('\nfor variant in "${WORKFLOW_PACKAGE_VARIANTS[@]}"; do', validate_start)
        validate_function = validation_step[validate_start:invocation_start].replace(
            "${{ github.repository }}", "duggytuxy/syswarden"
        )

        hooks = {
            ".pre-install": b"#!/bin/sh\nprintf pre\n",
            ".pre-upgrade": b"#!/bin/sh\nprintf pre\n",
            ".post-install": b"#!/bin/sh\nprintf post\n",
            ".post-upgrade": b"#!/bin/sh\nprintf upgrade\n",
        }

        def write_apk(
            path: Path,
            architecture: str,
            archive_hooks: dict[str, bytes],
            licenses: tuple[str, ...] = ("GPL-3.0-or-later",),
            homepages: tuple[str, ...] = (
                "https://github.com/duggytuxy/syswarden",
            ),
        ) -> None:
            members = {
                ".PKGINFO": (
                    "pkgname = syswarden\n"
                    "pkgver = 4.02.14\n"
                    f"arch = {architecture}\n"
                    + "".join(f"license = {license_name}\n" for license_name in licenses)
                    + "".join(f"url = {homepage}\n" for homepage in homepages)
                    + "depend = openrc\n"
                    "depend = cronie\n"
                    "depend = cronie-openrc\n"
                ).encode("utf-8"),
                **archive_hooks,
            }
            with tarfile.open(path, "w:gz") as archive:
                for name, content in members.items():
                    metadata = tarfile.TarInfo(name)
                    metadata.mode = 0o755 if name != ".PKGINFO" else 0o600
                    metadata.size = len(content)
                    archive.addfile(metadata, io.BytesIO(content))

        def validate(path: Path, architecture: str) -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(
                [
                    "/bin/bash",
                    "-c",
                    'set -euo pipefail\nVERSION=4.02.14\nSELECTED_PACKAGE_SCRIPTS="$3"\n'
                    + validate_function
                    + '\nvalidate_apk "$1" "$2"',
                    "apk-archive-contract",
                    str(path),
                    architecture,
                    str(path.parent / "expected-hooks"),
                ],
                check=False,
                capture_output=True,
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expected_hooks = root / "expected-hooks"
            expected_hooks.mkdir()
            (expected_hooks / "preinst.sh").write_bytes(hooks[".pre-install"])
            (expected_hooks / "preupgrade.sh").write_bytes(hooks[".pre-upgrade"])
            (expected_hooks / "postinst.sh").write_bytes(hooks[".post-install"])
            (expected_hooks / "postupgrade.sh").write_bytes(hooks[".post-upgrade"])
            x86 = root / "syswarden_4.02.14_x86_64.apk"
            write_apk(x86, "x86_64", hooks)
            accepted = validate(x86, "x86_64")
            self.assertEqual(accepted.returncode, 0, accepted.stderr)

            for name, licenses in {
                "missing-license": (),
                "wrong-license": ("unknown",),
                "duplicate-license": (
                    "GPL-3.0-or-later",
                    "GPL-3.0-or-later",
                ),
            }.items():
                with self.subTest(mutation=name):
                    mutated = root / f"{name}.apk"
                    write_apk(mutated, "x86_64", hooks, licenses)
                    rejected = validate(mutated, "x86_64")
                    self.assertNotEqual(rejected.returncode, 0, rejected)

            for name, homepages in {
                "missing-homepage": (),
                "wrong-homepage": ("http://example.com/no-uri-given",),
                "duplicate-homepage": (
                    "https://github.com/duggytuxy/syswarden",
                    "https://github.com/duggytuxy/syswarden",
                ),
            }.items():
                with self.subTest(mutation=name):
                    mutated = root / f"{name}.apk"
                    write_apk(mutated, "x86_64", hooks, homepages=homepages)
                    rejected = validate(mutated, "x86_64")
                    self.assertNotEqual(rejected.returncode, 0, rejected)

            mutations = {
                "missing-preupgrade": {
                    name: content
                    for name, content in hooks.items()
                    if name != ".pre-upgrade"
                },
                "drifted-preupgrade": {
                    **hooks,
                    ".pre-upgrade": b"#!/bin/sh\nprintf drift\n",
                },
                "missing-postupgrade": {
                    name: content
                    for name, content in hooks.items()
                    if name != ".post-upgrade"
                },
                "fresh-hook-used-for-upgrade": {
                    **hooks,
                    ".post-upgrade": hooks[".post-install"],
                },
                "drifted-postinstall": {
                    **hooks,
                    ".post-install": b"#!/bin/sh\nprintf drift\n",
                },
            }
            for name, mutated_hooks in mutations.items():
                with self.subTest(mutation=name):
                    mutated = root / f"{name}.apk"
                    write_apk(mutated, "x86_64", mutated_hooks)
                    rejected = validate(mutated, "x86_64")
                    self.assertNotEqual(rejected.returncode, 0, rejected)

            wrong_arch = validate(x86, "unsupported")
            self.assertNotEqual(wrong_arch.returncode, 0, wrong_arch)

    def test_package_migration_state_machine_is_retry_safe_and_preserves_modular_bytes(self) -> None:
        platforms = (
            (
                "postinst.sh",
                "/opt/syswarden/bin/syswarden-cli",
                "/opt/syswarden/syswarden-auto.conf.migration_backup",
                "/opt/syswarden/syswarden-auto.conf.bak",
            ),
        )
        for script_name, cli_path, source_path, backup_path in platforms:
            with self.subTest(script=script_name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                cli = root / "syswarden-cli"
                calls = root / "calls"
                cli.write_text(
                    "#!/bin/sh\n"
                    f"printf '%s\\n' \"$*\" >> {calls}\n"
                    "source_path=\noutput_path=\n"
                    "while [ \"$#\" -gt 0 ]; do\n"
                    "  case \"$1\" in\n"
                    "    --source) source_path=$2; shift 2 ;;\n"
                    "    --output) output_path=$2; shift 2 ;;\n"
                    "    *) shift ;;\n"
                    "  esac\n"
                    "done\n"
                    "mkdir -p \"${output_path}/modules\"\n"
                    "printf 'migrated\\n' > \"${output_path}/modules/40-integrations.toml\"\n"
                    "rm -f \"${output_path}/.migration-in-progress\"\n"
                    "if [ -f \"${source_path}\" ]; then mv \"${source_path}\" \"${source_path}.migrated\"; fi\n",
                    encoding="utf-8",
                )
                cli.chmod(0o700)
                config_root = root / "config"
                source = root / "legacy.migration_backup"
                backup = root / "legacy.bak"
                state_machine = self.migration_state_machine(script_name)
                state_machine = state_machine.replace(cli_path, str(cli))
                state_machine = state_machine.replace(source_path, str(source))
                state_machine = state_machine.replace(backup_path, str(backup))
                state_machine = state_machine.replace("/etc/syswarden/config", str(config_root))

                def run_state_machine() -> subprocess.CompletedProcess[str]:
                    return subprocess.run(
                        ["/bin/sh", "-c", "set -e\n" + state_machine],
                        check=False,
                        capture_output=True,
                        text=True,
                    )

                source.write_text("legacy-fresh\n", encoding="utf-8")
                fresh = run_state_machine()
                self.assertEqual(fresh.returncode, 0, fresh)
                self.assertEqual(backup.read_text(encoding="utf-8"), "legacy-fresh\n")
                self.assertTrue(calls.exists())

                calls.unlink()
                backup.unlink()
                source.write_text("legacy-existing\n", encoding="utf-8")
                modules = config_root / "modules"
                modules.mkdir(parents=True, exist_ok=True)
                complete_modular_files = {
                    config_root / "config.toml": "master-byte-exact\n",
                    modules / "00-core.toml": "core-byte-exact\n",
                    modules / "10-network.toml": "network-byte-exact\n",
                    modules / "20-security.toml": "security-byte-exact\n",
                    modules / "30-waap.toml": "waap-byte-exact\n",
                    modules / "40-integrations.toml": "integrations-byte-exact\n",
                    modules / "99-user.toml": "user-byte-exact\n",
                }
                for path, content in complete_modular_files.items():
                    path.write_text(content, encoding="utf-8")
                preserved = run_state_machine()
                self.assertEqual(preserved.returncode, 0, preserved)
                self.assertFalse(calls.exists(), "existing modular config unexpectedly reran migration")
                for path, content in complete_modular_files.items():
                    self.assertEqual(path.read_text(encoding="utf-8"), content)
                self.assertEqual(backup.read_text(encoding="utf-8"), "legacy-existing\n")

                backup.unlink()
                source.write_text("legacy-retry\n", encoding="utf-8")
                (config_root / ".migration-in-progress").write_text("publishing\n", encoding="utf-8")
                retried = run_state_machine()
                self.assertEqual(retried.returncode, 0, retried)
                self.assertTrue(calls.exists(), "transaction marker did not force migration retry")
                self.assertFalse((config_root / ".migration-in-progress").exists())
                self.assertEqual(backup.read_text(encoding="utf-8"), "legacy-retry\n")

                calls.unlink()
                source.write_text("legacy-new\n", encoding="utf-8")
                backup.write_text("legacy-authoritative\n", encoding="utf-8")
                collision = run_state_machine()
                self.assertNotEqual(collision.returncode, 0, collision)
                self.assertEqual(source.read_text(encoding="utf-8"), "legacy-new\n")
                self.assertEqual(
                    backup.read_text(encoding="utf-8"), "legacy-authoritative\n"
                )
                self.assertFalse(calls.exists(), "archive collision unexpectedly ran migration")
                self.assertNotIn("legacy-new", collision.stderr)
                self.assertNotIn("legacy-authoritative", collision.stderr)

    def test_linux_state_machine_precedes_every_package_family_branch(self) -> None:
        postinstall = self.script("postinst.sh")
        invocation = postinstall.index("migrate_legacy_configuration\n")
        branch = 'if [ "$1" = "2" ] || [ "$1" = "1" ] || [ "$1" = "configure" ] || [ -f /etc/alpine-release ]; then'
        self.assertLess(invocation, postinstall.index(branch))

    def test_postinstall_propagates_install_failure_without_completion(self) -> None:
        for script_name, install_command in (
            ("postinst.sh", "/opt/syswarden/bin/syswarden-cli install"),
        ):
            with self.subTest(script=script_name), tempfile.TemporaryDirectory() as temporary:
                postinstall = self.script(script_name)
                # The deferred Alpine activation notice intentionally prints
                # the same command for the operator. The executable package
                # invocation remains the final occurrence and stays under
                # fail-fast shell semantics.
                self.assertLess(postinstall.index("set -e"), postinstall.rindex(install_command))
                self.assertNotIn(f"{install_command} || true", postinstall)

                fake_cli = Path(temporary) / "syswarden-cli"
                fake_cli.write_text(
                    "#!/bin/sh\nprintf '[ERROR] configuration preflight failed\\n' >&2\nexit 23\n",
                    encoding="utf-8",
                )
                fake_cli.chmod(0o700)
                probe = subprocess.run(
                    [
                        "/bin/sh",
                        "-c",
                        'set -e\n"$1" install\nprintf "Installation Complete\\n"',
                        "postinstall-probe",
                        str(fake_cli),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(probe.returncode, 23, probe)
                self.assertIn("[ERROR] configuration preflight failed", probe.stderr)
                self.assertNotIn("Installation Complete", probe.stdout)

    def test_completion_is_package_owned_and_postinstall_never_mutates_shell_startup(self) -> None:
        completion = "/usr/share/bash-completion/completions/syswarden"
        postinstall = self.script("postinst.sh")
        for forbidden in (
            "/etc/bash_completion.d/syswarden",
            "/root/.bashrc",
            "SysWarden Auto-Completion Hook",
            "completion bash > /etc",
        ):
            self.assertNotIn(forbidden, postinstall)

        workflow_stage = workflow_step_script(
            self.workflow, "Prepare Staging Environment (AMD64)"
        ) + workflow_step_script(self.workflow, "Build and Stage Static Alpine Binaries")
        self.assertEqual(workflow_stage.count("completion bash >"), 2)
        self.assertGreaterEqual(workflow_stage.count(completion), 2)
        local = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(local.count("completion bash >"), 2)
        self.assertGreaterEqual(local.count(completion), 2)
        self.assertIn(
            '"usr/share/bash-completion/completions/syswarden": ExpectedEntry(',
            (REPOSITORY / "scripts/ci/package_stage_gate.py").read_text(
                encoding="utf-8"
            ),
        )
        self.assertEqual(
            self.workflow.count(
                "--completion-contract scripts/ci/package_completion_contract.json"
            ),
            2,
        )
        self.assertEqual(
            local.count(
                '--completion-contract "${SOURCE_ROOT}/scripts/ci/'
                'package_completion_contract.json"'
            ),
            2,
        )
        stage_gate = (REPOSITORY / "scripts/ci/package_stage_gate.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("validate_exact_content", stage_gate)
        self.assertIn("contracted content SHA-256 mismatch", stage_gate)
        lifecycle_lab = (
            REPOSITORY / "scripts/ci/package_lifecycle_lab.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn(
            "/opt/syswarden/bin/syswarden-cli completion bash > \\\n"
            "        /etc/bash_completion.d/syswarden",
            lifecycle_lab,
        )
        self.assertIn(
            "legacy_bash_completion_is_exact() {",
            lifecycle_lab,
        )
        self.assertIn(
            "package_owned_bash_completion_is_exact() {",
            lifecycle_lab,
        )
        for versioned_legacy_condition in (
            '[ "${EXPECTED_PREVIOUS_VERSION}" = 4.03.2 ]',
            '[ "${FORWARD_ONLY_APK_TRANSITION}" = 1 ]',
            '[ "${EXPECTED_PREVIOUS_VERSION}" = 4.02.8 ]',
            '[ "${EXPECTED_CANDIDATE_VERSION}" = 4.03.2 ]',
        ):
            self.assertIn(versioned_legacy_condition, lifecycle_lab)
        self.assertIn("completion-legacy-residual", lifecycle_lab)
        self.assertIn(
            "operator-owned ambiguous SysWarden completion",
            lifecycle_lab,
        )

    def test_geoip_data_license_is_byte_pinned_in_every_linux_package_stage(self) -> None:
        source = REPOSITORY / "src/core/syswarden-cli/pkg/geoip/LICENSE-CC0-1.0.txt"
        contract_path = (
            REPOSITORY / "scripts/ci/package_geoip_data_license_contract.json"
        )
        contract = json.loads(contract_path.read_text(encoding="ascii"))
        payload = source.read_bytes()
        self.assertEqual(contract["size"], len(payload))
        self.assertEqual(contract["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(
            contract["sha256"], package_lifecycle_lab.GEOIP_DATA_LICENSE_SHA256
        )

        workflow_stage = workflow_step_script(
            self.workflow, "Prepare Staging Environment (AMD64)"
        ) + workflow_step_script(
            self.workflow, "Build and Stage Static Alpine Binaries"
        )
        self.assertEqual(workflow_stage.count("GEOIP-DATA-LICENSE.txt"), 2)
        self.assertEqual(
            workflow_stage.count(
                "src/core/syswarden-cli/pkg/geoip/LICENSE-CC0-1.0.txt"
            ),
            2,
        )
        self.assertEqual(workflow_stage.count("install -m 0644"), 6)

        local = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(local.count("GEOIP-DATA-LICENSE.txt"), 2)
        self.assertEqual(self.workflow.count("--geoip-data-license-contract"), 2)
        self.assertEqual(local.count("--geoip-data-license-contract"), 2)
        self.assertEqual(
            self.workflow.count("package_geoip_data_license_contract.json"), 2
        )
        self.assertEqual(local.count("package_geoip_data_license_contract.json"), 2)

    def test_project_license_is_declared_and_byte_pinned_in_linux_packages(
        self,
    ) -> None:
        source = REPOSITORY / "LICENSE"
        contract_path = REPOSITORY / "scripts/ci/package_project_license_contract.json"
        contract = json.loads(contract_path.read_text(encoding="ascii"))
        payload = source.read_bytes()
        self.assertEqual(contract["size"], len(payload))
        self.assertEqual(contract["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(
            contract["sha256"], package_lifecycle_lab.PROJECT_LICENSE_SHA256
        )

        workflow_stage = workflow_step_script(
            self.workflow, "Prepare Staging Environment (AMD64)"
        ) + workflow_step_script(
            self.workflow, "Build and Stage Static Alpine Binaries"
        )
        self.assertEqual(
            workflow_stage.count("usr/share/doc/syswarden/LICENSE.txt"), 2
        )
        self.assertEqual(workflow_stage.count("install -m 0644 LICENSE"), 0)
        self.assertEqual(
            workflow_stage.count('install -m 0644 "${EXACT_SOURCE_ROOT}/LICENSE"'),
            2,
        )
        self.assertEqual(self.workflow.count("--project-license-contract"), 2)
        self.assertEqual(
            self.workflow.count("package_project_license_contract.json"), 2
        )
        self.assertEqual(self.workflow.count('--license "GPL-3.0-or-later"'), 2)
        self.assertEqual(self.workflow.count('license: "GPL-3.0-or-later"'), 1)
        validation_step = workflow_step_script(
            self.workflow, "Validate Package Metadata"
        )
        self.assertIn(
            'dpkg-deb --field "${path}" License', validation_step
        )
        self.assertIn(
            '[[ "${actual_license}" == "GPL-3.0-or-later" ]]',
            validation_step,
        )
        self.assertIn(
            "^license = GPL-3.0-or-later$", validation_step
        )

        local = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(local.count("usr/share/doc/syswarden/LICENSE.txt"), 2)
        self.assertEqual(local.count("--project-license-contract"), 2)
        self.assertEqual(local.count("package_project_license_contract.json"), 2)
        self.assertEqual(local.count('--license "GPL-3.0-or-later"'), 2)
        self.assertEqual(local.count('license: "GPL-3.0-or-later"'), 1)
        self.assertIn("validate_local_deb_license", local)
        self.assertIn("validate_local_apk_license", local)
        self.assertIn("'%{LICENSE}'", local)

    def test_all_final_native_removals_finalize_verified_state(self) -> None:
        postremove = self.script("postrm.sh")
        main = postremove[
            postremove.rindex(
                'if [ -f /etc/alpine-release ] || [ "$1" = "0" ] || '
                '[ "$1" = "remove" ] || [ "$1" = "purge" ]; then'
            ) :
        ].replace(
            "[ -f /etc/alpine-release ]",
            '[ "${SYSWARDEN_TEST_ALPINE:-0}" = 1 ]',
        )
        harness = (
            "cleanup_generated_runtime_artifacts() { printf 'cleanup\\n'; }\n"
            "syswarden_assert_retired_runtime_paths() { printf 'paths-absent\\n'; }\n"
            "syswarden_attest_dedicated_root() { :; }\n"
            "syswarden_refuse_mounted_path_tree() { :; }\n"
            "syswarden_select_removal_barrier() { "
            "syswarden_active_barrier=barrier; printf 'barrier\\n'; }\n"
            "syswarden_attest_removal_marker() { :; }\n"
            "syswarden_remove_dedicated_root() { printf 'root:%s\\n' \"$1\"; }\n"
            "syswarden_finalize_retained_operator_configuration() { printf 'root:/etc/syswarden\\n'; }\n"
            "syswarden_empty_removal_state() { printf 'state-empty\\n'; }\n"
            "syswarden_finalize_removal_state_root() { printf 'tombstone-root\\n'; }\n"
            "syswarden_resume_unmarked_terminal_state() { printf 'terminal-retry\\n'; }\n"
            "syswarden_transition_to_deferred_purge() { printf 'deferred\\n'; }\n"
            "syswarden_refresh_systemd_after_rpm_payload_transition() {\n"
            '    case "${1:-}" in\n'
            "        1) printf 'systemd-refresh:1\\n' ;;\n"
            "        remove|purge|0|4.03.3) : ;;\n"
            "        *) return 97 ;;\n"
            "    esac\n"
            "}\n"
            + main
        )
        matrix = (
            ("deb-remove", "remove", False, True),
            ("deb-purge", "purge", False, True),
            ("rpm-final-erase", "0", False, True),
            ("rpm-upgrade", "1", False, None),
            ("apk-post-deinstall", "4.03.3", True, True),
        )
        for name, argument, alpine, destructive in matrix:
            with self.subTest(case=name):
                environment = {**os.environ, "SYSWARDEN_TEST_ALPINE": "1" if alpine else "0"}
                result = subprocess.run(
                    ("/bin/sh", "-c", harness, name, argument),
                    check=False,
                    capture_output=True,
                    text=True,
                    env=environment,
                )
                self.assertEqual(result.returncode, 0, result)
                calls = result.stdout.splitlines()
                if destructive is None:
                    self.assertEqual(calls, ["systemd-refresh:1"])
                    continue
                self.assertNotIn("systemd-refresh:1", calls)
                self.assertNotIn("deferred", calls)
                log_call = "root:/var/log/syswarden"
                self.assertTrue(destructive)
                self.assertIn("barrier", calls)
                self.assertIn("root:/opt/syswarden", calls)
                self.assertIn("root:/etc/syswarden", calls)
                self.assertIn(log_call, calls)
                self.assertIn("state-empty", calls)
                self.assertIn("tombstone-root", calls)
                self.assertLess(calls.index(log_call), calls.index("state-empty"))
                self.assertLess(calls.index("state-empty"), calls.index("tombstone-root"))

    def test_no_package_rollback_implementation_is_claimed(self) -> None:
        scripts = "\n".join(
            self.script(name)
            for name in (
                "preinst.sh",
                "postinst.sh",
                "prerm.sh",
                "postrm.sh",
            )
        )
        self.assertNotRegex(scripts.lower(), r"\brollback\b")

    def test_package_artifact_upload_is_github_strict_and_act_compatible(self) -> None:
        github_sha = "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
        act_sha = "ea165f8d65b6e75b540449e92b4886f43607fa02"
        self.assertEqual(self.workflow.count(f"actions/upload-artifact@{github_sha}"), 2)
        self.assertEqual(self.workflow.count(f"actions/upload-artifact@{act_sha}"), 2)
        self.assertIn("if: ${{ !github.event.act }}", self.workflow)
        self.assertIn("if: ${{ github.event.act }}", self.workflow)
        self.assertIn("ACTIONS_ARTIFACT_UPLOAD_CONCURRENCY: '1'", self.workflow)
        self.assertEqual(self.workflow.count("name: syswarden-packages-${{ env.VERSION }}"), 2)
        self.assertEqual(
            self.workflow.count(
                "name: syswarden-rhel-package-owned-${{ env.VERSION }}"
            ),
            2,
        )

    def test_apk_metadata_accepts_only_equivalent_numeric_version_components(self) -> None:
        self.assertIn('package_version="$(sed -n \'s/^pkgver = //p\'', self.workflow)
        self.assertIn('pattern = re.compile(r"^[0-9]+(?:\\.[0-9]+){2}$")', self.workflow)
        self.assertIn(
            'normalize = lambda value: tuple(int(part) for part in value.split("."))',
            self.workflow,
        )
        self.assertIn('[[ "${package_architecture}" == "${architecture}" ]]', self.workflow)

    def test_package_formats_use_their_exact_linux_binary_variants(self) -> None:
        build_script = BUILD_SCRIPT.read_text(encoding="utf-8")
        local_builder = LOCAL_BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("BuildMode = 'pie'", build_script)
        self.assertIn(
            "$BuildArguments = @('build', '-buildvcs=true', '-mod=readonly', '-trimpath')",
            build_script,
        )
        self.assertIn("$TrimPathPattern", build_script)
        self.assertIn("path-independent compilation", build_script)
        self.assertNotIn("-ldflags=-s -w -d", build_script)
        self.assertIn("validate_linux_pie", self.workflow)
        self.assertIn("validate_static_apk_binary", self.workflow)
        self.assertIn("STAGING_APK_AMD64", self.workflow)
        self.assertIn('elf_type}" == "EXEC"', self.workflow)
        self.assertIn("CGO_ENABLED=0", self.workflow)
        self.assertIn(
            '"${STAGING_APK_AMD64}/opt/syswarden/bin/syswarden-cli" --help',
            self.workflow,
        )
        self.assertIn(
            "docker.io/library/alpine:3.22@sha256:"
            "7c8cb692ae09657cbc4a3f3cbd0e8d5a2690ba38386aaaf252dbb060bf5eb2e6",
            self.workflow,
        )
        self.assertIn("/usr/local/bin/syswarden --help", self.workflow)
        self.assertEqual(self.workflow.count('-C "${STAGING_AMD64}" .'), 2)
        self.assertIn('- src: "${STAGING_APK_AMD64}/opt"', self.workflow)

        static_build = local_builder[
            local_builder.index('echo " -> Compiling static Alpine ${module}..."') :
            local_builder.index("\ndone\n", local_builder.index('echo " -> Compiling static Alpine ${module}..."'))
        ]
        self.assertIn('dist/bin-apk/${module}', static_build)
        self.assertIn("-mod=readonly -trimpath -ldflags", static_build)
        self.assertNotIn("-buildmode=pie", static_build)
        self.assertEqual(local_builder.count("-mod=readonly -trimpath"), 2)
        self.assertEqual(local_builder.count("-trimpath=true"), 1)
        self.assertIn("validate_trimpath_binary()", local_builder)
        self.assertEqual(local_builder.count("path-independent compilation"), 1)
        apk_workflow = workflow_step_script(
            self.workflow, "Build and Stage Static Alpine Binaries"
        )
        self.assertEqual(apk_workflow.count("-trimpath \\\n"), 1)
        self.assertEqual(apk_workflow.count("-trimpath=true"), 1)
        linux_validation = workflow_step_script(
            self.workflow, "Validate Compiled Inventory"
        )
        self.assertIn("-trimpath=true", linux_validation)
        self.assertEqual(self.workflow.count("validate_vcs_provenance()"), 2)
        self.assertEqual(
            self.workflow.count(
                "binary VCS provenance does not match the clean exact source commit"
            ),
            2,
        )
        for value in (
            "SOURCE_COMMIT_SHA",
            "SOURCE_VCS_TIME",
            "vcs=git",
            "vcs.revision=",
            "vcs.time=",
            "vcs.modified=false",
            "vcs_total == 4",
        ):
            with self.subTest(workflow_vcs_contract=value):
                self.assertIn(value, self.workflow)
        for value in (
            "$SourceRevision",
            "$SourceVcsTime",
            "$SourceGitDir",
            "$SourceGitCommonDir",
            "$env:GIT_COMMON_DIR = $SourceGitCommonDir",
            "$env:GIT_DIR = $SourceGitDir",
            "$env:GIT_WORK_TREE = $SourceRoot",
            "$env:GOWORK = $WorkspaceFile",
            "$VcsSentinel = Join-Path $SourceRoot '.git'",
            "New-Item -ItemType Directory -Path $VcsSentinel",
            "@(Get-ChildItem -LiteralPath $VcsSentinel -Force).Count -ne 0",
            "Push-Location $SourceRoot",
            "$BuildArguments += $Component.Package",
            "vcs\\.modified=false",
        ):
            with self.subTest(powershell_vcs_contract=value):
                self.assertIn(value, build_script)
        self.assertEqual(build_script.count("-buildvcs=true"), 1)
        self.assertEqual(self.workflow.count("-buildvcs=true"), 1)
        packaging_workspace = workflow_step_script(
            self.workflow, "Create Isolated Packaging Workspace"
        )
        self.assertIn('mkdir -- "${EXACT_SOURCE_ROOT}/.git"', packaging_workspace)
        self.assertIn('chmod 0500 "${EXACT_SOURCE_ROOT}/.git"', packaging_workspace)
        self.assertIn(
            'find "${EXACT_SOURCE_ROOT}/.git" -mindepth 1 -print -quit',
            packaging_workspace,
        )
        self.assertIn("validate_static_apk_binary()", local_builder)
        self.assertIn('[ "${elf_type}" = "EXEC" ]', local_builder)
        self.assertIn("CGO_ENABLED=0", local_builder)
        self.assertIn("staging-apk/opt/syswarden/bin/syswarden-cli --help", local_builder)
        self.assertEqual(local_builder.count("package_stage_gate.py"), 2)
        self.assertIn("linux --root staging-apk", local_builder)
        self.assertIn('- src: "./staging-apk/opt"', local_builder)
        self.assertIn('- src: "./staging-apk/usr"', local_builder)
        self.assertNotIn('- src: "./staging/opt"\n    dst: "/opt"', local_builder)

    def test_universal_build_inventory_matches_linux_only_matrix(self) -> None:
        build_script = BUILD_SCRIPT.read_text(encoding="utf-8")
        inventory = build_script.split(
            "function Assert-ExactDistInventory {", 1
        )[1].split("\n}\n\nWrite-Host", 1)[0]
        for variable in (
            "ExpectedFiles",
            "ExpectedDirectories",
            "ActualFiles",
            "ActualDirectories",
        ):
            self.assertIn(f"${variable} = @(\n        @(", inventory)
        self.assertEqual(inventory.count(") | Sort-Object\n    )"), 4)
        self.assertEqual(build_script.count("Name = 'Linux "), 1)
        self.assertEqual(build_script.count("Name = 'syswarden-"), 3)
        self.assertIn("if ($VerifiedArtifactCount -ne 3)", build_script)
        self.assertIn(
            'throw "Build verification expected 3 binaries but verified '
            '$VerifiedArtifactCount."',
            build_script,
        )
        self.assertIn("the exact 4-file AMD64 distribution inventory", build_script)
        self.assertNotIn("expected 9 binaries", build_script)
        self.assertNotIn("exact 11-file distribution inventory", build_script)


if __name__ == "__main__":
    unittest.main()
