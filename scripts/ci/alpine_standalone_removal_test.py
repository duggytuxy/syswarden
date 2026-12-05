#!/usr/bin/env python3
"""Small isolated tests for the opt-in prepared standalone removal contract."""

from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import alpine_standalone_removal as standalone
import package_lifecycle_lab as lab


def candidate_bytes(mutation="none"):
    elf = b"\x7fELF\x02\x01" + b"\0" * 12 + b"\x3e\0"
    payloads = {name: (elf + name.encode() if "/bin/" in name else name.encode())
                for name in standalone.PAYLOAD_MODES}
    payloads[standalone.CRON_WRITER_PATH] = standalone.CRON_WRITER_CONTENT
    if mutation == "cron-content":
        payloads[standalone.CRON_WRITER_PATH] = b"foreign scheduling asset\n"
    cli = "opt/syswarden/bin/syswarden-cli"
    for variable, relative in (("standaloneCoreSHA256", "bin/syswarden-core"),
                               ("standaloneTUISHA256", "bin/syswarden-tui"),
                               ("standaloneSignaturesSHA256", "signatures.json")):
        digest = hashlib.sha256(payloads[f"opt/syswarden/{relative}"]).hexdigest()
        if mutation != "unbound":
            payloads[cli] += f" syswarden-cli/pkg/system.{variable}={digest}".encode()
    if mutation == "modified-companion":
        payloads["opt/syswarden/bin/syswarden-core"] += b"changed"
    if mutation == "arm":
        payloads[cli] = payloads[cli][:18] + b"\xb7\0" + payloads[cli][20:]
    contents = io.BytesIO()
    with tarfile.open(fileobj=contents, mode="w:gz") as archive:
        metadata = b"pkgname = syswarden\npkgver = 5.00.0-r0\narch = x86_64\n"
        if mutation == "normalized-version":
            metadata = metadata.replace(b"5.00.0-r0", b"5.0.0")
        elif mutation == "malformed-version":
            metadata = metadata.replace(b"5.00.0-r0", b"5.000.0")
        entries = [(".PKGINFO", metadata, 0o644), *[(name, data, standalone.PAYLOAD_MODES[name]) for name, data in payloads.items()]]
        if mutation == "duplicate":
            entries.append(entries[1])
        if mutation == "cron-duplicate":
            entries.append((standalone.CRON_WRITER_PATH, standalone.CRON_WRITER_CONTENT, 0o600))
        for name, data, mode in entries:
            if mutation == "missing" and name == cli:
                continue
            if mutation == "cron-missing" and name == standalone.CRON_WRITER_PATH:
                continue
            member = tarfile.TarInfo("./" + name)
            member.mode, member.size = mode, len(data)
            if name == cli and mutation == "mode":
                member.mode = 0o777
            if name == cli and mutation == "owner":
                member.uid = 1000
            if name == cli and mutation == "hardlink":
                member.type, member.linkname, member.size = tarfile.LNKTYPE, "other", 0
            if name == standalone.CRON_WRITER_PATH:
                if mutation == "cron-mode":
                    member.mode = 0o644
                elif mutation == "cron-owner":
                    member.uid = 1000
                elif mutation == "cron-group":
                    member.gid = 1000
                elif mutation in ("cron-hardlink", "cron-symlink"):
                    member.type = tarfile.LNKTYPE if mutation == "cron-hardlink" else tarfile.SYMTYPE
                    member.linkname, member.size = "other", 0
            archive.addfile(member, io.BytesIO(data))
        for index, (name, target) in enumerate(standalone.PAYLOAD_LINKS.items()):
            if mutation == "custody-launchers" or mutation == "partial-launchers" and index == 1:
                continue
            member = tarfile.TarInfo(name)
            member.type, member.linkname = tarfile.SYMTYPE, target
            archive.addfile(member)
    return contents.getvalue()


class StandaloneRemovalTests(unittest.TestCase):
    def test_current_standalone_bridge_rejects_raw_forwarding_and_changed_artifacts(self):
        fixture = Path(standalone.__file__).with_suffix(".sh").read_text()
        pattern = r"^attest_generated_waf_bridge_profile\(\) \{\n.*?^\}\n"
        current = re.search(pattern, fixture, re.M | re.S).group()
        common = re.search(pattern, lab.LIFECYCLE_SCRIPT, re.M | re.S).group()
        content = (b"# SysWarden original-producer bridge v1. Raw aggregate log input cannot authorize detection effects.\n"
                   b'module(load="imfile")\n\n# SYSWARDEN WAAP Native JSON Telemetry\n'
                   b'input(type="imfile"\n      File="/var/log/syswarden/waf.json"\n'
                   b'      Tag="syswarden-waf-json"\n      Severity="alert"\n      Facility="local7")\n')
        self.assertIn(hashlib.sha256(content).hexdigest(), current)
        for mutation in ("none", "raw-forwarding", "raw-input", "missing-telemetry", "extra-grant", "mode", "owner", "hardlink", "symlink", "missing"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / "etc/rsyslog.d/99-syswarden-waf-bridge.conf"
                path.parent.mkdir(parents=True)
                path.write_bytes(content)
                path.chmod(0o600)
                if mutation == "raw-forwarding":
                    path.write_bytes(content + b'module(load="omuxsock")\n*.* :omuxsock:;SYSWARDENRaw\n')
                elif mutation == "raw-input":
                    path.write_bytes(content + b'input(type="imfile" File="/var/log/auth.log" Tag="syswarden-waf" ruleset="waf_bridge")\n')
                elif mutation == "missing-telemetry":
                    path.write_bytes(content.split(b"input(type=")[0])
                elif mutation == "extra-grant":
                    path.write_bytes(content + b'# extra original syslog policy\n')
                elif mutation == "mode":
                    path.chmod(0o644)
                elif mutation == "hardlink":
                    os.link(path, root / "neighbor")
                elif mutation == "symlink":
                    other = root / "foreign"
                    path.rename(other)
                    path.symlink_to(other)
                elif mutation == "missing":
                    path.unlink()
                def mapped(value):
                    return value.replace("/etc/rsyslog.d/99-syswarden-waf-bridge.conf", str(path))
                owner = "9:9" if mutation == "owner" else "0:0"
                setup = (f"stat() {{ command stat \"$@\" | sed 's/^{os.getuid()}:{os.getgid()}/{owner}/'; }}\n"
                         "hash_file() { sha256sum \"$1\" | cut -d ' ' -f 1; }\n")
                before = path.readlink() if path.is_symlink() else path.read_bytes() if path.exists() else None
                result = subprocess.run(["sh", "-eu", "-c", setup + mapped(current) + '\nattest_generated_waf_bridge_profile "$1"', "fixture", str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, mutation == "none", result.stdout + result.stderr)
                self.assertEqual(before, path.readlink() if path.is_symlink() else path.read_bytes() if path.exists() else None)
                if mutation == "none":
                    control = subprocess.run(["sh", "-eu", "-c", setup + mapped(common) + '\nattest_generated_waf_bridge_profile "$1"', "fixture", str(path)], capture_output=True, text=True)
                    self.assertNotEqual(control.returncode, 0, "The original legacy profile must still reject this different bridge")

    def test_standalone_no_feed_requires_exact_profile_and_absence(self):
        fixture = Path(standalone.__file__).with_suffix(".sh").read_text()
        producer = re.search(r"^write_seeded_operator_token\(\) \{\n.*?^\}\n", fixture, re.M | re.S).group()
        pattern = r"^attest_owned_cron_seed_state\(\) \{\n.*?^\}\n"
        current = re.search(pattern, fixture, re.M | re.S).group()
        common = re.search(pattern, lab.LIFECYCLE_SCRIPT, re.M | re.S).group()
        mutations = ("none", "feed", "feed-symlink", "pending", "pending-symlink", "missing-policy", "changed-policy", "changed-policy-rebound", "mode", "hardlink", "policy-symlink", "owner", "wrong-scenario", "wrong-path", "wrong-label", "wrong-family")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config = root / "etc/syswarden/config/modules/99-user.toml"
                config.parent.mkdir(parents=True)
                cron = root / "etc/cron.d"
                cron.mkdir(parents=True)
                seeded = subprocess.run(["sh", "-eu", "-c", producer + '\nwrite_seeded_operator_token "$1"', "fixture", str(config)], capture_output=True, text=True)
                self.assertEqual(seeded.returncode, 0, seeded.stdout + seeded.stderr)
                config.chmod(0o640)
                expected = hashlib.sha256(config.read_bytes()).hexdigest()
                self.assertIn(expected, current)
                if mutation in ("feed", "pending"):
                    (cron / ("syswarden" if mutation == "feed" else ".syswarden.pending-v1")).write_bytes(b"preserve-existing\n")
                elif mutation in ("feed-symlink", "pending-symlink"):
                    (cron / ("syswarden" if mutation == "feed-symlink" else ".syswarden.pending-v1")).symlink_to(root / "absent")
                elif mutation == "missing-policy":
                    config.unlink()
                elif mutation in ("changed-policy", "changed-policy-rebound"):
                    config.write_bytes(config.read_bytes().replace(b'list_choice = "3"', b'list_choice = "1"'))
                    if mutation.endswith("rebound"):
                        expected = hashlib.sha256(config.read_bytes()).hexdigest()
                elif mutation == "mode":
                    config.chmod(0o644)
                elif mutation == "hardlink":
                    os.link(config, root / "neighbor")
                elif mutation == "policy-symlink":
                    other = root / "policy-copy"
                    config.rename(other)
                    config.symlink_to(other)
                def mapped(value):
                    return re.sub(r"(?<![\w./-])/etc\b", str(root / "etc"), value)
                owner = "9:9" if mutation == "owner" else "0:0"
                setup = (f"stat() {{ command stat \"$@\" | sed 's/^{os.getuid()}:{os.getgid()}/{owner}/'; }}\n"
                         "hash_file() { sha256sum \"$1\" | cut -d ' ' -f 1; }\n"
                         f"PACKAGE_FAMILY={'deb' if mutation == 'wrong-family' else 'apk'}\n"
                         f"SCENARIO={'remove' if mutation == 'wrong-scenario' else 'standalone-uninstall'}\nSTATE_TOKEN_HASH={expected}\n")
                argument = str(cron / ("other" if mutation == "wrong-path" else "syswarden"))
                label = "remove" if mutation == "wrong-label" else "uninstall"
                snapshot = lambda: {p.relative_to(root).as_posix(): (p.lstat().st_mode, p.readlink().as_posix() if p.is_symlink() else p.read_bytes()) for p in root.rglob("*") if not p.is_dir() or p.is_symlink()}
                before = snapshot()
                result = subprocess.run(["sh", "-eu", "-c", setup + mapped(current) + '\nattest_owned_cron_seed_state "$1" "$2"', "fixture", argument, label], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, mutation == "none", result.stdout + result.stderr)
                self.assertEqual(before, snapshot())
                if mutation == "none":
                    control = subprocess.run(["sh", "-eu", "-c", setup + mapped(common) + '\nattest_owned_cron_seed_state "$1" "$2"', "fixture", argument, label], capture_output=True, text=True)
                    self.assertNotEqual(control.returncode, 0, "The shared package profile still requires its owned feed")

    def test_podman_inspect_identity_requires_exact_image_with_optional_algorithm(self):
        expected = "sha256:" + "a" * 64
        image = {"Id": expected, "Architecture": "amd64", "Os": "linux", "Config": {"Cmd": ["/sbin/openrc-init"]}}
        standalone.validate_prepared_image([image], expected)
        standalone.validate_prepared_image([{**image, "Id": expected.removeprefix("sha256:")}], expected)
        for changed in (None, {}, [], [image, image], [{**image, "Id": "b" * 64}],
                        [{**image, "Id": "a" * 12}], [{**image, "Config": None}],
                        [{**image, "Config": {"Cmd": ["/bin/sh"]}}], [{**image, "Os": "other"}]):
            with self.subTest(changed=changed), self.assertRaises(lab.LifecycleLabError):
                standalone.validate_prepared_image(changed, expected)

    def test_payload_requires_exact_identity_bindings_and_architecture(self):
        version, payloads = standalone.inspect_payload(candidate_bytes())
        self.assertEqual(standalone.inspect_payload(candidate_bytes("custody-launchers"))[0], "5.00.0")
        self.assertEqual(version, "5.00.0")
        self.assertEqual(set(payloads), set(standalone.PAYLOAD_MODES))
        self.assertEqual(standalone.inspect_payload(candidate_bytes("normalized-version"))[0], "5.00.0")
        for mutation in ("unbound", "modified-companion", "arm", "duplicate", "missing", "mode", "owner", "hardlink", "malformed-version", "partial-launchers"):
            with self.subTest(mutation=mutation), self.assertRaises(lab.LifecycleLabError):
                standalone.inspect_payload(candidate_bytes(mutation))

    def test_candidate_digest_is_required_before_any_payload_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate = root / "candidate.apk"
            candidate.write_bytes(candidate_bytes())
            destination = root / "snapshot"
            destination.mkdir()
            with self.assertRaises(lab.LifecycleLabError):
                standalone.freeze_payload(candidate, "0" * 64, destination)
            self.assertEqual(list(destination.iterdir()), [])
            evidence = standalone.freeze_payload(candidate, lab.sha256_file(candidate), destination)
            self.assertEqual(evidence["sha256"], lab.sha256_file(candidate))
            self.assertEqual(set(evidence["payload_sha256"]), set(standalone.PAYLOAD_MODES))
            asset = destination / "payload" / standalone.CRON_WRITER_PATH
            self.assertEqual(asset.read_bytes(), standalone.CRON_WRITER_CONTENT)
            self.assertEqual(asset.stat().st_mode & 0o777, 0o600)
            self.assertIn(f"/{standalone.CRON_WRITER_PATH}\tfile\t600\t0\t0\t{hashlib.sha256(asset.read_bytes()).hexdigest()}\n",
                          (destination / "inventory-candidate").read_text())

    def test_archive_cron_asset_is_mandatory_exact_and_exclusive(self):
        self.assertEqual(standalone.inspect_payload(candidate_bytes())[1][standalone.CRON_WRITER_PATH],
                         standalone.CRON_WRITER_CONTENT)
        for mutation in ("cron-missing", "cron-content", "cron-duplicate", "cron-mode", "cron-owner",
                         "cron-group", "cron-hardlink", "cron-symlink"):
            with self.subTest(mutation=mutation), self.assertRaises(lab.LifecycleLabError):
                standalone.inspect_payload(candidate_bytes(mutation))

    def test_real_staging_supplies_exact_asset_and_preserves_foreign_parent(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        functions = helper[helper.index("assert_standalone_cron_staging_parent() {"):helper.index("write_seeded_operator_token() {")]
        for mutation in ("none", "existing-parent", "parent-symlink", "writable-shared-parent"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for relative in ("candidate/payload", "usr/lib", "opt", "etc", "results", "persist"):
                    (root / relative).mkdir(parents=True, exist_ok=True)
                checksums, inventory = [], []
                for name, mode in standalone.PAYLOAD_MODES.items():
                    source = root / "candidate/payload" / name
                    source.parent.mkdir(parents=True, exist_ok=True)
                    content = standalone.CRON_WRITER_CONTENT if name == standalone.CRON_WRITER_PATH else b"completion\n"
                    if name == "opt/syswarden/bin/syswarden-cli":
                        content = b"#!/bin/sh\nprintf 'completion\\n'\n"
                    source.write_bytes(content)
                    source.chmod(mode)
                    digest = hashlib.sha256(content).hexdigest()
                    checksums.append(f"{digest}  {name}\n")
                    inventory.append(f"{root / name}\tfile\t{mode:o}\t0\t0\t{digest}\n")
                (root / "candidate/payload.sha256").write_text("".join(checksums))
                (root / "candidate/inventory-candidate").write_text("".join(inventory))
                foreign = root / "usr/lib/syswarden"
                if mutation == "existing-parent":
                    foreign.mkdir()
                    (foreign / "administrator").write_bytes(b"preserve\n")
                elif mutation == "parent-symlink":
                    (root / "foreign").mkdir()
                    foreign.symlink_to(root / "foreign", target_is_directory=True)
                elif mutation == "writable-shared-parent":
                    (root / "usr/lib").chmod(0o777)
                script = re.sub(r"(?<![\w./-])/(candidate|usr|opt|etc|results)\b",
                                lambda match: str(root / match[1]), functions)
                script += f'''
stat() {{ command stat "$@" | sed 's/^{os.getuid()}:{os.getgid()}/0:0/'; }}
hash_file() {{ sha256sum "$1" | cut -d ' ' -f 1; }}
assert_native_unchanged() {{ return 0; }}
PERSIST_ROOT='{root / "persist"}'
stage_standalone_payload
'''
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, mutation == "none", result.stdout + result.stderr)
                if mutation == "none":
                    asset = root / standalone.CRON_WRITER_PATH
                    self.assertEqual(asset.read_bytes(), standalone.CRON_WRITER_CONTENT)
                    self.assertEqual(asset.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(asset.stat().st_nlink, 1)
                    self.assertEqual(asset.parent.stat().st_mode & 0o777, 0o755)
                else:
                    self.assertFalse((root / "opt/syswarden").exists())
                    if mutation == "existing-parent":
                        self.assertEqual((foreign / "administrator").read_bytes(), b"preserve\n")
                    elif mutation == "parent-symlink":
                        self.assertTrue(foreign.is_symlink())
                        self.assertEqual(list((root / "foreign").iterdir()), [])

    def test_staged_cron_asset_attestation_rejects_missing_foreign_and_changed_metadata(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        function = helper[helper.index("assert_standalone_cron_asset() {"):helper.index("stage_standalone_payload() {")]
        for mutation in ("none", "missing", "content", "mode", "hardlink", "symlink", "parent-mode", "parent-symlink", "owner"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "candidate/payload" / standalone.CRON_WRITER_PATH
                source.parent.mkdir(parents=True)
                source.write_bytes(standalone.CRON_WRITER_CONTENT)
                asset = root / standalone.CRON_WRITER_PATH
                asset.parent.mkdir(parents=True)
                asset.parent.chmod(0o755)
                asset.write_bytes(standalone.CRON_WRITER_CONTENT)
                asset.chmod(0o600)
                digest = hashlib.sha256(standalone.CRON_WRITER_CONTENT).hexdigest()
                (root / "inventory-candidate").write_text(f"{asset}\tfile\t600\t0\t0\t{digest}\n")
                if mutation == "missing":
                    asset.unlink()
                elif mutation == "content":
                    asset.write_bytes(b"foreign\n")
                elif mutation == "mode":
                    asset.chmod(0o644)
                elif mutation == "hardlink":
                    os.link(asset, root / "neighbor")
                elif mutation == "symlink":
                    asset.unlink()
                    asset.symlink_to(source)
                elif mutation == "parent-mode":
                    asset.parent.chmod(0o775)
                elif mutation == "parent-symlink":
                    asset.parent.rename(root / "foreign")
                    asset.parent.symlink_to(root / "foreign", target_is_directory=True)
                script = re.sub(r"(?<![\w./-])/(candidate|usr)\b", lambda match: str(root / match[1]), function)
                owner_projection = "0:1" if mutation == "owner" else "0:0"
                script += f'''
stat() {{ command stat "$@" | sed 's/^{os.getuid()}:{os.getgid()}/{owner_projection}/'; }}
hash_file() {{ sha256sum "$1" | cut -d ' ' -f 1; }}
PERSIST_ROOT='{root}'
assert_standalone_cron_asset
'''
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, mutation == "none", result.stderr)

    def test_complete_selected_payload_and_cron_root_absence_is_required(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        function = helper[helper.index("assert_standalone_payload_absent() {"):helper.index("assert_standalone_absent() {")]
        for remaining in (None, *standalone.PAYLOAD_MODES, "dangling-cron", "dedicated-parent", "foreign-neighbor"):
            with self.subTest(remaining=remaining), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "inventory-candidate").write_text("".join(f"{root / name}\tfile\t{mode:o}\t0\t0\t{'a' * 64}\n"
                                                                    for name, mode in standalone.PAYLOAD_MODES.items()))
                (root / "trusted-inventory").write_bytes((root / "inventory-candidate").read_bytes())
                if remaining in standalone.PAYLOAD_MODES:
                    path = root / remaining
                    path.parent.mkdir(parents=True)
                    path.write_bytes(b"retained payload\n")
                elif remaining == "dangling-cron":
                    path = root / standalone.CRON_WRITER_PATH
                    path.parent.mkdir(parents=True)
                    path.symlink_to(root / "missing")
                elif remaining in ("dedicated-parent", "foreign-neighbor"):
                    path = root / "usr/lib/syswarden"
                    path.mkdir(parents=True)
                    if remaining == "foreign-neighbor":
                        (path / "administrator").write_bytes(b"preserve\n")
                script = function.replace("/usr/lib/syswarden", str(root / "usr/lib/syswarden"))
                script = script.replace("/candidate/inventory-candidate", str(root / "trusted-inventory"))
                script += f"\nPERSIST_ROOT='{root}'\nassert_standalone_payload_absent\n"
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, remaining is None, result.stderr)
                if remaining == "foreign-neighbor":
                    self.assertEqual((path / "administrator").read_bytes(), b"preserve\n")

    def test_absence_inventory_must_equal_the_original_trusted_witness(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        function = helper[helper.index("assert_standalone_payload_absent() {"):helper.index("assert_standalone_absent() {")]
        for mutation in ("missing", "changed", "truncated", "empty", "symlink", "missing-original"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                trusted = root / "trusted-inventory"
                persisted = root / "inventory-candidate"
                content = "".join(f"{root / name}\tfile\t{mode:o}\t0\t0\t{'a' * 64}\n"
                                  for name, mode in standalone.PAYLOAD_MODES.items())
                trusted.write_text(content)
                persisted.write_text(content)
                if mutation == "missing":
                    persisted.unlink()
                elif mutation == "changed":
                    persisted.write_text(content.replace("a" * 64, "b" * 64, 1))
                elif mutation == "truncated":
                    persisted.write_text(content.splitlines(keepends=True)[0])
                elif mutation == "empty":
                    persisted.write_text("")
                elif mutation == "symlink":
                    persisted.unlink()
                    persisted.symlink_to(trusted)
                elif mutation == "missing-original":
                    trusted.unlink()
                script = function.replace("/usr/lib/syswarden", str(root / "usr/lib/syswarden"))
                script = script.replace("/candidate/inventory-candidate", str(trusted))
                script += f"\nPERSIST_ROOT='{root}'\nassert_standalone_payload_absent\n"
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_every_ordered_step_is_required_and_native_contracts_do_not_change(self):
        original = deepcopy(lab.EXPECTED_SCENARIOS)
        events = [{"check": f"{standalone.SCENARIO}.{key}", "status": "pass"} for key in standalone.REQUIRED_CHECKS]
        standalone.validate_events(events)
        for index in range(len(events)):
            for changed in (events[:index] + events[index + 1:], events[:index] + [events[index]] + events[index:],
                            [*events[:index], {**events[index], "status": "fail"}, *events[index + 1:]]):
                with self.assertRaises(lab.LifecycleLabError):
                    standalone.validate_events(changed)
        with self.assertRaises(lab.LifecycleLabError):
            standalone.validate_events(list(reversed(events)))
        script = standalone.build_script()
        self.assertIn("standalone_initial", script)
        self.assertNotIn("initial) scenario_remove", script)
        self.assertEqual(lab.EXPECTED_SCENARIOS, original)
        result = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_initialization_opt_ins_cannot_reach_uninstall(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        uninstall = helper.split("uninstall_standalone() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("env -i", uninstall)
        self.assertIn("/opt/syswarden/bin/syswarden-cli uninstall", uninstall)
        self.assertNotIn("SYSWARDEN_PKG_INSTALL", uninstall)
        self.assertNotIn("SYSWARDEN_OFFLINE_QUALIFICATION", uninstall)
        self.assertNotIn("apk del", helper)
        self.assertNotIn("apk add", helper)

    def test_nested_assertion_failure_cannot_be_hidden_by_zero_exit(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        functions = helper[helper.index("record() {"):helper.index("assert_unregistered() {")]
        with tempfile.TemporaryDirectory() as directory:
            script = functions.replace("/results", directory) + f'''
FAILURES=0
RESULT_FILE='{directory}/events.tsv'
COMMAND_LOG='{directory}/commands.log'
nested() {{ record fail nested 'failure'; return 0; }}
required_step must-fail nested
'''
            result = subprocess.run(["sh", "-u", "-c", script], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((Path(directory) / "events.tsv").read_text().startswith("fail\t"))

    def test_v5_telemetry_wait_uses_current_schema_and_candidate_core(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        function = helper[helper.index("wait_for_standalone_telemetry() {"):helper.index("uninstall_standalone() {")]
        selector = lab.LIFECYCLE_SCRIPT.split("live_telemetry_contract_for_version() {", 1)[1].split("\n}\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            digest = "a" * 64
            (root / "inventory-candidate").write_text(f"/opt/syswarden/bin/syswarden-core\tfile\t750\t0\t0\t{digest}\n")
            for actual_digest, accepted in ((digest, True), ("b" * 64, False)):
                script = "live_telemetry_contract_for_version() {" + selector + "\n}\n" + function + f'''
EXPECTED_CANDIDATE_VERSION=5.00.0
PERSIST_ROOT='{root}'
attest_installed_core_process() {{ core_runtime_pid=123; core_runtime_identity=identity; core_runtime_sha256='{actual_digest}'; }}
live_telemetry_schema_valid() {{ [ "$2" = kpi-feed-v1 ]; }}
sleep() {{ return 1; }}
wait_for_standalone_telemetry
'''
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_real_restart_and_both_successful_invocations_are_mandatory(self):
        spec = next(item for item in lab.DEFAULT_PLATFORMS if item.cell_id == "APK-322")
        def snapshot(pid):
            return {"pid1_starttime_ticks": pid, "cron_main_pid": 2}
        boots = [{"invocation": invocation, "boot_exit_code": 0, "script_exit_code": 0,
                  "restart_state": marker, "pre_exec": snapshot(pid), "post_exec": snapshot(pid), "exec_security": {}}
                 for invocation, marker, pid in (("initial", "restart-one", 10), ("restart-one", "complete", 20))]
        # The existing laboratory owns detailed namespace/security validation.
        # Isolate this runner's additional orchestration requirements here.
        with patch.object(lab, "_validate_runtime_snapshot_evidence", side_effect=lambda value, *_: value), \
             patch.object(lab, "_validate_process_security_evidence"):
            standalone.validate_boots(boots, spec)
            for mutation in ("missing", "same-pid", "script-failed", "boot-failed", "missing-marker", "pid-changed-during-script"):
                changed = deepcopy(boots)
                if mutation == "missing":
                    changed.pop()
                elif mutation == "same-pid":
                    changed[1]["pre_exec"] = changed[1]["post_exec"] = snapshot(10)
                elif mutation == "script-failed":
                    changed[1]["script_exit_code"] = 1
                elif mutation == "boot-failed":
                    changed[1]["boot_exit_code"] = 1
                elif mutation == "missing-marker":
                    changed[1]["restart_state"] = "restart-one"
                else:
                    changed[1]["post_exec"] = snapshot(21)
                with self.subTest(mutation=mutation), self.assertRaises(lab.LifecycleLabError):
                    standalone.validate_boots(changed, spec)

    def test_retained_standalone_tree_requires_content_metadata_and_backup_identity(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        function = helper[helper.index("assert_standalone_recovery() {"):helper.index("assert_retained_data() {")]
        for mutation in ("none", "changed", "missing", "mode", "hardlink", "symlink", "extra-directory", "wrong-name", "public-parent"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                private = root / "private"
                saved = private / "pending"
                (saved / "bin").mkdir(parents=True)
                private.chmod(0o700)
                saved.chmod(0o750)
                (saved / "bin").chmod(0o750)
                (root / "results").mkdir()
                digest, inventory = hashlib.sha256(), []
                for relative in ("bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json"):
                    content = b'#!/bin/sh\n[ "$1" = --help ]\n' if relative.endswith("-cli") else relative.encode()
                    path = saved / relative
                    path.write_bytes(content)
                    mode = 0o640 if relative == "signatures.json" else 0o750
                    path.chmod(mode)
                    checksum = hashlib.sha256(content).hexdigest()
                    digest.update(f"{relative}\0{checksum}\n".encode())
                    inventory.append(f"/opt/syswarden/{relative}\tfile\t{mode:o}\t0\t0\t{checksum}\n")
                identity = saved.stat()
                final = private / f"standalone-payload-{digest.hexdigest()}-{identity.st_dev:x}-{identity.st_ino:x}"
                saved.rename(final)
                saved = final
                (root / "inventory-candidate").write_text("".join(inventory))
                victim = saved / "bin/syswarden-core"
                if mutation == "changed":
                    victim.write_bytes(b"changed")
                elif mutation == "missing":
                    victim.unlink()
                elif mutation == "mode":
                    victim.chmod(0o755)
                elif mutation == "hardlink":
                    os.link(victim, root / "hardlink")
                elif mutation == "symlink":
                    victim.rename(root / "original")
                    victim.symlink_to(root / "original")
                elif mutation == "extra-directory":
                    (saved / "extra").mkdir()
                elif mutation == "wrong-name":
                    saved.rename(private / (saved.name + "-wrong"))
                elif mutation == "public-parent":
                    private.chmod(0o755)
                script = function.replace("/var/backups/syswarden-retired-v1", str(private)).replace("/results", str(root / "results"))
                script += f'''
stat() {{ command stat "$@" | sed 's/^{os.getuid()}:{os.getgid()}:/0:0:/'; }}
hash_file() {{ sha256sum "$1" | cut -d ' ' -f 1; }}
PERSIST_ROOT='{root}'
assert_standalone_recovery
'''
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, mutation == "none", result.stderr)

    def test_native_execution_requires_opt_in_before_any_command(self):
        with tempfile.TemporaryDirectory() as directory:
            args = standalone.parser().parse_args(["--candidate", f"{directory}/candidate.apk",
                "--candidate-sha256", "a" * 64, "--image", "sha256:" + "b" * 64,
                "--alpine-version", "3.22", "--output", f"{directory}/output"])
            with patch.object(lab.CommandRunner, "run") as run:
                with self.assertRaises(lab.LifecycleLabError):
                    standalone.run(args)
                run.assert_not_called()
            self.assertFalse(args.output.exists())

    def test_absent_registration_requires_exact_native_exit_and_output(self):
        helper = Path(standalone.__file__).with_suffix(".sh").read_text()
        function = helper[helper.index("assert_unregistered() {"):helper.index("native_inventory() {")]
        with tempfile.TemporaryDirectory() as directory:
            for exit_code, output, accepted in ((1, "", True), (0, "", False), (2, "", False), (1, "query failure", False)):
                script = function.replace("/results", directory) + f'''
apk() {{ printf '%s' '{output}'; return {exit_code}; }}
assert_unregistered
'''
                result = subprocess.run(["sh", "-eu", "-c", script], capture_output=True)
                self.assertEqual(result.returncode == 0, accepted)

    def test_journal_retains_exact_failed_command_observations(self):
        class Delegate:
            def run(self, args, *, timeout, cwd):
                return lab.CommandResult(tuple(args), 17, "stdout\n", "stderr\n")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "commands.jsonl"
            runner = standalone.JournalRunner(Delegate(), path)
            observed = runner.run(("podman", "start", "fixture"), timeout=60)
            self.assertEqual(observed.returncode, 17)
            entry = json.loads(path.read_text())
            self.assertEqual(entry["args"], ["podman", "start", "fixture"])
            self.assertEqual((entry["exit_code"], entry["stdout"], entry["stderr"]), (17, "stdout\n", "stderr\n"))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
