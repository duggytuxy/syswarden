"""Synthetic migration build checks with no builds or package execution."""

import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_migration_build as build
else:
    import v5_migration_build as build


COMMIT = "a" * 40
BASELINE = "go1.26.12"
NAMES = ("syswarden-cli", "syswarden-core", "syswarden-tui")
SETTINGS = {
    "-buildmode": "pie", "-compiler": "gc", "-trimpath": "true", "CGO_ENABLED": "0",
    "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "vcs": "git",
    "vcs.revision": COMMIT, "vcs.time": "2023-11-14T22:13:20Z", "vcs.modified": "false",
}


def elf(name, *, static_apk=False):
    # Only the fixed headers and an identifying label. No machine code.
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQ", header, 16, 2 if static_apk else 3, 62, 1, 0x1078, 64)
    struct.pack_into("<HHH", header, 52, 64, 56, 1)
    size = 120 + len(name)
    return bytes(header) + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0, size, size, 4096) + name.encode()


class MigrationBuildTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.binaries = self.root / "opt/syswarden/bin"
        self.binaries.mkdir(parents=True)
        self.pins = {}
        for name in NAMES:
            self.write(name, elf(name))
        self.commit_row = f"{COMMIT}:1700000000\n".encode()
        self.fixture(BASELINE)
        self.observed = []
        self.reader = patch.object(build.verifier, "capture", side_effect=self.capture)
        self.reader.start()
        self.addCleanup(self.reader.stop)
        committed = patch.object(build.delivery, "_committed", side_effect=self.committed)
        committed.start()
        self.addCleanup(committed.stop)

    def write(self, name, data):
        path = self.binaries / name
        path.write_bytes(data)
        path.chmod(0o750)
        self.pins[name] = hashlib.sha256(data).hexdigest()

    def fixture(self, version):
        directive = "go " + version[2:] + "\n"
        uses = "".join(f"\t./src/core/{name}\n" for name in NAMES)
        self.source = {"go.work": directive + "\nuse (\n" + uses + ")\n"}
        for path, module in build.MODULES.items():
            self.source[path] = f"module {module}\n\n{directive}\nrequire (\n\tgo.yaml.in/yaml/v3 v3.0.4\n)\n"
        self.metadata = {
            name: {"GoVersion": version, "Path": name, "Main": {"Path": name},
                   "Settings": [{"Key": key, "Value": value} for key, value in SETTINGS.items()]}
            for name in NAMES
        }

    def committed(self, repository, commit, path):
        self.assertEqual((repository, commit), (self.root, COMMIT))
        return self.source[path].encode()

    def capture(self, command, env, *, timeout):
        self.assertEqual(timeout, 30)
        if command[0] == "git":
            self.assertIn(COMMIT, command)
            self.assertIn("--no-replace-objects", command)
            self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
            if "log" in command:
                raw = self.commit_row
            else:
                self.assertIn("ls-tree", command)
                raw = b"".join(path.encode() + b"\0" for path in self.source)
        else:
            self.assertEqual(command[:-1], ["go", "version", "-m", "-json"])
            self.assertEqual(env["GOTOOLCHAIN"], "local")
            for key in ("GOENV", "GOWORK", "GOPROXY", "GOTELEMETRY"):
                self.assertEqual(env[key], "off")
            self.assertEqual(Path(command[-1]).parent, Path(f"/proc/{os.getpid()}/fd"))
            name = Path(command[-1]).read_bytes()[120:].decode()
            self.observed.append(name)
            raw = json.dumps(self.metadata[name]).encode()
        return build.verifier.VerifierProcessResult(0, raw, b"")

    def check(self, version=BASELINE, commit=COMMIT, *, static_apk=False):
        return build.check_build(self.root, commit, self.root, self.pins, version,
                                 static_apk=static_apk,
                                 attempted_ms=1700000000000, source_date_epoch=1700000000)

    def reject(self, *args, **kwargs):
        with self.assertRaisesRegex(ValueError, "^migration build binding rejected$"):
            self.check(*args, **kwargs)

    def test_static_profile_requires_exec_headers_no_loader_and_exe_metadata(self):
        self.reject(static_apk=True)
        self.reject(static_apk=1)
        self.assertEqual(self.observed, [])
        for name in NAMES:
            self.write(name, elf(name, static_apk=True))
        self.reject()
        self.reject(static_apk=True)
        for name in NAMES:
            for setting in self.metadata[name]["Settings"]:
                if setting["Key"] == "-buildmode":
                    setting["Value"] = "exe"
        self.check(static_apk=True)
        self.assertEqual(self.observed[-3:], list(NAMES))
        for kind in (2, 3):
            with self.subTest(segment=kind):
                header = bytearray(elf(NAMES[0], static_apk=True))
                struct.pack_into("<H", header, 56, 2)
                header[120:120] = struct.pack("<IIQQQQQQ", kind, 4, 0, 0, 0, 1, 1, 1)
                self.write(NAMES[0], header)
                self.observed.clear()
                self.reject(static_apk=True)
                self.assertEqual(self.observed, [])

    def test_attempt_cannot_predate_source(self):
        for at in (1699999999999, True, 253402300800000):
            with self.subTest(at=at), self.assertRaises(ValueError):
                build.check_build(self.root, COMMIT, self.root, self.pins, BASELINE,
                                  attempted_ms=at, source_date_epoch=1700000000)

    def test_header_epoch_must_be_the_commit_epoch(self):
        for epoch in (1699999999, 1700000001, True, 1700000000.0):
            with self.subTest(epoch=epoch), self.assertRaises(ValueError):
                build.check_build(self.root, COMMIT, self.root, self.pins, BASELINE,
                                  attempted_ms=1700000100000, source_date_epoch=epoch)

    def test_exact_baseline_and_individually_pinned_evaluation(self):
        for version in (BASELINE, "go1.27.0", "go1.27.11"):
            self.fixture(version)
            self.observed.clear()
            self.assertIsNone(self.check(version))
            self.assertEqual(self.observed, list(NAMES))
        for version in ("go1.26.11", "go1.26.13", "go1.27", "go1.27.01", "go1.27.x",
                        "go1.27.1rc1", "go1.28.0", "1.27.1", None):
            with self.subTest(version=version):
                self.reject(version)
        self.metadata[NAMES[-1]]["GoVersion"] = "go1.27.12"
        self.reject("go1.27.11")
        self.reject(BASELINE)

    def test_commit_and_all_module_pins_must_match(self):
        for commit in ("HEAD", "0" * 40, COMMIT.upper()):
            self.reject(commit=commit)
        with patch.object(self, "commit_row", b"b" * 40 + b":1700000000\n"):
            self.reject()
        with patch.object(self, "commit_row", COMMIT.encode() + b":1700000001\n"):
            self.reject()
        for path in tuple(self.source):
            original = self.source[path]
            for data in (original.replace("1.26.12", "1.27.1"), original + "go 1.26.12\n",
                         original + "toolchain go1.27.1\n", ""):
                with self.subTest(path=path):
                    self.source[path] = data
                    self.reject()
            self.source[path] = original
        self.source["extra/go.mod"] = self.source["scripts/gosecscan/go.mod"]
        self.reject()
        del self.source["extra/go.mod"]
        self.source["scripts/gosecscan/go.mod"] = self.source["scripts/versionctl/go.mod"]
        self.reject()

    def test_build_paths_compiler_and_every_required_setting(self):
        for name in NAMES:
            for field, value in (("Path", "another"), ("Main", {"Path": "another"}),
                                 ("GoVersion", "go1.27.1"), ("Main", {"Path": name, "Replace": {}})):
                with self.subTest(name=name, field=field):
                    self.fixture(BASELINE)
                    self.metadata[name][field] = value
                    self.reject()
        for key in SETTINGS:
            with self.subTest(setting=key):
                self.fixture(BASELINE)
                rows = self.metadata[NAMES[0]]["Settings"]
                item = next(row for row in rows if row["Key"] == key)
                rows.remove(item)
                self.reject()
                rows.append(dict(item, Value="wrong"))
                self.reject()
                rows.append(item)
                self.reject()
        self.fixture(BASELINE)
        self.metadata[NAMES[1]]["Settings"].append({"Key": "vcs.extra", "Value": "git"})
        self.reject()

    def test_review_pins_and_elf_headers_precede_inspection(self):
        name = NAMES[0]
        for offset, value in ((0, 0), (4, 1), (5, 2), (7, 9), (16, 2), (18, 0),
                              (25, 0), (56, 65), (68, 4), (96, 255)):
            with self.subTest(offset=offset):
                data = bytearray(elf(name))
                data[offset] = value
                self.write(name, data)
                self.reject()
        self.write(name, elf(name))
        with patch.object(build.files, "MAX_BINARY_BYTES", 119):
            self.reject()
        for value in ("0" * 64, "A" * 64, self.pins[NAMES[1]]):
            self.pins[name] = value
            self.reject()
        del self.pins[name]
        self.reject()
        self.assertEqual(self.observed, [])

    def test_private_regular_binaries_without_links_only(self):
        target = self.binaries / NAMES[0]
        self.root.chmod(0o755)
        self.reject()
        self.root.chmod(0o700)
        target.chmod(0o640)
        self.reject()
        target.chmod(0o750)
        other = self.root / "other"
        os.link(target, other)
        self.reject()
        target.unlink()
        target.symlink_to(other)
        self.reject()
        target.unlink()
        os.mkfifo(target)
        self.reject()
        target.unlink()
        other.rename(target)
        real = self.root / "directory"
        self.binaries.rename(real)
        self.binaries.symlink_to(real)
        self.reject()

    def test_mutation_of_earlier_binary_during_later_inspection(self):
        inspect = build._check_metadata

        def mutate(fd, name, *args, **kwargs):
            if name == NAMES[-1]:
                path = self.binaries / NAMES[0]
                path.write_bytes(path.read_bytes() + b"changed")
            inspect(fd, name, *args, **kwargs)

        with patch.object(build, "_check_metadata", side_effect=mutate):
            self.reject()
        self.assertEqual(self.observed, list(NAMES))

    def test_verifier_failure_and_diagnostics_are_redacted(self):
        response = build.verifier.VerifierProcessResult(1, b"", b"private diagnostic")
        with patch.object(build.verifier, "capture", return_value=response):
            self.reject()
        failure = build.verifier.VerifierProcessError("private")
        with patch.object(build.verifier, "capture", side_effect=failure):
            self.reject()


if __name__ == "__main__":
    unittest.main()
