"""Offline regression fixtures for the v5 source review."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import v5_source_review as source
else:
    import v5_source_review as source


SETUP = b"        uses: actions/setup-go@" + b"a" * 40 + b"\n        with:\n"


class SourceFixture(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, stderr=subprocess.PIPE, timeout=15,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "Test",
                 "GIT_AUTHOR_EMAIL": "test@example.invalid", "GIT_COMMITTER_NAME": "Test",
                 "GIT_COMMITTER_EMAIL": "test@example.invalid",
                 "GIT_AUTHOR_DATE": "1700000000 +0000", "GIT_COMMITTER_DATE": "1700000000 +0000"},
        ).decode().strip()

    def commit(self, *parents):
        self.git("add", "-A")
        tree = self.git("write-tree")
        return self.git("commit-tree", tree, *(arg for oid in parents for arg in ("-p", oid)), "-m", "Fixture")

    def write(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def pins(self, version):
        for name in source.MODULES:
            self.write(name, b"go " + version + b"\n")
        for name, count in source.WORKFLOWS.items():
            data = (SETUP + b"          go-version: '" + version + b"'\n") * count
            if name.endswith("/package.yml"):
                data += b"\n".join(source._package_compiler(version)) + b"\n"
            self.write(name, data)
        self.write(source.BUILDER, b"\n".join(source._local_compiler(version)) + b"\n")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.git("init", "--quiet", "--object-format=sha1")
        self.pins(b"1.26.12")
        self.write("scripts/ci/package_variant_metadata.sh", b"fixture")
        self.write("former", b"before")
        self.base = self.commit()


class SourceReviewTests(SourceFixture):
    def review(self, commit, version="1.26.12"):
        return source.review(self.repo, self.base, commit, version)

    def test_inventory_uses_only_committed_bytes_and_modes(self):
        (self.repo / "former").unlink()
        self.write("new", b"new")
        (self.repo / source.BUILDER).chmod(0o755)
        candidate = self.commit(self.base)
        report = self.review(candidate)
        self.assertEqual(report["changes"], {"added": 1, "removed": 1, "modified": 1})
        self.assertTrue(report["toolchain_inputs_changed"])
        self.assertEqual(report["purpose"], "impact-review-only")
        self.assertNotIn("former", json.dumps(report))
        self.write("new", b"unrelated edit")
        self.write("extensions/retired", b"not committed to the reviewed tree")
        self.git("add", "-A")
        self.assertEqual(self.review(candidate), report)

    def test_committed_retirement_cannot_be_hidden_by_clean_worktree(self):
        name = "src/fixture.go"
        path = self.write(name, b"abuse" + b"ipdb")
        candidate = self.commit(self.base)
        path.write_bytes(b"clean")
        self.git("add", "-A")
        with self.assertRaises(ValueError):
            self.review(candidate)
        path = self.write("extensions/old", b"retired")
        candidate = self.commit(self.base)
        path.unlink()
        with self.assertRaises(ValueError):
            self.review(candidate)

    def test_lineage_and_missing_entries(self):
        unchanged = self.commit(self.base)
        self.write("note", b"change")
        first = self.commit(self.base)
        for candidate in (unchanged, self.commit(), self.commit(first),
                          self.commit(self.base, first), "HEAD", first[:12], self.base):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                self.review(candidate)
        (self.repo / "work-link").symlink_to("note")
        with self.assertRaises(ValueError):
            self.review(self.commit(self.base))
        (self.repo / "work-link").unlink()
        (self.repo / "go.work").unlink()
        with self.assertRaises(ValueError):
            self.review(self.commit(self.base))

    def test_pin_transition_rechecks_each_consumer(self):
        self.pins(b"1.27.1")
        candidate = self.commit(self.base)
        with self.assertRaises(ValueError):
            self.review(candidate)
        report = self.review(candidate, "1.27.1")
        self.assertTrue(report["toolchain_inputs_changed"])
        self.assertEqual(report["candidate"], candidate)
        for name, data in (
            ("other/go.mod", b"go 1.27.1\n"),
            ("docs/AGENTS.md", b"private"),
            (".github/workflows/unpinned.yml", SETUP),
            (".github/workflows/auto-versioning.yml", SETUP * 2 + b"          go-version: '1.27.1'\n"),
            (".github/workflows/auto-versioning.yml", SETUP + b"          cache: false\n          go-version: '1.27.1'\n"),
            ("go.work", b"go 1.27.1\ntoolchain go1.27.2\n"),
            ("scripts/gosecscan/go.mod", b"go 1.26.12\n"),
            (".github/workflows/security-audit.yml", b"go-version: '1.27.1'\n" * 3),
            (".github/workflows/package.yml", b"go-version: '1.27.1'\n"),
            (".github/workflows/unknown.yml", b"go-version: '1.26.12'\n"),
            (source.BUILDER, b"GOTOOLCHAIN=go1.27.1 go env GOROOT\n"),
        ):
            with self.subTest(name=name):
                path = self.write(name, data)
                with self.assertRaises(ValueError):
                    self.review(self.commit(self.base), "1.27.1")
                path.unlink()
                self.pins(b"1.27.1")

    def test_compiler_trial_keeps_local_selection_and_all_three_build_environments(self):
        root = Path(__file__).resolve().parents[2]
        # A compiler-only candidate must also be able to run this test.
        baseline = (root / "go.work").read_bytes().split()[1]
        trial = b"1.27.1" if baseline != b"1.27.1" else b"1.26.12"
        for name in (source.BUILDER, ".github/workflows/package.yml"):
            # Start from the actual package builder and workflow.
            original = (root / name).read_bytes()
            candidate = source._repin(name, original, baseline, trial)
            source._toolchain(name, candidate, trial)
            self.assertEqual(source._repin(name, candidate, trial, baseline), original)
            for marker in (b"GOTOOLCHAIN", b"GOENV", b"GOEXPERIMENT", b"GOVERSION"):
                for index, line in enumerate(candidate.splitlines(keepends=True)):
                    if marker not in line:
                        continue
                    for replacement in (b"", b"# " + line, line * 2, line.replace(marker, b"IGNORED")):
                        lines = candidate.splitlines(keepends=True)
                        lines[index] = replacement
                        with self.subTest(name=name, line=index), self.assertRaises(ValueError):
                            source._toolchain(name, b"".join(lines), trial)
            with self.assertRaises(ValueError):
                source._toolchain(name, candidate + b"\nexport GOTOOLCHAIN=auto\n", trial)

    def test_squash_rechecks_content_modes_and_lineage(self):
        self.write("former", b"intermediate")
        first = self.commit(self.base)
        self.write("former", b"reviewed")
        reviewed = self.commit(first)
        merged = self.commit(self.base)
        other = self.commit()
        later = self.commit(merged)
        args = ["--repository", str(self.repo), "--base", self.base,
                "--candidate", merged, "--go-version", "1.26.12", "--reviewed-head", reviewed]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(source.main(args), 0)
        record = json.loads(out.getvalue())
        self.assertEqual(record["merged"], self.review(merged))
        self.assertEqual(record["reviewed_head"], reviewed)
        self.assertEqual(record["tree"], self.git("rev-parse", reviewed + "^{tree}"))
        self.assertIs(record["release_acceptance"], False)
        (self.repo / "former").chmod(0o755)
        changed_mode = self.commit(self.base)
        self.write("former", b"reviewed")
        for head in (first, merged, self.base, other, later, changed_mode, "HEAD"):
            out = io.StringIO()
            with (self.subTest(head=head), contextlib.redirect_stdout(out),
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(source.main([*args[:-1], head]), 1)
                self.assertEqual(out.getvalue(), "")

    def test_compiler_trial_and_return_check_every_byte(self):
        self.pins(b"1.27.1")
        trial = self.commit(self.base)
        self.pins(b"1.26.12")
        restored = self.commit(trial)
        args = ["--repository", str(self.repo), "--base", self.base,
                "--candidate", trial, "--go-version", "1.27.1",
                "--baseline-go-version", "1.26.12", "--rollback", restored]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(source.main(args), 0)
        record = json.loads(out.getvalue())
        self.assertIs(record["release_acceptance"], False)
        self.assertEqual(record["restored_tree"], self.git("rev-parse", self.base + "^{tree}"))
        self.assertEqual(record["trial"]["changes"], {"modified": 19})
        self.assertEqual(record["restored"]["candidate"], restored)
        self.write("former", b"unreviewed")
        changed = self.commit(trial)
        self.write("former", b"before")
        for invalid in (args[:-2], [*args[:8], *args[10:]], [*args, "--reviewed-head", changed],
                        [*args, "--rollback", restored], [*args[:-1], self.base],
                        [*args[:-1], changed], [*args[:9], "1.26.11", *args[10:]]):
            out = io.StringIO()
            with (self.subTest(args=invalid), contextlib.redirect_stdout(out),
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(source.main(invalid), 1)
                self.assertEqual(out.getvalue(), "")

    def test_compiler_trial_cannot_hide_a_temporary_change(self):
        for name in ("former", "go.work", source.BUILDER,
                     ".github/workflows/package.yml", ".github/workflows/security-audit.yml"):
            self.pins(b"1.27.1")
            path = self.repo / name
            original = path.read_bytes()
            for mode_only in (True, False):
                with self.subTest(name=name, mode=mode_only):
                    if mode_only:
                        path.chmod(0o755)
                    else:
                        path.write_bytes(original + b"\n# unrelated edit\n")
                    trial = self.commit(self.base)
                    path.chmod(0o644)
                    path.write_bytes(original)
                    self.pins(b"1.26.12")
                    restored = self.commit(trial)
                    with self.assertRaises(ValueError):
                        source.compare_return(self.repo, self.base, trial, "1.27.1", "1.26.12", restored)
                    self.pins(b"1.27.1")

    def test_malformed_or_oversized_inventory_never_emits_a_partial_report(self):
        self.write("private-name", b"private-content")
        candidate = self.commit(self.base)
        args = ["--repository", str(self.repo), "--base", self.base,
                "--candidate", candidate, "--go-version", "1.26.12"]
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            for option, value in zip(args[::2], args[1::2]):
                self.assertEqual(source.main([*args, option, value]), 1)
        for limit in ("MAX_FILE", "MAX_BYTES", "MAX_FILES", "MAX_COMMIT"):
            out, err = io.StringIO(), io.StringIO()
            with (mock.patch.object(source, limit, 1),
                  contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
                self.assertEqual(source.main(args), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("private", err.getvalue())
        oid = "a" * 40
        entry = {"one": ("100644", oid, 3)}
        for invalid in (b"", (oid + " blob 3\nab\n").encode(), (oid + " blob 3\nabc\nx").encode()):
            with mock.patch.object(source, "_git", return_value=invalid), self.assertRaises(ValueError):
                list(source._blobs(self.repo, entry))


if __name__ == "__main__":
    unittest.main()
