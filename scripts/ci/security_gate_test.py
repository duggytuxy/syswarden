#!/usr/bin/env python3
"""Unit tests for the fail-closed security baseline gate."""

from __future__ import annotations

import collections
import hashlib
import json
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import security_gate


class GosecGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.report = self.root / "report.json"
        self.baseline = self.root / "baseline.json"
        self.scan_name = "linux-example"
        self.tool_version = "v2.31.0"
        self.tool_binary = self.root / "gosec"
        self.base_ref = ""
        self.log = self.root / "gosec.log"
        self.expected_inventory = collections.Counter({"src/example.go": 1})

    def issue(self, line: str = "12") -> dict[str, object]:
        return {
            "rule_id": "G402",
            "severity": "HIGH",
            "confidence": "HIGH",
            "file": str(self.root / "src/example.go"),
            "line": line,
            "details": "TLS setting",
            "code": f"{line}: client := insecureClient()\n",
        }

    def write_report(
        self,
        issues: list[dict[str, object]],
        files: int = 1,
        errors: dict[str, object] | None = None,
    ) -> None:
        self.report.write_text(
            json.dumps(
                {
                    "Stats": {
                        "files": files,
                        "lines": 10,
                        "nosec": 0,
                        "found": len(issues),
                    },
                    "Issues": issues,
                    "Golang errors": errors or {},
                }
            ),
            encoding="utf-8",
        )
        checked_files = max(files, 1)
        self.log.write_text(
            "".join(
                f"[gosec] Checking file: {self.root / 'src/example.go'}\n"
                for _ in range(checked_files)
            ),
            encoding="utf-8",
        )

    def write_baseline(self, issues: list[dict[str, object]]) -> None:
        records = [security_gate.issue_record(item, self.root) for item in issues]
        self.baseline.write_text(
            json.dumps(
                {
                    "schema_version": 3,
                    "baseline_commit": "0" * 40,
                    "gosec_version": self.tool_version,
                    "scans": {
                        self.scan_name: {
                            "module": "src",
                            "goos": "linux",
                            "goarch": "amd64",
                            "cgo_enabled": "0",
                            "issues": records,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

    def check(self) -> int:
        with (
            mock.patch.object(
                security_gate, "validate_baseline_metadata", return_value=None
            ),
            mock.patch.object(
                security_gate, "gosec_binary_version", return_value=self.tool_version
            ),
            mock.patch.object(
                security_gate,
                "expected_gosec_inventory",
                return_value=self.expected_inventory,
            ),
        ):
            return security_gate.check_gosec(
                self.report,
                self.baseline,
                self.root,
                self.scan_name,
                self.tool_binary,
                self.base_ref,
                "linux",
                "amd64",
                "0",
                "src",
                self.log,
            )

    def test_reviewed_finding_passes_after_line_move(self) -> None:
        self.write_report([self.issue(line="99")])
        self.write_baseline([self.issue(line="12")])
        self.assertEqual(self.check(), 0)

    def test_source_fingerprint_preserves_string_literal_whitespace(self) -> None:
        one_space = self.issue()
        one_space["code"] = '12: value := "a b"\n'
        two_spaces = self.issue()
        two_spaces["code"] = '99: value := "a  b"\n'
        first = security_gate.issue_record(one_space, self.root)["code_sha256"]
        second = security_gate.issue_record(two_spaces, self.root)["code_sha256"]
        self.assertNotEqual(first, second)

    def test_resolved_finding_requires_same_candidate_baseline_reduction(self) -> None:
        self.write_report([])
        self.write_baseline([self.issue()])
        self.assertEqual(self.check(), 1)

    def test_new_finding_fails(self) -> None:
        self.write_report([self.issue()])
        self.write_baseline([])
        self.assertEqual(self.check(), 1)

    def test_duplicate_finding_cannot_be_hidden_by_a_set(self) -> None:
        self.write_report([self.issue("12"), self.issue("13")])
        self.write_baseline([self.issue()])
        self.assertEqual(self.check(), 1)

    def test_identical_gosec_emission_at_same_location_is_deduplicated(self) -> None:
        issue = self.issue()
        self.write_report([issue, dict(issue)])
        self.write_baseline([issue])
        self.assertEqual(self.check(), 0)

    def test_only_exact_physical_duplicates_are_deduplicated(self) -> None:
        issue = self.issue()
        moved = self.issue("13")
        self.assertEqual(
            len(security_gate.unique_report_issues([issue, dict(issue)], self.root)),
            1,
        )
        self.assertEqual(
            len(security_gate.unique_report_issues([issue, moved], self.root)),
            2,
        )

    def test_empty_or_partial_scan_fails(self) -> None:
        self.write_report([], files=0)
        self.write_baseline([])
        with self.assertRaises(ValueError):
            self.check()

    def test_stats_found_must_match_raw_issue_inventory(self) -> None:
        issue = self.issue()
        self.write_report([issue])
        report = json.loads(self.report.read_text(encoding="utf-8"))
        report["Stats"]["found"] = 2
        self.report.write_text(json.dumps(report), encoding="utf-8")
        self.write_baseline([issue])
        with self.assertRaisesRegex(ValueError, "raw issue inventory"):
            self.check()

    def test_canonical_gosec_sections_and_types_are_required(self) -> None:
        self.write_report([])
        self.write_baseline([])
        canonical = json.loads(self.report.read_text(encoding="utf-8"))
        mutations = (
            lambda value: value.pop("Golang errors"),
            lambda value: value.__setitem__("Golang errors", []),
            lambda value: value.pop("Issues"),
            lambda value: value.__setitem__("Issues", {}),
            lambda value: value.pop("Stats"),
            lambda value: value.__setitem__("Stats", []),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                report = json.loads(json.dumps(canonical))
                mutate(report)
                self.report.write_text(json.dumps(report), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.check()

    def test_stats_fields_are_present_non_negative_integers(self) -> None:
        self.write_report([])
        self.write_baseline([])
        canonical = json.loads(self.report.read_text(encoding="utf-8"))
        for field in ("files", "lines", "nosec", "found"):
            for value in (None, "0", -1, True):
                with self.subTest(field=field, value=value):
                    report = json.loads(json.dumps(canonical))
                    report["Stats"][field] = value
                    self.report.write_text(json.dumps(report), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "non-negative integer"):
                        self.check()

    def test_gosec_issue_entries_must_be_objects(self) -> None:
        self.write_report([])
        report = json.loads(self.report.read_text(encoding="utf-8"))
        report["Issues"] = ["not-an-object"]
        report["Stats"]["found"] = 1
        self.report.write_text(json.dumps(report), encoding="utf-8")
        self.write_baseline([])
        with self.assertRaisesRegex(ValueError, "issues must be objects"):
            self.check()

    def test_unreviewed_scan_inventory_growth_fails(self) -> None:
        self.write_report([], files=2)
        self.write_baseline([])
        with self.assertRaises(ValueError):
            self.check()

    def test_go_loading_error_fails(self) -> None:
        self.write_report([], errors={"example": "package failed to load"})
        self.write_baseline([])
        self.assertEqual(self.check(), 1)

    def test_fatal_ssa_diagnostic_fails_closed(self) -> None:
        self.log.write_text(
            "Error building the SSA representation of package: package has type errors\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_log(self.log)

    def test_normal_gosec_progress_log_passes(self) -> None:
        self.log.write_text(
            f"[gosec] Checking file: {self.root / 'src/example.go'}\n",
            encoding="utf-8",
        )
        security_gate.validate_gosec_log(self.log)

    def test_log_without_checked_files_fails_closed(self) -> None:
        self.log.write_text("[gosec] Checking package: main\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_log(self.log)

    def test_legitimate_file_removal_needs_no_static_count_baseline(self) -> None:
        remaining = collections.Counter({"src/remaining.go": 1})
        security_gate.validate_gosec_file_inventory(1, remaining, remaining)

    def test_same_count_path_substitution_fails_closed(self) -> None:
        actual = collections.Counter({"src/substitute.go": 1})
        expected = collections.Counter({"src/expected.go": 1})
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_file_inventory(1, actual, expected)

    def test_missing_duplicate_scan_fails_closed(self) -> None:
        actual = collections.Counter({"src/example.go": 1})
        expected = collections.Counter({"src/example.go": 2})
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_file_inventory(1, actual, expected)

    def test_unexpected_duplicate_scan_fails_closed(self) -> None:
        actual = collections.Counter({"src/example.go": 2})
        expected = collections.Counter({"src/example.go": 1})
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_file_inventory(2, actual, expected)

    def test_stats_and_log_inventory_mismatch_fails_closed(self) -> None:
        inventory = collections.Counter({"src/example.go": 1})
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_file_inventory(2, inventory, inventory)

    def test_expected_inventory_matches_go_list_test_multiset(self) -> None:
        module = self.root / "src"
        module.mkdir()
        generated = self.root / "cache" / "testmain.go"
        stream = "".join(
            json.dumps(document)
            for document in (
                {"Dir": str(module), "GoFiles": ["example.go"]},
                {
                    "Dir": str(module),
                    "GoFiles": ["example.go", "example_test.go"],
                },
                {"Dir": str(generated.parent), "GoFiles": [generated.name]},
            )
        )
        with mock.patch.object(
            security_gate.subprocess,
            "run",
            return_value=mock.Mock(stdout=stream, stderr=""),
        ):
            inventory = security_gate.expected_gosec_inventory(
                self.root, "src", "linux", "amd64", "0"
            )
        self.assertEqual(
            inventory,
            collections.Counter(
                {"src/example.go": 2, "src/example_test.go": 1}
            ),
        )

    def test_tool_version_mismatch_fails_closed(self) -> None:
        self.write_report([])
        self.write_baseline([])
        with (
            mock.patch.object(
                security_gate, "validate_baseline_metadata", return_value=None
            ),
            mock.patch.object(
                security_gate, "gosec_binary_version", return_value="v0.0.0"
            ),
            self.assertRaises(ValueError),
        ):
            security_gate.check_gosec(
                self.report,
                self.baseline,
                self.root,
                self.scan_name,
                self.tool_binary,
                self.base_ref,
                "linux",
                "amd64",
                "0",
                "src",
                self.log,
            )

    def test_scan_identity_mismatch_fails_closed(self) -> None:
        self.write_report([])
        self.write_baseline([])
        with (
            mock.patch.object(
                security_gate, "validate_baseline_metadata", return_value=None
            ),
            mock.patch.object(
                security_gate, "gosec_binary_version", return_value=self.tool_version
            ),
        ):
            with self.assertRaises(ValueError):
                security_gate.check_gosec(
                    self.report,
                    self.baseline,
                    self.root,
                    self.scan_name,
                    self.tool_binary,
                    self.base_ref,
                    "darwin",
                    "amd64",
                    "0",
                    "src",
                    self.log,
                )
            with self.assertRaises(ValueError):
                security_gate.check_gosec(
                    self.report,
                    self.baseline,
                    self.root,
                    self.scan_name,
                    self.tool_binary,
                    self.base_ref,
                    "linux",
                    "amd64",
                    "0",
                    "src/other",
                    self.log,
                )

    def test_baseline_evolution_cannot_add_reviewed_findings(self) -> None:
        previous = {
            "schema_version": 3,
            "baseline_commit": "0" * 40,
            "gosec_version": self.tool_version,
            "scans": {
                self.scan_name: {
                    "module": "src",
                    "goos": "linux",
                    "goarch": "amd64",
                    "cgo_enabled": "0",
                    "issues": [],
                }
            },
        }
        current = json.loads(json.dumps(previous))
        current["scans"][self.scan_name]["issues"] = [
            security_gate.issue_record(self.issue(), self.root)
        ]
        with self.assertRaises(ValueError):
            security_gate.validate_gosec_evolution(current, previous)

    def test_scanner_upgrade_preserves_the_entire_empty_baseline(self) -> None:
        for old, new in (("v2.28.0", "v2.30.0"), ("v2.30.0", "v2.31.0")):
            with self.subTest(old=old, new=new):
                self.check_scanner_upgrade(old, new)

    def check_scanner_upgrade(self, source: str, target: str) -> None:
        self.write_baseline([])
        current = json.loads(self.baseline.read_text(encoding="utf-8"))
        current["gosec_version"] = target
        previous = {**current, "gosec_version": source}
        security_gate.validate_gosec_evolution(current, previous)
        security_gate.validate_gosec_evolution(current, current)

        self.write_baseline([self.issue()])
        with_findings = json.loads(self.baseline.read_text(encoding="utf-8"))
        with_findings["gosec_version"] = target
        previous_with_findings = {**with_findings, "gosec_version": source}
        changed_scan = {**current["scans"][self.scan_name], "goarch": "386"}
        mutations = (
            ("downgrade", current, previous),
            ("unreviewed source", {**previous, "gosec_version": "v2.29.0"}, current),
            ("unreviewed target", previous, {**current, "gosec_version": "v2.32.0"}),
            ("changed anchor", previous, {**current, "baseline_commit": "f" * 40}),
            ("changed policy", previous, {**current, "policy": "changed"}),
            ("removed scan", previous, {**current, "scans": {}}),
            ("changed scan", previous, {**current, "scans": {self.scan_name: changed_scan}}),
            ("added findings", previous, with_findings),
            ("removed findings", previous_with_findings, current),
            ("carried findings", previous_with_findings, with_findings),
        )
        for name, old, candidate in mutations:
            with self.subTest(name=name), self.assertRaises(ValueError):
                security_gate.validate_gosec_evolution(candidate, old)

    def test_scanner_upgrade_cannot_skip_a_reviewed_transition(self) -> None:
        self.write_baseline([])
        current = json.loads(self.baseline.read_text(encoding="utf-8"))
        previous = {**current, "gosec_version": "v2.28.0"}
        with self.assertRaisesRegex(ValueError, "unreviewed gosec version transition"):
            security_gate.validate_gosec_evolution(current, previous)

    def retirement_baselines(self) -> tuple[dict[str, object], dict[str, object]]:
        retained_issue = security_gate.issue_record(self.issue(), self.root)
        previous: dict[str, object] = {
            "schema_version": 3,
            "baseline_commit": "0" * 40,
            "gosec_version": self.tool_version,
            "scans": {
                self.scan_name: {
                    "module": "src",
                    "goos": "linux",
                    "goarch": "amd64",
                    "cgo_enabled": "0",
                    "issues": [retained_issue],
                },
                **{
                    name: {**identity, "issues": []}
                    for name, identity in security_gate.GOSEC_RETIRED_SCAN_IDENTITIES.items()
                },
            },
        }
        current = json.loads(json.dumps(previous))
        for name in security_gate.GOSEC_RETIRED_SCAN_IDENTITIES:
            del current["scans"][name]
        current["retired_scan_transition"] = (
            security_gate.GOSEC_RETIRED_SCAN_TRANSITION_ID
        )
        return previous, current

    def test_exact_v4030_linux_only_scan_retirement_passes(self) -> None:
        previous, current = self.retirement_baselines()
        security_gate.validate_gosec_evolution(current, previous)

    def test_v4030_scan_retirement_mutations_fail_closed(self) -> None:
        previous, current = self.retirement_baselines()
        missing_transition = json.loads(json.dumps(current))
        missing_transition.pop("retired_scan_transition")

        partial_retirement = json.loads(json.dumps(current))
        partial_retirement["scans"]["freebsd-cli"] = previous["scans"][
            "freebsd-cli"
        ]

        renamed_scan = json.loads(json.dumps(current))
        renamed_scan["scans"]["linux-renamed"] = renamed_scan["scans"].pop(
            self.scan_name
        )

        extra_previous_scan = json.loads(json.dumps(previous))
        extra_previous_scan["scans"]["linux-extra"] = {
            "module": "src/extra",
            "goos": "linux",
            "goarch": "amd64",
            "cgo_enabled": "0",
            "issues": [],
        }

        fingerprint_drift = json.loads(json.dumps(current))
        fingerprint_drift["scans"][self.scan_name]["issues"][0][
            "code_sha256"
        ] = "f" * 64

        identity_previous = json.loads(json.dumps(previous))
        identity_previous["scans"]["freebsd-cli"]["goos"] = "linux"

        mutations = (
            ("missing transition", previous, missing_transition),
            ("partial retirement", previous, partial_retirement),
            ("renamed retained scan", previous, renamed_scan),
            ("extra removed scan", extra_previous_scan, current),
            ("retained fingerprint drift", previous, fingerprint_drift),
            ("retired identity drift", identity_previous, current),
        )
        for name, old, candidate in mutations:
            with self.subTest(name=name), self.assertRaises(ValueError):
                security_gate.validate_gosec_evolution(candidate, old)


class NosecGateTests(unittest.TestCase):
    def inventory(self, content: str):
        return security_gate.nosec_inventory(
            [("src/core/example/example.go", content)]
        )

    def test_permission_review_matches_call_and_special_bits(self) -> None:
        for code, rule, mode in (
            ('r.Mkdir("fixture", 0755)', "G301", "0755"),
            ('r.OpenFile("file", flags, 0700)', "G302", "0700"),
            ('r.WriteFile("editor", data, 0700)', "G306", "0700"),
            ('r.Chmod("fixture", os.ModePerm)', "G302", "0777"),
            ('f.Chmod(0750 | os.ModeSetgid)', "G302", "0750|os.ModeSetgid"),
        ):
            with self.subTest(code=code):
                line = f"{code} // #nosec {rule} -- [{mode}] Expected fixture mode."
                self.assertEqual(self.inventory(line)[1:], (1, 1))

    def test_permission_review_rejects_drift(self) -> None:
        for line in (
            "f.Chmod(0777) // #nosec G302 -- [0700] Owner only.",
            "f.Chmod(0700 | os.ModeSetuid) // #nosec G302 -- [0700] Owner only.",
            "f.Chmod(path(n, 0700), mode) // #nosec G302 -- [0700] Owner only.",
            "f.Chmod(mode) // #nosec G302 -- [0700] Owner only.",
            "f.Chmod(0700) // #nosec G301 -- [0700] Owner only.",
            "f.Chmod(0700) // #nosec G302 -- [0700]",
            "// #nosec G302 -- [0700] Owner only.",
            "f.Chmod(0777); g.Chmod(0700) // #nosec G302 -- [0700] Owner only.",
        ):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "permission review"):
                self.inventory(line)

    def test_reviewed_permission_sites(self) -> None:
        # Keep duplicate calls. Line numbers and indentation may change, but a
        # different path, statement, rule or reason requires another review.
        repository = Path(__file__).resolve().parents[2]
        reviewed = {"production": [], "tests": []}
        for path, content in security_gate.current_go_files(repository):
            if " -- [0" not in content:
                continue
            for comment, source, kind in security_gate.go_comments(content):
                if kind != "line" or not security_gate.MODE_REVIEW.fullmatch(comment.strip()):
                    continue
                security_gate.validate_mode_review(path, source, comment)
                group = "tests" if path.endswith("_test.go") else "production"
                reviewed[group].append((path, source.strip()))
        expected = {
            "production": (15, "873227340273a42069e8c8a5f43eff0e229712f3ddac5911e3f76aa53118dce4"),
            # Include the two audit directory modes for owner-only access and group refusal.
            "tests": (226, "dbe39a3dce67e89ebad6544af82a2f93d83a22c48f38d129d1fc355450986a9d"),
        }
        for group, records in reviewed.items():
            with self.subTest(group=group):
                data = json.dumps(sorted(records), separators=(",", ":")).encode()
                self.assertEqual((len(records), hashlib.sha256(data).hexdigest()), expected[group])

    def test_repository_policy_count_matches_legacy_inventory(self) -> None:
        baseline_path = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "baselines"
            / "nosec-legacy.json"
        )
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        policy = baseline.get("policy")
        self.assertIsInstance(policy, str)
        prefix = "The "
        suffix = " legacy annotations remain tracked debt."
        self.assertTrue(policy.startswith(prefix))
        declaration, separator, _ = policy.partition(suffix)
        self.assertEqual(separator, suffix)
        declared = declaration[len(prefix) :]
        self.assertTrue(declared.isdecimal())
        self.assertEqual(
            int(declared),
            sum(security_gate.nosec_counter(baseline).values()),
        )

    def test_existing_legacy_annotation_is_a_subset(self) -> None:
        content = "package example\nvar _ = dangerous() // #nosec\n"
        baseline, _, _ = self.inventory(content)
        current, _, _ = self.inventory(content)
        self.assertFalse(current - baseline)

    def test_new_legacy_annotation_fails_subset_check(self) -> None:
        baseline, _, _ = self.inventory("package example\n")
        current, _, _ = self.inventory(
            "package example\nvar _ = dangerous() // #nosec\n"
        )
        self.assertTrue(current - baseline)

    def test_constant_count_annotation_swap_is_detected(self) -> None:
        baseline, _, _ = self.inventory(
            "package example\nvar _ = oldCall() // #nosec\n"
        )
        current, _, _ = self.inventory(
            "package example\nvar _ = newCall() // #nosec\n"
        )
        self.assertEqual(sum(baseline.values()), sum(current.values()))
        self.assertTrue(current - baseline)

    def test_annotation_fingerprint_preserves_literal_whitespace(self) -> None:
        first, _, _ = self.inventory(
            'package example\nvar _ = dangerous("a b") // #nosec\n'
        )
        second, _, _ = self.inventory(
            'package example\nvar _ = dangerous("a  b") // #nosec\n'
        )
        self.assertNotEqual(first, second)

    def test_rule_and_justification_do_not_consume_legacy_budget(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\n"
            "var _ = reviewed() // #nosec G204 -- arguments are fixed constants\n"
        )
        self.assertEqual(total, 1)
        self.assertEqual(qualified, 1)
        self.assertFalse(legacy)

    def test_string_literal_does_not_hide_generic_directive(self) -> None:
        legacy, total, qualified = self.inventory(
            'package example\nvar _ = dangerous("#nosec G204 -- harmless") // #nosec\n'
        )
        self.assertEqual(total, 1)
        self.assertEqual(qualified, 0)
        self.assertEqual(sum(legacy.values()), 1)

    def test_nosec_prefix_substring_is_a_real_gosec_directive(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\nvar _ = safe() // #nosecurity\n"
        )
        self.assertEqual((total, qualified), (1, 0))
        self.assertEqual(sum(legacy.values()), 1)

    def test_concatenated_nosec_rule_and_justification_is_qualified(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\n"
            "var _ = reviewed() // #nosecG204 -- fixed command and arguments\n"
        )
        self.assertEqual((total, qualified), (1, 1))
        self.assertFalse(legacy)

    def test_concatenated_nosec_suffix_without_rule_is_legacy(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\nvar _ = risky() // #nosecblock\n"
        )
        self.assertEqual((total, qualified), (1, 0))
        self.assertEqual(sum(legacy.values()), 1)

    def test_rule_only_directive_remains_legacy(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\nvar _ = risky() // #nosec G204\n"
        )
        self.assertEqual((total, qualified), (1, 0))
        self.assertEqual(sum(legacy.values()), 1)

    def test_block_comment_directive_is_inventoried(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\nvar _ = risky() /* #nosec G204 */\n"
        )
        self.assertEqual((total, qualified), (1, 0))
        self.assertEqual(sum(legacy.values()), 1)

    def test_multiline_block_comment_directive_is_inventoried(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\n"
            "var _ = risky() /* description\n"
            " #nosec G204 -- fixed command and arguments\n"
            " */\n"
        )
        self.assertEqual((total, qualified), (1, 1))
        self.assertFalse(legacy)

    def test_block_comment_star_prefix_is_not_a_gosec_directive(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\n"
            "var _ = safe() /* description\n"
            " * #nosec G204 -- not recognized by gosec\n"
            " */\n"
        )
        self.assertEqual((total, qualified), (0, 0))
        self.assertFalse(legacy)

    def test_gosec_disable_requires_rules_and_justification(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\n"
            "var _ = risky() //gosec:disable G204 -- arguments are validated\n"
        )
        self.assertEqual((total, qualified), (1, 1))
        self.assertFalse(legacy)

    def test_multiline_raw_string_is_not_parsed_as_comment(self) -> None:
        legacy, total, qualified = self.inventory(
            "package example\nvar raw = `\n// #nosec\n/* #nosec G204 */\n`\n"
        )
        self.assertEqual((total, qualified), (0, 0))
        self.assertFalse(legacy)

    def test_resolved_legacy_directive_requires_baseline_reduction(self) -> None:
        legacy, _, _ = self.inventory(
            "package example\nvar _ = risky() // #nosec\n"
        )
        records = [
            {"file": path, "source_sha256": fingerprint, "count": count}
            for (path, fingerprint), count in legacy.items()
        ]
        baseline = {
            "schema_version": 2,
            "baseline_commit": "0" * 40,
            "legacy": records,
        }
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.object(security_gate, "read_json", return_value=baseline),
            mock.patch.object(
                security_gate, "validate_baseline_metadata", return_value=None
            ),
            mock.patch.object(
                security_gate,
                "current_go_files",
                return_value=[("src/core/example/example.go", "package example\n")],
            ),
        ):
            root = Path(temporary)
            self.assertEqual(
                security_gate.check_nosec(root / "baseline.json", root, ""), 1
            )


class ActFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repository = Path(__file__).resolve().parents[2]

    def test_local_push_fixture_marks_github_only_jobs_as_excluded(self) -> None:
        fixture = self.repository / ".github" / "act" / "push.json"
        event = json.loads(fixture.read_text(encoding="utf-8"))
        self.assertIs(event.get("act"), True)
        self.assertRegex(str(event.get("before", "")), r"^[0-9a-f]{40}$")
        self.assertRegex(str(event.get("after", "")), r"^[0-9a-f]{40}$")
        self.assertTrue(event.get("repository", {}).get("owner", {}).get("login"))
        self.assertTrue(event.get("commits"))

    def test_actrc_loads_the_safe_push_fixture_by_default(self) -> None:
        actrc = self.repository / ".actrc"
        entries = {
            line.strip()
            for line in actrc.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        self.assertIn("--eventpath .github/act/push.json", entries)
        self.assertIn("--concurrent-jobs 1", entries)

    def test_trivy_install_is_checksum_pinned_without_nested_setup(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "TRIVY_ARCHIVE_SHA256: "
            "8b4376d5d6befe5c24d503f10ff136d9e0c49f9127a4279fd110b727929a5aa9",
            workflow,
        )
        self.assertIn(
            "https://github.com/aquasecurity/trivy/releases/download/"
            "v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz",
            workflow,
        )
        self.assertNotIn("uses: aquasecurity/trivy-action@", workflow)
        self.assertIn("trivy fs --format spdx-json --output syswarden-sbom.spdx.json .", workflow)
        self.assertIn("trivy fs --scanners vuln --format sarif --output trivy-results.sarif", workflow)
        self.assertIn("--exit-code 1 --pkg-types os,library --severity CRITICAL,HIGH .", workflow)
        self.assertNotIn("token-setup-trivy:", workflow)

    def test_public_markdown_uses_verified_bundle_and_pinned_runtime(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        plumber = (self.repository / ".plumber.yaml").read_text(encoding="utf-8")
        self.assertIn(
            "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0",
            workflow,
        )
        self.assertIn("node-version: '24.19.0'", workflow)
        self.assertIn("package-manager-cache: false", workflow)
        self.assertIn("run: bash scripts/ci/lint_public_markdown.sh", workflow)
        self.assertNotIn("DavidAnson/markdownlint-cli2-action", plumber)
        self.assertNotIn("aquasecurity/trivy-action", plumber)

    def test_github_bubblewrap_policy_is_pinned_and_fail_closed(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        profile = (
            self.repository / ".github" / "apparmor" / "bwrap-userns-restrict"
        ).read_bytes()
        policy_readme = (
            self.repository / ".github" / "apparmor" / "README.md"
        ).read_text(encoding="utf-8")
        expected_sha256 = (
            "a964037f6cf0df1099f14226b037eaedde6237c86e715188e93eb460b30be859"
        )

        self.assertIn("bubblewrap=0.9.0-1ubuntu0.3", workflow)
        self.assertIn('test "$(bwrap --version)" = "bubblewrap 0.9.0"', workflow)
        self.assertEqual(hashlib.sha256(profile).hexdigest(), expected_sha256)
        self.assertIn(expected_sha256, workflow)
        self.assertIn(expected_sha256, policy_readme)
        self.assertIn(
            "7f35adef41d3d1646755df1ade0ef46354c39785", policy_readme
        )
        profile_text = profile.decode("utf-8")
        self.assert_bubblewrap_profile_contract(profile_text)
        self.assertIn("sudo apparmor_parser --replace --skip-cache", workflow)
        self.assertIn("/sys/kernel/security/apparmor/profiles", workflow)
        self.assertIn(
            "test \"$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)\" = \"1\"",
            workflow,
        )
        self.assertIn("test ! -e /etc/apparmor.d/local/bwrap-userns-restrict", workflow)
        self.assertIn("test ! -e /etc/apparmor.d/local/unpriv_bwrap", workflow)
        self.assertIn(
            'test "${sandbox_label}" = "bwrap//&unpriv_bwrap (enforce)"',
            workflow,
        )
        self.assertIn("--cap-add ALL", workflow)
        self.assertIn(
            "ERROR: Bubblewrap child retained usable capabilities.", workflow
        )
        self.assertIn("CI=true go test -mod=readonly -count=1", workflow)
        self.assertIn("-run '^TestNftablesRulesGolden_SW_QA_001$'", workflow)
        self.assertIn(
            'if [[ "${SYSWARDEN_ACT_EVENT}" == "true" ]]; then', workflow
        )
        self.assertNotIn("apparmor_restrict_unprivileged_userns=0", workflow)
        self.assertNotIn(
            "tee /proc/sys/kernel/apparmor_restrict_unprivileged_userns", workflow
        )
        self.assertNotIn("sysctl -w", workflow)
        self.assertNotIn("aa-disable", workflow)

    def test_bubblewrap_policy_rejects_security_contract_mutations(self) -> None:
        profile = (
            self.repository / ".github" / "apparmor" / "bwrap-userns-restrict"
        ).read_text(encoding="utf-8")
        mutations = (
            profile.replace("audit deny capability,", "allow capability,", 1),
            profile.replace(
                "allow px /** -> bwrap//&unpriv_bwrap,",
                "allow ix /**,",
                1,
            ),
            profile.replace(
                "allow pix /** -> &unpriv_bwrap,",
                "allow ix /**,",
                1,
            ),
            profile.replace(
                "flags=(attach_disconnected,mediate_deleted)",
                "flags=(unconfined)",
                1,
            ),
            profile.replace("profile bwrap /usr/bin/bwrap", "profile bwrap /**", 1),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self.assert_bubblewrap_profile_contract(mutation)

    def assert_bubblewrap_profile_contract(self, profile: str) -> None:
        self.assertIn("abi <abi/4.0>,", profile)
        self.assertEqual(
            profile.count(
                "profile bwrap /usr/bin/bwrap "
                "flags=(attach_disconnected,mediate_deleted)"
            ),
            1,
        )
        self.assertEqual(profile.count("allow capability,"), 1)
        self.assertEqual(profile.count("allow userns,"), 2)
        self.assertEqual(
            profile.count("allow px /** -> bwrap//&unpriv_bwrap,"), 1
        )
        self.assertEqual(profile.count("allow pix /** -> &unpriv_bwrap,"), 1)
        self.assertEqual(profile.count("audit deny capability,"), 1)
        self.assertNotIn("flags=(unconfined", profile)
        self.assertNotIn("complain", profile)
        self.assertNotIn("profile bwrap /**", profile)

    def test_bounded_fuzz_campaigns_are_mandatory(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("Run bounded parser and network fuzz campaigns", workflow)
        self.assertEqual(workflow.count("-fuzztime="), 1)
        self.assertEqual(workflow.count("-fuzztime=100000x -parallel=2"), 1)
        self.assertNotIn("-fuzztime=5s", workflow)
        command = "python3 -B scripts/ci/fuzz_campaigns.py -fuzztime=100000x -parallel=2 <<'FUZZ_TARGETS'"
        self.assertEqual(workflow.count(command), 1)
        self.assertEqual(workflow.count("fuzz_target "), 41)
        targets = (
            "FuzzMigratorParseFromMemory",
            "FuzzIPCIDRPortValidators",
            "FuzzIsValidIP",
            "FuzzHASyncPayloadJSON",
            "FuzzEngineNetworkAndURLInput",
            "FuzzEventRoundTrip",
            "FuzzLegacyProjection",
            "FuzzNodeSnapshotRoundTrip",
            "FuzzNodeAdmissionRoundTrip",
            "FuzzNodeRegistryPermutation",
            "FuzzNodeContinuityCanonical",
            "FuzzNodeRegistryDecode",
            "FuzzSnapshotDecode",
            "FuzzNodeStateInventoryPermutation",
            "FuzzNodeExposureRoundTrip",
            "FuzzNodeExposureInventoryPermutation",
            "FuzzBunkerWebPresenceRoundTrip",
            "FuzzBunkerWebInventoryPermutation",
            "FuzzPolicyDecisionRoundTrip",
            "FuzzActionOutcomeRoundTrip",
            "FuzzControlSnapshotRoundTrip",
            "FuzzEvidenceDescriptorRoundTrip",
            "FuzzEvidencePayloadBinding",
            "FuzzIncidentRelationRoundTrip",
            "FuzzIncidentRecordReference",
            "FuzzRateSnapshotRoundTrip",
            "FuzzRateArithmetic",
            "FuzzNodeRatePopulationPermutation",
            "FuzzEventJournalScan",
            "FuzzEventJournalEncoding",
            "FuzzJournalCheckpointVerification",
            "FuzzJournalCheckpointSignedStatements",
            "FuzzCheckpointPublicationBundle",
            "FuzzAnchorLedger",
            "FuzzAnchorRecoveryTail",
            "FuzzLocalCustodyLedger",
            "FuzzCustodyAccessPolicy",
            "FuzzCustodyPolicyLedger",
            "FuzzAuthorityRequest",
            "FuzzAuthorityResponse",
            "FuzzAuthorityLaunchDecode",
        )
        block = workflow.split(command + "\n", 1)[1].split("          FUZZ_TARGETS\n", 1)[0]
        self.assertEqual(tuple(line.split()[-1] for line in block.splitlines()), targets)
        for target in targets:
            self.assertEqual(workflow.count(target), 1)

    def test_baseline_candidate_cli_process_gate_is_mandatory(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("Compare frozen and candidate CLI process contracts", workflow)
        self.assertIn("scripts/ci/cli_process_compatibility.py", workflow)
        self.assertIn("--run", workflow)
        self.assertIn(
            '--report "${RUNNER_TEMP}/cli-process-compatibility.json"', workflow
        )

    def test_act_artifact_compatibility_is_scoped_to_act(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        github_pin = (
            "actions/upload-artifact@"
            "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
        )
        act_pin = (
            "actions/upload-artifact@"
            "ea165f8d65b6e75b540449e92b4886f43607fa02"
        )
        self.assertEqual(workflow.count(github_pin), 6)
        self.assertEqual(workflow.count(act_pin), 5)
        self.assertEqual(workflow.count("with Act-compatible protocol"), 5)
        self.assertEqual(
            workflow.count("ACTIONS_ARTIFACT_UPLOAD_CONCURRENCY: '1'"), 5
        )
        self.assertEqual(workflow.count("if: ${{ github.event.act }}\n"), 4)
        self.assertEqual(
            workflow.count("if: ${{ always() && github.event.act }}\n"), 1
        )

    def test_base_ref_selection_is_event_and_act_aware(self) -> None:
        sha = "a" * 40
        zero = "0" * 40
        cases = (
            (sha, False, False, sha),
            (zero, False, False, "HEAD^"),
            ("", False, False, "HEAD^"),
            (sha, True, True, "HEAD"),
            (sha, True, False, "HEAD^"),
        )
        for raw, act, dirty, expected in cases:
            with self.subTest(raw=raw, act=act, dirty=dirty):
                self.assertEqual(
                    security_gate.select_base_ref(raw, act, dirty), expected
                )


class GitleaksContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repository = Path(__file__).resolve().parents[2]

    def test_history_and_worktree_policies_are_separated(self) -> None:
        history = tomllib.loads(
            (self.repository / ".gitleaks-history.toml").read_text(encoding="utf-8")
        )
        worktree = tomllib.loads(
            (self.repository / ".gitleaks.toml").read_text(encoding="utf-8")
        )
        expected_rule = {
            "id": "generic-api-key",
            "allowlists": [
                {
                    "description": (
                        "Exact Debian 13 qualified library alias, not a credential."
                    ),
                    "condition": "AND",
                    "regexTarget": "line",
                    "paths": [
                        r"^src/core/syswarden-cli/pkg/sshpolicy/"
                        r"qualified_debian13_manifest\.json$"
                    ],
                    "regexes": [
                        r'^\n?    "/usr/lib/x86_64-linux-gnu/libgssapi_krb5\.so\.2": '
                        r'"libgssapi_krb5\.so\.2\.2",$'
                    ],
                }
            ],
        }
        for policy, title in (
            (history, "SYSwarden Git history Gitleaks policy"),
            (worktree, "SYSwarden Gitleaks policy"),
        ):
            with self.subTest(policy=title):
                self.assertEqual(
                    policy,
                    {
                        "title": title,
                        "extend": {"useDefault": True},
                        "rules": [expected_rule],
                    },
                )

    def test_workflow_uses_pinned_binary_and_explicit_policies(self) -> None:
        workflow = (
            self.repository / ".github" / "workflows" / "security-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("go-version: '1.26.12'", workflow)
        self.assertIn("go install github.com/zricethezav/gitleaks/v8@v8.24.3", workflow)
        self.assertIn('go version -m "${GITLEAKS_BIN}/gitleaks"', workflow)
        self.assertIn(
            "$'\\tmod\\tgithub.com/zricethezav/gitleaks/v8\\tv8.24.3\\t'",
            workflow,
        )
        self.assertIn('"${GITLEAKS}" git \\\n            --config .gitleaks-history.toml', workflow)
        self.assertIn('"${GITLEAKS}" dir \\\n            --config .gitleaks.toml', workflow)


if __name__ == "__main__":
    unittest.main()
