#!/usr/bin/env python3
"""Static and adversarial controls for the pre-tag qualification workflow."""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.ci import package_lifecycle_lab
    from scripts.ci import package_qualification_matrix
except ModuleNotFoundError:  # Direct execution from scripts/ci.
    import package_lifecycle_lab
    import package_qualification_matrix


REPOSITORY = Path(__file__).resolve().parents[2]
WORKFLOW = REPOSITORY / ".github" / "workflows" / "release-qualification.yml"
PACKAGE_WORKFLOW = REPOSITORY / ".github" / "workflows" / "package.yml"
PACKAGE_LAB = REPOSITORY / "scripts" / "ci" / "package_lifecycle_lab.py"
PACKAGE_QUALIFICATION_MATRIX = (
    REPOSITORY / "scripts" / "ci" / "package_qualification_matrix.json"
)
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
ACTION = re.compile(r"(?m)^\s*uses:\s*([^@\s]+)@([^\s#]+)")
RETIRED_PLATFORM = "free" + "bsd"
RETIRED_PACKAGE_SUFFIX = "." + "txz"


def workflow_step(workflow: str, step_name: str) -> str:
    marker = f"      - name: {step_name}\n"
    if workflow.count(marker) != 1:
        raise AssertionError(f"expected exactly one workflow step named {step_name}")
    remainder = workflow.split(marker, 1)[1]
    boundaries = []
    next_step = remainder.find("\n      - name:")
    if next_step >= 0:
        boundaries.append(next_step)
    next_job = re.search(r"(?m)^  [a-zA-Z0-9_-]+:\n", remainder)
    if next_job is not None:
        boundaries.append(next_job.start())
    step = remainder[: min(boundaries)] if boundaries else remainder
    return marker + step


def workflow_step_script(workflow: str, step_name: str) -> str:
    step = workflow_step(workflow, step_name)
    run_marker = "        run: |\n"
    if step.count(run_marker) != 1:
        raise AssertionError(f"expected one shell body for workflow step {step_name}")
    return textwrap.dedent(step.split(run_marker, 1)[1])


def workflow_job(workflow: str, job_name: str) -> str:
    marker = f"  {job_name}:\n"
    if workflow.count(marker) != 1:
        raise AssertionError(f"expected exactly one workflow job named {job_name}")
    remainder = workflow.split(marker, 1)[1]
    next_job = re.search(r"(?m)^  [a-zA-Z0-9_-]+:\n", remainder)
    if next_job is not None:
        remainder = remainder[: next_job.start()]
    return marker + remainder


def native_identity_filter(workflow: str) -> str:
    script = workflow_step_script(
        workflow, "Revalidate Candidate-Bound Native Release Evidence"
    )
    prefix = 'attested_native_identities="$(jq -ce \'\n'
    suffix = (
        '\n\' "${signing_provenance}")"\n'
        'attested_standard_packages="$(jq -ce \\'
    )
    if script.count(prefix) != 1:
        raise AssertionError("expected one native identity jq filter")
    remainder = script.split(prefix, 1)[1]
    if remainder.count(suffix) != 1:
        raise AssertionError("expected one native identity jq filter terminator")
    return textwrap.dedent(remainder.split(suffix, 1)[0])


def run_native_identity_filter(
    jq_filter: str, provenance: dict[str, object]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["jq", "-ce", jq_filter],
        input=json.dumps(provenance, separators=(",", ":")),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


def native_package_filter(workflow: str) -> str:
    script = workflow_step_script(
        workflow, "Revalidate Candidate-Bound Native Release Evidence"
    )
    block_prefix = 'attested_standard_packages="$(jq -ce \\\n'
    prefix = "  def exact_package($name):\n"
    suffix = (
        '\n\' "${signing_provenance}")"\n'
        'attested_rhel_package='
    )
    if script.count(block_prefix) != 1:
        raise AssertionError("expected one standard native package jq block")
    standard_block = script.split(block_prefix, 1)[1]
    if standard_block.count(prefix) < 1:
        raise AssertionError("expected one native package jq filter")
    remainder = standard_block.split(prefix, 1)[1]
    if remainder.count(suffix) != 1:
        raise AssertionError("expected one native package jq filter terminator")
    return "def exact_package($name):\n" + textwrap.dedent(
        remainder.split(suffix, 1)[0]
    )


def run_native_package_filter(
    jq_filter: str, provenance: dict[str, object]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "jq",
            "-ce",
            "--arg",
            "rpm_name",
            "syswarden-4.10.0-1.x86_64.rpm",
            "--arg",
            "deb_name",
            "syswarden_4.10.0_amd64.deb",
            "--arg",
            "apk_name",
            "syswarden_4.10.0_x86_64.apk",
            jq_filter,
        ],
        input=json.dumps(provenance, separators=(",", ":")),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


def valid_environment() -> dict[str, object]:
    return {
        "name": "syswarden-release-qualification",
        "can_admins_bypass": False,
        "protection_rules": [
            {
                "type": "required_reviewers",
                "prevent_self_review": False,
                "reviewers": [
                    {
                        "type": "User",
                        "reviewer": {"login": "duggytuxy", "id": 1},
                    }
                ],
            },
            {"type": "branch_policy"},
        ],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }


def valid_policies() -> list[dict[str, object]]:
    return [
        {
            "total_count": 1,
            "branch_policies": [{"name": "main", "type": "branch"}],
        }
    ]


def run_environment_gate(
    script: str,
    environment: dict[str, object],
    policies: list[dict[str, object]],
    *,
    context_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as temporary:
        binary_directory = Path(temporary) / "bin"
        binary_directory.mkdir()
        gh = binary_directory / "gh"
        gh.write_text(
            """#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  *"/deployment-branch-policies"*)
    printf '%s\\n' "${TEST_POLICIES_JSON:?}"
    ;;
  *"/environments/"*)
    printf '%s\\n' "${TEST_ENVIRONMENT_JSON:?}"
    ;;
  *)
    echo "unexpected gh invocation: $*" >&2
    exit 64
    ;;
esac
""",
            encoding="utf-8",
        )
        gh.chmod(0o700)
        process_environment = os.environ.copy()
        process_environment.update(
            {
                "GITHUB_REPOSITORY": "duggytuxy/syswarden",
                "EVENT_ACTOR": "duggytuxy",
                "EVENT_NAME": "workflow_dispatch",
                "EVENT_REF": "refs/heads/main",
                "EVENT_REF_NAME": "main",
                "EVENT_REF_TYPE": "branch",
                "EVENT_SHA": "a" * 40,
                "EVENT_TRIGGERING_ACTOR": "duggytuxy",
                "RELEASE_SHA": "a" * 40,
                "RELEASE_TAG": "v4.03.2",
                "REPOSITORY_OWNER": "duggytuxy",
                "RUN_ATTEMPT": "1",
                "RUNNER_ARCH_CONTEXT": "X64",
                "RUNNER_ENVIRONMENT_CONTEXT": "github-hosted",
                "RUNNER_OS_CONTEXT": "Linux",
                "PATH": f"{binary_directory}{os.pathsep}{process_environment['PATH']}",
                "TEST_ENVIRONMENT_JSON": json.dumps(
                    environment, separators=(",", ":")
                ),
                "TEST_POLICIES_JSON": json.dumps(policies, separators=(",", ":")),
            }
        )
        if context_overrides is not None:
            process_environment.update(context_overrides)
        return subprocess.run(
            ["/bin/bash", "-c", script],
            cwd=REPOSITORY,
            env=process_environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )


def run_runner_gate(
    script: str,
    *,
    context_overrides: dict[str, str] | None = None,
    runner_config_overrides: dict[str, object] | None = None,
    runner_config_removals: tuple[str, ...] = (),
    runner_root_mode: int = 0o700,
    runner_work_mode: int = 0o700,
    runner_identity_mode: int = 0o600,
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as temporary:
        runner_root = Path(temporary) / "runner"
        runner_temp = runner_root / "_work" / "_temp"
        runner_temp.mkdir(parents=True)
        runner_root.chmod(runner_root_mode)
        runner_temp.parent.chmod(runner_work_mode)
        runner_temp.chmod(runner_work_mode)
        runner_config: dict[str, object] = {
            "agentId": 29,
            "agentName": "syswarden-release-lab-123456-a1",
            "poolId": 1,
            "poolName": "Default",
            "disableUpdate": True,
            "ephemeral": True,
            "gitHubUrl": "https://github.com/duggytuxy/syswarden",
            "workFolder": "_work",
        }
        if runner_config_overrides is not None:
            runner_config.update(runner_config_overrides)
        for key in runner_config_removals:
            runner_config.pop(key, None)
        for name, content in (
            (".runner", json.dumps(runner_config, separators=(",", ":"))),
            (".credentials", "{}"),
            (".credentials_rsaparams", "{}"),
        ):
            identity = runner_root / name
            identity.write_text(content, encoding="utf-8")
            identity.chmod(runner_identity_mode)
        process_environment = os.environ.copy()
        process_environment.update(
            {
                "GITHUB_REPOSITORY": "duggytuxy/syswarden",
                "EVENT_ACTOR": "duggytuxy",
                "EVENT_TRIGGERING_ACTOR": "duggytuxy",
                "REPOSITORY_OWNER": "duggytuxy",
                "RUN_ATTEMPT": "1",
                "RUN_ID": "123456",
                "RUNNER_ARCH_CONTEXT": "X64",
                "RUNNER_NAME_CONTEXT": "syswarden-release-lab-123456-a1",
                "RUNNER_OS_CONTEXT": "Linux",
                "RUNNER_TEMP": str(runner_temp),
            }
        )
        if context_overrides is not None:
            process_environment.update(context_overrides)
        return subprocess.run(
            ["/bin/bash", "-c", script],
            cwd=REPOSITORY,
            env=process_environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )


def run_unsigned_artifact_resolver(
    script: str,
    artifacts: list[dict[str, object]],
    *,
    context_overrides: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    with tempfile.TemporaryDirectory() as temporary:
        temporary_path = Path(temporary)
        binary_directory = temporary_path / "bin"
        binary_directory.mkdir()
        gh = binary_directory / "gh"
        gh.write_text(
            """#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  *"/actions/runs/123456/artifacts"*)
    printf '%s\\n' "${TEST_ARTIFACTS_JSON:?}"
    ;;
  *)
    echo "unexpected gh invocation: $*" >&2
    exit 64
    ;;
esac
""",
            encoding="utf-8",
        )
        gh.chmod(0o700)
        output = temporary_path / "github-output"
        release_sha = "a" * 40
        artifact_name = (
            "syswarden-release-qualification-unsigned-123456-1-" + release_sha
        )
        process_environment = os.environ.copy()
        process_environment.update(
            {
                "EXPECTED_UNSIGNED_ARTIFACT_NAME": artifact_name,
                "GITHUB_OUTPUT": str(output),
                "GITHUB_REPOSITORY": "duggytuxy/syswarden",
                "PATH": f"{binary_directory}{os.pathsep}{process_environment['PATH']}",
                "RELEASE_SHA": release_sha,
                "RUN_ATTEMPT": "1",
                "RUN_ID": "123456",
                "TEST_ARTIFACTS_JSON": json.dumps(
                    [{"artifacts": artifacts}], separators=(",", ":")
                ),
            }
        )
        if context_overrides is not None:
            process_environment.update(context_overrides)
        result = subprocess.run(
            ["/bin/bash", "-c", script],
            cwd=REPOSITORY,
            env=process_environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        output_text = output.read_text(encoding="utf-8") if output.exists() else ""
        return result, output_text


def run_native_signing_resolver(
    script: str,
    runs: list[dict[str, object]],
    artifacts: list[dict[str, object]],
) -> tuple[subprocess.CompletedProcess[str], str]:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        binary = root / "bin"
        binary.mkdir()
        gh = binary / "gh"
        gh.write_text(
            """#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  *"actions/workflows/native-package-signing.yml/runs"*)
    printf '%s\n' "${TEST_RUNS_JSON:?}"
    ;;
  *"/actions/runs/456/artifacts"*)
    printf '%s\n' "${TEST_ARTIFACTS_JSON:?}"
    ;;
  *) exit 64 ;;
esac
""",
            encoding="utf-8",
        )
        gh.chmod(0o700)
        output = root / "output"
        environment = os.environ.copy()
        environment.update(
            {
                "GITHUB_OUTPUT": str(output),
                "GITHUB_REPOSITORY": "duggytuxy/syswarden",
                "PATH": f"{binary}{os.pathsep}{environment['PATH']}",
                "RELEASE_SHA": "a" * 40,
                "RELEASE_TAG": "v4.10.0",
                "TEST_RUNS_JSON": json.dumps(
                    [{"workflow_runs": runs}], separators=(",", ":")
                ),
                "TEST_ARTIFACTS_JSON": json.dumps(
                    [{"artifacts": artifacts}], separators=(",", ":")
                ),
            }
        )
        result = subprocess.run(
            ["/bin/bash", "-c", script],
            cwd=REPOSITORY,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result, output.read_text(encoding="utf-8") if output.exists() else ""


def run_hosted_native_evidence_resolver(
    script: str,
    runs: list[dict[str, object]],
    artifacts: list[dict[str, object]],
    *,
    claimed_overrides: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        binary = root / "bin"
        binary.mkdir()
        gh = binary / "gh"
        gh.write_text(
            """#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  *"actions/workflows/native-release-evidence.yml/runs"*)
    printf '%s\n' "${TEST_RUNS_JSON:?}"
    ;;
  *"/actions/runs/456/artifacts"*)
    printf '%s\n' "${TEST_ARTIFACTS_JSON:?}"
    ;;
  *) exit 64 ;;
esac
""",
            encoding="utf-8",
        )
        gh.chmod(0o700)
        output = root / "output"
        release_sha = "a" * 40
        artifact_name = f"syswarden-native-evidence-v4.10.0-{release_sha}"
        environment = os.environ.copy()
        environment.update(
            {
                "CLAIMED_ARTIFACT_DIGEST": "sha256:" + "b" * 64,
                "CLAIMED_ARTIFACT_ID": "789",
                "CLAIMED_ARTIFACT_NAME": artifact_name,
                "CLAIMED_RUN_ID": "456",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_REPOSITORY": "duggytuxy/syswarden",
                "PATH": f"{binary}{os.pathsep}{environment['PATH']}",
                "RELEASE_SHA": release_sha,
                "RELEASE_TAG": "v4.10.0",
                "TEST_RUNS_JSON": json.dumps(
                    [{"workflow_runs": runs}], separators=(",", ":")
                ),
                "TEST_ARTIFACTS_JSON": json.dumps(
                    [{"artifacts": artifacts}], separators=(",", ":")
                ),
            }
        )
        if claimed_overrides is not None:
            environment.update(claimed_overrides)
        result = subprocess.run(
            ["/bin/bash", "-c", script],
            cwd=REPOSITORY,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result, output.read_text(encoding="utf-8") if output.exists() else ""


class ReleaseQualificationWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.package_workflow = PACKAGE_WORKFLOW.read_text(encoding="utf-8")
        cls.package_lab = PACKAGE_LAB.read_text(encoding="utf-8")
        cls.package_qualification_matrix = package_qualification_matrix.load_matrix(
            PACKAGE_QUALIFICATION_MATRIX
        )

    def assert_read_only(self, workflow: str) -> None:
        self.assertIn("permissions:\n  actions: read\n  contents: read", workflow)
        self.assertNotRegex(workflow, r"(?m)^\s*(?:contents|actions):\s*write\s*$")
        self.assertNotRegex(
            workflow,
            r"(?m)^\s*(?:id-token|attestations|packages):\s*write\s*$",
        )
        self.assertNotRegex(
            workflow,
            r"(?m)^\s*git\s+(?:add|commit|tag|push)(?:\s|$)",
        )
        self.assertNotRegex(workflow, r"(?m)^\s*gh\s+release\s+(?:create|edit|upload)")
        self.assertNotIn("persist-credentials: true", workflow)

    def assert_actions_are_pinned(self, workflow: str) -> None:
        actions = ACTION.findall(workflow)
        self.assertGreaterEqual(len(actions), 4)
        for name, revision in actions:
            self.assertRegex(
                revision,
                FULL_SHA,
                f"{name} must be pinned to a full commit SHA",
            )

    def test_is_manual_only_with_three_required_inputs(self) -> None:
        trigger = self.workflow.split("\nenv:", 1)[0]
        self.assertIn("  workflow_dispatch:\n", trigger)
        for name in ("release_tag", "release_sha", "previous_tag"):
            self.assertRegex(
                trigger,
                rf"(?ms)^      {name}:\n.*?^        required: true$",
            )
        for forbidden in ("push:", "pull_request:", "workflow_run:", "schedule:"):
            self.assertNotIn(forbidden, trigger)

    def test_permissions_are_read_only_and_git_is_not_mutated(self) -> None:
        self.assert_read_only(self.workflow)

    def test_all_actions_are_immutable_existing_pins(self) -> None:
        self.assert_actions_are_pinned(self.workflow)
        expected = {
            "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
            "actions/setup-go": "d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
            "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
            "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        }
        self.assertEqual(dict(ACTION.findall(self.workflow)), expected)

    def test_jobs_are_strictly_split_with_one_self_hosted_x64_job(self) -> None:
        jobs_section = self.workflow.split("\njobs:\n", 1)[1]
        self.assertEqual(
            re.findall(r"(?m)^  ([a-zA-Z0-9_-]+):\n", jobs_section),
            ["qualify-release", "seal-release"],
        )
        qualify = workflow_job(self.workflow, "qualify-release")
        hosted = workflow_job(self.workflow, "seal-release")
        for label in (
            "- self-hosted",
            "- linux",
            "- x64",
            "- ${{ 'syswarden-release-lab' }}",
        ):
            self.assertIn(label, qualify)
        self.assertNotRegex(qualify, r"(?m)^    environment(?:\s*:|$)")
        self.assertNotIn("${{ secrets.", qualify)
        self.assertNotIn("Generate and Verify Protected Candidate Manifest", qualify)
        self.assertIn("needs: qualify-release", hosted)
        self.assertIn("runs-on: ubuntu-24.04\n", hosted)
        self.assertNotRegex(hosted, r"(?m)^    runs-on:.*self-hosted")
        self.assertIn(
            "environment:\n      name: syswarden-release-qualification",
            hosted,
        )
        self.assertEqual(hosted.count("${{ secrets."), 0)
        self.assertEqual(self.workflow.count("    environment:\n"), 1)
        self.assertEqual(self.workflow.count("- self-hosted"), 1)

    def test_runner_api_is_absent_and_local_runner_hardening_is_non_authoritative(self) -> None:
        self.assertNotIn("/actions/runners", self.workflow)
        script = workflow_step_script(
            self.workflow, "Validate Dedicated Ephemeral Qualification Runner"
        )
        for contract in (
            'expected_runner_name="syswarden-release-lab-${RUN_ID}-a${RUN_ATTEMPT}"',
            '"${RUNNER_NAME_CONTEXT}" != "${expected_runner_name}"',
            '"${RUNNER_OS_CONTEXT}" != "Linux"',
            '"${RUNNER_ARCH_CONTEXT}" != "X64"',
            '"$(stat -c \'%a\' "${directory}")" != "700"',
            "for identity_file in .runner .credentials .credentials_rsaparams",
            "def has_exact_key($canonical):",
            'has_exact_key("agentId")',
            'has_exact_key("agentName")',
            'has_exact_key("disableUpdate")',
            'has_exact_key("ephemeral")',
            'has_exact_key("gitHubUrl")',
            'has_exact_key("workFolder")',
            'has_exact_key("poolName")',
            ".agentName == $expected_name",
            ".disableUpdate == true",
            ".ephemeral == true",
            '.gitHubUrl == $expected_url',
            '.workFolder == "_work"',
            '.poolName == "Default"',
            '(.agentId | type == "number" and . > 0 and floor == .)',
        ):
            self.assertIn(contract, script)
        for forbidden_alias in (
            ".AgentId",
            ".AgentName",
            ".DisableUpdate",
            ".Ephemeral",
            ".GitHubUrl",
            ".WorkFolder",
            ".PoolName",
        ):
            self.assertNotIn(forbidden_alias, script)
        self.assertNotIn("gh api", script)
        self.assertNotIn("GH_TOKEN", script)
        result = run_runner_gate(script)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_local_runner_context_identity_and_permissions_fail_closed(self) -> None:
        script = workflow_step_script(
            self.workflow, "Validate Dedicated Ephemeral Qualification Runner"
        )
        for name, overrides in (
            ("actor", {"EVENT_ACTOR": "contributor"}),
            ("triggering actor", {"EVENT_TRIGGERING_ACTOR": "contributor"}),
            ("attempt", {"RUN_ATTEMPT": "2"}),
            ("run id", {"RUN_ID": "0"}),
            ("runner name", {"RUNNER_NAME_CONTEXT": "shared"}),
            ("runner os", {"RUNNER_OS_CONTEXT": "Windows"}),
            ("runner arch", {"RUNNER_ARCH_CONTEXT": "S390X"}),
            ("runner path", {"RUNNER_TEMP": "/tmp"}),
        ):
            with self.subTest(context=name):
                result = run_runner_gate(script, context_overrides=overrides)
                self.assertNotEqual(result.returncode, 0, result.stderr)
        for name, overrides in (
            ("wrong configured name", {"agentName": "shared-runner"}),
            ("persistent", {"ephemeral": False}),
            ("updates enabled", {"disableUpdate": False}),
            ("wrong repository", {"gitHubUrl": "https://github.com/example/repo"}),
            ("wrong work folder", {"workFolder": "work"}),
            ("wrong pool", {"poolName": "Untrusted"}),
            ("missing id", {"agentId": 0}),
            ("string id", {"agentId": "29"}),
        ):
            with self.subTest(runner=name):
                result = run_runner_gate(script, runner_config_overrides=overrides)
                self.assertNotEqual(result.returncode, 0, result.stderr)
        for name, root_mode, work_mode, identity_mode in (
            ("open root", 0o755, 0o700, 0o600),
            ("open work", 0o700, 0o755, 0o600),
            ("open identity", 0o700, 0o700, 0o644),
        ):
            with self.subTest(permissions=name):
                result = run_runner_gate(
                    script,
                    runner_root_mode=root_mode,
                    runner_work_mode=work_mode,
                    runner_identity_mode=identity_mode,
                )
                self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_local_runner_schema_rejects_case_aliases_and_collisions(self) -> None:
        script = workflow_step_script(
            self.workflow, "Validate Dedicated Ephemeral Qualification Runner"
        )
        canonical_values: dict[str, object] = {
            "agentId": 29,
            "agentName": "syswarden-release-lab-123456-a1",
            "disableUpdate": True,
            "ephemeral": True,
            "gitHubUrl": "https://github.com/duggytuxy/syswarden",
            "workFolder": "_work",
            "poolName": "Default",
        }
        pascal_aliases = {
            "agentId": "AgentId",
            "agentName": "AgentName",
            "disableUpdate": "DisableUpdate",
            "ephemeral": "Ephemeral",
            "gitHubUrl": "GitHubUrl",
            "workFolder": "WorkFolder",
            "poolName": "PoolName",
        }
        mixed_case_aliases = {
            "agentId": "AGENTID",
            "agentName": "aGeNtNaMe",
            "disableUpdate": "disableupdate",
            "ephemeral": "ePhEmErAl",
            "gitHubUrl": "githuburl",
            "workFolder": "wOrKfOlDeR",
            "poolName": "poolname",
        }
        conflicting_values: dict[str, object] = {
            "agentId": 30,
            "agentName": "shared-runner",
            "disableUpdate": False,
            "ephemeral": False,
            "gitHubUrl": "https://github.com/example/repo",
            "workFolder": "work",
            "poolName": "Untrusted",
        }
        for canonical, alias in pascal_aliases.items():
            with self.subTest(field=canonical, representation="PascalCase alias"):
                result = run_runner_gate(
                    script,
                    runner_config_overrides={alias: canonical_values[canonical]},
                )
                self.assertNotEqual(result.returncode, 0, result.stderr)
            with self.subTest(field=canonical, representation="PascalCase only"):
                result = run_runner_gate(
                    script,
                    runner_config_overrides={alias: canonical_values[canonical]},
                    runner_config_removals=(canonical,),
                )
                self.assertNotEqual(result.returncode, 0, result.stderr)
        for canonical, alias in mixed_case_aliases.items():
            with self.subTest(field=canonical, representation="mixed-case conflict"):
                result = run_runner_gate(
                    script,
                    runner_config_overrides={alias: conflicting_values[canonical]},
                )
                self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_hosted_environment_requires_owner_review_main_only_and_no_bypass(self) -> None:
        script = workflow_step_script(
            self.workflow, "Validate Protected Hosted Signing Context"
        )
        for contract in (
            "environments/syswarden-release-qualification",
            '.type == "required_reviewers"',
            '.type == "branch_policy"',
            '"${reviewer_rule_count}" != "1"',
            '"${reviewer_entry_count}" != "1"',
            '"${owner_reviewer_count}" != "1"',
            '"${prevent_self_review}" != "false"',
            '"${protection_rule_count}" != "2"',
            ".deployment_branch_policy[$field]",
            "required_environment_boolean",
            "required_top_level_environment_boolean",
            '"${can_admins_bypass}" != "false"',
            "forbid administrator bypass",
            "deployment-branch-policies",
            '.name == "main" and .type == "branch"',
            '"${policy_count}" != "1"',
            '"${main_policy_count}" != "1"',
            '"${RUNNER_ENVIRONMENT_CONTEXT}" != "github-hosted"',
        ):
            self.assertIn(contract, script)
        self.assertIn('.reviewer.login == $owner', script)
        self.assertNotIn("/actions/runners", script)
        result = run_environment_gate(script, valid_environment(), valid_policies())
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_hosted_environment_and_context_are_adversarially_fail_closed(self) -> None:
        script = workflow_step_script(
            self.workflow, "Validate Protected Hosted Signing Context"
        )
        for name, overrides in (
            ("actor", {"EVENT_ACTOR": "contributor"}),
            ("triggering actor", {"EVENT_TRIGGERING_ACTOR": "contributor"}),
            ("attempt", {"RUN_ATTEMPT": "2"}),
            ("event", {"EVENT_NAME": "push"}),
            ("ref", {"EVENT_REF": "refs/heads/release"}),
            ("sha", {"EVENT_SHA": "b" * 40}),
            ("host type", {"RUNNER_ENVIRONMENT_CONTEXT": "self-hosted"}),
            ("os", {"RUNNER_OS_CONTEXT": "Windows"}),
            ("arch", {"RUNNER_ARCH_CONTEXT": "S390X"}),
        ):
            with self.subTest(context=name):
                result = run_environment_gate(
                    script,
                    valid_environment(),
                    valid_policies(),
                    context_overrides=overrides,
                )
                self.assertNotEqual(result.returncode, 0, result.stderr)

        environment_mutations: list[tuple[str, dict[str, object]]] = []
        for field, value in (
            ("can_admins_bypass", True),
            ("can_admins_bypass", "false"),
        ):
            mutated = json.loads(json.dumps(valid_environment()))
            mutated[field] = value
            environment_mutations.append((f"top-level {field}={value!r}", mutated))
        for field, value in (
            ("protected_branches", True),
            ("protected_branches", "false"),
            ("custom_branch_policies", False),
            ("custom_branch_policies", "true"),
        ):
            mutated = json.loads(json.dumps(valid_environment()))
            mutated["deployment_branch_policy"][field] = value
            environment_mutations.append((f"branch policy {field}={value!r}", mutated))
        for name, reviewers, prevent_self_review in (
            ("missing reviewer", [], False),
            (
                "wrong reviewer",
                [{"type": "User", "reviewer": {"login": "other", "id": 2}}],
                False,
            ),
            (
                "team reviewer",
                [{"type": "Team", "reviewer": {"login": "owners", "id": 3}}],
                False,
            ),
            (
                "self review forbidden",
                [
                    {
                        "type": "User",
                        "reviewer": {"login": "duggytuxy", "id": 1},
                    }
                ],
                True,
            ),
        ):
            mutated = json.loads(json.dumps(valid_environment()))
            mutated["protection_rules"][0]["reviewers"] = reviewers
            mutated["protection_rules"][0]["prevent_self_review"] = (
                prevent_self_review
            )
            environment_mutations.append((name, mutated))
        for name, environment in environment_mutations:
            with self.subTest(environment=name):
                result = run_environment_gate(script, environment, valid_policies())
                self.assertNotEqual(result.returncode, 0, result.stderr)

        for name, policies in (
            ("no policy", [{"total_count": 0, "branch_policies": []}]),
            (
                "wrong branch",
                [
                    {
                        "total_count": 1,
                        "branch_policies": [{"name": "release", "type": "branch"}],
                    }
                ],
            ),
            (
                "extra branch",
                [
                    {
                        "total_count": 2,
                        "branch_policies": [
                            {"name": "main", "type": "branch"},
                            {"name": "release", "type": "branch"},
                        ],
                    }
                ],
            ),
        ):
            with self.subTest(policy=name):
                result = run_environment_gate(script, valid_environment(), policies)
                self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_candidate_context_is_exact_main_sha_and_pre_tag_in_both_stages(self) -> None:
        for step_name in (
            "Validate Manual Main Pre-Tag Context",
            "Revalidate Exact Hosted Candidate Commit",
        ):
            script = workflow_step_script(self.workflow, step_name)
            for contract in (
                "./scripts/versioning.sh inspect",
                "./scripts/versioning.sh validate-commit",
                "git merge-base --is-ancestor",
                "git show-ref --verify --quiet",
                "git ls-remote --exit-code --refs origin",
            ):
                self.assertIn(contract, script)
        self.assertNotIn("--tag-phase", self.workflow)
        self.assertNotIn("--require-tag", self.workflow)

    def test_package_main_is_independently_resolved_on_hosted_runner(self) -> None:
        for step_name in (
            "Resolve Unique Successful Main Package Artifact",
            "Resolve Exact Package Main Artifact for Hosted Signing",
        ):
            script = workflow_step_script(self.workflow, step_name)
            for contract in (
                "actions/workflows/package.yml/runs",
                "-f event=push",
                '-f head_sha="${RELEASE_SHA}"',
                '.head_branch == "main"',
                '.event == "push"',
                '"${run_status}" != "completed"',
                '"${run_conclusion}" != "success"',
                "actions/runs/${run_id}/artifacts",
                '"$(jq \'length\' <<< "${artifact_matches}")" != "1"',
            ):
                self.assertIn(contract, script)
        self.assertEqual(self.workflow.count("actions/workflows/package.yml/runs"), 2)

        for step_name, output_reference in (
            (
                "Download Exact Candidate Package Artifact",
                "${{ steps.candidate.outputs.artifact_id }}",
            ),
            (
                "Download Exact Package Main Bytes for Hosted Signing",
                "${{ steps.hosted_candidate.outputs.artifact_id }}",
            ),
        ):
            step = workflow_step(self.workflow, step_name)
            self.assertIn(f"artifact-ids: {output_reference}", step)
            self.assertIn("merge-multiple: true", step)
            self.assertNotIn("\n          name:", step)

    def test_native_signing_run_and_single_artifact_are_exact(self) -> None:
        script = workflow_step_script(
            self.workflow, "Resolve Unique Protected Native Signing Bundle"
        )
        release_sha = "a" * 40
        name = f"syswarden-native-signed-packages-qualified-4.10.0-456-1-{release_sha}"
        run = {
            "id": 456,
            "path": ".github/workflows/native-package-signing.yml",
            "head_sha": release_sha,
            "head_branch": "main",
            "event": "workflow_dispatch",
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
        }
        artifact = {
            "id": 789,
            "name": name,
            "expired": False,
            "size_in_bytes": 4096,
            "digest": "sha256:" + "b" * 64,
            "workflow_run": {"id": 456, "head_sha": release_sha},
        }
        result, output = run_native_signing_resolver(script, [run], [artifact])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("run_id=456\n", output)
        self.assertIn("artifact_id=789\n", output)
        self.assertIn("artifact_digest=sha256:" + "b" * 64 + "\n", output)

        failed_run = {**run, "id": 455, "conclusion": "failure"}
        result, output = run_native_signing_resolver(
            script, [failed_run, run], [artifact]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("run_id=456\n", output)

        cases = (
            ([run, run], [artifact]),
            ([{**run, "head_branch": "feature"}], [artifact]),
            ([{**run, "event": "push"}], [artifact]),
            ([{**run, "run_attempt": 2}], [artifact]),
            ([{**run, "conclusion": "failure"}], [artifact]),
            ([run], [artifact, {**artifact, "id": 790}]),
            ([run], [{**artifact, "expired": True}]),
            ([run], [{**artifact, "digest": ""}]),
            ([run], [{**artifact, "workflow_run": {"id": 456, "head_sha": "c" * 40}}]),
        )
        for runs, artifacts in cases:
            with self.subTest(runs=runs, artifacts=artifacts):
                failed, _ = run_native_signing_resolver(script, runs, artifacts)
                self.assertNotEqual(failed.returncode, 0)

        publication_gate = workflow_step_script(
            self.workflow, "Verify and Bind Exact Native Signing Bundle"
        )
        self.assertIn(
            'policy_document["status"] != "qualified" or '
            'policy_document["publishing"] is not True',
            publication_gate,
        )
        self.assertIn(
            "native signature policy is not approved for release publication",
            publication_gate,
        )

    def test_hosted_native_evidence_resolution_is_independent_and_fail_closed(
        self,
    ) -> None:
        script = workflow_step_script(
            self.workflow, "Independently Resolve Native Evidence for Hosted Seal"
        )
        release_sha = "a" * 40
        artifact_name = f"syswarden-native-evidence-v4.10.0-{release_sha}"
        run: dict[str, object] = {
            "id": 456,
            "path": ".github/workflows/native-release-evidence.yml",
            "head_sha": release_sha,
            "head_branch": "main",
            "event": "workflow_dispatch",
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
        }
        artifact: dict[str, object] = {
            "id": 789,
            "name": artifact_name,
            "expired": False,
            "size_in_bytes": 4096,
            "digest": "sha256:" + "b" * 64,
            "workflow_run": {"id": 456, "head_sha": release_sha},
        }
        result, output = run_hosted_native_evidence_resolver(
            script, [run], [artifact]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            output,
            "run_id=456\n"
            "artifact_id=789\n"
            f"artifact_name={artifact_name}\n"
            f"artifact_digest=sha256:{'b' * 64}\n",
        )

        invalid_responses = (
            ([run, run], [artifact]),
            ([{**run, "path": ".github/workflows/other.yml"}], [artifact]),
            ([{**run, "head_sha": "c" * 40}], [artifact]),
            ([{**run, "head_branch": "feature"}], [artifact]),
            ([{**run, "event": "push"}], [artifact]),
            ([{**run, "run_attempt": 2}], [artifact]),
            ([{**run, "status": "in_progress"}], [artifact]),
            ([{**run, "conclusion": "failure"}], [artifact]),
            ([run], [artifact, {**artifact, "id": 790}]),
            ([run], [{**artifact, "name": "replacement"}]),
            ([run], [{**artifact, "expired": True}]),
            ([run], [{**artifact, "size_in_bytes": 0}]),
            ([run], [{**artifact, "digest": ""}]),
            ([run], [{**artifact, "workflow_run": {"id": 455, "head_sha": release_sha}}]),
            ([run], [{**artifact, "workflow_run": {"id": 456, "head_sha": "c" * 40}}]),
        )
        for runs, artifacts in invalid_responses:
            with self.subTest(runs=runs, artifacts=artifacts):
                failed, _ = run_hosted_native_evidence_resolver(
                    script, runs, artifacts
                )
                self.assertNotEqual(failed.returncode, 0)

        for claim, value in (
            ("CLAIMED_RUN_ID", "455"),
            ("CLAIMED_ARTIFACT_ID", "790"),
            ("CLAIMED_ARTIFACT_NAME", "replacement"),
            ("CLAIMED_ARTIFACT_DIGEST", "sha256:" + "c" * 64),
        ):
            with self.subTest(claim=claim):
                failed, _ = run_hosted_native_evidence_resolver(
                    script,
                    [run],
                    [artifact],
                    claimed_overrides={claim: value},
                )
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(
                    "claims differ from the independently resolved GitHub identities",
                    failed.stderr,
                )

    def test_unsigned_artifact_is_resolved_by_exact_run_bound_identity(self) -> None:
        script = workflow_step_script(
            self.workflow, "Resolve Exact Unsigned Qualification Artifact"
        )
        release_sha = "a" * 40
        artifact_name = (
            "syswarden-release-qualification-unsigned-123456-1-" + release_sha
        )
        valid_artifact: dict[str, object] = {
            "id": 987654,
            "name": artifact_name,
            "expired": False,
            "size_in_bytes": 4096,
            "workflow_run": {"id": 123456, "head_sha": release_sha},
        }
        result, output = run_unsigned_artifact_resolver(script, [valid_artifact])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            output,
            f"artifact_id=987654\nartifact_name={artifact_name}\n",
        )

        invalid_cases: list[tuple[list[dict[str, object]], dict[str, str] | None]] = [
            ([valid_artifact, valid_artifact], None),
            ([{**valid_artifact, "expired": True}], None),
            ([{**valid_artifact, "size_in_bytes": 0}], None),
            (
                [
                    {
                        **valid_artifact,
                        "workflow_run": {"id": 123457, "head_sha": release_sha},
                    }
                ],
                None,
            ),
            (
                [
                    {
                        **valid_artifact,
                        "workflow_run": {"id": 123456, "head_sha": "b" * 40},
                    }
                ],
                None,
            ),
            (
                [valid_artifact],
                {"EXPECTED_UNSIGNED_ARTIFACT_NAME": "unexpected-artifact"},
            ),
        ]
        for artifacts, overrides in invalid_cases:
            with self.subTest(artifacts=artifacts, overrides=overrides):
                result, _ = run_unsigned_artifact_resolver(
                    script, artifacts, context_overrides=overrides
                )
                self.assertNotEqual(result.returncode, 0)

    def test_hosted_package_byte_gate_precedes_candidate_reuse_without_secrets(self) -> None:
        gate_name = "Require Successful Qualification Before Release Signing"
        gate = workflow_step_script(self.workflow, gate_name)
        verify_name = "Revalidate Attested Candidate Update Before Final Seal"
        reuse_name = "Reuse and Verify Exact Candidate Update Manifest"
        reuse = workflow_step_script(self.workflow, reuse_name)
        for contract in (
            "sha256sum --check --strict EVIDENCE_SHA256SUMS.txt",
            "expected_manifest_files",
            "manifest_line_count",
            "unsigned qualification checksum coverage is not exact",
            "verify-packages",
            "cmp -s",
            '"${CANDIDATE_RUN_ID}" != "${EXPECTED_CANDIDATE_RUN_ID}"',
            "release_qualification_adapter.py",
            "release_qualification_gate.py",
            "all(.[]; . == 0)",
            "printf 'verified=true\\n'",
        ):
            self.assertIn(contract, gate)
        self.assertEqual(gate.count("verify-packages"), 2)
        self.assertNotIn("${{ secrets.", gate)
        self.assertEqual(self.workflow.count("${{ secrets."), 0)
        self.assertLess(self.workflow.index(gate_name), self.workflow.index(verify_name))
        self.assertLess(self.workflow.index(verify_name), self.workflow.index(reuse_name))
        self.assertIn("env -u SYSWARDEN_UPDATE_ED25519_PRIVATE_KEY", reuse)
        self.assertEqual(reuse.count("cmp --"), 2)
        self.assertNotIn("generate", reuse)
        self.assertNotIn("set -x", reuse)
        candidate = (
            REPOSITORY / ".github" / "workflows" / "candidate-update-bundle.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(
            candidate.count("secrets.SYSWARDEN_UPDATE_ED25519_PRIVATE_KEY"), 1
        )

    def test_unsigned_and_final_artifact_names_and_inventories_are_exact(self) -> None:
        x64 = workflow_job(self.workflow, "qualify-release")
        hosted = workflow_job(self.workflow, "seal-release")
        unsigned_name = (
            "syswarden-release-qualification-unsigned-"
            "${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${RELEASE_SHA}"
        )
        self.assertIn(unsigned_name, x64)
        self.assertIn(
            "EXPECTED_UNSIGNED_ARTIFACT_NAME: ${{ needs.qualify-release.outputs.unsigned_artifact_name }}",
            hosted,
        )
        self.assertIn(
            "artifact-ids: ${{ steps.unsigned_artifact.outputs.artifact_id }}",
            hosted,
        )
        self.assertIn("merge-multiple: true", hosted)
        self.assertIn("name: syswarden-release-qualification", hosted)
        self.assertNotIn("name: syswarden-release-qualification\n", x64)
        unsigned_seal = workflow_step_script(
            self.workflow, "Seal Exact Unsigned Qualification Evidence Inventory"
        )
        unsigned_seal_step = workflow_step(
            self.workflow, "Seal Exact Unsigned Qualification Evidence Inventory"
        )
        self.assertEqual(
            unsigned_seal_step.count(
                "RELEASE_SHA: ${{ inputs.release_sha }}"
            ),
            1,
        )
        self.assertNotIn("update/syswarden-update-manifest-v1.json", unsigned_seal)
        final_seal = workflow_step_script(
            self.workflow, "Seal Exact Qualification Evidence Inventory"
        )
        for contract in (
            "update/syswarden-update-manifest-v1.json",
            "update/syswarden-update-manifest-v1.json.sig",
            'rm -f -- "${UNSIGNED_EVIDENCE_ROOT}/EVIDENCE_SHA256SUMS.txt"',
            "sha256sum --check --strict EVIDENCE_SHA256SUMS.txt",
            '-eq "$(( ${#sorted_expected[@]} + 1 ))"',
        ):
            self.assertIn(contract, final_seal)

    def test_candidate_update_inventory_is_exact_in_all_three_seals(self) -> None:
        files = (
            "native-release-evidence/candidate-update/CANDIDATE_UPDATE_BUNDLE.json",
            "native-release-evidence/candidate-update/CANDIDATE_UPDATE_SHA256SUMS.txt",
            "native-release-evidence/candidate-update/node01/syswarden-update-manifest-v1.json",
            "native-release-evidence/candidate-update/node01/syswarden-update-manifest-v1.json.sig",
            "native-release-evidence/candidate-update/node01/syswarden_${candidate_version}_amd64.deb",
            "native-release-evidence/candidate-update/verification/producer-attestation.jsonl",
            "native-release-evidence/candidate-update/verification/syswarden_${candidate_version}_amd64.deb.asc",
        )
        directories = (
            "native-release-evidence/candidate-update",
            "native-release-evidence/candidate-update/node01",
            "native-release-evidence/candidate-update/verification",
        )
        for step_name in (
            "Seal Exact Unsigned Qualification Evidence Inventory",
            "Require Successful Qualification Before Release Signing",
            "Seal Exact Qualification Evidence Inventory",
        ):
            step = workflow_step_script(self.workflow, step_name)
            for path in files:
                self.assertIn(f'"{path}"', step, f"{step_name}: {path}")
            for path in directories:
                self.assertRegex(
                    step,
                    rf"(?m)^\s+{re.escape(path)}\s*$",
                    f"{step_name}: {path}",
                )

    def test_candidate_update_is_independently_resolved_and_byte_revalidated(self) -> None:
        resolve = workflow_step_script(
            self.workflow, "Resolve Unique Protected Candidate Update Bundle"
        )
        verify = workflow_step_script(
            self.workflow, "Independently Verify Protected Candidate Update Bundle"
        )
        native = workflow_step_script(
            self.workflow, "Revalidate Candidate-Bound Native Release Evidence"
        )
        for contract in (
            "actions/workflows/candidate-update-bundle.yml/runs",
            '.path == ".github/workflows/candidate-update-bundle.yml"',
            ".run_attempt == 1",
            '.status == "completed"',
            '.conclusion == "success"',
            "candidate update run must expose exactly one artifact",
            '^sha256:[0-9a-f]{64}$',
        ):
            self.assertIn(contract, resolve)
        for contract in (
            "CANDIDATE_UPDATE_SHA256SUMS.txt",
            "sha256sum --check --strict CANDIDATE_UPDATE_SHA256SUMS.txt",
            '.source == {native_signing_workflow:',
            'gh attestation verify "${descriptor}"',
            "--deny-self-hosted-runners",
            "update_manifest.go verify",
            '--packages "${CANDIDATE_PACKAGES_DIR}"',
            'cmp -- "${deb}"',
            'cmp -- "${deb_signature}"',
            "producer_attestation_sha256",
        ):
            self.assertIn(contract, verify)
        self.assertNotIn('--packages "${NATIVE_SIGNING_DIR}/packages"', verify)
        for contract in (
            'qualification_bundle_identity == $bundle_identity',
            'qualification_bundle_descriptor_sha256 == $descriptor_sha256',
            'qualification_bundle_producer_attestation_sha256 == $producer_attestation_sha256',
            'manifest_sha256 == $manifest_sha256',
            'manifest_signature_sha256 == $manifest_signature_sha256',
            'detached_package_signature_sha256 == $detached_signature_sha256',
            'cmp -- "${CANDIDATE_UPDATE_SOURCE_DIR}/${relative}"',
            '.schema_version == 3',
        ):
            self.assertIn(contract, native)
        self.assertEqual(self.workflow.count("secrets.SYSWARDEN_UPDATE_ED25519_PRIVATE_KEY"), 0)

    def test_hosted_signing_tool_is_built_tested_and_revalidated_from_checkout(self) -> None:
        hosted = workflow_job(self.workflow, "seal-release")
        checkout = hosted.index("Checkout Exact Hosted Signing Commit")
        byte_gate = hosted.index("Require Successful Qualification Before Release Signing")
        build = hosted.index("Build and Test Candidate Update Manifest Verifier")
        revalidate = hosted.index("Revalidate Hosted Candidate Manifest Verifier")
        verify = hosted.index("Revalidate Attested Candidate Update Before Final Seal")
        reuse = hosted.index("Reuse and Verify Exact Candidate Update Manifest")
        self.assertLess(checkout, byte_gate)
        self.assertLess(byte_gate, build)
        self.assertLess(build, revalidate)
        self.assertLess(revalidate, verify)
        self.assertLess(verify, reuse)
        build_script = workflow_step_script(
            self.workflow, "Build and Test Candidate Update Manifest Verifier"
        )
        self.assertIn("GOFLAGS=-mod=readonly go test", build_script)
        self.assertIn("GOFLAGS=-mod=readonly go build", build_script)
        self.assertIn("update_manifest_test.go", build_script)
        self.assertEqual(build_script.count("git rev-parse --verify 'HEAD^{commit}'"), 2)
        self.assertEqual(build_script.count("git status --porcelain=v1"), 2)
        revalidate_script = workflow_step_script(
            self.workflow, "Revalidate Hosted Candidate Manifest Verifier"
        )
        self.assertIn("EXPECTED_MANIFEST_TOOL_SHA256", revalidate_script)
        self.assertIn("actual_tool_sha256", revalidate_script)

    def test_native_amd64_lifecycle_shard_is_single_and_fail_closed(self) -> None:
        step_name = "Run and Aggregate Native AMD64 Package Lifecycle Shard"

        def assert_contract(workflow: str) -> None:
            script = workflow_step_script(workflow, step_name)
            for contract in (
                '--architecture-shard amd64',
                '--output "${RAW_DIR}/package-lifecycle-amd64.json"',
                '--aggregate-amd64-report "${RAW_DIR}/package-lifecycle-amd64.json"',
                '--output "${RAW_DIR}/package-lifecycle-raw.json"',
                'amd64_rc=$?',
                'aggregate_rc=$?',
                'if [[ "${aggregate_rc}" -eq 0 && "${amd64_rc}" -ne 0 ]]',
                'aggregate_rc=97',
                '"${STATUS_DIR}/package-lab-amd64.rc"',
                '"${STATUS_DIR}/package-lab.rc"',
            ):
                self.assertIn(contract, script)
            self.assertEqual(
                script.count('"${STATUS_DIR}/package-lab-amd64.rc"'), 2
            )
            self.assertEqual(script.count("scripts/ci/package_lifecycle_lab.py"), 2)
            self.assertEqual(
                script.count('--expected-target-release "${RELEASE_TAG}"'), 2
            )
            self.assertEqual(len(re.findall(r"(?m)^set \+e$", script)), 1)
            self.assertEqual(len(re.findall(r"(?m)^set -e$", script)), 1)
            self.assertEqual(script.count("--pull-policy never"), 1)
            self.assertEqual(workflow.count("--architecture-shard"), 1)
            self.assertEqual(workflow.count("--architecture-shard amd64"), 1)
            self.assertEqual(workflow.count("--aggregate-amd64-report"), 1)
            self.assertNotIn("--pull-policy always", workflow)

        assert_contract(self.workflow)
        for old, new in (
            ('aggregate_rc=97', 'aggregate_rc=0'),
            ('amd64_rc=$?', 'amd64_rc=0'),
            ('aggregate_rc=$?', 'aggregate_rc=0'),
            ('"${STATUS_DIR}/package-lab-amd64.rc"', '"/tmp/shard.rc"'),
        ):
            with self.subTest(mutation=old), self.assertRaises(AssertionError):
                assert_contract(self.workflow.replace(old, new, 1))

    def test_three_packages_and_eight_native_matrix_cells_are_exact(self) -> None:
        catalog = self.package_qualification_matrix
        cells = catalog["cells"]
        self.assertEqual(catalog["target_release"], "v4.04.3")
        self.assertEqual(
            catalog["architecture"],
            package_qualification_matrix.EXPECTED_ARCHITECTURE,
        )
        self.assertEqual(len(cells), 8)
        self.assertEqual(
            tuple(cell["id"] for cell in cells),
            tuple(
                contract.identifier
                for contract in package_qualification_matrix.EXPECTED_CELLS
            ),
        )
        self.assertEqual(
            tuple(cell["image"] for cell in cells),
            tuple(
                contract.image
                for contract in package_qualification_matrix.EXPECTED_CELLS
            ),
        )

        runtime_platforms = package_lifecycle_lab.DEFAULT_PLATFORMS
        self.assertEqual(len(runtime_platforms), 8)
        self.assertEqual(
            tuple(platform.cell_id for platform in runtime_platforms),
            tuple(cell["id"] for cell in cells),
        )
        self.assertEqual(
            tuple(platform.version for platform in runtime_platforms),
            tuple(cell["version"] for cell in cells),
        )
        self.assertEqual(
            tuple(platform.image for platform in runtime_platforms),
            tuple(cell["image"] for cell in cells),
        )
        self.assertEqual(
            {platform.distribution for platform in runtime_platforms},
            {"debian", "ubuntu", "fedora", "almalinux", "alpine"},
        )
        self.assertTrue(
            all(platform.architecture == "amd64" for platform in runtime_platforms)
        )
        self.assertIn('REQUIRED_FAMILIES = ("deb", "rpm", "apk")', self.package_lab)

        expected_files = (
            "packages/candidate/SHA256SUMS.txt",
            "packages/candidate/syswarden-${candidate_version}-1.x86_64.rpm",
            "packages/candidate/syswarden_${candidate_version}_amd64.deb",
            "packages/candidate/syswarden_${candidate_version}_x86_64.apk",
            "packages/previous/SHA256SUMS.txt",
            "packages/previous/syswarden-${previous_version}-1.x86_64.rpm",
            "packages/previous/syswarden_${previous_version}_amd64.deb",
            "packages/previous/syswarden_${previous_version}_x86_64.apk",
        )

        def assert_inventories(workflow: str) -> None:
            for step_name, raw_count in (
                ("Seal Exact Unsigned Qualification Evidence Inventory", 1),
                ("Require Successful Qualification Before Release Signing", 2),
                ("Seal Exact Qualification Evidence Inventory", 1),
            ):
                script = workflow_step_script(workflow, step_name)
                for relative in expected_files:
                    self.assertEqual(script.count(relative), 1, (step_name, relative))
                self.assertEqual(
                    script.count("raw/package-lifecycle-amd64.json"), raw_count
                )
                self.assertEqual(
                    script.count("raw/package-lifecycle-raw.json"), raw_count
                )
                self.assertEqual(script.count("raw/nftables-raw.json"), raw_count)

        assert_inventories(self.workflow)
        removed = expected_files[2]
        with self.assertRaises(AssertionError):
            assert_inventories(self.workflow.replace(removed, "", 1))

    def test_frozen_previous_release_assets_and_transition_are_fail_closed(self) -> None:
        script = workflow_step_script(
            self.workflow, "Download Latest Public Previous Packages by Asset ID"
        )
        for contract in (
            '"repos/${GITHUB_REPOSITORY}/releases/latest"',
            '"repos/${GITHUB_REPOSITORY}/releases/${release_id}/assets"',
            '"$(jq -r \'.tag_name\' <<< "${release_json}")" != "${PREVIOUS_TAG}"',
            '"$(jq -r \'.draft\' <<< "${release_json}")" != "false"',
            '"$(jq -r \'.prerelease\' <<< "${release_json}")" != "false"',
            'if [[ "${PREVIOUS_TAG}" == "v4.02.8" ]]',
            'transition_required=false',
            'transition_required=true',
            'public-release-assets.json',
            'public-SHA256SUMS.txt',
            'v4.02.8-linux-transition.json',
            'normalize-v4028-linux-packages',
            '"repos/${GITHUB_REPOSITORY}/releases/assets/${asset_id}"',
            "-H 'Accept: application/octet-stream'",
            '"${asset_state}" != "uploaded"',
            'baseline_commit="$(jq -er \'.package_sources.baseline.commit\'',
            'previous_commit="$(git rev-parse --verify "refs/tags/${PREVIOUS_TAG}^{commit}")"',
            '"${previous_commit}" != "${baseline_commit}"',
            '"${asset_id}" != "${expected_asset_id}"',
            '"${asset_size}" != "${expected_asset_size}"',
            '"${expected_asset_sha256}"',
            "sha256sum \"${destination}\"",
            "stat -c '%s' \"${destination}\"",
            "printf 'commit_sha=%s\\n'",
            'verify-packages',
        ):
            self.assertIn(contract, script)
        expected_assets = script.split("expected_assets=(", 1)[1].split(
            "\n)", 1
        )[0]
        for asset in (
            "syswarden_${previous_version}_amd64.deb",
            "syswarden-${previous_version}-1.x86_64.rpm",
            "syswarden_${previous_version}_x86_64.apk",
            "SHA256SUMS.txt",
        ):
            self.assertEqual(expected_assets.count(asset), 1, asset)
        self.assertEqual(script.count("normalize-v4028-linux-packages"), 1)
        self.assertEqual(script.count("verify-packages"), 1)
        for contract in (
            '"${previous_commit}" != "${baseline_commit}"',
            '"${asset_id}" != "${expected_asset_id}"',
            '"${asset_size}" != "${expected_asset_size}"',
            '"$(sha256sum "${destination}" | awk \'{print $1}\')" !=',
        ):
            with self.subTest(fail_closed_contract=contract), self.assertRaises(
                AssertionError
            ):
                mutated = self.workflow.replace(contract, "false", 1)
                mutated_script = workflow_step_script(
                    mutated,
                    "Download Latest Public Previous Packages by Asset ID",
                )
                self.assertIn(contract, mutated_script)

    def test_native_runtime_is_isolated_and_has_no_pull_fallback(self) -> None:
        for contract in (
            '"runtime_mode": "active-real-init"',
            '"--network=none"',
            '"--pid=private"',
            '"--cgroupns=private"',
            '"--ipc=private"',
            '"--uts=private"',
            '"--security-opt=no-new-privileges"',
            '"cgroups_version": "v2"',
            '"cgroup_manager": "systemd"',
            '"service_is_remote": False',
            '"CAP_NET_ADMIN", "CAP_SYS_BOOT"',
            '"--cap-add=SYS_ADMIN"',
            '"--cap-add=SYS_PTRACE"',
            '"--bounding-set=-sys_admin"',
            '"--inh-caps=-sys_admin"',
            '"--ambient-caps=-sys_admin"',
            '"--no-new-privs"',
            '"lifecycle_exec_security"',
            '"core_process_security"',
        ):
            self.assertIn(contract, self.package_lab)
        for forbidden in (
            '"--privileged"',
            '"--network=host"',
            '"--pid=host"',
            '"--ipc=host"',
            '"--uts=host"',
            "/run/podman/podman.sock",
            "/var/run/docker.sock",
            '"--device"',
        ):
            self.assertNotIn(forbidden, self.package_lab)
        qualify = workflow_job(self.workflow, "qualify-release")
        self.assertNotRegex(qualify, r"(?m)^\s*sudo(?:\s|$)")
        self.assertEqual(self.workflow.count("--pull-policy never"), 2)
        self.assertNotIn("--pull-policy always", self.workflow)

    def test_evidence_is_bound_to_one_run_and_source(self) -> None:
        lifecycle = workflow_step_script(
            self.workflow, "Run and Aggregate Native AMD64 Package Lifecycle Shard"
        )
        for argument in (
            "--qualification-repository",
            "--qualification-release-sha",
            "--qualification-release-tag",
            "--qualification-previous-tag",
            "--qualification-workflow-run-id",
            "--qualification-workflow-run-attempt",
            "--qualification-candidate-run-id",
            "--qualification-candidate-artifact-id",
            "--qualification-candidate-artifact-name",
            "--qualification-previous-release-id",
        ):
            self.assertEqual(lifecycle.count(argument), 1, argument)
        for argument in (
            "--package-amd64-shard",
            "--expected-repository",
            "--expected-workflow-run-id",
            "--expected-workflow-run-attempt",
            "--expected-candidate-run-id",
            "--expected-candidate-artifact-id",
            "--expected-candidate-artifact-name",
            "--expected-previous-release-id",
        ):
            self.assertEqual(self.workflow.count(argument), 3, argument)
        matrix_argument = '--qualification-matrix "${GITHUB_WORKSPACE}/${QUALIFICATION_MATRIX_PATH}"'
        self.assertEqual(lifecycle.count(matrix_argument), 2)
        self.assertEqual(self.workflow.count(matrix_argument), 5)
        for step_name in (
            "Build and Verify Bound Laboratory Envelopes",
            "Enforce Final Release Qualification Verdict",
            "Require Successful Qualification Before Release Signing",
        ):
            self.assertIn(
                matrix_argument,
                workflow_step_script(self.workflow, step_name),
                step_name,
            )
        provenance = workflow_step_script(
            self.workflow, "Record Qualification Provenance Context"
        )
        self.assertIn("schema_version: 5", provenance)
        for key in (
            "repository",
            "release_tag",
            "release_sha",
            "previous_tag",
            "previous_commit_sha",
            "candidate_package_run_id",
            "candidate_package_artifact_id",
            "candidate_package_artifact_name",
            "candidate_package_artifact_digest",
            "native_signing_run_id",
            "native_signing_artifact_id",
            "native_signing_artifact_name",
            "native_signing_artifact_digest",
            "native_evidence_run_id",
            "native_evidence_artifact_id",
            "native_evidence_artifact_name",
            "native_evidence_artifact_digest",
            "previous_release_id",
            "previous_package_asset_ids",
        ):
            self.assertIn(key, provenance)
        self.assertEqual(
            self.workflow.count(
                "([.previous_package_asset_ids[].name] | sort) == (["
            ),
            1,
        )
        for exact_name in (
            '"SHA256SUMS.txt"',
            '("syswarden-" + ($previous_tag | ltrimstr("v")) + "-1.x86_64.rpm")',
            '("syswarden_" + ($previous_tag | ltrimstr("v")) + "_amd64.deb")',
            '("syswarden_" + ($previous_tag | ltrimstr("v")) + "_x86_64.apk")',
        ):
            self.assertIn(exact_name, self.workflow)
        for matrix_binding in (
            "$qualification_matrix[0].package_sources.baseline.commit",
            "$qualification_matrix[0].package_sources.baseline.release_id",
            "map({name, id}) | sort_by(.name)",
        ):
            self.assertIn(matrix_binding, self.workflow)
        self.assertEqual(self.workflow.count(".schema_version == 5"), 1)

    def test_native_release_evidence_is_unique_attested_and_revalidated(self) -> None:
        resolver = workflow_step_script(
            self.workflow, "Resolve Unique Protected Native Release Evidence"
        )
        for contract in (
            "actions/workflows/native-release-evidence.yml/runs",
            '.path == ".github/workflows/native-release-evidence.yml"',
            '.run_attempt == 1',
            '.conclusion == "success"',
            "actions/runs/${run_id}/artifacts",
            "sha256:[0-9a-f]{64}",
        ):
            self.assertIn(contract, resolver)
        download = workflow_step(self.workflow, "Download Exact Native Release Evidence")
        self.assertIn("artifact-ids: ${{ steps.native_evidence.outputs.artifact_id }}", download)
        gate = workflow_step_script(
            self.workflow, "Revalidate Candidate-Bound Native Release Evidence"
        )
        for contract in (
            "ha_v2_native_evidence.py",
            "native_capability_evidence.py aggregate",
            "performance_gate.py",
            "performance/ADAPTER_CONFIG.json",
            "source_allocation_gate.py validate",
            "performance_channel_aggregate.py",
            "source_allocation_contract_v4.10.0.json",
            '"${allocation_bundle}/EVIDENCE.json"',
            "performance/AGGREGATE.json",
            "node01_migration_evidence.py validate",
            "node01_migration_contract_v4.10.0.json",
            "native_lifecycle_evidence.py",
            "native_lifecycle_bundle_verify.py",
            "native_lifecycle_contract_v4.10.0.json",
            "native-lifecycle/RAW_EVIDENCE.tar",
            "native-lifecycle/VERDICT.json",
            "native_feed_evidence.py",
            "native_feed_contract_v4.10.0.json",
            "native-feed/EVIDENCE.json",
            "native-feed/VERDICT.json",
            'gh attestation verify \\\n  "${NATIVE_RELEASE_EVIDENCE_DIR}/NATIVE_RELEASE_EVIDENCE_MANIFEST.json"',
            '"${GITHUB_REPOSITORY}/.github/workflows/native-release-evidence.yml"',
            '--signer-digest "${RELEASE_SHA}"',
            '--source-digest "${RELEASE_SHA}"',
            '--source-ref "refs/heads/main"',
            "--digest-alg sha256",
            ".verificationResult.statement.predicateType",
            '.name == "NATIVE_RELEASE_EVIDENCE_MANIFEST.json"',
            "NATIVE_RELEASE_EVIDENCE_MANIFEST.json",
            "QUALIFICATION_BINDING.json",
        ):
            self.assertIn(contract, gate)
        for rhel_contract in (
            "RPM-A9-RHELPO",
            "RPM-A10-RHELPO",
            '--signing-bundle "${NATIVE_SIGNING_DIR}"',
            "rhel-package-owned/evidence/SIGNING_PROVENANCE.json",
            "node05-almalinux9.8-rhelpo.json",
            "node03-almalinux10.2-rhelpo.json",
            '--rhel-rpm-package-name "${rhel_rpm_package_name}"',
            '--node03-ssh-host-key-sha256',
            "rhel_package_owned:{",
            "updater_manifest_included:false",
        ):
            self.assertIn(rhel_contract, gate)
        self.assertIn(
            'find -P "${NATIVE_RELEASE_EVIDENCE_DIR}" -mindepth 1 -print0',
            gate,
        )
        self.assertIn(
            "downloaded native evidence contains a symlink or foreign owner",
            gate,
        )
        self.assertIn(
            "downloaded native evidence contains a special entry",
            gate,
        )
        manifest_bytes = gate.index("manifest.get(\"files\")")
        mode_normalization = gate.index('chmod -R go-rwx "${NATIVE_RELEASE_EVIDENCE_DIR}"')
        probe_modes = gate.index('chmod 0700 \\\n  "${NATIVE_RELEASE_EVIDENCE_DIR}/source-allocation/baseline-probe"')
        private_adapter_config = gate.index(
            'install -m 0600 -- \\\n  "${NATIVE_RELEASE_EVIDENCE_DIR}/performance/ADAPTER_CONFIG.json"'
        )
        performance_gate = gate.index("performance_gate.py")
        allocation_validation = gate.index("source_allocation_gate.py validate")
        performance_aggregate = gate.index("performance_channel_aggregate.py")
        aggregate_comparison = gate.index(
            'cmp -- "${temporary}/PERFORMANCE_AGGREGATE.json"'
        )
        self.assertLess(manifest_bytes, mode_normalization)
        self.assertLess(mode_normalization, probe_modes)
        self.assertLess(probe_modes, private_adapter_config)
        self.assertLess(private_adapter_config, performance_gate)
        self.assertLess(performance_gate, allocation_validation)
        self.assertLess(allocation_validation, performance_aggregate)
        self.assertLess(performance_aggregate, aggregate_comparison)
        self.assertIn(
            "Artifact transport does not preserve producer modes.", gate
        )
        self.assertEqual(
            gate.count('--adapter-config "${performance_adapter_config}"'),
            2,
        )
        self.assertIn(
            "source_allocation:$source_allocation_contract", gate
        )
        self.assertIn("native_feed:$native_feed_contract", gate)

    def test_native_feed_evidence_is_signing_bound_and_exactly_sealed(self) -> None:
        gate_name = "Revalidate Candidate-Bound Native Release Evidence"
        gate = workflow_step_script(self.workflow, gate_name)
        for contract in (
            'deb_package_name="$(jq -er \'.deb.name\' <<< "${attested_standard_packages}")"',
            'deb_package_sha256="$(jq -er \'.deb.sha256\' <<< "${attested_standard_packages}")"',
            'deb_package_size="$(jq -er \'.deb.size\' <<< "${attested_standard_packages}")"',
            'deb_signer_fingerprint="$(jq -er \'.deb.fingerprint\'',
            'native_feed_raw_root="${NATIVE_RELEASE_EVIDENCE_DIR}/native-feed/raw"',
            "native_feed_evidence.py assemble",
            '--raw-root "${native_feed_raw_root}"',
            '--deb-package "${NATIVE_SIGNING_DIR}/packages/${deb_package_name}"',
            '--deb-signature "${NATIVE_SIGNING_DIR}/packages/${deb_package_name}.asc"',
            '--signature-policy "${GITHUB_WORKSPACE}/scripts/ci/native_package_signature_policy_v4100.json"',
            '--deb-key-id "${deb_key_id}"',
            '--deb-signature-date "${deb_signature_date}"',
            '--node02-ssh-host-key-sha256 "$(jq -er \'.trusted_host_keys.node02\'',
            '--output-evidence "${feed_verify_root}/EVIDENCE.json"',
            '--output-verdict "${feed_verify_root}/VERDICT.json"',
            'cmp -- "${feed_verify_root}/EVIDENCE.json"',
            'cmp -- "${feed_verify_root}/VERDICT.json"',
            '"${NATIVE_RELEASE_EVIDENCE_DIR}/native-feed/EVIDENCE.json"',
            '"${NATIVE_RELEASE_EVIDENCE_DIR}/native-feed/VERDICT.json"',
            'native_feed_contract="$(sha256sum scripts/ci/native_feed_contract_v4.10.0.json',
            '--arg native_feed_contract "${native_feed_contract}"',
            'native_feed:$native_feed_contract',
        ):
            self.assertIn(contract, gate)
        self.assertLess(
            gate.index('attested_standard_packages="$(jq'),
            gate.index("native_feed_evidence.py"),
        )
        self.assertLess(
            gate.index("native_feed_evidence.py"),
            gate.index('cmp -- "${feed_verify_root}/EVIDENCE.json"'),
        )
        self.assertLess(
            self.workflow.index("Verify and Bind Exact Native Signing Bundle"),
            self.workflow.index(gate_name),
        )

        files = (
            "native-release-evidence/native-feed/EVIDENCE.json",
            "native-release-evidence/native-feed/VERDICT.json",
        )
        for step_name in (
            "Seal Exact Unsigned Qualification Evidence Inventory",
            "Require Successful Qualification Before Release Signing",
            "Seal Exact Qualification Evidence Inventory",
        ):
            step = workflow_step_script(self.workflow, step_name)
            for path in files:
                self.assertEqual(step.count(path), 1, (step_name, path))
            self.assertIn(
                'native-release-evidence/native-feed/raw/SHA256SUMS', step
            )
            self.assertIn("'.raw_evidence.inventory[]'", step)
            self.assertIn(
                'test "${#native_feed_raw_inventory[@]}" -eq 110', step
            )
            self.assertIn(
                'native_feed_raw_directories=("native-release-evidence/native-feed/raw")',
                step,
            )
            self.assertRegex(
                step,
                r"(?m)^\s+native-release-evidence/native-feed\s*$",
                step_name,
            )

    def test_hosted_seal_redownloads_and_exactly_attests_native_evidence(self) -> None:
        hosted = workflow_job(self.workflow, "seal-release")
        resolver_name = "Independently Resolve Native Evidence for Hosted Seal"
        download_name = "Download Independently Resolved Native Evidence for Hosted Seal"
        verify_name = "Revalidate Native Evidence Provenance on Hosted Seal"
        resolver = workflow_step_script(self.workflow, resolver_name)
        for contract in (
            "actions/workflows/native-release-evidence.yml/runs",
            '.path == ".github/workflows/native-release-evidence.yml"',
            '.head_branch == "main"',
            '.event == "workflow_dispatch"',
            ".run_attempt == 1",
            '.status == "completed"',
            '.conclusion == "success"',
            "actions/runs/${run_id}/artifacts",
            '"${CLAIMED_RUN_ID}" != "${run_id}"',
            '"${CLAIMED_ARTIFACT_ID}" != "${artifact_id}"',
            '"${CLAIMED_ARTIFACT_DIGEST}" != "${artifact_digest}"',
        ):
            self.assertIn(contract, resolver)
        download = workflow_step(self.workflow, download_name)
        self.assertIn(
            "artifact-ids: ${{ steps.hosted_native_evidence.outputs.artifact_id }}",
            download,
        )
        self.assertIn(
            "run-id: ${{ steps.hosted_native_evidence.outputs.run_id }}", download
        )
        self.assertNotIn("needs.qualify-release.outputs", download)

        verify = workflow_step_script(self.workflow, verify_name)
        for contract in (
            "actions/artifacts/${ARTIFACT_ID}",
            ".workflow_run.id == $run_id and .workflow_run.head_sha == $sha",
            'gh attestation verify "${native_manifest}"',
            '"${GITHUB_REPOSITORY}/.github/workflows/native-release-evidence.yml"',
            '--signer-digest "${RELEASE_SHA}"',
            '--source-digest "${RELEASE_SHA}"',
            '--source-ref "refs/heads/main"',
            "--digest-alg sha256",
            "--format json",
            ".verificationResult.statement.predicateType",
            '.name == "NATIVE_RELEASE_EVIDENCE_MANIFEST.json"',
            "source_all = records(source)",
            'copied_all = records(copied, {"QUALIFICATION_BINDING.json"})',
            "if source_all != copied_all:",
            "native evidence manifest inventory or digest mismatch",
        ):
            self.assertIn(contract, verify)
        self.assertNotIn("--deny-self-hosted-runners", verify)

        hosted_gate = workflow_step(
            self.workflow, "Require Successful Qualification Before Release Signing"
        )
        for output_name in (
            "artifact_digest",
            "artifact_id",
            "artifact_name",
            "run_id",
        ):
            self.assertIn(
                "steps.hosted_native_evidence.outputs." + output_name, hosted_gate
            )
        self.assertNotIn(
            "needs.qualify-release.outputs.native_evidence_", hosted_gate
        )
        positions = [
            hosted.index(name)
            for name in (
                resolver_name,
                download_name,
                verify_name,
                "Require Successful Qualification Before Release Signing",
            )
        ]
        self.assertEqual(positions, sorted(positions))

    def test_native_rotation_selects_exact_bundle_attested_identities(self) -> None:
        gate = workflow_step_script(
            self.workflow, "Revalidate Candidate-Bound Native Release Evidence"
        )
        self.assertNotIn("select(.revoked == false)", gate)
        self.assertNotIn("one active DEB key is required", gate)
        for contract in (
            'rpm: (.rpm_signature.key | exact_key)',
            'apk: (.apk_signature.key | exact_key)',
            'deb: (.deb_signature.key | exact_key)',
            '--rpm-signer-fingerprint "${rpm_signer_fingerprint}"',
            '--openpgp-fingerprint "${deb_signer_fingerprint}"',
            '--deb-signer-fingerprint "${deb_signer_fingerprint}"',
            '--apk-public-key-sha256 "${apk_public_key_sha256}"',
            '.packages.signed[]',
            '--candidate-package-name "${deb_package_name}"',
            '--candidate-package-sha256 "${deb_package_sha256}"',
            '--candidate-package-size "${deb_package_size}"',
            '--rpm-package-name "${rpm_package_name}"',
            '--rpm-package-sha256 "${rpm_package_sha256}"',
            '--rpm-package-size "${rpm_package_size}"',
            '--deb-package-name "${deb_package_name}"',
            '--deb-package-sha256 "${deb_package_sha256}"',
            '--deb-package-size "${deb_package_size}"',
            '--apk-package-name "${apk_package_name}"',
            '--apk-package-sha256 "${apk_package_sha256}"',
            '--apk-package-size "${apk_package_size}"',
            '--rhel-rpm-package-name "${rhel_rpm_package_name}"',
            '--rhel-rpm-package-sha256 "${rhel_rpm_package_sha256}"',
            '--rhel-rpm-package-size "${rhel_rpm_package_size}"',
            'signing_provenance_sha256="$(sha256sum "${signing_provenance}"',
            'rhel_signing_provenance_sha256="$(sha256sum "${rhel_signing_provenance}"',
            '--argjson selected_keys "${attested_native_identities}"',
            '--argjson rhel_package "${attested_rhel_package}"',
            '.schema_version == 3',
            'node05-almalinux9.8.json',
            'node05-almalinux9.8-rhelpo.json',
            'node03-almalinux10.2-rhelpo.json',
            '--node05-ssh-host-key-sha256',
            '--node03-ssh-host-key-sha256',
            '(.trusted_host_keys | keys | sort) == ["node02","node03","node04","node05"]',
            'provenance_sha256:$rhel_signing_provenance_sha256',
            'selected_rpm_key:$selected_keys.rpm',
        ):
            self.assertIn(contract, gate)
        self.assertNotIn(
            "'.packages.candidate.signer_identity' \"${node02_lifecycle}\"",
            gate,
        )
        self.assertNotIn(
            "'.packages.candidate.signer_identity' \"${node04_lifecycle}\"",
            gate,
        )
        self.assertNotIn(
            "'.packages.candidate.signer_identity' \"${node05_lifecycle}\"",
            gate,
        )

    def test_bootstrap_signing_provenance_cannot_enter_release_qualification(self) -> None:
        gate = workflow_step_script(
            self.workflow, "Verify and Bind Exact Native Signing Bundle"
        )
        self.assertIn(
            '.status == "native-signatures-verified-not-release-qualified"', gate
        )
        self.assertIn(
            '.public_release == false and .release_qualified == false', gate
        )
        for contract in (
            'rhel_provenance="${NATIVE_SIGNING_DIR}/rhel-package-owned/evidence/SIGNING_PROVENANCE.json"',
            'rhel_artifact_name="syswarden-rhel-package-owned-',
            'actions/runs/${UNSIGNED_RUN_ID}/artifacts',
            'must expose exactly the standard and opt-in RHEL package artifacts',
            '.profile == "syswarden-rhel-package-owned-signing/v4.10.0"',
            '.package_role == "rhel-package-owned"',
            '.updater_manifest_included == false',
            '.source.unsigned_package_run_id == $run_id',
            '.source.unsigned_artifact_id == $artifact_id',
            '.source.unsigned_artifact_digest == $artifact_digest',
            'release:"1.rhelpo"',
        ):
            self.assertIn(contract, gate)

        rpm_key = {
            "fingerprint": "1" * 40,
            "id": "rpm-rotation-2026-b",
            "public_key": "syswarden-rpm-rotation-2026-b.asc",
            "public_key_sha256": "a" * 64,
        }
        apk_key = {
            "fingerprint": "b" * 64,
            "id": "apk-rotation-2026-b",
            "public_key": "syswarden-apk-rotation-2026-b.rsa.pub",
            "public_key_sha256": "b" * 64,
        }
        deb_key = {
            "fingerprint": "2" * 40,
            "id": "deb-rotation-2026-b",
            "public_key": "syswarden-deb-rotation-2026-b.asc",
            "public_key_sha256": "c" * 64,
        }
        provenance = {
            "rpm_signature": {"key": rpm_key},
            "apk_signature": {"key": apk_key},
            "deb_signature": {"key": deb_key},
        }
        result = run_native_identity_filter(
            native_identity_filter(self.workflow), provenance
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout),
            {"rpm": rpm_key, "apk": apk_key, "deb": deb_key},
        )

    def test_bundle_attested_identity_selection_fails_closed(self) -> None:
        rpm_key = {
            "fingerprint": "1" * 40,
            "id": "rpm-2026",
            "public_key": "rpm.asc",
            "public_key_sha256": "a" * 64,
        }
        apk_key = {
            "fingerprint": "b" * 64,
            "id": "apk-2026",
            "public_key": "apk.rsa.pub",
            "public_key_sha256": "b" * 64,
        }
        deb_key = {
            "fingerprint": "2" * 40,
            "id": "deb-2026",
            "public_key": "deb.asc",
            "public_key_sha256": "c" * 64,
        }
        valid = {
            "rpm_signature": {"key": rpm_key},
            "apk_signature": {"key": apk_key},
            "deb_signature": {"key": deb_key},
        }
        invalid_documents: list[dict[str, object]] = []
        for mutation in (
            lambda item: item.pop("deb_signature"),
            lambda item: item["rpm_signature"]["key"].__setitem__(
                "unexpected", True
            ),
            lambda item: item["deb_signature"]["key"].__setitem__(
                "fingerprint", "2" * 39
            ),
            lambda item: item["apk_signature"]["key"].__setitem__(
                "fingerprint", "d" * 64
            ),
            lambda item: item["apk_signature"]["key"].__setitem__(
                "id", "rpm-2026"
            ),
            lambda item: item["deb_signature"]["key"].__setitem__(
                "public_key_sha256", "a" * 64
            ),
            lambda item: item["deb_signature"]["key"].__setitem__(
                "fingerprint", "1" * 40
            ),
        ):
            document = json.loads(json.dumps(valid))
            mutation(document)
            invalid_documents.append(document)
        jq_filter = native_identity_filter(self.workflow)
        for document in invalid_documents:
            with self.subTest(document=document):
                result = run_native_identity_filter(jq_filter, document)
                self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_bundle_attested_standard_package_selection_is_exact_and_fails_closed(
        self,
    ) -> None:
        deb = {
            "name": "syswarden_4.10.0_amd64.deb",
            "sha256": "d" * 64,
            "size": 12_345_678,
        }
        apk = {
            "name": "syswarden_4.10.0_x86_64.apk",
            "sha256": "a" * 64,
            "size": 9_876_543,
        }
        rpm = {
            "name": "syswarden-4.10.0-1.x86_64.rpm",
            "sha256": "e" * 64,
            "size": 11_111_111,
        }
        valid = {"packages": {"signed": [rpm, deb, apk], "unsigned": []}}
        jq_filter = native_package_filter(self.workflow)
        result = run_native_package_filter(jq_filter, valid)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout), {"rpm": rpm, "deb": deb, "apk": apk}
        )

        invalid_documents: list[dict[str, object]] = []
        for mutation in (
            lambda item: item["packages"]["signed"].append(copy.deepcopy(deb)),
            lambda item: item["packages"]["signed"].append(copy.deepcopy(rpm)),
            lambda item: item["packages"]["signed"][0].__setitem__(
                "sha256", "E" * 64
            ),
            lambda item: item["packages"]["signed"][1].__setitem__(
                "sha256", "D" * 64
            ),
            lambda item: item["packages"]["signed"][2].__setitem__("size", 0),
            lambda item: item["packages"]["signed"][2].__setitem__("size", True),
            lambda item: item["packages"]["signed"][1].__setitem__(
                "size", 268_435_457
            ),
            lambda item: item["packages"]["signed"][1].__setitem__(
                "unexpected", True
            ),
            lambda item: item["packages"]["signed"].pop(2),
        ):
            document = copy.deepcopy(valid)
            mutation(document)
            invalid_documents.append(document)
        for document in invalid_documents:
            with self.subTest(document=document):
                result = run_native_package_filter(jq_filter, document)
                self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_source_allocation_inventory_is_exact_in_every_seal(self) -> None:
        for step_name in (
            "Seal Exact Unsigned Qualification Evidence Inventory",
            "Require Successful Qualification Before Release Signing",
            "Seal Exact Qualification Evidence Inventory",
        ):
            script = workflow_step_script(self.workflow, step_name)
            for relative in (
                "native-release-evidence/performance/AGGREGATE.json",
                "native-release-evidence/performance/ADAPTER_CONFIG.json",
                "native-release-evidence/source-allocation/EVIDENCE.json",
                "native-release-evidence/source-allocation/REPORT.json",
                "native-release-evidence/source-allocation/baseline-probe",
                "native-release-evidence/source-allocation/benchmark-source.go",
                "native-release-evidence/source-allocation/build-attestation.json",
                "native-release-evidence/source-allocation/candidate-probe",
                "native-release-evidence/source-allocation/environment.json",
                "native-release-evidence/source-allocation/execution-control-attestation.json",
                "native-release-evidence/source-allocation/fixture.json",
                "native-release-evidence/source-allocation/signature-catalog.json",
                "native-release-evidence/source-allocation/raw",
                "native-release-evidence/source-allocation/raw/allocation-campaign-01",
                "native-release-evidence/source-allocation/raw/allocation-campaign-02",
                "native-release-evidence/source-allocation/raw/allocation-campaign-03",
            ):
                self.assertIn(relative, script, (step_name, relative))
            self.assertEqual(
                script.count(
                    "native-release-evidence/source-allocation/raw/"
                    "allocation-campaign-${campaign}/${role}-${sample}.json"
                ),
                1,
                step_name,
            )
            self.assertIn("for campaign in 01 02 03; do", script)
            self.assertIn("for role in baseline candidate; do", script)
            self.assertIn(
                "for sample in 01 02 03 04 05 06 07 08 09 10; do", script
            )

    def test_v4100_uses_its_versioned_qualification_matrix_everywhere(self) -> None:
        self.assertIn(
            "QUALIFICATION_MATRIX_PATH: ${{ inputs.release_tag == 'v4.10.0' && "
            "'scripts/ci/package_qualification_matrix_v4.10.0.json' || "
            "'scripts/ci/package_qualification_matrix.json' }}",
            self.workflow,
        )
        self.assertEqual(
            self.workflow.count(
                "${GITHUB_WORKSPACE}/scripts/ci/package_qualification_matrix.json"
            ),
            0,
        )
        self.assertGreaterEqual(
            self.workflow.count("${GITHUB_WORKSPACE}/${QUALIFICATION_MATRIX_PATH}"),
            9,
        )

    def test_raw_package_failure_summary_never_claims_global_release_readiness(self) -> None:
        script = workflow_step_script(
            self.workflow, "Enforce Final Release Qualification Verdict"
        )
        for contract in (
            'if $label == "package-lifecycle" then null',
            "container_lifecycle_release_ready",
            '$report.scope.evidence_kind == "container-lifecycle"',
            '$report.scope.coverage_kind == "container_scenarios_only"',
            "$report.scope.real_host_evidence_included == false",
            "$report.scope.required_checks_complete == false",
            "$report.scope.covered_scenarios ==",
            "sha256: $qualification_matrix_sha256",
        ):
            self.assertIn(contract, script)

    def test_premerge_package_workflow_runs_every_qualification_validator(self) -> None:
        step = workflow_step(
            self.package_workflow, "Test Package and Release Validators"
        )
        for test_file in (
            "scripts/ci/v5_delivery_review_test.py",
            "scripts/ci/v5_archive_members_test.py",
            "scripts/ci/v5_archive_review_test.py",
            "scripts/ci/v5_archive_rpm_test.py",
            "scripts/ci/v5_archive_tar_test.py",
            "scripts/ci/v5_migration_build_test.py",
            "scripts/ci/v5_migration_filter_test.py",
            "scripts/ci/v5_migration_history_test.py",
            "scripts/ci/v5_migration_review_test.py",
            "scripts/ci/v5_deb_identity_test.py",
            "scripts/ci/v5_migration_seal_test.py",
            "scripts/ci/v5_rpm_firewall_test.py",
            "scripts/ci/v5_rpm_history_test.py",
            "scripts/ci/v5_rpm_records_test.py",
            "scripts/ci/v5_rpm_review_test.py",
            "scripts/ci/wazuh_agent_provenance_test.py",
            "scripts/ci/v5_origin_channel_test.py",
            "scripts/ci/v5_origin_files_test.py",
            "scripts/ci/v5_origin_review_test.py",
            "scripts/ci/v5_package_guidance_test.py",
            "scripts/ci/v5_package_payload_test.py",
            "scripts/ci/v5_package_records_test.py",
            "scripts/ci/candidate_update_bundle_workflow_test.py",
            "scripts/ci/native_lifecycle_evidence_test.py",
            "scripts/ci/native_performance_probe_test.py",
            "scripts/ci/native_release_evidence_workflow_test.py",
            "scripts/ci/package_qualification_matrix_test.py",
            "scripts/ci/package_lifecycle_lab_test.py",
            "scripts/ci/performance_channel_aggregate_test.py",
            "scripts/ci/release_qualification_adapter_test.py",
            "scripts/ci/release_qualification_gate_test.py",
            "scripts/ci/release_qualification_workflow_test.py",
            "scripts/ci/source_allocation_gate_test.py",
            "scripts/ci/source_allocation_producer_test.py",
        ):
            self.assertEqual(step.count(test_file), 1, test_file)

    def test_frozen_package_matrix_is_validated_before_costly_labs(self) -> None:
        step_name = "Validate Frozen Package Qualification Matrix"
        script = workflow_step_script(self.workflow, step_name)
        expected = (
            "set -euo pipefail\n"
            "PYTHONDONTWRITEBYTECODE=1 python3 "
            "scripts/ci/package_qualification_matrix.py \\\n"
            '  --expected-target-release "${RELEASE_TAG}"\n'
        )
        self.assertEqual(script, expected)
        step = workflow_step(self.workflow, step_name)
        self.assertEqual(
            step.count("        env:\n          RELEASE_TAG: ${{ inputs.release_tag }}\n"),
            1,
        )
        self.assertEqual(
            self.workflow.count("scripts/ci/package_qualification_matrix.py"), 1
        )
        qualify = workflow_job(self.workflow, "qualify-release")
        self.assertLess(
            qualify.index("Validate Manual Main Pre-Tag Context"),
            qualify.index(step_name),
        )
        self.assertLess(
            qualify.index(step_name),
            qualify.index("Bind Frozen Native Qualification to Its Reviewed Product"),
        )
        self.assertLess(
            qualify.index(step_name),
            qualify.index("Run and Aggregate Native AMD64 Package Lifecycle Shard"),
        )

    def test_nftables_uses_private_verified_tmpdir_and_safe_cleanup(self) -> None:
        for contract in (
            'test "$(stat -c \'%a\' "${qualification_root}")" = "700"',
            'nftables_tmp_dir="${qualification_root}/nftables-tmp"',
            'TMPDIR="${NFTABLES_TMP_DIR}"',
            'GOTMPDIR="${NFTABLES_TMP_DIR}"',
            '"${NFTABLES_TMP_DIR}" != "${QUALIFICATION_ROOT}/nftables-tmp"',
            'find -P "${NFTABLES_TMP_DIR}" -xdev -mindepth 1 -delete',
            'rmdir -- "${NFTABLES_TMP_DIR}"',
        ):
            self.assertIn(contract, self.workflow)
        laboratory = workflow_step_script(
            self.workflow, "Run Isolated nftables Kernel Laboratory"
        )
        self.assertIn("laboratory_rc=$?", laboratory)
        self.assertIn('"${STATUS_DIR}/nftables-lab.rc"', laboratory)
        self.assertEqual(len(re.findall(r"(?m)^set \+e$", laboratory)), 1)
        self.assertEqual(len(re.findall(r"(?m)^set -e$", laboratory)), 1)
        verdict = workflow_step_script(
            self.workflow, "Enforce Final Release Qualification Verdict"
        )
        self.assertIn("nftables-lab.rc", verdict)
        self.assertIn("all(.[]; . == 0)", verdict)

    def test_package_lifecycle_uses_private_explicit_tmpdir_and_safe_cleanup(
        self,
    ) -> None:
        def assert_contract(workflow: str) -> None:
            workspace = workflow_step_script(
                workflow, "Create Isolated Qualification Workspace"
            )
            lifecycle = workflow_step_script(
                workflow, "Run and Aggregate Native AMD64 Package Lifecycle Shard"
            )
            cleanup = workflow_step_script(
                workflow, "Remove Ephemeral Qualification Material"
            )
            for contract in (
                'package_tmp_dir="${qualification_root}/package-tmp"',
                'test ! -L "${package_tmp_dir}"',
                '[[ -O "${package_tmp_dir}" ]]',
                'test "$(stat -c \'%a\' "${package_tmp_dir}")" = "700"',
                "printf 'PACKAGE_TMP_DIR=%s\\n' \"${package_tmp_dir}\"",
            ):
                self.assertIn(contract, workspace)
            self.assertEqual(lifecycle.count('--package-tmp-dir "${PACKAGE_TMP_DIR}"'), 1)
            for variable in ("TMPDIR", "TMP", "TEMP", "GOTMPDIR"):
                self.assertEqual(
                    len(
                        re.findall(
                            rf'(?m)^{variable}="\$\{{PACKAGE_TMP_DIR\}}" \\$',
                            lifecycle,
                        )
                    ),
                    2,
                    variable,
                )
            for contract in (
                'test "${PACKAGE_TMP_DIR}" = "${QUALIFICATION_ROOT}/package-tmp"',
                'test ! -L "${PACKAGE_TMP_DIR}"',
                '[[ -O "${PACKAGE_TMP_DIR}" ]]',
                'test "$(stat -c \'%a\' "${PACKAGE_TMP_DIR}")" = "700"',
                '"${PACKAGE_TMP_DIR}/.write-probe.XXXXXX"',
            ):
                self.assertIn(contract, lifecycle)
            for contract in (
                '"${PACKAGE_TMP_DIR}" != "${QUALIFICATION_ROOT}/package-tmp"',
                'test ! -L "${PACKAGE_TMP_DIR}"',
                '[[ -O "${PACKAGE_TMP_DIR}" ]]',
                'test "$(stat -c \'%a\' "${PACKAGE_TMP_DIR}")" = "700"',
                'find -P "${PACKAGE_TMP_DIR}" -xdev -mindepth 1 -delete',
                'rmdir -- "${PACKAGE_TMP_DIR}"',
                'test ! -e "${PACKAGE_TMP_DIR}"',
            ):
                self.assertIn(contract, cleanup)
            self.assertNotIn('PACKAGE_TMP_DIR="/tmp', workflow)

        assert_contract(self.workflow)
        for old, new in (
            (
                'package_tmp_dir="${qualification_root}/package-tmp"',
                'package_tmp_dir="/tmp/syswarden-package-tmp"',
            ),
            ('--package-tmp-dir "${PACKAGE_TMP_DIR}"', ""),
            ('TMPDIR="${PACKAGE_TMP_DIR}"', 'TMPDIR="/tmp"'),
            ('[[ -O "${PACKAGE_TMP_DIR}" ]]', ":"),
            (
                'test "$(stat -c \'%a\' "${PACKAGE_TMP_DIR}")" = "700"',
                ":",
            ),
            ('test ! -L "${PACKAGE_TMP_DIR}"', ":"),
            (
                'find -P "${PACKAGE_TMP_DIR}" -xdev -mindepth 1 -delete',
                'find -P /tmp -mindepth 1 -delete',
            ),
        ):
            with self.subTest(mutation=old), self.assertRaises(AssertionError):
                assert_contract(self.workflow.replace(old, new, 1))

    def test_unsigned_failure_evidence_uploads_before_x64_verdict(self) -> None:
        x64 = workflow_job(self.workflow, "qualify-release")
        upload = x64.index("Upload Exact Unsigned Qualification Evidence")
        cleanup = x64.index("Remove Ephemeral Qualification Material")
        verdict = x64.index("Enforce Final Release Qualification Verdict")
        self.assertLess(upload, cleanup)
        self.assertLess(cleanup, verdict)
        self.assertIn(
            "if: ${{ always() && steps.inventory.outcome == 'success' }}",
            x64,
        )
        self.assertIn('"${UPLOAD_OUTCOME}" != "success"', x64[verdict:])
        self.assertIn("all(.[]; . == 0)", x64[verdict:])

    def test_unsigned_inventory_diff_uses_supported_gnu_invocation(self) -> None:
        inventory = workflow_step_script(
            self.workflow, "Seal Exact Unsigned Qualification Evidence Inventory"
        )
        self.assertIn("diff -u", inventory)
        self.assertNotIn("diff --no-index", inventory)
        self.assertIn("exit 1", inventory)

    def test_hosted_gate_sign_seal_upload_cleanup_and_verdict_order_is_exact(self) -> None:
        hosted = workflow_job(self.workflow, "seal-release")
        ordered = (
            "Independently Resolve Native Evidence for Hosted Seal",
            "Download Independently Resolved Native Evidence for Hosted Seal",
            "Revalidate Native Evidence Provenance on Hosted Seal",
            "Require Successful Qualification Before Release Signing",
            "Build and Test Candidate Update Manifest Verifier",
            "Revalidate Hosted Candidate Manifest Verifier",
            "Revalidate Attested Candidate Update Before Final Seal",
            "Reuse and Verify Exact Candidate Update Manifest",
            "Seal Exact Qualification Evidence Inventory",
            "Upload Exact Final Qualification Evidence",
            "Remove Ephemeral Signing Material",
            "Enforce Hosted Qualification Seal Verdict",
        )
        positions = [hosted.index(name) for name in ordered]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("if-no-files-found: error", hosted)
        self.assertIn("name: syswarden-release-qualification", hosted)
        self.assertIn('"${FINAL_UPLOAD_OUTCOME}" != "success"', hosted)

    def test_frozen_native_qualification_cannot_require_extensions_on_current_builds(self) -> None:
        x64 = workflow_job(self.workflow, "qualify-release")
        for retired in ("extensions/", "package_rhel_image_rpm.sh", "--rhel-package-owned-profile"):
            self.assertNotIn(retired, self.workflow)
        step_name = "Bind Frozen Native Qualification to Its Reviewed Product"
        step = workflow_step(x64, step_name)
        self.assertIn("RELEASE_SHA: ${{ inputs.release_sha }}", step)
        self.assertIn("RELEASE_TAG: ${{ inputs.release_tag }}", step)
        self.assertNotIn("continue-on-error:", step)
        self.assertNotIn("        if:", step)
        self.assertLess(x64.index(step_name), x64.index("Create Isolated Qualification Workspace"))
        self.assertLess(x64.index(step_name), x64.index("Resolve Unique Successful Main Package Artifact"))
        self.assertLess(x64.index(step_name), x64.index("Verify and Bind Exact Native Signing Bundle"))

        script = workflow_step_script(x64, step_name)
        product = "8c3405758a9b369924f466d12652e99d3a84dc56"
        for release, commit, valid in (
            ("v4.10.0", product, True),
            ("v4.10.0", "a" * 40, False),
            ("v4.10.4", product, False),
            ("v4.10.4", "a" * 40, False),
            ("v5.00.0", "a" * 40, False),
        ):
            with self.subTest(release=release, commit=commit):
                result = subprocess.run(
                    ["/bin/bash", "-c", script],
                    cwd=REPOSITORY,
                    env={"PATH": os.environ["PATH"], "RELEASE_TAG": release, "RELEASE_SHA": commit},
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(result.returncode == 0, valid, result.stderr)
                if not valid:
                    self.assertIn("reviewed standard package evidence contract", result.stderr)

    def test_linux_only_contract_has_no_retired_platform_transport(self) -> None:
        lowered = self.workflow.lower()
        for forbidden in (
            RETIRED_PLATFORM,
            RETIRED_PACKAGE_SUFFIX,
            "syswarden_" + RETIRED_PLATFORM,
            "--" + RETIRED_PLATFORM + "-raw",
            "--" + RETIRED_PLATFORM + "-output",
            "--" + RETIRED_PLATFORM + "-envelope",
            "--" + RETIRED_PLATFORM + "-report",
            "tools_dir",
            "secrets_dir",
        ):
            self.assertNotIn(forbidden, lowered)

    def test_adversarial_static_mutations_are_detected(self) -> None:
        with self.assertRaises(AssertionError):
            self.assert_read_only(
                self.workflow.replace("contents: read", "contents: write", 1)
            )
        checkout_pin = "3d3c42e5aac5ba805825da76410c181273ba90b1"
        with self.assertRaises(AssertionError):
            self.assert_actions_are_pinned(
                self.workflow.replace(checkout_pin, "v7.0.1", 1)
            )
        x64 = workflow_job(self.workflow, "qualify-release")
        hosted = workflow_job(self.workflow, "seal-release")
        self.assertNotRegex(x64, r"(?m)^    environment(?:\s*:|$)")
        self.assertNotIn("${{ secrets.", x64)
        self.assertIn("runs-on: ubuntu-24.04\n", hosted)
        self.assertIn("needs: qualify-release", hosted)


if __name__ == "__main__":
    unittest.main()
