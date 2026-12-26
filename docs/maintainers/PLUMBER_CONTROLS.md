# Plumber control coverage

Both GitHub jobs pin the Plumber action to the full v0.7.40 commit and
explicitly request scanner v0.7.40. Keep the action commit, release tag
and scanner input in sync. The Linux AMD64 scanner must pass checksum
and build-provenance verification. Checkout remains pinned to v7.0.1
with credential persistence disabled.

For v0.7.40, the [release run](https://github.com/getplumber/plumber/actions/runs/51188979325)
attested the Linux AMD64 binary at source revision
`160897ad365b6aeb813af909fc838d6128de5c63`. Its SHA-256 is
`795610988b613014534eda98e6e3b503db8ce80f62287a08e3cb5b3faf7cc591`.
The [release commit](https://github.com/getplumber/plumber/compare/160897ad365b6aeb813af909fc838d6128de5c63...f2818a49b87f65b0b8f73c6bd5d255a4ac6f194d)
updates the changelog, action version and GitLab component template.
Verify the binary against the attested source and pin the action to the
release commit. Check both identities again on the next upgrade.

The scanner checks protection for every tag. An active ruleset blocks
tag updates and deletions without exceptions. A separate creation rule
allows repository administrators to create tags. The release workflow
requires an existing verified tag.

## Coverage and score

The public score page's enabled-control fraction is not the number of passing
CI checks. It can include controls introduced after the scanner used by the
published analysis. Inspect the report from the exact commit and its scanner
version before interpreting that fraction.

The earlier v0.4.55 report passed its enabled controls but did not contain the
new workflow-validity and untrusted-cache-write checks. The current default
policy includes those checks and revised checkout analysis. SYSwarden also
requires the presence of Plumber, Scorecard and build-provenance actions as
one mandatory group. This presence check complements the workflow contract
tests. Verify each event separately.

The gate remains 100 points, with warnings treated as failures. There is no
soft failure, skipped-control list or finding exemption. Pull requests have
read-only repository and Actions permissions. Score publication and SARIF
upload run only on push or schedule with their dedicated permissions.
Publication jobs cannot replace the pull-request check, or conversely.

## Package tool inputs

Version 0.7.40 follows checkout references passed through step and job
outputs. The package and historical compiler workflows use distribution
Ruby with [locked FPM archives](../v5/PACKAGE_BUILD_TOOLS.md). The former
Ruby setup action is absent from both workflows and the allowlist. Check
the effective policy and the two action pins independently of the tag
name. Preserve the results of earlier runs, including failed checks.

## Release coordination

Plumber 0.7.40 follows the upstream commit through job and step outputs.
The read-only coordinator accepts only push runs from the same repository.
Before checkout it resolves the exact annotated tag through the GitHub API
and requires a valid signature and a direct match to the successful run's
commit. Before running any project script it checks the fetched tag object,
the checked out commit and its ancestry on main. A missing or inconsistent
tag stops coordination. Review the upstream run and signed tag before
retrying. Keep dispatch in its separate job and retain the independent
publication checks for the tag, ruleset, qualification and provenance.

## Direct Trivy execution

The security workflow already installs Trivy 0.70.0 from a SHA-256-pinned
Linux AMD64 archive. It now invokes that verified binary directly for the
source SBOM and vulnerability scan. This removes the unused nested installer
and its checkout from the third-party action graph. SPDX/SARIF output,
CRITICAL/HIGH failure, OS/library scope and artifact validation remain required.

## Exact Markdown bundle

Markdown lint retains the bundled v23.2.0 action code, including
markdownlint-cli2 v0.22.1. The runner downloads its immutable Git blob through
the GitHub API, decodes base64 and verifies SHA-256 before Node executes it.
This avoids a source-fetch failure in the scanner and preserves control bytes.
Node is pinned to 24.19.0. No package installation or mutable dependency
resolution occurs. Incorrect runtime, download, digest or lint results fail
the step. The temporary bundle is removed after execution or refusal.

The unused Markdown and Trivy action entries are removed from the custom
trusted-action list. Neither analyzer has been removed from the security gate.

## Release evidence

The release gate continues to require a successful report, exactly 100 points,
no severity findings, complete branch-protection data, the exact release
commit and identical analyzed workflow bytes. It rejects degraded collection.
The newer report includes more evidence: the independent limits are 1 MiB for
the uncompressed report and 2 MiB for the whole uncompressed archive. Member
type, path, duplicate, compression and declared/actual size checks remain in
place. A compressed ZIP size is not evidence of bounded extracted content.

Historical sealed reports are not rewritten. The isolated GitLab template
has a separate component and registry-digest contract. Its old mirrored
v0.4.55 image is not silently relabelled as this GitHub scanner upgrade.
Updating it requires verification of the replacement component and image.

## Verification boundary

Local checks can validate the policy, workflows, real scanner output and
release-reader compatibility without publishing a score. Hosted checks must
still prove the GitHub token permissions, OIDC publication and uploaded
artifacts on the exact candidate commit. A CI compliance score is not final
SYSwarden v5.00.0 IVV acceptance.

## References

- [Plumber v0.7.40 release](https://github.com/getplumber/plumber/releases/tag/v0.7.40)
- [Pinned action and inputs](https://github.com/getplumber/plumber/blob/f2818a49b87f65b0b8f73c6bd5d255a4ac6f194d/action.yml)
- [Pinned default policy](https://github.com/getplumber/plumber/blob/f2818a49b87f65b0b8f73c6bd5d255a4ac6f194d/defaultConfig/.plumber.yaml)
