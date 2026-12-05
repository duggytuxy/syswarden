# SYSwarden release validation policy

Status: owner-approved IVV policy, November 4, 2026. This decision supersedes
the September 29 distinction between intermediate IVV releases and Upgrade
IVVQ generations. The reason is financial capacity: a separate full
Qualification campaign is no longer an affordable release commitment.

## One assurance contract for every release

**IVV** means Integration, Verification and Validation. It applies to `Patch`,
`Minor`, `Major` and `Upgrade` releases, including v5.00.0 and later generations.
**IVVQ** adds Qualification. That separate, comprehensive qualification claim
is no longer required or promised by this policy. Historical results retain
their original scope and names.

The new contract is impact-based validation of the exact product being released.
It does not certify that every environment or workload has been tested. A policy
change is not a completed test, acceptance result or release announcement. The
v5.00.0 development campaign remains incomplete until its own IVV acceptance.

| Release types | Required assurance | Public claim after acceptance |
| --- | --- | --- |
| Patch, Minor, Major and Upgrade | Reviewed IVV plan, required checks, exact source and signed artifact bindings, protected acceptance and independent publication verification | Validated under the named IVV policy for the documented scope, with exclusions and limitations |

## Version transitions remain explicit

The main generation-change PR still uses `Upgrade : <description>`. Preserve
that prefix in the resulting first commit line on `main`: auto-versioning
validates the pushed head message, not a word in a PR description.

| PR/commit prefix | Version effect | Example | Assurance |
| --- | --- | --- | --- |
| `Patch :` | Increment the last component | v0.00.0 to v0.00.1 | IVV |
| `Minor :` | Increment the middle component; reset the last to zero | v0.00.0 to v0.01.0 | IVV |
| `Major :` | Advance the middle component to its next multiple of ten; reset the last to zero | v0.00.0 to v0.10.0 | IVV |
| `Upgrade :` | Increment the first component; reset the others to `00.0` | v4.xx.y to v5.00.0; v5.xx.y to v6.00.0 | IVV |

`Major` remains distinct from `Upgrade`. Patch, Minor and Major cannot overflow
into another generation. Record the originating PR, prefix, previous version,
resulting version and corrective commits. Reject inconsistent combinations.
The assurance decision changes no version arithmetic or release lineage.

An LTS label, target date or development estimate does not establish acceptance
or a support promise. Publish achievable support terms before activating them.

## Required IVV work

1. Identify the last public release, exact candidate, source tree, build inputs,
   package hashes and policy revision. Compare the complete unpublished change,
   not just the latest small patch. Freeze the product inputs during validation.
2. Review change impact across runtime code, shared callers, configuration,
   package hooks, toolchain, dependencies, test machinery and advertised behavior.
   For each area, record required fresh checks, retained evidence and exclusions.
3. Pass applicable CI, security, regression and malformed-input checks on the
   exact candidate. Investigate unknown impact and resolve release-blocking
   defects. A budget limit cannot turn a required failed or missing check green.
4. Exercise affected installation, update, service startup/reload, restart,
   migration and recovery paths. Validate standalone uninstall, native remove
   and native purge separately where affected. Preserve administrator access,
   unrelated protection, configuration and dependency reasons. An untested
   platform cannot be advertised as validated based on another platform.
5. Test changed protection with positive and negative cases: expected blocking,
   legitimate traffic, operator access and rejection of invalid input. Apply
   relevant HA, performance and integration regressions when changes or public
   claims depend on those mechanisms.
6. Verify native signatures for every distributed package variant and bind
   source, build and final signed bytes. Reject substituted packages, unknown
   signers, wrong candidates and mismatched digests. Record laboratory restoration
   and cleanup where resources were modified.
7. Produce a protected IVV report with exact product and publication identities,
   policy, required results, justified exclusions, retained evidence and residual
   limits. Only completed required checks may pass. Keep operational evidence
   private; public reporting describes independently verified product behavior.
8. Verify the annotated signed Git tag, native package signatures, immutable
   manifest, checksums, SBOM, provenance and downloaded public assets. Sigstore
   verification must bind the expected issuer, identity, source and artifact.
   Independent publishers must verify the original accepted report themselves.

Signing establishes origin and integrity. IVV records the checks and supported
claims. Neither substitutes for the other, and neither is full Qualification
or a guarantee that the product has no security defects.

## Proportionate scope and financial limits

Use available local or explicitly authorized resources. A separate comprehensive
qualification campaign, exhaustive environment matrix, broad benchmark campaign
or long endurance run is not an automatic prerequisite because a release changes
generation. Select such checks when impact or an advertised claim requires them.

The reviewed impact record names each tested platform, feature and workload. It
also states which planned campaigns were excluded, why, and what claim remains
unsupported. If a required check cannot be completed, fix the limitation or
explicitly reduce the supported release scope through review. Do not quietly
remove its assertion, mark it passed or imply that the original scope is covered.

Security and ownership invariants remain in force. Recovery must not destroy
unrelated configuration or turn an uncertain transaction into success. Product
support, migration and performance claims must fit the evidence actually held.

## Retained evidence and historical integrity

Preserve original commits, package digests, environments, timestamps and verdicts.
A reviewed continuity record can reuse unaffected evidence after proving its
relevance. It cannot rename an old pass as a fresh run on another candidate.

For policy or documentation changes, retain product evidence only after verifying
unchanged release inputs and payloads, or an explicitly permitted and verified
build-metadata difference. Keep `product_candidate`, `publication_commit` and
`policy_commit` distinct. No identity substitution is permitted.

Frozen qualification reports, plans, schemas and literal workflow/environment
identifiers are historical records. Do not rewrite them to remove the letter Q.
The November 4 policy applies prospectively; historical IVVQ records do not imply
new IVV acceptance, and older IVV reports do not validate v5.

## CI and publication contract

Release classification selects IVV for every recognized transition. Retain the
machine identifier `intermediate-validation` for compatibility; under this policy
it names the IVV route for all prefixes, including Upgrade, rather than a promise
about version size. Version-transition validation remains mandatory.

Each release still requires a separately reviewed, versioned IVV profile that
binds its original transition, exact product, policy, protected producer and
artifact. An unknown profile, including an unfinished v5 profile, must refuse
publication. Do not borrow a v4 product identity or fabricate an accepted plan.
Existing literal workflow and artifact names remain stable.

Both release coordination and the privileged publishing boundary independently
verify the exact original producer run, successful required checks, owner and
repository identity, source bindings, report and artifacts. Preserve protected
environments, native signing and final provenance verification. No free-form
`skip_qualification` or success override is introduced.

Regression coverage must accept every valid transition's IVV classification,
retain Upgrade lineage across corrections, and reject inconsistent version
arithmetic, unknown profiles, wrong candidates, altered packages, untrusted
signers, missing checks, forged pass flags and substituted producer reports.

`./scripts/versioning.sh release-track --repo . --tag <version>` validates release
history and emits classification. An existing tag must resolve to HEAD. Its
`qualification_passed` and `publication_authorized` fields remain false:
classification is not acceptance. The selected IVV profile and all independent
publisher checks must pass before publication. v5 has no acceptance by implication.

## Historical release plans

Previously accepted releases keep their own immutable product and report bindings:

- [v4.10.0 intermediate plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_CURRENT_ACCEPTANCE_V4.10.0.md).
- [v4.10.1 Patch plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_ACCEPTANCE_V4.10.1.md).
- [v4.10.2 Patch plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_ACCEPTANCE_V4.10.2.md).
- [v4.10.3 Patch plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_ACCEPTANCE_V4.10.3.md).
- [v4.10.4 Patch plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_ACCEPTANCE_V4.10.4.md) and
  [verified publication record](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/releases/v4.10.4/README.md).

Those records are not changed by this decision. Current release references advance
only after the new release's protected acceptance and public asset verification.
