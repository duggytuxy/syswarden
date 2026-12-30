# v5 scope and authority contract

Status: proposed WP01 foundation for review. Linked work: #222, #223, #224,
#230, #233, #234, #255 and #315. Issue references here refer to the SYSwarden
repository. Acceptance is recorded through reviewed PRs and evidence.

## Baseline and release boundary

Use the reviewed main baseline following the published v4.10.4 release.
Historical v4.10.0 qualification and later Patch IVV evidence retain their
original scope. They do not qualify v5. The v5.00.0 `Upgrade` release requires
the full track in [Release validation policy](../maintainers/RELEASE_VALIDATION_POLICY.md).

Foundation work does not change the stable version, publish a tag, edit a
historical changelog section or enable unfinished features on existing hosts.
The initial implementation must retain local operation without a console,
identity provider or multi-node enrollment.

## Source repository boundary

The current source tree has retired both optional RHEL extensions, including
the tracked `extensions/` directory, image preset, staging helpers, build
option and separate RPM upload. The local and hosted builders enforce the
same boundary on every version, including current development builds that
still identify as v4.10.4. Standard RPM support continues.

To run the same check independently, use the repository root and the approved
full SHA.

```sh
python3 -B scripts/ci/v5_acceptance.py --source-commit "${CANDIDATE_SHA}"
```

The check inspects Git paths and five known v4 blob IDs, including renamed
copies. It cannot recognize every rewritten implementation, certify package
contents or authorize publication. Review the
source archive, package manifests, builders, release and signing workflows,
repository indices, wiki and current operator instructions independently.
A historical v4 tree containing these files fails the current source check.
Keep published v4 evidence, tags and assets unchanged. Never silently convert
an existing optional profile to a standard package or abandon its recovery
checks. Retain the standard RPM for both supported package identities.

## Bound offline observation to current consent

Both [Cloudflare review commands](CLOUDFLARE_OBSERVATION.md) check the
approved configuration and the running executable before reading a private
stream. A stream may remain open while the administrator changes the policy.
Before writing a summary, reload approval and require the same host, policy,
approval bytes, settings, executable and enabled site selection. Reject a
different approval even if it selects the same host. Discard all counts on
failure and require a new review. This does not lock the configuration,
detect an intermediate change restored before the second read or recall
a result after delivery.

Local approval covers reading and reporting only. Neither request evidence
nor a comparison of repeated events delegates firewall authority. Review
the original account and export provenance independently. Keep raw records
and review receipts private.

## Native support matrix

Proposed WP01 targets for the standard standalone product. Use Linux AMD64,
an x86_64 kernel, DEB `amd64` and RPM/APK `x86_64`. Exercise each profile
separately with `syswarden-base` (fresh default) and `syswarden` (full,
retained for existing installations). This yields 16 cells. See
[native package identities](NATIVE_PACKAGE_IDENTITIES.md) for the exact
entry points, supported transitions, refusal cases and recovery procedures.

| Profile | Distribution | Version | Family | Service manager |
| --- | --- | --- | --- | --- |
| DEB-13 | debian | 13 | deb | systemd |
| DEB-U2404 | ubuntu | 24.04 | deb | systemd |
| DEB-U2604 | ubuntu | 26.04 | deb | systemd |
| RPM-F44 | fedora | 44 | rpm | systemd |
| RPM-A9 | almalinux | 9 | rpm | systemd |
| RPM-A10 | almalinux | 10 | rpm | systemd |
| APK-322 | alpine | 3.22 | apk | OpenRC |
| APK-324 | alpine | 3.24 | apk | OpenRC |

Keep standard RHEL-family RPM support and SELinux enforcing on RPM targets.
State exactly which distributions were tested. A result on AlmaLinux cannot
establish a result on a different distribution. The optional console has a
[separate service profile](FLEET_WORKLOAD.md). No console installation or
enrollment is a prerequisite for independent protection.

For each applicable cell bind signed artifact, package metadata, dependency
roots, image, kernel, frontend and service manager to the test record. Cover
fresh install, activation, same-identity upgrade, reinstall, refusal of an
implicit variant switch, interruption and recovery. Compare the full package
to the signed v4.10.4 migration source. Never invent a historical base package.
Only use supported maintenance paths, including the stopped-target RPM path.
A refused unsafe operation proves refusal alone.

Branch independently from a verified active snapshot for `syswarden
uninstall` and each native entry point. On Debian separate APT remove, dpkg
remove, APT purge and dpkg purge. On Alpine separate `apk del` and `apk del
--purge`. On RPM record the frontend and erase semantics. There is no distinct
native RPM purge verdict. Verify absence of owned files, units, entries and
rules, preservation of administrator choices, SSH, cron, unrelated protections,
shared resources and IPv4/IPv6 reachability immediately, after reload and after
reboot. List private recovery backups separately. Ambiguous ownership is an
incomplete result. Include enabled integrations and legacy retirement cases
without deleting other owners' claims. Record impact-based selections, gaps
and unsupported transitions explicitly in the [IVV plan](VALIDATION_PLAN.md).

## Exclusions

Keep eBPF observation-only and machine assistance advisory. Deny arbitrary
shell playbooks, raw firewall expressions, implicit peer discovery, public
Internet browser administration, native mobile administration, unbounded
fleet orchestration, ARM64, Pulp integration and unapproved post-quantum
activation. Optional integrations require explicit configuration and
validation. Neither a dashboard outage nor a disabled external source may
weaken unrelated local enforcement.

## Components and authority

| Component | Authority and obligations | Must not gain implicitly |
| --- | --- | --- |
| Sensors and log adapters | Submit bounded observations with provenance, source health and timestamps. Preserve unsupported/unknown classifications. | Trust, identity, a causal link or a successful block inferred from arbitrary input text. |
| Core policy and incident processing | Produce authoritative versioned decisions and evidence quality from identified inputs and policy. nftables remains the enforcement authority. | Autonomous policy learning or arbitrary shell response. |
| Journal and evidence | Retain bounded observations, action outcomes, loss markers and authenticated checkpoints. Explain completeness and retention. | A claim that local root cannot tamper with a machine, or that a digest alone proves origin. |
| CLI, TUI and alert viewer | Present authoritative events and current state; carry stable selection and supported scope. Keep local operation usable. | Recomputed severity, a hidden mutation during browsing, or an unknown-IP-only filter. |
| Internal fleet console | Scope-authorized projections, percentage indicators, fleet map, BunkerWeb tab and reviewed action proposals. | Node credentials in the browser, general fleet root access or a second enforcement engine. |
| Response executor | Verify an exact authorized plan, preconditions, target scope, TTL, durable commit, outcome and supported rollback. | Permission inherited from read access, a displayed button or a mutable group name. |
| Existing BunkerWeb integration | Continue its explicit opt-in, authenticated, source-owned, TTL-bounded synchronization under the retained API/HA contract. | General console privileges, cross-source deletion or a dashboard availability dependency. |

## Shared data contract to implement in WP02

Define event, node, policy, incident, action and evidence schemas before wiring
new presentation surfaces. Each needs a schema identifier, version, canonical
encoding where signatures/digests apply, compatibility policy and golden
vectors. Pin collections, strings, payloads, nesting and processing costs.

- Separate stable event/node identity from IP addresses and display names.
- Carry event time, receipt time, source clock quality, observation scope and
  freshness without inventing a global order across unsynchronized nodes.
- Separate observation, severity, policy decision, historical action result
  and current verified control state. A requested action is not a success.
- Model reputation matches, trust policy, observation history and attribution
  independently. Preserve missing, unavailable, stale, partial, rejected and
  not-applicable information without coercing it to a safe result.
- Preserve non-IP L2 evidence. Map only telemetry actually supported by the
  producing sensor to L2-L7; no synthetic coverage claims.
- A consumer may aggregate declared populations but must not classify policy
  or enforcement independently. Rate formulas, denominator eligibility,
  rounding and snapshot identity belong to a shared versioned catalog.
- Unknown or malformed mutation schemas fail closed. Unknown read schemas may
  be reported as unsupported but must not become an interpreted security fact.
- An adapter from v4 must label unavailable identity or evidence explicitly.
  Never manufacture a node identity, action verification or complete history.

The existing BunkerWeb wire API and documented telemetry formats remain a
separate compatibility boundary. A new internal event schema does not permit
renaming their fields or requiring a simultaneous partner upgrade.

## Approved product choices

- TUI: operational overview and primary L4/L7 triage, with the shared all-layer
  viewer. `syswarden alerts`: standalone real-time supported L2-L7 events.
- Dashboard: optional, internal, self-hosted, official SYSwarden logo/fonts/
  themes. Same-origin browser sessions, explicit enrollment and scoped roles.
- Fleet navigation: `External` groups exposed servers and hosts the 2D world
  map. `Internal` groups internal-only servers, including on-premise and private
  cloud deployments, by approved site and network segment. Exposure and hosting
  are separate explicit attributes:
  an exposed on-premise server belongs in External with its hosting label.
  Unknown classifications stay visible for review. Tabs, filters, rate
  denominators, exports and the BunkerWeb view preserve the same authorized scope.
- Dashboard indicators: rates, principally percentages. Missing/zero
  denominators yield `Not available`. No raw-count KPI cards or misleading
  averages of percentages over unequal populations.
- Map: local 2D basemap, approved site metadata preferred, optional local IP
  geolocation with provenance and precision. Apply permissions before sending
  IPs/coordinates or computing aggregates. No required external tile service.
- BunkerWeb: a dedicated contextual tab with integration health, associated
  alerts, temporary claims, expiry and HA state. Preserve existing automatic
  synchronization independently of browser sessions and console health.
- Validation: simulate 500 independent agents on existing capacity; perform
  real-agent IVV on existing machines. No additional spending. Simulation is
  not evidence of 500 real deployed hosts.

## Roles and approved operations

Bind the principal across credentials, sessions and roles. Check explicit
operation, node, group and field grants at every endpoint and again at the
executor. Deny unlisted grants. New or changed membership cannot expand a
signed plan. The four roles in #315 are fixed.

| Role | Scoped grants | Prohibited shortcuts |
| --- | --- | --- |
| `admin` | Read, prepare and validate drafts, administer approved accounts, grants and enrollment, execute approved changes and recovery. | No self-escalation, self-approval, bypass of MFA, validation or ownership. |
| `supervisor` | Monitor, acknowledge alerts, inspect drift and propose changes. | No execution, approvals, enrollment, trust or account administration. |
| `read-only` | Read permitted inventory, masked configuration, alerts and indicators. Reports and exports require separate grants. | No triage writes, drafts, credentials or changes. |
| `approver` | Read the exact plan, validation and recovery evidence. Approve or reject with fresh strong authentication. | No edits, execution, identity administration or approval of own requests. |

Proposed closed catalog for human requests through the console. This does
not enable remote actions. Ordinary reads follow the [fleet privacy and
session profile](FLEET_WORKLOAD.md). Acknowledgement by a supervisor changes
one alert's workflow metadata only. Record actor, revision and outcome.
Validate drafts without installing them. Treat every operation below as
critical. An eligible administrator executes only after a different principal
from both initiator and executor approves the exact immutable plan. Reject
conflicts across multiple roles or credentials. Require fresh MFA at approval
and execution. Maintain independent, audited local recovery access.

| Operation | Target and maximum authority | Required verification and recovery |
| --- | --- | --- |
| Apply configuration | Typed TOML diff against an exact revision on up to five nodes. | Validate schema and effective policy on each node. Retain local administrator choices and restore the prior owned revision on failure. |
| Change an identity or grant | One account, scope binding, enrollment, credential rotation or revocation per request. | Require independent enrollment evidence or recovery proof. Invalidate stale sessions and work. Never roll back to a revoked key or epoch. Emergency denial remains local and immediate. |
| Temporary network block | One exact address on one node for at most 60 minutes. | Check current ownership, exclusions, management routes and HA. Expire only this claim, including across restart. |
| Temporary outbound isolation | One node for at most 15 minutes. | Prove retained SSH, console recovery and HA before and after. Arm and test a local expiry independent of the console. |
| Quarantine | One modified artifact on one node with proven identity, owner, original metadata and recovery copy. | Recheck evidence and object at commit. Refuse a replacement. Preserve evidence and require a separately approved restore to an unoccupied destination. |
| Recover or roll back | One exact prior operation on one node within its recorded ownership. | Reconcile the durable journal first. Recheck preconditions, access and current state. Refuse blind replay or overwriting a replacement. |

Proposed blast-radius limits for #230 and #231. Bind version, incident or
change identity, current policy and registry generations, exact target list,
preconditions, diff, expiry, verification and compensation to a signed plan.
Allow five minutes from approval to start each mutation. Effect lifetimes are
separate and cannot be extended by retry. For configuration, allow one active
fleet rollout, one first node, then at most two concurrent nodes after verified
success. Serialize other critical operations. Enforce the limits across
sessions and retries. Never include both HA peers or the last recovery route.
Stop the wave on expiry, stale scope, revocation, ambiguous commit or failed
verification. Reconcile each target against its durable operation identifier
and report partial results. Permit only the exact pre-authorized compensation
without a new plan. If compensation fails, preserve evidence and require
independent recovery. No queued action resumes on reconnect.

## Response compatibility

New human-initiated fleet actions use WP08/WP10 preview, approval, exact target
binding, TTL, verification and evidence. Existing automatic BunkerWeb bans
remain governed by their explicitly enabled integration authority and bounded
source ownership. Do not add an interactive approval to every existing plugin
request or route the plugin through the console.

Any future adaptation to a common transaction engine must preserve that
authorization distinction, wire responses, retries, expiry and recovery. Its
equivalence requires regression tests and native integration evidence before
changing the existing execution path.

## Sequence and remaining review decisions

1. Review WP01 scope, trust boundaries, BunkerWeb invariants and budgets.
2. Implement WP02 executable schemas and compatibility fixtures; then WP03
   bounded journal and recovery contracts.
3. Build read-only consumer slices against those fixtures. Keep UI mockups
   visibly synthetic and review complete screen/state matrices.
4. Introduce integrity, incidents and approved response incrementally, with
   negative tests at each trust boundary.
5. Integrate fleet reads and the optional console after identity/scope rules
   are tested. Add writes only through accepted response contracts.
6. Run native lifecycle, migration, partner integration and release IVV
   on the exact reviewed signed candidate before release acceptance.

Review the [acceptance map](VALIDATION_PLAN.md#wp01-acceptance-map)
and [standalone budgets](PERFORMANCE_BUDGETS.md) together. Numerical proposals
require review and measurements before making a support or capacity claim.

The [fleet admission ADR](FLEET_ADMISSION_ADR.md) proposes outbound node mTLS,
independent enrollment approval, per-request membership checks, bounded
credential and replay lifecycles and source admission before KPI evaluation.
Its numeric profile remains subject to evidence on the declared workload.
