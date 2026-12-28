# v5 IVV validation plan

For the [fleet review](FLEET_REVIEW.md#remaining-acceptance), compare
private and aggregate permissions separately. Preserve interval gaps and
record threshold decisions independently of packet outcomes. Distinguish
the synthetic origin ledger and loopback requests from restart and
cross-process publisher evidence. Recheck optional integrations against
independently authenticated inputs before any installed trial.

For the [signed Debian review](DEBIAN_SIGNED_REVIEW.md#remaining-acceptance),
retain both maintenance decisions, the original v4 archive and native
signature results. Rehearse renewal, interruption, restore and repeat.
Validate [firewalld membership](FIREWALL_ZONE_RECHECK.md) on real bridges
and [runtime claims](ENFORCEMENT_HEALTH.md#local-runtime-claims) against
fresh kernel reads and independent packet tests.

For the [fleet alert summary](FLEET_ALERT_SUMMARY.md#remaining-acceptance),
verify cutoff, authorization and filtered totals independently. Keep the
synthetic catalog checks, retained signed observations, optional provider
reviews and simulated Wazuh handoff separate from installed evidence.

For the [AlmaLinux comparison](RPM_MIGRATION_REVIEW.md#remaining-acceptance),
retain both maintenance attempts and their original authority. Test the
native upgrade, interruption, cold return, activation and both restores
separately. A signed historical comparison cannot close these trials.

For [historical incident review](INCIDENT_GAPS.md#remaining-acceptance),
separate writer process exit from power loss, notification budget exhaustion
from kernel queue overflow and cached rendering from live display latency.

For the [Wazuh installation trials](WAZUH_AGENT.md#remaining-acceptance),
record installation, service state, enrollment, connectivity and each log
input separately. Repeat interruption, restore and all three removal paths
on booted hosts with independent administrator state.

Status: IVV contract revised by the owner on November 4, 2026. v5.00.0 follows
Integration, Verification and Validation, as do all release types. Financial
constraints remove the separate full Qualification campaign. The
[release validation policy](../maintainers/RELEASE_VALIDATION_POLICY.md) governs
acceptance. No result is implied by listing a test here.

The cases below form the validation catalogue. Before release, the reviewed
change-impact record selects required checks for the delivered behavior,
supported platforms and public claims. It records retained evidence, fresh
runs, exclusions and residual limits. Preserve explicit security and ownership
invariants: budget constraints do not turn failed or missing required checks
into passes. Broad endurance or exhaustive platform campaigns are not automatic
release prerequisites, but advertised behavior must have adequate evidence.
Deferred scope is identified as untested or excluded, never silently accepted.

Use the [Debian migration comparison](DEBIAN_MIGRATION_REVIEW.md) to
check the retained rehearsal records before independent IVV. Record a
failed attempt, the recovery and both restores separately. Require live
SSH and firewall checks and verify the actual installed state independently.

## V5 repository inventory

Verify the [source repository boundary](SCOPE_AND_AUTHORITY.md#source-repository-boundary)
against the exact Git commit before package acceptance. Require the same
source identity in the archive and signed standard DEB, RPM and APK manifests.
Retain negative coverage for an old optional channel presented as a standard
RPM. The source path check is necessary and cannot replace native IVV.
Track the source boundary in #223, migration in #235, protected evidence in
#236, distribution in #266 and operator guidance in #267. The optional
RHELPO channel is historical and outside the v5 delivery matrix.

Run the [unsigned workflow checks](NATIVE_PACKAGE_IDENTITIES.md#unsigned-workflow-inventory)
before uploading a v5 build. Verify that a stale reader report, a seventh file,
a mixed checksum format and a changed checksum file all fail. Match the
[planned package names](NATIVE_PACKAGE_IDENTITIES.md#planned-package-paths)
to the six identities. Final acceptance must use the actual independently
verified signed outputs and an immutable published inventory.

For the #222 roadmap, record a [second build comparison](SOURCE_REVIEW.md#compare-a-second-build)
separately from source review and native testing. Keep both plan digests,
the exact commit, compiler and per-executable sizes and digests for every
stage. A single build supplies no matching pair. When the impact plan
requires reproducibility evidence, verify independent builders and their
provenance as well as matching outputs. Reconcile the signed packages,
native lifecycle and protected decision against that candidate separately.

## Evidence levels

| Level | What it can establish | What it cannot establish alone |
| --- | --- | --- |
| Contract and unit fixtures | Parser bounds, schema compatibility, deterministic semantics, authorization rejection and modeled recovery. | Real partner processes, kernel effects, reboot persistence or fleet capacity. |
| Local integration fixtures | Actual local sockets/TLS, process boundaries and adapter behavior with controlled dependencies. | A complete deployed BunkerWeb stack or native lifecycle acceptance. |
| Simulated fleet load | Console capacity under a declared model of independent agent identities, events, sessions and failures. | End-to-end operation on 500 physical hosts or real network diversity. |
| Native IVV | Real signed product, supported host behavior, integration, lifecycle, access preservation and actual reboots. | Other untested profiles or a release verdict without the required acceptance process. |
| Protected release IVV | The accepted impact-based plan on the exact candidate, with immutable evidence, explicit exclusions and independent publisher checks. | Full qualification, an untested platform claim or an unlimited performance/security guarantee. |

Record candidate identity, command, environment/toolchain, start/end, exit
status, skipped tests, scope and limitations. Keep raw operational evidence
private. Public examples use synthetic inputs; public reports must not reuse
confidential feedback or identify private infrastructure.

## Capacity and spending constraint

The dashboard's 500 servers are a capacity target exercised by 500 logical
agents on existing hardware. Use distinct authenticated identities and scopes,
not 500 copies of an identical unauthenticated response. Bound and measure the
generator independently from the console, and disclose shared-host contention.

Use available local or already authorized resources for real-agent and BunkerWeb IVV. Retired cloud nodes are not an available test prerequisite. Do not rent
servers, buy hardware, subscribe to a paid service or incur extra license/test
resource costs. If a test cannot fit existing resources, document the limitation
and revise the test design without silently weakening its assertion. A listed
2-vCPU/2-GiB reference VM is an allocation, not a purchase requirement.

The [Go CI schedule](../maintainers/CI_GO_CHECKS.md) keeps the full module
and fuzz inventories on one runner. Measure elapsed time and aggregate
job time separately. A scheduling change cannot replace native evidence.

## WP01 acceptance map

Review these six decisions for #223 on a single revision. The support,
workload and numeric proposals are review inputs. Record the decision for
each row, reviewer, reviewed revision and unresolved gaps in the issue.
A scope decision establishes what to test. A product claim additionally
requires the corresponding measured evidence on the delivered configuration.

| Decision | Contract and owner | Required evidence and current boundary |
| --- | --- | --- |
| Supported product, exclusions and ownership | WP01 and native maintainers. [Eight profiles and two identities](SCOPE_AND_AUTHORITY.md#native-support-matrix), [exclusions](SCOPE_AND_AUTHORITY.md#exclusions), V5-T08, T11, T13 to T16. | Compare the proposed rows to the historic matrix. Verify signed builds and dependency roots per selected cell. Record lifecycle, migration, preservation, removal, reboot and recovery outcomes separately. No v5 release inferred. |
| Resource budgets | WP01, WP03 and local viewer owners. [Standalone limits](PERFORMANCE_BUDGETS.md) and V5-T07, T10, T17, T19. | [Synthetic arithmetic tests](../../scripts/ci/v5_acceptance_test.py) exercise thresholds. Require independent paired observations, peak and loss accounting, full storage, interrupted rotation and timed recovery for actual claims. |
| Privileged actions and external data | Local policy, signing and integration owners. [Authority map](THREAT_MODEL.md#decision-and-evidence-map), [trust lifecycle](THREAT_MODEL.md#identity-and-key-separation), [operation grants](SCOPE_AND_AUTHORITY.md#roles-and-approved-operations). | For every V5-T01 through V5-T24 path record positive, denied, stale and interrupted cases. Check offline verification, egress, opt-in, revocation, denial and independent recovery against actual binaries. Track gaps before claiming isolation. |
| Dashboard | WP08, WP11 and WP18. [Fleet workload](FLEET_WORKLOAD.md), V5-T03, T04, T06, T07, T09, T10 and T12. | Record 500-identity soak, separate bursts, map and export disclosure, rate population, cross-scope denials, revoked sessions, rollout limits, outage and stale restore tests. Preserve real-agent results separately. No measured capacity claim. |
| Partner interoperability | BunkerWeb integration owners. [Compatibility](BUNKERWEB_COMPATIBILITY.md) and [acceptance chain](THREAT_MODEL.md#bunkerweb-acceptance-chain), V5-T01, T05 and T06. | Distinguish local fixtures, pinned partner exchanges and real serving workers. Require migration, configuration retention, log ingestion, automatic synchronization and HA during dashboard failure. |
| Ordinary-user isolation | WP19 and native maintainers. [Identity matrix](THREAT_MODEL.md#wp19-identity-and-coverage-matrix) across the delivered inventory. [Compare retained native observations](ISOLATION_REVIEW.md) separately from component results. | Map every writable input and privileged consumer per profile and package. Verify real identities, positive controls, independent before and after evidence and continued authorized operation. Component tests have limited scope. |

Keep development checks sequential for heavy jobs, with shared Go caches
and two CPU workers by default. Record toolchain, duration, peak use and
actual free-space change when cleaning. Neither an arithmetic preview nor a
planning review substitutes for [protected IVV](../maintainers/RELEASE_VALIDATION_POLICY.md).

## Non-regression gates by work slice

- Registry storage (#224/#233/#315): exact independent checkpoint and generation,
  canonical whole-object framing, member/slot limits during decoding, private
  descriptor ownership, symlink/hardlink/FIFO refusal, replacement during reads,
  poisoned-state refusal and serialized close. Disabled state stays readable
  administratively without admission. See [the reader contract](NODE_REGISTRY_STORAGE.md).
  Durability, authenticated provisioning, ordinary-user native isolation and
  independent recovery anchors are not established by these component tests.
- Registry continuity (#224/#233/#315): exact independently expected generation,
  checkpoint and whole snapshot; reject rollback, replay, skipped/overflowed
  sequence, foreign lineage/policy, revoked-member or key reactivation, forgotten
  history and widened admission windows. Test canonical bounded decoding and
  disabled-state refusal. See the [continuity contract](NODE_REGISTRY_CONTINUITY.md).
  These are pure component checks; protected storage, approval consumption,
  competing commits, crash recovery and native tampering remain FA-02 gates.
- Fleet admission (#223/#224/#233/#315): use FA-01 through FA-07 in the
  [proposed admission ADR](FLEET_ADMISSION_ADR.md) as the staged evidence map.
  Exercise independently approved enrollment, wrong-purpose credentials,
  live-session revocation, durable replay, receipt retries without freshness
  renewal, expired source evidence, compromised-node scope, ordinary-user
  tampering and bounded 500-identity load. Real native lifecycle and BunkerWeb
  independence remain separate requirements. These are planned tests; no
  connector, authenticated producer or capacity acceptance is established.
- Container firewall compatibility (#376): explicit independent API-interface zone
  selection with independent Docker zones, missing/duplicate bindings, zone
  changes before and after commit, scoped ownership and exact removal. Exercise
  forwarded IPv4/IPv6 allowed/denied clients, private-source spoofing at ingress,
  container-to-backend traffic and bidirectional bans. Namespace packet tests
  support the result; real Docker, NetworkManager, firewalld reload, host reboot
  and all independent native removal paths remain required before acceptance.
- Independent API ingress (#376): validated CLI/core configuration and legacy
  migration must preserve the separate firewalld scope. Exercise external
  protected ingress with local API ingress, reject unavailable frontend and
  multi-zone scopes, reattest bindings, and preserve unrelated permissions on
  replay and exact removal. An isolated production writer test must prove that
  the two settings do not select each other's policy. Native acceptance remains
  separate from synthetic fixtures.
- Interrupted firewalld compatibility ports (#376): retire only obsolete pending
  port records repeatedly proven absent from runtime and permanent state.
  Preserve present administrator permissions, changed receipts, unavailable
  frontends/zones and ambiguous observations. Exercise precommit refusal,
  pre-persistence rollback, postcommit failure, concurrent rule appearance and
  retry after an operator independently withdraws an unnecessary manual opening.
  Validate diagnostic configuration reads without historical normalization.
- Exposure inventory (#224/#315): complete authorized membership and exact selected
  report binding, disjoint External/Internal/Needs classification partitions,
  nonresponders, reclassification, revoked membership, epoch conflicts, stale
  provenance and unknown clocks. Verify deterministic deduplication, no rejected
  payload disclosure, immutable group copies, input limits and 500 synthetic
  identities. This component does not establish map permission, field RBAC,
  authenticated enrollment or native capacity. See [the inventory contract](NODE_EXPOSURE_INVENTORY.md).
- Fleet context (#224/#315): exact expected component contexts, shared scope,
  membership, policy and time, plus identical actual identity populations. Reject
  union/intersection fallback and stale context reuse. Verify selection-local
  BunkerWeb relevance, unchanged component assessments, reclassification,
  deterministic manifests, empty versus invalid selections, defensive copies,
  500 synthetic nodes and complete outages. See [the composition contract](FLEET_CONTEXT.md).
- Shared schemas: golden, malformed, duplicate, unknown-version, compatibility
  and migration fixtures; preserve existing public protocol/telemetry fields.
- Journal framing: exact payload bytes, independently bound start/end cursors,
  every interrupted-write position, corruption without resynchronization,
  replay/reorder, scope substitution, byte/frame limits and sequence exhaustion.
  See [Event journal](EVENT_JOURNAL.md). These component checks do not prove
  durable commits, crash recovery on disk or authenticated checkpoints.
- Checkpoint authentication: canonical signed bytes, exact scoped public keys,
  sequence-bound authorization, replay/rollback against a protected prior anchor,
  explicit key rotation, empty segments and byte verification after signature
  verification. See [Journal checkpoints](JOURNAL_CHECKPOINT.md). Key lifecycle,
  durable anchor persistence and global equivocation remain separate work.
- UI changes: shared verdicts and evidence quality, stable selection, supported
  scope, inert rendering, empty versus unavailable states and read-only behavior.
- Linux segment storage: private ownership, descriptor-relative exclusive
  creation, independent process locks, synchronized append, cursor conflicts,
  uncertain writes, preserved partial tails, bounded reads and authenticated
  read-only reopen. See [Journal storage](JOURNAL_STORAGE.md). Temporary-file
  and process-interruption tests do not establish physical power-loss durability
  or native reboot acceptance. Persistent anchor coordination remains separate.
- [File integrity baselines](INTEGRITY_BASELINES.md) require an independently
  enrolled root, exact path selection, authenticated creation and replacement,
  a fresh comparison and recording of refusals. Run the linked tests for
  ambiguous paths, metadata drift, timing, audit failure and recovery.
  Record UID and GID changes, mount boundaries, visibility of extended
  attributes, revocation and restart custody on each claimed installed profile.
  A component result grants no approval for unattended monitoring.
- [Incident replay](INCIDENT_REPLAY.md) requires independent pins, authenticated
  segment boundaries and stable membership across out-of-order claims.
  Check missing inputs, contrary assessments, clock skew and resource limits.
  Record cross-consumer agreement and end-to-end source coverage separately.
- [Optional observation](OPTIONAL_OBSERVATION.md) stays inactive by default.
  Verify missing metadata, restricted and excess capabilities, independent
  native gaps, queue loss and closure. Record installed load, failure,
  removal, policy isolation and runtime costs separately before activation.
- [Enforcement observations](ENFORCEMENT_HEALTH.md) require a fresh,
  coherent read of both dynamic rule paths. Replay the common vectors
  across the audit, terminal and fleet views. Check missing and changed
  rules after success, unreadable state, unsupported output, clock skew,
  membership changes, delayed reads and recovery. Independently validate
  installed packet paths, unrelated rules, reload, reboot and reviewed
  repair before making claims about effective protection.
  Require both [isolated kernel replays](FILTER_RECOVERY.md) on the same
  candidate, including the independent counters and a rejected set update.
  Check the audit forwarding line separately from the input/ingress receipt.
  Reject incomplete child runs and preserve the private evidence.
- [Alert review](ALERT_REVIEW.md) requires stable keyboard selection and
  visible overflow under pressure, explicit receipt time and withheld raw
  fields. Verify peer scope, revocation and incomplete pages separately.
  Preserve every interrupted staging prefix and orphaned checkpoint. Reject
  catalog or candidate drift, invalid evidence references and incomplete
  results. Keep installed recovery, independent removal paths and native
  rule outcomes open until their actual records are verified.
- [Response and investigation](RESPONSE_INVESTIGATION.md) require exact plan
  and approval binding, independent history anchors, verified expiry and
  rollback observations, scoped capsule verification and stale peer handling.
  Exercise process interruption separately from power loss, installed host
  effects, independent recovery access, transport security and the full
  terminal workload. A historical receipt cannot prove current enforcement.
- [File integrity reconciliation](INTEGRITY_RECONCILIATION.md) requires a
  full startup comparison, independent deadlines, visible gaps, bounded
  notification processing and explicit handling of absent or unreadable
  files. Test signed package attribution separately from operator approval.
  Measure real scheduling delays, overflow recovery and checkpoint continuity
  across service restarts and native transactions on each installed profile.
- [Journal receipts and rotation](JOURNAL_EXPORT.md) require byte-exact
  reproduction, independently selected anchors, no raw identifiers, visible
  capacity and uncertainty, and preservation of acknowledged history on
  interruption. Run the linked negative and storage tests. Record upstream
  losses, pressure, recovery time and retention separately in deployment IVV.
- Checkpoint publication: serialized freeze, exact authenticated byte binding,
  bounded candidate/signature files, no-replace publication, phase-by-phase
  storage failures, preserved interruption evidence and authenticated read-only
  reopen. See [Checkpoint publication](JOURNAL_PUBLICATION.md). A readable file
  is not a protected continuity commit; physical power-loss IVV remains separate.
- Local continuity: independent bootstrap and expected resume head, full bounded
  chain validation, stored publication authentication/synchronization before
  anchor append, concurrent stale requests, capacity and counter exhaustion,
  uncertain complete/partial tails, safe file metadata and fault injection.
  See [Protected continuity](JOURNAL_CONTINUITY.md). Authority provisioning,
  independent restart-head custody and partial/corrupt-tail recovery remain open.
- Reviewed complete-anchor recovery: one-record eligibility, read-only plans,
  exact approval binding to bytes/resources/trust/budgets, current scoped signature
  verification, ordered resynchronization, no byte mutation, stale/corrupt/extra
  tails and fault injection. See [Reviewed recovery](JOURNAL_RECOVERY.md). A plan
  digest is not an authenticated principal; external custody and native IVV remain.
- Local custody admission: signed canonical policy, independent exact current
  pins, scope/key-purpose separation, validity, kernel peer credentials, explicit
  operation grants and recovery-approval separation. See [Custody admission](CUSTODY_ADMISSION.md).
  Same-UID socket fixtures do not establish cross-UID service isolation, current
  policy persistence or production lease/lifetime enforcement.
- Policy storage and custody leases: signed history, serialized administrative
  compare-and-install, reserved disable capacity, process locks, expiry during
  durable transitions, zero results on errors, retained pending/completed state,
  independent recovery approval and no automatic retry. See
  [Policy storage](CUSTODY_POLICY_STORAGE.md). These component tests do not establish
  authenticated administration, service isolation, clock integrity or native IVV.
- Reviewed policy administration: separate inspection/apply decisions, exact
  signed before/after state and resource/peer binding, bounded approval validity,
  atomic transition/audit-reference persistence, stale/replayed plans, unavailable
  authorization, uncertain writes and old-format continuity. See
  [Reviewed administration](REVIEWED_POLICY_ADMINISTRATION.md). The actual identity
  and audit providers, isolated service and native acceptance remain separate.
- Fixed-resource authority composition: owned startup descriptors and roots,
  canonical bounded requests, all six existing operation routes, unchanged
  authority checks, no-write denials, cross-handle exclusion, fixed limits and
  concurrent/draining close. See [Local authority](LOCAL_AUTHORITY.md). Socket
  transport, isolated provisioning, identity/audit providers and native acceptance
  remain separate; no service is activated by these tests.
- Bounded local authority transport: exact framing and client EOF, pre-allocation
  length checks, absolute I/O deadlines, connection capacity, generic wire denials,
  ancillary descriptor rejection without leaks, partial replies and draining
  approved mutations. Explicit live-peer ceilings per kernel UID are tested before
  framing, under simultaneous registration and throughout operation drain, with
  reuse after completion and a real second UID served during incomplete input.
  Explicit fixed-window admission budgets now add bounded historical UID slots,
  unchanged spent quota after release, expiry without evicting unexpired history,
  concurrent registration and clock refusal. A real UID reconnecting after an
  admitted malformed request is refused before framing while another authorized
  UID resumes. No automatic request retry is introduced.
  See [Local transport](LOCAL_AUTHORITY_TRANSPORT.md). Deployed service isolation,
  deployment-specific rate policy, durable denial auditing and native acceptance
  remain separate; no production service is activated.
- Bounded listener/supervisor: provisioned endpoint ownership, socket and directory
  ACL refusal, preserved changed artifacts, descriptor-relative cleanup, fixed
  workers, paced admission, timeouts and approved-operation drain. See
  [Local server](LOCAL_AUTHORITY_SERVER.md). The cross-UID gate also verifies group
  reachability without authorization and refusal outside the selected group.
  The endpoint receipt adds exclusive private creation, synchronized write/readback
  before listen, preservation of uncertain or changed evidence, exact ordered
  socket/receipt removal, and startup refusal after a real process kill.
  Ordinary-user receipt reads and mutations are separately denied. The separate
  [endpoint recovery](ENDPOINT_RECOVERY.md) component tests independent receipt
  pins, exact inspect/apply approval, quiescence/audit provider boundaries, refused
  live/changed state, partial unlink/sync outcomes and non-root crash/recovery/resume.
  A separately locked private creator-written pin now supplies recovery trust
  across process death, with exact review binding, ordered retirement, fault
  preservation and additional ordinary-user file probes. Startup never adopts
  stale entries. Deterministic pending-operation fixtures now verify that stop
  closes admission while retaining both lifecycle leases and all evidence until
  drain, refusing either offline recovery mode before approval and preserving
  success/denial/expiry outcomes through concurrent close.
  Trusted provisioning, deployed recovery
  providers, service isolation and native evidence remain open.
- Protected-layout startup: five fixed private children opened relative to a
  trusted root descriptor, no-follow metadata/ACL checks, refused conflicts and
  unchanged failed-startup state, bounded descriptor cleanup and a root lease
  retained through drain. Child replacement is rejected before serving. The
  existing non-root process gate now exercises this actual startup path, including
  private-root attacks, commit, restart and reviewed stale-endpoint recovery.
  See [Protected authority layout](PROVISIONED_AUTHORITY.md). Trusted path discovery,
  account creation, installed OS isolation and native acceptance remain open.
- Explicit authority process: exact startup arguments and descriptor contract,
  nonblocking readiness, cancelled startup, worker and notification failures,
  joined shutdown errors and approved writes surviving cancellation. The existing
  separate-UID fixture uses the shared runner without extra child processes.
  Installed service and native signal/reboot evidence remain outstanding. See
  [Authority process](AUTHORITY_PROCESS.md).
- Protected launch configuration: canonical bounded public trust/enrollment,
  exact service identity and unchanged resource bounds, loaded from an independently
  pinned root-owned read-only descriptor. Mandatory metadata/type/digest and identity
  refusal cases supplement actual non-root startup, commit and restart. No automatic
  trust discovery or approval provider is introduced. See
  [Authority launch configuration](AUTHORITY_LAUNCH.md).
- Authenticated local client: pinned protected endpoint, kernel service UID/GID
  checked before sending, one nonqueued call, bounded canonical request/reply and
  EOF, operation/result binding, private plan shape/digest validation, cancellation
  and explicit uncertain outcomes without automatic replay. See
  [Local client](LOCAL_AUTHORITY_CLIENT.md). The mandatory 113-case cross-UID gate
  includes an impostor listener that receives zero bytes despite expected socket
  metadata. Service identity is not human authentication or independent approval;
  trusted discovery, deployed lifecycle and native evidence remain open.
- Unprivileged local attackers: a mandatory separate-UID component gate tests
  protected journal resources and all authority routes, verifies unchanged state
  and exercises authorized commit/reopen afterwards. Missing or skipped cases
  fail the dedicated gate. A distinct non-root service process owns the actual
  private stores while authorized and ungranted client processes exercise file
  access, all six routes, administrative denial, signal-zero permission, commit
  and clean restart/resume. These fixtures do not provide production provisioning
  or OS sandboxing. The [assurance plan](UNPRIVILEGED_ASSURANCE.md) tracks
  additional product surfaces and pending native distribution evidence; this first
  gate does not accept the installed product or replace independent review.
- BunkerWeb-related changes: the [compatibility contract](BUNKERWEB_COMPATIBILITY.md),
  including existing automatic synchronization and the contextual dashboard tab.
  The [withdrawal regression contract](BUNKERWEB_WITHDRAWAL.md) keeps source
  removal, cached lists, delivery and applied worker state separate. Run the
  automated API and pinned partner-job tests; complete the native HTTP matrix
  before v5.00.0 IVV acceptance.
- Response changes: exact approved targets, preconditions, TTL, durable outcome,
  retries, partial failure and rollback, with administrator access preserved.
- Lifecycle changes: uninstall, native remove, native purge and deferred purge
  tested separately, followed by reload/reboot and unrelated-protection checks.
- Release preparation: complete mandatory local pre-push and protected gates
  under [Local release preflight](../maintainers/LOCAL_RELEASE_PREFLIGHT.md).

## First foundation slice

This slice changes design documentation only. Run documentation consistency,
link and language checks. Execute the existing focused BunkerWeb/HA/WAAP,
configuration, log-bridge and ownership suites to establish a current local
baseline, including the race detector for those paths. Capture skipped tests
and do not turn a skipped loopback/native test into a pass.

Runtime schemas, a new dashboard service and native server campaigns remain
subsequent work. Link this foundation PR with `Refs #223` and the dependent
work packages; leave their acceptance boxes open until their deliverables pass.

The [standalone executable assurance](AUTHORITY_EXECUTABLE_ASSURANCE.md) adds a
separate mandatory 296-case campaign against the actual built authority binary,
with exact-byte binding, kernel identity observations, separate client operations,
direct signal shutdown, crash preservation and stale restart refusal. The existing
132-case gate remains unchanged. This is component evidence, not installed-service
isolation or native acceptance. Stable remains v4.10.4 and BunkerWeb is independent.

The standalone command now rejects retained real/effective/saved privileges,
unexpected groups or capabilities and missing inherited no_new_privs before
private startup. It disables dumps, seals the four startup descriptors and sets
a restrictive umask. See the [startup contract](AUTHORITY_PROCESS.md). Four added
real-binary negative cases require unchanged private stores and no readiness.
Trusted privileged provisioning, complete OS confinement and native acceptance remain open.

The [sealed executable image](AUTHORITY_EXECUTABLE_IMAGE.md) now binds future launch
to an immutable copy of the approved bytes. The real-binary campaign executes that
image after replacing the source pathname. Native launch policy remains open.

The [non-root exec bootstrap](AUTHORITY_EXEC_BOOTSTRAP.md) now performs the actual
sealed-image transition, fixes the target environment and cwd, and isolates the
complete descriptor table before passing only the four startup handles. The
296-case executable campaign checks all three real programs and post-exec inheritance.
Privileged provisioning, loader/MAC policy, supervision and native acceptance
remain separate work. No native package is activated.

The [root-to-service launcher](AUTHORITY_CREDENTIAL_LAUNCH.md) now performs the
credential transition in the same PID and leaves no root supervisor resident.
Its mandatory lifecycle verifies empty active and bounding capabilities across
observed service threads. Provisioning, native MAC/loader policy and installed
service-manager integration remain open. No package is activated.

The [bounded native ELF profile](AUTHORITY_EXECUTABLE_FORMAT.md) now checks the
actual authenticated image before either exec transition. Its 296-case mandatory
campaign includes correctly hashed malformed images, with no readiness or private
state changes after refusal. Loader and dependency trust remain separate from
format admission; no installed service or stable release behavior is changed.

Protected launch-input acquisition adds mandatory file-resolution and metadata
refusals plus actual lifecycle coverage using the returned descriptors after
source replacement. Exact openat2 restrictions cannot fall back to weaker opens.
These component checks do not establish trusted deployment or native MAC policy.

The [immutable launch snapshot](AUTHORITY_LAUNCH_SNAPSHOT.md) now freezes the exact
approved record before descriptor handoff. Both real startup paths reject missing
seals with a correct digest; the normal lifecycle survives removal of the source
inode. The 296-case executable gate includes 21 snapshot cases and four actual
startup refusals. All 132 independent cross-UID cases remain mandatory. Kernel
support and native deployment policy still require distribution-level IVV.

[Protected runtime-directory acquisition](AUTHORITY_RUNTIME_INPUTS.md) now binds
fixed state and endpoint entries to the identities in the independently approved
launch record. Separate trusted parents preserve private storage and group-facing
endpoint traversal. Forty-one adversarial acquisition cases and real-program
lifecycle coverage contribute to the mandatory executable campaign. The existing
132 cross-UID controls remain separate. Trusted parent discovery, account creation,
installed service policy and native IVV remain open.

The [authority resource ceilings](AUTHORITY_RESOURCE_LIMITS.md) now require exact
soft/hard limits of 256 descriptors and zero ordinary core-file bytes in all three
real startup paths. Insufficient observed budgets or uncertain kernel transitions
fail before private startup. Live procfs checks and three refusal cases are mandatory
in the 296-case executable campaign, normally and under race. The separate 132-case
cross-UID gate remains unchanged. Native capacity and isolation acceptance remain open.

The [bounded readiness monitor](AUTHORITY_READINESS_MONITOR.md) now supplies the
production supervisor-side pipe and one-shot receiver used by actual lifecycle
tests. Its 30-second ceiling, cancellation, malformed/closed/full channel refusal
and explicit ownership are verified normally and under race. It does not launch
or kill processes or establish ongoing health. Installed supervision remains open.

The [pinned child supervisor](AUTHORITY_CHILD_SUPERVISION.md) now composes protected
input handoff, atomic pidfd creation, readiness observation, SIGTERM and bounded
exit/reap observation. Cancellation retains the child; cleanup cannot claim a
successful exit or erase retained evidence. It remains inactive and leaves native
service-manager integration and full v5 acceptance open.

[Complete supervisor input acquisition](AUTHORITY_SUPERVISOR_BUNDLE.md) adds the
independently approved launcher to the four-resource launch bundle. The five held
resources remain valid after caller-parent closure and source replacement; late
or partial acquisition failure releases all acquired handles. Its 25 acquisition
cases and actual handoff are mandatory within the 296-case executable campaign,
normally and under race. The independent 132-case cross-UID gate remains required.
This inactive component neither provisions nor starts an installed service and
preserves BunkerWeb's independent API and HA behavior.

[Protected child startup](AUTHORITY_CHILD_STARTUP.md) now composes complete input
acquisition and pinned process creation. Temporary resources close after handoff;
caller parents remain borrowed. A non-null child is always retained, and a later
handoff/cleanup error remains visible through readiness, exit observation and
final close. Its 17 startup cases remain mandatory within the 296-case real-program campaign,
normally and under race. The separate 132-case cross-UID gate remains unchanged.
This is inactive library composition, not installed supervision or fleet enrollment.

[Child lifecycle orchestration](AUTHORITY_CHILD_LIFECYCLE.md) now connects bounded
readiness, ongoing exit observation, one graceful stop request and bounded drain.
Its outcome keeps readiness, stop, reaped state and handle closure separate; a
lost exit observation leaves the child owned and unclosed. The mandatory campaign
requires 296 cases, including lifecycle fault decisions and actual child/client
operation, normally and under race. The independent 132-case separate-UID gate
remains required. This inactive library does not install a supervisor or establish
native acceptance; BunkerWeb remains independent.

The [LXC compatibility boundary](LXC_SERVICE_COMPATIBILITY.md) requires positive
provider and retirement fixtures plus changed-profile, unsafe-file, context and
stale-manager refusals. A controlled LXC campaign must separately prove actual
scheduling, guest reload/reboot, independent removal paths and preservation of
unrelated jobs. Component success does not establish container capability or
complete v5.00.0 IVV acceptance. Track the remaining native evidence in #384.

The [bound node state projection](NODE_VIEW.md) is exercised with exact report
selection, nanosecond expiry, agent/collector clock separation and all source
availability states. Its existing node fuzz target now covers current and stale
projection as well as canonical round trips. These checks do not authenticate
ingestion, activate remote reads or establish final v5.00.0 IVV acceptance.

The [complete authorized node-state inventory](NODE_STATE_INVENTORY.md) now
retains missing and stale members without inventing current reachability or
protection. Its bound manifest, source quality, resource limits and synthetic
500-node outage cases are component evidence; consumer integration, enrollment
and native v5.00.0 IVV acceptance remain open.

The [shared fleet state](FLEET_STATE.md) joins exposure, BunkerWeb context and
node observations only after exact authority-context and identity-population
matching. Its canonical vectors, defensive copies, 500-node partial and total
outages, independent freshness and reclassification checks prevent a missing
report from becoming a healthy state or an omitted member. These are component
checks; enrollment, consumer wiring and native v5.00.0 IVV remain open.

The [fleet selection percentage adapter](FLEET_NODE_RATES.md) verifies exact
selection, scope, policy, instant and complete eligibility before delegating to
the existing node rate resolver. Independent golden bytes, group boundaries,
source-change replay refusal, 500-node unknown coverage and empty-denominator
cases are mandatory component checks. Producer attestation, UI and native IVV
remain open; this adapter cannot infer protection from reachability.

The [population-bound node rate reports](NODE_RATE_REPORTS.md) require exact
source basis, population digest, scalar partition and current read selection.
Independent vectors, unchanged-total substitution, changed evidence, source
quality, thresholds and complete selected-fleet codec/projection scenarios are
mandatory component checks. A fresh report cannot refresh historical evidence.
Authentication, consumer parity and native release IVV remain separate gates.

The [checked fleet KPI projection](FLEET_RATE_PROJECTION.md) requires complete
formula coverage, exact actual identity matching, common measurement and read
instants, and independently retained eligibility/quality for all three node KPIs.
Coherent foreign populations, late-slot failures, mixed read contexts, exact
freshness boundaries and zero/500-node selected-fleet simulations are mandatory
component checks. These do not authenticate assessments, activate a dashboard
or establish final v5.00.0 IVV acceptance.

The [individual node admission grants](NODE_ADMISSION_GRANTS.md) require strict
bounded decoding, exact independently supplied record/registry/policy/identity
bindings, exclusive expiry and purpose separation. Synthetic certificate paths
must reject ambiguous SANs, server-purpose leaves, wrong keys/issuers, invalid
signatures and inactive grants. Golden vectors and bounded grant fuzzing are
component evidence only. Real TLS key possession, protected registry revocation,
collection/rotation limits, signed samples and native IVV remain open.

The [bounded admission registry snapshot](NODE_ADMISSION_REGISTRY.md) additionally
requires complete digest binding, unique keys across its nodes and purposes,
source/credential/count/byte ceilings, defensive copies and exclusive slot
retirement independent of public certificate expiry. Test one-hour rotation
boundaries, source/schema widening refusal, late faults, complete 500-member
synthetic lookups and deterministic permutation. Protected history, durable
revocation, TLS, issuance and native capacity/IVV remain separate evidence.

The [disposable SSH runtime oracle](SSH_RUNTIME_ACCESS_ORACLE.md) requires fresh
pinned-key authentication on direct and ProxyJump paths for forwarding and CIS
candidates. Publication without reload, an existing authenticated channel,
missing target authorization and disk-only restoration are negative controls.
These explicitly requested native tests remain separate from production
activation, independent controller access, complete runtime recovery, native
package lifecycle and final v5.00.0 IVV acceptance. Ordinary hosted unit-test
success does not establish that an opt-in runtime oracle executed.

The private [fresh SSH transport](SSH_FRESH_ACCESS_PROBE.md) requires actual
selected-key signatures on every newly established target/bastion connection,
fresh bound challenges, exact bounded responses and closed connections on
failure or cancellation. Test `none` authentication, wrong pins and credentials,
replay, tuple drift, forwarding refusal, stalled handshakes/sessions and changed
caller guards. Enable its disposable OpenSSH integration explicitly. Successful
transport observations retain recovery-required status and do not substitute
for protected controller authority, policy-consumption proof or native lifecycle
qualification.

The [protected access-request integration](SSH_PROTECTED_ACCESS_REQUEST.md) must
retain the original assessment lock and all inode guards while deriving every
approved context. Assert public-key-only target preparation and unchanged
configuration/history. Controller execution must reject an invalid final route
or credential before connecting to the first, bind the complete independent
request approval, freeze input buffers and discard partial observations on late
failure or revocation. Native request execution remains an explicit fixture
check; durable receipt acceptance and target-state continuity are separate gates.

The [signed controller observation path](SSH_CONTROLLER_RECEIPTS.md) must bind
independent challenge approval, pinned authority, exact validity windows and
all ordered route observations. Test malformed signed payloads, wrong keys,
cross-challenge reuse, partial/reordered contexts, duplicate sessions, expiry,
clock rollback and late cancellation/revocation. Target-side appraisal must
retain the original lock and recheck protected policy, selection, records,
parser and endpoints without changing recovery fences. Enable the signed native
OpenSSH oracle explicitly. Read-only signature appraisal does not consume a
durable replay token or establish causal policy consumption.

The [one-time SSH evidence writer](SSH_ACCESS_EVIDENCE.md) must retain exact
private request/challenge/receipt bytes with original history identity, and
reject occupied slots after reopening in another process. Test directory-sync
failure, same-byte inode replacement, hard links, unsafe modes, unknown entries,
late policy/history drift and final callback cancellation, revocation or expiry.
No invalid input may reach the write. Distinguish acknowledged durability from
visible uncertain evidence and require recovery in both cases. Preserve original
configuration, activation fences and all unrelated state. Fault injection and
process reopening do not establish physical power-loss durability or complete
native migration/removal acceptance.

The [retained SSH evidence observer](SSH_RECORDED_ACCESS_OBSERVATION.md) must
require independent original-plan, record/challenge and controller approval.
Test expired and uncertain records without promoting visibility to durability,
current endpoint/pin mismatch without inventing fresh access, and refusal of
signed foreign contexts or inconsistent protected history. Freeze caller inputs,
retain exact inode guards and lock ownership, and reject final-callback drift,
revocation, cancellation or clock rollback. Historical inspection must never
sync, connect, retry, clear a slot or bypass runtime-aware recovery. Fuzz bounded
canonical decoding with both valid signed and malformed seeds.

## Private alert evidence handoff

Compare the [retained records](ALERT_RECORD_REVIEW.md) with an independently
approved index for each selected source, package and native profile. Keep
the component outcomes separate from complete rule counts. Preserve each
original index and record. Require separate proof of interrupted migration,
repeat upgrade, rollback and each removal path. A successful byte comparison
cannot establish that an operation took place or authorize a release.

### Verify the executables retained with isolation evidence

Use the [component build comparison](ISOLATION_REVIEW.md#compare-the-three-executable-files)
for a private handoff that includes the authority, bootstrap and launcher.
Preserve the independent approval of the index and binary digests. Check
that the recorded compiler and source epoch match the actual reviewed build.
The comparison covers only the three supplied files. It cannot establish
that a particular guest ran those bytes or authenticate the test harness.
Require independent evidence of the launch, guest identity and capture.
The result keeps `execution_verified` and `release_acceptance` false.
Retain all gaps and verify installed lifecycle effects separately.

### Check isolation captures across guest policies

For a paired private campaign, follow the
[two-guest comparison](ISOLATION_REVIEW.md#compare-two-private-guest-runs).
Review the controller record for each launch and verify both hard-link
outcomes against the two endpoint cases. Require one common harness digest
and the three reviewed sealed images across guests. Retain separate counts
by outcome. Even a consistent pair leaves the installed-product matrix
unchanged. Review each missing or incomplete lifecycle record independently.

### Bind the expiry file checks to the paired campaign

For private response evidence, use the
[expiry file comparison](ISOLATION_REVIEW.md#review-private-expiry-files).
Verify the response test build and controller records independently. Check
that each profile ran the approved harness with the matching controller
value and bracketed its three identity cases with successful authorized
reviews. Keep the two original streams distinct. A successful comparison
leaves native results, execution verification and release acceptance
unchanged. Check service integration, reboot and each removal path on
the actual approved packages under the selected IVV scope.

## Review loaded WAAP observations

For #222 and #236 compare the [paired WAAP event streams](PERFORMANCE_BUDGETS.md#compare-waap-admissions-with-emitted-events)
before relying on throughput, loaded CPU or disk I/O. Preserve both the
producer and independent admission capture for each sample. Review the
original counters, units and resolution alongside the computed ratios.
For example, 275,000,001 CPU nanoseconds over five seconds yields just
over 5.5 percent. With a 5 percent baseline, rounding can hide a regression
above 10 percent. Evaluate all three campaigns and the pooled median.

Check the pinned source, package identity, guest, campaign order and probe
custody separately. A total-only capture lacks the event correspondence
required here. Record that limitation and repeat the affected observation
under the approved plan. Never synthesize event identifiers retrospectively
or use the preview to establish release acceptance.

## Distinguish missing write evidence from a refusal

For #222, #236 and #337 retain the original schema when reviewing
[private expiry controls](ISOLATION_REVIEW.md#check-write-access-with-an-independent-control).
A v1 result covers read access and the original permission checks. It has
no positive write controls. If the impact plan requires the new checks,
collect two fresh v2 reports against the exact approved harness. Do not
combine runs across versions.

Verify that the guest could write each designated control, that opening
the evidence for writing failed for the expected reason, and that the
parent directory denied write permission. Require all three roles in
order and a second successful owner review. The checker cannot establish
the authenticity of a supplied event stream. Review the execution and
capture chain independently and leave missing installed observations open.

## Read installed isolation progress by operation

For [native receipt review](ISOLATION_REVIEW.md#bind-each-installed-observation-to-its-original-receipt),
track `native_by_operation` alongside the individual cell gaps. There are
48 positions for each operation across eight profiles, two package names
and three identities. Follow up every failed, incomplete and missing
position in the selected scope. Keep unselected positions visible and
record exclusions separately in the approved impact review.

In particular, an uninstall cannot supply a missing package removal or
purge. A distinct receipt is required even if package bytes are shared
across distributions. The count of compared receipts includes failures
and incomplete observations. It is never a completion percentage. Even
384 reported passes leave `execution_verified` false and IVV unassessed.
Before making a release decision, verify the provenance of the captures,
the actual installation, independent postconditions and the applicable
protected acceptance record.

## Verify the two private entry points

Bind the exact reviewed core and TUI binaries to the signed package before
invocation. The older service may ignore unknown arguments. Keep startup
and review trials on isolated systems. For each supported build profile,
exercise the [journal receipt](JOURNAL_EXPORT.md#request-a-historical-receipt-through-the-candidate-core)
and [terminal handoff](FLEET_TRIAGE.md#use-the-candidate-tui-for-one-sealed-review).
Compare the receipt with the independently retained publication. Compare
the report with the standalone result over the same authorized selection.

Require silence on stdout and failure for substituted inputs, missing seals,
expiry or an active removal barrier. Check that the ordinary service and
dashboard did not start. Verify no change in anchors, files, firewall or
third-party service behavior. Exercise both ordinary argument-free entries
separately after reboot. These read modes cannot validate a live producer,
a deployed launcher, native recovery or protected release acceptance.
