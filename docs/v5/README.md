# SYSwarden v5.00.0 development

The [`main` branch](https://github.com/duggytuxy/syswarden/tree/main) tracks
work in progress. Native testing and final IVV acceptance remain incomplete.
For stable deployments, use [v4.10.4](https://github.com/duggytuxy/syswarden/releases/tag/v4.10.4)
and the [installation guide](https://syswarden.io/docs/getting-started/).

These notes cover design decisions, [Go code and tests](../../src/core/syswarden-core/contracts/v5/)
and remaining validation work. Read the v5 guide in [English](https://syswarden.io/docs/v5/)
or [French](https://syswarden.io/fr/docs/v5/) to build the code locally.

Work began on October 12, 2026 with [WP01 scope and threat model](https://github.com/duggytuxy/syswarden/issues/223)
and preparation for [WP02 shared schemas](https://github.com/duggytuxy/syswarden/issues/224),
including [BunkerWeb compatibility](BUNKERWEB_COMPATIBILITY.md).
This guide does not authorize new server tests, spending or publication.

## Review guides

Use the [Barracuda export review](BARRACUDA_OBSERVATION.md) to distinguish
request denials, reported locks and duplicate deliveries without changing L3.

Review the [offline fleet panel and proposed AlmaLinux installation](FLEET_CONSOLE.md).
The [alert page](FLEET_CONSOLE.md#read-a-historical-alert-page) requires
its own viewer grant. Review [stale receipts](FLEET_RECEIPT_TIMELINE.md#move-between-stale-receipts)
separately from source coverage. The console service and signed RPM remain planned.

For each proposed build, [compare the three executables](SOURCE_REVIEW.md#compare-source-with-the-three-executables)
with the exact revision. Record the compiler and any missing native checks.
For a recovery exercise, preserve the [journal pair](RESPONSE_INCIDENT.md#keep-the-journal-stable-during-an-incident-read)
and verify the [staged package](PACKAGE_ARCHIVE_RESTORE.md) before considering
installation. A source comparison or recovery preview cannot accept a release.

For a local review, [verify parent directories](INTEGRITY_LOCATION.md),
[follow receipt times across groups](FLEET_RECEIPT_TIMELINE.md) and
[compare a received capsule](EVIDENCE_CAPSULE.md#verify-a-received-file-against-local-history)
with the verifier's own journal. After restoring a package mirror,
[check every retained archive](PACKAGE_ARCHIVE_RESTORE.md) before selecting
an upgrade. The [precision check](PERFORMANCE_BUDGETS.md#check-measurement-precision)
identifies observations that need another measurement.

For interrupted work, compare [Debian recovery records](DEBIAN_SIGNED_REVIEW.md#compare-a-separately-approved-baseline),
[response observations](RESPONSE_INCIDENT.md#check-the-signed-observation-after-an-interruption)
and [publisher handoffs](FEED_ACQUISITION.md) against independent records.
A successful comparison alone cannot authorize a retry or a policy change.

The [minimal native installation contract](MINIMAL_NATIVE_INSTALL.md) tracks
issue #422, mandatory platform dependencies and preservation during updates.
The [configuration lifecycle guide](CONFIGURATION_LIFECYCLE.md) distinguishes
current TOML editing and validation from activation, removal and owned recovery.
The [managed feed source contract](FEED_SOURCES.md) covers Standard Data-Shield,
pinned Custom feeds, No lists and replacement of a historical Critical selection.

The [source and recovery review](SOURCE_REVIEW.md) connects an exact
committed inventory to the checks to repeat after a change.

## Release assurance decision, November 4, 2026

The owner has adopted **IVV (Integration, Verification and Validation)** for
v5.00.0 and every future release, including generation changes. Financial
constraints make a separate full qualification campaign unsustainable. The
[release validation policy](../maintainers/RELEASE_VALIDATION_POLICY.md) replaces
the earlier IVVQ requirement prospectively. This is a change in the required
assurance claim, not a completed validation or a v5 release announcement.

Retain security, regression, native lifecycle, migration and recovery checks
selected by documented change impact and supported claims. A missing required
check remains incomplete. Record exclusions and untested profiles explicitly.
Do not relabel historical evidence or promise coverage beyond the tested scope.

## Release change traceability

The [development changelog](changelog.md) records the work in progress. At
the v5.00.0 source version transition, integrate its verified changes into
the repository changelog and keep the published release history intact.

The v5.00.0 entry in `changelog.md` must reference every GitHub issue that
contributed to the release, including closed issues. Reconcile the milestone
inventory with issue references in merged pull requests and commits, so that
issues outside the current milestone are not silently omitted. Link each issue
to the verified change it supports, distinguish delivered behavior from deferred
work, and do not treat issue closure as release acceptance. Keep confidential
operational feedback, reporter identities and private evidence out of this
public record. Final publication remains subject to the v5.00.0 IVV contract.

## Review order

1. [Scope, authority and sequencing](SCOPE_AND_AUTHORITY.md).
2. [Threat model and acceptance map](THREAT_MODEL.md).
3. [BunkerWeb compatibility and dashboard integration](BUNKERWEB_COMPATIBILITY.md),
   with the [bounded integration presence contract](BUNKERWEB_PRESENCE.md) and
   [authorized inventory assembly](BUNKERWEB_INVENTORY.md).
4. [Validation profile and resource limits](VALIDATION_PLAN.md).
5. [Shared event envelope and conservative v4 projection](EVENT_ENVELOPE.md).
6. [Node identity and read snapshot](NODE_SNAPSHOT.md), with
   [bound current and historical node state](NODE_VIEW.md),
   [complete authorized state inventory](NODE_STATE_INVENTORY.md), independent
   [fleet exposure classification](NODE_EXPOSURE.md) and
   [authorized External/Internal inventory](NODE_EXPOSURE_INVENTORY.md), then
   [shared exposure and BunkerWeb fleet context](FLEET_CONTEXT.md) and
   [complete fleet state with independent node observations](FLEET_STATE.md), with
   [percentage populations bound to that selection](FLEET_NODE_RATES.md) and
   [checked fleet KPI projection](FLEET_RATE_PROJECTION.md).
7. [Policy decision records and exact input binding](POLICY_DECISION.md).
8. [Action history and scoped control reports](ACTION_AND_CONTROL.md).
9. [Evidence objects and explicit transformation lineage](EVIDENCE_DESCRIPTOR.md).
10. [Incident relationships without invented causality](INCIDENT_RELATION.md)
    and [bounded replay over an authenticated journal](INCIDENT_REPLAY.md).
11. [Shared percentage catalog and bound rate reports](RATE_SNAPSHOT.md).
12. [Bounded event journal frames and recovery inspection](EVENT_JOURNAL.md).
13. [Authenticated journal segment checkpoints](JOURNAL_CHECKPOINT.md).
14. [Bounded Linux journal segment storage](JOURNAL_STORAGE.md), with
    [verified exports, append accounting and rotation](JOURNAL_EXPORT.md).
15. [Frozen journal checkpoints and durable publication](JOURNAL_PUBLICATION.md).
16. [Protected local journal continuity](JOURNAL_CONTINUITY.md).
17. [Reviewed recovery of a complete journal anchor](JOURNAL_RECOVERY.md).
18. [Coordinating independent journal restart custody](JOURNAL_CUSTODY.md).
19. [Bounded local restart-custody storage](LOCAL_CUSTODY_STORAGE.md).
20. [Signed policy and local custody admission](CUSTODY_ADMISSION.md).
21. [Protected policy storage and custody leases](CUSTODY_POLICY_STORAGE.md).
22. [Reviewed custody policy administration](REVIEWED_POLICY_ADMINISTRATION.md).
23. [Fixed-resource local authority composition](LOCAL_AUTHORITY.md).
24. [Bounded local authority transport](LOCAL_AUTHORITY_TRANSPORT.md).
25. [Unprivileged local attack assurance](UNPRIVILEGED_ASSURANCE.md).
26. [Bounded local authority listener and supervisor](LOCAL_AUTHORITY_SERVER.md).
27. [Authenticated local authority client](LOCAL_AUTHORITY_CLIENT.md).
28. [Reviewed stale endpoint recovery](ENDPOINT_RECOVERY.md).
29. [Startup from protected authority directories](PROVISIONED_AUTHORITY.md).
30. [Protected local authority launch configuration](AUTHORITY_LAUNCH.md).
31. [Explicit local authority process and draining exit](AUTHORITY_PROCESS.md).
32. [Fleet enrollment and observation admission ADR](FLEET_ADMISSION_ADR.md),
    the proposed WP11/WP18 protocol, credential lifecycle and bounded profile
    to review before implementing the optional node connector.
    Executable slices define [node admission grants and credential bindings](NODE_ADMISSION_GRANTS.md)
    and a [bounded registry snapshot](NODE_ADMISSION_REGISTRY.md). The
    [continuity contract](NODE_REGISTRY_CONTINUITY.md) binds independent approval
    and retained history. The [protected snapshot reader](NODE_REGISTRY_STORAGE.md)
    adds bounded persistence inputs and a read-only Linux lease. Durable writers,
    protected membership administration and runtime enrollment remain open.
33. [Dedicated SSH hardening preparation and lifecycle gates](SSH_DROPIN.md).
    The inactive common policy component precedes protected inventory,
    historical migration, owned publication and independent removal validation.
    [Environment compatibility](SSH_ENVIRONMENT_COMPATIBILITY.md) defines the
    required bastion, Ansible and external-policy ownership boundaries.
    The [protected SSH inventory reader](SSH_INVENTORY.md) adds bounded Linux
    filesystem observations and rechecks before preparation, including a
    restricted crypto-policies alias adapter. The [protected migration planner](SSH_MIGRATION_PLAN.md)
    adds explicit role/ownership and bounded administrator-attributed legacy
    edits, exposed through the read-only `ssh-policy plan` command. The `verify`
    subcommand checks the complete candidate with the installed daemon, using
    sealed inputs and all declared contexts while preserving unrelated settings.
    [Transaction preparation](SSH_TRANSACTION_PREPARATION.md) adds exact
    attributes, anonymous staging and private durable records.
    [State provisioning](SSH_STATE_PROVISIONING.md) independently attributes
    the private directory and resumes verified interrupted creation.
    [Private recovery](SSH_STATE_RECOVERY.md) retains explicitly reviewed
    pre-receipt stages without adopting them and isolates state from Includes.
    The internal [shared transaction](SSH_TRANSACTION.md) composes publication,
    target labeling and explicit rollback. Preparation-only interruptions can
    be explicitly aborted after verification of the unchanged original policy;
    their terminal evidence prevents reuse. Verified internal retirement can
    retain an aborted journal and its ownership receipt separately, allowing a
    new explicitly approved transaction without deleting evidence. The same
    lifecycle now covers fully restored journals, verifies their complete
    forward/inverse history and keeps inactive candidates isolated and
    attributable before a separately approved retry. Independent
    [port observation](SSH_PORT_OBSERVATION.md) parses the standard configuration
    without requiring hardening intent or claiming active listeners.
    [Explicit SSH selection](SSH_SELECTION.md) binds the separate TOML choice
    into the migration plan without inheriting historical OS/CIS consent.
    [Owned publication verification](SSH_OWNED_VERIFICATION.md) reopens the
    independent receipt and complete history, verifies the unchanged live
    policy with the installed parser, and reports no activation or access claim.
    Internal [service-manager observation](SSH_SERVICE_OBSERVATION.md) resolves
    systemd aliases and stable service/socket topology through bounded read-only
    queries. [Process observation](SSH_PROCESS_OBSERVATION.md) binds a live pidfd,
    protected executable, credentials, namespaces and manager cgroup.
    [Listener observation](SSH_LISTENER_OBSERVATION.md) inspects TCP sockets
    held by that process, without claiming policy correspondence or access.
    [Endpoint correspondence](SSH_ENDPOINT_CORRESPONDENCE.md) compares those
    sockets with the protected standard graph's parsed endpoints, without
    claiming configuration consumption or authenticated access.
    [Owned endpoint observation](SSH_OWNED_ENDPOINTS.md) joins publication and
    listener verification under one retained ownership guard and journal lock.
    [Startup selection](SSH_STARTUP_SELECTION.md), including protected explicitly
    empty distribution option variables, additionally binds
    exact manager arguments to the observed invocation, refusing unqualified
    overrides and dynamic selection without claiming loaded-policy proof.
    The [durable activation boundary](SSH_ACTIVATION_BOUNDARY.md) records
    uncertainty before a runtime request and prevents file-only recovery
    from treating an attempted activation as an untouched daemon. Its private
    systemd target now retains the protected helpers and live pidfd through a
    single bounded SIGHUP request and verifies stable replacement of every
    expected listener generation together with retirement of the prior address
    space on the surviving process. It does not enable forward activation from an
    installer or CLI caller, or claim that the daemon consumed the policy or accepted a fresh login.
    The read-only [activation assessment](SSH_ACTIVATION_ASSESSMENT.md) reopens
    interrupted history and verifies current configuration and endpoints while
    retaining the recovery requirement and refusing replay or evidence deletion.
    The [disposable runtime and access oracle](SSH_RUNTIME_ACCESS_ORACLE.md)
    exercises fresh direct and ProxyJump authentication, policy reload and
    existing-session negative controls with isolated loopback daemons.
    The private [fresh SSH transport](SSH_FRESH_ACCESS_PROBE.md) binds new
    pinned-key direct/ProxyJump authentication to explicit inputs, while keeping
    recovery required and independent controller integration open.
    [Protected access requests](SSH_PROTECTED_ACCESS_REQUEST.md) now derive the
    complete public-key-pinned context set from guarded activation history and
    execute independently approved batches with controller-held private keys.
    [Signed controller observations](SSH_CONTROLLER_RECEIPTS.md) bind independently
    approved challenges to complete route results and current protected appraisal.
    [One-time evidence recording](SSH_ACCESS_EVIDENCE.md) retains exact private
    observations and blocks reuse while preserving the recovery requirement.
    Its [read-only observer](SSH_RECORDED_ACCESS_OBSERVATION.md) separates
    historical signatures, current correspondence and expiry without repairing
    uncertain writes or reopening the occupied slot.
    A separately approved [runtime recovery coordinator](SSH_RUNTIME_RECOVERY.md)
    restores original inodes and requests one restoring reload while retaining
    runtime/access uncertainty. Interrupted inverse transitions can resume;
    a restoring-reload intent prohibits replay. The root-only
    [operator restoration command](SSH_OPERATOR_RECOVERY.md) exposes inspection
    and separately approved application without global configuration loading or
    firewall recovery, and keeps application behind the removal barrier.
    The [restoration assessment](SSH_RESTORATION_ASSESSMENT.md) checks complete
    inverse history, the restored graph and current endpoints after reload
    intent without repairing records, repeating a request or accepting recovery.
    The [isolated systemd binder oracle](SSH_SYSTEMD_ORACLE.md) exercises real
    production reload dispatch and listener replacement, including no-op and
    restored-file negative controls with fresh pinned authentication.
    Causal policy-consumption proof and operational recovery completion remain open.
    Production activation, lifecycle integration, the minimal package profile
    in [#422](https://github.com/duggytuxy/syswarden/issues/422) and native
    migration validation remain open.

For the first WP04 component, review [operator-approved file integrity
baselines](INTEGRITY_BASELINES.md) after the journal contracts. The component
has no installed collector or automatic enrollment path. The inactive
[WP05 monitor](INTEGRITY_RECONCILIATION.md) compares that selection after
notification loss and records drift without changing trust.
The [WP07 evaluation](OPTIONAL_OBSERVATION.md) records why optional eBPF
observation remains deferred and how to interpret diagnostic results.
The [WP08 to WP12 investigation path](RESPONSE_INVESTIGATION.md) connects
signed previews, historical receipts, offline evidence, scoped peer reads
and a read-only terminal model.

Use the [native structure diagnostic](ENFORCEMENT_HEALTH.md) to distinguish
live nftables observations from service status, event history and the last
backend operation. Compare [forwarding](FORWARD_OBSERVATION.md) separately
and use the [isolated checks](FILTER_RECOVERY.md) to test loss and replay.

For the [alert review workflow](ALERT_REVIEW.md), start with
[local navigation](ALERT_NAVIGATION.md) and the [fleet projection](FLEET_ALERT_VIEW.md).
The [signature inventory](SIGNATURE_INVENTORY.md) identifies checks that
still need evidence. The offline index cannot accept a release.

The [v5 roadmap](https://github.com/duggytuxy/syswarden/issues/222) remains the
work-package index. The accepted presentation work spans the
[TUI](https://github.com/duggytuxy/syswarden/issues/234),
[real-time alerts](https://github.com/duggytuxy/syswarden/issues/255) and
[optional internal dashboard](https://github.com/duggytuxy/syswarden/issues/315).
These consumers share authoritative semantics; none may invent an independent
security verdict or silently hide missing evidence.

## Ticket and PR completion rules

Every implementation PR must reference the affected work packages, describe the
delivered slice and identify completed, retained and outstanding validation.
Use `Refs #...` for partial delivery. Use a closing link only when the PR and
recorded evidence satisfy every remaining acceptance criterion of that issue.
Do not close a work package merely because an intermediate PR merged.

Record the merged commit and remaining work in the relevant issue. Keep
runtime implementation, local tests, native IVV and release IVV
acceptance distinct. Preserve the published v4 tags, evidence and change
records. Version transitions follow the existing reviewed release process.

The [WP01 acceptance map](VALIDATION_PLAN.md#wp01-acceptance-map) links
the [native matrix and grants](SCOPE_AND_AUTHORITY.md), [threat model](THREAT_MODEL.md),
[standalone budgets](PERFORMANCE_BUDGETS.md) and [fleet workload](FLEET_WORKLOAD.md).
Keep #223 open for review of the proposed contract. Track measured results
separately from decisions on scope.

Issue #224 remains open. The first executable event envelope and frozen v4 projection were
reviewed in PR #317; node identity and read snapshots were reviewed in PR #318.
Historical policy decisions and exact input binding were reviewed in PR #319.
Historical action outcomes and scoped control reports were reviewed in PR #320.
Evidence objects and transformation lineage were reviewed in PR #321.
Typed incident relationships and their declared support were reviewed in PR #322.
The shared percentage catalog and rate reports were reviewed in PR #323, with
explicit population partitions, uncertainty, sampling and deterministic rounding.
Bounded event journal frames and recovery inspection were reviewed in PR #324.
Authenticated segment checkpoints against independent scoped keys and continuity
anchors were reviewed in PR #325. Bounded Linux segment storage,
cooperating-process locking, synchronized append and authenticated read-only
reopen were reviewed in PR #326. Frozen checkpoint publication and historical
reopen were reviewed in PR #327. Bounded local continuity and exact expected
restart state were reviewed in PR #328. PR #329 adds read-only
inspection and exact-plan authorized resynchronization of one complete extra
anchor, after authenticating its actual publication. The custody follow-up
coordinates a trusted independent backend through prepared intents, verified
local commits, final state readback and separately authorized recovery, reviewed
in PR #330. The local backend follow-up adds explicit enrollment, a bounded
protected ledger, durable transitions and independently authorized audit bindings,
reviewed in PR #331. The admission follow-up verifies signed enrollment/access
policy against an independent current pin and binds high-level operations to
kernel-observed local peer identities, reviewed in PR #332. The policy-storage
follow-up adds bounded protected current-policy history, serialized updates and
per-operation admission/lifetime checks around the existing coordinator, reviewed
in PR #333. The administrative follow-up binds exact private plans to independent
inspection/apply authorization and stores the decision audit reference in the
same frame as the policy update, reviewed in PR #334. The composition follow-up
binds those existing operations to fixed startup resources and a bounded canonical
request dispatcher, with one active operation and draining shutdown, reviewed in
PR #335. The transport follow-up adds bounded framing and I/O deadlines on accepted
Unix peers, ancillary-input rejection, connection capacity and controlled shutdown.
It was reviewed in PR #336. The ordinary-user component gate was reviewed in
PR #338. The listener follow-up adds an explicitly provisioned pathname endpoint,
fixed paced workers, exact cleanup and further separate-UID checks, reviewed in
PR #339. The client follow-up pins the provisioned endpoint, verifies the kernel
service identity before sending and validates bounded request-bound replies, with
no automatic retry after an uncertain outcome, reviewed in PR #340. The process
follow-up exercises the actual service under a non-root identity with separate
authorized and ungranted clients, protected-file refusals and fresh-process
resume after a durable commit, reviewed in PR #341. The peer-quota follow-up adds explicit simultaneous
connection ceilings per kernel UID before framing, preserves charged slots through
shutdown drain and verifies service to another UID during incomplete input,
reviewed in PR #342. The endpoint-lifecycle follow-up persists a bounded private
ownership receipt before listening, preserves interrupted or changed evidence and
removes only the exact live creator's socket and receipt during clean shutdown.
This ownership evidence was reviewed in PR #343. A real process-kill test verifies
preservation and refusal on the next startup. The recovery follow-up adds
independently pinned, separately approved retirement of a complete stale endpoint
pair and verifies non-root restart/resume without changing journal resources,
reviewed in PR #344. The pin-custody follow-up creates independently protected
lifecycle evidence before listening, reads it in a fresh recovery process and
retires it only after synchronized endpoint cleanup. It preserves uncertain
state and rejects changes without creating a new recovery command. Its shutdown
follow-up separates stopped admission from completed work: both lifecycle leases
and all endpoint evidence remain held until workers and accepted operations drain,
preventing premature offline recovery without cancelling approved writes.
Admission-frequency limits now add explicit fixed windows per kernel UID before
framing, with bounded historical storage and no quota refund on disconnect.
A real separate-UID test verifies refusal after reconnection while another
authorized account still resumes.
Protected-layout startup now connects the actual server to five fixed private
directories, retains their root lease through drain and rejects replaced children.
The existing non-root service-process tests use this entry point through commit,
restart and reviewed endpoint recovery.
A bounded root-owned launch record now carries the independently pinned trust,
enrollment, service identity and explicit limits into the actual server. The
non-root process fixture uses its read-only descriptor; the mandatory gate includes
132 cases with protected-file and identity refusals.
An opt-in executable now consumes explicitly inherited startup descriptors and a
pinned launch digest. Its shared process runner provides nonblocking readiness and
context-driven draining exit, exercised by the existing non-root service fixture.
It is not installed or activated by packages and supplies no administrative approval.
Ambiguous or partial endpoint state and deployed recovery providers remain open.
These components and tests supply no identity
provider or installed OS-isolated service.
These components remain disconnected from production. Authenticated authority
provisioning, OS isolation, incomplete backend/intent recovery, key lifecycle and
retention remain future work.
The remaining schemas and shared consumer integration still follow the agreed
authority contract. No record alone grants response authority.

Detailed operator guidance belongs in the [canonical documentation](https://syswarden.io/docs/) when the
corresponding feature exists. Keep the product README focused on the stable
release and canonical guidance. Public diagrams and fixtures must be synthetic.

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

The [protected launch-input acquisition](AUTHORITY_LAUNCH_INPUTS.md) now opens two
fixed files below an independently trusted private directory, verifies the launch
record and returns a sealed, native-layout-checked image. The actual executable
fixture uses those held handles after source-path replacement. Initial trust,
loader policy and installed supervision remain separate requirements.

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

[Complete protected launch acquisition](AUTHORITY_LAUNCH_BUNDLE.md) now composes
immutable configuration/image snapshots and runtime directories as one owned result.
A late failure releases all intermediate resources; caller parents are retained.
The actual root and non-root launch paths use this bundle after parent closure and
source replacement. The mandatory executable campaign has 296 cases; the independent
132 cross-UID controls remain required. Deployment approval, native isolation and
installed lifecycle acceptance remain open.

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

[Bounded LXC service compatibility](LXC_SERVICE_COMPATIBILITY.md) addresses the
shared runtime profile seen by cron and service retirement. Exact contents,
metadata, repeated LXC context and current manager metadata remain mandatory.
This development correction preserves package attribution and shared files;
native container and lifecycle acceptance remain open in issue #384.

[Authorized node rate populations](NODE_RATE_POPULATION.md) now provide an inactive
deterministic resolver for the three node percentage formulas. Exact membership
deduplication preserves missing/stale nodes, rejects scope or epoch mismatches and
retains conflicting assessments as unknown with their evidence. The immutable
private manifest binds the same scope, membership, policy and measurement instant.
Producer authentication, policy evaluation, consumer integration and native IVV
remain open; the 500-node fixture is simulation only. BunkerWeb stays independent.

The [bounded core process log sink](CORE_PROCESS_LOG_RETENTION.md) adds independent
rolling file retention while keeping the system journal available and preserving
unproven legacy data. It does not restart services or alter BunkerWeb contracts.
Native lifecycle acceptance remains tracked in issue #391.

## Explicit log producer trust

[Service-owned log inputs](TRUSTED_LOG_PRODUCERS.md) describes exact path/UID
approval, secure collection after rotation and the remaining native acceptance.

The [complete authorized node-state inventory](NODE_STATE_INVENTORY.md) now
retains missing and stale members without inventing current reachability or
protection. Its bound manifest, source quality, resource limits and synthetic
500-node outage cases are component evidence; consumer integration, enrollment
and native v5.00.0 IVV acceptance remain open.

[Population-bound node rate reports](NODE_RATE_REPORTS.md) now connect resolved
node populations to the existing codec and percentage projection. Exact basis,
manifest, partition and current report checks prevent cross-population reuse.
Authenticated producers, consumer wiring and native IVV remain open.

The SSH sequence also includes [signed controller observations and protected
read-only appraisal](SSH_CONTROLLER_RECEIPTS.md). Expiring independent challenge
approval and pinned controller signatures precede exact target-state rechecks;
durable receipt acceptance, causal runtime proof and migration readiness remain
open.

The explicit [prepared Alpine standalone-removal scenario](ALPINE_STANDALONE_REMOVAL.md)
separately exercises `syswarden uninstall` without native package registration.
It requires preserved independent protection, exact private recovery inventory
and a real OpenRC restart. It does not replace native remove/purge or fresh
installation qualification.

The [evidence continuity guide](EVIDENCE_CONTINUITY.md) links the development
checks for filtered alerts, signed history, response and operator handoffs.
