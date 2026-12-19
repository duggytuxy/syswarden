# v5 threat model and acceptance map

The [optional Wazuh agent](WAZUH_AGENT.md) introduces a separate local
package boundary before V5-T23. Require an authenticated artifact, explicit
review and native exclusion. Stop on uncertain state. Package authority
cannot authorize enrollment, network access or changes to log inputs.

[WP01](https://github.com/duggytuxy/syswarden/issues/223) defines the review
boundary for the [native support matrix](SCOPE_AND_AUTHORITY.md#native-support-matrix).
This is a proposed acceptance contract. Each row identifies a decision owner,
the inputs it may accept, the failure response and the evidence needed for
that boundary. No row records a passing result or grants new permissions.

- **Shipped** refers to the [v4.10.4 product source](../releases/v4.10.4/README.md#exact-identities).
  Retest the retained paths against each candidate.
- **Development** identifies code in this tree that changes the baseline.
  Some components have only a library, fixture or inactive command.
- **Design** identifies a v5 requirement. A schema, signed fixture or link
  to a test does not establish deployed behavior.

## Actors and assets

The host administrator owns local policy, credentials, recovery access and
the decision to enable an integration. Preserve independent console or
out-of-band access, fresh SSH access and unrelated protection throughout a
change. Keep private inputs, approval history, IP and site inventory, keys,
reports, logs and recovery copies inside their authorized scope.

Remote clients control request contents, including text later recorded by a
trusted producer. A compromised producer can lie about its own observations.
A compromised scheduler can misuse its permitted claim scope. A compromised
node can sign misleading data about itself. Authentication alone establishes
neither truth nor authority over another owner. Internal network location
provides no grant. Model a stolen session, a malicious authorized user,
compromised identity provider and compromised console separately from the
node and response executor.

A compromised service identity may read or modify everything entrusted to
that service. Revoke affected grants, isolate its outputs and reconcile with
independent records before re-enrollment. A malicious administrator, root or
kernel can change enforcement, omit events or roll back the whole local
history. Rebuild trust from independent media, keys and retained checkpoints.
Report unresolved gaps even when the visible hash chain verifies.

## Decision and evidence map

The first column is a stable test reference. The final column names the
producer and the observation needed for acceptance. Linked source and
component checks give reviewers a starting point. The evidence obligations
apply to the delivered behavior, including negative and recovery cases.

### Observation, integration and fleet boundaries

| ID | Input and decision owner | Authorization, failure and recovery | Evidence producer and acceptance check |
| --- | --- | --- | --- |
| V5-T01 | Shipped WAAP and BunkerWeb logs reach the core through files or rsyslog datagrams. Development adds original producer checks using journald and per-file grants. | The administrator authorizes producers. Check original credentials or the exact path and collector-visible producer UID on open and rotation. Reject forged, malformed, oversized, recursive and unattributed input before side effects. Report unavailable sources and resume verified ones. | WP02/WP03 and adapters. Exercise [producer trust](TRUSTED_LOG_PRODUCERS.md) and [native provenance](../../src/core/syswarden-core/network/uds_original_native_linux_test.go) with replacement, partial input, missing logs and healthy concurrent sources. |
| V5-T02 | Shipped core consumes kernel observations, detection rules and protected lists. The v5 policy engine owns verdicts and incident relations. | Bind the rule catalog, policy, source and time to the decision. No invented layer, causal link or identity. Advisory analysis cannot change policy. Keep historical outcomes separate from fresh scoped nftables observations. Report drift or missing evidence and recheck before claiming enforcement. | WP02/WP06/WP15/WP17. Compare [decision](POLICY_DECISION.md), [incident](INCIDENT_RELATION.md), [replay](INCIDENT_REPLAY.md) and [current control](ACTION_AND_CONTROL.md) vectors across CLI, TUI, alerts and dashboard. Verify native traffic independently of cached health. |
| V5-T03 | Design. Node connector sends observations to the fleet admission service. The console authorizes each read. | Require explicit enrollment, authenticated node and producer grants, current membership, epoch, schema, sequence and freshness. Reject foreign, replayed or revoked sources. Revalidate existing sessions, streams and requests on reconnect. Mark missing nodes unknown. | WP11/WP18. Use [admission stages](FLEET_ADMISSION_ADR.md) and [registry continuity](NODE_REGISTRY_CONTINUITY.md). Test compromised nodes, wrong scopes, late revocation, stale connections and continued standalone operation. |
| V5-T04 | Design. Browser and enterprise identity provider reach the console. A separate response executor owns mutations. The inactive [response and investigation components](RESPONSE_INVESTIGATION.md) have no host actuator. | Check session, origin, CSRF protection, current role, exact targets and independent approval. Recheck the [operation limits](SCOPE_AND_AUTHORITY.md#roles-and-approved-operations), immutable plan, TTL, preconditions and durable intent at execution. Stop new work on authority loss. Reconcile each uncertain target before rollback or fresh review. | WP08/WP09/WP10/WP18. Exercise the [fleet contract](FLEET_WORKLOAD.md) with stolen sessions, changed groups, excess scope, approval expiry, partial completion and control-plane outages. |
| V5-T05 | Shipped BunkerWeb scheduler exchanges status, lists, telemetry and temporary claims with the core. | Explicit integration opt-in, TLS, bearer and authorized scheduler scope govern the API. Keep protected sources, source ID, TTL, idempotence, expiry, durable ownership and applicable writer and fence checks. Withdraw only the eligible claim. Preserve all others through restart and migration. | Core integration and WP13. Run the [API, ledger and HA suites](BUNKERWEB_COMPATIBILITY.md#existing-executable-regression-anchors) and the distinct [partner delivery checks](BUNKERWEB_WITHDRAWAL.md#required-native-evidence-before-acceptance) below. |
| V5-T06 | Shipped TUI reads peer status and telemetry. Legacy peers synchronize lists. HA v2 peers replicate state. | Enforce configured source and bearer checks, TLS trust and legacy write fences. For v2 require separate mutual TLS, message secret, exact peer and epoch, healthy static writer and recent heartbeat. Fence unsafe writes. Compare both histories and require explicit recovery before resuming. No automatic promotion. | HA maintainers and WP13. Exercise [two-node recovery](../technical/HA_V2_OPERATOR_PREREQUISITES.md), partitions, delayed delivery, lost acknowledgements, role conflict, key rotation and restart. Verify standby refusal. |
| V5-T07 | Shipped collectors and log writers, development journal and proposed fleet readers share finite host resources. | Each component owner bounds admission, storage, queues, disk writes and retries. Record loss, cancellation and stale state. Preserve local protection. Refuse operations lacking mandatory durable evidence. Recover from verified checkpoints after pressure clears. | WP03/WP12/WP17/WP18. Measure the [validation workload](VALIDATION_PLAN.md) under disk pressure, slow clients, bursts, crash and restart. Verify [log retention](CORE_PROCESS_LOG_RETENTION.md), access and authorized progress. |
| V5-T08 | Native manager and CLI consume package hooks, ownership receipts, service state, runtime rules and persistent configuration. | Remove only demonstrably owned objects or entries. Preserve independent policy, dependencies, shared services and behavior. Retain ambiguity as incomplete recovery, list affected artifacts and require exact reviewed repair. Keep approved private backups inactive. | WP13/WP14. Verify [complete removal](../technical/VERIFIED_PRODUCT_REMOVAL.md) separately for uninstall, native remove, supported purge, deferred purge and reinstall. Include APT and dpkg, reload and reboot. Compare unrelated effective protection before and after. |
| V5-T09 | Design. Export service renders authorized data for a recipient. Evidence signer binds a separate capsule. | Reauthorize fields, scope and snapshot at generation and download. Isolate caches, expire links, redact secrets and neutralize spreadsheet formulas, macros and remote loads. Deny stale jobs and mark missing or transformed evidence. | WP10/WP18. Test [lineage](EVIDENCE_DESCRIPTOR.md), cross-user access, hostile exports, revoked downloads, wrong signer and offline tampering. |
| V5-T10 | Recovery administrator restores local state, journal custody, registry or console backups. | Check retained history, independent anchors and current revocations before resuming. Fence mismatched generations. Invalidate stale sessions, approvals and queued changes. Reconcile uncertain commits without replaying saved mutations. | WP03/WP08/WP11/WP18. Restore old and partial backups, exercise [journal recovery](JOURNAL_RECOVERY.md) and verify no renewed grants, duplicate actions or extended claim TTL. |
| V5-T11 | Build and signing authorities supply packages, helpers and manifests. The updater stages GitHub release assets. Native managers resolve dependencies from configured repositories. | Pin reviewed sources, build inputs, package identity and signer purpose. Verify native and updater signatures, artifact digest and installed payload. Stop on substitution or interrupted handoff. Recover through the matching authenticated transaction. | WP13/WP14. Verify [both identities](NATIVE_PACKAGE_IDENTITIES.md), interrupted [payload updates](NATIVE_PAYLOAD_UPDATE.md), SBOM, provenance, signed tag, protected acceptance and independent public asset checks. |
| V5-T12 | Design. Console combines node state, exposure, integration presence, geographic metadata and rate populations. | Check field, node and group scope before mapping, aggregation or export. Use approved site or local lookup data with provenance and precision. Keep unknowns, coverage, freshness and denominator eligibility visible. Rebuild projections on scope change. | WP02/WP18. Compare [rate vectors](RATE_SNAPSHOT.md) and [integration inventory](BUNKERWEB_INVENTORY.md) for private or hidden IPs, missing members, unequal groups, empty denominators and revoked fields. Check browser payloads and caches. |

### Privileged local consumers

| ID | Input and decision owner | Authorization, failure and recovery | Evidence producer and acceptance check |
| --- | --- | --- | --- |
| V5-T13 | Development CLI, package hooks and core consume imports, TOML modules, overrides, environment, approvals and migration records. | Administrator controls trusted paths. Validate merged policy and independently bind activation to the reviewed plan and live inputs. Editing or staging grants no activation. Stop on drift or pending recovery. Inspect and reapprove exact changes. | WP13/WP19. Test [configuration lifecycle](CONFIGURATION_LIFECYCLE.md#commands-available-now), unauthorized overrides, changed bytes, reboot, interruption and [actual policy consumption](../../src/core/syswarden-cli/cmd/config_activation_runtime_linux_test.go). |
| V5-T14 | Privileged services consume executables, libraries, helpers, launch arguments, inherited descriptors, units, drop-ins, cron jobs and security policy. | Native manager and administrator control service identity and dependencies. Require trusted parents, exact scheduled commands, controlled environment and least privilege. Preserve MAC enforcement. Refuse replacement or unsafe startup. Repair only verified owned entries and recheck actual processes. | WP13/WP19. Exercise [executables](../../src/core/syswarden-cli/pkg/system/secure_executable_test.go), [scheduling](../../src/core/syswarden-cli/pkg/cronstate/activation_held_writer_linux_test.go), [SELinux provenance](../../src/core/syswarden-cli/pkg/integration/selinux_policy_provenance_linux_test.go) and native systemd/OpenRC service state. |
| V5-T15 | Shipped CLI and TUI actions reach local policy and core runtime control. Operators can change block, whitelist and SSH exceptions. | Require authorized local execution, exact targets and ownership. Separate root-authenticated control stream from log datagrams. Reconcile persistent entries, native claims and actual nftables state. On doubt retain independent rules, block retries and inspect transaction history. | Core and WP12/WP13. Test [TUI dispatch](../../src/core/syswarden-tui/platform_actions_test.go), [runtime control](../../src/core/syswarden-core/network/runtime_control_linux_test.go), [claim history](../technical/NATIVE_RUNTIME_LIFECYCLE.md), [kernel effects](../../src/core/syswarden-core/firewall/manager_kernel_integration_linux_test.go) and firewalld reload. |
| V5-T16 | Host hardening, SSH policy, WireGuard and container networking affect access, routing, forwarding, interfaces and shared configuration. | Administrator selects each effect. General activation cannot approve dedicated SSH changes. Retain operator access, independent routes, firewall zones and unrelated defaults. Stop on uncertain ownership or reachability. Restore only an exact reviewed inverse and recheck fresh access. | WP13/WP19. Verify [hardening](../../src/core/syswarden-cli/pkg/security/hardening_linux_test.go), [SSH recovery](SSH_OPERATOR_RECOVERY.md), [WireGuard identity](../technical/WIREGUARD_FILESYSTEM_IDENTITY.md) and [container traffic](../technical/FIREWALL_CONTAINER_INTEROPERABILITY.md) before and after reboot. |
| V5-T17 | Development journal authority accepts launch inputs, peer requests, policy, segments, custody, anchors, receipts and pins. | Bind protected resources, kernel peer and signed operation grant. Separate recovery and policy administration from commit. On an uncertain reply inspect durable state. Never infer that a timeout canceled a write. Require independent approval for exact recovery. | WP03/WP19. Run [all dispatcher routes](LOCAL_AUTHORITY.md), [endpoint recovery](ENDPOINT_RECOVERY.md) and the two identity gates below. Installed provisioning, supervision and human authorization still need native evidence. |
| V5-T18 | Development. The inactive [baseline component](INTEGRITY_BASELINES.md) binds selected files to a scoped operator signature. The inactive [monitor](INTEGRITY_RECONCILIATION.md) reconciles bounded notifications against that record and requires independent evidence for package attribution. The [optional observation diagnostic](OPTIONAL_OBSERVATION.md) reports reduced coverage without loading eBPF. | Operator signs off on each baseline and replacement. Never learn trust from observed bytes. When location matters, [recheck the enrolled directory](INTEGRITY_LOCATION.md) before approval and on each poll. Reconcile incomplete notifications by scan. Preserve unknown attribution. On unsupported kernel, missing BTF or loss, report reduced coverage and retain native sources. Neither sensor can enforce. | WP04/WP05/WP07. Verify [baseline approval](https://github.com/duggytuxy/syswarden/issues/226), [drift reconciliation](https://github.com/duggytuxy/syswarden/issues/227) and [sensor fallback](https://github.com/duggytuxy/syswarden/issues/229) under substitution, overflow, restart and removal. |
| V5-T19 | Local CLI, alerts, TUI and audit readers consume product logs, health, KPI files, terminal input, evidence and snapshots. | Check file origin, schema, scope, freshness and completeness. Render untrusted fields inert. Reading never approves a mutation. Reject substitutes, expose stale evidence and rebuild from authorized sources. | WP02/WP12/WP17. Test [file provenance](../../src/core/syswarden-core/fileorigin/snapshot_linux_test.go), [KPI integrity](../../src/core/syswarden-core/telemetry/grc_kpi_test.go), [alerts](../../src/core/syswarden-cli/cmd/alerts_test.go) and terminal navigation with stale, partial and hostile data. |

Historical cleanup belongs to V5-T08. For [legacy Fail2ban retirement](../../src/core/syswarden-cli/pkg/firewall/legacy_fail2ban_removal_linux_test.go),
establish generated provenance, effective dependencies and shared rule ownership
before changing any entry. Verify other jails and bans after reload and reboot.
Preserve the service, database, logs and shared tables. A familiar name grants
no authority. Include obsolete launchers, [web TUI](../../src/core/syswarden-cli/pkg/system/web_tui_retirement_linux_test.go)
and [retained HA state](HA_STATE_RETENTION.md) in the same ownership review.

### Connectivity and data disclosure

The v5 requirement is explicit opt-in and verified support before optional
network use. A request can expose the egress address, lookup name, timing and
selected resource to providers, resolvers or configured proxies. Only the
administrator controls endpoints, proxy settings and trust roots. Reject
unapproved destinations and redirects. Never weaken authentication on outage.

| ID | Input or disclosure and owner | Authorization, failure and recovery | Evidence producer and acceptance check |
| --- | --- | --- | --- |
| V5-T20 | CLI and scheduled updater fetch selected Data-Shield or custom lists and checksums. Local firewall consumes list pairs, embedded GeoIP and ASN policy. | Require configured sources, mirror quorum or the selected pin or sidecar, bounded canonical input and protected publication. A same-origin checksum proves agreement only. Reject unsigned RADB and Spamhaus data as policy authority. Recover a verified compatible set or report missing protection. | Feed maintainers and WP19. Test [refresh and recovery](FEED_SOURCES.md#refresh-consistency-and-recovery), [ASN pins](../technical/OPERATOR_PINNED_ASN_POLICY.md), [country data](../../src/core/syswarden-cli/pkg/geoip/geoip_test.go), conflicting mirrors, mixed families, stale state and disabled selection. |
| V5-T21 | The shipped core can fetch Better Stack monitor networks. WireGuard setup uses ipify for endpoint discovery. | Explicit monitor selection and the separate VPN setup decision control these flows. Validate provider data before using it. Prevent an unverified allow-list replacement. On discovery failure stop generation, preserve existing keys and verify the configured endpoint independently. | Network maintainers. Exercise [monitor retention](../../src/core/syswarden-core/network/saas_family_retention_test.go) and [VPN setup](../../src/core/syswarden-cli/pkg/network/wireguard_linux_test.go) with malformed, unavailable and changed provider responses. Check live routing separately. |
| V5-T22 | Shipped detection worker can query an external OSINT service with a public observed IP and GitHub for stars and the latest release. | Treat cached enrichment and release hints as untrusted display data. On failure show uncertainty. Require separate disclosure approval or suppress the request for v5. A country lookup for display cannot approve policy or a map export. | Telemetry maintainers and WP19. Inspect [worker calls](../../src/core/syswarden-core/telemetry/worker.go) and [cache tests](../../src/core/syswarden-core/telemetry/osint_test.go). Measure actual traffic with detection on and optional destinations disabled. Independent opt-in remains unverified. |
| V5-T23 | An administrator configures host log forwarding through rsyslog or product log collection by an independently installed Wazuh agent. | Review recipient, full log scope, transport and agent policy before activation. Leave unrelated configuration intact on failure. Verify delivery independently after repair. Never infer collector identity from encryption alone. | Integration maintainers. Review [SIEM rendering](../../src/core/syswarden-cli/pkg/integration/siem_linux.go), [Wazuh inputs](../../src/core/syswarden-cli/pkg/integration/wazuh_test.go) and [owned retirement](../../src/core/syswarden-cli/pkg/integration/removal_optional_rsyslog_linux_test.go). Check actual destination, payload scope, outages and reload. |
| V5-T24 | The CLI can send Discord notifications. The core can disclose host, address and alert data to configured Discord, Teams or Slack webhooks. | Require explicit administrator selection and protect webhook URLs and keys. Review connectivity probes as disclosures. Bound delivery and distinguish a failed notification from a local action. Revoke exposed credentials. | Integration maintainers and WP16. Exercise [CLI](../../src/core/syswarden-cli/pkg/integration/webhook_contract_test.go) and [core](../../src/core/syswarden-core/webhook/discord_contract_test.go) failures. Verify [credential retirement](CONFIGURATION_LIFECYCLE.md#retiring-historical-reporting-settings) and the absence of former reporting traffic in installed artifacts and upgrades. |

**Current gaps.** Selecting No lists or LAN mode controls remote threat
feeds. It does not establish silence for V5-T22. The SIEM renderer selects
`*.*` and offers UDP, TCP or TLS with anonymous authentication. This can
forward more than product events and does not prove the collector identity.
WP16 removes one reporting destination. Validate the remaining optional
flows independently, including historical settings during upgrade.

**Disconnected operation.** Existing local policy, kernel enforcement,
local observation and inspection must remain usable without a console,
identity provider or Internet access. A live peer is needed for HA exchange,
a scheduler for plugin delivery and an independent controller for fresh
remote SSH proof. Remote repositories, dependency resolution, updates and
new trust information require connectivity or independently authenticated
prepositioned material. Test each loss separately. Compare enabled and
disabled traffic including DNS, retry, startup, refresh, upgrade and removal.
Record the actual data classes, destination and consent for every observed
exchange. Unmapped traffic blocks a no-egress claim.

## Time and authority of firewall observations

[Native structure](ENFORCEMENT_HEALTH.md) has its own clock and evidence
scope. A successful service check, order of log arrival or administrative
file cannot renew a sample. Check the existing lock, kernel generation,
namespace and boot around bounded reads. An incomplete read withholds both
layers and the local [forward observation](FORWARD_OBSERVATION.md).
Check parent substitution even if the original lock inode survives.
Verified absence and unreadability have different meanings. A replacement
ruleset can preserve a chain name while changing the order of its verdicts.

Authenticate selection, origin, receipt bytes and the acquisition window
before presenting remote state. Reassess on a new view or permission change.
A fast remote clock cannot extend the independent acquisition limit. A
structural match cannot authorize intervention or verify a packet outcome.

## Historical and live alert reads

Treat source strings as untrusted display input. The [interactive viewer](ALERT_NAVIGATION.md)
limits retained rows and discloses local overflow. Its local fields are
sensitive. A remote consumer must instead reauthorize every independently
pinned [fleet page](FLEET_ALERT_VIEW.md), reject conflicts and discard a
previous result on denial. A receipt timestamp does not authenticate origin.

Keep [historical conversion](ALERT_REVIEW.md) isolated from the active
journal. An empty staging directory, the original inventory and a separate
trusted checkpoint successor prevent a partial copy from silently becoming
current state. A compromised writer or substituted trust source is outside
this storage boundary. Evidence counts cannot resolve either condition.

## BunkerWeb acceptance chain

V5-T01, V5-T05 and V5-T06 remain independent of the dashboard, IdP, new journal
and individual human response approval. Preserve the [API v2 contract](BUNKERWEB_COMPATIBILITY.md#required-invariants)
for `/ha/status`, `/ha/sync` and `/ha/telemetry` across adapters, upgrades
and rollback. The scheduler token authorizes no console login. HA v2 uses
explicit scheduler scopes distinct from its replication peer. Preserve the
legacy [source selection](../../src/core/syswarden-core/network/ha_api.go)
and the complete native-sync fence prerequisites for a role-unaware plugin.
Never treat a source label alone as ownership. Check the [frozen request and TTL limits](../../src/core/syswarden-core/network/testdata/bunkerweb-plugin-contract-v1.11.json).
Record each TLS mode separately. A legacy insecure mode cannot attest server
identity or serve as an automatic fallback.

1. Run the pinned plugin 1.11 compatibility fixtures and the separate
   [1.13 cache regression](BUNKERWEB_WITHDRAWAL.md#executable-component-checks).
   Record wire compatibility, retry and ledger state separately from cache
   behavior. These fixtures cannot attest actual scheduler delivery.
2. On the exact signed candidate and pinned partner version, verify real logs,
   TLS, permitted and denied requests, kernel effects, expiry, overlapping
   claims and withdrawal. Compare API publication with scheduler delivery,
   every serving worker and fresh HTTP results. A local deletion cannot
   establish a global allow.
3. Repeat with console and IdP down, journal unavailable, standby and fence
   changes, restarts, migration, rollback and removal. Check retained partner
   configuration, unrelated claims, permissions and absence of unintended
   reloads. Exercise the [contextual tab](BUNKERWEB_COMPATIBILITY.md#dedicated-dashboard-tab)
   separately for offline, disabled, log-only and unauthorized nodes.

## Identity and key separation

The issuer or administrator for each purpose controls generation, private
storage, independent trust distribution and revocation. Do not select trust
from the object being checked. Require authenticated current status at use,
bounded reviewed rotation overlap and explicit retirement of old grants.
Reject wrong purpose, expired authority and unknown revocation state for
new work. Where a credential lacks built-in expiry, require an operator
rotation and revocation procedure before accepting that integration.

| Purpose | Custodian and recovery boundary |
| --- | --- |
| Release, update and package verification | Protected release workflows hold signing authority. Installer trusts independently provisioned native policy and embedded updater keys. Require reviewed key transition, [native signature checks](../../scripts/ci/native_package_signature_gate.py) and [manifest verification](../../src/core/syswarden-cli/pkg/system/upgrade_manifest_test.go). Suspend affected distribution on compromise and re-establish trust independently. |
| Host and integrations | Administrator controls SSH and VPN material, webhook secrets, HA bearer, peer certificates and message keys. Replace exposed credentials at both ends, verify new pins, reject the previous credential and reconcile ledger ownership. Keep [SSH controller signatures](SSH_CONTROLLER_RECEIPTS.md) separate from login keys. |
| Journal and local custody | Development [checkpoint](JOURNAL_CHECKPOINT.md) and [policy](CUSTODY_ADMISSION.md) contracts use distinct domain-separated Ed25519 messages. Provision independent signer keys, exact sequence ranges, policy roots and revisions. Revoke affected grants and recover from independently retained heads. Production custody and provisioning remain open. |
| Fleet, session and response | Separate fleet certificate issuer, server trust, producer signer, IdP and session secrets from playbook signer and exact action approver. Apply [credential recovery](FLEET_ADMISSION_ADR.md#renewal-revocation-and-recovery) and [session controls](FLEET_WORKLOAD.md). Replacing a compromised issuer requires independent root review and affected credential reissuance. |
| Evidence capsules | Proposed WP10 hierarchy. The evidence custodian holds a separate offline trust root. Generate scoped signing keys inside protected signer storage. Distribute signed key, purpose, validity and revocation records independently. Freeze the canonical capsule and algorithms with positive and negative vectors before activation. |

For new WP10 evidence and response plans, propose separate Ed25519 keys
per purpose, with a versioned, purpose-specific prefix and a length-delimited
canonical payload. Use the exact approved schema, ordered fields, fixed integer
encodings and explicit presence markers. Reject unknown fields, duplicate keys,
noncanonical bytes, wrong purpose and trailing content before interpreting a
signature as authority. Bind the signer identifier, purpose, trust generation,
validity interval and payload digest. Require reviewed cross-implementation
vectors before use. Preserve existing native, transport, updater, journal
and partner formats. This proposal cannot reauthorize an existing key.

For [offline verification](https://github.com/duggytuxy/syswarden/issues/232),
supply the verifier, independent trust snapshot, trusted assessment time,
canonical manifest, signature and permitted evidence locally. Verify signer
scope and status, object digests and lineage, policy and catalog, timeline,
approvals, before and after state, expiry and rollback. Report authenticity,
completeness, redactions and the trust snapshot date separately. Offline
verification cannot discover later revocation. Missing or stale required
trust leaves verification incomplete. On compromise preserve original bytes,
revoke the signer, bound the affected interval and reassess against independent
evidence. Never silently re-sign history.

## Failure behavior

Loss of console, identity provider or management connectivity must leave
autonomous protection intact. A missing report is inconclusive. A stale
authenticated report cannot prove current state. Preserve existing integration
and HA failure semantics until a compatible migration has been accepted.
Exercise FA-01 through FA-07 in the [fleet admission ADR](FLEET_ADMISSION_ADR.md).
Never let a node read credential authorize scheduler writes, or an integration
bearer authorize enrollment or response.

## WP19 identity and coverage matrix

Test each applicable row with all three profiles below on every
[native target and package identity](SCOPE_AND_AUTHORITY.md#native-support-matrix). These profiles have no sudo, capabilities, trusted
inherited descriptors, operator credentials or product grants. No profile
shares the identity of a trusted service or authorized producer.

| Profile | Distinct Linux identity | Required observation |
| --- | --- | --- |
| Ordinary user | Interactive account without privileged groups. | Can modify its own positive-control file. Cannot alter protected inputs or turn its observations into trusted decisions. |
| Unrelated service | Separate noninteractive service account with its normal writable storage and documented confinement. | Can perform its ordinary service work. Cannot impersonate a producer, interfere with product processes or read protected state. |
| Unintended group member | Distinct account with only the tested additional group access. | Exercise real file or socket reachability separately from authorization. Connection or traversal alone grants no protected operation or secret. |

For [WP19](UNPRIVILEGED_ASSURANCE.md#remaining-mandatory-coverage) use the
actual installed consumer and a known-good authorized operation. Record UID,
GID, groups, capability sets, inherited handles, init and MAC state. Test
writable parents, links, truncation, replacement races, environment changes,
stale and forged inputs, IPC and process interference, exhaustion and inert
rendering. Require refusal for the intended reason. Compare bytes, identity,
metadata, receipts, effective policy, live access and unrelated behavior before
and after. Prove an authorized operation and recovery still succeed. Repeat
after installation, migration, reload and reboot and for each removal path.
A colocated digest, missing object or broken test account proves nothing.

The [separate-UID verifier](../../scripts/ci/unprivileged_controls.py) and
[executable verifier](../../scripts/ci/authority_executable_controls.py)
cover specific component campaigns. They cannot establish installed coverage
or independent penetration testing. Keep native results pending until measured.

## Review and closure

Bind each row to the implementation revision, exact signed artifacts, scope,
environment, test producer and case inventory, expected and observed results,
authorized postcondition, limitations and reviewer. Use the [evidence levels](VALIDATION_PLAN.md#evidence-levels).
Record deliberate exclusions and their impact. Any missing, failed, skipped,
unsupported, duplicate or truncated mandatory result blocks acceptance.
Keep raw evidence private and use synthetic public fixtures. Only protected
[release IVV](../maintainers/RELEASE_VALIDATION_POLICY.md) can accept a
candidate within its reviewed scope.
