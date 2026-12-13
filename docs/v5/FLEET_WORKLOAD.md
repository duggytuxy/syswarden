# Fleet workload and dashboard threat model

WP01 review candidate for #223, #233 and #315. Retain the owner-approved
optional, self-hosted internal dashboard. Test 500 independent logical agents
on existing hardware with an eight-hour soak and no additional spending.
The numeric profile below is **proposed for approval**. Pin the reviewed revision
before implementation. Record changes and rerun affected checks. This plan
establishes neither measured capacity nor IVV acceptance.

## Boundaries to test

Use the [scope and authority contract](SCOPE_AND_AUTHORITY.md) for the four
roles, operation catalog and rollout limits. Test these paths against
[the threat model](THREAT_MODEL.md) with authorized controls and denied cases.

| Boundary | Required behavior and failure test |
| --- | --- |
| Node to collector (V5-T02/T03) | Use the [admission ADR](FLEET_ADMISSION_ADR.md) and FA-01 through FA-07. Require explicit endpoint trust, single-use invitation, local proof of key possession, independent identity and scope approval, outbound mTLS and separate producer signatures. Recheck exact cluster, node, epoch, grants, challenge and sequence at durable commit. Race a live revocation against commit. An identical authorized retry receives only its original receipt and expiry. |
| Compromised node or console (V5-T03/T04/T06) | A node may lie about itself or stop reporting. Reject peer substitution and never infer protection from transport. Run the console unprivileged on an explicit management binding. Internal location confers no trust. Keep issuer, observation, session, approval, response and evidence keys separate. A compromised console can disclose accessible data. It cannot authorize changes by itself. No fleet SSH key, arbitrary proxy, shell, direct browser-to-node path or automatic port opening. |
| Browser and identity provider (V5-T03/T04) | Prefer OIDC code flow with PKCE S256. Bind exact redirect, issuer, subject, audience, state and nonce. Keep provider tokens server-side. Require same-origin HTTPS, Secure HttpOnly SameSite cookies, CSRF and origin validation, restrictive CSP and escaped untrusted text. Test stolen sessions, forged cross-origin requests, malicious labels and object substitution. |
| Scope and response (V5-T03/T04/T10) | Deny by default at every server boundary. Bind current principal, role, operation, groups, fields and policy generation before lookup, filtering, aggregation, serialization and caching. A cursor carries position only. Reauthorize subscriptions, each delivery, replay, reconnect and downloads. Reads, map selection and triage cannot mutate enforcement. Require independent response authority and evidence through #230/#232 for every immutable, expiring plan. Test self-approval across sessions, target drift, failed canary, cancellation, partial success and verified recovery. |
| Integration (V5-T05/T06) | Show the scoped [BunkerWeb context](BUNKERWEB_COMPATIBILITY.md) from established participation, preserving disabled, stale, unreachable, overlapping owner and standby states. No browser or IdP dependency for authenticated plugin exchanges, log ingestion, temporary claims, TTL, retries, withdrawal or HA fencing. |

Use separate namespaces for explicitly enabled standalone accounts and
federated identities. Never link by display name or switch profiles on IdP
failure. A compromised provider can impersonate subjects. Test issuer isolation,
local scope denial and emergency revocation. Allow password plus TOTP only under
explicit policy. Require phishing-resistant MFA with user verification for
privileged roles and sensitive workflows. Test passkeys, FIDO2 hardware keys,
replay and audited recovery without privileged bypass. No default account or
browser access to node, enrollment or integration secrets.

Proposed session bounds are 15 minutes idle, 8 hours absolute and 5 minutes
maximum step-up age for sensitive requests. Background refresh cannot extend
idle time. Detect upstream revocation or lost assurance within 60 seconds.
Require fresh authority at privileged commit. On local revocation invalidate
affected sessions, caches, pending plans and exports immediately. Deny every
subsequent use of the grant and close affected streams and node connections
within 1 second. Test revocation during an active download. Previously delivered
bytes cannot be recalled.

## Scope, map and disclosure (V5-T09 and V5-T12)

Use [one authorized selection](FLEET_STATE.md) across navigation, drill-downs,
alerts, the integration tab and reports. Keep L2-L7 identity and severity aligned
with #224/#234/#255, including non-IP and unknown observations. Distinguish last
contact, reachability, clock quality, policy, past outcomes and verified current
controls. A disconnected node retains its membership.

- Only External has a 2D map. Keep Internal in a site and segment table. Unknown
  or stale exposure stays in global inventory and Needs classification. Preserve
  identity and history on reclassification. Exercise mixed endpoints, on-premises
  exposure, private cloud and NAT. Neither hosting nor IP determines exposure.
- Bundle a licensed, versioned basemap locally. Prefer approved site metadata.
  Use licensed local IP data only by opt-in. Show source, age and precision.
  A marker describes an enrolled server. An approximate or NAT location cannot
  establish physical location. No external tiles, remote lookups or browser
  location requests. Test disconnected operation.
- Validate coordinates and label management, private, public and advertised
  IPv4/IPv6 fields separately. Apply masking or coarse precision before display.
  Exclude denied values from payloads, search, tooltips, clusters, links, logs,
  caches and exports. Preserve unmapped, redacted or invalid locations in an
  equivalent keyboard-accessible table without invented coordinates. Expand
  overlaps individually and expose degraded, unknown and stale shares.

Apply the [six versioned rate definitions](RATE_SNAPSHOT.md) to the same
authorized snapshot in charts, tables and exports. Use percentages for KPIs,
with counts confined to permitted operational rows and calculation provenance.

| Measurement | Numerator divided by eligible denominator |
| --- | --- |
| Reporting coverage at the snapshot | Timely valid reporters / enrolled nodes |
| Verified protection coverage at the snapshot | Nodes with current evidence for every required control / intended protected nodes |
| Policy conformity at the snapshot | Currently attested conforming nodes / managed nodes |
| Telemetry freshness in the interval | Timely source observations / expected source slots including missing slots |
| Verified response success in the interval | Unique verified successes by deadline / unique transactions due for verification |
| Alert severity share in the interval | Retained observations in one authoritative category / all eligible retained observations |

Use half-open UTC intervals. Within authorized scope, count each cluster,
node and epoch tuple once across overlapping groups. Deduplicate stable event,
slot and transaction identities. Sum compatible populations and never average
percentages. Reconcile matched, other, unknown and stale shares with the full
eligible population. Show exclusions, missing members, partial acquisition,
changed membership and freshness.
Display `Not available` for absent, zero or below-policy denominators. Round once,
half up to two decimals. Test unequal scopes, retries, expired reports and
incompatible formulas against [the node projection](FLEET_RATE_PROJECTION.md)
and the remaining interval producers separately.

Authorize creation and download independently. Bind redacted CSV, JSON,
spreadsheet and printable output to the principal, scope, filters, snapshot,
interval, schema, formula versions, generation time and quality limits. Block
spreadsheet formulas, macros and remote resources. Audit sensitive reads and
exports without raw payloads or secrets. Require #232 integrity verification
before describing an export as signed evidence. Exercise cross-user cache
isolation, formula injection, cancellation and expiry (V5-T09).

## Reference run (V5-T07)

Use synthetic data and a recorded seed, generator build and schedule. Start
with enrolled identities, warm caches and a full 24 hours of projected history.
Run the nominal phase for 8 uninterrupted hours. Run stress cases separately
against the same starting state so failures cannot disappear into soak averages.

| Input | Proposed fixed profile |
| --- | --- |
| Agents | 500 distinct node identities with individual credentials and producer keys. Randomly permute 500 slots spaced 120 ms apart. Repeat every 60 s. Use one full TLS connection per challenge and upload pair. Limit challenge life to 10 s and report freshness to 90 s from challenge issuance. |
| Nominal ingestion | 1 health record and 1 alert per 8 KiB upload. Offer 500 reports and 500 alerts per minute, about 8.33 of each per second. Expect 240,000 reports, 240,000 alerts and 480,000 challenge and upload requests before retries. |
| Burst | For 60 s offer 10 alerts plus health per 32 KiB upload, 5,000 alerts total or about 83.33 per second. Include signatures and framing in body sizes. Respect the ADR limits of 16 source records, 4 KiB each and 64 KiB total. Test oversized rejection separately. |
| Viewers | 20 concurrent named viewers. Each opens 1 multiplexed server-sent event stream and requests 1 cached read every 5 s through simulated user input, 4 reads/s total. Rotate 5 each hourly across overview, alerts, External map and Internal inventory. Include disjoint and overlapping grants and a full-scope alert observer. Reauthenticate before session expiry. |
| Inventory | 300 External, 150 Internal and 50 Needs classification. Place 250 authorized External markers with 100 sharing 10 sites equally. Keep 50 External rows unlocated. Test a separate all-External 500-marker view. |
| Replay | Retain at most 5 minutes or 8,192 events, whichever is smaller. Cap each stream queue at 256 KiB. In a separate stress run stall 5 clients until their queues fill. Reconnect after 6 minutes. Require an explicit gap and a freshly authorized snapshot outside the replay window. |
| Exports | Every 15 minutes launch 2 concurrent jobs from different principals over the last 24 hours of permitted indicators. Rotate formats. Limit each to 16 MiB and 60 s. Expire results after 15 minutes. Test rejection of a third job, cancellation on revocation and removal of expired private output separately. |
| Faults | Partition 250 nodes for 10 minutes, reconnect all 500 simultaneously, rotate 500 eligible certificates over 10 minutes and test live revocation. Exercise enrollment, clock skew, IdP loss, full disk, interrupted commits, restart and stale restore. Record queue peaks, denials, missing slots and time to recovery per case. |

## Proposed limits and evidence

- Use a single active Linux AMD64 console with 2 vCPU and 2 GiB RAM. Include
  ingestion, storage, exports and all service workers. Sample summed process
  RSS each second and record the peak. Limit steady RSS to 512 MiB and burst
  RSS to 1 GiB. Over each rolling 60 s, CPU seconds divided by elapsed seconds
  must stay at or below 1.5 cores steady and 2 cores burst. Limit combined
  ingress and egress including TLS and retries to 2 MiB/s steady and 8 MiB/s
  burst over the same windows. The soak includes the scheduled exports.
  Apply burst ceilings to stress and fault runs.
- Limit console data to 8 GiB including indexes, temporary files, audit, exports
  and local recovery state. Include the SQLite write-ahead log, checkpoint
  peaks and backup staging. Retain 24 hours of projections. At nominal cadence
  720,000 daily upload bodies alone would consume 5.49 GiB. The ADR's 256 MiB
  admission audit allowance less 1 MiB reserve leaves only 1,114 bytes per
  report over the soak before other audit costs. Prove checkpoint continuity
  and retention under pressure before deployment. Never evict mandatory audit,
  replay protection or revocation state to preserve throughput.
- Under nominal load require p95 cached read API latency <= 250 ms from client
  request to complete response and p95 alert latency <= 2 s from first upload
  byte received at the collector to first visible browser frame. Measure the
  latter on an active authorized alert view. Report source acquisition, batching
  and transit separately. The 60 s cadence precludes a 2 s source-to-screen
  guarantee. Record clock error, nearest-rank p95 per view and missing deliveries.
  Missing expected results, timeouts or an incomplete offered load fail the soak.
  Limit initial compressed JavaScript to 200 KiB and measure lazy map loading
  separately. Record burst latency and verify each offered event is accounted
  for, including explicit rejections, gaps and authorized replay.
- Cap the synthetic agent generator at 1 vCPU, 1 GiB RAM and 2 GiB scratch.
  Measure it and browser clients separately, including shared-host contention.
  Record actual storage, CPU, RSS, traffic and agent overhead against the
  [validation plan](VALIDATION_PLAN.md). Resource shortfalls leave the claim
  unverified. Simulation cannot substitute for real-agent and partner IVV.

## Recovery without replay (V5-T06 and V5-T10)

During console, IdP, registry, network or storage failure preserve node-local
enforcement, expiry, CLI/TUI, recovery access and independent partner operation.
Mark affected data stale or unavailable. Deny requests without current
permission and stop commits when durable evidence cannot be recorded.

Propose a recovery point objective (RPO) of zero loss for acknowledged
membership, approvals, audit, receipts and replay or revocation state. Allow up
to 5 minutes of loss for rebuildable projections. The recovery time objective
(RTO) is 30 minutes from service loss to verified authorized reads and ingestion.
Test a consistent backup and independent protected continuity records. For
volume loss the zero-loss target requires a recoverable independent copy before
acknowledgement. A periodic backup alone cannot meet it.

Fence stale generations, reconcile uncertain outcomes by transaction identity,
invalidate pending approvals, jobs and sessions, and rebuild projections from
verified records. Never replay queued mutations or revive revoked credentials.
If continuity or deadlines cannot be demonstrated, keep affected paths closed
and record the failed recovery objective. No high availability claim follows.
