# Review fleet coverage offline

The [console work package](https://github.com/duggytuxy/syswarden/issues/315)
now has an offline HTML renderer for one selected fleet. This development
component runs in memory. It opens no listener, contacts no agent and ships
no browser credentials. There is no console RPM or installation command yet.

## Navigate the dashboard

Open **Overview** and use **Collapse sidebar** to keep just the icons.
Use Tab and Space to switch modes. Each link keeps its accessible name.
On a narrow screen the controls move above the cards. **Sign-in & identity**
and **Roles & access** display the planned policies without accepting
credentials, changing an account or approving a request.

Each ring partitions the exact eligible population into matched, other,
unknown and stale outcomes. Read the text equivalents next to each ring.
An exclusion is never a sector. A zero or insufficient sample shows no
ring or outcome counts. One inconsistent partition withholds the page.

## Read the panel

The [synthetic test](../../src/core/syswarden-core/contracts/v5/fleet_console_linux_amd64_test.go)
selects the twelve Internal nodes from a population of twenty-four.

| Indicator | Result | Interpretation |
| --- | --- | --- |
| Reporting coverage | 12 of 12, 100.00% | All eligible nodes reported. This says nothing about the other indicators. |
| Verified protection | 9 of 12, 75.00% | One other outcome, one unknown and one stale observation remain in the denominator. |
| Policy conformity | 9 of 10, 90.00% | Two independently excluded nodes do not contribute to this measure. |

Rounding applies to each share independently. The three remaining protection
shares each read 8.33%. Raising the conformity minimum to eleven replaces the
result with `Not available` and withholds its outcome breakdown. A valid
empty selection also has no percentage. A denied read yields no panel at all.

## Authorize a single read

1. Authenticate the caller and resolve current group membership, policy,
   permissions and independent report references outside the renderer.
   Apply scope before selecting All, External, Internal or Needs classification.
   Never let the browser supply its own grant or assessment time.
2. Use the existing [checked projections](FLEET_RATE_PROJECTION.md).
   Pass the selected view, trusted read instant, three reports, current
   `FleetRateGrant` and independently resolved `Access` to `fleetconsole.RenderRates`.
   Both rate and breakdown permissions are required. The exact policy,
   scope, selection and three named reports must match. Grant expiry
   and maximum measurement age are exclusive. A new report cannot refresh an old measurement.
3. Treat returned bytes as private. No stable node, collector or report
   identifier is displayed. The template escapes values and embeds the
   local shield artwork and a hash-bound stylesheet. It uses no script,
   network resource or external font request. Review the data quality,
   eligible population, minimum, exclusions and both timestamps together.
4. Discard output on a scope change. Reauthorize at delivery and never
   reuse this snapshot after revocation. A saved document cannot revoke
   itself. The component grants no export, configuration or response rights.

~~~sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^TestFleet(RatePanel|RatePage|RateSectors|Console)' \
  ./src/core/syswarden-core/contracts/v5 ./src/core/syswarden-core/internal/fleetconsole
~~~

## Login and identity management

The offline panel checks trusted session evidence for one read. Browser
login, account administration, authenticator enrollment and recovery remain
planned. [V5-T04](THREAT_MODEL.md#observation-integration-and-fleet-boundaries)
requires a separate authority for changes. Reject browser-supplied grants.

For [role-based access control (RBAC)](SCOPE_AND_AUTHORITY.md#roles-and-approved-operations),
check the identity profile and the fingerprints of the issuer, subject and
session. Match one effective role and the current policy revision to the
scoped grant. Deny expired or revoked access.

- **Read-only** (`read-only`) may use a password plus a time-based one-time
  password (TOTP) only when policy explicitly permits it.
- **Administrator** (`admin`) and **Supervisor** (`supervisor`) require a
  phishing-resistant step-up within five minutes for a scoped read. Require
  user verification with a WebAuthn passkey or a FIDO2 hardware key such as
  a compatible YubiKey. Legacy OTP mode cannot satisfy this check.
- **Approver** (`approver`) alone cannot open the fleet panel. Review exact
  plans separately. Reject self-approval across roles and sessions.

Test the [session limits](FLEET_WORKLOAD.md#boundaries-to-test) at 15 minutes
idle, eight hours absolute and 60 seconds since the last upstream check.
Background refresh cannot extend idle time.

Prefer enterprise OIDC with authorization code and PKCE S256. Enable
standalone named accounts explicitly in a separate namespace. Never link
by email or fall back on provider failure. Test immediate revocation after
role changes and independently authorized recovery after a lost key. Audit
both without secrets. Require fresh phishing-resistant verification before
restoring privileged access.

## Native installation review proposed for AlmaLinux 10.x and later

The management host is separate from enrolled nodes. Start with one
AlmaLinux 10.x x86_64 VM on existing hardware, systemd and enforcing SELinux.
Record the exact minor release, kernel and service policy. Qualify later
major releases independently. The following steps are review targets.

1. Review synthetic light and dark screens, keyboard operation and error
   states before installation. Pin the official fonts, logo and visual
   regressions. Confirm management DNS, time, TLS trust and a recovery path.
2. Verify a separate signed x86_64 console RPM, provenance, SBOM, digest
   and DNF transaction preview. Install the Go service with local assets
   without enabling it. Check its dedicated non-root identity, private data,
   SELinux labels and unchanged firewall. No Docker, Python application
   or Bash installation script is planned.
3. Configure management-only HTTPS, local storage, named accounts, MFA and
   the four scoped roles. Keep critical approval independent. Test denied
   and empty reads, restart and identity-provider outage before enrollment.
4. Use [separate enrollment](FLEET_ADMISSION_ADR.md) for one test node.
   Check its locally generated key, independent admission and outbound
   mutual TLS. Exercise expiry, revocation and reconnection. Stop the console
   and verify local protection and BunkerWeb operation independently.
5. Exercise backup, restore without replay, upgrade, rollback and separate
   uninstall, remove and purge paths. Preserve node protection and unrelated
   settings across reload and reboot.

The existing [node package inventory](NATIVE_PACKAGE_IDENTITIES.md) does
not include this RPM. Keep fresh [node staging](MINIMAL_NATIVE_INSTALL.md)
inactive. Review the separate delivery contract, browser security, service
isolation, map, reports and [workload limits](FLEET_WORKLOAD.md) before
deployment. A component fixture establishes no measured capacity or release
acceptance.

## Read a historical alert page

The offline [alert reader](../../src/core/syswarden-core/internal/fleetconsole/alerts_linux_amd64.go)
takes one canonical [coverage page](FLEET_COVERAGE.md). The alert document
and the indicator document have distinct permissions. Neither contains the
other page hidden in its markup.

1. Authenticate the collector, its membership and epoch, the signed evidence
   and the authorized event pins before creating the page. Hold a private
   lease over the viewer, session, policy and current selection. Require an
   independently resolved digest, revision, group, scope and selection.
   Reject a superseded revision at the authority, including on reconnect.
2. Call `fleetconsole.RenderAlerts` with the exact bytes and a trusted resolver.
   The role needs explicit rights to the selected receipts, grouping
   and page-wide source coverage. The same session assurance checks as the indicator
   view apply. Approver alone confers no read access. The lease lasts at most
   90 seconds and can end sooner on page, session or policy expiry.
3. Refresh the decision and clock when the renderer requests them again.
   A changed assignment, expired factor, revoked grant, clock rollback,
   altered page or missing authority withholds the entire document. Discard
   it at expiry or revocation. A static document cannot retract a delivered
   copy. Provide a trusted delivery boundary before enabling a live reader.
4. Compare the [receipt timeline](FLEET_RECEIPT_TIMELINE.md) with the five
   source rows. A stale receipt can have a present rating. A partial rating
   stays qualified. Missing assessments include collector gaps and must
   not be added to them. No source count establishes current protection.

The synthetic page has four receipts in three groups, two selected peers
and one missing assessment. One optional diagnostic was deferred. Even an
empty page retains the collector and source counts. The renderer exposes
neither event keys nor the private grouping identifiers. It provides no
acknowledgement action, export permission or browser sign-in.

### Limit a dashboard to specific receipts

The server selects the exact query in `AlertGrant.Query` and sets
`Filtered` for a restricted view. Resolve both from the same authorized
policy on every read. Do not copy filter values from an untrusted request.
An incomplete combination withholds the page. A full receipt grant keeps
the flag clear and requires an empty query.

For example, select layer `L4/L7` with a five-minute window. The synthetic
page then shows three receipts in two groups. Both tabs display the
selection. Source coverage still includes both peers. A query with no
matches keeps the same coverage and displays no receipt times or window
details. Refer to the [filter rules](FLEET_ALERT_SUMMARY.md#authorize-a-filtered-aggregate)
for supported values. A changed filter during rendering discards both
tabs, even if the new query would show the same number of rows.

## Review an asset inventory

Choose a previously authorized fleet view. Assign each member a distinct
operator alias such as `ASSET-0001`, one OS family and separate business impact
ratings for confidentiality, integrity and availability. Use `unknown` when a
dimension has not been assessed. The other ratings are `low`, `moderate`,
`high` and `critical`. Changing a tag changes the reviewed selection digest.
The operator supplies these tags outside the renderer. The console cannot
edit them or discover installed software.

`ClassifyAssets` joins every tag to an exact cluster, node and epoch.
It requires the complete selected population. A missing node report does
not remove the asset or imply that protection stopped. Review exposure
and hosting freshness separately from node reporting. The [inventory
contract](NODE_STATE_INVENTORY.md#bind-operator-tags) lists the inputs.

For each request, supply `RenderInventory` with that immutable result and a
trusted resolver. Resolve the current session, independent policy, selected
population and tag digest before and after generation. Require permission
for aliases, OS, impact, exposure and report state together. A change or
revocation withholds the entire document. A grant lasts at most one minute
and cannot extend the separate measurement age or session limits.

| Format | Required permission | Output |
| --- | --- | --- |
| `inventory-screen` | All five read permissions | Read-only HTML with a responsive table and a collapsible sidebar |
| `inventory-csv` | Read permissions and CSV export | UTF-8 CSV with a header, comma separators, CRLF and UTC times |
| `inventory-print` | Read permissions and print export | Printable HTML for a private PDF, preferably A4 landscape |

For either export, require a user-verified phishing-resistant passkey or
FIDO2 security key authenticated less than five minutes ago. Enforce the
device-bound policy at both checks. A password with TOTP alone cannot
authorize an export. An inventory grant cannot be reused for another format.

The CSV uses `syswarden.inventory-csv.v1` and only controlled cell values.
Each asset row carries the selected group, assessment time, review time and
the last assessed exposure with its state. An empty selection produces one
`empty_selection` record with no asset fields. Exclude that record from asset
imports. No private identity, network address or source reference belongs
in a report. An alias still represents a private asset.

The print stylesheet is a layout aid. Anyone who can see data could copy it.
The reader creates bytes in memory, without a listener or download route.
A deployed service must separately authorize creation and delivery, audit
both, limit concurrent jobs, expire files and cancel revoked work. Treat
saved copies as private historical reports. They carry no signature or IVV
verdict. Persistent tag editing, bilingual navigation, real identity enrollment
and the native AlmaLinux console package remain open.

## Browse an authorized inventory page

Use a private request with a separate `inventory-page` grant. The operator
chooses a page, a sort order and optional filters. An independent resolver
must authorize the population, all five field groups and this exact query.
Bind `QuerySHA256` to the [query digest](NODE_STATE_INVENTORY.md#select-an-inventory-page).
Never accept a digest supplied by a browser as permission. Do not put
filters, session material or aliases in a URL.

For example, choose `OS=Debian`, sort by `availability` descending, and
request page one with at most 25 rows. The most critical assessed assets
appear first. Unknown availability stays last. The counters cover every
matching asset, including other pages. Each asset with any critical rating
counts once. Assets with at least one unassessed rating also count once.
An asset can contribute to both totals. Neither measure describes attack
severity or current protection.

Call `RenderInventoryPage` with that decision and the same inventory.
The resolver runs again after rendering. An expired session, a revoked
grant or any change to the trusted inputs withholds all bytes. A new
selection, sort, filter or page needs another decision. The document
contains only the rows on that page. It provides no search endpoint,
interactive browser controls or saved view storage.

Keep the query digest empty on existing full screen, print and CSV grants.
A screen grant cannot request a full inventory or an export. Authorize
the whole population separately for a full export. This distinction
also applies when one page contains every asset.

### Export only the reviewed page

Use `ExportInventoryPage` with the original inventory and exact query.
Require a fresh export decision, the pinned query digest and the same
verified, phishing-resistant step-up as a full export. Choose one format.

| Format | Required permission | Result |
| --- | --- | --- |
| `inventory-page-csv` | `ExportCSV` | CSV with the `syswarden.inventory-page-csv.v1` schema and a page range on each row |
| `inventory-page-print` | `ExportPrint` | Printable HTML with the page range, filters and authorized counts |

The CSV appends page number, page count, first and last row, matching
population and authorized population. Its `empty_page` record distinguishes
a filter with no matches from a complete inventory. One grant cannot
authorize the next page, a different sort, or a switch from print to CSV.
The final authorization runs before any bytes are returned.

Print privately to PDF using a trusted local browser with headers and
footers disabled. The renderer does not create PDF files, persist results
or expose a download route. Apply destination policy and record the
export in the delivery service before releasing the bytes.

## Review observations in context

For the optional **Observation & context** tab, the server must grant
`ReadContext` in addition to the selected timeline, grouping and coverage
permissions. The default timeline stays available to existing authorized
readers without this tab. The renderer derives both views from one pinned
v2 page and checks the session and grant again before returning the
document. A scope, policy, permission or session change withholds both
views. Revoke the document independently when the lease ends.

Each group keeps its number from the visible Alerts timeline. Check
the first and last receipt times in UTC and the number of stale receipts.
The four counters describe groups on the page, including groups with
multiple receipts, groups with interior arrivals and groups with boundary
ties. These categories overlap. **Inside** and **Tied** count individual
arrivals from other groups using the
[terminal rules](FLEET_RECEIPT_TIMELINE.md#compare-a-group-with-nearby-arrivals).
The terminal may restrict the comparison to a smaller visible subset.
Collector gaps and missing assessments remain page-wide.

The view runs offline. It cannot issue commands, change an account,
verify current enforcement or attribute a shared cause.

### Inspect receipts from one group

In **Observation & context**, open **Receipts in repeated groups**.
Tab to a group and press Enter to expand its history. Each entry repeats
the event number from Alerts, its UTC receipt time and its recorded
freshness. The newest receipt appears first. Equal times preserve the
original page order. The numbers are local to this snapshot.

Only groups with at least two receipts appear in this list. If none
qualify, the list is absent. Expanding a group uses data already present
in the authorized document. It sends no request and extends no lease.
Discard the document at expiry or revocation.

## Grant access to alert counts

Use [`RenderAlertSummary`](../../src/core/syswarden-core/internal/fleetconsole/alerts_linux_amd64.go)
with explicit `ReadSummary` and `ReadCoverage` rights for the session,
policy and pinned page. Grant the precise filter on the server. Keep
`ReadTimeline`, `ReadGrouping` and `ReadContext` off for a counts-only role.
Extra rights do not add receipt rows or the context tab to this document.
Check the authorization again at delivery and discard expired output.

Each bar uses all matching receipts as its denominator. The adjacent
number remains available without the chart. Stale counts overlap the
severity columns. An empty selection shows zeroes without bars. Source
coverage and collector gaps always describe the whole authorized page.
Small counts or repeated queries can reveal activity. Authorize each
population separately and keep the output private.

## Read the receipt age chart

For an authorized summary, enable `ReadAges` only if the role and
selection allow [time-based disclosure](FLEET_ALERT_SUMMARY.md#authorize-a-receipt-age-breakdown).
The ordinary summary omits this chart. The ring uses exact integer
counts across five disjoint age bands. Its center shows the number of
matching receipts. Compare the adjacent counts without relying on color.
Stale receipts are part of each band and never form an additional slice.

An empty population shows an explanation without a chart. The original
snapshot time and collector gaps stay visible. A new filter or revoked
age permission requires a fresh read. This distribution describes the
authorized page. It does not measure a fleet-wide rate or live protection.

## Explain an uncertain severity

On the historical alert summary, the optional **Why severity is uncertain**
table separates partial, stale, missing, unavailable, rejected and
inapplicable ratings. Only layers with gaps are shown. Each row partitions
that layer's uncertain count. A stale receipt with a known rating stays
in its exact severity column. A partial rating never reveals the underlying
value in this summary.

Resolve `ReadSeverityGaps` separately from summary and coverage permissions.
Bind it to the same session, policy, authorized page and exact filter.
The optional age chart also requires `ReadAges`. Keep the query's
`SeverityGaps` flag unset for this reader. The trusted grant controls
disclosure. Both views use a single verified page and one filter decision
per receipt. Revoke the grant on scope changes. If either authorization
check fails, withhold the entire document. Never publish or cache it.

## Review firewall structure

The offline **Firewall structure** page shows one finding per selected
node and a row of counts for each of the four checks. For example, a
missing input table can account for three missing layer results on one
node. Start with **Missing** and **Mismatch**, then request fresh readings
for unknown or stale results. A match concerns only the inspected
structure. See [enforcement health](ENFORCEMENT_HEALTH.md) before recovery.

Use `RenderStructure` with a separate server-side decision for the exact
viewer, policy, scope, group selection and ordered receipt pins. Grant
counts, forwarding and declared rules explicitly. The read instant must
match the fleet assessment. A coverage or inventory grant alone cannot
disclose the counts. The page omits node identities and positions.

The renderer rechecks the session, grant and every pin after rendering.
Discard the document at the first access or evidence deadline and on
revocation. The server must authorize delivery again if delayed. This
preview supplies no browser session, live refresh or repair action.

### Review a recorded refresh

For a selection backed by the [recorded reader](PEER_READS.md#bind-a-fleet-summary-to-recorded-peers),
use [`RenderPeerStructure`](../../src/core/syswarden-core/internal/fleetconsole/structure_linux_amd64.go).
The trusted resolver must set the matching nonzero `PeerRevision` in
the counts grant. The ordinary renderer refuses this grant. Supply the entire authorized refresh, including gaps,
and the exact receipt pins. Keep the inputs immutable. A changed refresh,
denied read or canceled request withholds the page. Do not retry a refusal
through a different reader.

In **What to check next**, compare the number of nodes with a structural
difference against the number with unknown or stale results. Review
unknown layers even when another check already found a difference.
For example, one forwarding mismatch, one absent report and one complete
match require a policy comparison and a new observation. None establishes
whether a particular address was blocked.

The displayed deadline accounts for session expiry, inactivity, assurance,
the last revocation check, the counts grant and the evidence. A recorded
refresh can shorten it further. Treat this as an upper bound and discard
the page immediately on revocation. The
[delivery test](../../src/core/syswarden-core/peerread/structure_delivery_linux_amd64_test.go)
uses an offline synthetic session. It provides no deployed sign-in service
or authenticated network transport.

### Locate affected nodes

For an independently authorized recorded refresh, set `ReadNodeChecks`
only when the viewer may see positions, collector availability and all
four layer findings together for every selected node. Check this decision
on both reads. Counts alone leave **Nodes to review** hidden. The ordinary
renderer refuses this additional permission.

Open a row with Enter or Space. **Position** is the one-based index in the
current fleet selection. Use the same private manifest to locate that
member. Do not correlate positions across refreshes. The
[recorded source](PEER_READS.md#explain-a-missing-firewall-receipt)
explains where evidence was unavailable. A missing report leaves all
four layers unknown.

**Compare policy** calls for checking differences against the approved
configuration. **Refresh evidence** includes every node with an unknown
or stale layer. A node needing both appears once with both instructions.
The two follow-up counts can overlap. The summary above the list still
counts each node under one finding. All checks are read only.

### Review by task

With `ReadNodeChecks` and `ReadFollowUps` on a recorded selection, open
**Review by task** to find each affected position once. **Compare and
refresh** means that some layers show differences while others lack
current evidence. **Compare only** and **Refresh only** cover the
remaining affected positions. The denominator includes matching nodes.
Only groups with work appear.

Open a task to find positions with the same layer findings, evidence
gap and next check. For example, **Refresh only** can list both **No report** and
**Expired receipt**. Check availability and last contact for the first
group. Request a fresh firewall observation for the second. Under
**Compare and refresh**, check the inconclusive layers separately from
the differences. Each link refers only to the selection on this page.
The [grouping tests](../../src/core/syswarden-core/peerread/structure_refresh_delivery_linux_amd64_test.go)
cover shared checks, an expired observation and loss of permission.

Read **Missing** and **Mismatched** to identify the layers to compare
with approved policy. **Refresh** lists the measurements still needed.
Two positions can both need a fresh declaration check while one has
an ingress mismatch and the other a forwarding mismatch. These positions
appear in separate groups. Where several layers depend on a missing
table, check the [shared dependency](PEER_READS.md#identify-the-next-collector-check)
first. The [delivery tests](../../src/core/syswarden-core/peerread/structure_differences_delivery_linux_amd64_test.go)
also cover identical findings and withdrawn permission.

Follow a position link and press Space to inspect its
layer checks. These links stay on the page. A timing grant alone cannot
open this list. The [delivery tests](../../src/core/syswarden-core/peerread/structure_tasks_linux_amd64_test.go)
also check revocation and replacement of a matching receipt. Actual
control evidence requires a separate [private block review](#deliver-a-private-block-view).

### Review a layer across nodes

With `ReadNodeChecks` on a recorded selection, **Review by layer**
appears when any position needs attention. Counts alone reveal no
positions. Focus **Forwarding** with Tab, then press Space. Compare
the positions marked **Compare policy** against the approved forwarding
chain. For **Refresh evidence**, obtain another observation.

Tab through the **Inspect all checks** links to **Declared rules** and
press Enter to open it alongside forwarding.
For example, a forwarding mismatch and an unknown rule check at position
1 require [both checks](ENFORCEMENT_HEALTH.md#choose-the-next-check-by-layer).
A missing report at position 2 requires refreshing all four layers.
Do not add layer totals to count distinct nodes. Use **Nodes to review**
for all four outcomes and report availability at a given position.

The assessed count includes both matches and differences. Open a layer
to separate [absent, expired and inconclusive readings](ENFORCEMENT_HEALTH.md#read-layer-coverage).
On a gap, check the [collector status](PEER_READS.md#distinguish-the-two-gaps).
Press Enter on **Inspect all checks** to focus that position in **Nodes
to review**. Press Space to open or close its four checks. The link stays
inside this document. The [coverage checks](../../src/core/syswarden-core/peerread/structure_coverage_delivery_linux_amd64_test.go)
verify that counts alone disclose no links or reasons for absent samples.

This view uses only the authorized positions in the same static page.
It has no separate node lookup or repair action. Timing still requires
its own grant. Discard the page at the displayed deadline or when access
ends. The [delivery tests](../../src/core/syswarden-core/peerread/structure_layers_delivery_linux_amd64_test.go)
withhold output on session changes, revocation and changed evidence,
including a changed receipt for a matching node.

### Inspect the next checks at one position

Open an affected position under **Nodes to review**. If authorized,
**Next checks** lists the [layers to compare and refresh](ENFORCEMENT_HEALTH.md#review-all-checks-for-one-position)
together. For example, compare forwarding against approved policy while
requesting a fresh observation of declared rules. For a missing report,
[check the collector](PEER_READS.md#identify-the-next-collector-check)
before requesting fresh evidence for all four layers. No action runs
from this page.

The recorded grant must explicitly enable `ReadFollowUps` together
with `ReadNodeChecks` for the entire selection. This does not grant
access to timing. The [delivery tests](../../src/core/syswarden-core/peerread/structure_followup_delivery_linux_amd64_test.go)
cover changed permissions, expired sessions and replaced observations.
Discard the page at the first access or evidence deadline.

### Compare firewall and node ages

Under **Nodes to review**, open an affected position with Enter or Space.
Press Tab to reach **Evidence timing** and open it to compare the firewall
capture age with the node observation age. Use the elapsed intervals
to check where time passed between challenge, capture, collection and
assessment. A new node observation can accompany an older firewall sample.
The [timing example](ENFORCEMENT_HEALTH.md#read-the-firewall-capture-age)
shows how to interpret the difference.

When at least two affected positions have current timing, use **Compare
measurement ages**. **Oldest** marks each exact tie in the firewall
column and, independently, in the node column. Follow a position link
to its timing details. For example, position 1 can have the oldest
firewall capture at 720 milliseconds while position 3 has the oldest
node observation at 880 milliseconds. Read **First timestamp** and
**Time apart** within each row to see which measurement came first.
The [comparison tests](../../src/core/syswarden-core/peerread/structure_ages_delivery_linux_amd64_test.go)
check narrow labels, unavailable positions, changed access and the
offline stylesheet policy.

In **Compare measurement ages**, look for **Longest** under **Challenge
to capture**. A recent capture can still have used much of its original
window before measurement. Check when the collector requested the
observation. The marker includes every positive tie before rounding.
Zero waits have no marker.

Follow a position link and expand **Evidence timing** to compare the
[three stages](ENFORCEMENT_HEALTH.md#compare-all-three-stages) for that
position. Use **Return to position** to resume at the same comparison
row. The comparison requires at least two affected positions with
current timing permission and evidence. The [navigation tests](../../src/core/syswarden-core/peerread/structure_capture_delivery_linux_amd64_test.go)
check desktop and narrow labels, revoked access and changed pins.

Under **Longest waits for firewall evidence**, follow a position link
to compare the two [parts of capture age](ENFORCEMENT_HEALTH.md#locate-the-longer-part-of-capture-age).
For example, two captures can both be 800 milliseconds old. One spent
700 milliseconds awaiting collection. The other spent 700 milliseconds
between collection and assessment. Check acquisition for the first
position and the assessment schedule for the second.

This list requires at least two affected positions with current timing.
Each interval includes all exact ties for the longest positive wait.
An interval with no elapsed time has no list. The [delivery tests](../../src/core/syswarden-core/peerread/structure_waits_delivery_linux_amd64_test.go)
cover a receipt that expired before its collector report, revoked
timing permission and a replaced selection pin.

**Review time left at assessment** is fixed in this offline page. Follow
the absolute deadline above the list and discard the page earlier on
revocation. A gap requires new evidence and supplies no timing estimate.

The resolver must authorize `ReadEvidenceTiming` in addition to
`ReadNodeChecks` for the same recorded selection. The
[delivery tests](../../src/core/syswarden-core/peerread/structure_timing_delivery_linux_amd64_test.go)
cover changed receipts, a shortened session and revoked timing access.
A refusal withholds the page. A grant for node checks alone omits the
timing panel and its contents.

### Identify the first review deadline

**Review deadline** shows how much time remained at assessment when
the viewer has permission to inspect at least one current affected
measurement. Follow a position link to its evidence timing. More than
one limit can apply at the same instant.

| Label | What to do |
| --- | --- |
| Viewer access | Recheck the session and obtain a new authorized read. |
| Collector report due | Request a fresh [collector report](PEER_READS.md#identify-reports-due-at-the-shared-deadline) for each listed position. |
| Firewall observation due | Obtain a fresh firewall measurement under the new challenge. |
| Another limit | Request a new assessment of the whole selection. No affected position explains the cutoff. |

For example, the collector and firewall limits may both arrive in
29 seconds. If the viewer session has only two seconds left, the
page shows that earlier limit. Do not retain or reuse the page after
the deadline. The [synthetic delivery tests](../../src/core/syswarden-core/peerread/structure_cutoff_delivery_linux_amd64_test.go)
also check revocation and replacement of a matching receipt.

## Private block details

The internal [block page](../../src/core/syswarden-core/internal/fleetconsole/block_linux_amd64.go)
separates the policy decision, historical attempt and control observation
for one authorized address. The read requires a dedicated short-lived
selection, access to the address, reason and control fields, and a valid
session. A second check after rendering rejects a changed grant, clock
regression or change in the reviewed state.

An unknown lifetime leaves enforcement unverified. A verified control
without expiry still needs periodic observation. The page carries no
action controls. This renderer provides no public route or live collector.
A future delivery layer must verify authorization and [freshness](ACTION_AND_CONTROL.md)
at delivery, prevent caching and discard expired or revoked results.

From the summary, follow **Recorded attempt** or **Control verification**.
Use **Back to block summary** to return to the same link. Expand
[**Timeline and deadlines**](ENFORCEMENT_HEALTH.md#read-the-block-timeline)
to compare exact times when a current control observation is available.
No report or evidence file is exported.

With explicit `ReadTrace` permission, the timeline also shows when the
native connection report arrived and when the policy evaluated it.
The [record comparison](INCIDENT_REPLAY.md#compare-a-connection-report-with-the-policy-decision)
keeps the verifier observation separate. Without this permission, both
additional times stay hidden. A permission change during review withholds
the entire result.

The separate `RenderPeerBlock` component checks a [recorded peer](PEER_READS.md#check-a-private-browser-review-against-a-recorded-peer)
and the browser grant at both ends of rendering. Use already authorized
records and a server-selected report. A missing, stale or replaced report
withholds the entire peer page. The [delivery tests](../../src/core/syswarden-core/peerread/block_window_delivery_linux_amd64_test.go)
also check the earlier session cutoff and revocation. Ordinary offline
reads and the unmounted handler reject grants bound to a peer. This
component creates no browser endpoint.

## Authorize before reading block records

Use `ReadBlockPage` with a trusted session resolver, request context and
private record store. The callback receives only the four approved record
digests. Denied access stops before a lookup. Recheck the session, exact
selection and control evidence after acquisition and after rendering.
Cancellation, revocation, clock reversal or a change in freshness withholds
the page. Do not retry under a broader role.

Use `ReadPeerBlockPage` for one current signed peer report. Supply a
server-selected row, a trusted session and grant resolver, and the
private record store. The [peer lookup](PEER_READS.md#check-a-private-browser-review-against-a-recorded-peer)
requires the same authorization throughout acquisition and rendering.
A missing peer grant or cached report stops the read before the store
runs. The [delivery checks](../../src/core/syswarden-core/peerread/block_trace_delivery_linux_amd64_test.go)
cover cancellation, revoked access, changed pins and restricted time
disclosure. This read has no mounted endpoint or offline fallback.

**Review ends by** is the earliest known limit for that private view.
It accounts for the session, inactivity, assurance, revocation check,
disclosure grant and available observation. **Block expiry** describes the
control itself. The control can outlive the review. The page cannot erase
itself and a revocation can occur sooner. The delivery service must suppress
caching and reauthorize at handoff. This component creates no listener.

## Review incident evidence for one block

On an authorized recorded peer page, follow **Incident evidence**.
The four counts cover the selected incident. **Expected evaluations**
includes unbound evaluations, such as a decision missing from the
approved plan's inputs. Investigate missing relationships and contrary
assessments before relying on a proposed cause. An uncertain sensor
clock leaves the trusted receipt separate from the event time.

Expand **Journal window coverage** to check missing required sources.
**Review gaps** can also reflect an unrelated observation in the same
window. **No flagged gaps** applies only to the supplied window and plan.
Use **Back to block summary** to return to the same link.

[`ReadPeerBlockIncidentPage`](../../src/core/syswarden-core/internal/fleetconsole/block_incident_linux_amd64.go)
requires separate `ReadIncident` permission for the counts and quality
of the signed replay, including window coverage. It uses the same
authenticated session and scope as the [peer lookup](PEER_READS.md#read-the-signed-incident-with-the-block).
Only `ReadTrace` permits the two additional timeline times.
The [page checks](../../src/core/syswarden-core/peerread/block_incident_delivery_linux_amd64_test.go)
verify that identifiers stay private and a change to either grant
withholds the page. This component adds no mounted endpoint.

## Deliver a private block view

The unmounted `BlockHandler` accepts a same-origin GET to `/review/block`
on an explicitly configured TLS host. It opens no listener. An embedding
server must authenticate the session, bind the selected viewer and
attempt to the request context, and recheck permissions at every lookup.
Never use a browser parameter to select an address, owner or record.
An unsupported browser without the required same-origin fetch metadata
receives the same empty refusal as an unauthorized reader.

Requests with a body, query, alternate path, foreign origin or expired
session return no record. Keep the route out of caches, compression and
body logging. Set a finite request read deadline before checking that
the request body is empty. Do not retry a partial write. A prior verified outcome
can appear alongside a [current verification gap](ENFORCEMENT_HEALTH.md).
This component has no production identity provider or installed endpoint.

The [control summary](../../src/core/syswarden-core/internal/fleetconsole/block_summary_linux_amd64_test.go)
uses the verifier observation independently of the recorded attempt.
A failed attempt can accompany **Active control observed**. A previous
verified outcome can accompany **Selected control absent** or **Current
control unverified**. Absence applies only to the selected owner.
A gap withholds the verifier time. No summary establishes packet delivery.

## Interpret the end of a block review

**Review ends by** is the earliest limit for this viewer, including
the grant, session, authentication freshness and control observation.
**Evidence valid until** bounds the observation alone. A later evidence
deadline cannot extend access. Neither deadline proves when a block was
removed. Check the separate block expiry and request a new observation
when the evidence ends first.

The private page explains which review to repeat. If both limits
coincide or verification is unavailable, check access and obtain a fresh
observation. Rendering stops if the first deadline is reached before
delivery. The static page cannot revoke an already delivered copy.

When the trusted selection supplies an **Attempt deadline**, the private
page compares it with the verifier observation. If the deadline has
passed, an earlier measurement leaves the control unverified. A new
measurement can show an active control even after the attempt expired.
Check the owner and any renewal before cleanup. An absent control does
not rule out another owner's block.

**Expiry comparison** under **Control verification** compares the
reported block expiry with the approved attempt deadline. If the
reported expiry comes first, request a check then. A later expiry or
an indefinite control warrants an ownership and renewal review. Even
matching times cannot establish removal. A missing attempt deadline
prevents comparison. An unverified control has no comparison.
The [shared review](ACTION_AND_CONTROL.md#compare-the-reported-expiry-with-the-attempt-deadline)
uses the full timestamp precision, including fractions of a second.

**Difference from attempt deadline** shows how early or late the
reported expiry falls. A value of **under 1s earlier** means the two
times differ even if their whole seconds look close. Only an exact
match gives **0s**. Use the UTC times for precision. An absent control,
an indefinite control or a missing attempt deadline has no difference
to display. The value stays fixed throughout the review.

Under **Recorded attempt**, **Outcome to observation** shows how long
after the recorded outcome the verifier sampled the control. This
interval cannot establish when enforcement changed. A verification
gap hides the interval while preserving the recorded outcome.

If a failed, rolled back or expired attempt has an active control,
check ownership and later actions before retrying or attempting cleanup.
If an applied or verified attempt has an absent control, check for expiry,
removal or a later action. Neither finding changes the recorded history.

Under **Control verification**, the page explains why the evidence
expires. Check the observation age, verifier report or reported block
lifetime as indicated. If several limits coincide, the page lists each
one. The explanation comes from the [control review](ENFORCEMENT_HEALTH.md).
An unverified control shows the evidence gap instead. Obtain a fresh
observation before drawing conclusions about removal.

For a verified control or verified absence, compare the durations at the
top of the page. A finite control also shows **Until reported block expiry**.
For example, an observation can be 7 seconds old with 53 seconds of
evidence, 30 seconds of authorized review and 1 minute 45 seconds until
the reported expiry. Recheck access after 30 seconds. The longer block
lifetime cannot extend the review or confirm continued enforcement.

Open **Observation age breakdown** under **Control verification** to
compare the time before and after the verifier collected its report.
For example, the verifier collected a measurement after 2 seconds and
the review followed 5 seconds later. The measurement is 7 seconds old.
The breakdown also applies to a verified absence. It works without scripts.

These values describe the snapshot and do not update in the browser.
Use **Block expiry** for the exact UTC time, including when the interval
reads **over 24h**. An absent or indefinite control has no expiry timer.
A verification gap hides all durations. See [observation timing](ENFORCEMENT_HEALTH.md#compare-observation-age-and-remaining-time).
