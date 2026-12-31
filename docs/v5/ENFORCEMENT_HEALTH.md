# When a running service loses its firewall rules

The [RPM migration comparison](RPM_MIGRATION_REVIEW.md#read-the-history)
checks retained policy and dual-stack traffic records across reload and
reboot. Obtain a fresh observation before deciding how to recover a live host.

A running daemon can continue to report detections after a firewall change.
Use the native structure observation to find out which of the two expected
dynamic ban paths the kernel exposed at the last read. A match cannot tell
you whether a particular packet was blocked.

For retained evidence, see the [Debian migration comparison](DEBIAN_MIGRATION_REVIEW.md).
It compares topology and packet records at four historical observations.
Always measure present protection on the running host.

The reader checks elapsed time and UTC wall time against its acquisition
budget. A backward clock step or an expired read invalidates both local and
forwarding results. A missing clock produces no portable receipt. Retry with
a new observation after confirming the host clock.

The local audit and viewer retain the full precision of the capture and
completion clocks. A display time before completion makes the current
result `unknown`, even when the rollback fits within one millisecond.
The viewer discards the sample so that clock recovery alone cannot restore
a match. In the audit, a successful earlier capture keeps its original
historical receipt. Check the current status separately. If the caller
cancels or its deadline expires before the final audit clock check,
both records instead carry generation zero and unknown layers.

## Inspect the local machine

These commands target a development build with this change. Use an existing
authorized administrator session in the network namespace you want to check.

```sh
sudo syswarden audit
sudo syswarden alerts
```

Read **Native firewall structure** in the audit. The interactive alert viewer
shows the same status separately from kernel and WAF events. For example, the
following sample warrants investigation even when both log sources are live.

```text
NFT STRUCTURE: degraded | input matched, ingress missing
```

| Status | What the observer established | Next step |
| --- | --- | --- |
| `matched` | Both required dynamic rule paths matched the structural checks during this read. | Verify the relevant policy, target membership and packet path separately. |
| `degraded` | At least one present layer differed from the expected layout, or one table was missing. | Check both layer results and compare with the last reviewed deployment. |
| `unavailable` | The reader established that both required tables were absent. | Preserve evidence and arrange a reviewed recovery. |
| `unknown` | The read could not establish a coherent result. A busy or absent lock, changed generation, clock issue or unsupported output can cause this. | Confirm the context and retry after any ongoing transaction completes. |
| `stale` | The observation reached its 30-second limit. | Obtain a new observation before relying on any layer detail. |

The [reader](../../src/core/syswarden-cli/pkg/firewall/enforcement_linux.go)
compares the nft version and release name across the table inventory
and each JSON table read. A changed release name invalidates the entire
observation even if the version number and kernel generation stay fixed.
All three paths return `unknown` with generation zero. Check for an
in-progress package change and repeat the observation using a stable
installation. Matching metadata alone cannot authenticate the executable.
`TestEnforcementReaderIdentity` checks each command and a fresh read
after restoring the original metadata.

The [native reader](NATIVE_ENFORCEMENT.md) checks both address families
in the input and ingress chains. A `missing` layer denotes an absent table.
A `mismatch` denotes a present table whose required structure differs.
For example, the generated source and TCP port exceptions precede the
dynamic drops. Input and ingress each require paired IPv4 and IPv6 rules
for every declared exception group. The [local reader](../../src/core/syswarden-cli/pkg/firewall/enforcement_topology_linux.go)
checks each set's address family, port type where applicable, interval
flags and merge setting. A missing rule or altered declaration produces
a mismatch on that path. A reference with no declaration leaves the read
`unknown`. Older profiles can omit an entire exception group, so check the
expected configuration separately. These checks do not read set members.

For full and list-only input profiles, the generated persistent blocklist
drops follow the dynamic drops immediately. When this group is present,
the observer checks both set declarations and both source matches, counters
and drop verdicts in IPv4 then IPv6 order. Loss of one family or a repeated
reference produces an input `mismatch`. A matching rule with no declaration
makes the read `unknown`. An older layout without either declaration or
reference can still match. Verify the intended profile separately.
On ingress, the same source sets have a different rule layout. When
declared, both sets must match their generated address families and
interval settings. The observer checks the four TCP rules following
the dynamic drops, then the rate-limited log and unconditional drop for
each family. A missing or reordered rule produces an ingress `mismatch`.
A complete pair referring to a missing declaration leaves the read
`unknown`. A layout without either declaration or reference can still
match. Check the installed profile and set contents independently.
`TestEnforcementPersistentIngressPair` uses synthetic observations
for #451, including a complete read after the discrepancies.

On ingress, the current generator places a rate-limited log rule before
each family's dynamic drop. A log rule for just one family produces an
ingress `mismatch` even when both drops remain present. Check both rule
pairs against the approved profile. The observer still recognizes layouts
without either log rule. A match cannot establish log delivery or prove
that a packet reached a drop. The
[synthetic observer test](../../src/core/syswarden-cli/pkg/firewall/enforcement_linux_test.go)
checks each partial pair and a subsequent complete observation.

Optional VPN, detection, country, ASN and hardening modules are not prerequisites
for these checks. A match does not attest optional layers, selected policy
mode, exact device coverage, administrator rules or container forwarding.
Read [NFT FORWARD](FORWARD_OBSERVATION.md) separately in the audit and
interactive alerts. It can report a missing or changed chain even when both
local paths match. Its result has a separate change count. One read supplies
the same generation and start time for both lines.

The [alert viewer](ALERT_NAVIGATION.md) takes a separate observation on
startup, then waits 15 seconds after each read before polling again. It runs
one read at a time with a three-second caller budget and a 2.5-second reader
deadline. A watchdog hides the old result at timeout and discards late
replies. The viewer shows the UTC start time, a session change count and,
where space permits, the previous state. Repeated matches advance the
timestamp without increasing the count. After 30 seconds the sample expires
even on an idle stream. A failed read replaces a previous match. Review pause freezes event navigation
only. A refresh never advances a source's last receipt or inserts a synthetic
event. Redirected output and the incomplete-removal fallback keep their
existing stream format. Use `audit` for a one-time report.

Press `h` in interactive alerts to inspect [recent changes](ALERT_NAVIGATION.md#check-receipt-times-and-recent-changes).
The local and forwarding histories each retain three transitions, including
expiry and failed reads between screen updates. A new match after `stale`
leaves the intervening period unverified. If another screen update overtakes
a queued result, the viewer uses the local monotonic clock to check their
order. A delayed result retains its original 30-second limit. A clock
rollback clears both histories and invalidates outstanding probes while
preserving the session counts. Opening Health performs no additional
firewall read.

## Inspect a local sample

In interactive `syswarden alerts`, press `v` to pause event navigation.
Check the UTC start time, elapsed whole seconds and kernel generation.
The age includes time spent acquiring and displaying the sample. The
30-second limit still applies while paused. A failure or expiry hides
the previous generation and layer results. Wait for a new observation
and use `h` to check for intervening gaps. Press Esc to return to the
paused selection or `p` to resume.

With a receipt selected, compare **Received (UTC)** with **Check
started (UTC)**. The viewer compares local times to the millisecond.
Two times in the same millisecond have no finer ordering here. The
receipt time is independent of the source event time. An expired or
failed check, a missing receipt time or a clock conflict leaves the
order unavailable. [Shift+V](ALERT_NAVIGATION.md#compare-the-next-receipt-with-the-firewall-check)
opens this panel automatically on the next matching row.

Check input, ingress and forwarding separately. Declared rules appear
only for the declared profile. A missing forwarding chain can coexist
with a local match. Compare that chain with the approved profile before
considering a repair. An unknown layer requires a fresh observation.
The [viewer](../../src/core/syswarden-cli/cmd/alerts_checks_linux.go)
uses the existing sample and has no repair action. A match cannot
verify a WAF report, individual ban or packet outcome.

## Preserve evidence before intervention

Keep the observation, configuration revision, service history and any
interrupted transaction records private. Compare a repeat read with the
expected installation mode and the reviewed source of the active rules.
Establish ownership, active peer claims, remaining lease times, current access
and a tested independent recovery route before considering any change.
Escalate conflicting ownership or incomplete evidence. Do not flush a shared
ruleset, reassign another service's rules or trust a saved file as current
kernel state. This observer offers no repair command and performs no recovery.

After a separately approved repair, inspect the native structure again. Check
actual traffic, administrator access, unrelated services and expiration of
temporary entries. Repeat after reload and reboot before treating recovery as
complete. The [isolated replay checks](FILTER_RECOVERY.md) cover fixture
loss and packet behavior. Installed validation remains open.

## Receipt and clock contract

The audit keeps the original compact JSON record after the literal
`SYSWARDEN_TOPOLOGY ` prefix when the capture clock is usable. Treat the
prefix and line ending as framing. The [v1 codec](../../src/core/syswarden-core/contracts/v5/native_topology.go)
accepts exact field order and spelling with a 512-byte limit. It rejects
duplicate fields, unknown versions and trailing bytes. The sample below uses
synthetic values.

```json
{"schema":"syswarden.enforcement.v1","scope":"nft-input-ingress","captured_unix_ms":1800000000000,"generation":42,"input":"matched","ingress":"missing"}
```

The additional [v2 record](FORWARD_OBSERVATION.md#portable-forwarding-observation)
includes the forwarding result. Select the authorized format before reading
any bytes. Never combine fields from separate captures or use a shorter
record when the forwarding result was required.

The local capture clock starts before the read. A nonzero generation binds
all included layers to one kernel generation in the observed boot and namespace.
Zero is reserved for an unknown observation with all layers unknown. Neither
a generation nor the digest of a receipt authenticates a machine. The JSON
is a private local diagnostic. Never treat a line found in a log as an
authorized remote response.

- The [fleet projection](../../src/core/syswarden-core/alertview/topology.go)
  requires the selected fleet assessment at the exact read time, a current
  access decision and an ordered slot for every member. A zero digest with
  no bytes and zero time records a missing observation as `unknown`.
  Missing expected bytes, conflicts, substitutions and extra rows reject
  the page. A changed assessment requires a rebuilt selection.
- An authorized receiver must independently bind the original bytes, boot,
  namespace, node identity and epoch to an acquisition time lower bound on
  its trusted clock. For example, a collector can use the start of an
  authenticated request that requires a fresh read. Use the earlier of
  that bound and the reported capture for age. Arrival time cannot supply
  the bound. A future timestamp or missing bound cannot produce a match.
  A retry must retain the original bound.
- The [investigation terminal model](TERMINAL_ENFORCEMENT.md) and fleet
  projection are development components. There is no new web endpoint,
  authentication protocol, installed remote reader or automatic distribution.
  Reauthorize before delivery, discard previous data on denial and never
  display an old page as current after the permission deadline.

## Identify structural losses across a selection

The [fleet summary](../../src/core/syswarden-core/alertview/structure_linux_amd64.go)
requires a complete ordered selection and independent permission to read
the [v3 checks](NATIVE_ENFORCEMENT.md). It counts a node once even when
one absent table affects input, forwarding and declared rules. Inspect
each layer separately to locate the affected path. A local match cannot
clear an independent forwarding mismatch.

An explicitly empty slot counts as unknown for all four checks. A stale
receipt counts as stale throughout. Missing expected bytes, invalid
clocks or a changed pin withhold all counts. Repeat the read at the
earliest evidence or access deadline. No counts identify a node or prove
that packets reached or failed to reach an application.

### Check incomplete layers on affected nodes

Use `InspectStructure` only with independent authorization for the entire
[per-node review](FLEET_CONSOLE.md#locate-affected-nodes). A missing ingress
hook and an unknown declared check on the same node require two actions.
Compare the hook with the approved policy and request a new observation
of the declared rules. An unknown check cannot clear a known difference.
The review suppresses previous layer values after expiry and withholds
all results if any pin fails, even for an otherwise matching node.

Keep source-owned bans, expiry and shared administrator rules intact.
Verify actual controls and packet outcomes separately. No finding in this
view authorizes a repair or proves a block survived a reload or reboot.

## Local runtime claims

The Core firewall manager records failed or inconsistent set reads in its
diagnostics, even when it could refresh all four set handles. Its `Health()`
methods describe previous operations. Use a fresh read for current status.

The [local lifecycle reader](../../src/core/syswarden-core/network/runtime_lifecycle_manager.go)
checks each native observation against the start of the current inventory
request under the shared firewall lock. It rejects a delayed empty inventory,
a reader failure after collection and a claim that expires before return,
including claims beyond the displayed page. Local telemetry independently
checks the capture time and visible expirations before linking a snapshot
to the active registry. Both reads must finish in less than five seconds.
This limit rejects late results. It cannot interrupt a blocked kernel call.
An unavailable observation calls for a fresh read. Historical records retain
their original timestamps and remain readable.

These inventory checks cover local runtime claims. They cannot establish
hook topology, packet outcomes or HA peer status. A structural receipt
cannot supply an action outcome, a current control verification or permission
to mutate a host.

## Reproduce the component checks

Run these checks as an unprivileged user from the repository root with the
project toolchain. They use the [original vectors](../../testdata/contracts/v5-enforcement.json)
and the [forwarding vectors](../../testdata/contracts/v5-enforcement-forward.json).

```sh
GOMAXPROCS=2 go test -count=1 -p=1 -race -run 'AlertHealth|Topology|Enforcement|Forward|AuditCallerDeadline' \
  ./src/core/syswarden-cli/pkg/firewall ./src/core/syswarden-cli/cmd \
  ./src/core/syswarden-core/contracts/v5 ./src/core/syswarden-core/alertview \
  ./src/core/syswarden-tui/pkg/investigation
GOMAXPROCS=2 go test -count=1 -p=1 -race -run 'NativeRuntimeSnapshot|RuntimeLifecycleSnapshot|LocalRuntime|ActiveRuntimeClaim' \
  ./src/core/syswarden-core/firewall ./src/core/syswarden-core/network \
  ./src/core/syswarden-core/telemetry
```

The 500-member fixture checks completeness and clock handling in memory.
It establishes no deployed fleet capacity. Installed lifecycle, verified
packet outcomes, idle-time service monitoring outside the interactive viewer,
reboot recovery and release IVV remain open.

The live watcher also compares the last wall-clock observation before
launch with the launch itself, then with the start of the actual probe.
A reversal between those reads invalidates the reply even when the clock
has caught up by completion. A tick during a valid probe does not replace
the earlier comparison point.

## Explain a missing current block verdict

The private block review distinguishes an incomplete live observation,
an inconsistent sequence of timestamps, stale evidence, an elapsed
control lifetime and an unknown lifetime. These reasons describe only
a selected attempt whose records match all independently authorized pins.
A binding failure withholds the review, including the diagnostic.

For every gap, obtain a fresh observation from the approved verifier.
An elapsed lifetime alone proves neither removal nor continued enforcement.
Keep the historical outcome separate from the current state.

## Find the next control check

For a verified observation, `ReviewBlock` identifies every limit reached
at **Evidence valid until**. The first deadline wins, including ties.

| Limit | What to check |
| --- | --- |
| Observation age | Obtain a sample within the authorized maximum age |
| Report validity | Request a new report from the approved verifier |
| Block lifetime | Verify the current state for the same owner after the reported expiry |
| Attempt deadline | Obtain an observation taken at or after the approved attempt deadline |

An absence observation can reach its age or report limit. It has no
block lifetime. The attempt deadline applies to both presence and
absence measured before it. A later collection cannot refresh either
measurement. If a new check still shows the control, inspect ownership
and any renewal before considering cleanup.

Once verification lapses, the review withholds the
deadline and its causes. Investigate the current gap instead.

## Read the block timeline

Open **Timeline and deadlines** in a [private block review](FLEET_CONSOLE.md#private-block-details)
to see the recorded outcome, verifier observation, assessment and
applicable deadlines in UTC order. **Reached** and **Upcoming** refer
to the assessment instant. The [timeline](../../src/core/syswarden-core/alertview/block_history_linux_amd64.go)
groups exact ties and separates instants even one nanosecond apart.
The verifier collection timestamp stays private.

If the review ends first, confirm access before the next read. When
evidence expires, obtain a fresh observation. If the attempt deadline
and reported block expiry coincide, check for removal at or after
that instant. Neither deadline proves absence. An absent control has
no reported expiry. An unverified control has no current timeline.
A WAF report alone cannot supply this verification.

## Compare observation age and remaining time

The [timing projection](../../src/core/syswarden-core/alertview/block_timing_linux_amd64.go)
uses the same assessment time as the private control review. It reports
elapsed whole seconds since observation and rounds remaining intervals
down. The last fraction of a second reads **under 1s**. A review can end
before the evidence expires.

The observation age includes time from observation to verifier collection
and from collection to assessment. Both intervals round down separately.
Positive intervals shorter than one second read **under 1s**. Identical
timestamps give **0s**. Missing, out-of-order or noncanonical timestamps
withhold the timing projection. Collection cannot extend evidence validity.

**Outcome to observation** measures the earlier interval between the
recorded outcome and the verifier sample. For example, a sample taken
five seconds after the outcome and twelve seconds before assessment
has an age of twelve seconds. That first interval records a gap between
two timestamps. It cannot establish when a rule took effect or how
long it was active. A verified absence uses the same calculation.
An observation even one nanosecond before the recorded outcome cannot
verify that attempt. A later collection cannot correct the ordering.

Only a finite, effective control supplies a time to reported expiry.
That expiry must match or follow the evidence deadline. If the two times
match, the evidence limits must include the block lifetime. A disagreement
withholds the timing projection. Intervals longer than a day display
**over 24h** alongside the separate exact UTC expiry. A fresh absence
observation has its own age and evidence deadline. A gap has no timing
estimate. Check the control again to establish actual removal.

When both expiry and attempt deadline are available, the private review
also measures the difference between them. For example, a control due
to expire at 12:00:20 UTC precedes a 12:00:30 UTC attempt deadline by
10 seconds. Request a new observation at the earlier time. A later
expiry warrants checking ownership and any renewal. The difference
cannot establish how long packets were blocked or extend evidence
validity. An inconsistent comparison withholds the timing projection.

## Choose the next check by layer

In an authorized [fleet review](FLEET_CONSOLE.md#review-a-layer-across-nodes),
use **Compare policy** for a missing or mismatched component. Check the
input table and hook, device hooks and drop rules, forwarding chain or
declared input rules as indicated. Confirm the approved configuration,
ownership and shared dependencies before considering any repair.
Preserve administrator policy, independent services, active claims and
remaining lifetimes.

Use **Refresh evidence** for unknown or stale results. A single position
can require a policy comparison for forwarding and a fresh observation
for declared rules. An expired sample supplies no previous findings.
Obtain a new measurement from the approved collector. A match still
requires a separate check of packet outcomes.

The [layer tests](../../src/core/syswarden-core/alertview/structure_layers_linux_amd64_test.go)
exercise mixed, expired and absent observations under a fixed clock.
These read-only lists authorize no changes. Native reconciliation,
packet tests and persistence across reload and reboot remain open.

### Count distinct affected positions

Use [Review by task](FLEET_CONSOLE.md#review-by-task) to avoid counting
a position twice. For example, a forwarding mismatch and an unknown
declaration on the same node need both checks. A second node with an
expired receipt needs a refresh only. This selection has two affected
positions even though the layer lists contain more entries.

The [synthetic checks](../../src/core/syswarden-core/alertview/structure_steps_linux_amd64_test.go)
also verify that an expired mismatch cannot enter a policy comparison
and that a missing receipt cannot establish a missing rule. Matching
positions stay out of these lists. Use a separate, fresh control
observation for a particular address and owner.

### Read layer coverage

For each layer, **assessed** counts matches, missing components and
mismatches across the same selected nodes. A missing component calls
for a policy comparison. The other positions need a new measurement.

| Evidence gap | Next check |
| --- | --- |
| Without a receipt | Check the collector report and the permission to acquire a firewall sample. |
| Expired | Request a fresh observation. Discard the old layer findings. |
| Inconclusive | A current receipt left this check unknown. Review access and dependencies for that layer. |

For example, one matched forwarding chain, one mismatch and one absent
receipt give two assessed nodes out of three. Only one matched. Neither
the assessed count nor the match establishes packet delivery. The
[coverage tests](../../src/core/syswarden-core/alertview/structure_coverage_linux_amd64_test.go)
keep these outcomes separate without extending the review deadline.

### Review all checks for one position

In **Next checks**, read **Compare with approved policy** and **Obtain
fresh evidence** together. A forwarding mismatch can require comparison
while an unknown declaration requires a new measurement. A missing input
table can put input, forwarding and declared rules on the comparison
list at one position. Verify the shared dependency before considering
a change. These lists authorize no repair.

An absent or expired receipt puts all four layers on the refresh list.
A matching layer needs neither step in this review. Check actual packet
outcomes separately. The [position checks](../../src/core/syswarden-core/alertview/structure_steps_linux_amd64_test.go)
use the same selected observations and deadline as the layer totals.

In [Review by task](FLEET_CONSOLE.md#review-by-task), look for the
reason for refreshing a position. **Expired receipt** means the old
results are unusable. **Inconclusive checks** means a current receipt
left at least one layer unknown. Keep any known differences on the
comparison list. For **No receipt**, check collection of the firewall
sample. If the collector report itself is missing, check that first.
The [position tests](../../src/core/syswarden-core/alertview/structure_coverage_linux_amd64_test.go)
distinguish a missing receipt from four inconclusive checks even though
both require a new observation of every layer.

### Separate missing components from mismatches

Read **Missing**, **Mismatched** and **Refresh** together in an
authorized [task list](FLEET_CONSOLE.md#review-by-task). If the ingress
table is missing, forwarding differs and the declaration check is
unknown, the node counts once under **Missing** in the overview.
Compare ingress and forwarding with the approved deployment and
obtain a fresh reading for declared rules. All three tasks still apply.
The [synthetic comparison](../../src/core/syswarden-core/alertview/structure_differences_linux_amd64_test.go)
checks that expired findings cannot enter either comparison list.

## Read the firewall capture age

For an affected node in an authorized [recorded review](FLEET_CONSOLE.md#compare-firewall-and-node-ages),
compare the age of the firewall capture with the age of the node report's
observation. Each age ends at fleet assessment. For example, a firewall
capture 280 milliseconds after the challenge followed by 720 milliseconds
to collection is already 720 milliseconds old if assessed at collection.
A simultaneous node observation has age zero. Neither proves traffic
was blocked.

The [interval calculation](../../src/core/syswarden-core/alertview/structure_timing_linux_amd64.go)
uses the earlier challenge boundary and the first deadline for access or
evidence. It rounds elapsed and remaining intervals down to milliseconds.
A positive fraction below one millisecond reads **under 1ms**. The age of
the capture excludes the interval before it began. The review deadline
still accounts for that interval. Out-of-order or expired evidence cannot
supply a current timing estimate. Obtain a fresh observation before
drawing conclusions about present enforcement or planning recovery.

**First timestamp** identifies the earlier recorded measurement. **Time
apart** gives the interval between them. The viewer compares the original
times before rounding, so two ages displayed as one second can still
be less than a millisecond apart. **Same timestamp** means the recorded
times coincide. It cannot establish a single atomic check.

Read **Node observation to collection** alongside **Capture to
collection**. A long wait after one measurement can explain why it
looks older even though the same collector received both. The
[interval tests](../../src/core/syswarden-core/alertview/structure_ages_linux_amd64_test.go)
check both orders and reject measurements outside the challenge.

### Locate the longer part of capture age

Compare **Capture to collection** with **Collection to assessment**.
For example, a capture that spent 700 milliseconds awaiting collection
and another 100 milliseconds awaiting assessment has aged 800 milliseconds.
The first interval was 600 milliseconds longer. Check collection timing
before looking at the assessment schedule. This comparison alone cannot
identify the cause of the delay.

The [interval tests](../../src/core/syswarden-core/alertview/structure_waits_linux_amd64_test.go)
distinguish equal positive intervals from zero elapsed time and a
difference of one nanosecond. Time before capture stays outside both
intervals. It still consumes the original firewall window.

### Compare all three stages

**Longest stage at this position** compares the wait from challenge
to capture with the two intervals that make up capture age. For
example, a 20-second wait for capture followed by one second to collect
and one second to assess gives a capture age of two seconds. Check
the measurement schedule first. This timing alone cannot establish
why the capture took longer or whether a packet was blocked.

The [stage tests](../../src/core/syswarden-core/alertview/structure_stage_linux_amd64_test.go)
preserve every exact positive tie and distinguish waits one nanosecond
apart. **No elapsed time** means all three intervals were zero. A
comparison cannot extend the review deadline.

### Check how much of the firewall window was used

**Time used in the 30s firewall window** includes the wait from the
trusted challenge to capture. In the example above, assessment consumes
one second even though the capture age is 720 milliseconds. The clock
starts at the challenge rounded down to the millisecond.

**Firewall observation due** marks an affected position when that
30-second window ends exactly at the [review deadline](FLEET_CONSOLE.md#identify-the-first-review-deadline).
Obtain a new measurement before relying on the structure again.
Another limit can end the review sooner. A short review by itself
cannot establish a firewall failure. The [boundary tests](../../src/core/syswarden-core/alertview/structure_cutoff_linux_amd64_test.go)
distinguish exact ties from submillisecond differences.
