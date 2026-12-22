# Investigate a change without losing the coverage gaps

This development guide covers Linux AMD64. The reader shows the history
that was authorized for one page. It cannot establish the state of a running
firewall. Begin with the collector gaps, then check the alert distribution
and the evidence behind the selected incident.

## Summarize the visible alerts

In the [triage view](FLEET_TRIAGE.md), press `o` for the layer summary.
Press `o` again or Esc to return to the same view. Navigation does not move
the selection behind the summary. Severity, receipt window, stale receipts,
L4/L7 and reset still work. An expired or revoked page cannot be restored by
changing the view.

For the source-only reader, follow the [private delivery procedure](FLEET_TRIAGE.md)
and pass the page and its independent grant on separate descriptors.
The example requires the v2 grant that authorizes source coverage.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage --summary \
  < "${PRIVATE_PAGE:?}" 3< "${PRIVATE_GRANT:?}"
```

With a v1 page and its own v1 grant, omit `--coverage`. Add
`--stale-only --severity=high --window=5m --l4-l7` to select stale high
severity receipts in the last five receipt minutes on L4 and L7. These
filters narrow the page after verification. They cannot change peer or
source totals. The summary omits receipt details. Treat the entire output
as private, including an empty selection.

The [four-event fixture](../../src/core/syswarden-core/alertview/testdata/triage-coverage.json)
has two peers, one collector gap and one deferred assessment. The unfiltered
view contains the following nonempty rows.

| Layer | Events | Stale | Critical | High | Medium | Low | Info | Uncertain |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| L4 | 2 | 1 | 0 | 2 | 0 | 0 | 0 | 0 |
| L7 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |

The two L4 observations share a group. Both count. Stale counts a subset
of receipts. The L7 rating is partial, so the exact critical count stays
zero. A missing, partial or stale layer goes into the separate uncertain
row. No row implies a unique client count, an attack rate or a block.

The [aggregate API](../../src/core/syswarden-core/alertview/summary_linux_amd64.go)
requires a complete coverage grant plus explicit summary permission. Its
scope is the whole authorized page. It drops event and peer identifiers,
bucket references and individual receipt times. Resolve current rights on
every read. Keep the assessment deadline separate from the page deadline.
If the former expires first, withhold its source counts. If the latter
expires, discard the whole view. There is no HTTP service in this change.

## Focus on one layer

Press a number from `2` through `7` to select an exact layer. Press `u` for
uncertain layers. This includes partial, stale, missing, unavailable,
rejected and not applicable classifications. A partial L4 observation
appears under `u`. An exact L4 observation with a partial severity appears
under `4`. Neither selection requires an IP address.

The fleet line shows the active layer selection. The same keys work in the
event list, details and both summary tables.

* Press the active number or `u` again to show all layers while keeping
  the other filters.
* Press `t` for exact L4 and L7 together. A second press restores the
  previous layer choice. A number or `u` chooses a new layer directly.
* Press `x` to clear every filter. A hidden event regains focus if it
  remains on the authorized page and you have not selected another group.

In the standalone reader, choose one of `--layer=L2` through `--layer=L7`,
`--layer=uncertain` or `--l4-l7`. Repeated or conflicting layer options
fail without displaying the page. Omit the layer option for all layers.

On the four-event fixture, isolate the stale high severity L4 receipt
in the last five minutes.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage --summary \
  --layer=L4 --severity=high --window=5m --stale-only \
  < "${PRIVATE_PAGE:?}" 3< "${PRIVATE_GRANT:?}"
```

The equivalent keys from a fresh page are `4`, `s` twice, `w` twice,
`r` and `o`. The table shows one matching event, one stale receipt and
one high rating. Shortening the window to one minute excludes that
receipt at the cutoff. The collector gap and deferred assessment remain
visible even when no events match.

## Investigate uncertain severity

Press `g` to see why ratings are uncertain. Switch directly between
`g` and `o` to compare the two tables. Press the active key again or Esc
to return to the same selection. In the source reader, choose
`--severity-gaps` in place of `--summary`. For example, restrict the
display to uncertain ratings on known L4 and L7 events.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage \
  --severity-gaps --severity=uncertain --l4-l7 \
  < "${PRIVATE_PAGE:?}" 3< "${PRIVATE_GRANT:?}"
```

In the four-event fixture, this leaves one partial L7 rating. Removing
`--l4-l7` also shows one unavailable L2 rating. The two high L4 ratings
contribute zero severity gaps, even though one receipt is stale.

Each row's **Total** equals the **Uncertain** column for that layer under
the same filters. Partial and stale ratings each count once, without
revealing the underlying rating. Missing, unavailable, rejected and
not applicable retain their own columns. The uncertain layer row includes
all layers without an exact classification. Receipt age, collector gaps
and native source coverage are independent of these six counts. A zero
total can also mean no events matched the filters.

Both readers derive the counts from already authorized event fields on
the canonical v1 or v2 page. The wire formats and private descriptor
requirements stay the same. Only v2 can show source coverage. The trusted
launcher must check the intended audience and current rights before each
delivery. On revocation, discard the view and any saved output.

For an aggregate consumer, `ReadSeverityGaps` requires the full
`SummaryGrant` and an explicit `AllowSeverityGaps` decision on both
authorization checks. The ordinary `ReadCoverageSummary` keeps the six
states combined. The extended result includes that same whole-page
summary and a matching `SeverityGaps` entry for each row. Neither grant
authorizes export. Even a single count can be sensitive in a small group.

## Authorize a filtered aggregate

For private aggregate consumers, use
[`ReadFilteredSummary`](../../src/core/syswarden-core/alertview/summary_filter_linux_amd64.go)
with a `SummaryQuery`. The trusted resolver must independently approve
the exact query for this viewer and page. Require `AllowFilteredSummary`
in addition to the complete summary grant. Set `SeverityGaps` in the
query only for a breakdown with explicit `AllowSeverityGaps` permission.
Both checks must agree on every query field. Discard the result on
denial, expiry, revocation or a change to the authorized population.
Limit repeated queries that could identify individual observations by
comparing counts.

| Query field | Accepted selections |
| --- | --- |
| `Layer` | `L2` through `L7`, `L4/L7` or `uncertain` |
| `Severity` | `critical`, `high`, `medium`, `low`, `informational` or `uncertain` |
| `Window` | A Go duration of one minute, five minutes, one hour or 24 hours |
| `StaleOnly` | True selects stale receipts regardless of rating quality |

Leave a field at its zero value for no restriction on that dimension.
Choose at least one filter. For an unfiltered page, use the existing
whole-page readers. Receipt windows include the complete page read
second and exclude the complete cutoff second. The returned query
describes the event counts. Peer coverage and deadlines remain those
of the full verified page. These permissions grant no export or response
authority. Terminal readers continue to require their own private page
and descriptor grants.

## Compare signed observations

The [comparison API](../../src/core/syswarden-core/incident/integrity_pair_linux_amd64.go)
requires a stable read lease, two independent [display grants](INTEGRITY_PAGE.md)
and explicit permission to compare them. Resolve both from the same clock
reading on every callback. Supply the original journal, separate evidence
for each selection and both private proofs. Each point must pass its own
signature, trust, file comparison and incident replay checks.

Both selections must describe the same journal commitment, approved
baseline, node epoch, incident and audience. Pass them in increasing journal
sequence order. Discard both on any failure or when the earliest display
deadline is reached. The comparison does not expose a wire format.

In the [restart exercise](INCIDENT_GAPS.md), sequence 10 matches the
baseline and sequence 11 has one content change. Both preserve one overflow
signal and one incomplete comparison. Count these signals once for the
shared window. There is no evidence for the contents of the missed interval.

For [response recovery](RESPONSE_INCIDENT.md), keep authorization separate
from the observation. The reader snapshots the bounded plan, approval,
journal inputs and signature material. If a callback reuses those buffers
with different contents, the reader refuses the result. A changed input also
prevents a new intent from being written. Never retry a host action based on
an acknowledgement diagnostic alone.

## Check the supporting inputs

| Question | Review |
| --- | --- |
| Did an ordinary request trigger a rule? | Check the [catalog controls](SIGNATURE_INVENTORY.md#benign-controls) before attributing an event. |
| What does the country assignment mean? | Review [decoded country data](COUNTRY_PROVIDER_REVIEW.md) independently of the embedded allocation snapshot. |
| What key exchange did each hop report? | Compare [SSH capabilities and negotiated results](SSH_HYBRID_REVIEW.md). Authentication is a separate decision. |
| Can a publisher check a feed again? | Check the [shared cooldown and cache](FEED_ACQUISITION.md) before considering a request. |
| Did the package operation leave a matching result? | Follow the [Wazuh recovery checks](WAZUH_AGENT.md) before any enrollment decision. |

## Remaining acceptance

| Issue | Component result | Outstanding work |
| --- | --- | --- |
| #223 | Require independent approval for the precise filters and any severity breakdown. | Review audience, repeated queries and role boundaries with the deployed identity provider. |
| #224 | Preserve both canonical page formats and keep qualified layer and severity claims separate from exact values. | Verify compatibility with other consumers and released schema migrations. |
| #225 | Replay two independent proofs against one authenticated journal window and require increasing sequence numbers. | Verify sustained load, retention and storage interruption on installed systems. |
| #226 | Require the same independently approved baseline, node epoch and file count for both comparisons. | Exercise approval renewal, revocation and key rotation through an installed lifecycle. |
| #227 | Compare the first match after restart with later drift without hiding missed observations. | Measure real kernel drops, scan budgets and native package activity. |
| #228 | Bind both observations to the same incident and keep conflicting or missing evidence on each side. | Correlate live inputs and validate agreement across installed consumers. |
| #229 | Keep expired native assessments and deferred observation separate from event counts. | Assess native loss and kernel support in the deployment matrix. Optional eBPF remains deferred. |
| #231 | Reject changed plans, evidence and signer inputs during intent and acknowledgement checks. | Exercise actual effects, access preservation, expiry, rollback and power loss for all three playbooks. |
| #233 | Recheck peer membership and refuse filtered counts when the peer revision or even a hidden event changes. | Verify mutual authentication, re-enrollment, key rotation and network partitions. |
| #234 | Select one layer from any triage view and restore the prior selection after L4/L7 review and refresh. | Measure installed accessibility, keyboard behavior and end-to-end rendering latency. |
| #242 | Exercise 156 benign cases across 78 rules and correct two CMS prefix collisions. | Qualify the broader corpus, attribution, false positives and enforcement under an approved test plan. |
| #255 | Combine exact or uncertain layers with severity, receipt age and window filters while preserving source gaps. | Validate live ingestion, the full taxonomy and sustained eight-hour behavior. |
| #315 | Return the authorized query with the matching counts, withholding individual identifiers and receipt times. | Integrate the service, account roles, browser, audit trail and load tests. |
| #453 | Preview both country policy directions against one pinned, decoded generation. | Authenticate and decode licensed MMDB data, then test updates, activation and rollback. |
| #454 | Check per-hop SSH offers and reported negotiation, separating key exchange from authentication. | Collect trusted evidence, validate client compatibility and test activation and access recovery. |
| #455 | Model conditional reads, retained content and shared retry limits without network access. | Verify publisher fencing, persistent checkpoints, live transport and authorized activation. |
| #541 | Check the installation request again before recording the Wazuh result and verify both records after the last callback. | Test real service health, enrollment, delivery, reboot and independent removal paths. |
