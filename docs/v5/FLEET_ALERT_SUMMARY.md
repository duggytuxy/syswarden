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
| #225 | Replay two independent proofs against one authenticated journal window and require increasing sequence numbers. | Verify sustained load, retention and storage interruption on installed systems. |
| #226 | Require the same independently approved baseline, node epoch and file count for both comparisons. | Exercise approval renewal, revocation and key rotation through an installed lifecycle. |
| #227 | Compare the first match after restart with later drift without hiding missed observations. | Measure real kernel drops, scan budgets and native package activity. |
| #228 | Bind both observations to the same incident and keep conflicting or missing evidence on each side. | Correlate live inputs and validate agreement across installed consumers. |
| #229 | Keep expired native assessments and deferred observation separate from event counts. | Assess native loss and kernel support in the deployment matrix. Optional eBPF remains deferred. |
| #231 | Reject changed plans, evidence and signer inputs during intent and acknowledgement checks. | Exercise actual effects, access preservation, expiry, rollback and power loss for all three playbooks. |
| #233 | Recheck peer membership, source authorization and aggregate disclosure at delivery. | Verify mutual authentication, re-enrollment, key rotation and network partitions. |
| #234 | Add keyboard access to the layer summary while retaining event focus and expiry checks. | Measure installed accessibility, keyboard behavior and end-to-end rendering latency. |
| #242 | Exercise 156 benign cases across 78 rules and correct two CMS prefix collisions. | Qualify the broader corpus, attribution, false positives and enforcement under an approved test plan. |
| #255 | Provide the same filtered L2 to L7 totals and uncertain classifications in both readers. | Validate live ingestion, the full taxonomy and sustained eight-hour behavior. |
| #315 | Add a separately authorized aggregate that omits individual identifiers and receipt times. | Integrate the service, account roles, browser, audit trail and load tests. |
| #453 | Preview both country policy directions against one pinned, decoded generation. | Authenticate and decode licensed MMDB data, then test updates, activation and rollback. |
| #454 | Check per-hop SSH offers and reported negotiation, separating key exchange from authentication. | Collect trusted evidence, validate client compatibility and test activation and access recovery. |
| #455 | Model conditional reads, retained content and shared retry limits without network access. | Verify publisher fencing, persistent checkpoints, live transport and authorized activation. |
| #541 | Check the installation request again before recording the Wazuh result and verify both records after the last callback. | Test real service health, enrollment, delivery, reboot and independent removal paths. |
