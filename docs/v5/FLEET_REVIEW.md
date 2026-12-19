# Review fleet alerts, evidence gaps and optional integrations

This development guide covers Linux AMD64. The terminal reader and the
private APIs have different audiences. A display grant does not grant
permission to export individual events, change a host or install software.

## Follow an uncertain event

1. Open the [fleet summary](FLEET_ALERT_SUMMARY.md#investigate-uncertain-severity).
   Compare the layer summary with the severity gaps under the same filters.
   A stale receipt can have a known rating. A fresh event can have a missing
   rating. Inspect source coverage separately.
2. Review [consecutive file comparisons](INTEGRITY_HISTORY_REVIEW.md)
   when timing matters. Obtain all required grants together. A file that
   matches before and after a gap may still have changed during that gap.
3. Compare the [compiled action and tracking window](SIGNATURE_INVENTORY.md#compiled-actions-and-tracking-windows)
   with the effective configuration. The counter resets on a trigger.
   A matching action or threshold cannot establish a packet outcome.
4. On an authorization failure discard the view. Preserve the original
   signed journal, approval and evidence. Resolve the audience and exact
   inputs again before retrying. No comparison starts a response.

## Check optional work separately

- Review [origin reservations](FEED_ACQUISITION.md#reserve-one-origin-before-transport)
  before a fleet publisher retries. An outstanding request blocks every
  source in the same scope until its outcome is reconciled.
- Recheck both [country lists](COUNTRY_PROVIDER_REVIEW.md) against the
  same independently verified inputs and the current time.
- Compare [SSH transport evidence](SSH_HYBRID_REVIEW.md) with the effective
  daemon configuration for every hop. Keep the independent access path.
- Follow the [Wazuh operator guide](WAZUH_AGENT.md) for a separate opt-in.
  If recovery records change, preserve them and investigate before continuing.

The development changes do not activate any optional provider, introduce
a network service or change the release version. A component result covers
only its stated scope. Native validation and protected release IVV remain
separate.

## Remaining acceptance

| Issue | Component result | Outstanding work |
| --- | --- | --- |
| #223 | A separate authorization is required to disclose the reasons behind uncertain ratings to an aggregate consumer. | Verify deployment roles, operator boundaries and private output custody. |
| #224 | Six severity states remain distinguishable without changing existing v1 or v2 page encodings. | Exercise mixed-version readers and producer migrations. |
| #225 | The history reader rejects repeated native integrity events and skipped comparisons. | Verify sustained load, retention and storage failure on installed systems. |
| #226 | Each private comparison rechecks the approved baseline and the exact native source set. | Test installed renewal, revocation and key rotation. |
| #227 | The restart fixture locates overflow, incomplete scans and drift in consecutive intervals. | Measure native loss, scan budgets and package activity. |
| #228 | Two to four authorized comparisons retain whole-window and interval evidence separately. | Correlate live sources and verify independent consumer agreement. |
| #229 | A changed native source inventory fails even when missing-source counts agree. | Evaluate kernel support and real loss. Optional eBPF remains deferred. |
| #230 | Intent and recovery reject changed approval data at the first observed callback boundary. | Test durable leases, interruption and recovery after power loss. |
| #231 | Block, isolation and quarantine reviews stop on changed evidence. | Test effects, independent access, expiry and rollback on installed systems. |
| #232 | Private signing and verification snapshot the evidence, trust and key or proof inputs. | Validate operational key custody, export privacy and installed verification. |
| #233 | The aggregate reader repeats the extra disclosure decision on each peer authorization check. | Exercise enrollment, authentication, rotation and partition recovery. |
| #234 | Keyboard users can switch between event totals and severity gaps while retaining their selection. | Test installed rendering, keyboard accessibility and sustained latency. |
| #242 | All 78 compiled action profiles are checked. The 32 tracking rules use their effective windows for cleanup and counting. | Measure positive recognition, source attribution and native effects on an approved corpus. |
| #255 | Layer totals distinguish rating gaps from receipt age. Text and interactive filters share the same selection. | Verify live ingestion, broader taxonomy and the eight-hour workload. |
| #315 | Aggregate consumers can request authorized counts without individual event identifiers or times. | Validate service integration, browser access, roles, audit and load. |
| #337 | First-install recovery files remain open and are checked by identity across callbacks on both package families. | Test installed unprivileged interference, mount changes and restart behavior. |
| #453 | The MaxMind preview is recomputed for both directions and rejects edited or expired data. | Authenticate licensed input, decode MMDB and verify activation and rollback. |
| #454 | The SSH route review compares each hop with a separate effective daemon configuration. | Establish evidence freshness, actual negotiation, client compatibility and recovery. |
| #455 | Competing acquisitions share a revision and cooldown. A local HTTP test counts requests across handoff. | Provide durable authenticated storage, cross-process fencing and validated production transport. |
| #541 | The optional Wazuh 5 preview rechecks admission before returning a plan digest and preserves record identity through execution. | Verify service startup, enrollment, delivery and the three removal paths independently after reboot. |
