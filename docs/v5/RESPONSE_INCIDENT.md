# Which incident led to this response?

This Linux AMD64 development path connects a signed response proposal to
one historical decision in a bounded journal window. It records an intent
and can explain an attempt after the writer exits. It does not activate a
rule, isolate a host, move a file or install a command.

Consider two evaluations with the same verdict. A reviewer selects one of
them. Substituting the other must change the incident digest even if the
screen would look identical. If the selected decision is unavailable, the
reader refuses the link. If an unrelated expected source is missing, the
reader reports the gap alongside the selected decision.

## Prepare a proposal

1. Authorize the private journal read independently of the response.
   Hold a lease over immutable inputs. Obtain the expected node and epoch,
   both continuity anchors, authorized checkpoint key, replay limits,
   required sources, relation and evaluation pins and original documents
   from protected storage. Derive none of these from an untrusted display.
2. Run [`ResponseBasis.Replay`](../../src/core/syswarden-core/incident/response_basis_linux_amd64.go).
   It uses one locked publication read for the window and receipt, then
   authenticates the selected event and policy decision. The digest binds
   the receipt, signer, selection, sorted replay plan, supplemental document
   hashes with multiplicity, reviewed facts and evaluation time. Reordering
   inputs preserves the digest. Replacing a document or adding a duplicate
   changes it. Missing sources and degradation describe the window.
   Evaluation, missing claim and contradiction counts describe the incident.
3. Review the exact incident ID and digest, node, epoch and policy digest
   in the [signed plan](RESPONSE_PLAYBOOKS.md). Review target, ownership,
   preserved access, rollback and approval independently. An evaluation
   cannot select a target, authorize a change or demonstrate causation.
4. Sign and approve the plan using separate authorities. Store the plan
   and incident digests independently. Use
   [`BeginForIncident`](../../src/core/syswarden-core/response/linked_linux_amd64.go)
   under the existing exclusive execution lease. The resolver must check
   authority, revocation, ownership and current time on both calls. A
   change to any input invalidates the lease. A clock reversal or crossing
   the inspection's Unix second requires a fresh inspection. A receipt,
   evaluation or checkpoint dated after plan issuance prevents the link.
   These are declared timestamps, not independent proof of wall clock time.
5. On success, preserve the pending receipt and protected head. Follow the
   [transaction procedure](RESPONSE_INVESTIGATION.md#record-one-attempt)
   for each authenticated observation. On an uncertain write, preserve
   the log and reconcile it before doing anything else. Never fall back to
   the older unlinked path on failure.

The profile uses existing plan fields and leaves older review formats
unchanged. A digest that cannot be reconstructed cannot be upgraded by
matching only a verdict, a name or the latest event.

## Investigate a lost acknowledgement

For an incident-linked attempt, call `IncidentReview.InspectAcknowledgement`.
Resolve `RecoveryAccess` independently before and after the read under one
immutable lease. Include the redacted capsule for the protected prefix and
the exact proposed observation. The signed plan, approval, journal, current
peer selection and disclosure grant must all verify. A restart can leave
`Selection.History` empty for this diagnostic only. Any supplied receipt
must still match the verified prefix. See the [two possible results](INCIDENT_GAPS.md#did-the-writer-finish-recording-the-observation).
Do not fall back to the unlinked reader when verification fails.

For an unlinked attempt with the original protected receipt, use
[the read-only diagnostic](RESPONSE_INVESTIGATION.md#review-after-an-interruption)
to distinguish an unchanged prefix from a complete append. A partial write,
unexpected record or head disagreement requires independent reconciliation.
Do not retry an action, truncate a log or promote a review receipt into
permission to append.

With a verified head, obtain the current peer selection and a separate
redacted review grant. Supply the original request, protected head,
approval and capsule digests, independently pinned incident and plan,
journal inputs and [capsule trust](EVIDENCE_CAPSULE.md) to
`IncidentReview.Read`. The reader verifies the ledger and redacted capsule
before reopening the journal. It rechecks the grant and peer selection
before returning a view. Keep the journal, plan, approval, capsule root and
capsule signer keys separate. Withdraw the grant on any input change.

Only the private, short-lived `syswarden.response-incident.v1` display
leaves this reader. Send the exact digest and authorized selection through
an independent trusted channel. Never export the frame as a signed proof.
The [CLI renderer](../../src/core/syswarden-cli/pkg/incidentreview/response.go)
requires scope, subject and revision. The
[terminal view](../../src/core/syswarden-tui/pkg/investigation/linked.go)
reconstructs the subject from the selected row. Open the detail and press
`e` to toggle an attached view. Invalidate the view immediately on revocation.

In the [synthetic example](../../testdata/contracts/v5-response-incident.json),
the policy decision says `block`, one source is missing and the response
history says `verified`. The observation is redacted. A reviewer cannot
infer either complete evidence or active protection from this display.

## Reproduce the checks

From the repository root on Linux AMD64, use an unprivileged account and
a private temporary directory on a supported local filesystem.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  ./src/core/syswarden-core/incident \
  ./src/core/syswarden-core/response \
  ./src/core/syswarden-core/capsule \
  ./src/core/syswarden-cli/pkg/incidentreview \
  ./src/core/syswarden-tui/pkg/investigation
```

The [writer test](../../src/core/syswarden-core/response/interruption_linux_test.go)
exits a child after a synchronized append and before receipt delivery.
It covers 15 transitions for each network playbook and six for quarantine.
Three separate truncated copies per transition model 108 incomplete writes,
including a missing final newline. The parent checks exact bytes, independent
heads, both evidence disclosures and refusal to append twice. This models
process exit and short writes using synthetic observations. It does not
simulate power loss during synchronization or validate real host changes.

## Remaining acceptance

| Issue | Component evidence | Still required |
| --- | --- | --- |
| [#225](https://github.com/duggytuxy/syswarden/issues/225) | Locked signed window, receipt and truncation refusal | Native durability, retention and capacity tests |
| [#228](https://github.com/duggytuxy/syswarden/issues/228) | Selected decision, timeline, substitutions and visible gaps | Live source correlation and independent quality checks |
| [#230](https://github.com/duggytuxy/syswarden/issues/230) | Pending intent, grant changes and interrupted append reconciliation | Real write and sync interruption, lease integration and recovery access |
| [#231](https://github.com/duggytuxy/syswarden/issues/231) | All three signed playbooks linked to the selected incident | Native effects, expiry, preserved access and authorized restoration |
| [#232](https://github.com/duggytuxy/syswarden/issues/232) | Redacted capsule, current selection and two independent display adapters | Operational custody, installed readers and export privacy validation |

These checks contribute component evidence only. Release IVV remains open.
