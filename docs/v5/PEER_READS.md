# Bounded reads of selected collector reports

The [peer reader](../../src/core/syswarden-core/peerread/) is an inactive
component for [#233](https://github.com/duggytuxy/syswarden/issues/233).
It reads [collector snapshots](NODE_SNAPSHOT.md) downstream of admission.
It opens no connection, discovers no peer, provisions no credential and has
no mutation interface. Existing standalone protection, HA and BunkerWeb
operations remain independent.

## Authority at both ends of a refresh

Create one `Reader` per viewer and registry lineage. Supply a trusted local
clock, a current authorization lookup, a fixed collector read adapter and
an explicit positive timeout. The clock and authorization lookups must be
bounded local operations. The adapter receives only a context and the exact
authorized cluster, node and epoch. Its result has two byte strings containing
the collector document and its detached signature.

The local authority authenticates the viewer, approves disclosure of **every
field** to that viewer and selects the complete ordered population. A grant
for fewer fields cannot use this projection. Its scope reference must bind
the viewer, permissions and population. It independently supplies the
expected [registry continuity](NODE_REGISTRY_CONTINUITY.md), the corresponding
[registry snapshot](NODE_REGISTRY_STORAGE.md), a dedicated collector key and
validity interval, the report age limit and a positive trust revision. It
also pins the exact committed report ID, canonical SHA-256, collector ID,
sequence and original challenge issuance time for each selected report.
A member without a selected report has an empty selection, zero sequence
and zero challenge time. The adapter never establishes these expectations.

Before acquisition and again before projection, the reader checks the active
checkpoint, active membership, exact epochs, unique authorized identities,
key separation, grant interval and [inventory constraints](NODE_STATE_INVENTORY.md).
It rejects a clock rollback, decreasing checkpoint or revision, changed
checkpoint at the same sequence, or a switch of authority or lineage.
Advance the trust revision when changing the grant, key, checkpoint or ordered
membership. A valid revision change discards the cache. An invalid or changed
authority during a read withholds the entire result and clears the cache.
Keep the inventory visibly unavailable on such an error. When only a selected
report changes during acquisition, that member gets `selection_changed` while
the other authorized observations remain available.

For consecutive registry checkpoints, the reader compares the successor's
predecessor digest with the last accepted checkpoint and requires a new
checkpoint ID. This also applies during [collector key rotation](../../src/core/syswarden-core/peerread/reader_test.go).
A matching new grant and signature cannot resolve a conflicting transition.
Keep the view unavailable and reconcile the independent registry history
before refreshing. The reader keeps its previous checkpoint and drops the
cache. The authority must still verify the complete transition history,
including intermediate checkpoints the reader did not observe.

## Signed collector selection

The component uses a separately provisioned ECDSA P-256 collector read key
in canonical 91-byte SPKI DER. A key digest matching a registered node
transport or producer key is refused. The local authority also owns
purpose separation from other key stores, proof of possession, rotation,
revocation and secure delivery of that public key.

The development signing input is the ASCII string `syswarden.peer-read.v1`,
one zero byte and compact Go JSON of the two fields `Trust`, then `Peer`, in
the [declared struct order](../../src/core/syswarden-core/peerread/authorization.go).
Use UTC times, duration in nanoseconds, the fixed key byte array and no final
newline. Verify the ASN.1 DER signature over SHA-256 of that input. The
selection in those bytes binds the exact document digest. The received bytes
and the strict decoder's canonical re-encoding must both match that digest.
The shared projector independently checks schema, collector, report ID,
identity and timestamps. This component format needs independent vectors
and review before any interoperability or network use.

An authenticated statement establishes which collector selected the report.
A compromised collector or producer can still assert false observations.
This component presumes independently verified admission, challenges and
durable receipts under the [fleet admission design](FLEET_ADMISSION_ADR.md).
It provides no mTLS, enrollment, producer signature verification or durable
sequence allocation. A viewer may skip intervening committed reports.
Admission remains responsible for ensuring contiguous committed sequences.

## What a row means

`Row.Entry()` returns an independent point-in-time inventory entry and
rejects an uninitialized row. Display the effective state alongside every
reported value. Keep the original source qualifier available in details.
The agent observation and clock quality never alter trusted collector time.
The schema supplies no HA role. Show that role as unknown until separately
authorized evidence exists. No row proves current protection or authorizes
an operation.

| Condition | Display |
| --- | --- |
| Newly selected current report | `present` with its exact collector reachability, including an explicit outage |
| Authenticated expired report | `stale` with historical values and unknown current reachability |
| Disconnect, timeout or busy adapter with an exactly matching cached selection | `stale` and `Cached()` true, including when the original document has time left |
| Identical committed retry | Historical cache only, marked `replay`. Without that cache, reject the replay |
| Missing selection or disconnected source without eligible cache | `unavailable` with unknown reachability |
| Substitution, ambiguous adapter failure, invalid signature, malformed input or sequence conflict | `rejected` with no selection, timestamps or reported values |

Freshness begins at the original challenge. Collection cannot precede it or
be in the future. `CurrentUntil()` is the earliest of document expiry,
challenge time plus the configured age limit, and authority expiry. The
endpoint is exclusive. Noncurrent rows return a zero deadline. Never refresh
collection time on delivery. Refresh the authorized projection for another
read or export and discard withdrawn views. A returned value cannot detect
later revocation by itself.

The reader remembers the latest accepted sequence and selection per identity,
including across trust changes. For that identity a new statement must advance
the sequence and challenge time and change the snapshot ID. A changed selection
at the same sequence is refused. An epoch replacement has its own identity.
With `New`, these checks last only for the reader lifetime. For restart,
use [recorded reads](#resume-with-private-replay-history) with independent
custody and a current authorization source.

When an accepted authority lookup withdraws or changes one selection,
the reader immediately discards that peer's cached fields. This also
applies during historical review and when a refresh is canceled after
the lookup. Restoring the old selection and signature cannot restore
those fields. Expect a replay refusal until a new valid report arrives.
Unchanged peers keep their eligible historical cache. The
[withdrawal tests](../../src/core/syswarden-core/peerread/review_test.go)
check individual and batch reviews, cancellation and recovery.

An adapter reporting a disconnect or deadline must return no document or
signature bytes. The reader rejects an error accompanied by data or by
another error in a joined result. For example, a disconnect combined with
an authorization failure cannot release cached values.

The [fleet triage reader](FLEET_TRIAGE.md) checks the entire latest
nonempty batch in selection order before and after projection. A reporting
gap stays visible and cannot renew a collector's lifetime.

### Stop at the first review deadline

A historical review ends at the earlier of the trust deadline and 90
seconds after assessment. The reader also measures elapsed process time
from assessment, including time spent recording replay history. A later
trusted clock reading can shorten that remaining budget. If the clock
advances to two seconds before the deadline and then stalls, a second
review two seconds later fails even if the reported time has not changed.

Single-row and whole-batch reviews share the cutoff. The reader rechecks
the exact requested rows after the authority lookup and discards an
expired batch. Request a fresh authorized read. A returned time describes
that lookup only. Check again at delivery and invalidate any displayed
copy on disconnection or loss of access. The
[clock tests](../../src/core/syswarden-core/peerread/review_elapsed_linux_amd64_test.go)
use simulated time and local replay storage. They do not measure live
revocation or make reporting gaps current.

## Resource limits and evidence

| Resource | Bound per reader |
| --- | --- |
| Selection | Up to 512 peers per complete read, reserving 16 KiB each under the shared 8 MiB document budget. Reject excess membership without truncation |
| Registry and retained replay identities | Up to 4,096 identities. Refuse further history growth at the limit |
| Payload | 16 KiB snapshot and 72 bytes of DER signature per peer. The adapter must enforce bounds before allocation |
| Acquisition | One refresh, up to 32 simultaneous adapter calls, one per identity, ten seconds total for acquisition and an explicit per-call timeout of at most ten seconds |
| Cache | One successful projection per currently selected peer, no background refresh or automatic retries |
| Report age | Positive caller limit of at most 90 seconds from challenge issuance |

Canceling the caller context withholds all rows. A slow adapter can time out
without delaying other calls past the acquisition deadline. A callback that
ignores cancellation keeps its slot until it exits. Late replies cannot
populate the cache. At saturation, affected reads report busy or timeout.
Adapters must cooperate with cancellation to restore capacity. The limits
exclude time spent in trusted authorization and local projection. A deployed
service still needs shared admission limits across viewers and readers.

The [component tests](../../src/core/syswarden-core/peerread/reader_test.go)
exercise signatures, changed content, malformed signed bytes, membership and
key changes, rollback, disconnect, skew, expiry, cancellation, stale retries,
selection races and a synthetic 500-member population with 250 disconnected
sources. This simulation measures neither network capacity nor native lifecycle
behavior. Real transport, protected administration, trustworthy source evidence,
field authorization, HA role evidence and protected release IVV remain open.

## Resume with private replay history

Use [`NewRecorded`](../../src/core/syswarden-core/peerread/replay.go) under
an exclusive lease for one viewer and registry lineage. Protect the private
record separately from its current SHA-256 digest. The record includes
trust, ordered membership, the registry generation and checkpoint,
assessment time and prior selections. The reader derives the policy from
the generation and checks its digest, authority and lineage against the
checkpoint. Keep these records private. No cached observations, review
rows or signed reports are restored.

1. Supply bounded local `ReplayCustody` callbacks. `Head` must resolve the
   current digest from independent custody. Only explicit first enrollment
   permits a zero digest and nil prior bytes. Missing storage or an unavailable
   head must return an error. Never initialize a new reader to bypass a gap.
2. On restart supply the exact previous bytes, bounded to 5 MiB before
   allocation. An old or malformed record stops startup. On refresh the
   reader still requires current authorization and any intervening registry
   records. An identical signed retry has no cache to fall back on. Expect
   a replay refusal until that peer supplies a new eligible selection.
3. When the replay bytes change, the reader calls `Commit` before
   releasing any rows. Atomically compare the previous protected head,
   durably retain the private record and advance its protected digest.
   Recheck authority through delivery. A canceled or revoked read can
   leave an acknowledged record without releasing any rows.
4. On uncertain acknowledgement, preserve the previous and proposed
   records, reconcile storage independently and reopen with the confirmed
   digest. A failed commit or head check disables that reader. Existing
   review rows require the same current head.

The [restart tests](../../src/core/syswarden-core/peerread/replay_test.go)
use temporary files and a simulated independent head. They exercise
collector rotation, conflicting sequences, lost acknowledgement and
expiry during persistence. Installed atomic storage, independent head
protection, reliable clocks and power loss remain unverified.

## Resume after missing registry revisions

`Refresh` accepts the current checkpoint or a direct successor of the
last accepted checkpoint. After a gap, obtain the intervening records from
the trusted authority. Pass only those records to `RefreshWithCheckpoints`
in ascending order. For example, to move from 12 to 15, supply 13 and 14.
The reader derives 12 from its own state and checks 15 against the current
authorization. Collector responses cannot supply either endpoint.

A missing or invalid [path](NODE_REGISTRY_CONTINUITY.md) blocks acquisition,
clears the cache and invalidates earlier review rows. Stop on a gap larger
than 64 intermediate records or an inactive step and reconcile the history
with the authority. Never discard the reader to bypass a failed check.
Once the new checkpoint has been accepted, use ordinary refresh for a
transport retry. Checkpoint acceptance can precede a failed delivery.

## Read one current block page

Use `Reader.ReadBlockPage` after a successful refresh under independent
replay custody. Supply the selected row, the one-node investigation and a
current viewer grant bound to the exact report selection. The grant binds
the frame revision separately from the membership revision. The reader
checks the current report, scope, clock and private head before requesting
records by their four approved digests. It checks them again after projection.

For this private lookup, the synchronized agent observation must fall
between the signed collector challenge and collection, including both
endpoints. A current inventory row can still have a missing, stale or
out-of-window observation. In that case the reader skips the private
lookup. Request a new observation for the selected peer and check clock
synchronization. A fresh collector receipt alone cannot renew agent data.

The private record store receives a child context with the reader's
per-peer timeout. An earlier caller deadline, grant expiry, row expiry
or upcoming attempt deadline shortens that budget. Conflicting attempt
deadlines in the grant and authorized investigation stop the read before
lookup. If the attempt deadline passes during lookup or staging, start
a new review with a measurement taken at or after the deadline.

The reader rounds the grant and row deadlines down to whole seconds and
discards late results. The store runs in a separate goroutine. When the
lookup times out or the caller cancels, the reader stops waiting. A
late response can never stage a terminal page or renew a review.

Waiting after refresh also consumes the available time for this private
read. For example, if the grant ends 30 seconds after assessment and
28 seconds pass before lookup, the store has at most two seconds left,
even if the review clock stalls. The reader needs one full second left
at handoff. If less remains at the first access check, it skips lookup.
An earlier evidence deadline discovered during lookup can still prevent
staging. Refresh the peer and obtain a new grant before trying again.

Each reader allows one private lookup per cluster, node and epoch, with
at most 32 in progress. A store that ignores cancellation keeps its
slot until it returns. A duplicate or excess lookup fails immediately.
Inventory refresh uses separate capacity. If private reads stay
unavailable, check the store before requesting another review. The
limit applies per reader, so reuse the reader for its viewer and lineage.

The store must honor cancellation, transfer ownership of its results
and keep its inputs valid even if the caller has already returned. The
reader cannot terminate a stuck adapter. Local authority and staging
operations still need their own bounds. Allow time for reauthorization
and the final handoff.

A changed selection, a concurrent refresh, an expired observation or a
lost head withholds the page. A cached report cannot supply this read.
Do not retry against a different node. Reauthorize at delivery and pass
the independent [launcher grant](TERMINAL_ENFORCEMENT.md) separately.
The development reader supplies neither an enrollment service nor a
production replay store.

## Check a private browser review against a recorded peer

For [the fleet block view](FLEET_CONSOLE.md#private-block-details),
`Reader.BlockWindow` checks the current report, scope, revision, registry
policy and replay custody before and after rendering. Supply the original
viewer deadline and the independently selected four control records.
The terminal launcher grant cannot authorize a browser read.

Both the synchronized node observation and the verifier observation
must fall within the selected challenge, from issue through node
collection inclusive. The [boundary checks](../../src/core/syswarden-core/peerread/block_window_linux_amd64_test.go)
reject an observation even one nanosecond outside that window. The
verifier can collect its report separately. Neither clock renews the
other. A cached row, a new refresh or expired control evidence prevents
delivery. The earliest peer, evidence or viewer deadline limits the
page, including elapsed time since refresh when UTC stalls.

For a private lookup before rendering, `Reader.LookupBlock` checks the
report and disclosure before passing the four approved digests to the
record store. The reader shares its per-node and global lookup limits
with terminal readers. The store must honor cancellation and transfer
its result to the caller. A stalled store occupies its slot until it
returns. No late result can replace a refusal.

The [lookup checks](../../src/core/syswarden-core/peerread/block_lookup_linux_amd64_test.go)
cover missing replay custody, denial before lookup, timeout, report
replacement and loss of permission. A read cannot cross an upcoming
attempt deadline. Obtain a fresh review after that boundary. Keep the
returned records inside the trusted renderer and check the same peer
window again before delivery.

If a review fails, request a fresh authorized report and measurement
for the same node and control. This component provides no transport or
enrollment service.

### Read the signed incident with the block

[`Reader.LookupBlockIncident`](../../src/core/syswarden-core/peerread/block_lookup_linux_amd64.go)
uses the same lookup slot and deadline for the block records and the
[historical replay](INCIDENT_REPLAY.md#check-the-selected-block-against-a-signed-incident).
Authorize the exact replay and block together before lookup and again
afterward. The store transfers immutable inputs and a dedicated private
journal directory descriptor to the worker. The worker closes that
descriptor even if the store returns an error or cancellation has
already ended the request. Never pass a shared descriptor.

A failed replay, changed disclosure, replaced peer or lost custody
withholds both results. A canceled worker retains its slot until it exits.
Keep both results inside the trusted renderer and verify the same grant
and peer window at delivery. The [synthetic checks](../../src/core/syswarden-core/peerread/block_incident_linux_amd64_test.go)
exercise the signed journal and collector locally. Installed enrollment,
transport, persistent replay protection and live revocation remain open.

## Prepare a terminal read without named files

On Linux AMD64, `Reader.OpenBlockFiles` returns the page and grant as
separate read-only descriptors. It creates anonymous, non-executable
memory files, seals the contents and size, then compares the immutable
bytes with the authorized projection. Both descriptors start at offset
zero and close on exec unless the launcher explicitly passes them.

The reader checks the same grant, report, replay custody and evidence
after lookup and before creating either descriptor. It repeats that
check after sealing. A changed head, lost permission, cancellation or
expired review releases neither descriptor. Both checks use the original
deadline. Staging cannot renew the review.
The caller closes both on completion or launch failure. Reauthorize a
delayed launch. Never retry by silently switching to named files.
The [terminal command](TERMINAL_ENFORCEMENT.md) checks both inputs again.

This path requires working procfs and kernel support for non-executable
sealed memory files. It avoids named input files. Swap, privileged
inspection and output capture remain host policy concerns.

The reader requires at least one full second before the exclusive
terminal deadline at handoff. It rounds the deadline down to a whole
second and retains the full precision of the review clock. A short
grant or row can stop the read before the private lookup. A delay
during lookup or staging can also leave too little time. Obtain a fresh
review in that case. The handoff check cannot guarantee launch latency.

The reader checks elapsed process time as well as the trusted review
clock before and after staging. For example, with 30 seconds available
when lookup starts, spending more than 29 seconds on lookup, access
checks and staging withholds the result even if the review clock stalls.
Each later reading can shorten this budget. If the check before staging
leaves two seconds, staging and the final check together may consume at
most one second, even if the review clock then stops.
Elapsed time can shorten a review. It cannot grant access, refresh
evidence or override an earlier cutoff. Investigate a stalled clock
before requesting a new review.

## Check a selected peer's firewall structure

After a recorded refresh, use `Reader.ReviewStructure` with the selected
row and a separately acquired [v3 receipt](NATIVE_ENFORCEMENT.md).
The trusted authority must bind the exact bytes, observer, boot and
namespace to the same collector challenge. Resolve the viewer scope,
peer revision, node and epoch, report selection and receipt digest
independently. Authorize structure, forwarding and declared rules together
for at most 30 seconds.

Both the synchronized agent observation and the firewall capture must fall
between the challenge and collection. A fresh row cannot renew an older
capture. The reader checks the row, disclosure and replay custody before
and after projection. Use the earlier of the grant, row and evidence
deadlines. Reauthorize at delivery.

On rejection, confirm the selected epoch and clock before requesting a
new capture and grant. A cached row cannot substitute for a fresh read.
An unreadable but authentic observation remains unknown. This component
starts no transport and relies on a bounded local authority callback.

## Bind a fleet summary to recorded peers

Use [`Reader.StructureWindow`](../../src/core/syswarden-core/peerread/structure.go)
before and after generating the [private console page](FLEET_CONSOLE.md#review-firewall-structure).
Supply the complete latest recorded refresh in its original order.
The fleet selection must cover those same identities and epochs under
the active registry snapshot, policy and viewer scope. Submit one
independently authorized slot per member in fleet order.

For every supplied v3 observation, pin the exact bytes, observer, boot
and namespace outside the reader. Use the original challenge time in
whole Unix milliseconds as the lower bound. Capture must still fall
within the challenge at full precision. The selected synchronized report
must agree with both the recorded refresh and the fleet inventory.
A current collector report cannot renew expired structural evidence.

For a disconnected member, a trusted selection can explicitly leave its
slot empty. Supply only the identity and retain the member as unknown.
Never clear an expected pin to hide a failed check. Missing expected
bytes, a cached claim, lost replay custody or a replacement refresh
invalidate the read. Obtain a new selection and repeat the complete
review. A successful window check grants no disclosure rights.

The [synthetic regression](../../src/core/syswarden-core/peerread/structure_window_linux_amd64_test.go)
uses signed collector statements, an isolated replay fixture and a
disconnected peer. It opens no connection and establishes no production
enrollment, durable custody or transport guarantee.

## Explain a missing firewall receipt

For a viewer allowed to inspect positions and collector availability,
`Reader.StructureSources` adds one label per authorized fleet slot to
the same window check. Pass the original refresh and the fleet in their
respective orders. The reader aligns them by exact identity and epoch.

| Recorded source | What to check |
| --- | --- |
| Supplied | Inspect the independently pinned layer results and their deadline. |
| No receipt | The selected collector report is current. Check acquisition and access to the missing firewall sample. |
| Unverified report | Check the selected collector document and its observation clock before requesting a firewall sample. |
| No report | Check the collector and its last successful contact. |
| Cached only | Request a fresh report. A previous report supplies no current finding. |
| Stale report | Check the acquisition window and the source clock. |
| Rejected report | Verify membership, report selection and replay custody before retrying. |

These labels describe the recorded refresh. They cannot determine the
cause of an outage or whether the node blocked traffic. Verify the same
batch and disclosure again before delivery. On a replacement or custody
failure, discard every position and restart with a new selection.

### Distinguish the two gaps

When a firewall sample is absent, a current collector report must still
match the selected inventory entry. Its synchronized observation must
fall inside the collector challenge and reach the collector by the
assessment. The **No receipt** label expires with that report, even
when the selection has no firewall samples at all. An unverified report
supplies no private timing details. Counts alone reveal neither the
report origin nor its individual deadline.

The [synthetic checks](../../src/core/syswarden-core/peerread/structure_gap_linux_amd64_test.go)
cover a mismatched selection, clock skew, a stalled clock and changed
inputs during authorization. They exercise an offline reader. Enrollment,
transport and live revocation still require deployed verification.

### Identify the next collector check

Use `Reader.StructureFollowUps` only with separate permission for
collector checks across the recorded selection. A mismatch between
the selected inventory entry and the collector report calls for checking
the selection first. A selection that changed during refresh also calls
for rechecking the inventory and the report together. A missing report
without a more specific result calls for checking availability and last contact.

For a timeout, check the collection deadline and queue. A deadline can
pass before the adapter starts. For a busy reader, check outstanding
reads before retrying. For repeated reports, inspect sequence history
and request a new observation. These [collector checks](../../src/core/syswarden-core/peerread/structure_acquisition_linux_amd64_test.go)
also apply when the only available report is cached. Its old clock and
firewall findings stay hidden. No acquisition result proves a host outage.

For the same entry, check reachability, then clock
synchronization and the observation window. A current report with no
firewall receipt calls for checking access and collection of that sample.

For a supplied receipt, read the layer checks even when the overall
finding is a mismatch. A forwarding mismatch can coexist with an
inconclusive declaration check. Check access to that layer and repeat
the measurement. If the receipt has no usable generation, request all
four checks again. Discard expired findings even if the collector
report remains current. Its own deadline still limits this review.
The [refresh tests](../../src/core/syswarden-core/peerread/structure_refresh_linux_amd64_test.go)
exercise all three cases without a timing grant.

If input, forwarding and declared rules are missing together, check
the shared input table first. Its absence accounts for all three
findings. If input is present and only forwarding is missing,
inspect the [forwarding chain](FORWARD_OBSERVATION.md). Check an
absent ingress table separately, including the expected devices.
These [dependency checks](../../src/core/syswarden-core/peerread/structure_dependencies_linux_amd64_test.go)
use the current receipt under the same follow-up permission. An
expired receipt cannot supply this advice.

These checks suggest what to verify. They cannot establish the cause
of a gap. The read expires at the earliest applicable deadline, including
the limit of a present report used for advice. Timing details still
require independent permission. The [synthetic regression](../../src/core/syswarden-core/peerread/structure_followup_linux_amd64_test.go)
covers skew, changed selections, expired observations and loss of replay custody.

## Check the age of an affected peer's evidence

Use `Reader.StructureTimelines` only with separate permission for
positions, report origins and timing across the exact recorded selection.
The reader checks the original challenge and report, including the
synchronized node observation and the independently pinned firewall
capture. Both must fall within that challenge and reach the collector
by the assessment. Either measurement may precede the other.

A current receipt with a structural difference or incomplete layer can
supply times. A matching node, expired receipt, cached report or empty
slot supplies no timing details. A replaced batch, changed pin, clock
conflict or loss of replay custody invalidates the entire read. Request
a new authorized refresh. Recheck the same disclosure before delivery.

The [signed synthetic test](../../src/core/syswarden-core/peerread/structure_timing_linux_amd64_test.go)
uses different capture and observation times and a disconnected peer.
These private values support the [offline review](FLEET_CONSOLE.md#compare-firewall-and-node-ages).
They establish no live transport or independent packet verdict.

### Compare ages within the affected positions

With timing permission, `OldestObservation` marks the earliest signed
node observation among current affected positions. `OldestCapture`
independently marks the earliest firewall capture in the same set. A
different position can lead each comparison. Exact ties mark every
tied position. A single eligible position has both flags.

The [synthetic comparison](../../src/core/syswarden-core/peerread/structure_ages_linux_amd64_test.go)
checks observations one nanosecond apart and an older report from a
matching node. That node stays outside the comparison. It can still
shorten the read window. Neither flag changes the deadline or proves
that a measurement is stale.

### Locate the longest waits for firewall evidence

With timing permission, `LongestToCapture` marks the longest positive
wait between each original collector challenge and its firewall capture.
Only affected positions with current, independently pinned receipts
participate. The comparison uses the full challenge timestamp. Rounding
down to a millisecond still applies when setting the expiry boundary.
The [signed timing tests](../../src/core/syswarden-core/peerread/structure_capture_linux_amd64_test.go)
distinguish challenges one nanosecond apart, exact ties and immediate
captures. A missing or expired receipt cannot set this flag.

`LongestToCollection` marks the longest
positive interval between firewall capture and collection.
`LongestAfterCollection` marks the longest positive interval from
collection to assessment. A position can have both flags or neither.
Zero waits stay unmarked. Every exact tie is retained before display
rounding. The two comparisons can point to different positions even
when their captures are the same age.

The [signed synthetic checks](../../src/core/syswarden-core/peerread/structure_waits_linux_amd64_test.go)
exclude missing, matching and expired evidence. A collector report
can remain current after its firewall receipt expires. Obtain a fresh
observation before comparing that position again. These comparisons
leave the original review deadline unchanged.

### Identify reports due at the shared deadline

With timing permission, `ReportAtCutoff` marks a current affected
position whose report reaches its own review limit at the shared
deadline. Obtain a fresh collector report for that position. The
reader compares exact times after checking the entire batch, including
matching nodes. If another limit comes first, the flag stays clear.
A clear flag grants no extra reading time.

The [synthetic tests](../../src/core/syswarden-core/peerread/structure_cutoff_linux_amd64_test.go)
include a shorter viewer grant, a matching node that shortens the
review and two equal limits. Timing remains private. Permission to
see collector advice alone cannot reveal which report expires first.
