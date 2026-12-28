# Reviewing the selected node's firewall structure

The [read-only terminal model](../../src/core/syswarden-tui/pkg/investigation/enforcement.go)
adds one line below the [investigation](RESPONSE_INVESTIGATION.md) header.
It follows the selected node in both the list and details at 80x24 or larger.
For example, the following observation is four seconds old.

```text
Selected nftables structure: degraded | input matched, ingress missing | 4s
```

This line describes the input and ingress structures at capture time. A match
cannot establish that a packet was blocked, a specific rule took effect or
the node remains protected. Details keep the historical attempt outcome and
the current enforcement warning separate. Reachability and action history
cannot supply missing observations.

| Status | Meaning |
| --- | --- |
| `matched` | Both observed layers matched the expected structure. |
| `degraded` | At least one layer differed or only one was missing. Review both layer results. |
| `unavailable` | Both layers were observed missing. |
| `unknown` | No usable measurement is available. This includes a future capture and a paused display before expiry. |
| `stale` | The observation reached its exclusive 30-second limit. |

Only the first three states show layers and elapsed whole seconds. The age
starts at the earlier of the node capture time and the independently trusted
collector bound. Freshness uses Unix milliseconds. At 29,999 ms a known observation is still visible.
At 30,000 ms the layer details disappear. A capture from the future cannot
become current merely by waiting.

## Deliver an authorized observation

Use one zero-value `investigation.EnforcementView` per authorized viewer
scope on a single event loop. This development component has no terminal
command, host reader, transport or source of authority.

1. Authorize the complete peer selection and each disclosed field. Call
   `Replace` with the exact investigation bytes, independently authenticated
   SHA-256 digest, viewer scope and trusted time.
2. Independently authorize the receipt for the selected node. Bind the viewer
   scope, frame revision, cluster, node, epoch, earliest possible capture time
   and SHA-256 of the exact receipt together in `EnforcementSelection`.
   The receipt contains no node identity.
   Computing a digest from received bytes alone cannot authenticate that binding.
3. Obtain `EarliestUnixMS` independently on the trusted collector clock.
   For a verified fresh read this can be the time the request started.
   Arrival time cannot establish when a cached result was first observed.
   A missing, nonpositive or future bound invalidates the view.
4. Call `ReplaceEnforcement` with those bytes, selection and trusted time. The
   model accepts up to 512 bytes of canonical compact `syswarden.enforcement.v1`
   JSON for `nft-input-ingress`. A nonzero generation requires two known layer
   results. Generation zero requires two unknown layers.
   For a separately authorized [v2 observation](FORWARD_OBSERVATION.md#portable-forwarding-observation),
   set `IncludeForward` in the trusted selection and require the exact digest
   of that v2 record. Both versions use the same capture ordering. Refuse
   conflicting bytes at one timestamp, including a switch between formats.
5. Recheck access on each delivery and draw. Pass trusted time to `Render`,
   including during pause and resize. Call `Invalidate` immediately on denial,
   logout or connection loss. A denied receipt can also be delivered as nil.
   A failed update or a clock rollback clears both disclosures. Discard the
   view if viewer scope changes.

Changing the selected node discards its receipt, even when navigating back.
A new displayed frame needs a new authorized observation. Opening details
preserves the selection. Pause hides both layers and continues to check the
displayed capture time for expiry. Updates cannot refresh that time. Resume
requires a new receipt. If a newer frame arrived while paused, deliver a
fresh frame before that receipt. No key changes the host.

## Read the forwarding result

With an authorized v2 record the same header can show a missing forwarding
chain while input and ingress still match.

```text
NFT local: matched | input matched, ingress matched | forward missing | 4s
```

The line fits at 80 columns. The age applies to all three results. Pause,
expiry or a future capture hides the layer details. Changing node or losing
access clears the observation. The [forwarding tests](../../src/core/syswarden-tui/pkg/investigation/enforcement_forward_test.go)
cover both the list and details.

## Keep captures in order

Within a viewer scope the model remembers the latest authorized capture
time and byte digest for each cluster, node and epoch. Ordering uses the
original capture time. The collector bound only limits age. A newer unknown or
missing observation supersedes a match, including during pause. An older
capture or different bytes at the same millisecond clears the display.
Reauthorizing identical bytes cannot extend their original expiry. A future
capture establishes an ordering limit even though its status is unknown.

Navigation, refresh and `Invalidate` preserve this private ordering state.
The view tracks up to 512 distinct node identities including epoch changes.
It refuses another identity at capacity and keeps all previous pins.

The receiver must authenticate the latest capture and its order before the
first delivery on a new view, after restart and across changes of authority
or scope. Reconcile any producer clock jump with that authority. A fresh
view has no prior pins, so a valid digest and recent timestamp alone cannot
exclude a delayed delivery. Discard old session data on logout or revocation.

## Component verification

Run from the repository root with the project Go toolchain on Linux AMD64.

```sh
GOMAXPROCS=2 go test -count=1 -p=1 ./src/core/syswarden-tui/pkg/investigation
```

The [shared vectors](../../testdata/contracts/v5-enforcement.json) exercise
layer combinations and time boundaries. [Terminal tests](../../src/core/syswarden-tui/pkg/investigation/enforcement_test.go)
cover selection binding, invalid encodings, late or conflicting delivery,
pause, resize and clock rollback.
These synthetic checks leave installed collection, production authorization,
terminal I/O, native traffic checks and release acceptance open.

## Compare declared rules and forwarding

For an authorized v3 observation set both `IncludeDeclared` and
`IncludeForward` on the selected node grant. The compact line keeps four
independent results visible even at 80 columns.

```text
NFT in matched | ingress matched | forward mismatch | rules matched | 4s
```

Here the declared operator chain matches. Investigate the forwarding
path separately. Pausing hides the current results. A conflicting retry
at the same capture time cannot restore them. At expiry all four results
become stale together. See the [receipt contract](NATIVE_ENFORCEMENT.md).

### Inspect the selected node

When **n Firewall** appears, press `n` from the list or node details.
The read-only panel keeps input, ingress, forwarding and declared rules
on separate lines. For the example above, compare the forwarding chain
with approved policy even though the local checks match. If the input
table is missing, verify that shared table before treating the three
affected checks as independent losses. Check ownership before any repair.

Press `n` or Escape to return to the same selection. A pause closes the
panel. At expiry the panel removes the layer values and requests a fresh
observation. Changing node or accepting a new investigation requires a
new authorized receipt. The panel is part of the development model.

## Reading block history

The registry in `syswarden tui` labels the state as reported. The
interactive and text views require a canonical host address, an explicit
`BANNED` action and an active registry state to list a ban as active.
The interactive registry distinguishes expired, deleted, tombstoned and
absent reports. Unknown data cannot confirm either presence or removal.
A missing ban timestamp remains unavailable.

The read-only investigation shows seconds to the recorded effect deadline.
At the boundary it asks the operator to check cleanup. The timer never
establishes present enforcement or successful cleanup. Recheck the
selected node with fresh independent evidence.

## Inspect the selected control

In the read-only investigation component, open **Details** with Enter.
When the authorized attachment is available, press `b` to show the address,
layer, reason, recorded outcome and latest observation. Press `b` again
to return. The overall enforcement warning remains visible. An effective
control applies only to the selected owner and target. An absent control
does not rule out a block owned by another policy.

**Node report age** counts seconds since peer collection.
**Review snapshot age** counts seconds since the private detail was
prepared. Both use the whole-second timestamps in the supplied documents.
Compare them with **Age at draw**. A new review can show an older
measurement, even when the peer is reachable.

**Age at draw** starts at the verifier observation. **Left at draw**
measures the remaining private review time, including the selected
peer deadline. Both use whole seconds. A positive fraction shorter than
a second appears as **under 1s**. Compare these with the separate control expiry.
An indefinite control can have only seconds of review time left. The
terminal recomputes these values on each draw and drops the disclosure
on clock reversal, including within one second. A printed page shows
the values at rendering only.

**Time to expiry** appears beside the UTC expiry for a finite control.
For example, the control can have 1 minute and 40 seconds until its
reported expiry while access to the detail ends in 3 seconds. A longer
interval reads **over 24h** when it exceeds one day. An absent control
or a control without expiry has no countdown.

Compare **Attempt deadline** with **Control expiry**. A measurement
from before the attempt deadline disappears at that deadline, even
with a verified history. Request a new review. If the control is still
active, check ownership and any renewal before cleanup. An absence
applies only to this owner. An `expired` attempt requires an elapsed
deadline and a measurement at or after that deadline.

With the [v2 detail](ACTION_AND_CONTROL.md#compare-the-reported-expiry-with-the-attempt-deadline),
the line below **Policy reason** compares the reported expiry with the
attempt deadline. If the reported expiry comes first, check the control
at that earlier time. For a later or indefinite expiry, check the owner
and any renewal. Even matching deadlines need a fresh removal check.

For a finite control and a timed attempt, the v2 and v3 details show
how far apart the two deadlines are. A difference of **under 1s**
still means the deadlines differ. Only an exact match gives **0s**.
The difference stays fixed while **Time to expiry** and **Left at draw**
count down. The terminal keeps both UTC times and the separate review
cutoff visible.

With [v3 detail](ACTION_AND_CONTROL.md#show-when-the-outcome-was-recorded),
**Recorded** gives the outcome time. **Outcome to observation** measures
the interval from that record to the verifier check. In the shared example
the verifier sampled the control five seconds after the recorded outcome.
The actual time when enforcement changed remains unknown. **Age at draw**
still starts at the observation. The interval stays fixed on redraw.

The v1 detail remains readable without a comparison. Only v3 can supply
the outcome time. A missing or out-of-order v3 time, an unknown version,
a conflicting attempt deadline or an inconsistent comparison clears the
private detail. Obtain a fresh authorized page before continuing.

The caller supplies the [private attachment](ACTION_AND_CONTROL.md) and
its independent digest through `View.AttachBlock`. The current node report
must be fresh, reachable and synchronized. The selected attempt, recorded
state, node generation and complete investigation must match. A pause,
replacement, failed attachment, expired lease or invalidation discards
the detail. Invalidate the view immediately on logout or connection loss.
The component has no live transport. A host registry entry alone cannot
supply this attachment.

## Read a private block page with the triage command

The development command accepts `syswarden-triage --trusted-fd=3 --block`
from a trusted launcher. The launcher passes the paired page on standard
input and a canonical `syswarden.block-page-grant.v1` document on descriptor
3. Both descriptors must be separate, private, read-only regular files
positioned at the start. The grant binds the viewer scope, frame revision,
SHA256 of the entire page and, in `Selection`, SHA256 of the exact detail.
The launcher must resolve and authenticate both digests independently
of the supplied page. Never derive authority from the input file.

The command renders one 80 by 24 view and rechecks the deadline and
descriptors immediately before delivery. A mismatch suppresses output.
Never send the result to shared logs. Delivered text cannot be recalled.
The command neither connects to a live collector nor changes a rule.

### Sealed input mode

A trusted Linux AMD64 launcher can invoke
`syswarden-triage --trusted-fd=3 --sealed-block` with the two descriptors
returned by [OpenBlockFiles](PEER_READS.md). Map the page to standard input
and the separate grant to descriptor 3. Use a private terminal or pipe.
Close the parent's copies after handoff. No address or grant belongs in a
command argument or environment variable.

Both inputs must be distinct anonymous files with mode 0400. The viewer
requires seals against writes, growth, shrinking, executable permission
changes and further seals. Mixing a named file and a sealed descriptor
fails. The original `--block` mode still requires two named private files.
The viewer rechecks the input metadata and output device and inode before
writing. A failed check produces no report. A caller that replaces an
endpoint after the final check remains outside the trusted launcher model.
