# Reviewing a fleet feed before distribution

**Proposed architecture decision for #455. Review required before deployment.**
The executable examples exercise an offline reader on Linux AMD64.
No service, network listener, upstream request or configuration option is
enabled. Standalone operation and the standard list remain unchanged.

## Why separate receipt from enforcement

A publisher can sign a correct digest for bytes that a particular consumer
never requested. Even an approved receipt cannot establish which rules a
kernel currently enforces. A reviewer needs to answer three questions.

1. Does this publication continue the exact source history for this consumer?
2. Did independent people authorize this preview under the current policy?
3. Which facts can a reviewer still see after verification?

For example, suppose a publisher sends generation 42 after generation 41.
The local checkpoint must contain the digest of 41 and its observation time.
Replacing 41 with a different document at the same generation breaks the
chain. If both families were selected, losing the IPv6 part rejects the
whole review. A failed read returns no partial view and changes no state.

## Proposed topology and failure policy

Designate one active publisher per fleet and source. Consumers would request
snapshots through enrolled outbound connections. An unavailable publisher
must never trigger independent upstream downloads. Keep centralized mode
disabled unless a local administrator selects a source and the participants
have both valid membership and separate distribution authority.

A future coordinator must fence an old publisher before advancing its epoch.
Keep the last accepted checkpoint per consumer, source and epoch outside the
publisher's control. Use a durable compare-and-swap on activation. A restart,
restored database, partition or missing checkpoint cannot authorize a fresh
start. Require explicit initial enrollment for generation one. Revoke the
old key and pending approvals on handoff. Require independent confirmation
of the latest checkpoint before accepting a restored authority.

Keep the last accepted data during a transient failure only through the
approved staleness deadline. Record expiry and withdraw only that source's
claims. Preserve operator policy, overlapping sources and other integrations.
Share retry deadlines across sources in one origin and credential scope.
Keep validators specific to each source and representation. The
[offline recovery model](FEED_ACQUISITION.md) compares the cache against
the exact reservation before replacing an interrupted publisher. That
comparison cannot authorize distribution. Reusing cached data on HTTP 304
cannot create a new observation. Wait through both local backoff and any
valid server retry deadline. Durable enforcement still requires testing.

## What the offline reader checks

The [v1 manifest](../../src/core/syswarden-core/contracts/v5/feed_snapshot.go)
uses compact, ordered JSON. It binds the publisher's enrolled identity and
fleet scope to the source, configuration, validation provenance and public
key fingerprints. The feed epoch and generation use decimal strings. Times
are whole UTC Unix seconds. A first generation has an empty previous digest.
Each successor must name the exact previous manifest, advance by one and
carry a later observation. The source and provenance pins must cover the
chosen representation, its constituents and approved validation policy.

| Input | Limit or rule |
| --- | --- |
| Canonical manifest | 4,096 bytes, no alternate encodings or unknown fields |
| Payloads | One or two parts, IPv4 before IPv6, at most 8 MiB each |
| Network entries | At most 250,000 across all parts, with at most 43 bytes per entry before the newline |
| Local exclusions | Up to 4,096 protected prefixes for one consumer, supplied separately from the packet |
| Publication | At most 24 hours, shortened by local policy |
| Approval | At most 300 seconds, starting at or after observation |
| Peer review | At most 90 seconds from the last refresh, limited by the grant |
| Work per read | One pair, two authority checks, at most 16 MiB of payload hashing |
| Temporary payload storage | One private copy of the validated final parts, at most 16 MiB per active read |

The [reader](../../src/core/syswarden-core/internal/feedreview/review.go)
borrows immutable buffers. Future transport must bound input before
allocation and decompression. After checking both signatures and every
payload digest, the [network check](../../src/core/syswarden-core/internal/feedreview/networks.go)
requires one canonical public address or CIDR per line in the declared
family. Terminate each line with LF. Sort by increasing numeric network
address. Omit comments, blank lines, duplicate addresses and overlapping
networks. The shared public network rules reject special-use addresses
and prefixes broader than /24 for IPv4 or /64 for IPv6. Host bits and
alternate spellings fail review instead of being normalized silently.

These are rules for a proposed distribution format. An upstream file
may need separate validation and conversion. One invalid line discards
the whole view, even on catch-up with a valid signature. A publisher
can still misclassify public addresses. Local interfaces, protected peers,
administrator exceptions, source ownership and composition still require
independent checks before activation.

Both signatures use P-256, SHA-256 and ASN.1 DER. The distribution digest
covers the exact manifest after the domain `syswarden.feed-distribution.v1`
and a zero byte. The preview digest uses `syswarden.feed-preview.v1` and
the same separator before the ordered local selection and manifest digest.
The [approval](../../src/core/syswarden-core/internal/feedreview/approval.go)
uses the separate `syswarden.feed-approval.v1` domain. It binds the preview,
actors, revision and expiry. Display the exact human-readable plan before
signing. A digest by itself cannot explain a change to an operator.

A supervisor or administrator can propose. A different approver must
authorize the plan. Only an administrator may be the named executor.
The same administrator may propose and execute. All three actions require
fresh step-up authentication. A read-only viewer may inspect permitted
status. The reader never executes a plan.

The trusted local authority must resolve the viewer, canonical human
identities, current roles, authentication, source policy, both enrolled
keys and checkpoint independently of the submitted bytes. It must deny
ambiguous state and increment revisions on change. Release and evidence
keys must stay outside these enrollments. The [peer reader](../../src/core/syswarden-core/peerread/feed_review.go)
checks both rows against the same latest selection and rejects reuse of
collector, transport or producer keys, including revoked registry entries.

The reader checks the grants before and after verification. A change of
viewer, approval, membership or local policy invalidates the result.
A successful view identifies the preview and reports `signature_and_bytes`.
Fetch, application and current enforcement each remain `unknown`.
Discard the view at the earliest exclusive deadline. Missing telemetry
cannot establish reachability. Repeating a review never commits a checkpoint.

### Keep the delivery stable through the final lookup

For #455, hold the supplied packet and every signed link immutable
through both authority reads. A resolver that recycles an input buffer
can change the apparent delivery after verification. The reader checks
the signed headers across both lookups. After validating both signatures,
payload digests, networks and local policy, it copies the final payloads
for an exact byte comparison when the second lookup returns. A changed
family, payload or signed header withholds the entire view. Preserve the
last accepted checkpoint and investigate locally before reviewing again.

The [synthetic delivery test](../../src/core/syswarden-core/internal/feedreview/delivery_linux_amd64_test.go)
checks direct and catch-up consumers with and without acquisition records.
Restoring the original buffers permits a fresh review with no new upstream
request. Account for the temporary copy when budgeting concurrent reads.
These comparisons cannot make concurrent writes safe or establish live
delivery, durable activation or recovery after reboot.

## Compare a signed target with acknowledged downloads

For #455, the optional [acquisition comparison](../../src/core/syswarden-core/internal/feedreview/publication_linux_amd64.go)
links a direct or catch-up consumer review to the publisher's
[canonical network checks](FEED_ACQUISITION.md#check-a-canonical-network-response).
Use it only inside a single trusted process with independent access to
both sets of private records. Keep ordinary distribution review separate.

1. Resolve one `PublicationSource` per selected family from the approved
   catalog. Bind the lease owner to the enrolled publisher, feed epoch,
   fleet scope, configuration, source, representation and constituents.
   The publisher and consumer must resolve this mapping independently.
2. Call `NetworkAcquisitionPolicy.AcquireForReview` once per family. Keep
   the private comparison record only for an acknowledged `changed` response.
   An unchanged 200, a 304 or a lost final acknowledgement supplies no new
   record. Do not retry upstream to obtain a missing record.
3. Use `ReadAcquired` with the signed target and the records in manifest
   order. Supply the currently authorized sources in `PublicationGrant`
   at both lookups. Leave the unused slot empty. Require the exact bytes
   and observation second for each family. Two families must use different
   representations under the same publisher, origin and credential scope.
   Different observations cannot be combined into one timestamp.
4. Require independent approval at or after the final acknowledgement.
   The manifest cannot extend either proof's expiry. Discard the view
   by the earliest lease or ordinary review deadline. The consumer's
   signature, checkpoint, local exclusions and limits still apply.

`Fetched` now reads `acknowledged_change` only for this comparison.
It describes past acquisition. `Applied` and `Enforced` stay `unknown`.
The [synthetic regression](../../src/core/syswarden-core/internal/feedreview/publication_linux_amd64_test.go)
also checks that a newly signed and approved replacement cannot use the
old comparison record. The records cannot cross a process restart or
attest live transport. Durable custody, publisher fencing, mixed update
times, disconnected delivery and atomic activation remain open.

## Check a consumer's protected networks

For either an ordinary or a catch-up review, the trusted local resolver
can supply the consumer's independently reviewed exclusions. For example,
one protected host within a proposed block range must prevent the whole
packet from passing that review. The reader never removes an address from
signed data, changes a rule or advances the checkpoint.

1. Prepare one to 4,096 canonical prefixes, ordered numerically with IPv4
   before IPv6. Use /32 or /128 for a single address. Private networks
   are valid local exclusions. Reject host bits, mapped IPv4 addresses,
   duplicates and overlaps. Keep the list private.
2. Use [`ProtectedNetworksSHA256`](../../src/core/syswarden-core/internal/feedreview/protected.go)
   to pin this exact list in `Selection.ProtectedSHA256` before approval.
   The digest covers `syswarden.feed-protected.v1`, one zero byte and
   each canonical CIDR followed by LF. The pin is part of the consumer's
   approval. Changing it requires a new review. The publisher cannot
   supply the local exclusions.
3. Return the same list in `Grant.Protected` on both authority reads.
   The reader compares the local pin on each read and checks every
   final payload against the exclusions in a single ordered pass.
   Missing, substituted or unpinned data and intersections in either
   family discard the entire view, including on catch-up.
4. Inspect `ProtectedOverlap`. A value of `disjoint` covers only the
   supplied exclusions. With both the pin and list absent, the original
   byte review remains available and reports `not_checked`. An explicit
   empty list fails review. Neither state establishes policy activation.

The [synthetic checks](../../src/core/syswarden-core/internal/feedreview/protected_test.go)
cover a feed containing a protected host and a local range containing a
feed entry. The view omits local addresses and the exclusion digest.
Verify that the local list is complete, including administrative access,
peer paths and other exceptions, before considering deployment. This
component does not inventory host configuration or inspect live traffic.

## Check unexpected changes in feed size

The local approver can limit how many entries a target may contain in
each address family. Derive a range from an independently trusted baseline
and the change size the consumer can accept. For example, a reviewed IPv4
range of 900 to 1,100 rejects 899 entries even if IPv6 grew enough to keep
the total unchanged. Count one canonical address or prefix as one entry.
Equal counts can still cover different addresses or much larger ranges.

Set `Selection.EntryLimits` before computing the preview. For each selected
family supply inclusive `Min` and `Max` values between 1 and 250,000.
Leave both values zero for an unselected family. The combined minima must
fit the 250,000 entry packet ceiling. That ceiling applies even when each
part individually fits. Changing or removing the limits requires a new
approval. With no ranges configured, the original preview encoding stays
unchanged and the view reports `EntryLimits` as `not_checked`.

The [reader](../../src/core/syswarden-core/internal/feedreview/networks.go)
checks the complete signed target during direct review and catch-up.
Intermediate manifests have no payload to count. A successful bounded
review reports `within_limits`. A failed check withholds the entire view
and leaves the consumer checkpoint unchanged. Investigate the source
and composition before considering a revised range. The
[regression cases](../../src/core/syswarden-core/internal/feedreview/networks_test.go)
use synthetic packets and exercise both ends of each range.

## Limit address coverage independently of entry count

Two entries can represent two hosts or an entire range plus one host.
To bound the impact of a signed target, set `Selection.AddressLimits`
before computing the preview. Use an inclusive maximum for each selected
family in `IPv4` and `IPv6`. Each maximum is a positive decimal string
without a sign, spaces or leading zeros. It must fit the family address
space and cover any configured minimum entry count. Leave unselected
families empty. With both empty, the original preview bytes stay unchanged
and the view reports `AddressLimits` as `not_checked`.

The [reader](../../src/core/syswarden-core/internal/feedreview/networks.go)
counts every address in each disjoint prefix, including network and
broadcast addresses. One IPv6 /64 plus a separate host requires a limit
of at least `18446744073709551617`. Limits apply to the complete target
for direct and catch-up reviews. A pass reports `within_limits`. Exceeding
either maximum withholds the view and preserves the consumer checkpoint.
Changing or removing a maximum requires new approval.

The [coverage tests](../../src/core/syswarden-core/internal/feedreview/networks_test.go)
hold both entry counts fixed while checking the exact bounds. A coverage
limit cannot detect a change of addresses of equal size. Review local
exclusions and the intended source separately before any activation.

## Review a disconnected consumer

For #233 and #455, the [catch-up reader](../../src/core/syswarden-core/internal/feedreview/catchup.go)
can review the gap between a committed consumer checkpoint and a fresh
target. Suppose one consumer holds generation 41 and another holds 43.
For target 44 the first needs signed manifests 42 and 43 in order, then
the complete 44 packet. The second uses ordinary review for 44. Each
needs its own approval, even under the same registry and publisher.

1. Confirm a nonzero local checkpoint. Obtain one to 32 intervening
   canonical manifests with individual signatures, at most 4,096 bytes
   and 72 signature bytes each. Do not fetch intermediate payloads.
   A larger gap, missing link, publisher change or key rotation requires
   separate reconciliation. Never reset the checkpoint to generation one.
2. Use `CatchUpPreviewSHA256` to check consecutive generations, previous
   digests, increasing observations and the unchanged local policy on
   every link. A missed publication may have expired. Its observation
   must still fall within the local selection interval. It supplies
   history only and cannot refresh a source or a peer's status.
3. Review the gap and target before independent approval. The digest uses
   the `syswarden.feed-catch-up.v1` domain and the same encoding as the
   ordinary preview. The selection retains the original checkpoint.
   The signed target names its immediate predecessor, which in turn
   binds the earlier history.
4. `ReadCatchUp` rechecks the chain, the final signature and both selected
   payloads under current approval and membership. Inspect `Skipped` for
   the number of intervening manifests. Only the final packet receives
   byte verification. Applied and enforced status remain unknown.

The [two-consumer example](../../src/core/syswarden-core/internal/feedreview/catchup_test.go)
uses synthetic signed documents and no live telemetry. The chain proves
continuity from the supplied checkpoint. Establishing that the checkpoint
survived restore and that the target is the latest publication still
requires independent evidence.

### Compare the final acquisition after a gap

For #455, use `ReadAcquiredCatchUp` when the trusted process also holds
the [acknowledged downloads](#compare-a-signed-target-with-acknowledged-downloads)
for the final target. Supply the same one to 32 signed links and independent
catch-up approval as above. Supply one acquisition record per final family
in manifest order. No intermediate payloads or additional requests are
needed. `Fetched` applies only to the final packet. Discard the result at
the earliest publisher lease or consumer review deadline.

Keep the records, signatures, manifests and payloads immutable through
both authority reads. The comparison retains bounded private copies of
the signed headers and acquisition records to detect changes on return.
With 32 missed publications, the 33 signed headers total at most
137,544 bytes. The [temporary payload copy](#keep-the-delivery-stable-through-the-final-lookup)
covers only the final target. No consumer checkpoint
advances. A missing record, expired lease or changed selection withholds
the comparison. Reconcile locally before using any later result.

The [two-consumer regression](../../src/core/syswarden-core/internal/feedreview/publication_catchup_linux_amd64_test.go)
compares a direct review with a full gap for the same final acquisition.
The approvals stay independent. A reapproved replacement still needs its
own publisher evidence. The test uses in-memory responses and does not
exercise live delivery, persistent recovery or enforcement.

## Reproduce the checks

From the repository root with the workspace toolchain, run the focused
tests with the race detector. They use ephemeral keys and synthetic bytes.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^Test(Feed|ReviewEvidence)' \
  ./src/core/syswarden-core/contracts/v5 \
  ./src/core/syswarden-core/peerread \
  ./src/core/syswarden-core/internal/feedreview \
  ./src/core/syswarden-core/response
```

## Remaining acceptance

| Issue | Exercised here | Still required |
| --- | --- | --- |
| #224 | Canonical manifest, counters, bounds and strict decoding | Other consumers, compatibility and export agreement |
| #230 | Exact approval, different approver, expiry and changed preconditions | Durable execution, interruption, rollback and post-action proof |
| #233 | Paired rows, revision, key separation and isolated consumer histories | Live mutual authentication, enrollment, rotation, durable replay protection and reconnect |
| #315 | Four scoped roles and a private, time-limited status view | Identity provider, server integration, UI, audit and capacity validation |
| #455 | Signed packet, local exclusion comparison, bounded gap review and [interrupted acquisition model](FEED_ACQUISITION.md) | Architecture approval, configuration, transport, external fencing, storage, complete host policy validation, activation and live recovery |

Source redistribution rights and constituent changes require separate
review. Native lifecycle checks, operator guidance and release IVV remain
open. These examples make no production or fleet capacity claim.

Keep the supplied exclusions stable until review returns. A resolver
that reuses a list during the peer or time checks invalidates that read,
including the final authorization. Discard the result and obtain the
current selection and approval again.
