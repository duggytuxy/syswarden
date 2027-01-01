# Conditional acquisition for an optional fleet publisher

**Proposed policy for #455, pending architecture review.** The
[offline model](../../src/core/syswarden-core/internal/feedreview/acquisition_linux_amd64.go)
takes transport results and a caller-supplied UTC clock. Its optional
[coordinator](../../src/core/syswarden-core/internal/feedreview/coordinator_linux_amd64.go)
uses injected storage and transport. A response reader handles a single
already obtained HTTP response.
There is no production transport, persistent backend or scheduler. The existing
standalone downloader and fresh installation defaults stay unchanged.

## Keep the cache and the cooldown separate

A cache entry belongs to one source, origin, credential scope and selected
representation. The trusted catalog must bind the exact endpoint, constituent
feeds and validation policy to the source fingerprint. Use an opaque scope
identifier for credentials. Keep secrets and endpoint details out of the
model. A change to any binding makes the old cache ineligible.

Share one cooldown across all sources with the same origin and credential
scope, including after publisher replacement. For example, if one source
receives a 120-second delay at 12:00 UTC on its first failure, another feed
in the same scope cannot start before 12:02 UTC. Consumers must never try
upstream independently or switch credentials to bypass this limit.

`Plan` checks the cooldown, trusted cache metadata and SHA-256 of available
bytes before offering conditions. An eligible entry can supply a single
quoted ASCII entity tag of at most 256 bytes, including an optional `W/`
prefix, and a canonical HTTP modification date no later than the check.
Missing, damaged or expired bytes require a full response. Invalid metadata
or a mismatched selection blocks planning.

## Prepare a conditional request without sending it

An optional [request builder](../../src/core/syswarden-core/internal/feedreview/request_linux_amd64.go)
takes an existing plan and a deadline-bound context. Supply
`FetchAttempt.Request` with the selected source and exact URL digest from
an independently reviewed catalog, the corresponding endpoint and the
current UTC second. The adapter accepts only HTTPS, lower-case DNS names
and simple object paths without credentials, ports, query strings or
fragments. It does not resolve a name or send traffic.

The builder rechecks the original cache before copying either validator.
If an eligible cache has expired or changed, discard the attempt and plan
again. A new unconditional request carries no old validator. All requests
ask for the identity encoding. Do not log request objects or endpoints.

The caller must still check the lease, destination and actual peer, bound
transport and response sizes, disable redirects and retries, and validate
the bytes independently. The offline helper does not install a transport
or select a publisher.

## Exercise a publisher with a reviewed transport

For an opt-in component trial, supply
[`ReviewedExchange.AcquireForReview`](../../src/core/syswarden-core/internal/feedreview/exchange_linux_amd64.go)
with the pinned HTTPS object, an independently authorized transport, a
deadline and a separate verifier for the source bytes. No built-in client
or runtime schedule is selected.

1. Restrict the transport to the approved origin, resolved destinations,
   TLS identity and credential scope. Bound header sizes and timeouts.
   Disable redirects, transparent decompression and automatic retries.
   The adapter calls `RoundTrip` once. The transport must guarantee at
   most one wire request and return the original request on the response.
2. Use the same lease, shared ledger and network selection as the
   publisher review. A missing deadline or mismatched URL stops the
   operation before reservation. Only the reserved cache can supply
   conditional headers.
3. Validate a copy of the exact 200 response independently. A returned
   proof must still match the original bytes. A valid 304 can reuse the
   prior object without refreshing its lifetime. A cache hit, redirect or
   refusal produces no publication record.
4. Honor the recorded cooldown before another attempt. Conflicting
   delivery information on a 429 or 503 suspends automatic retries.

The [TLS trial](../../src/core/syswarden-core/internal/feedreview/exchange_linux_amd64_test.go)
uses a local test server with certificate verification and no external
name lookup. A 200, a 304 and a 429 produce three requests. A fourth call
during cooldown produces none. This measures the test transport only.

## Read an independently authorized response

For #455, [`ReadAcquisitionResponse`](../../src/core/syswarden-core/internal/feedreview/response_linux_amd64.go)
consumes and closes the response from one GET. The caller must independently
verify its origin and credential scope, bound the headers and request time,
and prevent redirects and automatic decompression. No endpoint is selected
or contacted by this reader.

For a 200, supply a nonempty identity representation of at most 8 MiB.
If present, the media type must be `text/plain` or `application/octet-stream`.
Partial, compressed, truncated and oversized data cannot supply a body for
validation. Repeated validators and trailer fields also prevent cache reuse.
A 304 carries no body. A declared `Content-Length` on that response must
match the size of the previously verified bytes. A mismatch drops the
validators and delays a full request.

The reader preserves retry fields even on a failed response. Multiple
server dates, an empty date or declared trailers on a 429 or 503 suspend
automatic retries until the timing is independently reconciled. Preserve
`RetryUncertain` alongside the original fields in an authenticated
interruption record so a successor keeps that suspension. The [HTTP response tests](../../src/core/syswarden-core/internal/feedreview/response_linux_amd64_test.go)
parse messages in memory and count calls through the coordinator. They
supply synthetic verification results. Actual source validation, transport
authentication and durable interruption recovery remain separate checks.

## Check a canonical network response

For #455, use [`NetworkAcquisitionPolicy.AcquireOnce`](../../src/core/syswarden-core/internal/feedreview/coordinator_linux_amd64.go)
for an explicitly selected `ipv4` or `ipv6` representation that already
uses the [distribution network format](FLEET_FEED_REVIEW.md#what-the-offline-reader-checks).
Bind one source, a positive entry range and an exact decimal address
ceiling in the trusted catalog. Use a separate selection for each family.
Missing or inconsistent limits stop the attempt before reservation.

A publisher can also exclude protected networks. Bind the independent
digest from `ProtectedNetworksSHA256` in the catalog as `ProtectedSHA256`.
Supply the matching ordered list in `Protected` locally. Provide both
fields together or omit both. A serialized policy retains only the pin
for this list. Resolve the list again before reuse.
The coordinator copies and checks the list before reservation. A conflict
in a new body or a reused cache triggers backoff and preserves the prior
observation. No protected addresses travel to the transport. Each consumer
still needs its own local exclusions and authorization.

The reader checks the actual 200 body or the reserved bytes on a 304.
It rejects noncanonical, overlapping, unsafe or out-of-budget entries even
with a matching digest. Failure preserves the previous proof and bytes,
enters backoff and discards rejected 304 validators. Reconcile any suspect
cache independently. Source authentication and composition checks remain
mandatory. This optional comparison cannot convert a provider's raw list,
validate a combined publication or establish current enforcement.
The [response tests](../../src/core/syswarden-core/internal/feedreview/response_linux_amd64_test.go)
use synthetic HTTP messages and count calls to the injected transport.

## Check replacements at the publisher

The optional `NetworkAcquisitionPolicy.MaxEntryChanges` setting limits
additions plus removals in a single canonical representation. Bind the
limit in the approved catalog. Zero leaves this comparison disabled.
Positive limits run through 500,000, twice the entry ceiling. A replacement
counts twice even when the totals agree. Changing a prefix length at the
same address also counts twice. Keep the address ceiling in place because
one prefix can cover many addresses.

On initial enrollment every entry counts as an addition. A previous proof
requires the original digest and valid canonical bytes before reservation.
Recover lost or damaged bytes independently. Expired bytes can establish
historical changes only. They remain ineligible for conditional requests.

If an otherwise verified replacement exceeds the limit, `AcquireOnce`
returns `review_required`, preserves the cache and starts ordinary backoff.
At the retry ceiling it returns `suspended`. Investigate the source and
selection before approving a different limit. The
[coordinator tests](../../src/core/syswarden-core/internal/feedreview/response_linux_amd64_test.go)
also check cooldown retention on publisher replacement. This comparison
does not limit cumulative changes across acquisitions, authenticate a
provider or authorize distribution.

### Limit changed addresses

For #455, bind `NetworkAcquisitionPolicy.MaxAddressChanges` in the same
source catalog to limit the number of addresses added plus the number
removed in one replacement. Supply a canonical decimal string from
`"0"` through the size of the selected address family. Omit the field
to leave this check disabled. Entry and address ceilings still apply
independently. The first accepted body counts entirely as additions.

Splitting a /24 into its two /25 halves changes three entries and zero
addresses. Replacing an IPv6 /64 with a disjoint /64 changes two entries
and 36,893,488,147,419,103,232 addresses. The comparison walks both
ordered lists without expanding ranges. Even an expired baseline must
match its historical proof before reservation. Missing or damaged bytes
stop the attempt before a request. An excess on a verified replacement
retains the prior cache and enters the same review and backoff process.
The [synthetic cases](../../src/core/syswarden-core/internal/feedreview/response_linux_amd64_test.go)
also exercise a zero ceiling, unchanged responses and partial overlap.
This comparison cannot measure traffic impact or cumulative changes.

### Set independent limits on gains and losses

The source catalog may also bind `MaxAddedAddresses` and
`MaxRemovedAddresses` in the same network acquisition policy. Use the same
inclusive decimal format as the total limit. Omission leaves that direction
unrestricted. An explicit `"0"` forbids any change in that direction.
Every configured limit must pass. These are publisher review fields, not new
operator TOML keys.

For example, a replacement can retain 128 addresses, add 64 and withdraw
128. A total ceiling of 192 accepts that change. A removal ceiling of 127
holds the same response for review even if the total passes. The previous
verified snapshot and retry delay remain in force. Repartitioning unchanged
coverage costs zero in both directions. The entry limit is separate.

### Preserve a share of the previous coverage

The publisher can bind `NetworkAcquisitionPolicy.MinRetainedBasisPoints`
in the approved source catalog. Use an integer from 0 to 10000. Zero
disables this check. A value of 10000 requires every prior address to
remain covered. Without a baseline only the existing absolute limits
apply. Invalid values stop acquisition before a request.

For example, replacing a /24 with half of that network and a new disjoint
/24 grows the list but retains only 50 percent of its original addresses.
A floor of 5000 accepts that share. A floor of 5001 holds the replacement
for review, preserves the old cache and applies backoff. The comparison
uses exact IPv4 or IPv6 address counts without rounding. The directional
and total ceilings still apply. The floor compares consecutive versions
and cannot guarantee cumulative retention over several replacements.

## Interpret one result

`Finish` models one completed attempt. Independent validation supplies the
source, expected digest, observation and expiry for HTTP 200. Verification
must cover the actual representation, including its composition and safety.
The model borrows immutable bytes and checks the digest and size of one
nonempty object up to 8 MiB. Validity lasts at most 24 hours.

| Result | Local decision |
| --- | --- |
| New verified 200 | Accept changed bytes only with a later observation. |
| Same digest on 200 | Update eligible validators, retain the original observation and expiry, and report expired data separately. |
| Conditional 304 | Recheck the cached bytes and expiry. Require an empty response body and agreement with any returned validators. |
| Invalid 304 or rejected condition (412) | Keep previous bytes and proof. Drop the rejected conditions and wait before a full attempt. |
| Other failure | Keep previous bytes and proof. Enter backoff or suspension. |

For HTTP 200, compare the proof's observation time with the retained
observation even when the digests agree. An older proof enters backoff.
It cannot repair missing or damaged bytes, replace request validators,
clear a rejected strong tag or restore freshness. Keep the last accepted
proof and wait for the shared retry deadline. The [publisher tests](../../src/core/syswarden-core/internal/feedreview/response_linux_amd64_test.go)
check that handoff preserves this deadline and the original comparison.

A verified 200 with a different digest and the same strong ETag as the
previous observation suspends the shared origin and credential scope.
The checkpoint retains the prior cache and has no automatic retry time,
including after publisher handoff. This comparison still applies if the
old bytes are missing or expired. Reconcile the source and validator
independently before resuming. A weak ETag does not assert identical
bytes. Digest, provenance and freshness checks still apply.

After an invalid 304 or a 412, keep a rejected strong ETag only as a
local comparison digest (`RejectedETagSHA256`). It binds the approved
origin, credential scope, source, representation and prior body digest.
It cannot supply a request header. While this pin is present, both
request validators must be empty. A missing proof, malformed pin or
conflicting validator blocks planning. Existing caches without this
optional field remain readable.

For example, after a 412 the next fetch waits for backoff and requests
the full object. A verified replacement reusing the rejected strong tag
for different bytes still suspends the scope. With unchanged bytes, an
absent, weak or repeated tag keeps the comparison and leaves requests
unconditional. A distinct strong tag or accepted change of content
replaces the comparison with the new response's validators.

Only changed content can proceed to a separate
[acquisition and distribution comparison](FLEET_FEED_REVIEW.md#compare-a-signed-target-with-acknowledged-downloads).
For this optional check, retain the in-process record from
`NetworkAcquisitionPolicy.AcquireForReview`. The coordinator issues it
only after comparing the stored proof and bytes and confirming the
publisher lease again. None of these decisions
authorizes activation or renews a ban. Expiry still applies during cooldown.

## Bound retries

The first failure delays another plan by 30 to 59 seconds. The base doubles
per consecutive failure. A deterministic offset below that base depends on
the scope and completion second. The sixth failure suspends automatic
attempts. A successful response resets the failure count.

For 429 and 503, keep the later of local backoff and `Retry-After`.
Decimal seconds start at completion. For HTTP dates, use the larger delay
relative to local completion and the server's `Date`, if present. A missing
or malformed retry value falls back to local backoff. Multiple fields, a
retry field over 128 bytes, an invalid server clock for an absolute deadline
or an unrepresentable delay require review. A comma in a valid HTTP
date is allowed. A value such as `120, 600` could combine two deadlines
in one field. An unparseable value containing a comma, a line break or
a null byte suspends automatic attempts, including during interrupted
response recovery. Preserve the original fields privately and verify
the deadline before resuming the shared scope.
Delays over 24 hours suspend
automatic attempts without shortening the server delay. A suspension has
no automatic reset. Reject planning before the last check and suspend on
clock rollback during an attempt.

If the transport returns a 429 or 503 without the requested origin and
credential scope, the coordinator suspends the requested scope with no
automatic deadline. It cannot safely assign the supplied delay to that
scope or justify an earlier retry. Reconcile the response and scope
independently. A different feed in the same confirmed scope still shares
the delay. The [handoff tests](../../src/core/syswarden-core/internal/feedreview/coordinator_linux_amd64_test.go)
count calls to an injected transport and check that changing publisher
or feed leaves an unresolved suspension in force.

## Reserve one origin before transport

Use an independently issued publisher lease for one exact source. A valid
lease alone cannot authorize an attempt. The ledger must agree on publisher,
epoch and scope, and the shared deadline must permit the request. The
publisher must hold the lease through completion.

1. Read the shared revision and the source cache together. Verify the
   local conditions. Never initialize missing state inside this operation.
2. Record the pending source, the planning time in `ReservedAt` and
   `ReservedCacheSHA256` with the same cache in one revision change.
   The digest covers the proof digest, observation and expiry times, both
   validators and the actual bytes, even if they are damaged or missing.
   Reservations with a comparison pin use a v2 digest that also binds
   the pin. Without a pin, the original v1 digest remains unchanged.
   The pending source binds the scope and representation. Read back the
   reservation and cache before transport. Reevaluate the validators if
   the clock advanced during the write.
3. Issue one transport request. A cancelled request still needs a recorded
   backoff. Preserve retry headers even on partial reads.
4. Commit the new gate and selected cache together against the reservation.
   Compare the stored metadata and bytes, then check time and permission
   before returning. A changed revision withholds the result.

Do not reset an unresolved reservation after a timeout. Recover an
independent account of the last attempt and its cooldown before allowing
another publisher to take over. Readers need a trusted store that fences
all publishers, retains pending state on interruption and cannot roll back
to a previously valid revision. A process-local mutex cannot provide these
properties across machines.

## Change the publisher without resetting the origin

First fence the previous publisher outside this component. Supply the
independently authenticated, quiescent checkpoint and the new publisher
lease to `HandoffPublisher`. The replacement must have a different identity
and the immediately following epoch in the same scope. The ledger advances
one revision and retains the cache, cooldown and any suspension. No
request is made. A pending attempt requires reconciliation before handoff.

After a refused or interrupted write, read back authoritative state before
retrying. A lost acknowledgement can leave the successor committed. An old
checkpoint cannot repeat the transfer. The in-memory test ledger models
atomic updates only. It cannot provide durable storage or external fencing.

### Recover a pending response after interruption

Suppose a publisher records a reservation, receives a 429 with a two-minute
delay at 12:00 UTC and loses the final ledger write. At 12:00:20, the
replacement can recover the attempt only if an independent trusted record
identifies that terminal response. The whole origin still waits until
12:02 UTC. A new lease alone leaves the pending reservation in place.

1. Fence the former publisher and confirm the authoritative revision.
   Keep the reservation blocked if the response is unknown, the original
   reservation time is missing or the clock is unreliable.
2. Authenticate the complete `InterruptedAttempt` independently. It binds
   the reservation, independently observed `ResponseSource`, completion
   time, terminal HTTP status, server date and all retry fields. Require
   a successor lease for the requested source and the next epoch. Never
   infer the response source from the request or the outcome from cache
   bytes or elapsed time.
3. Use `RecoverInterruptedAcquisition` for one compare-and-swap. It checks
   the old gate at reservation time and compares the stored cache with
   the independently authenticated reservation. A missing digest or a
   change to the proof, bytes, comparison pin or either validator blocks recovery. Even a
   valid older backup can fail this check. Reconcile the original state
   independently and keep the origin blocked if it cannot be established.
   Never manufacture a missing digest from the current cache.
4. On a match, recovery records a failure at completion. It preserves the
   previous proof and bytes even for a 200. A 304 or 412 drops the
   request conditions and keeps the local strong tag comparison.
   Long or ambiguous delays still suspend automatic
   attempts. An initially missing or damaged object remains ineligible
   for conditional reuse. The new checkpoint clears all reservation fields.
5. Read back the owner, epoch, cache and cooldown before scheduling. If
   acknowledgement fails, reconcile that exact revision before proceeding.
   Never run a second transfer against a stale receipt.

For #455, a recovered 429 or 503 with an unconfirmed origin or credential
scope suspends the requested scope without an automatic deadline. An
independent record of another representation in the same confirmed scope
still imposes the shared delay. For all other statuses a missing or
different response source leaves the reservation pending, including
the original validators. Keep that reservation until the response can
be established independently.

The [recovery tests](../../src/core/syswarden-core/internal/feedreview/recovery_linux_amd64_test.go)
inject the receipt and ledger. A live implementation must establish who
can attest a terminal response, ensure completeness of its retry fields
and preserve that record independently of the publisher.

## Evidence still needed

Run the Linux AMD64 examples from the workspace root.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^TestFeedAcqui' \
  ./src/core/syswarden-core/internal/feedreview
```

The [coordinator tests](../../src/core/syswarden-core/internal/feedreview/coordinator_linux_amd64_test.go)
race 16 callers on the same initial revision. A loopback HTTP server counts
two real requests across a 429, competing sources, an atomic test-ledger handoff
and a retry at the exact 120-second deadline. An in-memory test ledger
models interrupted writes and a missing acknowledgement. A live publisher
still requires authenticated durable checkpoints, cross-process fencing,
recovery after interruption and a trusted clock.
Only explicit enrollment may initialize empty state. A missing or restored
checkpoint must block acquisition until reconciled.

Transport must enforce endpoint and TLS policy, reject redirects, bound
headers and decompression before allocation, and report cancellation,
timeout, truncation or duplicate validators as failures. Preserve all retry
fields even after a failed body read. Measure actual request counts,
restart and handoff behavior, semantic validation and consumer recovery
before claiming fleet support. Release IVV remains open.
