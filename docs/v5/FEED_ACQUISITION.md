# Conditional acquisition for an optional fleet publisher

**Proposed policy for #455, pending architecture review.** The
[offline model](../../src/core/syswarden-core/internal/feedreview/acquisition_linux_amd64.go)
takes synthetic transport results and a caller-supplied UTC clock. It opens
no connection, writes no files and starts no scheduler. The existing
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

## Interpret one result

`Finish` models one completed attempt. Independent validation supplies the
source, expected digest, observation and expiry for HTTP 200. Verification
must cover the actual representation, including its composition and safety.
The model borrows immutable bytes and checks the digest and size of one
nonempty object up to 8 MiB. Validity lasts at most 24 hours.

| Result | Local decision |
| --- | --- |
| New verified 200 | Accept changed bytes only with a later observation. |
| Same digest on 200 | Replace validators, retain the original observation and expiry, and report expired data separately. |
| Conditional 304 | Recheck the cached bytes and expiry. Require an empty response body and agreement with any returned validators. |
| Invalid 304 or rejected condition (412) | Keep previous bytes and proof. Drop the rejected conditions and wait before a full attempt. |
| Other failure | Keep previous bytes and proof. Enter backoff or suspension. |

Only changed content can proceed to a separate
[distribution review](FLEET_FEED_REVIEW.md). None of these decisions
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
or an unrepresentable delay require review. Delays over 24 hours suspend
automatic attempts without shortening the server delay. A suspension has
no automatic reset. Reject planning before the last check and suspend on
clock rollback during an attempt.

## Evidence still needed

Run the Linux AMD64 examples from the workspace root.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^TestFeedAcquisition' \
  ./src/core/syswarden-core/internal/feedreview
```

The tests count eligible plans and round-trip a cooldown in memory. A live
publisher still requires a fenced, serialized coordinator, authenticated
durable checkpoints, recovery after interruption and a trusted clock.
Only explicit enrollment may initialize empty state. A missing or restored
checkpoint must block acquisition until reconciled.

Transport must enforce endpoint and TLS policy, reject redirects, bound
headers and decompression before allocation, and report cancellation,
timeout, truncation or duplicate validators as failures. Preserve all retry
fields even after a failed body read. Measure actual request counts,
restart and handoff behavior, semantic validation and consumer recovery
before claiming fleet support. Release IVV remains open.
