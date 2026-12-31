# Review a Barracuda WAF export offline

[Issue #587](https://github.com/duggytuxy/syswarden/issues/587) targets a
single L3 decision for the first confirmed client IP lock. This candidate
only counts observations. It starts no Syslog listener, writes no journal
and changes no firewall rule. It cannot confirm that a client was banned.

## Review a finite sample

Review the [integration settings](CONFIGURATION_LIFECYCLE.md#barracuda-observation)
in `modules/40-integrations.toml`. Leave the default disabled unless a local
review is needed. Opt in with `enabled = true` and `mode = "observe"` in the
same table. Validate and review the change through the usual configuration
process. The core requires activation approval bound to the executable and
the effective configuration before it reads any input.

Use a finite file from one account. Supply just the payload, without Syslog
framing. This proposed Firewall Logs format still needs comparison with a
private export from the selected account.

```text
swb1|%t|%lt|%appid|%uid|%ci|%at|%fa|%aid
```

With the approved candidate, this synthetic example reports one unique
request denial, one duplicate delivery and zero reported locks.

```sh
syswarden-core --v5-barracuda-observe <<'SAMPLE'
swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1
swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1
SAMPLE
```

Each line needs a final LF. Limit a payload to 1024 bytes and an export
to 256 lines and 64 KiB including all deliveries. Use a numeric UTC offset
or `Z`, a fractional second and a canonical IPv4 or IPv6 client address.
A truncated sample, an unknown shape or different payloads for the same
application and log ID reject the entire batch. The JSON summary omits
client addresses and raw records. Deduplication ends with this invocation.

## Review a framed Syslog relay export

Use `syswarden-core --v5-barracuda-frames` to check a finite file from a
local relay that has already separated the message from its Syslog header.
The command uses the same approval as the observation command. Supply
one account and application per file. Pin the source, retain the original
records privately and verify relay authentication separately. The command
cannot check the network connection, the sending account or the completeness
of an upstream delivery.

Each frame starts with the exact decimal byte length of its `swb1` payload
and one ASCII space. Write the next length immediately after the payload.
Do not add a trailing line break. The command refuses signs, leading zeroes,
embedded line breaks, mixed applications, inconsistent log IDs and partial
frames. The existing per-message and delivery limits apply. The equivalent
LF-delimited export must fit in 64 KiB, and the framed stream must fit in
66,560 bytes.

This local example simulates a relay forwarding one denial twice and a
different log record once.

```sh
python3 - <<'PY' | syswarden-core --v5-barracuda-frames
import sys

denial = b"swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1"
reported = b"swb1|2026-01-15 12:00:01.000 +0000|WF|demo|r2|192.0.2.1|DENY|Locked|a1"
for message in (denial, reported, denial):
    sys.stdout.buffer.write(str(len(message)).encode("ascii") + b" " + message)
PY
```

The [versioned summary](../../src/core/syswarden-core/contracts/v5/barracuda_frames.go)
contains three frames, one duplicate, two unique IPv4 records and two
denials. Only one denial carries a lock indication. Lock indications on
other actions have their own counter. Count each client once among the
denials with lock indications. Neither counter proves that an address is
currently banned. A later invocation starts a new review. This command
does not create a durable deduplication index.


## Interpret the counts

A denied request does not prove a client IP lock. Neither a reported lock
nor repeated requests establish the lock target, its duration or a right
to act on the host. A fingerprint lock may cover a different subject. The
origin typically sees the reverse proxy on the web path. A client IP rule
can affect direct connections only when that source reaches the host.
Never substitute a relay or an HTTP header for the network source.

The separate offline tests compare scoped observations with an independent
client IP lock record and a complete policy snapshot. They bind the account,
application, endpoint, payload digest, log ID, attack, address and event time.
The tests preserve an exact digest of the original deliveries in addition to
checking the order and bytes of recovered journal frames. They grant no
writer authority.

The preview takes the earlier of the external expiry and the original lock
time plus the local cap. The default cap is 2592000 seconds (30 days).
A ten-minute lock reviewed after four minutes has at most six minutes left.
Replaying it cannot renew the clock. An unknown expiry cannot supply a
deadline. The preview rejects incomplete coverage and protected targets.
A covering prefix or interval already accounts for the address.

## Before live use

Keep enforcement unavailable until a private integration test verifies
authenticated delivery, client IP scope, expiry and early unlock. Verify
durable replay protection, one authorized writer, kernel readback and
recovery after interruption. Preserve independent BunkerWeb, feed and
administrator protection when a claim expires or is withdrawn. Test the
direct and proxied paths separately and record their actual outcomes.

## Compare consecutive exports

The optional `--v5-barracuda-compare` command uses the same activation and
observation checks as the single-export command. It accepts a finite pair on
standard input. It never writes a ledger, contacts the sender or changes a
firewall. Compare only files from the same independently identified account,
application and endpoint. Use UTC receipt times recorded by the receiver.
An input label cannot authenticate a sender.

The following synthetic example needs `jq` and an approved observation
configuration. It sends two copies of one request followed by a new record
from the same client. No sample files or shell variables persist.

```sh
jq -cn '
  "swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1\n" as $a |
  "swb1|2026-01-15 12:00:01.000 +0000|WF|demo|r2|192.0.2.1|DENY|Locked|a1\n" as $b |
  {schema:"syswarden.barracuda-exports.v1",
   account:"lab", application:"demo", endpoint:"store",
   first_received_at:"2026-01-15T12:00:02Z", first:$a,
   next_received_at:"2026-01-15T12:00:03Z", next:($a+$b)}
' | syswarden-core --v5-barracuda-compare
```

Expect one initial record, one new record, one duplicate, one returning
client, one new denial and one new reported lock. Review these fields on
`syswarden.barracuda-comparison.v1` together.

| Field | How to interpret it |
| --- | --- |
| `first_unique` | Distinct IDs seen in the initial export. |
| `new_records` | IDs appearing for the first time in the second export. |
| `duplicate_deliveries` | All deliveries beyond the first copy of each ID, including repeats inside either export. |
| `repeated_ids_across_exports` | Distinct IDs shared by both exports. These repeats already contribute to the duplicate count. |
| `returning_clients_with_new_records` | Clients seen in the first export with at least one new ID in the second. Count each address once. |
| `new_request_denials`, `new_reported_locks` | Separate counts for new records only. One record can have both fields. |

Use the exact field order shown, compact JSON and one final LF. Represent
each complete export as a JSON string including every final LF. Each export
retains the single-input limits. The pair is limited to 132 KiB. Use the
shortest exact UTC RFC 3339 representation with `Z` and up to nine fractional
digits. The second receipt must be later. A different payload under a reused
ID, an unexpected field, a missing line ending or an application mismatch
rejects the whole pair. Comparisons have no memory beyond the two inputs.

## Replay and compare a signed proposal

The following library checks are separate from the counts command.

1. Retain the SHA-256 of the entire private pair independently, including
   delivery order, receipt times and repeated bytes. Retain the trusted
   receiver scope, initial cursor and exact expected final checkpoint.
2. Rebuild the first occurrence of every record at its original receipt time.
   A repeated delivery alone produces no new journal frame. Compare all
   bytes with the signed segment and check both continuity anchors. Even
   when a second export contains only repeats, its receipt must precede or
   equal the checkpoint time. A journal signature does not establish a
   trustworthy clock.
3. Compare the selected event reference to an independent client IP lock.
   A second event from the same address has its own identity. The review
   revision binds the selected event, original pair, checkpoint and external
   expiry. A renewed deadline needs another review.
4. Compare a separately signed temporary block with that revision, exact
   host and epoch, the `barracuda` owner and the eligible address. The
   proposal must follow the checkpoint and respect the external deadline,
   the local cap and the [playbook limit](RESPONSE_PLAYBOOKS.md). A
   protected or covered address, incomplete coverage or less than a full
   second remaining prevents a preview.

The caller supplies current independent trust, a fresh lock observation,
policy limits and effective coverage. Neither the review revision nor the
preview replaces the policy evaluation, operator approval or the transaction
engine. No durable receiver, live lock lookup or kernel writer is enabled.

## Recheck overlapping temporary coverage

The offline review can compare temporary prefixes and inclusive intervals
with permanent coverage. Supply a complete snapshot at review time. An
expired or malformed entry invalidates the snapshot even when another
entry covers the client. Never interpret a failed read as an uncovered IP.

For overlapping matches, `RecheckAt` uses the last matching expiry, capped
at the original decision deadline and local limit. Permanent coverage
keeps the original bounded deadline. Refresh the snapshot before rechecking.
A shorter remaining window stays shorter. The preview schedules no job,
renews no timer and adds no firewall entry.

## Compare the order of denials

Run the consecutive exports example again with
`syswarden-core --v5-barracuda-timeline` at the end of the pipe. Expect
one initial denial, one later denial and one client with a later denial.

```json
{"schema":"syswarden.barracuda-timeline.v1","first_denials":1,"new_denials":1,"no_prior_denial":0,"earlier":0,"same_time":0,"later":1,"clock_conflict":0,"clients_with_later_denials":1}
```

The baseline for each client is its latest distinct denial in the first
export. Each new denial in the second export enters exactly one group.

| Group | Meaning |
| --- | --- |
| `no_prior_denial` | No baseline exists for this client, even if other actions were observed. |
| `clock_conflict` | A baseline exists but either compared timestamp exceeds its own receipt time. |
| `earlier` | An older event arrived in the second export. |
| `same_time` | The two event times agree after UTC conversion. |
| `later` | The second event time is strictly later. |

All comparisons use that fixed baseline. Changing the row order cannot
change the counts. Two later denials for one address count as two events
and one client. Source clocks remain unverified. These counts establish
neither causality nor an IP lock.

The observation, comparison and timeline commands reload and verify the
approval again before writing their reports. A missing or changed approval
at that check withholds the entire report. The two checks do not monitor
every intermediate configuration change.

For a private replay, retain the original export pair separately. Recover
the journal using the independent scope, exact input digest, authority and
both journal anchors. Pass the original report with its final LF to
`History.VerifyTimeline`. It checks canonical encoding and recomputes the
counts from the recovered pair. Equal counts alone cannot identify the
source export or authenticate a sender.

## Check redelivery across a restart

During an observation review, compare the last retained pairs from before
a restart with the first pairs after it. Use the same approved receiver.
Supply two to eight complete pair documents in receipt order, one canonical
JSON line each. The first receipt in each pair must follow the last receipt
of the preceding pair. The limit is 4096 deliveries across eight pairs.

The example below repeats the same three deliveries a minute later.
It uses only synthetic input and the existing observation approval.

```sh
jq -cn '
  "swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1\n" as $a |
  "swb1|2026-01-15 12:00:01.000 +0000|WF|demo|r2|192.0.2.1|DENY|Locked|a1\n" as $b |
  ("00", "01") as $minute |
  {schema:"syswarden.barracuda-exports.v1",
   account:"lab", application:"demo", endpoint:"store",
   first_received_at:("2026-01-15T12:"+$minute+":02Z"), first:$a,
   next_received_at:("2026-01-15T12:"+$minute+":03Z"), next:($a+$b)}
' | syswarden-core --v5-barracuda-replay
```

```json
{"schema":"syswarden.barracuda-replay.v1","windows":2,"deliveries":6,"unique_records":2,"within_window_repeats":2,"prior_window_repeats":2,"request_denials":2,"denials_reporting_lock":1,"clients_reporting_lock":1,"clients_reporting_lock_again":0}
```

Count extra copies within each pair first. Then count one repeat for
each distinct ID already present in an earlier pair. These two counts
plus unique records account for all deliveries. Only a distinct denial
with a reported lock in a later pair can count a returning client. The
example has two distinct records and zero returning clients. Changing
one payload under an existing ID, mixing scopes or truncating the last
line invalidates the entire report.

The command reads finite input and keeps no state between invocations.
It cannot detect a missing whole pair. For a continuity check, recover
each pair with its independent input digest and signed journal anchors.
Pass the histories and both independently retained outer anchors to
`barracuda.VerifyReplay`. It checks every join and recomputes the report.
A checkpoint recorded after the next window begins precludes this check.

Use the returned private index only to compare an independent IP lock.
`Correlate` returns the earliest receipt of that exact record, including
its original checkpoint. The local duration limit still starts at the
original event time. The receiver must independently establish the live
lock, its real deadline and any intervening withdrawal. A repeated log
neither renews a lock nor authorizes a firewall change.

## Reopen private archives and recheck a proposed block

Use [RecoverReplay](../../src/core/syswarden-core/internal/barracuda/archive.go)
with the saved canonical count report and both independent checkpoint
anchors. Supply the original pair, journal segment, checkpoint and signature
as separate bounded streams for each window in order. Resolve the scope,
original pair digest, journal authority and expected endpoint from private
custody before reading. Hold the files immutable throughout the review and
close the readers afterwards. A truncated final segment, missing signature,
unrelated key or discontinuous interval invalidates the entire index.
The report alone cannot recover a receipt.

[PreviewReplayedBlock](../../src/core/syswarden-core/response/barracuda_restart_linux_amd64.go)
uses the first matching receipt. Resolve the active client lock, selected
event, signer, target protections and effective firewall coverage twice
under the same operation lease. A later checkpoint may have a different
signer. The plan signer must be independent of every journal signer in
the interval. Recheck the original expiry and local cap. Withhold the
preview after withdrawal, clock reversal, new coverage or any missing
evidence. A retransmission cannot move the deadline.

This comparison neither approves a transaction nor resumes a suspended
writer. Keep automatic enforcement disabled pending authenticated live
delivery, publisher revocation, durable ownership and kernel verification.
