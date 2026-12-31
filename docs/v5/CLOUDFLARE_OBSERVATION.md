# Review Cloudflare firewall events offline

Use this v5 candidate to answer two questions about one private export. How
many distinct client addresses had a final blocked request? How many of those
addresses appeared again in a separate blocked request? Neither count proves
that Cloudflare issued a ban on the address.

## Select the site

Follow [configuration review](CONFIGURATION_LIFECYCLE.md#cloudflare-observation)
to enable observation for one zone and one exact hostname. Use the approved
executable and configuration together. A disabled or incomplete selection
refuses the export. This command starts no listener, fetches no credentials
and makes no network or firewall changes.

## Prepare a private projection

Start with the [Firewall Events dataset](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/firewall_events/)
and review the [output options](https://developers.cloudflare.com/logs/logpush/logpush-job/log-output-options/).
Keep original exports private and unchanged. Verify the source account,
delivery, zone and site separately. JSON content cannot authenticate them.

The candidate accepts a strict subset. For each export, prepare one uncompressed sequence of
JSON objects, one per line, each terminated by LF. Limit the batch to 64 KiB
and 256 lines, with at most 2,048 bytes per object. Include exactly these
case-sensitive fields once per object.

| Field | Accepted value |
| --- | --- |
| `ZoneName`, `ClientRequestHost` | Exact lower-case zone and hostname selected in TOML |
| `ClientIP` | Canonical IPv4 or IPv6 string without a scope or mapped IPv4 address |
| `Datetime` | UTC RFC 3339 string at whole seconds with a final `Z`, from 1970 onward |
| `RayID` | 16 lower-case hexadecimal digits |
| `RuleID` | 1 to 128 ASCII letters, digits, dots, underscores, colons or hyphens |
| `Source` | `waf`, `firewallmanaged`, `firewallcustom` or `ratelimit` |
| `Action` | `block`, `allow`, `log`, `challenge`, `jschallenge` or `managedchallenge` |
| `MatchIndex` | Integer from 0 to 65535, with zero identifying the final action |

A missing field, unsupported value, inconsistent action, mismatched site or
truncated last line rejects the batch. Keep the failed export for private
review. Never silently substitute missing fields or round timestamps.

## Replay a synthetic delivery

With the example scope approved, send the same record twice.

```sh
syswarden-core --v5-cloudflare-observe <<'SAMPLE'
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
SAMPLE
```

Expected summary for this invocation:

```json
{"schema":"syswarden.cloudflare-observation.v1","unique_records":1,"duplicate_deliveries":1,"nonfinal_matches":0,"final_block_records":1,"blocked_client_addresses":1,"addresses_with_repeat_blocks":0,"ray_ids_with_multiple_records":0}
```

Within the selected site the reader compares address, time, Ray ID, source,
rule and match index. A repeated delivery counts once even if fields change
order. Different matches stay separate. Conflicting actions for the same key
reject the batch. Only a final `block` contributes a blocked address. A repeat
requires different Ray IDs at different seconds for the same address.
[Ray IDs may repeat](https://developers.cloudflare.com/fundamentals/reference/cloudflare-ray-id/).
Collisions and same-second events can hide repeats. Summaries cannot establish
a complete history across batches or identify an individual behind a shared IP.

## Compare two deliveries

Use `syswarden-core --v5-cloudflare-compare` with the same approved zone and
hostname as the single-export command. Supply the older delivery first and
the newer delivery second. Each must end in LF. Add exactly one empty line
between them. Keep the two original files unchanged and confirm their
delivery order and account independently. Each export retains the limits
above. The combined maximum is 131,073 bytes including the separator.

This synthetic example repeats the first record and adds a later final
block for the same address.

```sh
syswarden-core --v5-cloudflare-compare <<'SAMPLE'
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}

{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:02Z","MatchIndex":0,"RayID":"1123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
SAMPLE
```

Expected counts:

```json
{"schema":"syswarden.cloudflare-comparison.v1","first_unique":1,"new_records":1,"duplicate_deliveries":1,"records_in_both":1,"new_final_blocks":1,"new_blocked_addresses":0,"returning_blocked_addresses":1,"unconfirmed_returns":0}
```

- `first_unique` counts distinct events in the first export. `new_records`
  counts distinct events found only in the second, regardless of timestamp.
- `records_in_both` counts distinct shared events. `duplicate_deliveries`
  includes one delivery for each shared event plus retries within either
  export. Never add those two counters together. An action conflict for the
  same event key rejects the complete comparison.
- `new_final_blocks` counts new records with index zero and action `block`.
  Only those records contribute to the three address counts. Each address
  enters one group at most once.
- `new_blocked_addresses` had no final block in the first export.
  `returning_blocked_addresses` had a final block in both and at least one
  new block strictly after the last original block, with a Ray ID unseen
  for that address in the first export. `unconfirmed_returns` covers the
  other previously blocked addresses with new final blocks. Late events,
  equal seconds and repeated Ray IDs alone cannot confirm recurrence.

All three commands check approval again before releasing counts. If
approval changes during input, review the new selection before retrying.
The comparison retains no history after exit. It cannot authenticate the
transport, recover missing events or establish an active ban.

## Review gaps across two exports

Use `--v5-cloudflare-chains` with the same approval, scope, limits and
two-export framing as `--v5-cloudflare-compare`. This synthetic pair
delivers one earlier match before its final action.

```sh
syswarden-core --v5-cloudflare-chains <<'SAMPLE'
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":1,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}

{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
SAMPLE
```

```json
{"schema":"syswarden.cloudflare-chains.v1","unique_records":2,"duplicate_deliveries":0,"groups":1,"ambiguous_index":0,"missing_final":0,"index_gap":0,"final_block":1,"other_final":0,"gaps_resolved_in_second_export":1}
```

After deduplication, records sharing a client address, Ray ID and UTC
second form a candidate group within the selected site. Read the first
applicable row for each group.

| Counter | Meaning and follow-up |
| --- | --- |
| `ambiguous_index` | Distinct matches occupy one index. Keep the originals and review the grouping. |
| `missing_final` | Index zero is absent. Request the missing final observation. |
| `index_gap` | Index zero is present but an intermediate index is missing. Recheck both exports. |
| `final_block` | All observed positions from zero to the highest index are present once and index zero reports a block. |
| `other_final` | Those positions are present once and index zero reports a different action. |

In this example, the second export fills index zero. The resolved count
is a subset of the last two rows. Do not add it to the group total.
A repeated delivery cannot fill a different position. More matches might
exist beyond the highest observed index. Even an unbroken sequence cannot
prove a unique request, a complete export or a client IP ban.

For private replay, `VerifyChains` requires two adjacent, authenticated
journal windows with the same receiving account and site. Supply the
authority, anchors, receipt times and original export digests independently.
The second receipt must follow the first receipt and cannot precede the
first checkpoint. Retain the original bytes of both exports and the
LF-terminated report. A successful replay confirms only that the counts
match the two verified windows.

## Recheck several exports after an interruption

Use `syswarden-core --v5-cloudflare-replay < reviewed.ndjson` with the
same approved site. Join two to eight complete projections in delivery
order. Keep the final LF on every record and insert exactly one additional
LF between exports. Each export retains the single-batch limits. For this
command only, the combined stream may also be one complete gzip member.
The limits are 524,295 decoded bytes and 528,391 input bytes. A broken
checksum, a second member or a trailing separator invalidates the whole
review. Retain the source files separately.

For example, split one request across two exports and send its final
record again alongside a second request in the third export.

```sh
syswarden-core --v5-cloudflare-replay <<'SAMPLE'
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":1,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":1,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}

{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}

{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:02Z","MatchIndex":0,"RayID":"1123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}
SAMPLE
```

The `syswarden.cloudflare-replay.v1` report counts five deliveries.
Three records are unique. One repeat occurred inside the first export
and one had already appeared in an earlier export. Each repeat belongs
to just one counter. Two groups have a final block, both for the same
address. A repeat block requires distinct Ray IDs and different event
seconds. Retransmitting the same data never adds a second block.

Recompute each group from the entire interval. Count a conflicting
position first, then a missing final match, then an interior gap. Only
unambiguous groups with all positions present contribute final actions.
The output contains counts only. The command rechecks approval before
writing and retains no cursor between invocations.

For a private review of the interval, supply `VerifyReplay` with the
canonical report, both independently retained outer anchors and each
original projection with its authenticated journal window. The verifier
checks the receiver, site, export digests, receipt order, signatures and
checkpoint continuity before reconstructing all counts. A valid shorter
interval cannot replace the requested range. This local comparison does
not authenticate a Logpush sender or authorize a firewall change.


## Explain changes after a late delivery

Use the same approved observation profile and the same two to eight
exports as for replay. Keep the delivery order, including duplicates.
Run this comparison locally on the original private projection.

```sh
syswarden-core --v5-cloudflare-changes < reviewed.ndjson
```

The `syswarden.cloudflare-changes.v1` report compares all but the last
export with the whole interval. In the three-export example above, the
last delivery repeats one observation and adds one record. One complete
block remains, one new group ends in a block and the count rises to two.
No address, rule, request identifier or timestamp appears in the report.

| Count | Interpretation |
| --- | --- |
| `last_new_records`, `last_repeats` | First appearances and retransmissions in the final export. Their sum is `last_deliveries`. |
| `retained_blocks` | Groups counted as blocked on both sides, including groups untouched by the last delivery. |
| `new_group_blocks` | Previously unseen groups that now have a complete final block. |
| `completed_blocks` | Existing incomplete groups that now have a complete final block. |
| `lost_to_gap`, `lost_to_collision` | A later position exposed a gap or duplicate index in a previously complete block. A collision takes precedence. |

Add retained and lost counts to reconstruct `previous_blocks`. Add
retained, new and completed counts to reconstruct `current_blocks`.
Inspect both sides even when the totals match. One newly visible block
can conceal the loss of another. A lost count is not an unblock event.
Changes to the action of an identical observation invalidate the input.

For recovery after restart, use the internal `RecoverChanges` reader
with an approved site, two independently pinned outer anchors and the
private original uncompressed export, frames, checkpoint and signature
for every delivery. Keep immutable handles open through review and close
them afterwards. The reader freezes the trusted public keys before input,
checks one receiving account and adjacent checkpoints, and authenticates
one segment at a time. Any missing bytes, inconsistent receipt times or
failed verification withhold the entire comparison. Compare the rebuilt
canonical bytes with the retained report. The CLI alone cannot establish
journal custody. Neither comparison proves a current ban or permits L3
enforcement.

## Recover evidence separately

The internal journal review rebuilds first deliveries in arrival order. It
binds each first line to its original digest and checks the complete export,
including retries, against an independent digest. Supply the original account,
receipt time, node, initial cursor and expected final checkpoint through the
trusted review context. Verify the signed segment and compare reconstructed
bytes before using its summary. The command above does not persist a journal.

An authenticated delivery system, cross-batch continuity, independent IP
decision authority, withdrawal handling and live qualification remain open.
Keep `mode = "enforce"` unavailable until a scoped, active address decision
with an original deadline and early withdrawal can be independently verified.
Do not translate blocked requests into nftables entries.
