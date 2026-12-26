# Verify retained alert records offline

Use this check when an operator hands over the private records behind an
[alert evidence index](ALERT_REVIEW.md#check-the-evidence-inventory).
For a Linux AMD64 package and profile, it answers three questions.

1. Does each reported result have the exact bytes committed to its position?
2. Which checks still lack a reported pass?
3. Which rules have reported passes for every required position?

A complete index covers 16 component checks and 1,005 rule checks. Preserve
all 78 rules, including the rule excluded from operational metrics. A passing
component cannot fill a rule position. A successful package upgrade cannot
replace a missing removal test.

## Prepare a private handoff

The producer uses the existing template. For each nonmissing slot, set
the result and compute its reference with the
[offline helper](../../scripts/ci/v5_alert_evidence.py). The helper requires
the rule object for a rule check and Python `None` for a component. Keep the
original record bytes, including any final newline. The following producer
example assumes a trusted local collector and a new private binary stream.

```python
from scripts.ci.v5_alert_evidence import record_digest


def retain(index, rule, slot, result, raw_record, stream):
    slot["result"] = result
    slot["evidence_sha256"] = record_digest(index, rule, slot, raw_record)
    stream.write(len(raw_record).to_bytes(4, "big"))
    stream.write(raw_record)
```

Append frames in template order, components first, then each rule and its
checks. Omit missing slots, which keep a null reference. Include records of
failures and skips. Use an individual retained observation for each check.
Do not relabel or pad a shared observation to make the bytes distinct.

Each reference is the SHA-256 of four consecutive byte sequences.

- The ASCII JSON object below, serialized with sorted keys, compact
  separators, ASCII escapes and no final newline.
- One zero byte.
- An unsigned four-byte big-endian record length.
- The unmodified record bytes.

The object contains `schema` set to `syswarden.alert-record.v1`, the index
fields `source`, `artifact_sha256`, `catalog_sha256` and `cell`, and the slot
fields `check` and `result`. The last field, `rule`, is null for components.
For a rule it contains exactly the rule's `id` and `action`.
The [tests](../../scripts/ci/v5_alert_evidence_test.py) include a fixed digest
and a synthetic full handoff. No external evidence is embedded.

Keep previous indexes unchanged. A reference to a bare payload digest
cannot be used as a framed reference. Independently review and pin the
new index before transferring it. Do not derive the trusted digest from
the received file in the verification command.

## Recheck the received bytes

Run the following command in Bash from the trusted checkout. Use separate
access controls for the private files and the approved source, artifact,
profile, package and index digest. Use regular files in a private directory.
The checker reads only standard input and its trusted local inventories.

```bash
set -euo pipefail
index_bytes="$(wc -c < "$PRIVATE_INDEX")"
cat -- "$PRIVATE_INDEX" "$PRIVATE_RECORDS" |
  python3 -B scripts/ci/v5_alert_evidence.py \
    --source "$SOURCE" --artifact-sha256 "$ARTIFACT_SHA256" \
    --profile "$PROFILE" --package "$PACKAGE" \
    --index-sha256 "$INDEX_SHA256" --records-after "$index_bytes"
```

The index limit is 512 KiB. Each frame carries 1 byte to 1 MiB. The total
payload limit is 64 MiB. The checker refuses incomplete, extra, repeated,
misplaced or altered records. It never interprets record contents or
prints payloads, paths, source IDs or digests. Keep both inputs private
and outside hosted CI.

## Read the result

- Exit 2 means the input or binding was invalid. Discard any partial output.
- Exit 1 means at least one check is missing, skipped or failed.
- Exit 0 means every check reports a pass and all expected bytes match.

Require `records_matched` in a framed review. The existing index-only command
does not check the bytes. Review `coverage.components` individually, including
`migration_origin`, `migration_interruption`, `migration_repeat`,
`installed_upgrade`, `reboot`, `rollback`, `uninstall`, `remove` and `purge`.
For each action and risk category, `all_reported_passed` counts whole rules.
One missing result keeps that rule out of the complete count. These two
views count the same rules and must never be added together.

The binding does not establish authorship, freshness, semantics or native
effects. A dishonest producer can supply misleading content. Independently
check signatures, trust decisions, administrative access, unrelated services,
effective filtering and removal after reboot. Review the
[IVV plan](VALIDATION_PLAN.md) separately. Every summary retains
`ivv: not_assessed`.
