# Native nftables structure check

The Linux AMD64 [observer](../../src/core/syswarden-cli/pkg/firewall/enforcement_linux.go)
for [issue #451](https://github.com/duggytuxy/syswarden/issues/451) inspects the
calling thread's network namespace. Each call obtains a fresh sample. A service
status, saved file, previous match or successful action supplies no evidence for
this read. See [enforcement health](ENFORCEMENT_HEALTH.md) for the operator view.

## What each layer checks

| Layer | Table and chain | Required filter hook | Expected policy |
| --- | --- | --- | --- |
| Input | `inet syswarden`, `stateful_protect` | `input`, priority -10 | `drop` for full mode or `accept` for list-only mode |
| Ingress | `netdev syswarden_hw_drop`, `ingress_frontline` | `ingress`, priority -500 | `accept`, with one device or a list of 2 to 32 distinct devices |

Both tables must have the IPv4 set `banned_ips` and IPv6 set `banned_ips6`,
each with interval and timeout flags. The [topology check](../../src/core/syswarden-cli/pkg/firewall/enforcement_topology_linux.go)
requires separate source-address matches and unconditional drop verdicts in
IPv4 then IPv6 order. The input rules include anonymous counters. Their values
may change. The ingress log rules alone cannot establish a match.

The check recognizes the generated loopback, allowlist and logging expressions
in their expected positions when present. A referenced allowlist without a
corresponding set declaration makes the entire observation unknown. An earlier
unrecognized rule prevents a match. Where the IPv6 control-plane dispatch is
present, its complete rule sequence must also match. As a conservative check,
any later expression in the same base chain containing `@banned_ips` prevents
a match, including IPv6 references and similarly named operands.

On input, a declared persistent blocklist requires paired interval sets
with automatic merging and adjacent source-address counter drops after
the dynamic pair. A subsequent expression containing `@syswarden_blacklist`
also prevents a match. Both sets and all their references may be absent
in a dynamic-only layout. `TestEnforcementPersistentInputPair` exercises
both input policies and a fresh observation after restoration. The
observer does not inspect persistent blocklist contents or the ingress
rules for these sets.

| Result | Interpretation at capture |
| --- | --- |
| `matched` | The inspected structure matched this profile. |
| `missing` | A successful table inventory showed the layer's table absent. |
| `mismatch` | The table was present but its inspected structure differed, including an incomplete set or drop pair. |
| `unknown` | The observer could not establish a coherent read. Both layers become unknown and generation is zero. |

## Read boundary

The observer opens the existing private runtime lock read-only and attempts a
nonblocking shared lock. It opens the parent without following symlinks,
pins the directory and checks its identity, mode and ownership again with
the file before returning. Unrelated entries may change during the read.
A missing, unsafe, replaced or busy lock prevents a result. The reader never
creates or repairs the lock. It never writes policy, reloads services or
attempts recovery.

The fixed, identity-checked `/usr/sbin/nft` executable lists table identities
and reads terse JSON only for the two tables above when present. For nft 1.0.9
a second terse text read corroborates omitted declarations, including ingress
device bindings, against object handles. The reader caps each command's
combined output at 1 MiB and sets a 2.5-second context deadline, subject to a
shorter caller deadline. The reader and the CLI compare the effective
deadline with the clock and check the caller directly. A result at or
after the deadline is unknown even if delivery of cancellation to the
reader is still pending. Input, ingress and forwarding lose their status
together, and both portable receipts carry generation zero.

A command failure, unsupported or malformed inventory,
duplicate identity, overflow or timeout invalidates the entire sample.

The boot, network namespace and nonzero kernel generation must agree before
and after the reads. A concurrent change even in another table can invalidate
the sample. The returned values exclude raw commands, tool diagnostics, object
handles, addresses, device names and set contents.

The audit and alert viewer check [forwarding](FORWARD_OBSERVATION.md) from the same
terse host table. They need no additional command or Docker permission.
A shared acquisition failure invalidates all results. A structural
difference in one chain can leave a separate chain intact.

## Limits and verification

A match describes the observed structure at one instant. It does not establish
set membership or expiry, the configured policy mode, intended device coverage,
link state, forwarding behavior, end-to-end packet delivery, rule ownership or
persistence after restart. A generation alone cannot authenticate a node or
establish freshness. A separate authorized source must bind the sample to the
intended node, boot and observation time.

Run the [synthetic tests](../../src/core/syswarden-cli/pkg/firewall/enforcement_linux_test.go)
from the repository root with the project Go toolchain.

```sh
GOMAXPROCS=2 go test -count=1 -p=1 ./src/core/syswarden-cli/pkg/firewall -run '^TestEnforcement'
```

These tests use generated and synthetic observations and temporary lock files.
They cover disappearance after success, partial loss, recovery on a fresh read,
generation and namespace changes, command failure, invalid topology, output
bounds, cancellation, timeout and lock replacement. They do not exercise host
firewall changes or establish release IVV acceptance.

## Local check for declared access

With [declared service access](DECLARED_INGRESS.md), `syswarden audit`
also reports `NFT DECLARED (operator-policy)`. The observer checks the
source on both sides of the read and compares the operator chain, ordered
rules, dispatch and return against the same inet table sample. It uses
the existing generation checks and deadline. It does not launch a second
table inspection or add fields to the v1 or v2 portable receipts.

A missing table is reported as `missing`. A changed rule, absent operator
chain in an otherwise matched input path or inconsistent input structure
can produce `mismatch`. An untrusted sample yields `unknown`, and an
expired observation yields `stale`. A match covers only the inspected
structure. Verify earlier permissions, actual traffic and application
readiness independently.

## Deliver a declared policy observation

In declared mode, look for the additional `SYSWARDEN_DECLARED_TOPOLOGY`
line. Pass its exact JSON payload to `DecodeNativeDeclared`. The
[shared example](../../testdata/contracts/v5-enforcement-declared.json)
uses schema `syswarden.enforcement.v3` and scope
`nft-input-ingress-forward-declared`. Existing readers can continue
selecting the original v1 or v2 line. Never relabel a payload or infer
the declared result from either earlier schema.

The payload associates input, ingress, forwarding and the operator chain
with one generation and capture time. If the inet table is absent, input,
forwarding and declared rules must all be missing. If input is inconsistent,
a declared match is invalid. The operator chain can differ even when
input matches. Generation zero requires four unknown results.

Use the earlier of capture and the trusted acquisition bound for the
30-second window. Check freshness again before display or disclosure.
A missing permission or contradictory payload must not lead to an
automatic retry under a broader scope. The receipt contains no rule
text or port list and authorizes no change.

## Compare four checks without losing the local result

The [v3 review](../../src/core/syswarden-core/contracts/v5/native_declared.go)
keeps the original input and ingress status alongside a separate finding
for all four checks. Use the finding to prioritize an investigation.
For example, the shared example above has a local match and a forwarding
mismatch. The node counts as a mismatch. Its input, ingress and declared
rule results remain visible individually.

For a current receipt, check for **missing** first, then **mismatch**,
then **unknown**. Only four matches give **matched**. At the exclusive
age limit the finding becomes **stale** and the layers lose their earlier
results. A valid generation-zero receipt is unknown until it becomes
stale. An invalid bound supplies no review deadline.

This classification uses the existing v3 bytes. It neither changes the
earlier schemas nor authorizes substituting one of them for a v3 read.
