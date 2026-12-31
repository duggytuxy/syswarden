# Rechecking the firewalld API port zone

## Operator guidance

A firewalld port permission applies to the whole zone. Before enabling the HA
API port, check every interface in the intended zone, including any container
bridges. Set `integrations.ha.firewalld_interfaces` to the API ingress
interfaces in one active zone. With this setting empty, firewalld must have
exactly one interface-bound zone. The CLI selects API ingress independently
of `network.interfaces`.

If two active zones both claim to be the default in the same response,
the CLI rejects that snapshot even with explicit interface selection.
Resolve the inconsistent zone information and repeat the review.

The CLI also remembers whether the selected API zone carried a default
annotation. If that marker appears or disappears during reconciliation,
the CLI stops even when all named bindings still match. Check the
intended scope for unbound traffic and confirm both copies of the port
before retrying. The marker cannot select the API zone. A change between
other zones leaves the selected zone's status unchanged. Versions that
omit the marker throughout provide no evidence of a default change.
The [zone tests](../../src/core/syswarden-cli/pkg/firewall/firewalld_zone_linux_test.go)
simulate a change before any write and after the permanent write,
preserving a separate bridge permission and pending ownership.

If the CLI reports changed bindings, review `firewall-cmd --get-active-zones`
and the NetworkManager connection assignments. Preserve administrator and
container bindings. Check the transaction outcome before retrying.

- Before nftables apply, the CLI stops without applying the candidate.
- After apply but before persistence, the CLI attempts rollback. Verify the
  reported result.
- After persistence, nftables remains committed. Check the exact zone and TCP
  port in both runtime and permanent policy. A late failure can leave the port
  open. Preserve any pending receipt and verify ownership before taking action.
  A pending receipt alone never authorizes deleting a permission.

## Preserve the ownership receipt

The CLI rechecks the shared wrapper receipt even if no obsolete pending
port needs recovery. It compares receipt presence, the need for migration
and every parsed entry, including its zone and ownership status. It reads
back its own pending and final writes. A withdrawn ownership entry can
therefore stop removal even when the port still exists in both scopes.

After final frontend and zone inspection, the CLI checks both scopes
again for every desired firewalld permission and every retirement. This
includes replay when the receipt needs no update. A reload can restore
a removed permission or withdraw an existing one during inspection.
A mismatch stops reconciliation. The CLI leaves the intervening change
in place. It never adopts a pre-existing administrator permission.
Check the receipt and both scopes before retrying. The regression
`TestFirewalldReplayRejectsLatePermissionWithdrawal` covers both owners
with a separate bridge zone.

The CLI also rechecks the selected zone after reading those permissions.
If a bridge joins the zone or a source changes, the same port may now
admit different traffic even when both permission queries succeeded.
Reconciliation stops and any new ownership stays pending. Check the
effective bindings and both scopes before retrying.
`TestFirewalldReplayRechecksZoneAfterMembership` covers late changes
on replay with both owned and administrator permissions.

An obsolete pending port in a different zone also requires checks in
both scopes. The CLI compares the intended API zone again after those
queries. A bridge or source moving during the queries can stop nftables
apply or trigger rollback before persistence. Preserve the pending receipt
and recheck both zones after any reload.
`TestFirewalldPendingRetirementRechecksAPIIngress` simulates both timings
and verifies that a stable check leaves the administrator's ports alone.

If ownership changes during reconciliation, preserve the current receipt.
Check runtime and permanent policy against independent administrator
records before retrying. Do not reconstruct ownership from a visible port.
The [receipt tests](../../src/core/syswarden-cli/pkg/firewall/firewalld_pending_linux_test.go)
use simulated changes between checks. They do not prove exclusive access
against a concurrent writer or detect a replacement with equivalent entries.

## Recover from a partial change

The CLI updates permanent policy before runtime policy. Before a runtime
write it queries the exact permanent port or source again. If another
writer reversed the permanent change or the reply is ambiguous, the CLI
stops and retains the receipt. Check both scopes before any reload.
`TestFirewalldRuntimeWriteRequiresStablePermanentPolicy` simulates a
restore during the runtime query for both addition and removal. In both
cases the CLI repeats the permanent check after the second runtime query
and before the final receipt check. These separate observations
cannot exclude a change after the last query.

Before each firewalld addition or removal the CLI checks the receipt
again and, when the plan selects an API zone, compares its current bindings. A bridge
joining the zone or a withdrawn ownership entry can stop the runtime
operation after permanent policy has changed. A subsequent reload might
bring the partial change into effect.

After checking the zone, the CLI queries the exact permission again before
adding it. If the permission appears during that check, an outstanding
request stays pending. A successful exit with an extra warning or an
ambiguous response cannot establish ownership either. Check both scopes
independently even if a subsequent query reports that the port is open.

For #376, the CLI also checks the reply text when deciding whether a
permission already exists or has disappeared. Only an explicit yes with
exit status zero or no with status one establishes membership. A warning,
empty response or contradictory exit status stops reconciliation. Removal
requires an unambiguous success reply followed by verified absence. A
warning after a permanent removal can leave the runtime rule in place
and the original receipt intact.

Before removing a present permission, the CLI queries it again in the
same scope after the zone and receipt checks. A withdrawal between
observations stops the removal and preserves the receipt. An identical
permission appearing later may belong to another administrator. Verify
its origin before retrying. The [removal tests](../../src/core/syswarden-cli/pkg/firewall/firewalld_pending_linux_test.go)
simulate these responses with the same port open in another zone.

Before reloading, inspect the exact permission in each scope and preserve
the current receipt. Keep independent access available. Review the
intended zone with its administrator and resolve any partial permission
from independently established ownership before retrying. The CLI does
not revert a shared permission automatically. The
[transition test](../../src/core/syswarden-cli/pkg/firewall/firewalld_pending_linux_test.go)
simulates a bridge joining during addition and ownership withdrawal
during removal. A change after the last check can still race a write.

## Verification scope

For issue #376, the CLI compares the zone name, interface names and source
bindings from preflight at each transaction and reconciliation check.
Review source networks, MAC addresses and IP set names alongside interfaces.
Source bindings never select a zone. Unrecognized detail lines or repeated
zone headers stop the operation.

The selected zone must report each source token exactly once. A repeated
token on the same line or another source line stops the check, including
when the CLI selected the only interface-bound zone. Check the original
firewalld output before retrying. Do not remove a binding to resolve a
duplicate report. A repeated source confined to a separate bridge zone
does not change the selected zone's source list.

For duplicate detection, the CLI compares IPv4 and IPv6 network values.
A host and its full-length prefix count as the same binding, as do
equivalent IPv6 spellings and case variants of a six-byte MAC address.
IP set names remain opaque. The CLI does not expand them. The exact
original tokens still have to match on reinspection. The CLI never
rewrites a source spelling.
`TestFirewalldSelectedZoneSourceAliases` covers duplicates within a zone
and collisions introduced after preflight.

If the same source occurs in the selected zone and any other active
zone, the CLI refuses the scope even when its interface names still match.
This includes a second zone with sources only. A source may be moving
between zones. Check the assignments with the administrator and retry
only after they stabilize. The refusal omits the source token.
The [collision test](../../src/core/syswarden-cli/pkg/firewall/firewalld_zone_linux_test.go)
introduces the duplicate between preflight and reconciliation. It checks
IPv4, IPv6 and IP set tokens with both explicit and implicit selection.
The wrapper rules and pending ownership record remain unchanged.

A broader or narrower numeric binding in another zone can also overlap
the API zone. The CLI leaves stable overlaps in place. If an overlapping
address or prefix appears, disappears or moves to a different zone during
the transaction, reconciliation stops. Check both assignments and the
permanent and runtime permissions before retrying. A permanent write
may already have succeeded. Preserve the pending receipt.

The [zone tests](../../src/core/syswarden-cli/pkg/firewall/firewalld_zone_linux_test.go)
cover changed IPv4 and IPv6 overlaps before mutation and after a permanent
write. Disjoint changes remain independent. A verified runtime source
change by the same transaction updates the expected bindings. This check
cannot determine firewalld priority or the effective traffic path.

If the API uses the trusted zone, a planned LAN source addition or removal
can change that same zone. Only a verified runtime change made by this
transaction adjusts the final comparison. Other bindings must still match. A bridge joining
the selected zone triggers refusal even if the configured interface stays put.
The comparison ignores name order. With explicit API selection, a separate
zone can appear if the interface bindings remain unambiguous.

When a plan requests both an API port and a trusted LAN source, the
CLI checks the active zone assignments for that source at preflight
and each API zone inspection. An equivalent address or network in the
API zone or a peer zone outside `trusted` stops the plan. This includes
a bridge zone and a zone with only sources. Keep the original assignment
and ask the zone administrator to reconcile the intended scope before
retrying. The check compares exact network values, leaves broader or
narrower overlaps to the separate checks above and cannot establish
permanent assignments from the active inventory.
`TestFirewalldPreservesExistingSourceAssignments` covers both address
families with simulated changes between checks.

The CLI also rechecks overlaps with the requested LAN source when
the API zone has only interface bindings. A broader or narrower source
appearing, disappearing or moving between peer zones stops the plan.
A stable overlap alone does not stop reconciliation. Check both zones
and their priorities before retrying. The simulated reinspection in
`TestFirewalldRechecksRequestedSourceOverlaps` preserves the pending
receipt without changing any zone. This check requires a planned API
port and does not expand IP sets or inspect permanent assignments.

`TestFirewalldZoneInterfaceDrift_SW_FW_001` and
`TestFirewalldSelectedZoneSourceUniqueness` use local doubles. These checks
cover one transaction. They cannot detect changes that revert between checks,
device replacement under the same name, or membership changes inside an
IP set whose name stays the same. Native
RHEL-family boot, firewalld reload, NetworkManager behavior and real partner
IPv4 and IPv6 traffic still require separate validation.
