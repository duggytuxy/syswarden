# Inspect the forwarding chain

In a Linux AMD64 development build, run `sudo syswarden audit` from an
authorized session in the network namespace you want to inspect. Under
**Native firewall structure**, read `NFT FORWARD (docker_protect)` separately
from input and ingress. A host input match cannot establish the layout for
traffic routed through the host.

| Forward result | Interpretation and next step |
| --- | --- |
| `matched` | The inspected chain and referenced declarations matched the profile below. Verify the intended route and actual traffic separately. |
| `missing` | The inventory lacked `inet syswarden`, or that table lacked `docker_protect`. Check the namespace and expected deployment. |
| `mismatch` | The table or chain differed from the profile. Compare its declarations and rule order privately with the reviewed configuration. |
| `unknown` | The read was inconclusive. A missing referenced declaration, invalid counter or concurrent change can cause this. Retry after any transaction completes. |
| `stale` | The audit sample reached its 30-second freshness limit. Obtain a fresh sample. |

The [native reader](NATIVE_ENFORCEMENT.md) reuses the same bounded, terse
`inet` observation and kernel generation as the input check. The forward
result also appears on its own line in [interactive alerts](ALERT_NAVIGATION.md).
It does not change the input and ingress [status](ENFORCEMENT_HEALTH.md).
The reader makes no policy changes and does not query a container runtime.

## Portable forwarding observation

Alongside the unchanged v1 record, the audit emits one compact JSON line
prefixed with `SYSWARDEN_FORWARD_TOPOLOGY ` when the capture clock is usable.
For example, the following synthetic observation warrants investigation
of the forwarding chain even though both local paths matched.

```json
{"schema":"syswarden.enforcement.v2","scope":"nft-input-ingress-forward","captured_unix_ms":1800000000000,"generation":42,"input":"matched","ingress":"matched","forward":"missing"}
```

The [v2 codec](../../src/core/syswarden-core/contracts/v5/native_forward.go)
requires all seven fields in canonical order, with at most 512 bytes after
removing the prefix and newline. Generation zero requires all three results
to be unknown. A readable table can yield an inconclusive forwarding result
independently of the local result. An absent input table also makes the
forwarding chain absent. A conflicting report fails validation.

Treat each receipt as a private observation. Independently authorize
the viewer, node, boot, namespace, scope, acquisition time and exact bytes.
Never infer permission to read the forward chain from permission to read
input and ingress. The [terminal model](TERMINAL_ENFORCEMENT.md) and
[fleet projection](FLEET_ALERT_VIEW.md) require explicit forwarding access.
The exclusive 30-second limit starts at the earlier of capture and the
trusted acquisition bound. A new delivery cannot extend that deadline.
Read the [clock contract](ENFORCEMENT_HEALTH.md#receipt-and-clock-contract)
before displaying the result.

## What qualifies as a match

The [matcher](../../src/core/syswarden-cli/pkg/firewall/enforcement_forward_linux.go)
checks the `docker_protect` filter chain in `inet syswarden` for the
`forward` hook at priority `-10` with policy `accept`. Full and list-only
policies share the following order.

1. Accept allowlisted sources for IPv4 and IPv6, then the two source and TCP
   destination port combinations. These exceptions precede the ban checks.
2. Check dynamic bans (`banned_ips`, `banned_ips6`) and then static lists
   (`syswarden_blacklist`, `syswarden_blacklist6`). Each group checks IPv4
   source, IPv4 destination, IPv6 source and IPv6 destination in order.
   Each check requires an anonymous counter followed by a drop verdict.
3. Accept connection tracking states `established` and `related` only after
   all eight checks. Return traffic can therefore encounter a destination
   check before this state rule.
4. Recognize optional IPv4 and IPv6 source checks in GeoIP, ASN and strict
   allow order. The strict allow pair can be unscoped or share the same
   selection of up to 32 distinct incoming interfaces. The reader checks
   each selector independently. IPv4 and IPv6 can list the same devices
   in different orders. Duplicates, extra conditions, a substituted device
   or a selector on only one family produce a `mismatch`. If input still
   references the strict allow sets, both forwarding rules must be present.
5. When the strict pair names interfaces and ingress matches its profile,
   compare the forwarding selection with the devices of `ingress_frontline`
   from the same observation. The [writer](../../src/core/syswarden-cli/pkg/firewall/firewall_linux.go)
   uses one protected interface selection for both. Order can differ
   between chains. A missing, extra or substituted device produces a
   forwarding `mismatch` even if both address families agree. Local
   results stay unchanged.

An unscoped pair or a missing or mismatched ingress path leaves no
comparison. In that case the forwarding result covers its own structure
only. Always read the local status too. Even two matching lists could
differ from the configured selection. This check reads no firewalld zone
bindings and does not infer a compatibility port scope. It exposes no
device names and changes no rules.

Both strict and non-strict configurations declare the allow sets. If all
references disappear, the declarations alone cannot establish that the
operator intended strict mode. Compare with the reviewed configuration.

The reader checks referenced set types and flags. Counter values may advance.
Both packet and byte counts must be unsigned 64-bit integers. Additional
conditions, reordered checks or extra rules prevent a match. The
[synthetic tests](../../src/core/syswarden-cli/pkg/firewall/enforcement_forward_linux_test.go)
cover current and older layouts, scoped selectors, changed verdicts and
malformed counters. `TestEnforcementForwardIngressAgreement` checks both
families in different device orders through the read-only observer,
including an independent forwarding observation when ingress disappears.

The chain name alone says nothing about running services. A match establishes
neither forwarding enablement nor container reachability. It cannot verify
set membership, intended interface coverage, NAT, other chains, the path a
packet took or its verdict. Keep local evidence private and verify those
questions independently before considering a change.

## Remaining acceptance

| Issue | Exercised here | Still required |
| --- | --- | --- |
| #224 | V2 canonical bytes, strict version separation and 15 common observations | Agreement across the remaining consumers and exports |
| #234 | Selected-node header, navigation, pause, resize and expiry | Installed reader integration and terminal accessibility validation |
| #255 | Independent transitions on a quiet or paused alert stream | Wider live source and operator workflow validation |
| #315 | Explicit disclosure permission and ordered 500-member fixture | Deployed identity, transport, dashboard and capacity tests |
| #376 | Synthetic comparison of scoped forwarding and ingress device selections | Real client, proxy and backend traffic in both families, firewalld and NetworkManager reload, reboot and removal with unrelated protection intact |
| #451 | One generation, separate layer status, timeout and recovery on fresh read | Native packet tests, reviewed repair, reload, reboot and release IVV |

Recovery here means the next observation matched again. The viewer never
repairs the firewall or attributes the change to a particular action.

## Compare forwarding with operator rules

With the [declared policy receipt](NATIVE_ENFORCEMENT.md), a matching
operator chain and missing forwarding chain can occur in the same table.
Check the container path separately before concluding that a published
port works. Loss of the entire inet table requires both results and
input to be missing. Ingress is observed in a separate table.
