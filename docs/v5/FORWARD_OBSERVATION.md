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
result is local to the audit. It does not change the input and ingress
[receipt or alert status](ENFORCEMENT_HEALTH.md). The reader makes no policy
changes and does not query a container runtime.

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
   selection of up to 32 distinct incoming interfaces. If input still
   references the strict allow sets, both forwarding rules must be present.

Both strict and non-strict configurations declare the allow sets. If all
references disappear, the declarations alone cannot establish that the
operator intended strict mode. Compare with the reviewed configuration.

The reader checks referenced set types and flags. Counter values may advance.
Both packet and byte counts must be unsigned 64-bit integers. Additional
conditions, reordered checks or extra rules prevent a match. The
[synthetic tests](../../src/core/syswarden-cli/pkg/firewall/enforcement_forward_linux_test.go)
cover current and older layouts, scoped selectors, changed verdicts and
malformed counters.

The chain name alone says nothing about running services. A match establishes
neither forwarding enablement nor container reachability. It cannot verify
set membership, intended interface coverage, NAT, other chains, the path a
packet took or its verdict. Keep local evidence private and verify those
questions independently before considering a change.
