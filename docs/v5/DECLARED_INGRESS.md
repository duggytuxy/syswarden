# Declared service access on Linux AMD64

The v5 candidate adds an opt-in host policy for administrators who maintain
a list of permitted services. Choose one access model before activation.

| Mode | How an application receives an inbound exception |
| --- | --- |
| `lists` | SYSwarden supplies a list overlay. Keep an independent access policy. Operator rules are refused. |
| `host` | Host policy can adopt local listeners. A discovered port may have broader access than a source-specific operator rule. |
| `declared` | Host policy omits TCP and UDP listener discovery. Declare each application exception explicitly. |

The default selection for each existing installation profile stays unchanged.
The new mode does not delay a service, supervise a socket, poll for readiness
or infer trust from a local process. A matching exception can remain active
while a service is stopped. Another process binding the same port may receive
traffic. Restrict its source, control the service identity and remove unused
exceptions. The mode cannot establish application readiness.

## Prepare a change

Retain a verified backup and an independent management channel. Inventory
the required protocols, address families, sources and ports. Review existing
SSH access, HA, WireGuard, trusted networks, block sets and upstream controls.
Match the product version on both the CLI and core before using this option.

Choose the mode and declare the rules together. Merge into existing tables
without duplicating headers. Replace these documentation prefixes with
approved sources. Place the block in the following module.

`/etc/syswarden/config/modules/99-user.toml`.

```toml
[network]
policy_mode = "declared"

[[operator_policy.rules]]
id = "internal-app"
family = "ipv4"
direction = "ingress"
protocol = "tcp"
destination_port = 8443
source = "192.0.2.0/24"
action = "accept"

[[operator_policy.rules]]
id = "internal-datagrams"
family = "ipv6"
direction = "ingress"
protocol = "udp"
destination_port = 51820
source = "2001:db8:1::/64"
action = "accept"
```

At least one valid TCP or UDP exception is required. ICMP alone is
insufficient. The existing limit of 64 operator rules applies to all protocols
together. The CLI checks the source again before applying policy. A TCP
collision with the effective SSH port, active HA port, enabled honeyports,
62026 or 62027 prevents activation. Existing dedicated permissions and
mandatory restrictions still run first. A narrow rule cannot constrain
a broader trusted-network exemption. An unmatched operator rule returns to
the host policy's final deny path.

This mode requires native nftables authority. An active compatibility
frontend such as firewalld or UFW prevents application of operator rules.
Keep existing protections in place and resolve ownership before proceeding.
Forwarded container traffic requires separate checks.

## Validate and recover

1. Review the [configuration plan](CONFIGURATION_LIFECYCLE.md) and its
   activation effects. Confirm the exception set and obtain fresh approval
   for the exact configuration. Keep a working management session open.
2. After an approved reload, use `syswarden audit` to compare the
   [declared chain and dispatch](NATIVE_ENFORCEMENT.md) with the loaded
   configuration. Verify permitted and refused connections independently
   from the relevant networks, including after reload and reboot.
3. If checks fail, use the independent channel to restore the reviewed
   configuration and repeat approval, activation and access tests. Returning
   to `host` enables discovery again. Review what is listening first.
   Restore a compatible configuration before rolling the binaries back.

The scheduled `update-feeds` and `reload --no-restart` invocations use
`/usr/sbin:/usr/bin:/sbin:/bin` for tool lookup. This does not install
missing tools, extend a feed refresh to a full policy reload or certify
the contents of a system directory.

Packet records support observation. Ambiguous source fields cannot advance
the catch-all tracker. An observed packet source alone cannot authorize an
address ban. Keep the underlying firewall verdict and investigate the
service separately. Synthetic rule and configuration tests do not establish
installed behavior or release acceptance.

## Keep the reviewed policy intact

For #223, the CLI retains the effective firewall mode alongside a loaded
operator rule list and its module identity. A switch between declared
and host policy can change listener discovery even when the rules match.
Changing that mode or clearing a previously nonempty rule list in memory
fails the source check used before firewall changes and product removal.
An installation without operator rules still needs no rule attestation.

An unchanged `99-user.toml` alone cannot establish that the wider host
policy is still current. For a nonempty rule set the CLI rechecks the
configuration directories, master file, TOML module list and identities
used in the merge. A replacement network or integration module can change
trusted sources or reserved ports. Review all such changes before loading
the configuration again. A verified historical HA normalization updates
only the identity of the rewritten file. A later restore invalidates that
review. The separate recovery reader can still inspect the administrator
module after product modules have been retired.

Preserve the module and existing protection on refusal. Review the intended
mode and rules together and load the approved configuration again. The
[component tests](../../src/core/syswarden-cli/config/declared_policy_test.go)
cover loaded, captured and recovery snapshots. Recovery inspects the typed
rules alone and cannot establish the active mode or independent preservation.

A pending module edit or migration also prevents reinspection of a
nonempty policy, even when the administrator module still has its original
bytes. The same applies if a forbidden operator policy environment override
appears after loading. Preserve the transaction files and the existing
rules. Resolve the [configuration transaction](CONFIGURATION_LIFECYCLE.md)
and reload the approved inputs before retrying. The checks surrounding a
file read cannot exclude a later concurrent write.

## Review port reservations before activation

Configuration preview and loading reject declared TCP rules that overlap
the configured SSH port, TCP 62026 or 62027, an enabled HA peer port or
a honeyport in LAN mode. A reserved TCP number does not preclude a UDP
rule on the same number. Activation repeats the check with the effective
ports. A successful preview does not reserve a port or open a socket.

For kernel packet records, the parser expects exactly one standalone
producer marker for catch-all, honeyport or ARP flood. It reads packet
fields only after that marker. Envelope fields cannot supply a missing
source. Ambiguous records must not advance the strike tracker.
