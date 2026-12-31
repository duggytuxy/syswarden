# Hybrid SSH key exchange review

Issue #454 remains open. This Linux AMD64 development component compares
caller-supplied observations. The controller review can also read algorithm
metadata from an existing authenticated client. Separate activation and
restoration checks read protected target state. The reviewer opens no SSH connections,
modifies no SSH policy and enrolls no keys.
No command, package hook or TOML setting invokes it. The mode names below
belong to the Go API. Configuration names and schema version await review.

## How to interpret a review

Call `sshpolicy.AssessHybridSSH` for one declared route at a time. Supply an
ordered list of transports and a separate list of observations. A direct
route has one transport. Include every jump before the destination on a
forwarded route. Each of the 1 to 16 transport labels must be unique within
the route and match the observation at that position, including the operator,
automation or controller role. Keep labels opaque. Review all required
clients independently, including the SysWarden access controller.

| Explicit API choice | Result |
| --- | --- |
| `HybridDisabled` (zero value) | Returns no observations and ignores input. Existing administrator and platform defaults remain intact. |
| `HybridObserve` | Reports each hop, including missing negotiations or no common method. Successful inspection alone says nothing about reachability. |
| `HybridPreferKEX` | Requires a consistent fresh negotiation on every hop. A classical exchange is reported as `classical-fallback`, even when both offers contain a shared hybrid method. |
| `HybridRequireKEX` | Requires a hybrid negotiation and an exclusively hybrid effective server list on every hop. A mixed server list fails even after a hybrid session. |

A policy refusal returns `ErrHybridKEXPolicy` with diagnostics in route order.
Malformed or unsupported KEX evidence returns `ErrHybridEvidence` without
partial results. No mode issues a configuration change or approval. A successful
KEX review cannot establish either form of hybrid authentication.

For each client and server, supply its own installed capability list, effective
list after restrictions, and ordered offer of KEX methods. Exclude protocol
extension markers. The reviewer rejects missing lists, duplicates, unknown
methods, effective methods absent from the installation and any difference
between effective and offered methods or order. The installed list is bounded
to 32 entries. Do not trim unsupported methods to obtain a successful review.
This intentionally narrow comparison can refuse real platform defaults.

The two recognized hybrid names are `mlkem768x25519-sha256` and
`sntrup761x25519-sha512`. The classical comparison set comprises
`curve25519-sha256`, `curve25519-sha256@libssh.org`, the three
`ecdh-sha2-nistp` methods for 256, 384 and 521 bits, and
`diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`,
`diffie-hellman-group18-sha512` and `diffie-hellman-group-exchange-sha256`.
The last method appears in the linked controller library's supported list.
Names match exactly. A new spelling or
vendor extension requires review.

Leave `Fresh` absent when a negotiation was not observed. If present, its KEX
must equal the first common method in client offer order. The review reports
the exact negotiated name only after this comparison. For example, a client
that offers a classical method before a hybrid one can select the classical
method when the server offers both in reverse order. A report that claims
the second choice in this case is inconsistent. The API trusts the caller to
supply complete, fresh observations from the same connection. It cannot
detect replay, an omitted route, a fabricated source or an incorrect role
repeated in both inputs.

## Check the effective configuration

The [native parser](../../src/core/syswarden-cli/pkg/sshpolicy/parser_linux.go)
also accepts complete daemon output with display names, as observed with
OpenSSH 10.6. This form starts with a Port directive and requires one
AddressFamily and one KexAlgorithms value. It preserves value bytes, order
and multiplicity. A partial dump, mixed formats or conflicting spellings
cannot authorize a comparison. The older lowercase format remains supported.

Use `AssessHybridSSHWithServerConfig` to compare each declared hop with
independently captured effective daemon output. Supply one dump per
transport ID, with no extra entries. Both formats must start with a
canonical port, end in a newline and contain exactly one address family
and one KEX list. The resolved methods must match the server evidence in
order. A missing, conflicting or reordered list invalidates the whole
route, even when a different hop already failed policy. The caller must
establish that each dump belongs to the reviewed daemon and context.
The comparison neither invokes the daemon nor authenticates the dump.

When a signature method is observed, compare it with the effective
restrictions for that hop. An explicit `HostKeyAlgorithms` list must include
the server method. An observed client signature conflicts with disabled
`PubkeyAuthentication` or an explicit `PubkeyAcceptedAlgorithms` list that
excludes the method. The older `PubkeyAcceptedKeyTypes` name can appear
alone. Both names together are ambiguous. A conflict at any hop discards
the whole result, including fallback diagnostics. Missing rows in older
dumps leave those restrictions unchecked. An allowed method supplies no
missing signature evidence. The [signed fixture checks](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_receipt_linux_amd64_test.go)
for #454 do not establish live signature support or key lifecycle safety.

An observed client signature also has to fit an explicit
`AuthenticationMethods` setting. Check each hop independently, including
the bastion. Spaces separate alternatives and commas join required factors.
The controller presents one enrolled key. It can use `any` or a standalone
`publickey` alternative. A chain such as `publickey,keyboard-interactive:pam`
or `publickey,publickey` alone cannot explain its successful login.
Keep the existing server requirements and arrange a separately qualified
access path if the controller cannot meet them.

For an operator or automation client a public key can be one factor in a
longer sequence. The signature comparison cannot verify additional factors.
The reviewer recognizes public key, password, keyboard-interactive (including
PAM), host-based and GSSAPI with MIC methods. Unknown methods, empty factors
and repeated settings invalidate the comparison when a client signature is
reported. If signature evidence is absent the result remains unavailable.

For #454, compare the enrolled login on each signed hop with explicit
`DenyUsers` and `AllowUsers` entries. A matching denial takes precedence.
An allow list must include the account. The reviewer accepts literal
case-sensitive names and the whole-name wildcard `*` across repeated rows.
Partial patterns, host restrictions and ambiguous lists withhold the
comparison. Keep existing restrictions and verify these routes separately.
For a hop with `AllowGroups` or `DenyGroups`, supply a complete,
independently authenticated observation of the enrolled account's primary
and supplementary group names for the same signed session. The reviewer
accepts up to 256 distinct literal names. A denial of any membership
takes precedence. An allow list must match at least one group. The same
pattern restrictions apply as for users. A missing, incomplete or reused
observation withholds the entire route comparison.

The receipt does not attest group membership. The reviewer neither
queries an account directory nor changes account or key policy. Verify
the origin and completeness of the group list, account status and per-key
authorization independently.

For an enrolled controller presenting a plain public key, an explicit
`AuthorizedKeysFile none` requires a visible `AuthorizedKeysCommand`
with a clean absolute executable path and exactly one literal
`AuthorizedKeysCommandUser` account. Check the execution account
separately from the enrolled login. A missing, repeated or unresolved
account, the value `none`, or a mixed file list containing `none`
withholds the comparison. The [configuration tests](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_receipt_linux_amd64_test.go)
use supplied text only. They leave the file-backed path intact.
Older dumps without the file setting
leave this check incomplete. The reviewer never opens a named key file
or executes the configured command. Check the actual key, command,
account and restrictions on the server independently.

For #454, when `AuthorizedKeysFile` lists files, check every entry on
every signed hop. The reviewer accepts clean absolute and home-relative
paths in unquoted printable ASCII with no backslashes. It recognizes
`%h`, `%u`, `%U` and `%%` as placeholders without expanding them.
Repeated entries, parent traversal, a directory root or an unknown token
withhold the whole comparison. Keep the server settings intact and
verify unsupported forms independently. Distinct text can resolve to
one file. This check cannot establish which file supplied a key.
`TestHybridReceiptChecksEveryKeyFile` uses synthetic activation and
restoration receipts and preserves the classical bastion result.

For #454, when comparing key restrictions, supply one private
`HybridAuthorizedKey` observation per transport. Identify the exact
authorized entry used for each login independently on the server.
Keep the entry, comments and session identifiers out of reports.
Supplying any entry requires all hops to match the enrolled user, key
and signed session. Omitting every entry leaves per-key policy unchecked.

The comparison accepts a single canonical public key line up to 32 KiB.
It permits options disabling PTY, agent forwarding, X11 forwarding or
user startup scripts. A destination can also use `restrict` or
`no-port-forwarding`. Forced commands, unknown conditions and other
unsupported forms need separate review. Preserve existing restrictions.
`TestHybridReceiptChecksAuthorizedKeyRestrictions` exercises both
activation and restoration. Collection, revocation and key lifecycle
checks remain independent.

For a bastion key with one or more `permitopen` options, the exact
forwarded destination must appear in the list. Each value must be a
quoted canonical numeric address and port. Use brackets around IPv6
addresses. The reviewer checks every entry, including those after a
match. Repeated destinations, repeated single-use options, names and
wildcards withhold the comparison. The limit is 32 options per key.
The daemon must independently permit the same forwarding request.
`TestHybridReceiptChecksBastionKeyDestinations` covers both signed
workflows with synthetic IPv4 and IPv6 destinations.

A time-limited entry must cover the entire approved challenge. For
`expiry-time` the comparison accepts only a quoted UTC value in
`YYYYMMDDHHMMSSZ` form. An expiry at the exclusive challenge deadline
covers the interval. An earlier expiry, a repeated setting, an invalid
date or a time without the UTC suffix withholds the entire route.
Check the server clock and actual key lifetime independently before
issuing a new challenge. `TestHybridReceiptRequiresKeyLifetime` uses
synthetic entries for direct access, a bastion and its destination.
It leaves key files, enrollment and daemon configuration unchanged.

A signed ProxyJump route must also agree with explicit forwarding
settings on its bastion. Check `DisableForwarding` and `AllowTcpForwarding`
for local TCP forwarding. The reviewer accepts `PermitOpen any` or a
single list of canonical numeric destinations and ports, including whole
host or port wildcards. At least one entry must match the controller's
exact destination. A name requiring resolution, an unsupported entry or a
conflicting directive withholds the entire result. Restrictions at the
destination do not apply to the bastion's outgoing channel.

For each direct or forwarded destination the controller opens a session
and runs its challenge command. When present in the effective dump,
`MaxSessions` must permit at least one session and `ForceCommand` must
be `none`. An administrator wrapper needs independent verification.
A forwarding-only jump can prohibit command sessions.

The [challenge](SSH_FRESH_ACCESS_PROBE.md) reads `SSH_CONNECTION` on
the destination. For #454, a destination dump that assigns this variable
through `SetEnv` withholds the entire route comparison. Check all rows,
including any after unrelated assignments. Only plain space-separated
assignments with shell variable names and unquoted, unescaped values
are supported here. Keep the dump private and review other forms
independently. The comparison leaves the daemon untouched. A jump that
only forwards traffic runs no challenge command. This check cannot
establish which environment the session received at runtime.

The [signed route tests](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_receipt_linux_amd64_test.go)
cover synthetic activation and restoration receipts. Missing directives
remain unchecked. Confirm forwarding independently with the installed
daemon and the enrolled key, including any per-key restrictions.

The installed parser tests use disposable configuration files. They check
the effective policy and connection contexts without opening a listening
socket. Parsing a list does not prove that a connection negotiated a method.

## Check the controller client

Use [`AssessHybridController`](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_controller_linux_amd64.go)
for a controller-only route. Supply a separate authenticated Go SSH client
for every transport. Bind each to its independently retained session digest,
observed client offer, server lists and effective daemon dump. The reviewer
resolves the linked library's supported methods and the controller's actual
transport settings, including aliases. It checks the offered order and
reads the negotiated exchange and host key method from the client connection.
Missing metadata, a substituted or repeated session, contradictory offers
or an inconsistent daemon dump invalidate the entire result.

The [local handshake tests](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_controller_linux_amd64_test.go)
use ephemeral keys and anonymous Unix sockets. The forwarding test opens
two nested SSH `direct-tcpip` channels. Each receiving fixture checks the
requested destination and runs the next server directly on that channel.
No TCP listener, external endpoint or installed daemon is involved.

The three authenticated transports pass a required review when all three
negotiate hybrid KEX. A classical middle hop fails that review even with a
hybrid destination and appears as a fallback in preference mode. Refusing
the second forwarding request leaves the route incomplete and produces
no review. The tests compare the session digest on both ends and check
the verified classical client signature at each fixture server.

Offers and daemon dumps are modeled from fixture settings. The controller
alone lacks the server's client signature evidence. The caller must
establish that each supplied client is the fresh connection for that hop.
The signed access receipt format and ordinary controller command are
unchanged. This exercise adds no multi-hop capability to that command.

## Reconcile authentication on both ends

Use `AssessHybridControllerWithServerEvidence` only with independently
authenticated observations from each server. Supply the original controller
inputs plus two maps keyed by the same opaque transport labels.

* Pin the approved client public key for each transport in SSH wire format,
  at most 16 KiB. Never supply a private key.
* Record the server's session digest, negotiated exchange and host key
  method. Capture the client public key digest and signature method from
  successful public key verification. An offer or preliminary key lookup
  does not establish authentication. Use lowercase SHA-256 over the session
  identifier and the exact public key wire bytes respectively.

The review rejects missing or mismatched observations across the entire
route. It compares the verified client method with the same key restrictions
as the controller. An accepted client method is classical. Neither a verified
signature nor a hybrid exchange upgrades the other result. In the forwarded
fixture, a classical middle hop still fails a required review even with all
client signatures verified. An ordinary controller review continues to report
the client method as unavailable.

Review the independent recovery route with fresh observations and its own
approved keys before considering any policy change. The comparison cannot
authenticate its inputs, establish freshness across calls, verify revocation
or prove future access. Keep the existing policy and recovery path on refusal.

## Check a signed controller exchange

Use [`AssessHybridAccessReceipt`](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_receipt_linux_amd64.go)
for a private read-only comparison after the connections have closed.
It opens no connections and changes no enrollment, key, policy or journal.
This optional Go API leaves the controller commands and receipt bytes intact.

1. Establish current read authority, revocation status, trusted time and
   exclusive custody independently. In `HybridAccessPins` supply the approved
   plan digest and separate SHA-256 digests of the exact enrollment, request,
   challenge and signed receipt. For restoration include its approved recovery
   digest and matching restoration enrollment. Leave the recovery digest empty
   only for activation. Never derive approval from the received material.
2. Keep the four original documents in `HybridAccessExchange` on a protected
   reviewer. The enrollment must cover the entire challenge interval. Use
   the original [controller receipt](SSH_CONTROLLER_RECEIPTS.md) before its
   challenge expires. An expired exchange cannot establish fresh access.
3. Supply one `HybridAccessHop` per authenticated session in request order.
   For a forwarded context include its jump first with `Jump` set to true.
   Bind each context and signed session digest to the observed host public
   key digest, verified server and client methods, controller offer, server
   lists and effective daemon dump. An explicit `ListenAddress` can override
   the global `Port`. Require exactly one listener matching the approved
   address and port, allowing a wildcard of the same family. An IPv6
   wildcard cannot establish IPv4 access. Only dumps without listener rows
   use the global port and address family as a compatibility check.
   Neither comparison establishes that a socket is actually listening.

Malformed evidence suppresses the entire result. A policy refusal keeps
diagnostics for all valid hops, including a classical bastion. A signed
receipt authenticates session bindings. The operator must independently
authenticate the negotiation records, offers and daemon dumps. Verify
actual host access and effective restrictions separately. Keep the
administrator's stronger defaults and independent recovery route intact.

The [receipt tests](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_receipt_linux_amd64_test.go)
use authenticated anonymous sockets, synthetic enrollments and receipts,
and modeled daemon output. Reproduce the component checks from the checkout.

```sh
GOMAXPROCS=1 go test -p=1 -count=1 ./src/core/syswarden-cli/pkg/sshpolicy -run '^Test(Hybrid|SSHChallengeIssuanceCannotPredateEnrollment)'
```

## Review an activation before recording a receipt

Use [`AssessSystemdHybridActivationAccess`](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_activation_linux_amd64.go)
on the target as root for an unanswered activation challenge. The approved
version-2 request must bind a recorded reload observation. Preserve legacy
requests for their original workflow. They cannot establish this binding.

1. Keep an independent recovery route available. For a hardened Debian 13
   trial retain the approved baseline and verify backup restoration before
   the trial. Collect the effective daemon output for each administration
   context, including direct and forwarded access. Verify each remote jump
   and its settings independently.
2. Use `HybridActivationAccessPins` with the activation digests above and
   the exact `IssuanceSHA256` and `IssuanceImageSHA256` acknowledged by
   the [original writer](SSH_ACCESS_ISSUANCE.md). Leave `RecoverySHA256`
   empty. Pass the original signed receipt and independently authenticated
   hops in request order before expiration.
3. The reviewer reopens the enrollment and locked journal, checks the
   published configuration and regenerates the request against the current
   parser, process and listeners. Each target dump must match the effective
   output for its context byte for byte. Interchanging dumps with different
   `Match` settings or changing a forwarding setting suppresses all results,
   including possible fallback diagnostics.
4. On `ErrHybridKEXPolicy`, inspect every hop. A classical jump can fail a
   required review even when the target negotiated a hybrid exchange. On
   any other failure, keep the original records and review the current
   target and [recovery options](SSH_RUNTIME_RECOVERY.md) independently.
   Never remove a record to obtain a new attempt.

For the hardened Debian 13 trial in #265, keep the direct and forwarded
administration routes available throughout the operation. During an observed
activation or restoration, the access checks repeat the effective lookup
for each declared target context after the listener rechecks. A change to
a single `Match` block can invalidate the result while every socket stays
the same. If this happens after a durable write, keep the record and inspect
the occupied slot before recovery. Never replay a receipt to replace it.
The [context tests](../../src/core/syswarden-cli/pkg/sshpolicy/access_context_linux_amd64_test.go)
simulate changes before and after recording. They cannot establish uninterrupted
access or the compatibility of a particular installed baseline.

Both activation review and recording check that time has not moved
backward between reading the issuance and validating the receipt.
A reversal within the same second also fails this check. Cancellation
during session close suppresses review diagnostics. If recording was
already attempted, inspect its durable result before taking further action.

Disabled mode opens no resources. A completed comparison consumes no
receipt slot. Recording remains a separate operation and ends eligibility
for this review. A successful comparison cannot establish policy consumption
or authorize a configuration change. The [activation tests](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_activation_linux_amd64_test.go)
use private temporary journals and synthetic observations for #235, #265
and #454. They do not establish native baseline compatibility or live
controller interoperability.

## Review restored access before recording a receipt

Use [`AssessSystemdHybridRestoredAccess`](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_restoration_linux_amd64.go)
on the target as root when a [restoration exchange](SSH_RUNTIME_RECOVERY.md#separately-authorized-restored-access)
has a recorded reload observation and an unanswered challenge. This optional
Go API covers the initial observed exchange (v2) and a separately approved
retry (v3). A legacy v1 exchange lacks the required observation. Disabled
mode returns immediately without opening target resources.

1. Keep the independent recovery route available. Before testing a hardened
   Debian 13 baseline, retain the approved inventory, a protected backup
   and a verified recovery procedure. Preserve the exact effective daemon
   output for each declared access context, including forwarding settings.
2. Supply `HybridRestoredAccessPins` with the restoration pins above and
   the original writer's `IssuanceSHA256` and `IssuanceImageSHA256`. For
   a retry also supply its approved `GenerationSHA256`. Do not infer
   approval from the journal. Keep the receipt and hop observations private.
3. Pass the original signed receipt and ordered hops before expiration.
   The reviewer reopens the protected enrollment and locked journal. It
   compares the request, challenge, restoration history, process and
   listeners. Each target dump must match the installed parser's live
   output byte for byte for that context. A different forwarding setting
   invalidates the entire comparison even when the exchange agrees.
   Independently verify the jump daemon and the origin of all observations.
4. On `ErrHybridKEXPolicy`, inspect every hop for a fallback. Preserve the
   requested policy and existing credentials. Other failures suppress all
   results. If an enrollment was replaced, even with identical bytes, or
   the deadline passed, preserve the old records. Use the
   [reviewed recovery procedure](SSH_QUALIFIED_ACTIVATION.md#restoration-uncertainty-and-retained-backups)
   to assess whether a new exchange is appropriate. Never delete the
   original issuance to retry.

A successful review leaves the receipt slot empty. Recording, checking
policy consumption and accepting restoration remain separate operations.
An already recorded receipt cannot be reviewed through this path.

The [restoration tests](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_restoration_linux_amd64_test.go)
use a disposable filesystem, synthetic signed receipts and modeled parser,
listener and transport observations. They provide component evidence for
#235, #265, #337 and #454. Native migration and rollback, the hardened
baseline, separate unprivileged identities and real client negotiations
still require independent verification.

## Guidance and remaining controls

The design is informed by ANSSI guidance. The reference for the transition
is [ANSSI-FT-116, version 1.0, 2 February 2026](https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_ssh_v2.pdf),
sections 3 and 4, ANSSI, Open Licence Etalab v2.0. The mapping below awaits
independent source review and operator acceptance. It makes no certification
or general hardening claim.

| Concern | Current comparison | Remaining evidence |
| --- | --- | --- |
| Confidentiality and [OpenSSH hybrid KEX](https://www.openssh.org/pq.html) | Separates shared offers, negotiated methods and server settings. | Bind observations to installed binaries, actual libraries, backports, crypto policy and provider or FIPS constraints. Verify enforcement through fresh positive and negative connections. |
| Server and client authentication | Reports each signature separately as unavailable, classical or unqualified. A hybrid or experimental name and a certificate name remain unqualified. | Review [OpenSSH release changes](https://www.openssh.org/releasenotes.html) and qualify actual key formats, enrollment, trust distribution, rotation, revocation, interoperability and rollback on each side. |
| [ProxyJump](https://man.openbsd.org/ssh_config#ProxyJump) and automation | Checks every declared transport separately. | Verify direct, single and multiple bastions, forwarding and Ansible behavior. Bind fresh controller evidence to actual algorithms per hop. The [existing access transport](SSH_FRESH_ACCESS_PROBE.md) records session hashes that cannot establish these facts. |

Classical fallback leaves confidentiality exposure for recorded traffic.
Requiring hybrid KEX can exclude legacy clients and recovery access. Before any
deployment, the operator must review these risks, declare all access routes,
verify independent recovery and explicitly accept the selected trade-off.
A controller limitation must never cause automatic policy relaxation.

Future integration requires separate consent for server and client changes.
Preserve existing keys, trust anchors, administrator configuration and stronger
defaults. Keep installation, upgrade, repair, feed refresh and other optional
modules independent of consent. The [owned drop-in](SSH_DROPIN.md) and
[activation transaction](SSH_TRANSACTION.md) still need qualification for
these controls, including parser and include precedence checks, approval,
reload, cancellation, interruption, drift, recovery, rollback and reboot.

The `TestHybrid` cases cover comparisons and local library handshakes. Native APK,
DEB and RPM defaults, client and distribution matrices, live negotiation,
uninstall, package removal and purge each need independent evidence. These
checks and protected release IVV acceptance remain open.
