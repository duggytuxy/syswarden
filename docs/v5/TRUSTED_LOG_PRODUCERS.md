# Explicit trust for service-owned log inputs

Status: development correction for [issue #390](https://github.com/duggytuxy/syswarden/issues/390).
The stable release remains v4.10.4. Component checks do not establish native
container compatibility or final v5.00.0 IVV acceptance.

## Authorization boundary

A legitimate WAF or web service can write its logs as a dedicated non-root UID.
File readability and original-producer authority are separate.
The collector policy rejects an unexpected owner. Do not make a
service root, change its log ownership to root, or grant trust to every account
to bypass that refusal.

An administrator may explicitly bind an exact collector-visible path to its
producer UID in the root-controlled modular configuration:

```toml
[waap]
trusted_log_producers = "/var/log/example-waf/audit.log=999 /srv/example-web/access.log=100999"
```

These are illustrative UIDs, not product defaults or recommendations. Verify the
actual UID and directory ownership in the collector's namespace before creating
a grant. A container image name, service name, numeric UID observed in an error,
or a UID inside a different user namespace does not establish trust. A remapped
container UID must be translated and verified at the collector boundary.

Each grant authorizes that producer to supply security-relevant input. A
compromised authorized service can forge its own log contents; metadata checks
do not authenticate application statements. Client-controlled text within a
legitimate log remains untrusted detection input. Keep source authentication,
rule validation and false-positive review independent.

The legacy equivalent is `SYSWARDEN_TRUSTED_LOG_PRODUCERS`. Migration preserves
its explicit value and creates no grants by default. Both CLI and core reject
malformed policies. At most 32 exact paths and 16 KiB of policy text are allowed.
Globs, duplicate paths, noncanonical spacing, relative paths, UID zero, the
unmapped UID 65534, and the invalid UID sentinel are rejected. Root-owned aggregate files may pass a file-readability check, but they do not
authorize detection effects. The runtime never infers a producer grant from
current file ownership. Unattributed input is rejected before threshold and
deduplication state, firewall mutation or webhook delivery.

## Collection and rotation

With at least one grant configured, the secure core follower owns all file inputs
previously collected by the generated rsyslog WAF bridge, including its web and
system/authentication defaults. The configured ModSecurity and brute-force
sources remain part of collection, and each exact granted path is enrolled too.
The generated bridge has no generic imfile detection inputs in this mode, so an
old wildcard cannot bypass ownership checks after rotation. Optional SIEM export
of SYSwarden's native telemetry remains separate. The generated bridge never promotes raw aggregate file messages into original
producer authority. Historical rendering remains byte-exact only for ownership
recovery and retirement.

The CLI verifies existing sources before reconciling the bridge. Every directory
is opened without following symlinks; its owner must be root, the collector or the
explicit producer for that file. Writable immediate parents are refused. Files
must be regular, singly linked and not writable by group or others. Special
permission bits and wrong owners are refused. A grant for one file does not
apply to another file in its directory or to all logs from the same UID.

The core repeats validation when opening a file and after rotation. It monitors
the held inode for ownership and permission changes, permits draining a verified
unlinked rotation inode, and checks that the configured parent still names the
pinned directory before adopting a replacement. Unsafe replacements stop that
follower with an explicit diagnostic. Authority belongs to the inode that supplied each complete record, including
a partial final record drained from a rotated file. A root-owned replacement
cannot inherit the old non-root producer grant. Nothing is silently adopted,
chmodded or chowned. Discovery occurs at startup; a missing or refused input requires
operator correction and a verified restart/reload, not a claim of full coverage.

Apply the policy with the normal verified `syswarden reload` sequence. A bridge
reconciliation failure prevents activation of the new producer policy during
that sequence. Review its errors before retrying. Starting only the core binary
manually is not a substitute for the bridge transition. Administrator-created
rsyslog inputs are neither modified nor claimed by this policy; review any
independent duplicate ingestion paths separately.

## Original syslog producers

A relay's Unix account identifies the relay, not the original application.
On systemd, explicitly selected original sources use the local native journal.
The core starts a fixed root-owned `journalctl` executable under its existing
service restrictions and retains the reader's process and executable identity.
It verifies the protected local journal roots and current machine and boot
identities. Only trusted original executable, UID, PID and transport fields can
authorize a selected event. Only native journal or local syslog datagrams are
accepted. Service stdout/stderr streams are refused because an unselected
descendant can inherit a stream attributed to its selected parent. Socket datagrams cannot substitute for this native
reader or become a fallback if the reader is unavailable.

On OpenRC, original syslog input still requires the managed rsyslog process,
its protected installed executable, retained process identity and kernel-origin
metadata from an existing annotated `imuxsock` input. Raw messages, tags,
program names, network syslog inputs and JSON embedded in a message cannot
supply either platform's original-producer authority.

Select exact executable and UID pairs separately from file grants:

```toml
[waap]
trusted_syslog_producers = "/usr/sbin/sshd=0 /usr/lib/openssh/sshd-session=0"
```

These paths are examples. Verify the actual executable paths and identities on
the target distribution, including split OpenSSH helpers. UID zero is allowed
only with an explicitly selected executable. No executable is enrolled during
fresh installation or migration. The same canonical-path, duplicate and size
limits apply as for file grants; the unmapped and invalid UIDs remain refused.

On systemd, the native reader selects the current local machine and boot and
only the explicitly granted executable paths. Its protected local inputs include
root-owned user journals because the native logger can store a selected non-root
service there. This does not grant trust to other accounts or remote journals.
It does not read entries preceding the current reader session. After a reader
interruption, it replays only this session's still-fresh interval so messages
written during recreation are not silently lost. Original journal realtime and
monotonic timestamps must both be no older than 30 seconds and no more than
two seconds in the future. A bounded
cursor window prevents duplicate effects across rotation and reader recreation;
full cursor capacity refuses new records instead of dropping live identities.
Malformed, duplicate, unknown, oversized or truncated fields are refused. The
reader's custody and event freshness are rechecked before detection. These
checks use the unchanged core capability set, without process-inspection
capabilities or changes to another application's service.

On OpenRC, the generated fragment consumes parsed kernel socket annotations.
It does not replace an administrator's input modules or logging configuration.
Configure `Annotate` and `ParseTrusted` on the existing selected `imuxsock`
input before activating this policy; do not load a duplicate system socket.
The protected root-owned `/run/rsyslogd.pid` must bind the live relay. The process
and executable remain pinned until exit; a different process sharing its UID
cannot replace them. Missing or denied process inspection refuses attribution.
Even a root-owned relay can be uninspectable if its capabilities exceed the
core's restrictions. Native qualification must use those actual restrictions.

The OpenRC bridge uses JSONF escaping and a receiver-generated timestamp. Its
records have the same 30-second age and two-second future limits, with duplicate
or unknown keys, malformed identities and unselected sources refused. That
receiver timestamp alone does not establish how long an original event was
queued before relay receipt. Delayed source delivery requires separate native
qualification and must not be described as original-event freshness evidence.

Both paths emit bounded local diagnostics when attribution is unavailable,
without recording source messages. They do not fall back to account-only trust.
A valid source identity still does not make client-controlled log content true.
See the upstream [imuxsock documentation](https://docs.rsyslog.com/doc/configuration/modules/imuxsock.html),
[trusted journal fields](https://www.freedesktop.org/software/systemd/man/257/systemd.journal-fields.html)
and [native journal selection](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html).

## Integration and lifecycle scope

This concerns local ingestion provenance. It does not change BunkerWeb's independent
synchronization API, temporary ban durations, source ownership, HA behavior,
firewall rules or the dashboard contract. Existing parser and detection controls
still apply to every accepted line.

External service logs remain administrator/application data. Uninstall, package
remove and package purge must preserve them and unrelated rsyslog configuration.
Only the generated bridge and its exact provenance follow the existing product
removal contract. Historical generated bytes stay available for exact recovery;
a filename or producer grant is not deletion authority.

Component coverage includes configuration migration and CLI/core parity,
explicit-owner rotation, malformed grants, unsafe file or parent substitution,
hardlinks, special files and a failed bridge transition. Native acceptance still
requires actual service-owned logs, applicable user namespace mappings, mandatory
access controls, service reload/reboot, and separate uninstall/remove/purge
preservation checks. Keep issue #390 open until that evidence is available.

## Plain text record boundaries

Configure the producer to emit one record per line. Use only spaces or
tabs for optional leading padding and to separate the first field from
the next. Each collector strips one transport terminator. A remaining
carriage return, line feed or NUL anywhere in
plain text prevents attribution. A byte order mark or nonstandard space
at the first field boundary also leaves the address unknown. In either
case a later service notice cannot supply a substitute address.

The [collector tests](../../src/core/syswarden-core/engine/source_authority_test.go)
retain original record matches without pairing the two deliveries. Check
line endings and field separators at the producer. Keep the original
evidence private and verify a fresh ordinary record through both paths
before relying on attribution again.

## JSON input encoding

Only JSON whitespace may surround an object. A byte order mark, a
nonbreaking space or a vertical tab outside the object invalidates both
the address and request target. The collector keeps any record match
unattributed, even if a service notice inside the object names an address.
Check the producer's output format before resuming attribution.

A JSON object with malformed UTF-8 bytes cannot supply a source address or
HTTP request target. Record-level matches may retain the original bytes as
an unattributed observation. No service capture can replace a rejected JSON
source. Verify the encoding at the collector boundary and preserve the
original record for private review. Do not repair bytes and treat the
result as authenticated input.

Check UTF-16 escapes as well as raw UTF-8. A high surrogate requires an
immediate low surrogate. An unpaired escape anywhere in the object,
including nested metadata, prevents source attribution and pairing across
collectors. Properly paired escapes and literal backslashes remain valid.
The [collector tests](../../src/core/syswarden-core/engine/source_authority_test.go)
use a bundled login rule with both address families. Producer authentication
remains a separate requirement.
