# Restoring SSH configuration after an activation attempt

Development integration for v5.00.0. Refs #235, #337 and #422.
The coordinator restores the original retained configuration and issues one
separately recorded restoring reload. An explicit root-only
[operator recovery command](SSH_OPERATOR_RECOVERY.md) now connects it to fixed
live systemd paths. The separate
[qualified completion commands](SSH_QUALIFIED_ACTIVATION.md) add exact build and
policy consumption, independent access and durable terminal acceptance. No
installer wiring or release acceptance follows from this component.

## Independent approval and live process

The original migration approval is insufficient to authorize a restoring
operation. Read-only preparation derives a separate `restore-original` digest
from the original plan/parser identity, complete protected history, current
configuration inventory and freshly retained daemon target. Applying recovery
must reproduce that digest. Inspection neither writes nor signals anything.

The original publication and activation records remain intact. An existing
access-evidence record is retained as opaque history, never used to approve
recovery or claim current access. Adding, removing or replacing any original
record invalidates approval. Current target identity is independently bound;
it need not equal the earlier activation target, whose listeners may have
changed since the original attempt.

The coordinator accepts the existing retained systemd process/pidfd adapter.
It holds the journal lock and process lease through restoration and dispatch,
with a bounded lifetime. Original, intermediate and final graphs must pass the
pinned installed parser. The supported profiles preserve endpoints and
authentication settings. Explicit SSH TOML selection is still required;
CIS/OS selection and historical generated defaults do not supply consent.

## File transitions and restart points

Before changing a file, the coordinator writes a private, immutable recovery
intent. Each inverse transition has its own intent and completion record:

1. Exchange the exact retained original main inode back into the active path.
2. Move the exact product drop-in into its nonincluded retained path.

No original inode, administrator content or previous evidence is deleted.
Every mutation rechecks the current inventory, parser, record identities and
retained process. The ordinary file-only rollback path keeps its original
activation fence; it cannot enter this recovery operation implicitly.

While the original SSH service is still running, an interrupted inverse can
resume after reopening and independently approving the same recovery digest.
To carry an interrupted V3 inverse across a planned reboot, first record a
witness on the original boot. After reboot, review and approve the new SSH
service as described in [SSH operator recovery](SSH_OPERATOR_RECOVERY.md#a-v3-inverse-that-must-cross-a-reboot).
Without that original witness the files and journal remain available for
review and the new service cannot resume the inverse.

The recorded before-state repeats only the missing
transition. An exact after-state repairs directory durability and completes its
record without repeating the rename. A completed transition is skipped. An
unexpected inode, extra record, changed target or changed configuration refuses
further mutation and retains all evidence.

Resume derives the target's policy identity from the protected original
publication, after checking the exact recorded inverse phase. It separately
parses the current graph and verifies that it matches that phase, including the
compiled default main-file selection when applicable. Restoring an approved
file therefore does not change the target identity by itself. Parser, manager,
startup, process, network namespace, endpoints and original listener generation
remain bound. Existing v1 recovery approvals and record bytes are preserved;
no record is rewritten or adopted from an unverified current graph.

After both transitions, the installed parser must confirm the live original
graph against its sealed baseline. A distinct restoring-reload intent is then
made durable before the one-shot request. Any presence of this record blocks
replay, including a failed directory sync, cancellation before dispatch, signal
error or lost response. Another attempt requires a separate future recovery
operation; deleting the marker is not a supported procedure.

## Bounded durable reload observation

After the production target observes replacement of every listener and retirement
of the previous process address space, it can publish one immutable
`runtime-recovery-observation.json` record. The record binds the exact recovery,
reload-intent bytes and inode image, restored graph, parser, target, process
summary and before/after listener generations. Retained kernel handles and the
configuration/history guard remain checked through publication. A successful
callback or authenticated connection cannot supply this observation.

The production lease also retains one procfs mount-event descriptor from the
pinned daemon before dispatch. Mount changes invalidate the lease permanently,
even when a later unmount restores the original path metadata and namespace
identity. The descriptor is never reopened to clear an event. This detects a
changed mount view; it does not block mounts or establish policy consumption.

The writer reports its acknowledged publication separately from
`request_returned`. Failed or uncertain publication retains all history and the
no-replay fence. Existing histories without the record remain unchanged; neither
read-only inspection nor a later successful connection backfills it. Reopening
observes the record's presence and exact identity, not the original writer's
lost durability acknowledgement.

## Meaning of the result

Configuration restoration and a returned reload request are separate facts.
Neither proves that the intended policy was consumed or that an administrator
can authenticate. `RecoveryRequired` remains true. The coordinator does not
retire the transaction, adopt historical access receipts or claim completed
migration. Fresh restored-policy access evidence and causal policy-consumption
qualification remain required before operational acceptance.

A separate [read-only restoration assessment](SSH_RESTORATION_ASSESSMENT.md)
reopens the complete inverse history after the restoring-reload intent. It
checks the original graph, parser and current endpoints without repairing or
replaying the request. A visible intent, including one left before a failed
directory sync or dispatch, never becomes a successful runtime acknowledgement.

For #265, the read-only activation and restoration assessments also
repeat the effective configuration check for every declared administrator
context after observing the listeners. A change confined to a `Match`
block can leave every socket unchanged. If a context changes, the assessment
returns no summary. Preserve the journal and the independent recovery
session. Check the original and current per-context settings privately
before repeating inspection. Never replay a reload to clear a refusal.

The [assessment regression](../../src/core/syswarden-cli/pkg/sshpolicy/access_context_linux_amd64_test.go)
uses temporary journals and simulated parser and listener observations.
Before a hardened Debian 13 trial, record the approved inventory, baseline
and verified backup restoration separately. Recheck direct and forwarded
access against that baseline after the native lifecycle and final restore.
Those native checks remain open.

## Validation boundary

Filesystem tests cover original inode and evidence preservation, independent
approval, all inverse rename and synchronization failures, explicit resume,
parser/target/input changes, final parser failure, request cancellation and
replay refusal. A composed test uses the actual serialized request target to
reject reentrant policy callbacks that could deadlock its ownership mutex.
Existing file-only activation fences remain tested.

The installed-parser oracle covers forwarding, CIS and attributed legacy CIS
with declared direct, bastion and Ansible contexts. A separate opt-in runtime
oracle calls the recovery coordinator with disposable OpenSSH daemons and the
actual serialized request target with fixture observation callbacks. It verifies
that the former forwarding restriction
survives disk restoration until the separate reload, then checks restored
forwarding and fresh direct/ProxyJump authentication. It does not exercise the
production systemd binder or establish an enrolled independent controller.

These preliminary component and adapter fixtures alone do not establish
production activation, accepted recovery or native lifecycle completion. The
[current qualified CLI evidence](SSH_QUALIFIED_ACTIVATION.md#native-evidence-and-remaining-lifecycle-cases)
records the later source-bound activation, causal consumption, independent
access, recovery and package-lifecycle results with their exact deployment
limits. Final v5.00.0 IVV acceptance remains separate. BunkerWeb independence
and Linux AMD64 scope are unchanged; remaining #422 work stays consolidated.

## Production recovery adapter oracle

The [isolated systemd oracle](SSH_SYSTEMD_ORACLE.md#integrated-forward-and-recovery-scenarios)
connects the real parser/publication engine to the production activation binder
and fixed-path inspection, restoration and post-reload assessment adapters. It
checks forwarding, CIS and explicitly attributed legacy CIS profiles, exact
retained inodes, independent TOML selection, distinct recovery approval and a
no-op reload that preserves stale daemon policy despite fresh authentication.
The fixture prepares labels explicitly for recovery input; it does not qualify
production SELinux policy lookup. All success and failure scenarios retain the
recovery fence. These observations do not complete migration, independent access
authority or the native package lifecycle.

## Issued access history

[Protected access issuance](SSH_ACCESS_ISSUANCE.md) adds one optional fixed
record. Original restoration preserves it opaquely alongside any receipt, even
when expired, malformed or associated with a revoked controller. Its image is
bound by the independent restoration approval. The closed history can contain
19 entries after the six inverse/reload records, optional forward observation and optional production restoration observation. Controller availability never
authorizes restoration and is not required to inspect or apply this recovery.

For an unanswered activation with a recorded reload observation, the optional
[activation exchange review](SSH_HYBRID_REVIEW.md#review-an-activation-before-recording-a-receipt)
can compare a private controller receipt against the protected target.
Repeat inspection leaves the original record images and the receipt slot
intact. Recording through the existing writer adds evidence and changes
the history used for recovery approval. Obtain a fresh recovery preview
after recording. Never remove the new evidence to reuse an earlier digest.
The [migration history test](../../src/core/syswarden-cli/pkg/sshpolicy/hybrid_activation_linux_amd64_test.go)
checks this boundary in a disposable journal. It interrupts the first
inverse file exchange after the rename, reopens the journal and resumes
the approved recovery with one simulated reload. Native interruption,
rollback and repeat upgrades still require independent tests.

## Separately authorized restored access

The [restoration access commands](SSH_ACCESS_COMMANDS.md#access-after-restoring-the-original-policy)
require a separate enrollment binding the original plan and approved recovery.
They add at most two purpose-specific records after the complete inverse
transition. The ordinary 19-entry observer remains strict; the access path admits
only the exact approved, pinned record images, outside the original history
digest. Original records are never rewritten.

When a valid production observation is present, restored access uses purpose-v2
request, issuance and evidence records. The signed request additionally binds
the observation bytes, inode image and current process/listener generation.
Legacy purpose-v1 exchanges remain valid only for their unchanged legacy
histories; they cannot be promoted or substituted for an observed exchange.

Request preparation, issuance and recording recheck file, parser, authority, time
and endpoint state. A late change suppresses successful delivery while retaining
any durable partial history. Read-only inspection does not reconstruct writer
durability and refuses expired enrollment or challenges. Even valid freshly
authenticated restored access leaves `recovery_required=true`; policy consumption
and terminal recovery acceptance require separate qualification.

For #235, restored access inspection, receipt recording and terminal
acceptance now begin their clock checks before reading the issuance. Even
a backward step within the same second invalidates the operation. Preserve
the original journal and check the clock independently. Reopen with the
original approvals and inspect the receipt slot before considering any
continuation. A time correction cannot renew an expired challenge.
The [restoration clock test](../../src/core/syswarden-cli/pkg/sshpolicy/access_context_linux_amd64_test.go)
uses a temporary journal and simulated time for the original exchange and
a separately approved retry. It covers inspection and recording. Native
clock changes, terminal acceptance and reboot still need verification.

Before recording a receipt, the optional [hybrid exchange review](SSH_HYBRID_REVIEW.md#review-restored-access-before-recording-a-receipt)
can compare the signed observations with the current restoration enrollment,
issued challenge and effective daemon configuration for each target context.
It leaves the exchange available for the original recording operation.

## Accepted recovery continuation and archive custody

The [qualified completion workflow](SSH_QUALIFIED_ACTIVATION.md#restoration-uncertainty-and-retained-backups)
adds explicit continuation above these lower-level inspection and access APIs.
It preserves an unanswered unexpired issuance exactly, or requires separately
reviewed append-only generation recovery for an expired or occupied exchange.
The version-3 request binds its numbered generation, original restoration and
prior record images. Existing version-1/version-2 request and historical observer
contracts are unchanged. Up to four new generations can be retained; malformed
or ambiguous prior records are preserved and refused. No old receipt substitutes
for fresh independent access or current qualified policy consumption.

`ssh-policy recover-retirement` handles only an existing interrupted private
archive relocation. Inspection is read-only. Application requires the exact
fresh `--approve-plan`; optional `--retirement-sha256` selects an existing record
inside the fixed owned store. Completion reports archival custody with
`current_access_verified: false`, performs no reload and creates no runtime
acceptance. This dedicated path validates the expanded immutable history without
weakening the original strict lower-level observer.
