# Explicit original SSH configuration restoration

Development candidate for v5.00.0. Refs #235, #337 and #422. This bounded
recovery command does not enable forward migration or qualify a migration-ready
package. It requires an existing, attributable SSH activation transaction.

## Inspect, review and apply

Run as root with the original independently approved migration plan digest:

```sh
syswarden ssh-policy restore-original --plan-sha256 ORIGINAL_SHA256
```

This reads fixed protected SSH configuration, journal and installed parser
paths. It observes and retains the qualified systemd SSH process but creates,
renames, synchronizes and signals nothing. It does not provision missing state.
Review the original plan and the resulting `recovery_sha256` before a second
explicit invocation:

```sh
syswarden ssh-policy restore-original --plan-sha256 ORIGINAL_SHA256 --apply --recovery-sha256 RECOVERY_SHA256
```

Both digests must be complete lowercase SHA-256 values. The recovery approval
binds the original history and retained configuration to the currently observed
target. Changed input requires inspection again, not forced application. A
missing recovery digest cannot turn an application request into a dry run.
Positional arguments, unknown options and `--config` are rejected; these commands
do not select an alternate configuration tree.

Application restores the exact original main inode, moves the product drop-in
to private retention, verifies the original graph, and records a separate
restoring-reload intent before one request to the retained process. It never
uses a service-manager restart, numeric PID fallback or automatic retry.

## A V3 inverse that must cross a reboot

Before losing the original SSH process, a root operator can witness the
existing interrupted inverse. The original V3 writer must already have
recorded an inverse phase. This command checks the exact live target, boot,
selection file generation, active file graph and journal record images.

```sh
syswarden ssh-policy recover-boot-target --plan-sha256 "$ORIGINAL_PLAN"
syswarden ssh-policy recover-boot-target --plan-sha256 "$ORIGINAL_PLAN" --approve-plan "$WARM_WITNESS"
```

Use the approval digest from the first inspection. Keep the returned
`witness_sha256` with the original plan after the second invocation reports
a durable witness. It identifies the original record inode and bytes. This step writes
one private record while the original target can still be verified.

After a distinct boot, review the new target against that witness. The same
selection generation, interrupted phase, file graph and record images must
survive. Existing reload evidence fences this operation.

```sh
syswarden ssh-policy recover-boot-target --plan-sha256 "$ORIGINAL_PLAN" --witness-sha256 "$WITNESS_IMAGE"
syswarden ssh-policy recover-boot-target --plan-sha256 "$ORIGINAL_PLAN" --witness-sha256 "$WITNESS_IMAGE" --approve-plan "$NEW_RECOVERY"
```

The second approval seals one new target for that kernel boot. Use its
`recovery_sha256` as the recovery digest for the separate restoration
command or the qualified restoration and access exchange. The original
records retain their bytes. Both records accompany any accepted private
archive. A runtime change or a further reboot invalidates this target.

A machine first presented after reboot with only a V3 journal has no
preexisting witness of the original boot and selection generation. Keep the
intact journal and original staged files. A saved original plan, an old
recovery digest or a newly calculated digest cannot create the missing
witness after the original target has exited.

## Input isolation and outcomes

Both forms bypass global configuration loading and normalization, legacy config
fallback and automatic firewall recovery. They validate their own protected
inputs and explicit SSH selection. Inspection is allowed while removal is
pending; application refuses a present or unreadable removal barrier before
opening recovery resources. Neither form starts optional modules or changes
the default installation profile.

JSON output contains only operation/digest identifiers and bounded facts from
this invocation. It never contains configuration, private history, accounts,
network endpoints or process identifiers. `recovery_required` stays true, while
`runtime_activated` and `access_verified` stay false. A successful exit means
the requested inspection or bounded restoration/reload request returned; it
does not mean policy consumption, fresh access or complete recovery was accepted.

An operation error exits nonzero and emits no result JSON. If restoration
or request return was already observed, the error preserves those partial facts
and requires retaining the journal. A failure while closing resources cannot
erase the fact that a reload may already have been requested. Output delivery
failure also exits nonzero and preserves those facts in its error; partial or
lost output is not authority to repeat the command.

## Supported states and limits

Before the restoring-reload record exists, the same independently approved
recovery can resume exact interrupted inverse file transitions. Changed target
identity, ambiguous ownership, administrator drift or unsupported state refuses
further mutation. A missing or unsupported systemd SSH daemon cannot use this
path. OpenRC SSH recovery remains unavailable.

Any restoring-reload record blocks subsequent `restore-original` inspection
and application, including after an uncertain write or dispatch. Do not delete
or alter it. The separate read-only
[restoration assessment](SSH_RESTORATION_ASSESSMENT.md) accepts a complete
restoration history and preserves its runtime and access uncertainty.
The older `assess-activation` command does not accept this expanded recovery
history and is not the next step after restoration. Post-reload recovery
completion, protected independent fresh access evidence, consumed
policy qualification and lifecycle retirement remain under integration.

Use the [signed controller comparison](SSH_HYBRID_REVIEW.md#check-a-signed-controller-exchange)
only as an additional diagnostic. Keep recovery enrollment separate from
activation. Supply its approved recovery digest, the original restored
request and independent observations for every hop. An enrollment change,
an uncovered challenge interval or a different administrative key requires
investigation. Preserve the journal and the original access route. No
comparison authorizes another reload or completes recovery.

The native service-manager, upgrade and removal matrix and final v5.00.0 IVV
remain open. Fresh APK/DEB/RPM packages must select no list and defer activation
until explicit configuration through `syswarden config`. SSH/CIS/OS and optional
integrations require independent TOML selection.
Administrator configuration, existing protection on upgrades, required Alpine
dependencies and BunkerWeb independence remain mandatory. Linux AMD64 only.
