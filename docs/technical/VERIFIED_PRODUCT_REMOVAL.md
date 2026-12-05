# Verified product removal

Status: published in v4.10.4 after protected Patch IVV and independent public
asset verification. The [publication record](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/releases/v4.10.4/README.md)
defines the accepted scope. This reference describes code boundaries; use the
[canonical recovery guide](https://syswarden.io/docs/historical-recovery/)
for operator steps.

## Removal contract

Standalone `syswarden uninstall`, native package removal and native package
purge are separate entry points. Each must retire proven product state while
preserving administrator configuration and effective unrelated protection.
Native package removal must finish runtime preparation before erasing the CLI.
A package-manager exit code alone does not establish that contract.

Removal first checks historical producers, administrator policy and persistent
firewall sources. It then publishes the durable removal barrier, stops exact
managed producers and repeats the checks before retiring their state. Ownership
is established from independent writer records, package authority or complete
supported historical generators. A product-looking path or table name is not
deletion authority.

An unresolved artifact keeps removal incomplete. The CLI and durable evidence
must remain available for recovery. Do not clear a barrier, discard a journal,
flush a shared ruleset or edit a package database to force completion.

## Review map

| Boundary | Implementation | Required observation |
| --- | --- | --- |
| Entry-point ordering | `cmd/removal_prepare.go`, `cmd/uninstall.go` | Refusal preserves the CLI; native payload erasure follows verified preparation. |
| Shared persistence | `pkg/firewall/nft_persistence_*` | Only proven entries change; includes, loader inputs, metadata and original backups remain bound to the plan. |
| Current product rules | `pkg/firewall/nft_removal_*`, `pkg/firewall/nft_policy_*` | Writer authority, runtime claims and kernel generation agree before deletion. |
| Historical Fail2ban | `pkg/firewall/legacy_fail2ban_*` | Exact historical targets disappear; unrelated jails, rules and the shared service remain effective. |
| Core runtime history | `pkg/runtimehistory`, `pkg/firewall/nft_removal_claims_*` | Active and retired claims match actual kernel state before private history archival. |
| Generated host artifacts | `pkg/system/removal_*`, `syswarden-core/fileorigin` | Original identity and bytes are retained where required; unknown directory contents are never recursively adopted. |
| Administrator configuration | `pkg/system/removal_operator_retention_*`, `cmd/recover_operator_configuration.go` | An explicit retention decision preserves reviewed TOML files at their original paths, including later administrator edits. |
| Native finalization | `scripts/ci/package_removal_state.sh`, package scriptlets | No unretired product state is left behind; the documented administrator override and explicitly reviewed configuration survive. |

v4.10.4 also recognizes the standard RHEL-family nftables loader
whose reload command contains a literal `flush ruleset; include` sequence.
Inspection records its exact absolute include path without executing the
command. It accepts `/sbin/nft` through a root-owned, stable `/sbin` link to
`/usr/sbin` and binds the link identity and resolved executable. Other link
targets, injected commands and changed evidence are refused. The shared
persistence reader still rejects symlinks, and retirement never stops or
reloads the shared nftables service.

v4.10.4 also creates a missing `/var/backups` parent through an attested
`/var` directory descriptor when applying retirement. Existing shared backup
storage keeps its owner, mode and contents. Read-only inspection creates nothing;
unsafe metadata, links and concurrent replacement remain errors. The parent is
synchronized before publishing recovery journals or moving original files.

Nftables retirement synchronizes its exact kernel intent before opening
the short-lived generation fence. It then repeats full live ownership inspection
and checks that its source and inputs match that intent. The final guard rechecks
producer quiescence, the original synchronized intent inode and bytes, and the
boot and network namespace. Concurrent kernel changes still invalidate the
single-use transaction. No timeout is extended and no ownership check is skipped.

After successful firewall cleanup and runtime-history retirement, v4.10.4
also removes the empty current compatibility-wrapper receipt. Its exact header,
private mode and single-link inode are checked through the existing quarantined
file-removal path. A receipt with owned or pending permissions, older syntax or
modified bytes remains a blocking recovery artifact. An empty receipt is not a
reason to modify shared firewalld or UFW configuration files or backend backups.

Native post-removal finalization checks and removes an empty `/opt/syswarden/bin`
before its parent. Package managers may leave this directory after erasing the
binaries. Both directories use nonrecursive `rmdir` after metadata and mount
checks. An extra file, child directory, link or mounted path still stops
finalization and keeps the removal barrier for recovery.

v4.10.4 can also resume orphaned WireGuard retirement after a
native manager removes `wireguard-tools` despite a refused product erase.
This fallback applies only after the removal path has prepared product services
and independently established that no WireGuard ownership artifact remains.
It requires two complete, successful systemd inspections of the exact missing
unit, with no active process, queued job, unit fragment or drop-in, and two
independent kernel interface inventories without `wg-syswarden`. A missing
command is never itself evidence of absence. OpenRC, manifest-owned state and
the exact tokenized nftables ownership boundary keep their existing checks.
Active, partial, changing or unreadable evidence preserves the removal barrier.

## Historical recovery boundaries

`recover-removal` separates inspection from an application authorized by the
exact lowercase SHA-256 digest of the reviewed plan. Inspection prints metadata
and declared effects, not private file contents. An apply attempt rechecks the
bound inputs; changed inputs require a new inspection.

The available inventories cover historical product logs, generated lists, UI
snapshots, exact historical root cron records and the former Fail2ban integration.
Legacy data retention also requires the operator to confirm that the listed
files have no other producer. Original bytes are moved to a private recovery
location and are distinguished from active configuration.

The bounded list inventory includes the optional SaaS monitor IPv4 and IPv6
cache files and `syswarden_saas_monitors.pair`. Historical installations may
have only one family or no pair manifest. These files require explicit
`--retain-legacy-lists` review and confirmation that no other producer uses
them. Neither their names nor their pair hashes establish product ownership.
Recovery retains their exact bytes and inodes, including incomplete cache
generations, without interpreting them as firewall input. Changed inputs,
unexpected creation markers and unrelated directory entries cause refusal.

In v4.10.4, the feed writer marks newly created threat
feed compatibility files, provenance commits and immutable snapshots with their
exact name, inode, creation time and content hash. Automatic refresh preserves
that origin only when replacing an already proven file. It never adopts an
existing unmarked file. Removal can privately archive these proven feed artifacts
together with the generated local lists. A modified or copied origin, unexpected
entry, unsafe metadata or changed content prevents automatic retirement.

Existing unmarked IPv4 and IPv6 threat feed artifacts have a bounded
`--retain-legacy-lists` route. This includes at most eight digest-named snapshots
per family, plus each compatibility file and provenance commit. The snapshot name
and the feed-validation provenance do not independently establish file ownership.
The operator must review the exact plan and confirm that every selected artifact
is legacy product data with no other producer before applying its SHA-256 digest.
Recovery keeps original bytes and inodes in a private backup; it does not delete
them or assign new ownership markers. Invalid present creation markers cannot be
bypassed through this route. Re-run the original removal command afterwards.
The feed reader uses the same 32 MiB per-file bound as the publisher, while
ordinary local lists retain their existing smaller read limit.

Snapshot pruning also retains old unmarked generations. Only a generation with
an exact writer-origin marker can be pruned automatically. The publisher's
bounded inventory remains enforced, so an unexpected accumulation requires
explicit recovery rather than unbounded scanning or deletion by filename.

Fail2ban recovery binds the original configuration inventory separately from
the runtime or persistence plan. Persistent entries in a shared nftables source
are reviewed and retired before target jail and runtime retirement. The source
edit retains the original file privately and preserves administrator bytes.
It does not reload the firewall, mutate live rules or stop the shared Fail2ban
service. Applying the later runtime plan stops only the proven historical
targets and verifies that unrelated live protection remains present.

Shared-source review also follows balanced administrator rule fragments inside
independent tables. It verifies the original and active include contexts before
each edit and after interruption. Fragments inside a selected Fail2ban table,
references to retired targets and changes to an administrator dependency cause
refusal. Literal administrator table replacement is preserved. One adjacent
`add table`, `flush table`, and literal include sequence per source is supported
only when the included file declares that complete independent table. Recovery
does not execute these loader commands or acquire ownership of their targets.

An interrupted unused-definition retirement has a separate resumption mode.
It requires the original file-plan digest and a fresh review of current
protection. It does not replace the original evidence with a new ownership claim.

The historical `syswarden_f2b` table may remain when it contains independently
verified administrator objects after exact product retirement. Completion then
requires the reviewed persistent edit, retired historical producers, original
private backups and matching live administrator state. The table's name alone
cannot justify deleting it or ignoring its contents.

Complete dedicated-table retirement additionally requires original kernel
evidence containing the exact historical action output, with no administrator
objects or table annotations. A versioned plan binds that evidence before the
action is stopped. The final deletion uses a kernel generation fence, so an
intervening rule change causes refusal. An empty intermediate table is accepted
only with the original bound table identity. An already empty table without
that evidence does not acquire deletion authority. Existing version-one plans
keep their original meaning and cannot silently authorize whole-table removal.

## Historical persistent-source recovery

A separate `recover-removal --retire-legacy-firewall-persistence` route accepts
an independently retained v4.02.8 generation-input capture supplied with
`--historical-inputs`. It recognizes only the complete supported historical
empty-set source. Every reserved product table must already be absent. This
route does not infer ownership of live set populations and never deletes live
rules or reloads the shared firewall.

The private capture binds the original configuration evidence and original
host-input evidence separately from the candidate source. Its description and
evidence files must be regular private files in a private directory under
`/root`. File hashes bind the reviewed bytes; they do not authenticate their
historical origin. Applying requires both the exact plan digest and
`--confirm-historical-inputs`, confirming that the supplied values describe
independently retained original inputs. Values reconstructed from the candidate
source or from an agreeing live ruleset do not satisfy this requirement.

The bounded include graph binds the actual loader, source identities and
metadata. Applying stops managed product producers, rechecks absent runtime,
retains original source and shared-file backups privately, and removes only
recognized product entries. Administrator bytes in shared files remain intact.
Modern ownership receipts, transaction journals or removal progress must use
their original recovery route; this procedure cannot replace those records or
broaden an earlier plan. Interrupted retirement can resume only with the same
input evidence, loader authority and reviewed digest. Completion of this route
covers persistent-source retirement only; repeat the original removal command
to handle the remaining product state.

## Historical iptables compatibility recovery

The v4.02.8 writer also prepended IPv4 compatibility permissions to `ip filter`
when the `iptables` executable was already available. These rules have a
separate recovery boundary. The shared `filter` table is not product ownership,
and a `SYSWARDEN_CORE` comment alone does not authorize a deletion. Removal
refuses recognizable unresolved historical state before erasing its payload,
then repeats that check under the firewall lock and after product cleanup.
Opaque comments are resolved through a separate read-only iptables observation,
including a remaining peer-port rule from a partial historical generation.
A uniquely matching, unmodified rule with committed wrapper-manifest ownership
keeps its existing cleanup route. Duplicate rules, pending ownership and
modified expressions remain unresolved. An unrelated administrator comment
does not become a product ownership marker. The legacy kernel backend is
inspected separately when present, even if the active alternative uses
`nf_tables`. Existing manifest-owned cleanup requires the exact matching active
backend; unowned legacy-backend rules require separate verified recovery.

`recover-removal --retire-legacy-iptables --historical-inputs /root/private-capture/review.json`
accepts independently retained original generation evidence. The description
uses schema `syswarden-historical-iptables-inputs-v1`, generation `v4.02.8`, the
original boot and network namespace identity, and original HA/subnet inputs.
Its evidence entries, in order, bind `configuration`, `nft-before`,
`nft-generated`, `iptables-generated`, and `iptables-before`. Every entry names
a separate private file by basename and SHA-256. The last capture may be omitted
only when the original nftables observation proves there were no compatibility
rules. The description and evidence must remain private regular files in a
private directory under `/root`.

This is an operator-reviewed origin claim, not a historical writer receipt.
Confirm that the captures are original, that SYSwarden was the only writer in
the recorded generation interval, and that all retained rules belong to the
administrator or another application. Do not manufacture missing observations
from the current ruleset. Applying requires `--apply`, the exact
`--plan-sha256`, and `--confirm-historical-inputs`. Missing evidence, a different
boot or namespace, a partial generation, unsupported backend, or changed
container identity keeps recovery incomplete. This route currently supports
complete canonical IPv4 compatibility blocks on the `nf_tables` backend.

Planning checks the complete original ordered rule delta against the historical
generator and the independent iptables text capture. Only its added handles
can be selected. Identical rules already present, and independently reviewed
later administrator additions, remain untouched. The current shared ruleset,
retained remainder, source identities and producers are bound to the review.
The output contains hashes, handles, counts and declared effects without private
configuration or network addresses.

Applying first makes the product producers quiescent and publishes immutable
private intent under `/var/backups/syswarden-retired-v1/iptables-v1`. It then
uses a single kernel generation-bound rule transaction. A concurrent kernel
change rejects the transaction; a failed operation aborts the entire batch.
Neither the shared table nor its chains are flushed or deleted. An interrupted
attempt can resume only from the exact intent and the complete original or
complete resulting state, never from a partially matching rule list. An exact
private receipt also distinguishes the reviewed administrator remainder from
unresolved historical state during subsequent removal checks. That receipt
cannot authorize a new deletion or accept changed rules.

This route retires runtime compatibility rules only. Independently managed
iptables persistence and other administrator loaders are not edited or
reloaded. Review their original sources separately, retain unrelated behavior,
and verify that product rules do not return after service reload and reboot.
Complete standalone uninstall, package remove and package purge remain separate
native verification requirements.

## Administrator iptables preservation after a new review

An administrator rule can deliberately have the same comment as an older
product rule. A comment alone never proves ownership. A historical retirement
receipt preserves only the exact reviewed remainder in its original boot and
network namespace. After a reboot or a reload that changes rule handles, its
previous approval cannot be reused.

After independently verifying that historical product rules are absent, use
`recover-removal --preserve-operator-iptables` to inspect a new preservation
plan. This route requires no IPv4 compatibility ownership entries and retains
the existing historical host and integration preflights. Inspection is possible
before the removal barrier exists; the ordinary removal path still attests and
stops product producers independently. It supports the IPv4 `filter` table
on the `nf_tables` backend only. Legacy-backend ambiguity remains blocked.

Privately review the complete output of `sudo iptables-save -t filter` and
`sudo nft -a list table ip filter`, plus the administrator's persistent loaders.
Every remaining rule must belong to the administrator or another application.
If this cannot be established, preserve the rules and original evidence for
separate recovery. Do not use this decision to retain unresolved product rules.

Applying requires all three options: `--apply`, the exact `--plan-sha256` from
the dry run, and `--confirm-operator-iptables`. It creates only a private decision
under `/var/backups/syswarden-retired-v1/operator-iptables-v1`. No rule, service,
configuration, ownership manifest or removal barrier is changed by this action.
The private decision grants preservation, never ownership or deletion authority.
Then retry the original uninstall, remove or purge command.

The decision binds the complete table structure, rule order, handles, expressions,
iptables text, boot and network namespace. Packet and byte counters can advance
normally. Any policy or identity change requires another explicit review.
Existing manifest-bound rules must use their original cleanup path. This
preservation decision cannot bypass their ownership checks or the separate
persistent-source, integration and service removal checks.

## Administrator configuration retention

An operator-supplied `99-user.toml` remains administrator-owned. Additional
customized modular configuration has an explicit recovery inventory:

```sh
sudo syswarden recover-removal --retain-operator-config
```

This route requires a removal already in progress with managed product services
stopped. It inventories the master `config.toml` and bounded, private TOML files
directly inside the `modules` directory. Exact pristine generated defaults are
excluded. Links, executable files, unknown entries and invalid TOML are refused.
The output contains paths, metadata and hashes, without configuration contents.

When `config migrate` preserves an original empty `99-user.toml` created
by `EnsureDefaults`, the review can identify it separately under
`retained_fresh_template`. Check the listed administrator files, the
template's original inode and content digest, and the fingerprints of its
creation and of the migration master. Approval keeps that template at its
original path. It authorizes retirement of the verified master while those
witnesses still match. A separate decision is required to move the template
to private recovery storage. Include it in the removal inventory until then.

The administrator files use the existing private v1 decision. A separate
record under `/var/backups/syswarden-retired-v1/preserved-fresh-user-template`
keeps the approved template evidence after the master retires. Preserve both
records. An interruption between their publication can be retried with the
same digest after reviewing the state. Existing explicit decisions for this
path retain their original meaning.

After confirming the administrator files and any separately displayed template,
apply the exact digest printed by inspection using the same flag with `--apply`
and `--plan-sha256`. For standalone removal, repeat the original uninstall.
For native removal, check whether the package manager still registers the
original package before retrying the operation.
The decision preserves bytes, permissions and inodes at the original paths. It
grants no deletion authority and does not classify neighboring files.

A private immutable record allows native finalization to honor this decision
after the CLI has been erased. Later administrator edits remain protected,
including edits made between native remove and a subsequent purge. New paths
require a separate review. Retained configuration and its private decision must
be distinguished from an active product installation; they do not load rules or
start services. Flat legacy configuration and arbitrary directory contents are
outside this modular retention route.

On Alpine, inspect the output of both `pre-deinstall` and `post-deinstall`.
Check the installed name with `apk info -e syswarden` or
`apk info -e syswarden-base`. APK can return success and unregister a package
even when both scripts fail. A second `apk del` for an unregistered package
cannot replay those scripts. Preserve the removal barrier, transaction
receipts and the original private payload copy. Verify that copy against its
authenticated package before using its CLI to inspect outstanding recovery.
For a fresh Alpine installation with an applied policy, the installed recovery
hook checks an explicit, single-name `apk del syswarden-base` or
`apk del syswarden` request, including `--purge`. An APK v1 fresh launcher
receipt binds the installed payload, native registration and launcher parents.
Its first observation occurs after package extraction. It cannot establish
whether `/etc/apk/commit_hooks.d` already existed before APK registered it.
The hook refuses this direct erasure before the native package changes. Keep
the registered installation and administrator configuration in place. This
refusal leaves removal pending.

This check recognizes the installed native APK parent, its database lock and
the selected registration. The supported global options are `--no-cache`,
`--no-network` and `--repositories-file /dev/null`. Indirect dependency
removals, other argument forms, transactions without commit hooks and other
package managers fall outside this prevention evidence. The commit hook does
not receive the solver's complete transaction. Future fresh enrollment needs
the original protected directory generation and prior registration inventory
before the first package member is unpacked. An older receipt cannot supply
that history.

For a historical APK upgrade, the older recovery CLI can refuse inspection with
`APK terminal has unknown or unresolved evidence` after the native package
has already gone. Keep the original journal and private archive. A matching
filename, a copied executable or a newly installed CLI does not supply the
original package authority. Do not remove the retirement receipt to get past
that refusal.

APK can also remove the pre-existing empty `/etc/apk/commit_hooks.d` after
erasing its last registered hook. Older recovery executables can then report
`APK launcher lifecycle ancestry is unsafe`. Keep the shared directory's loss
as a separate outstanding item. Recreating the name cannot restore the original
inode. To review administrator TOML in this case, the retained CLI must support
verification of the closed inactive historical upgrade, the original gate
retirement, the surviving ancestors and the exact package and World changes.
Another hook or registered claimant, a substituted directory, or an incomplete
journal prevents this recovery. Only the explicit configuration-retention
approval can publish the preservation decision.

A configuration-retention decision preserves the reviewed administrator files.
On candidates with the separate barrier-disposition command, use the executable
in the original private archive to inspect the remaining barrier.

```sh
"$retained_cli" recover-removal archive-apk-removal-barrier
```

Check the exact directories listed for preservation, the existing TOML
decision digests and the current configuration digest. To approve only this
disposition, repeat the same command with `--approve` and the printed lowercase
SHA-256. The command preserves each listed directory at its original location.
It moves only the verified original removal marker to the protected recovery
archive on the same filesystem. A changed file, competing name or unknown
runtime producer requires separate review. An interrupted operation can be
inspected with the same command and resumed with its original approval.
A `closed` result rechecks the archived inode, its approval, the native package
state, the retained directories, the disabled product services, schedules and
firewall state. The shared Cronie service can remain stopped. The recovery CLI
checks the root crontab and the protected scheduling directory for product
entries, transaction records and the package writer lock. It leaves the
administrator's scheduler in its existing state. Recheck after reboot and
verify unrelated protections.
Retain the private approval, closure and original marker along with the
existing backup. An older archived executable cannot gain this capability by
copying a different CLI into the archive.

The remaining product paths and unrelated protection still need independent
verification after reload and reboot. See the
[Alpine recovery procedure](../v5/MINIMAL_NATIVE_INSTALL.md#apk-recovery-before-native-erasure).

### Archive three empty directories from the original Alpine installation

The v4.10.4 pre-install script creates missing directories and accepts existing
ones. An administrator can create a directory during the same installation.
Recovery requires an independent observation of the successful installer
syscall for each original directory. Keep all three at their original names
if any creation is ambiguous, including when only snapshots, a transcript
and timestamps survive. The earlier marker approval preserves six directory
identities. This operation requires a separate approval.

Use the original retained CLI from a package that includes
`archive-apk-source-directories`. Keep the original marker, its closure, the
launcher retirement, and all configuration-retention decisions together.
An older archived CLI cannot be replaced with a different binary. Keep its
unresolved directories in place.

Expose independently verified ext4 backups from immediately before and after
the historical installation as separate read-only block devices. Mount each
with `ro,noload,nodev,nosuid,noexec`. Both filesystems and the live root must
come from the same ext4 volume. Supply their complete block device SHA-256
values and the original successful offline APK installation transcript inside
the after backup. Both original databases, the installed source script, and
the directory generations must agree with the historical upgrade and the live
archive. Each directory must have been born after the original transcript was
opened and before APK committed its new database.

The supported witness uses a dedicated Ed25519 public key enrolled before
installation at `/etc/apk-source-directory-witness.pub` (root-owned mode
0644, one standard-base64 public key and a final newline). Both backups must
retain that same file generation. The independent observer keeps its signing
key outside the observed system. Supply its protected root-owned mode 0600
evidence envelope. Its canonical JSON contains `payload` and
`ed25519_signature` as base64 byte strings. The signature covers the original
payload bytes in the `syswarden-apk-independent-kernel-installation/v1`
format, including both image digests, the filesystem UUID, the original APK
path and digest, and the installation transcript digest. The after backup
must still contain the original signed x86_64 v4.10.4 APK at that path.

The observer must retain loss-free Linux audit records for the installation
and fanotify records for creations on the target filesystem. These must
identify the original APK process, the measured pre-install executable opened
by that process and executed by its child, and the successful BusyBox
`mkdir -p` for each exact path. Each independent creation notification must
agree on the creator thread and the ext4 handles of the parent and new
directory. A statement approving three pathnames, signing a reconstruction,
or adding a witness key after installation cannot establish these facts.

```sh
"$retained_cli" recover-removal archive-apk-source-directories \
  --execution-sha256 "$EXECUTION_SHA256" \
  --before-root /mnt/before --before-sha256 "$BEFORE_SHA256" \
  --after-root /mnt/after --after-sha256 "$AFTER_SHA256" \
  --installation-log "$ORIGINAL_LOG_PATH" \
  --witness "$INDEPENDENT_INSTALLATION_WITNESS"
```

Review the three empty directories, the private destinations, the retained
configuration and the original closure digest. Repeat the command with
`--approve "$PLAN_SHA256"` to move the original `/etc/syswarden/lists`,
`/etc/syswarden/tls` and `/var/lib/syswarden` directories into the protected
recovery archive on the same filesystem. The three TOML parent directories
remain at their original names. A replacement, a new member or a competing
package claim requires a separate review. Following interruption, inspect
with the same executable, both original backups and the signed witness,
then reapply the same approval. After a cold restart, check the `closed` stage, the absence of the
three active names, the unchanged retained configuration and independent
services and firewall protection. Identify the three archived empty
directories as private recovery backups.

### Assess a replacement disk for an already erased historical APK

If the system image was populated from a staging directory after APK ran,
the package transcript describes the staging filesystem. It cannot identify
who created the directory on the deployed ext4 volume. Preserve the original
disk offline. A file-level copy can preserve contents, ownership, access
controls and hard links while assigning new filesystem handles. Keep the
original disk with the signed records for any later check that depends on
those handles. The [restored-disk migration for an active v4.10.4
installation](../v5/OPENRC_NFTABLES_OBSERVATION.md#preserving-the-historical-openrc-logging-dependency)
requires a verified pre-install backup from that machine.

Use the following checks to assess a replacement after APK has already erased the package.

1. Preserve the source and its backing chain. Attach it read-only to an
   independent rescue system with ext4 journal replay disabled. Review the
   native script results, marker closure, private archives, administrator
   files and directories. Stop if recovery of the source is still in progress.
2. Inventory the entire source. Record every proposed omission by exact path,
   type and contents. On the new volume compare every retained entry by type,
   content, link target or group, owner, permissions, extended attributes and
   modification time. Include private archives, shared configuration and
   special files. An archive utility can silently omit Unix sockets.
3. Boot the replacement with the source detached and the network isolated
   from the original machine. Check SSH with the expected host key, actual
   execution of an administrator cron job, and both permitted and denied
   traffic after reloading the firewall. Recheck package registrations,
   installation reasons, operator configuration and absence of active product
   components. Repeat after a cold boot and account for all persistent changes.

Record service recovery on the replacement and the original native purge
result separately. A working replacement cannot change a failed script's
recorded exit status or prove ownership of directories on the original disk.

### Administrator Bash completion at the historical Debian path

A site can own `/etc/bash_completion.d/syswarden` through an existing local
dpkg diversion. Check its owner with
`dpkg-divert --listpackage /etc/bash_completion.d/syswarden` and its destination
with `dpkg-divert --truename /etc/bash_completion.d/syswarden`. The supported
profile requires the owner `LOCAL`, an absent destination directly under
`/etc`, and a regular, singly linked root-owned completion. The supported
definition is one literal Bash `complete -W 'words' command` registration for
an independent command. The review checks the directory, original file
generation and contents, and the selected local diversion in its protected database directory. Other
packages may update unrelated records between observations.

Run `sudo syswarden config activate` to inspect the plan. Verify the displayed
file and diversion fingerprints, then use
`sudo syswarden config activate --approve-plan <displayed-sha256>`.
A completed approval for this exact declaration allows an original Debian
package removal to retain the file at the same name. An unchanged reload can
reuse the approval. A changed declaration requires a new installation plan
and an explicit approval. Verify the site's registration in a fresh Bash
session after removal and reboot with `complete -p <command>`.

For an unregistered standalone installation on Debian, the same applied
declaration can preserve the same file during `sudo syswarden uninstall`.
The executable verifies that no native manager registers either product
identity. Before stopping managed services, it records a bounded receipt for the original approval
and application on the existing private removal barrier and synchronizes
that barrier. The receipt binds both original files and their exact bytes, the approved
plan digest and the selected local declaration. It also binds
the barrier's filesystem handle and birth time. It remains available for
checking the diversion and completion after the live activation store has
been retired. Finalization removes the barrier and its record together.

The barrier filesystem must support stable file handles, birth times and a
user attribute of at most 1 KiB regardless of the approved plan size. If recording fails,
preserve the barrier, executable, approval and administrator configuration.
A copy of an issued receipt cannot authorize another inode. Issuing a receipt
on an unmarked active barrier requires both live original activation records,
their successful application, the current independent declaration and standalone
authority. Once those records have retired, only the previously issued receipt
on its original barrier can authorize continuation.

The final step seals the same barrier after the payload and launchers have
retired and the state directory contains only that barrier. The seal binds the
receipt and the generations of the marker, the state directory and its parent.
If interrupted after the marker moves to its finalizing name, invoke
`uninstall` from a verified independent copy of the exact standalone executable.
The command checks the original decision and completes that final step. Keep
both names and any residual state available for investigation if it refuses.

A file without an independent declaration, an older receipt without a
preservation decision, an occupied destination, or an indirect shell program
still requires operator review. Keep the original source and the private
removal state. If site configuration history independently attributes the
file to the administrator, the administrator can move it to an unused
site-specific name in the Bash compatibility directory, after checking the
site's consumers for references to the original name. Preserve the file's
inode, ownership, permissions and bytes on the same filesystem. Confirm the
registration in a fresh Bash session before retrying the original package
operation. Where a consumer needs the original name, retain the file there
and keep recovery open. Creating a diversion solely to pass cleanup would
supply no evidence about the file's original owner.

## Dedicated configuration volume without creation evidence

A fresh installation may put the seven default TOML files on a filesystem that
cannot provide the original file handles or user attributes needed to identify
the generated override. Removal can then report that it cannot authenticate the
user file against its original migration master. Keep the files and their
backing storage. An identical template, a recreated attribute, or an operator
retention approval cannot establish the missing creation history.

An administrator can retire a volume dedicated exclusively to
`/etc/syswarden/config` by preserving the **whole original volume** in private
offline storage. This is a manual storage decision. It applies only after
confirming that the configuration and its attachment can be taken out of service
without affecting any independent consumer. A shared volume, an unexpected file,
an unreviewed migration or removal journal, or an unidentified writer requires
separate recovery. Leave the mounted configuration in place in those cases.

1. Identify the exact mount with
   `findmnt --mountpoint /etc/syswarden/config`. Record the backing volume or
   loop image, filesystem, options, boot attachment and original mountpoint.
   Check other mounts of the same filesystem, descendant mounts and services
   that read or write it. Confirm continued unrelated protection before
   changing the attachment. Use an independent maintenance environment if
   ordinary service or package activity could change the configuration while
   it is being inventoried.
2. Record a private inventory of the root directory, its `modules` directory,
   `config.toml` and the six modules `00-core.toml`, `10-network.toml`,
   `20-security.toml`, `30-waap.toml`, `40-integrations.toml` and
   `99-user.toml`. Check every directory entry, including hidden names.
   Require seven root-owned regular files, each at most 256 KiB, with one
   link and mode 0600 or 0640. Verify both directories contain only these
   known entries and have no nested mounts. Record each file's inode, owner, group, mode,
   size, modification time and SHA-256 privately. Review the actual settings
   for dependence by administrators or other applications. If the inventory
   differs, preserve it for separate review.
3. With the exclusive volume quiesced, retain its original backing storage and
   a verified volume image or storage snapshot under administrator control
   outside the product's live
   paths. Read back the inventory independently from private read-only storage.
   Deactivate only its confirmed attachment to the product mountpoint and its
   corresponding boot configuration. Use a normal unmount. A busy volume
   requires investigation. Verify the volume is detached and the
   original underlying configuration directory is empty, including hidden
   entries. Preserve and review anything exposed underneath. Keep the original
   storage inactive and record how to retrieve it without reattaching it to the
   product.
4. Retry the original standalone uninstall, package remove or purge command.
   Keep existing ownership records and any removal journal. The normal entry
   point rechecks admission, including the exposed directory. Verify native
   registration, remaining product components, the archived inventory and
   unrelated protections after service reload and reboot. Report the archive
   separately as inactive recovery data. Preservation alone leaves the
   uninstall incomplete.

## Historical SELinux compiler workspaces

An interrupted historical service start can leave policy compiler inputs and
outputs on disk. A name, a matching policy template or a matching compiled
module alone cannot identify who created a directory. Preserve it while checking
the complete tree, the historical installation and the active SELinux module
store. Treat an extracted baseline policy as a distinct file in the inventory.

An administrator who decides to keep a specific inactive workspace can move
the complete original directory into private storage on the same persistent
filesystem. First verify that the service has stopped, no other consumer relies
on the path, all entries have been inventoried, and the destination is private
and unused. Record contents, inode identities, links, permissions and extended
attributes. Use a same-filesystem rename that refuses to replace an existing
destination. A separate mount, a live writer or a changed entry requires a
fresh review. Leave the installed SELinux policy store in place.

Read back the archive, verify that the old path stays absent, and check the
active policy and independent services and traffic after reload and reboot.
Record the archive as an explicit administrator retention decision for that
one workspace. Other workspaces and removal entry points need their own review.

## Inactive legacy configuration backups

### Recover the original Debian v4.10.4 modular migration

The prospective full Debian package can review seven operator selections from
the original flat input after a verified v4.10.4 update and exact repair.
Keep both independently verified backups of the same installation. The first
must precede migration and the second must contain the original installation
transcript and its published configuration. Expose each ext4 filesystem on a
separate read-only block device. Mount with `ro,noload,nodev,nosuid,noexec`.
Use the independent SHA-256 of each complete block device. The installed CLI
also reads the matching live ext4 volume and its closed native transactions.

Run `sudo syswarden prepare-package-removal` to quiesce managed writers.
Preserve the removal barrier. A request to review the historical configuration
can occur after the barrier has been established. Use the root-relative path
of the original publication log within the after backup.

```sh
sudo syswarden recover-removal deb historical-config \
  --before-root /mnt/before --before-sha256 "$BEFORE_SHA256" \
  --after-root /mnt/after --after-sha256 "$AFTER_SHA256" \
  --publication-log "$ORIGINAL_LOG_PATH"
```

Check that the two image digests match your originals. The plan archives exactly
`00-core.toml`, `30-waap.toml`, `40-integrations.toml` and the originally empty
`99-user.toml` when the backup proves its creation. It preserves
`10-network.toml`, `20-security.toml` and `/opt/syswarden/syswarden-auto.conf.bak`
at their original paths. Review all seven paths before repeating the same
command with `--approve "$PLAN_SHA256"`. The command reports its private archive
path beneath `/var/backups`. Following interruption, supply the same backups
and exact approval again. Generic operator configuration review and approval
resume after all four originals are archived and the two retained modules have
a durable decision. If power failed before the new archive directory
acquired a recorded generation, review reports any already occupied candidate
paths. Their ownership remains unknown. Recovery leaves them in place and
uses a freshly created directory for the four originals. Conflicting
administrator decisions, unrecognized input, changed file generations or
missing publication evidence require a separate review. Keep all originals
when a check fails.

After successful archival, the historical command records the retention
decision for the two original operator modules. You can inspect that decision
with `sudo syswarden recover-removal --retain-operator-config`. Retry the
original Debian removal operation.

### Archive one inactive legacy flat backup

Single-file archival is available in v4.10.4 and passed signed-package testing
and protected Patch IVV. The v4.10.3 CLI predates this command.

A migrated flat configuration can leave a private `.bak` or `.migrated` file
under `/opt/syswarden`. A familiar name does not establish product ownership.
Removal preserves such a file and the recovery CLI until its retention is
reviewed. For a removal already in progress, inspect:

```sh
sudo syswarden recover-removal --retain-legacy-config
```

This bounded route selects one inactive backup at a time from
`syswarden-auto.conf.bak`, `syswarden-auto.conf.migrated` and
`syswarden-auto.conf.migration_backup.migrated`. It excludes the active flat
configuration and unfinished migration sources. Pending modular migration,
active product services, links, shared inodes, unsafe permissions and files
larger than 1 MiB prevent archival. Inspection prints metadata and an exact
plan digest without exposing configuration values.

Confirm independently that the selected file is an inactive legacy backup with
no other consumer or producer. Apply with the same flag, `--apply` and the exact
`--plan-sha256` from that dry run. The original inode and bytes move to a private
`legacy-config-<digest>` directory under `/var/backups/syswarden-retired-v1`.
The canonical plan is synchronized before the move. Recovery never overwrites
an existing backup or copies across filesystems. A repeated application verifies
the retained original; changed evidence or a recreated source stops recovery.

Retry the original uninstall, remove or purge command. Another backup needs its
own review. Active administrator configuration remains outside this archival
operation, and customized TOML still uses `--retain-operator-config` to remain
at its original path. The private archive is inactive recovery material, not a
remaining product installation. Preserve its confidentiality and do not restore
it automatically during a later installation.

## Independent administrator policy preservation

Typed administrator ingress accepts in `modules/99-user.toml` can have active
rules inside the product table. Retaining the TOML alone does not preserve their
runtime behavior. Removal refuses that state until a reviewed independent
receiver is present, persistent and reverified at each removal boundary.

Prepare a private export with `recover-removal --export-operator-policy`.
Standard output contains the exact receiver source, including private rule
predicates. Standard error identifies its required path. Save and review this
output privately. Exporting does not write an active file, change rules, approve
removal or establish ownership of any existing object.

The original administrator TOML may retain mode 0600 or 0640 with root ownership
and the root group. Its exact mode remains bound to the review and is never
changed by preservation or removal.

The administrator must install the reviewed source with root ownership and mode
0600 at the indicated path under `/etc/nftables.d`, include it exactly once from
the actual shared nftables loader, and verify the resulting traffic behavior.
The shared loader must be active and persistently enabled at boot. Recovery does
not enable, reload, restart or rewrite that shared service. Unexpected receiver
contents, namespace collisions, duplicate includes, unsafe files, opaque loader
commands and disabled or transient-only enablement are refused.

Reloads must also be idempotent. A bare declarative receiver include can append
duplicate rules on reload and is refused without a verified preceding reset.
For a loader that preserves other firewall owners, place these three statements
together, substituting the exact table name and path from the reviewed export:

```text
add table inet <exported_table_name>
flush table inet <exported_table_name>
include "<exported_receiver_path>"
```

The first statement permits a cold start; the second clears only the receiving
table's rules before loading the exact policy. Review namespace ownership before
installing this sequence. Recovery never executes it or changes the shared
loader. The receiving table must still match the independently compiled model.
An existing leading entry-point `flush ruleset` is recognized for compatibility;
adding a global flush is not required or recommended for this preparation.

Independent administrator tables may use a literal `destroy table` immediately
before their matching declaration. Balanced include fragments inside those
tables remain administrator-owned. Their complete literal include graph is
rechecked. Nested receivers, variables, table declarations inside fragments,
commands that escape the bounded reload forms and resets of reserved product
tables are refused. Verify cold-start and repeated-reload traffic behavior as
well as a real reboot before relying on the preservation result.

The receiver supports the same closed typed IPv4/IPv6 ICMP, TCP and UDP ingress
accept predicates. It has an independent input base chain with an accept policy.
It introduces no replacement default-deny policy. An accept verdict does not
override a drop in another base chain. Independently managed drops and unrelated
protections must still be verified before and after removal and reboot. Product
rules outside the administrator policy retain their existing ownership checks.

Once that independent configuration is active, inspect:

```sh
sudo syswarden recover-removal --preserve-operator-policy
```

Review the metadata and exact plan digest. Applying the same option with
`--apply --plan-sha256` records only a private preservation decision. It requires
the exact typed administrator source, the current writer receipt, the complete
recognized product source, matching original administrator runtime rules and
the exact independent receiver. The decision captures original counter
observations privately; it does not claim continuous counters across the two
chains. It grants no product ownership of the receiver or the administrator
configuration.

Then repeat the original uninstall, remove or purge command. Preflight, source
retirement, the kernel generation fence and final metadata retirement all
recheck the independent receiver. A changed or missing source, loader, decision
or runtime rule causes refusal. The receiver and original administrator TOML
remain outside product deletion targets. Unknown surrounding product-table
objects or populations still require their own recovery and cannot be adopted
through this decision.

The private decision can be reused after product source retirement because the
receiver remains independently reachable from the shared loader. Original review
evidence is not rewritten on retry. This route requires native validation of
uninstall, remove and purge separately, including shared reload and a real host
reboot, before it is accepted as release coverage.

## Candidate hardening rollback with an occupied path

If hardening rollback finds a newly created file, enablement link or directory
at the path it needs to restore, the v5 candidate keeps that entry active and
reports both the live path and the retained quarantine. A retry of the same
rollback refuses while its target-specific quarantine exists, including when
the active name was subsequently removed. Each CIS policy keeps its existing
fixed quarantine name and its separate recovery checks.

Record the paths, types, owners, contents or link targets and inodes of both
entries before deciding which configuration should remain active. For a
directory, inventory its children and users too. Keep a verified private copy
before resolving the conflict, and recheck the effective policy or timer before
retrying. Earlier generic rollbacks used random quarantine names that do not
identify the original target. Leave such entries intact until independent
records establish their origin and purpose. The new per-target retry check
cannot identify these older entries.

## Explicit recovery limits

The following states remain refused and require additional bounded recovery
work. A refusal preserves evidence; it is not complete removal:

- Historical product persistence without independently retained original
  generation inputs, and historical live rules not covered by a separate
  ownership proof. A matching template alone is insufficient.
- Configured or live administrator policy embedded in product-owned tables
  without an exact reviewed preservation decision, or with changed configuration,
  loader or receiver evidence.
- Customized configuration outside the documented retained `99-user.toml`
  surface or an explicit supported modular retention decision, and other
  artifacts whose ownership is unresolved.
- An empty historical dedicated Fail2ban table without separately justified
  table-retirement authority.

The release must not be described as covering every historical removal state
while these limits remain. Accepted private recovery backups are inactive
evidence and must not recreate product state after service reload or reboot.

## IVV acceptance observations

For each of standalone uninstall, native remove and native purge, use an
independent installation and record all of the following:

1. The exact source, package and executed entry point.
2. Successful installation or a deliberately reproduced interrupted upgrade.
3. Active and retired core runtime claims, supported historical integration
   state and unrelated administrator protection before removal.
4. Successful bounded recovery, including an interrupted operation and retry.
5. Absence of active product files, services, generated entries and rules.
6. Preservation of administrator bytes, effective traffic policy and original
   private recovery backups.
7. The same absence and preservation after reload and a real host reboot.

An isolated container restart is useful integration evidence. It does not
replace the final hardened-host reboot. Component tests, native rehearsal and
protected Patch IVV must each retain their actual scope and candidate identity.
