# APK removal preparation

`syswarden prepare-apk-removal assess` is a preparation-only route for an exact
signed inactive APK installation. It is separate from standalone `uninstall`,
native package removal, native purge, package lifecycle hooks and recovery.
Assessment does not establish complete removal or permit a package operation.

Supply the exact package identity, protected signed local source bundle and
source version.

```text
syswarden prepare-apk-removal assess --package syswarden-base --source-bundle /protected/source-bundle --source-version VERSION
```

The supported identities are `syswarden` and `syswarden-base`. There is no
network fallback or configuration override. The route requires the fixed
reviewed Linux AMD64 Alpine runtime, all three exact signed product images,
absent product service definitions and activation state, and an exact healthy
native registration. Unsupported or changed inputs are refused.

The installed CLI replaces its own process image with an authenticated external
copy. It retains an identified private signed-source backup under
`/var/backups/syswarden-apk-removal-source-v1-*`. If `/var/backups` was absent,
the newly created protected shared directory is retained too. Neither is an
active product configuration or an ownership claim over administrator files.
The handoff isolates inherited descriptors. Failure after descriptor isolation
terminates that CLI with status 125 rather than returning through a changed
descriptor table.

Assessment starts the original guarded native family, stops APK immediately
after its actual database lock acquisition, retains that same lock in its
original keeper, and observes configuration, scheduling, signed images and
native state under those owners. It does not change executable modes, release
native confirmation, acknowledge a hook or erase a package. It returns the exact
combined image-fencing and first-hook scope only after original abort and reaping
complete. The guarded APK process uses a sealed, empty repository list on file
descriptor 8. This keeps the removal proposal independent of the host's
configured APK repositories. Use a fresh assessment for this scope before
applying it.

`prepare-apk-removal apply` requires the same explicit inputs and `--approve`
with the exact newly assessed scope SHA-256. The scope purpose is
`absent-service-image-fence-first-hook-stop-and-exact-restoration`. An
assessment for the earlier image-only or general service-manager purpose cannot
authorize it. The new scope explicitly includes bounded native advancement to
the blocked first hook. It never approves package erasure or hook acknowledgment.
The digest compares the operator-reviewed effect set with a fresh observation under actual original
owners. It cannot replace those owners. A mismatch refuses the attempt and may
retain the identified private source backup.

```text
syswarden prepare-apk-removal apply --package syswarden-base --source-bundle /protected/source-bundle --source-version VERSION --approve SCOPE_SHA256
```

Apply requires unused preparation, retirement and first-hook namespaces. It
refuses a foreign gate or changed hook inventory before advancing APK. It
obtains actual execution leases on all three signed product images before
removing their execute bits. The original supervisor durably records each
authorized mode change and its completion.

The same native process then advances from its retained database-lock stop to
the genuine first pre-commit hook. An exclusively published temporary gate runs
the retained signed source. APK passes the gate name relative to its database
root. The supervisor and signed helper check the working directory, root and
published gate before accepting that name. The helper must also match the
original transaction, parent, executable and credentials. It waits for the
original supervisor while restoration proceeds.
A premature helper exit must stop the native family before APK can proceed.

While the genuine helper and original native custody remain live, the same
owners restore the exact image modes in reverse order and durably retain the
completed record. They then abort and reap the native family. Successful public
completion also requires removal of the exact owned temporary gate and its
active protocol state after original process closure. Image content, ownership
and inode identity remain unchanged. Permission changes update inode change
times. No service-manager name is created or removed.

The full historical image-only journal records fourteen receipts and permits no
native advancement. The separate no-effect and settled-prefix records retain
their original meanings. Both first-hook generations record sixteen receipts,
including the held hook and the three final image restorations. The current v3
generation also binds the sealed repositories descriptor. Each generation has
its own approval scope.

The original invocation has one 300-second boot-clock deadline, inherited by
each authenticated preparation role. New image-fence units are admitted only
while more than 120 seconds remain. An admitted unit finishes under the same
live custody, then cleanup uses at most 90 seconds and stops before the final
30-second closure reserve. A unit crossing the work cutoff reduces the available
restoration time. These are bounded scheduling reserves, not a guarantee against
arbitrary I/O stalls or lost owners. A scheduling refusal does not cancel live
custody or convert a failed operation into success.

## Interrupted keeper observations

While the keeper closes its original supervisor, Linux can interrupt an
immediate process-descriptor poll or the nonblocking exit wait for an
already verified adopted child. Retry only a direct `EINTR` on that same
descriptor, with fresh output and at most eight attempts per call. Check
the existing cleanup context before retrying. This adds no wait interval,
deadline extension, new process lookup or repeated control message.

The mandatory final hook check runs even after work cancellation, using
only bounded nonblocking probes. It cannot extend the operation. Lock custody
requires exit only. A readable descriptor can still describe an unreaped
child. Accept completed reaping only after observing both `POLLIN` and
`POLLHUP` without conflicting flags. Never repeat a successful wait or close. Cancellation, exhausted
interruptions and ambiguous state remain explicit errors. Once the stopped
owner has closed its descriptors, subsequent calls return the original result,
including any terminal error. An observation
does not change file ownership, clear a journal or authorize another removal.

## Inspect an interrupted preparation

Keep the active journal, retirement catalog and private signed-source backup in
place. The first-entry writer refuses a second apply against an existing
catalog. Restored executable modes alone cannot settle preparation debt.

For a current v3 first entry, select the exact retained record in
`/var/backups/syswarden-apk-removal-retirements-v1/entry-000001/`. Use the
lowercase SHA-256 of the complete `commit.json` file if it exists. Before its
publication, use the SHA-256 of `intent.json`. Run the inspection as root on the
affected host. If a newer CLI is needed, use an authenticated external copy so
the installed images remain available for comparison.

```text
sudo syswarden recover-removal apk inspect-preparation --record-sha256 RECORD_SHA256
```

Inspect prints a JSON review only after verifying the protected catalog, the
original journal location and all sixteen receipts. Its `stage` locates the
interruption. Its `disposition` explains whether recovery is available.

| Stage | What the records establish | Operator action |
| --- | --- | --- |
| `intent-linked-active` | The catalog head names the intent and the original journal is still active. | Preserve the journal and intent. This stage has no finish approval. |
| `intent-linked-archived` | The original journal was renamed into the archive. Its commit record is absent. | Preserve the archive and intent. This stage has no finish approval. |
| `commit-record-only` | The commit matches the archive and its terminal receipt. The head still ends at the intent. | On a later boot, inspect for approval to append the one missing commit row. |
| `commit-linked` | The head already links the verified commit. | Inspect for any remaining gate or synchronization work. |

A partial head row, a missing receipt, competing journal locations or an unknown
entry prevents a verified review. A surviving runtime protocol namespace
(`/run/syswarden-apk-removal-first-hook-v1`) blocks finish. On the original
boot, a linked commit with the gate absent is reported as
`catalog-linked-and-gate-absent`. Other same-boot terminal cases cannot prove
loss of the original owners. Preserve all evidence when inspection withholds
approval.

## Finish a verified retirement after reboot

On a different boot, inspection offers a plan only for a verified commit with
the active journal and runtime protocol names absent. It checks the three
restored signed images, APK world and installed database against their recorded
file identities, modes and digests. It also checks the protected ancestors of
`/etc/apk/commit_hooks.d/00-syswarden-removal-v1` and, if that gate remains,
its exact inode, metadata and bytes. A changed gate,
independent native debt or an active removal barrier prevents approval.

Review the `actions` field and use the command printed after the JSON. Both
digests are required. The recovery approval binds this boot, transaction,
catalog, head, gate presence and actions. The earlier preparation scope digest
cannot authorize recovery.

```text
sudo syswarden recover-removal apk finish-preparation --commit-sha256 COMMIT_SHA256 --approve APPROVAL_SHA256
```

Finish takes the removal lifecycle, catalog, archive and APK database locks. It
rechecks the reviewed state, appends the commit row only when missing and
removes only the verified original gate when present. With an already linked
commit and an absent gate, the sole action is
`sync-and-verify-terminal-closure`. Finish synchronizes the head and directories,
rereads the terminal state and requires ordinary native debt admission to pass.

If finish stops, inspect the same commit again and review the actions for the
current state. Preserve a torn append or an unrecognized gate for separate
recovery. A successful finish settles only this preparation and retains the
private archive. It does not change the outcome of the interrupted invocation,
acknowledge the native hook or erase a package. Standalone uninstall, native
remove and native purge require their own verification.

## Activated package with edited administrator modules

For an enrolled Alpine 3.24 AMD64 `syswarden-base` installation with the
individually managed APK hook, a direct `apk del` or `apk del --purge` can
refuse before erasure when a generated TOML module contains administrator
changes. Confirm that the package is still registered before using the
following recovery procedure. It applies to this fresh installation profile.

1. Preserve the verified APK payload while the installed CLI is available.
   Then prepare removal. Preparation can stop product services and retire
   the public hook while the package remains registered.

   ```sh
   sudo /opt/syswarden/bin/syswarden-cli prepare-package-removal --retain-apk-payload
   sudo /opt/syswarden/bin/syswarden-cli prepare-package-removal
   ```

2. If preparation requests administrator retention, inspect its exact file
   inventory. Verify the listed paths and contents against your configuration.
   Set `REVIEWED_SHA256` to the digest displayed by the read-only review.

   ```sh
   sudo /opt/syswarden/bin/syswarden-cli recover-removal --retain-operator-config
   sudo /opt/syswarden/bin/syswarden-cli recover-removal --retain-operator-config --apply --plan-sha256 "$REVIEWED_SHA256"
   ```

   After a managed historical APK upgrade with a prospective two-launcher
   transfer, use the installed CLI while the exact package remains registered.
   The retention review verifies the closed upgrade, both retired launcher
   generations, the recovery hook withdrawal, the original world and installed
   database, and the signed package payload. When APK has already erased the
   package, use its original private recovery CLI for the retention review.
   Both paths present the exact files and hashes before applying a decision.

3. Check native registration again with `apk info -e syswarden-base` or
   `apk info -e syswarden`, matching the original package name. If it is
   still registered and preparation completed, retry the original removal
   with its original options.

   If registration is gone, read the output of both package scripts. APK
   can report success after a script failed. Repeating `apk del` cannot
   replay the scripts. Preserve the receipts and original recovery CLI and
   follow the [post-erasure retention and barrier recovery procedure](../technical/VERIFIED_PRODUCT_REMOVAL.md#administrator-configuration-retention).

4. Verify active product absence, the original shared APK hook directory,
   the retained TOML files and unrelated filtering after reload and reboot.
   The verified private recovery copy is separate from active state.


### Historical erasure after loss of a shared directory

When an older `apk del --purge` deregisters the package despite script
errors, retain the stopped disk and both scripts' diagnostics. Verify the
original shared hook directory from the pre-erasure checkpoint. A later
object with the same inode number can be a regular file with a different
filesystem generation. Recreating the directory at that path cannot restore
the original object or its administrator hooks.

Restore the verified pre-erasure checkpoint to a separate disk. Check the
original hook directory and hook, native registration, package selection,
third-party services and administrator inputs before choosing the next
operation. Reconcile any operator changes made after that checkpoint. An
observed two-boot rollback restored the pre-erasure state. Complete removal
still requires its own successful native erase and independent checks after
reboot. The current managed-hook path can preserve the original shared
directory during purge when its transfer and the operator TOMLs were
reviewed before erasure.
