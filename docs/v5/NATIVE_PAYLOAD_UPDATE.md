# Reviewed native payload updates

The [historical RPM reader](RPM_MIGRATION_REVIEW.md) checks two controller
returns offline. It cannot grant maintenance authority, establish that a
legacy scriptlet cooperates or clear pending runtime activation.

This is the development contract for issue #422 in PR452, on Linux AMD64 only.
The APIs and component checks do not establish the full native matrix or final
v5.00.0 IVV acceptance. No candidate is described here as a published release.

## Preserved source and pending candidate runtime

The public Debian 4.10.4 Core leaves its logging socket node in `/run` after
closing the listener. Following a completed active upgrade, the first candidate
activation with WAAP and its log bridge selected requires
`/run/syswarden.sock` to be absent. An occupied endpoint stops activation
before a new approval or host effects. The package can already be at the
candidate version while the original Core continues serving traffic.

Preserve the endpoint and the current protection. Schedule any cold restart
separately with an operator-approved maintenance and access plan. After boot,
verify the actual service state, independent protection and the absence of the
endpoint, then review the candidate configuration again. A completed package
transaction does not authorize removal of a named socket or the restart.

On a later review, an approved candidate that is already serving the bridge
can continue using the same endpoint. The coordinator verifies the installed
Core image and its service process, its bound datagram listener and the
filesystem node retained by that Core. An approval for the same binary alone
cannot establish this ownership.

`syswarden update native` coordinates a same-name DEB upgrade in active or
inactive mode. On Alpine, use the [APK-specific active or inactive update
commands](NATIVE_PACKAGE_IDENTITIES.md#explicit-active-and-inactive-alpine-updates).
The choice depends on the observed state of the installed system. Both routes
require a new approval before the candidate can take over the running policy.
On a system with a fully installed `syswarden-base` RPM, `update native prepare`
authenticates the source and candidate for a cooperative update and reports the
first unmet prerequisite. In a temporary confined snapshot, DNF4 resolves the
local candidate against the installed package database with repositories,
plugins and weak dependencies disabled. The preflight compares both selected
actions and the in-memory librpm add/remove set with the signed packages.
It checks the installed header, database record and user or dependency reason,
and compares the candidate with a separately sealed copy. It fingerprints the
configured plugin discovery files without loading their code. Verifying the
plugins and final transaction at a live DNF callback requires separate native
evidence. The check creates no preparation record or approval. The historical
`syswarden` RPM is refused before this check. Online RPM dispatch remains
blocked. The [stopped-target rescue procedure](#read-only-preparation-for-a-stopped-target-rpm-upgrade)
covers increasing-version upgrades of either inactive cooperative RPM on AlmaLinux
AMD64. An [exact base RPM repair](#same-version-rpm-reinstall) has its own
ordinary review.
`syswarden` remains `syswarden`; `syswarden-base` remains `syswarden-base`.
Both the installed source package and candidate package require their exact
signed release manifest, manifest signature and complete native archive. Local
bundles are explicit and have no network fallback. The source archive is retained
unchanged as provenance, not used to overwrite administrator configuration.

Preparation binds immutable source payload, native ownership and scripts, package
registration, existing configuration and protection, other installed packages,
and native dependency reasons. Modified or ambiguous immutable payload is
refused. Administrator configuration is compared with its original live state,
not with vendor defaults. Changed dependency requirements, foreign package
relationships, unsupported installed triggers and new unreviewed payload paths
are refused before dispatch. Native hooks and signature checks are not disabled.

Older DEBs may list shared directories in their payload headers. A same-name
upgrade can release those directory registrations when the candidate omits the
complete set of shared headers and a payload file or link common to both
archives still needs each directory. The coordinator checks the original
filesystem root and directory identities and attributes, and holds the
directories open during the native transaction. The directory contents stay
in place. Losing a directory, changing its type or removing a source payload
leaf still blocks the update.

A cooperative DEB source also checks the signed archives from its installed
dpkg pre-invocation hook. That CLI must already trust the signing keys for
both archives. An unknown key stops dpkg before source deconfiguration, even
when the newer coordinator accepted both signatures during preparation.
Some earlier cooperative builds also require every source directory header
in the candidate. They refuse the shared-directory transition even with a
common trusted key. Keep the installed protections, both signed bundles
and the execution journal for separate recovery review.

An older four-script source can also require the candidate to carry a
`postrm` script. Such a source refuses the three-script post-invoke profile
before dpkg deconfigures the installed package. The native output in this
case includes `native update DEB control is incomplete`. The current
coordinator reports the original dpkg exit status and the private output
path when it saves the result. A recovery review checks the recorded output
digest before directing the operator to that path.

Keep both bundles and the journal. Read the indicated log locally and check
the installed package and package database before choosing a recovery path.

```sh
dpkg-query -W -f='${binary:Package} ${db:Status-Abbrev} ${Version}\n' syswarden-base
dpkg --audit
```

This limitation applies to the older four-script development source. The
published v4.10.4 DEB has a separately verified path to the three-script
target. On the affected development source, the installed pre-invocation
hook reopens the target archive using its own reader. Running a newer
coordinator still invokes that reader. A compatibility step would require
two strictly increasing versions. With the supported three-component
version format there is no version between 5.00.0 and 5.00.1. Preserve
the installed system and both archives for recovery review if this
specific transition is refused.

For an inactive four-script development `syswarden-base` installation
with a verified pre-removal checkpoint, a separate native purge and
coordinated first installation can provide a recovery path. Preserve the
complete validated modular configuration, both bundles and the installed
state before starting on an isolated copy. Record effective selections,
SSH access and independent filtering so the recovered system can be
checked against them. Reconcile later administrator changes separately.

If the original purge reports unreviewed operator TOML, run the installed
`syswarden prepare-package-removal` as a separate step. Review every file
shown by `syswarden recover-removal --retain-operator-config` and apply
only the exact reviewed plan with `--apply --plan-sha256`. Repeat the
original native purge and check package records, payload, administrator
files and unrelated protection after reload and reboot.

A retained custom module alone can leave a new installation half
configured. Inspect the text of `dpkg --audit` and preserve any failed
attempt. On a separate copy of the verified post-purge checkpoint,
restore missing policy files from the complete validated pre-removal
configuration. Preserve existing operator files in place. Compare paths,
content, modes and ownership before using the independently trusted
[coordinated Debian installer](MINIMAL_NATIVE_INSTALL.md#which-debian-transaction-can-record-an-installation-origin).
Verify successful closure, the selected package and version, an empty
audit, effective module selections, SSH access and independent filtering
after a new cold boot. This procedure was exercised on the inactive
development base package with a separately trusted laboratory candidate.

Native observations trust the installed operating system query programs. Before
each invocation, the coordinator checks their resolved executable ownership and
protected parent paths. This applies equally to `systemctl` and `busctl`. The
workflow does not independently authenticate their distribution archives or hold
a continuous query-tool and shared-library inventory. Product signature and
retained-helper claims apply to the authenticated SYSwarden artifacts.

The DEB route also inspects and preserves the actual `/etc/dpkg` policy. Only
comments, blank lines, `no-debsig` and the standard `/var/log/dpkg.log` logging
option are currently admitted. Invoke hooks, path filters, force flags, alternate
roots and unknown options require a separately reviewed effect contract. The
coordinator does not remove or override administrator policy. A source installed
with payload exclusions is incomplete ownership evidence, even when dpkg reports
the package installed; it cannot establish a successful update.

Before an active update from the published Debian `syswarden` 4.10.4,
check which feed the running version selects. Its scheduled reader ignores
the v5 selector version. The coordinator checks the effective choice before
creating a preparation and checks it again before handing the package to
dpkg, including when applying an older approval. Select historical `1`
for Standard, `3` for Custom with matching HTTPS and SHA-256 pairs, or `4`
for No lists. A version 2 choice of `2` or `3` gives different policies
on the two versions. Resolve that difference, or an incomplete Custom pair,
then request a fresh review. See [existing feed configurations](FEED_SOURCES.md#existing-configurations).

Choose `active` or `inactive` explicitly. Active mode preserves the original
running core PID, process start identity, executable inode and bytes, effective
service definitions, firewall state and administrator files. Replacing its
on-disk executable may unlink that original inode without replacing the running
process. Inactive mode requires inactive product services and no running core.
The loaded systemd command and security properties are bound independently from
its exact reported unit fragment and drop-in paths. Empty command or environment
file arrays omitted by the stock `systemctl` renderer require a separate typed
`busctl` property read; missing tools, unsupported types or incomplete security
properties are refused. These queries do not start or reload services. Existing manager reload debt
is refused before execution. Replacing either of the two signed product drop-ins
with byte-identical approved definitions may leave `ServiceReloadPending` in the
completion observation. All original loaded settings and administrator definition
identities must remain unchanged, with continuous mutation monitoring. The
coordinator does not reload the manager to clear this condition. Recovery grants
no file-replacement allowance while checking the independently completed result.

Both modes report `RuntimeActivationPending` after payload completion. This is
not evidence of candidate policy consumption, asynchronous worker health or a
fresh SSH connection. A later configuration activation requires its own exact
candidate executable approval and independent effect checks. Restart and reboot
are outside payload completion: the old executable-bound approval cannot
authorize the replacement daemon. The subsequent candidate activation and boot
sequence must be qualified separately before claiming that lifecycle complete.

## Operator review sequence

Use a protected coordinator whose executable is independently authenticated as
the source or candidate CLI. A historical CLI does not acquire new commands
retroactively. If it lacks this workflow, verify the candidate signed manifest
and complete package before obtaining the coordinator from that authenticated
payload into a private root-owned location. Do not run an unverified downloaded
binary or replace the installed CLI to bootstrap approval. The coordinator checks
its own executing bytes against the authenticated source or candidate payload.

The command below assumes `syswarden` already names such a verified coordinator.
For a separately retained coordinator, use its verified absolute pathname.

```sh
sudo syswarden update native prepare --mode active \
  --source-bundle /root/verified-source --source-version v4.10.4 \
  --candidate-bundle /root/verified-candidate --candidate-version v5.00.0
sudo syswarden update native review PREPARATION_SHA256
sudo syswarden update native apply EXECUTION_SHA256
```

For an already inactive source, select `--mode inactive`. Inspect each canonical
review before approving its printed SHA-256. Preparation and execution use
different records and different digests. There is no implicit mode selection,
variant conversion, dependency resolver, automatic retry or runtime activation.
The native manager receives only the authenticated retained archive. The live
coordinator binds every expected hook phase through kernel credentials, the
original package-manager child and the exact retained candidate helper.

For a cooperative DEB update, the coordinator also keeps the original installed
CLI open through the transaction. Before unpack, the canonical path must name
that source. During the old package's post-removal hook, its only link must be
the dpkg backup and the canonical path must contain the reviewed candidate.
At post-installation, the original must have zero links and the backup must be
absent. These checks also apply when a separately retained CLI coordinates the
update. An active update verifies the equivalent transitions for the running
Core executable. The private preparation retains the original payload inventory
whose digest the execution plan already approves. The installed dpkg admission
helper continues to read the original seven-field handoff record.

Debian update and repair also preserve a published Standard or Custom threat
feed. The reader streams each marked IPv4 or IPv6 data file and verifies its
complete SHA-256 against the publisher's evidence for the original private inode.
Only these verified files use the separate feed budget. A retained snapshot must
also match the digest in its filename. Each
family allows its published file and up to eight snapshots, with a maximum of
32 MiB per file. For the persistent firewall policy, the reader verifies the
complete file against the private firewall writer receipt and supports the
writer's 48 MiB limit. Both the receipt and the policy remain part of the
preservation fingerprint. Separate checks govern firewall changes and removal.
An oversized administrator file or an unmarked large feed
requires separate review. Keep the original files and activation records when
a preparation refuses them.

## Historical source boundary

New preparations for the published 4.10.4 Debian archive use version 2 of
the preparation record. The unit and host fingerprints bind the membership
of the systemd `After`, `Before`, `Requires`, `Wants`, `BindsTo` and
`PartOf` dependency lists.
The manager may report those peers in a different order between reads.
Duplicate peers or changed membership block approval. Command, environment
and drop-in order remain part of the fingerprint. Version 1 preparations
and their recovery retain the original byte-sensitive comparison. See the
[systemd unit reference](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#Before=).

The historical contract currently recognizes the exact authenticated standard
4.10.4 `syswarden` DEB and RPM archives and all four original scriptlets. It does
not confer the current cooperative hook capability on historical bytes. DEB's
ordinary old upgrade removal branches are no-ops. RPM's historical post-uninstall
upgrade branch can refresh the service manager; package unit definitions must
remain identical and the original process and effective protection must survive.

A failed dpkg upgrade can call the old `postinst abort-upgrade`. That script does
not call the installer for this argument, but it can recreate launchers, migrate
pending legacy input and consume deferred removal markers. The coordinated route
therefore requires exact source launchers and absence of pending migration or
removal state before starting dpkg. It preserves existing configuration without
minting a historical v5 approval. Direct unreviewed dpkg or APT invocation on an
arbitrary historical host is not claimed to be effect-free merely because the
candidate preinst refuses it. Original signed scripts and evidence are never
rewritten to conceal this boundary.

Unknown historical versions, modified scripts, partial registrations, mixed
product identities, unsupported service-manager state, legacy firewall state
outside the captured NFT-only contract, and uncertain ownership remain refused.

## Cooperative RPM base review

For the ordinary `syswarden update native prepare` preflight on an installed
`syswarden-base` RPM, supply each signed release in its own protected directory
outside the native update journal. The confined reader verifies both
native package signatures against the original RPM keys and reads the installed
RPM headers and DNF reasons from protected database copies. Preparation compares
the installed source header and file states to the authenticated source archive.
It checks installed trigger groups against the paths and script phases of the
proposed change. A possible match, for example a systemd restart or a glibc
library-cache trigger, ends the review before any native package transaction.
For the recognized AlmaLinux 10.2 script bodies, the refusal lists possible
`ldconfig` requests and the distinct systemd helper requests
`system-reload-restart`, `system-reload` and `system-restart` by phase.
It also counts unclassified scripts, overlaps on the opposite archive role and
transaction post-uninstall groups whose first prefix misses the source archive.
A count describes the archive review. On AlmaLinux 10.2 a distribution
trigger can ask PID 1 to reload the manager and rerun system generators.
Its restart request can also consume a pre-existing `needs-restart` marker
and restart an administrator service outside the package. A native transaction
with an inert package demonstrated both effects while an unmarked control
service kept its original process. The triggers queued for a SysWarden
replacement and their effects on that host still require separate verification.
A trigger-free pair also requires the original installer, loader and RPM lock
to satisfy the cooperative guard. The native transaction handoff and its
terminal effects still require independent qualification.
These are explicit admission limits, not proof that an arbitrary old host can
be upgraded through this development route.

## Stopped-target RPM upgrades and repair

### Local QEMU controller for all three boots

Stop the original VM before handing its private flat ext4 image to
`scripts/rpm-rescue/qemu_controller.py`. Keep the same controller running
from the ordinary review through the cold return. Its protected launch
specification is a mode-0600 JSON file owned by the controller user with
three entries, `ordinary`, `rescue` and `return`. Each entry supplies
`command`, an argument array starting with the absolute QEMU executable, and
`console`, a new private output path. The controller attaches the target disk
and authentication channel. Prepare each guest to run its commands below and
to exchange the reviews, approvals and receipts through protected storage.

For an operation that will execute DNF, start the controller on the host with
a writable rescue attachment. The guest still requires a separate approval of
the stopped scope before a transaction can begin.

```sh
python3 scripts/rpm-rescue/qemu_controller.py \
  --image "$STOPPED_TARGET_IMAGE" --launch-spec "$LAUNCH_SPEC" \
  --original-vm-stopped --writable-rescue
```

### Read-only preparation for a stopped-target RPM upgrade

On the ordinary boot of an inactive cooperative AlmaLinux AMD64 installation,
use the CLI extracted from the signed candidate RPM. Supply the protected
signed release bundles for the installed and candidate versions. The
transaction must increase the version within the installed package name,
either `syswarden` or `syswarden-base`. The update journal must be empty.
Keep the review in a root-owned private directory.

```sh
umask 077
RESCUE_CLI="$CANDIDATE_CLI"
"$RESCUE_CLI" update native rpm-rescue prepare \
  --source-bundle "$SOURCE_BUNDLE" --source-version "$SOURCE_VERSION" \
  --candidate-bundle "$CANDIDATE_BUNDLE" --candidate-version "$CANDIDATE_VERSION" \
  > "$ORDINARY_REVIEW"
```

Standard output contains the exact JSON review. Standard error shows its SHA-256.
The review binds the target machine and root filesystem, the current boot, both
signed packages, the candidate CLI, the installed RPM and DNF inventories, and
the required sequence of ordinary boot, rescue boot and cold return. File
trigger groups that need separate qualification appear as a count and digest.

The review includes a separate digest of persistent administrator files,
including their contents, permissions, ownership, link targets and extended
attributes. The rescue check compares these files on the mounted target.
The current approval covers the target root filesystem. A persistent
administrator file on a second filesystem requires a separate volume binding
and stops this preparation.
The ordinary running services and firewall have a separate witness.

#### Stopped verification, execution and cold return

For upgrade or repair, independently approve the ordinary review and retain its
SHA-256 as `ORDINARY_SHA256`. During a distinct rescue boot, run the same
reviewing CLI with the mounted target as its process root, in a private mount
namespace with the rescue kernel's procfs and sysfs and fresh tmpfs at `/run`.
Supply the original protected inputs. Both checks require a block-backed
target root that exposes a 16-byte filesystem UUID to the kernel.

```sh
"$RESCUE_CLI" update native rpm-rescue verify-scope \
  --review-file "$ORDINARY_REVIEW" --approve "$ORDINARY_SHA256" \
  --source-bundle "$SOURCE_BUNDLE" --candidate-bundle "$CANDIDATE_BUNDLE" \
  > "$STOPPED_REVIEW"
```

The stopped check loads the configured DNF4 plugin registry in its confined
read-only helper. For a registered DNF command it binds both the decorator and
the command module. It compares all four signed script bodies with their
native headers: the incoming pre-install and post-install scripts and the
outgoing pre-removal and post-removal scripts. DNF may select only the local
incoming archive and the installed outgoing RPM database record. Upgrade
requires the `upgrade` and `upgraded` actions. Repair requires `reinstall`
and `reinstalled`, even though both instances have identical package identity.

The AlmaLinux 10 profile authenticates the installed headers for Bash, glibc,
glibc-common, systemd and rpm-plugin-selinux with the distribution certificate.
It compares the stopped root's Bash, ldconfig, systemctl, systemd-update-helper
and native SELinux RPM plugin with their signed file records. The verifier
checks the configured RPM plugin selection and the five reviewed systemd and
glibc-common file-trigger groups before allowing the package transaction.

A successful scope check prints a second JSON review. Keep both reviews outside
the target volume. For qualification, compare the affected package and native
triggers, then separately approve the SHA-256 of the stopped review as
`STOPPED_SCOPE_SHA256` while the controller retains exclusive disk custody.
Approval of the ordinary review alone grants no execution authority. Retain
the `execution` and `pending_sha256` values from a successful apply on
independent storage for the cold return.

```sh
"$RESCUE_CLI" update native rpm-rescue apply \
  --review-file "$ORDINARY_REVIEW" --approve-ordinary "$ORDINARY_SHA256" \
  --approve-execution "$STOPPED_SCOPE_SHA256" \
  --source-bundle "$SOURCE_BUNDLE" --candidate-bundle "$CANDIDATE_BUNDLE"
```

On a distinct cold ordinary boot, use the same reviewing CLI, authenticated
controller and retained execution and pending digests. Verify installed RPM
identity and dependencies, unrelated package registrations and DNF reasons,
administrator files, services and effective packet filtering. Independently
test allowed and denied SSH access, cron and enforcing SELinux before closure.

```sh
"$RESCUE_CLI" update native rpm-rescue verify-return \
  --review-file "$ORDINARY_REVIEW" --approve-ordinary "$ORDINARY_SHA256" \
  --execution "$EXECUTION_SHA256" --pending-sha256 "$PENDING_SHA256"
```

The check above reads the journal. Run the same command with
`--record-closure` to persist its terminal receipt after a successful cold
check. The JSON result includes `closure_sha256` after publication. Retain
that digest alongside the earlier receipts. Repeating verification for the
same completed operation revalidates the original receipt. Runtime activation
requires its own approval.

The AlmaLinux AMD64 laboratory exercised increasing-version transactions from
5.00.0-1 to 5.00.1-1 for each inactive identity, and a same-version repair of
a cold-closed `syswarden-base` 5.00.1-1 installation. Each ran all four package
scripts and reached a verified cold closure under exclusive local disk custody.
These observations apply to the exercised signed laboratory packages.
Production package acceptance follows the protected release IVV.

### Historical 4.10.4 reinstall during maintenance

On AlmaLinux 10.2 AMD64, DNF 4.20.0 selected only the signed
`syswarden-4.10.4-1.x86_64` package for a same-version reinstall in
`system-update.target`. The package's post-install script required an active
`crond.service` and exited with status 1. DNF printed `Complete!` and returned
zero. This route failed during configuration. A return to normal service and
an upgrade to v5 remain unverified.

For a machine in this state, preserve the transaction output, DNF history and
the stopped disk before further package operations. Check scriptlet outcomes
alongside the installed package and service state. Starting the administrator's
scheduler in maintenance can run unrelated jobs and requires its own review.
The [native validation checklist](https://github.com/duggytuxy/syswarden/pull/452#issuecomment-7082651047)
records the tested operation and its scope.

### Same-version RPM reinstall

Use this procedure on an inactive `syswarden-base` RPM installed by a
cold-closed stopped-target base upgrade with preparation schema v4. Retain the
original upgrade **execution SHA-256**. The update journal must contain exactly
that upgrade execution and its preparation. A fresh installation, a full
`syswarden` installation, or additional journal entries fall outside this path.

Prepare two protected local bundles containing the original RPM, signed
manifest and manifest signature. Both bundles must match the bytes recorded
by the original upgrade, including the signatures. A rebuilt or re-signed
package with the same name and version cannot authorize repair. Extract the
reviewing CLI from a separately authenticated `syswarden-base` coordinator
bundle. Keep that bundle and its exact release version available for the
ordinary check. The repair installs only the original RPM.

Start the [local QEMU controller](#local-qemu-controller-for-all-three-boots)
before the ordinary boot and capture a new private review.

```sh
umask 077
RESCUE_CLI="$COORDINATOR_CLI"
"$RESCUE_CLI" update native rpm-rescue prepare-repair \
  --origin-update "$ORIGINAL_EXECUTION_SHA256" \
  --source-bundle "$SOURCE_BUNDLE" --candidate-bundle "$CANDIDATE_BUNDLE" \
  --coordinator-bundle "$COORDINATOR_BUNDLE" --coordinator-version "$COORDINATOR_VERSION" \
  > "$ORDINARY_REVIEW"
```

Continue with [stopped verification, execution and cold return](#stopped-verification-execution-and-cold-return)
using the same coordinator CLI, the two original package bundles and new
approvals for this repair's ordinary and stopped reviews. Keep both reviews
and both receipt digests. After verifying the cold return, explicit closure
archives the repair execution under its own preparation in
`/var/backups/syswarden-native-updates-v1/preparation-<repair-preparation>/execution-<repair-execution>/`.
The original upgrade remains at its existing location. Retrying closure with
the same retained inputs verifies the same receipt and its archived location.
A second repair from that origin is outside the profile because the completed
repair has added another preparation to the journal. Keep the archived records.

#### Direct DNF reinstall

On an ordinary AlmaLinux installation, `dnf reinstall` can finish dependency
resolution and the transaction test, then stop in `%prein` before replacing
the installed files. The callback expects the authenticated coordinator for
this operation. When it is absent, the shell reports status 127 and DNF exits
with an error. Preserve the native transaction output. Check the installed
package and its files using the exact installed name, for example:

```sh
rpm -q --queryformat '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' syswarden-base
rpm -V --noscripts syswarden-base
```

Check the selected configuration and independently test any protection already
in service. Locally creating the missing callback or skipping scriptlets would
bypass the authentication boundary. A refused attempt leaves the reinstall
incomplete even when the file verification succeeds.

## Interruption and recovery

Private custody lives below `/var/backups/syswarden-native-updates-v1`. Unclosed
executions, partial preparations and unexpected entries block new activation and
publication. An already running original daemon is not stopped to enforce this
exclusion. Preserve the complete journal, retained artifacts and diagnostics.
Do not delete a gate or completion record to force the next command to succeed.

A successful native exit alone is insufficient. Closure additionally requires
all authenticated hook acknowledgments, exact candidate registration and full
payload, unchanged original protection and administrator state, unchanged other
packages and dependency reasons, and independently closed native resources.

For a stopped RPM operation, keep the controller, disk, reviews and receipts
together. After a successful stopped transaction, use the [RPM cold-return
procedure](#stopped-verification-execution-and-cold-return) with the retained
execution and pending digests. Preserve an uncertain execution for inspection
before attempting any further package transaction.

If the original coordinator has exited after a positively witnessed native
result, recovery can review and finish only that result:

```sh
sudo syswarden update native recover EXECUTION_SHA256
sudo syswarden update native recover EXECUTION_SHA256 --approve RECOVERY_REVIEW_SHA256
```

The first command prints a separate canonical recovery review. The second must
match its exact digest and current independent observation. Recovery requires the
original coordinator and native manager to be independently absent, preserves the
original mode, verifies every retained witness and retires only the exact owned
dispatcher and socket. It never replays the package manager, restores an old
executable, changes package databases or approves candidate runtime activation.

For an older cooperative DEB preparation, review can retain a missing inventory
while the installed source still matches its original approved digest. An
interrupted transaction without that inventory requires separate recovery
review. Previously closed records remain readable as historical evidence.

Interrupted native execution, a failed or unknown native result, missing hook
acknowledgments, changed protection or incomplete preparation remain unresolved.
The retained source archive is not a complete package-database rollback. Such
cases need a separately reviewed recovery procedure; they are not reported as
completed updates. Native positive, failure and recovery scenarios for each
supported source, identity and distribution remain distinct qualification gates.

## Exact original-archive reinstall

The development `syswarden repair native` route is separate from an update.
It reinstalls the exact current DEB archive retained by a positively closed
coordinated update. Both package identities use their own unchanged identity.
On Debian AMD64, both identities completed inactive exact reinstalls with
lab-signed candidates. A separate run upgraded each package while inactive,
activated its reviewed configuration, and then repaired the active installation.
The installed CLI retained the running Core through all four dpkg hooks. After
reboot the new Core confirmed the same policy and independent packet filtering
remained effective. One source was the published v4.10.4 `syswarden` DEB.
On an active Debian AMD64 `syswarden-base` installation, the coordinator was
interrupted after dpkg reported success and all four hooks acknowledged the
reinstall. The separate recovery review rejected a stale approval. The exact
approval closed the original result and preserved the running Core, the
approved policy and independent packet filtering, without running dpkg again.
A second run interrupted the coordinator after it recorded execution approval
and before it published a helper or started dpkg. A separately approved
recovery recorded cancellation and preserved the original dpkg log and active
protection. In a third case, dpkg stopped during the first of four callbacks.
The package remained half-configured and the repair journal stayed open across
repeated recovery inspections. In a separate Debian AMD64 run, an operator
restored a verified checkpoint taken before the repair onto another disk and
reconciled a later administrator change. The restored copy passed the native
package audit, the effective OpenSSH setting check and packet-filter probes
after service reload and a cold boot.
In-place completion on the interrupted disk remains open. See the
[partial repair recovery procedure](#recovering-an-interrupted-debian-repair).

A complete original update journal, signed manifest, signature and archive must
remain available. The running coordinator must be the authenticated installed
CLI from that archive. Preparation rechecks the original provenance, full native
registration, immutable payload, current administrator configuration and existing
activation authority. The DEB repair preflight checks the registered file list
against the retained archive and reads dpkg's pending and awaited trigger fields
for every package. External invoke hooks, matching file triggers, queued trigger
work and unexpected installed product trigger declarations prevent dispatch.
Supplying another same-version bundle is not supported.
When the closed update started from the authenticated public v4.10.4 DEB
with a v2 preparation, a new repair records version 2 of its own source
record. Review, execution and recovery use the approved comparison of systemd
dependency membership and preserve the order of commands and drop-ins.
Earlier repair records retain their original comparison and approval digests.

For the three-script Debian removal profile, the current repair command holds
the signed archive in a sealed file descriptor through dpkg. The postinstall
callback records the generations of the installed objects while dpkg holds
its database lock. After dpkg exits successfully, the coordinator reacquires
the lock and compares the inventory again. A removal preparation can use
this version 2 receipt only if both observations agree and the repair has
a valid terminal record. Older rescue binaries may require a newer trusted
CLI to inspect this format. An earlier version 1 receipt cannot establish
the new generations retrospectively.

Fresh-install provenance, changed or missing immutable payload, partly configured
packages, APK/RPM state and an unresolved earlier native transaction are refused.
The command is not a generic reset for a broken installation or firewall journal.

Choose the current runtime state explicitly, then inspect each printed review:

```sh
sudo syswarden repair native prepare --mode active --origin-update CLOSED_UPDATE_SHA256
sudo syswarden repair native review PREPARATION_SHA256
sudo syswarden repair native apply EXECUTION_SHA256
```

Use `--mode inactive` only for an already inactive original installation. The
repair command must run from the original installed CLI inode, including when
invoked through a launcher that resolves to it. A copy with identical bytes
cannot establish that provenance. Each repair hook checks the canonical path
and the dpkg backup for its phase, including the running Core in active mode.

The preparation expires after one hour. A backwards clock or expired review
requires fresh preparation and independent review. Preparation, execution and recovery
have separate digests. The route has fixed protected host inputs and refuses a
`--config` override. It has no dependency resolver, package-identity conversion,
replacement bundle or automatic retry.

The native manager may run only after the explicit execution approval. Its
original executable, retained archive, hook sequence, scheduling writer and
service definitions remain under custody. Success requires the exact installed
registration and payload plus unchanged administrator protection, package reasons
and existing activation authority. An active original core keeps its process
identity and executing bytes. An inactive source stays inactive. Reinstalling an
archive does not grant a new policy approval or prove service health after reboot.

### Interrupted reinstall

Preserve `/var/backups/syswarden-native-repairs-v1` together with the original
update journal. Any failure after execution approval retains debt. Do not remove
an intent, dispatcher, socket or record to bypass it, and do not retry `apply`
on the same attempt.

```sh
sudo syswarden repair native recover EXECUTION_SHA256
sudo syswarden repair native recover EXECUTION_SHA256 --approve RECOVERY_REVIEW_SHA256
```

Recovery reauthenticates the original archive and requires a fresh separate
review. It can close a positively witnessed native result only after validating
all required acknowledgments, preserved state and absence of the original native
manager and coordinator. Alternatively, it can cancel an approved attempt that
never published an execution resource or started the native manager. That
cancellation records non-execution; it is not a completed reinstall. Unknown,
partial, conflicting or changed evidence remains unresolved. Recovery never
replays dpkg, restores an old executable, changes the native package database or
issues new activation authority. CLI and core continue refusing unresolved debt.

### Recovering an interrupted Debian repair

When an interrupted active reinstall has only its pre-remove acknowledgment, use
`recover EXECUTION_SHA256` to inspect the retained evidence. The command can
identify an authenticated failed manager result and the matching
`install reinstreq half-configured` registration. Its error gives the package
name, version, architecture and SHA-256 digests of the execution, callback,
failure record and retained DEB. A changed journal, a conflicting registration
or an unaccounted process prevents this diagnosis. Both review and approval
invocations exit with unresolved debt.

If a complete, independently documented restore point exists from immediately
before the reinstall, the operator can evaluate recovery outside SysWarden.

1. Preserve the interrupted system and its journals offline. Verify the restore
   point's integrity, affected volumes and time against the original approved
   operation. Account for later administrator changes, application data and
   externally held state before authorizing any cutover.
2. Obtain authorization to restore an isolated copy. Use the same restore
   point for the native package database, product files, configuration, service
   definitions, persistent firewall state and private update and repair
   journals. Verify that the restored copy has the original completed update
   and a healthy registration before applying any later changes.
3. Compare the selected package, installed files, APT marks and other package
   registrations with the pretransaction baseline. Independently verify
   administrator configuration and effective unrelated protections, including
   SSH access and firewall behavior, after service reload and reboot.
4. Obtain fresh operator approval to return the validated copy to service.
   Keep the original interrupted instance isolated and retain its evidence.

For this first-callback interruption, when a verified pretransaction restore
point is unavailable, the supported recovery uses a clean replacement disk.
Keep the interrupted disk offline with its original journals. Enroll and
activate the replacement separately.

1. Inventory administrator inputs, their effective values and any changes
   made since the original approval. Record other package registrations,
   APT selections, service enablement and the behavior of independent
   filtering and access controls. Verify the origin of each input selected
   for transfer. Resolve unexplained differences before proceeding.
2. Provision a separate clean target. Restore and verify independent
   services and policies before enrolling the new installation. Use a
   signed archive and manifest trusted by the target installer. Run
   `syswarden verify-deb` and `syswarden install native-deb` against the
   same sealed archive descriptor. Check the original installation intent,
   both native callbacks, successful dpkg exit and closure on this target.
3. Compare the newly generated configuration with the preserved source.
   Keep the target's generated schema and defaults when their meaning has
   been verified. Restore the exact reviewed administrator inputs and
   compare effective settings through the installed CLI. Schema and list
   selector versions can affect the meaning of unchanged values. Preserve
   any differences for explicit operator review.
4. Review the replacement's activation plan and candidate Core, then approve
   the digest on the running target. If a reboot changes the plan before
   application, review and approve the new digest. Reboot after activation.
   Verify package state, configuration and running services, then repeat
   independent access and filtering checks. Obtain separate authorization for
   cutover. Retain the source disk, transaction journals and activation
   receipts together.
