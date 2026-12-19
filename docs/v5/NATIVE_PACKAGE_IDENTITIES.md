# Native package identities and dependency retention

The [Wazuh agent inventory](WAZUH_AGENT.md#authenticate-the-artifacts) uses
independent vendor signatures. Its private installation records cannot
establish SYSwarden removal authority or replace native release evidence.

Development design for issue #422 and consolidated PR452. This document does not
establish production package support, migration readiness or v5.00.0 IVV
acceptance. Published v4 release package metadata and canonical signatures remain unchanged.
Local opt-in metadata generation, unsigned v5 workflow generation and the v5
signed identity contract are intermediate implementations.
SYSwarden supports Linux AMD64 only.

PR452 acceptance covers the integrated issue #422 gates. Final v5.00.0 release
IVV acceptance is tracked separately by issue #236; it does not replace the
configuration, migration, access and removal evidence required for this change.

## Identity boundary

The intended fresh package identity is `syswarden-base`. Its native requirements
contain the independently verified base runtime and lifecycle prerequisites.
Optional VPN, Wazuh and hardening features require explicit configuration and
their separate prerequisite checks. Mandatory Alpine components, including
nftables, OpenRC, Cronie, `cronie-openrc`, process tools and account tools, remain
required.

Existing installations retain the full `syswarden` compatibility package. It
continues to require its historical dependencies and owns the complete runtime
payload. The fresh `syswarden-base` package owns the same complete runtime paths
with only base prerequisites. Neither variant depends on the other. Keeping the
historical dependency graph rooted avoids converting every
installed optional package into a manual administrator selection. Existing
manual, group, hold, version-pin and repository-tag choices must survive.
Unrelated automatically installed packages must remain eligible for their normal
native cleanup.

The fresh installation command must explicitly select the new identity. Two
artifacts with the same native name but different dependency promises are not a
safe substitute. Same-identity upgrades preserve ownership: `syswarden` stays
`syswarden`, and `syswarden-base` stays `syswarden-base`. There is no automatic
cross-variant transition. Removing the compatibility package is a separate
prepared operation: native dependency retention must succeed before its
requirements disappear. Keeping that package after a claimed complete product
removal is not acceptable.

## Planned package paths

This offline preview covers Linux AMD64 only. It does not resolve a channel,
contact a server, verify a signature or indicate that any URL is live.

```sh
python3 -B scripts/ci/v5_acceptance.py --package-paths v5.00.0
```

The proposed discovery endpoint is `https://syswarden.io/prod/linux/releases/latest/`.
Resolve the stable version once. Check its signed metadata against the trusted
release policy before using the immutable version directory. Use that directory
for the entire transaction, including checksums, signatures and the archive.
For this example the planned prefix is
`https://syswarden.io/prod/linux/releases/v5.00.0/`.

| Identity | Format | Filename |
| --- | --- | --- |
| syswarden | deb | `syswarden_5.00.0_amd64.deb` |
| syswarden | rpm | `syswarden-5.00.0-1.x86_64.rpm` |
| syswarden | apk | `syswarden_5.00.0_x86_64.apk` |
| syswarden-base | deb | `syswarden-base_5.00.0_amd64.deb` |
| syswarden-base | rpm | `syswarden-base-5.00.0-1.x86_64.rpm` |
| syswarden-base | apk | `syswarden-base_5.00.0_x86_64.apk` |

Fresh installs select `syswarden-base`. Existing full installations keep
`syswarden`. The two standard RPMs retain Linux x86_64 support. An installed
optional v4 profile requires a separate recovery decision. Neither a changed
RPM release suffix nor an overlapping owner can authorize a channel switch.

Before changing public instructions, recheck the stable tag, installation and
verification links in `README.md` and the deployment links in
`docs/technical/OPERATOR_VERSION_AND_DIAGNOSTICS.md`. Review the external wiki
home, deployment tutorial, source build guide, historical image instructions
and corresponding site pages. Keep GitHub links for signed source tags, source
archives and release notes. The public download service, tested install commands
and complete external documentation inventory remain pending.

The [offline delivery review](PACKAGE_DELIVERY_REVIEW.md) compares the six
proposed packages with the signed updater manifest, independent native
qualification evidence and reviewed payloads before any public cutover.

## Unsigned workflow inventory

The v5 workflow must report the same six files, in table order, to the Go
package reader and the checksum validator. The generated header check compares
each observed digest with the reader result. The inventory includes the exact
name, byte count and SHA-256 digest of `SHA256SUMS.txt`. A changed archive with
freshly recomputed checksums still needs a matching reader result.

Use `workflow_format=True` when qualifying that workflow directory. The default
qualification input keeps its original `SHA256SUMS` in lexical filename order.
Do not rename, reorder, combine or guess formats. A seal for one input cannot
authorize the other. The signed package reader runs separately on the signed
outputs. Protected signing, IVV, publication and native installation each need
their own evidence.

## Local builder support

`./build_packages.sh` retains the compatibility identity and historical dependency
sets. `./build_packages.sh --minimal-package` generates the base identity in
`dist/packages/minimal`, with its own `SHA256SUMS.txt`. Both modes build an exact
committed source snapshot
using the existing pinned toolchain. Commit the metadata helper and builder
together before a complete local build.

The helper `scripts/ci/package_variant_metadata.sh` selects the name,
dependencies and mutual conflict for local and v5 workflow builds. It declares no provider alias, replacement,
obsoletion or dependency between the two identities. The runtime staging paths,
service names, launchers and recovery hook path remain unchanged. The generated
Debian changelog uses its native package name. Alpine install, upgrade and removal
context selectors are bound to the selected identity during script generation.

| Native format | Direct base dependencies |
| --- | --- |
| DEB | `bash-completion`, `cron`, `curl`, `jq`, `nftables`, `procps`, `wget` |
| RPM | `bash-completion`, `cronie`, `curl`, `jq`, `nftables`, `procps-ng`, `wget` |
| APK | `bash-completion`, `cronie`, `cronie-openrc`, `curl`, `jq`, `nftables`, `openrc`, `procps-ng`, `shadow`, `wget` |

These sets match the manual base resolver. They are direct requirements, not a
claim about a distribution's transitive dependency graph. Local metadata tests
execute the builder's FPM argument generation with a stub and its nfpm
configuration generation without installing packages. They verify exact names,
dependencies, conflicts, unchanged staging selections and hook context routing.
They do not establish native install, update or removal acceptance.

The public package workflow preserves the historical three-artifact build for
v4. The v5 unsigned build produces both complete identities, in compatibility
DEB/RPM/APK then base DEB/RPM/APK order. Each has separate staged hooks and payload
provenance extraction. Exact native names, versions, architectures, dependency
profiles, conflicts and hook contents are checked for both identities before
checksum publication. Unsupported generation majors are refused.

The pinned nfpm APK writer does not emit its generic conflict field. APK variants
therefore declare the other identity as an explicit negative native dependency.
DEB and RPM retain their native conflict metadata. This does not authorize a
cross-variant solver transition or prove its safety.

Unsigned inventory validation accepts exactly the versioned package set. V5
release preparation and publication remain refused before staging because the
native signing and release-evidence consumers still require coordinated
identity-bound proofs. Native payload and lifecycle qualification remain open.
Do not deploy opt-in base artifacts as accepted packages until those paths pass.

Standalone uninstall now checks both native names on DEB, RPM and APK. It refuses
direct payload removal while either name is registered, including partial Debian
states, and reports the corresponding native removal command. Coexisting names
or conflicting package authorities require repair.
DEB and RPM systemd payload ownership checks select the registered variant and
bind the file inventory and release evidence to that exact name. They refuse
cross-variant ownership, coexistence and unproven state. The historical Debian
recovery exception also remains limited to `syswarden`.

The ordinary online and offline updater entry points require one fully installed
compatibility package before reading release metadata or opening a qualification
bundle, then recheck the identity before installation. They continue to refuse
`syswarden-base`. The explicit Alpine active and inactive paths described below, and the
[DEB native payload workflow](NATIVE_PAYLOAD_UPDATE.md), admit either exact
same-identity package through separate preparation and execution reviews.

For an inactive cooperative `syswarden` or `syswarden-base` RPM on AlmaLinux
AMD64, the [stopped-target procedure](NATIVE_PAYLOAD_UPDATE.md#read-only-preparation-for-a-stopped-target-rpm-upgrade)
uses `syswarden update native rpm-rescue`. It requires independent approvals
for the ordinary review and the stopped execution scope, exclusive disk
custody and a cold return. An [exact base RPM repair](NATIVE_PAYLOAD_UPDATE.md#same-version-rpm-reinstall)
requires the original archive from its cold-closed base upgrade and a separate
coordinator. Online RPM execution is blocked. Manual installations use
their documented installation procedure. Package
registration checks are bounded read-only queries; they never authorize an
automatic variant switch. Native lifecycle qualification
remains required for these source changes.

The registered native database authority also determines the package format and
frontend. An available APT frontend cannot select a DEB for an RPM-owned
installation, and a missing matching frontend cannot fall back to another
authority. DNF and YUM remain alternatives within the same RPM authority. The
current-version integrity check uses the same binding. Immediately before an
online or offline installation, the package name, installed state and authority
must still match the original observation. This comparison detects observed
identity drift; it is not a native package database lock or permission to convert
between the two package names. Published v4 signed manifest bytes and artifact names remain unchanged.

Online updates also derive the expected CLI digest from the authenticated open
package before installation. Native-manager success is followed by a repeated
selected-package registration check and exact installed version, ownership and
CLI-byte attestation. A mismatch, failed observation or cancellation prevents
post-install finalization and a success message. This does not undo a partial
native transaction or establish runtime health; durable APK transition recovery
and complete payload/lifecycle qualification remain separate requirements.

## Candidate runtime and activation approval

Runtime TOML approval does not authorize replacement executables. The current
candidate builder adds `/opt/syswarden/activation-contract-v1.json`, derived
from the final CLI and core bytes. The signed native artifact covers this exact
file without changing historical manifest encodings or signatures. Its closed
schema identifies Linux AMD64, the approval and TOML source contracts, the
environment policy and both executable hashes. A missing, malformed, modified
or unsupported descriptor cannot establish candidate activation capability.
This descriptor does not independently qualify maintainer-script effects.

The native preflight binds the authenticated package and manifest, both original
installed executables, selected package registration, the applied runtime
approval, complete captured policy and live host observation. It repeats those
observations before allowing the next phase. Retained file descriptors detect
changes across the executable pair; they do not grant a package database lock or
exclude arbitrary privileged writers. Candidate verification also checks both
installed executable hashes and the protected descriptor after replacement.

Once an observer captures a successfully applied activation, it retains the exact
application-record identity as well as the approved TOML. Removing, rewriting or
replacing that record invalidates the captured authority, including an otherwise
byte-identical replacement. A stale observer cannot recreate missing completion
evidence. An initial pending approval remains distinct from a completed operation.

Active APK preparation takes read-only custody of the original applied install
approval before preserving candidate material. It holds the existing policy and
approval-store locks, blocks concurrent approval replacement and retirement, and
rechecks the original records before exposing the preparation review. It creates
no missing lock or application record. Independent readers can still consume the
same approval; reporting the already recorded application is read-only. A failed
revalidation or resource closure withholds the successful-review result and
retains the material for inspection. This preparation lease does not authorize
native execution or qualify the remaining active migration lifecycle.

The explicit native coordinator exposes `syswarden update native` with separate
source and candidate authentication, preparation, execution review and terminal
recovery. This command group admits DEB. Alpine has separate
[active and inactive commands](#explicit-active-and-inactive-alpine-updates).
For an installed cooperative `syswarden-base` RPM, `prepare` reviews the
authenticated source and candidate against a temporary snapshot of the
installed state. It reports the first unmet prerequisite. Historical RPM
sources and earlier RPM plans remain outside this path. RPM review creates
no preparation record or execution approval. The candidate must declare the
current native payload protocol. A cooperative source uses its own declared
protocol. The exact authenticated 4.10.4 compatibility source has a separate
historical script contract. Its
existing administrator configuration and original running image are preservation
inputs, without inventing a v5 applied approval. Inactive mode has its own
explicit observation. Both modes leave candidate runtime activation pending.
The [native payload workflow](NATIVE_PAYLOAD_UPDATE.md) describes the supported
preconditions, explicit local bundles and remaining native qualification limits.
Its [exact original-archive reinstall contract](NATIVE_PAYLOAD_UPDATE.md#exact-original-archive-reinstall)
uses separately reviewed DEB repair authority and the intact provenance of a
closed coordinated update. It does not authorize fresh-install repair, arbitrary
replacement bundles, unresolved native state or a generic recovery reset.

Ordinary update ingress remains distinct from this coordinator. Direct unreviewed
native upgrades do not gain authority from an environment flag or a descriptor.
New native hooks require the original live coordinator and its authenticated
native child. A historical dpkg failure can invoke the old `postinst
abort-upgrade` script, so rejecting the new preinst does not prove an arbitrary
historical host is unchanged. The coordinated historical route requires exact
old scripts, no pending legacy migration or removal state, and exact source
payload ownership. Native failures retain recovery debt instead of claiming a
safe rollback. Existing preparation records without the additional bindings are
preserved and refused; they are never silently upgraded.

The internal APK execution coordinator requires a separate exact execution-plan
approval and a qualified lifecycle boundary. Its fixed offline invocation uses
a sealed two-file overlay, retained candidate/helper custody and bounded private
diagnostics. It records native start before dispatch and independently checks
registration, runtime payload, configuration, dependency reasons and unrelated
package records afterward. The expected APKv2 registration checksum is derived
from the authenticated package's exact compressed control stream and compared
with the native database. This is the [Alpine C-field identity](https://wiki.alpinelinux.org/wiki/Apk_spec#Package_Checksum_Field),
not a replacement for signed artifact authentication. The execution bridge
requires modern APKv2 `datahash` metadata, verifies the compressed data digest
and admits only cut signature/control tar segments. Generic historical header
inspection does not establish this execution compatibility. Signature framing
recognizes the native signing producer's RSA256 member and its exact zero-valued
`atime` and `ctime` metadata, as well as the bounded legacy RSA member form.
The inventory accepts the pinned builder's `0600` `.PKGINFO` mode and the
historical `0644` mode. Metadata and signatures remain limited to 64 KiB per
member. Generated executable lifecycle hooks have a separate 256 KiB member
limit because their preservation checks exceed the metadata limit. Hook mode,
exact bytes, aggregate archive bounds and all other path/type restrictions still
apply. The build-time payload gate enforces the same member bounds.
Recognizing archive framing never replaces native cryptographic verification or
the authenticated release manifest. Failure after start remains unresolved, even
if APK returns zero. Completion with engine or terminal effect-resource closure uncertainty is not
accepted, and any existing attempt refuses automatic replay.

The internal transport uses four distinct native acknowledgments: pre-commit,
pre-upgrade, post-upgrade and post-commit. The live coordinator binds kernel
message credentials, the original native child and exact retained helper. The
post-upgrade phase instead requires the installed candidate inode and runtime
pair. An existing protected commit-hook directory and a recognized hook inventory
are required. A null transaction or zero exit without all acknowledgments cannot
complete the protocol. Loss of the coordinator retains a refusing native gate;
a completion JSON file alone cannot retire it. The explicit inactive operator path uses original absence custody. The active
path retains the original applied approval and original running core identity.
Both use mode-bound recovery and require their own native qualification; neither
path proves that the candidate daemon has consumed a newly approved policy.

An inactive public 4.10.4 installation can prepare a same-identity candidate
that carries `/usr/lib/syswarden/apk-recovery-hook`. Preparation records the
original empty administrator directory, checks its mount against the private
journal, and checks native ownership and triggers for both hook paths.
After native success and all four acknowledgments, the coordinator verifies
the incoming private hook against its installed APK registration and publishes
the public executable in that same directory. The execution journal records
the published inode, its creation time and the native result. Removal uses
that receipt to withdraw the executable while preserving the original
directory. An installed package at the candidate version also fails the
updater's version check, even when the archives have different contents.

For an already active 4.10.4 host, the managed-hook transfer above is
unavailable. The active coordinator requires the original applied approval
and the running Core. Preparation of this particular hook layout requires
an inactive source. Keep the existing protection running and retain both
signed bundles. There is no qualified active transfer to this layout yet.

For an approved inactive upgrade from the public 4.10.4 APK to a candidate
that carries the hook directly under `/etc/apk/commit_hooks.d`, a proposal with
`hook_directory_origin` enrolls an existing empty administrator hook directory.
After the native transaction and all four acknowledgments, the coordinator
retains its original gate as an empty hidden file with mode 0600. APK can
deregister the package even when its removal scripts report an error. The
marker keeps the original directory in place through both `apk del` and
`apk del --purge`.

After deregistration, run the original executable from its protected
`/var/backups/syswarden-retired-v1/apk-payload-<digest>/bin/syswarden-cli`
archive. Review and then approve the release of the one recorded marker:

```sh
"$archived_cli" recover-removal apk finish-hook-directory --execution-sha256 "$execution"
"$archived_cli" recover-removal apk finish-hook-directory --execution-sha256 "$execution" --approve "$approval"
```

Use the exact SHA-256 of the historical upgrade execution and the approval
digest returned by its current review. If interrupted, repeat the review and
approval from the same archive. The finalization checks package deregistration,
the original database lock, the original filesystem objects and the directory
inventory. Preserve any unfamiliar entry for independent inspection. Removal
of the marker leaves the original directory in place. An operator configuration
retention decision or other outstanding removal work still has its own scope.
Fresh installations and older approvals without this enrollment cannot use
this command to establish directory ownership or recreate an original inode.

When the authenticated source package carries the recognized runtime-retention
commit hook, the coordinator also requires its read-only pre-commit observation.
That observation binds the original source CLI inode and bytes, its direct native
parent, the exact handoff and the already retained runtime receipt. It does not
copy runtime again, repair pending debt or authorize recovery. The four native
acknowledgments above remain mandatory. New handoffs derive this extra obligation
from the authenticated source-hook inventory; omitting the flags and observation
cannot downgrade it. Closed historical handoffs retain their original meaning.
An ordinary invocation outside the coordinated protocol still follows the
existing debt checks, and a malformed coordinator gate never falls back to an
uncoordinated retention path.

Before native dispatch, custody retains the original CLI, core, TUI, signatures
and any verified activation descriptor. The exact proposal binds original
identities, bytes and the authenticated CLI/core pair. Revalidation checks the
complete leaf set, pinned custody ancestry and immutable retention receipt.
While a coordinator holds that receipt, it monitors the receipt inode for writes
and metadata changes. An observed change, even if reverted, or a lost watch
blocks use of that custody. Reopening the receipt starts a new watch and
revalidates the saved evidence. Events while the coordinator was stopped are
outside the watch interval.
Administrator files outside that closed set remain untouched. This runtime copy
is recovery evidence only; it is neither a complete native package-database
rollback nor authority to execute or restore the old runtime.

Terminal inspection reconstructs the approved package, native acknowledgments,
retained original runtime and candidate observation from private evidence. It
requires successful native exit and engine resource-closure evidence, then
reacquires APK's existing database lock without creating or replacing it.
Finalization records its intent before publishing launcher lineage and retiring
the exact gates. Launcher removal also requires an exact positive proof published
only after every terminal effect-bearing resource closes successfully. The proof
binds the plan, handoff, launcher receipt and finalized record. Pending publication
or unresolved failure remains refused. After an interruption immediately after
renaming the commit gate, independent terminal reconstruction can recognize its
exact recorded quarantine. It requires the original inode, bytes, owner, mode and
approved parent, an absent canonical gate name, unchanged outcome evidence and
the existing database lock. Finalization can then finish only that recorded
retirement without replaying APK. Ordinary pretransaction capture still refuses
the quarantine. Unknown hooks, replacement files, conflicting intent and changed
parents remain unresolved and are preserved. This post-exit lock is not continuous
across native startup, and a completion marker alone grants no terminal authority.

The original native effect review is retained with its exact digest. Post-state
checks compare the installed candidate and current TOML, applied approval and
host observation with that original review. They must not recapture the changed
host as a new baseline. These checks do not prove causal daemon consumption or a
fresh authenticated SSH connection. Those remain independent acceptance gates.

Launcher custody distinguishes inherited administrator entries from exclusively
created product entries. A canonical name or link target never grants removal
ownership. Direct role-correct CLI/TUI links can enter an exact upgrade target
proposal before execution approval. The coordinator retains original target
bytes privately, verifies the approved installed targets and preserves the alias
identities. A new direct-target approval binds the original CLI and TUI SHA-256
digests, their Linux filesystem object handles, the object handle of each present
launcher alias and the sorted names in `/opt/syswarden/bin` (up to 64 entries).
The coordinator identifies each alias from its pinned parent without following
the link. Recreating an alias with identical text, recreating a target with
identical bytes or changing the directory membership invalidates the approval. Older
receipts remain readable. For a v1 execution proposal with no recorded
execution approval and an admissible original preparation, use the corresponding
`update active review PREPARATION_SHA256` or `update inactive review PREPARATION_SHA256`.
Review creates a separate execution digest and retains the old proposal when
the authorized coordinator supports v2. Apply requires the new execution
digest. Historical-source preparations bind the exact external candidate
executable. If that executable supports only v1, preserve the old preparation
and use a separately authenticated v2-capable candidate for a fresh preparation
when the original source is still admissible. An approved or interrupted attempt
must pass its own recovery and closure checks first. Preserve all receipts and gate state
when its outcome cannot be established. If the filesystem cannot supply stable file
handles, preserve the launchers and their targets and leave the managed upgrade
pending. Read-only historical receipt inspection needs no handle support.
Opaque wrapper behavior and indirect link chains are not inferred.
This upgrade authority cannot authorize target deletion during removal; inherited
dependencies still require separate resolution. Builder layout, hook consumption,
launcher removal and the complete native lifecycle must be qualified together before the
production migration route can open. Component tests do not establish that
acceptance or final v5.00.0 IVV.

A complete fresh-install ownership receipt can be carried into the first
coordinated same-identity upgrade. The proposal binds the original native
registration, exact source records, current lineage, both created aliases and
any exclusively created parents. Execution records this transferred ownership
separately from inherited administrator entries. Complete launcher removal uses
the original creation evidence through a source-bound retirement journal, while
also requiring the execution's positive terminal closure proof. Mixed ownership,
changed or missing source records remain refused. A later same-identity upgrade
can retain the original fresh owner while separately binding the immediately
preceding native registration, execution and publication. The v2 transfer records
exact identities and hashes for the predecessor's approval, target custody,
native acknowledgments, installed snapshot and positive terminal/resource closure.
Every predecessor must preserve the same original owner. Unknown publication
entries, retirement debt, changed records, cycles and ancestry beyond 32 transfers
are refused; existing record-size bounds also apply. Historical closure can
coexist only with the exact approved successor's compiled dispatcher, never its
own retired gate or an unresolved quarantine. The default removal guard still
requires gate absence. These checks do not qualify arbitrary historical installations. The explicit
active and inactive commands require their respective complete, authenticated
original state. Repeated
native transactions, interruption/recovery and complete removal require their own
evidence; passing one path does not qualify the other native formats.

When an Alpine upgrade preserves administrator launchers, removal of the
upgraded package can leave those launchers in place. The pre-removal check
records their verified identities in a private file under
`/var/backups/syswarden-retired-v1`. Its name is
`apk-launchers-<plan-sha256>-<receipt-sha256>.retention`. The post-removal
script reads that record and checks the closed transaction, parent directories,
and the content or link target of each retained launcher. A replacement at the
same path fails this check, even if its bytes or link target match. Keep the
private record with the original transaction backups. Check both removal scripts
and inspect the remaining active paths before treating a purge as complete.

## Explicit active and inactive Alpine updates

The candidate CLI exposes `syswarden update inactive` for an already inactive
Linux AMD64 Alpine installation. It never falls back to this path after an
active-policy refusal. Root identity, one registered native package, complete
original TOML state, inactive runtime observation, protected source provenance
and candidate authentication must all agree. Either `syswarden` or
`syswarden-base` retains its exact native name and original dependency policy.
A partial, ambiguous or active installation is refused.

The `syswarden update active` command provides the corresponding active
payload-preservation path with the same `prepare`, `review`, `apply` and `recover`
sequence. It requires an existing completed applied approval, independently
observed protection and the exact original core process. That process may retain
its original unlinked executable after the package replaces the on-disk image.
It must not be replaced with an observation of the candidate daemon. Successful
active completion reports `RuntimeActivationPending`: installed candidate bytes
have not received runtime activation authority. A later explicit configuration
review must bind the candidate executable before starting it.

The steps deliberately require different digests.

```sh
sudo syswarden update inactive prepare
sudo syswarden update inactive review PREPARATION_SHA256
sudo syswarden update inactive apply EXECUTION_SHA256
```

Preparation authenticates and retains a candidate without installing it. Its
output names the private preparation directory and SHA-256. Inspect the retained
proposal before using that digest with `review`. Review revalidates the original
state and retains a distinct execution proposal, including native effects and
original runtime custody. Inspect that proposal before passing its SHA-256 to
`apply`. Supplying the preparation digest does not authorize execution. Successful
execution leaves lists, VPN, SSH hardening, services and schedules inactive.
Configuration activation still requires its own independent effect approval.

An explicitly selected local qualification bundle uses both selectors on the
`prepare` subcommand. This does not authorize unsigned artifacts or network
fallback.

```sh
sudo syswarden update inactive prepare --qualification-bundle /root/verified-bundle --candidate-version v5.00.0
```

The bounded historical APK source path additionally supports the exact signed
public `syswarden` 4.10.4 package. It requires a separate protected source bundle
containing that APK and its signed update manifest. It does not invent an
activation descriptor for the old installation. Other historical identities or
modified source payload, scripts or registration remain refused.

For that authenticated historical source only, inactive observation also accepts
the original empty `lists`, `tls` and `ui` directories and their exact protected
parent layout. Their root ownership, mode `0750`, membership and inode identities
remain part of the reviewed state. Hidden entries, data, symbolic links, unsafe
metadata or a changed directory are refused. This admission grants no authority
to delete those directories or to adopt arbitrary retained product state.

When the managed-hook candidate replaces that historical package, inspect the
two links named by `syswarden update inactive review`. If the signed source
archive contains both canonical links, the original APK exclusively registers
both, and the live objects match, the execution proposal can also transfer
their custody. Approving its digest with `update inactive apply` authorizes
later removal of those two recorded filesystem generations. A changed link or
a new native claim blocks retirement. Earlier target-only approvals preserve
the links. A wrapper, relative link or other ambiguous object requires separate
review of its dependencies before complete removal.

Use the CLI extracted from the authenticated candidate for every historical
preparation, review, apply and recovery invocation. Keep that executable and both
bundles in protected root-owned locations. The installed old CLI cannot supply
the candidate coordination contract.

Before preparing the update, also inspect `/var/backups`. The journal requires
this existing real root-owned parent with no group/other write permissions.
Minimal Alpine installations may omit it. After confirming that it is absent,
that `/var` is a real protected root-owned directory, and that no path component
is a symbolic link, provision only the missing inert parent:

```sh
sudo mkdir -m 0755 /var/backups
```

Do not change an existing parent's ownership, mode or content to force admission.
The tool creates its own private journal beneath that parent only during explicit
preparation. Missing, linked or unsafe parents remain refused. The filesystem
hosting that journal must support anonymous temporary files (`O_TMPFILE`) and
inode birth-time observation (`statx`). The coordinator records the original
gate identity before publishing its name. Unsupported filesystem or kernel
semantics are refused; do not relocate or edit a partial journal to bypass them. An initial failed
preparation can retain verified candidate material in its reported private stage;
that material is evidence, not authority to apply an update.

For the direct-hook candidate layout described above, inspect
`/etc/apk/commit_hooks.d` and its ancestry before preparing the update.
The native handoff requires an existing real root-owned directory, with no
writable group/other permissions, symlink ancestry or unreviewed hooks. A stock
installation may lack this directory. Only after confirming its absence and
protected `/etc/apk` ancestry, explicitly provision the inert directory:

```sh
sudo mkdir -m 0755 /etc/apk/commit_hooks.d
```

This exclusive command refuses an existing entry. Do not use `mkdir -p`, change
an existing directory's ownership or permissions, or remove administrator hooks
to force admission. Existing ambiguous entries require separate review. The
missing-directory refusal occurs before source executable exclusion or native
package dispatch. After provisioning, create and review a fresh preparation.
This is an operator prerequisite, not automatic migration from an untouched
stock installation.

Record the directory identity before the upgrade. During a subsequent removal,
APK 2.14.12 can remove this operator-created directory when the last registered
hook is erased. Both `apk del` and `apk del --purge` did so on separately
verified systems. Check the directory and its independent hooks after removal
and reboot. A missing original directory leaves shared-directory preservation
incomplete, even when both package scripts succeeded.

For example, with an authenticated candidate version selected explicitly:

```sh
sudo /root/verified-candidate/syswarden-cli update inactive prepare \
  --qualification-bundle /root/verified-candidate-bundle \
  --candidate-version CANDIDATE_VERSION \
  --source-bundle /root/verified-source-bundle --source-version v4.10.4
sudo /root/verified-candidate/syswarden-cli update inactive review PREPARATION_SHA256
sudo /root/verified-candidate/syswarden-cli update inactive apply EXECUTION_SHA256
```

The historical path excludes execution of the exact old CLI before any native
transaction and retains the old inode and permission evidence. Qualified local
Linux filesystem and kernel semantics are required; unsupported exclusion,
concurrent old execution or changed source evidence causes refusal. No source
bytes or native package database are rewritten to obtain admission.

If the original coordinator exits after the native engine has independently
recorded successful completion and resource closure, a new invocation can review
that witnessed result. It requires the exact installed candidate, original
unchanged host and TOML state, complete native acknowledgments and absence of
the original coordinator. A live or reused original PID is refused.

```sh
sudo syswarden update inactive recover EXECUTION_SHA256
sudo syswarden update inactive recover EXECUTION_SHA256 --approve RECOVERY_REVIEW_SHA256
```

The first command returns a separate canonical recovery review and performs no
terminal recovery. The second approves only that review and closes the witnessed
result. It never replays APK, restores old executable bytes, changes the native
database or activates protection. A separate historical source-restoration review
is possible only when exact durable evidence proves that native dispatch was
never attempted. That review requires the authenticated external candidate,
unchanged source registration, original inode and bytes, and preserved
administrator state. Its separately approved action restores only the declared
original executable permissions and retires the exact owned gates. A crash after
permission change but before the fence witness remains tied to the original
intent; an attempted or ambiguous native transaction cannot use this path.
The immutable recovery approval is bound into
the positive terminal closure and subsequent removal ownership checks. Changed
records, missing acknowledgments, native failure or uncertain resource closure
remain unresolved. Do not delete their gates, journals or retained backups to
force an update or uninstall. The original payload copy is not a complete native
rollback mechanism; incomplete native transactions require a separately reviewed
recovery procedure.

Ordinary CLI admission and direct core startup read the same typed APK debt
contract. Unresolved execution records, the active transaction gate, pending
fresh-launcher publication and owned retirement quarantine entries block startup
without creating, repairing or deleting state. A terminal record is accepted only
with its complete original phase, native result, resource closure and retirement
witnesses. A separate successful execution does not cancel an earlier unresolved
one. Keep failed pre-dispatch journals for separate diagnosis and reviewed recovery.
An unwitnessed early publication failure has no generic completion override; do
not remove its evidence merely to permit activation. A separate pre-exclusion
recovery review can retire an interrupted publication only when the retained
original file identity, complete unchanged source evidence and absence of any
native execution attempt establish that bounded action. It uses its own review
digest and never restores source bytes, replays APK or activates the runtime.
Missing or substituted evidence remains a refusal.

Recovery first persists a pending closure while effect-bearing resources remain
held. A positive closure becomes admissible only after those resources close
successfully and the pending name is removed. If a crash restores that pending
name, ordinary CLI and core readers refuse the debt again. A late failure closing
a read-only journal observer is reported as cleanup after completed recovery,
not as permission to repeat the completed action.

These commands and local native scenarios are intermediate PR452 evidence. They
do not establish acceptance of arbitrary legacy installations, the full DEB/RPM
matrix, SSH access continuity or final v5.00.0 IVV qualification.

### Running Alpine 4.10.4 with OpenRC

Check the installed package and both services before approving maintenance:

```sh
apk info -v syswarden
rc-service syswarden-core status
rc-service syswarden-firewall status
```

The published 4.10.4 APK predates v5 activation approvals. Its running daemon,
the native package signature and the current firewall rules do not supply a
v5 approval. If active preparation reports a missing explicit approval, keep
the running system available. On a historical OpenRC host with the private
firewall ownership record, the original removal preparer can stop both product
services and then fail while looking for `systemctl`. An observed retry after
reboot retained that barrier. Switching to inactive mode, retrying erasure or
manually clearing the marker cannot establish ownership of those services.

For a separate replacement host, preserve a verified restore point, the
original flat input (where available), the complete effective TOML configuration
and administrator-owned service, scheduling and access settings. Keep the
originals private. Install the candidate on the new root through its verified
first-install path. Review the historical modules and every override against
the new draft before approving activation. The flat input alone can omit
settings that were present on the active host.

In particular, v4.10.4 can record Standard in `network.blocklists.list_choice`
even when the flat input omits the selector. A fresh draft from that flat
input can select No lists. For a confirmed historical Standard selection,
set the selector in a reviewed working copy of the input before migration.
Verify the following two values in the resulting network table on the new
root. Resolve other historical selections using the [feed migration
reference](FEED_SOURCES.md).

```toml
[network.blocklists]
selector_version = 2
list_choice = "1"
```

Run `sudo syswarden config validate`, `sudo syswarden config preview` and
`sudo syswarden config activate` on the replacement. Check the named feed,
refresh schedule, services and firewall effects in the review. After approving
its digest, verify current authenticated feed data, actual filtering, the
administrator's normal SSH access and the same checks after reboot before
switching workloads. An isolated lab install activated with No lists does not
establish the Standard result. The source disk and its native removal debt
must be tracked independently of the replacement.

If a verified checkpoint of the same machine predates installation of
4.10.4, follow the [OpenRC restoration procedure](OPENRC_NFTABLES_OBSERVATION.md#preserving-the-historical-openrc-logging-dependency)
to retain administrator definitions and their required logging dependency.

## Signed identity and installed ownership

The v5 producer and consumer use `syswarden-update-manifest/v3`. Its exact ordered
inventory is compatibility DEB/RPM/APK followed by base DEB/RPM/APK, with explicit
`package_name` values, format-specific filenames and Linux AMD64 identities.
Missing variants, duplicates, unknown names, reordered records or a filename for
the other variant are refused. The dependency-retention contract remains
mandatory. V4 retains its exact three-artifact v1 encoding and signatures.

Artifact matching compares the attested native name as well as platform, format
and filename. Installed-package version and CLI ownership queries also use the
selected native name; another variant cannot satisfy their owner proof. Queries
are restricted to the two known names and fixed read-only native operations.
DEB installed evidence must contain exactly the selected name, fully installed
status, canonical version and `amd64`. APK uses a bounded offline installed-list
query and requires one exact selected-name/version record with `x86_64` and
installed status before querying CLI ownership. Its origin and license are
display metadata, not identity authority. Duplicate records, malformed output,
foreign names and unsupported architecture values are refused. RPM retains its
exact selected-name/version/`x86_64` binding to CLI ownership.

The DEB and APK query formats have been observed on existing
packages in isolated Linux AMD64 Debian 13 and Alpine 3.22/3.24 containers.
Those observations validate query compatibility only. Regression fixtures bind
both SYSwarden names and prove that invalid DEB/APK identity evidence cannot
reach the ownership query. Neither proves downloaded payload headers,
dependency retention, runtime behavior or migration acceptance. The production
native transaction matrix remains open.

## Selected native preparation

The unsigned package build also runs the updater's native header reader against
its actual generated standard artifacts: three compatibility packages for v4,
or both identities in all three formats for v5. It checks exact native name,
version/revision and AMD64 architecture, rejects the other identity or release,
and verifies unchanged bytes, metadata and descriptor offsets. A separate report
gate requires every expected case to run and pass without skips, then binds each
reported digest to the actual package. Missing tests, duplicated cases and stale
reports cannot satisfy this gate. This inspection does not install packages,
execute maintainer scripts or establish native signature or lifecycle acceptance.

The separate `native_package_identity_evidence.py` component verifies a
qualification-only schema 2 evidence bundle for all six standard v5 coordinates.
The caller must independently authenticate the release commit, evidence seal,
signature policy and selected keys. The verifier requires exact ordered native
inventories, identity-specific signature records and complete file bindings.
It rechecks native signatures through the existing offline verification adapters
and refuses cross-identity substitution. DEB detached signatures preserve the
original package bytes; APK signing must add only the selected signature prefix
to the exact unsigned bytes. RPM signing may change only its signature header
and canonical zero padding. A bounded v4 framing reader independently compares
the actual lead, entire main header and compressed payload using their sizes and
SHA-256 digests, before any native verifier is invoked. A matching builder proof
cannot authorize a changed content region, even if the seal is rebound to it.
The comparison does not decompress or extract files. Native metadata and the
proof's uncompressed CPIO digest remain caller-authenticated assertions; this
framing check does not replace native signature or package-identity validation.

A trusted qualification caller can also run the updater's native header checks
on all six final signed files. Call the Python entry point in
`scripts.ci.native_package_identity_evidence` with the same independently
authenticated release, seal, policy and key selections used for signature
verification. Supply the runner's trusted native tools and trusted local Git
repository containing the authenticated release commit.

```python
write_signed_header_qualification_summary(
    output, signed_bundle, unsigned_packages,
    repository=repository, native_tools=tools,
    release=release, release_sha=release_commit,
    expected_seal_sha256=seal_digest, policy_path=policy,
    expected_policy_sha256=policy_digest, as_of=qualification_date,
    source_date_epoch=source_epoch, key_ids=selected_keys,
)
```

The caller provisions a trusted Linux AMD64 Go installation on its path and
trusted offline build and module caches. The entry point checks the installed
version against the committed CLI module, exports that module to a private
directory and compares its files to the commit tree. It runs the package
workflow's fixed `TestGeneratedNativePackageIdentity` against the signed
packages and validates the resulting test events. Each accepted native name,
version and architecture check must match the signed file's size and SHA-256.
The writer rechecks the observed input files and directories before atomically
creating a new private summary outside the input trees. The summary contains
the signature results, the six header results, the Go version and the digest
of the temporary test output.

This evidence covers the six files presented by the caller. Product payload
completeness, dependency retention, lifecycle behavior and protected release
acceptance require separate evidence. The signature-only API retains its
existing evidence format.

Native RPM verification accepts the bounded RSA/SHA256 verdict forms from RPM 4
and RPM 6. RPM 6 reports the full OpenPGP fingerprint; the verifier binds it to
one valid signing key in the separately selected certificate. Historical short
key IDs must still resolve uniquely. Conflicting signers, unknown or weak
signature lines, missing signatures and failed verdicts remain refused. This
supports the verifier output change documented in the
[RPM 6.0 release notes](https://rpm.org/releases/6.0.0); it does not enable RPM v6
package framing, OpenPGP v6 keys, another algorithm or production publication.

Native verifier execution limits each output channel to 1 MiB while reading,
with a 60-second execution deadline and closed standard input. A private process
group is stopped before its original leader is reaped; successful output cannot
leave ordinary inherited descendants holding the pipes. Native adapters that
launch external container daemons still own their container cleanup. Kernel
stalls and processes deliberately escaping the group are outside this userspace
execution guarantee. DEB status and logger evidence retain their exact bytes,
including line endings; diagnostics never copy rejected tool output.

Six inert v5 packages have also passed the actual native signature adapters and
the updater identity reader, using disposable keys for both package names. The
sealed bundle repeats all six verifications, preserves DEB bytes and the APK
unsigned suffix, and compares RPM content and uncompressed CPIO. RPM 4 and RPM 6,
plus APK on Alpine 3.22 and 3.24, reject altered or unsigned packages; DEB signatures
cannot be substituted between variants. These are signature interoperability
checks on inert payloads, not full product installation or migration acceptance.

A separate Linux AMD64 run used full product archives built from a frozen
development tree. The combined verifier authenticated both package names in
DEB, RPM and APK form with disposable keys, then checked each signed archive's
name, version, architecture, size and digest with the updater from that tree.
Independent reads compared the executable payloads, package hooks and declared
dependencies. The six archives used a local test version. Dependency reasons
on installed systems and protected release signing require separate evidence.

The component has no publishing mode or production updater entry. Its bundle
tests and native observations are scoped evidence. Each RPM verification uses an
isolated trust database. No fixture installs a package or uses a release key.
V4 serializers remain unchanged, and v5 public signing and publication remain
closed pending coordinated full-product qualification.

The retention components explicitly select one known native owner. DEB and RPM
queries bind identity and historical requirements to that name; product records
must have the supported native architecture. A correctly generated base package
has no historical optional dependencies to promote. Independently installed
optional packages retain their existing reasons and are not inspected as owned
dependencies merely because their names are known.

The native retention oracle exercises the actual Go preparation component with
inert local packages in offline Debian 13, AlmaLinux 10 and Fedora 44 containers.
Both compatibility dependency retention and minimal same-name upgrades preserve
administrator sentinels and the unrelated packages' automatic cleanup eligibility.
The captured test executable is a bounded regular single-link file, copied from
the same bytes used for its evidence digest. Source drift, skipped Go oracles and
unverified container cleanup fail the probe. These observations qualify the
retention component and synthetic package graph, not full product hooks or
runtime migration. DNF5 multi-name queries explicitly delimit each result.

APK checks the selected installed record, architecture and bounded world/database
snapshots. Coexisting product identities, missing or duplicated product roots,
and selected-product version pins, repository tags or conflict constraints are
refused. A bare product root or an exact `name><Q1...` root matching the installed
record checksum is accepted. The checksum must use the observed canonical APK v2
encoding; it is native identity evidence, not signature authority. A local-file
update rebinds this checksum to the new package. Other root forms are not
normalized or silently dropped. A local-file add could rewrite administrator
constraints or create an explicit root;
that is not authorized by a same-name update. Existing constrained dependency
roots remain unchanged, and only eligible unrooted historical dependencies are
added to the planned transaction. These snapshots do not lock the native database. Disposable Alpine 3.22 and 3.24
observations with inert nfpm-generated APK v2 files confirm checksum-root
rebinding and the need to refuse explicit pins and tags. They do not qualify
product scripts, native APK v3 formats or a full migration.

Offline prerequisite attestation uses the selected variant's exact profile. RPM
also requires the systemd runtime separately from its declared package metadata.
No optional module is installed or activated by this attestation. RPM channel
queries bind the selected name, epoch zero, standard release, exact running
version and x86_64; all other package releases remain refused.
Cancellation before or during a prerequisite or channel query cannot become
accepted evidence. Bounded dependency, payload, installation and activation
callbacks are also refused if they return success after their own deadline; a
late native result cannot authorize the next phase or a completion claim.

Historical compatibility APK v4 builds omitted the native revision and may
contain a normalized numeric minor, such as `4.3.2`. Installed attestation maps
that spelling to `v4.03.2`, while comparing raw CLI ownership text exactly first.
Only the compatibility v4 identity can use this historical interpretation. Base
and v5 installed packages require an explicit canonical revision. Ambiguous
revision syntax remains refused; parsing does not establish package trust.

Both production base-update gates remain closed. These components and their
injected-query regressions require native transaction, autoremove and recovery
qualification before base updates can be enabled.

## Downloaded native identity

Online and offline updaters inspect the already authenticated package descriptor
before handing it to a native installer. The selected package name, release
version and native architecture must match its actual header, not just its
filename or signed inventory entry. Both paths refuse a missing verifier,
malformed or ambiguous metadata, cancellation and an expired inspection deadline.
The offline path performs this check before extracting the candidate CLI.

The bounded readers support the current builder profiles: gzip control metadata
in DEB ar archives, V4 RPM typed headers and APK v2 gzip/tar streams. APK accepts
the optional signature stream but requires exactly one control metadata record
and one data stream. RPM requires the standard release `1` and absent or zero
epoch. New APKs require exactly revision `r0`. Local generation and unsigned v5
workflow generation set that revision explicitly and disable nfpm semantic
normalization, preserving `5.00.0-r0`. Historical hosted v4 generation continues
to omit the revision. Compatibility v4 candidate headers accept only the exact
canonical or historical numeric spelling derived from the selected authenticated
release, with no suffix or revision zero. A different revision, variant or
release is refused. A retained signed v4.10.4 APK and inert real nfpm builds
exercise these header forms; this does not re-establish their signature or
release acceptance. Unsupported framing or alternative profiles fail closed.

The removal selectors also accept the builder's exact `5.00.0-r0` spelling,
including its two-digit minor and revision zero, for either package identity.
Legacy numeric versions remain supported. Other package identities, upgrade
phases, malformed components and unsupported revisions cannot select removal.
A native package-manager exit status alone does not prove successful cleanup;
maintainer-script results and the remaining filesystem/runtime inventory must
also be checked.

Before native erase, a present activation descriptor is verified against the
executing CLI and its compiled core, TUI and signature-catalog bindings. The
check admits that exact package payload without classifying it as runtime
residue or deleting it itself. Changed bytes, unsafe metadata, linked files or
concurrent replacement remain refused. Descriptor-free historical payloads keep
their existing removal checks.

Inspection does not execute package tools, scripts or payloads. It preserves the
descriptor position and bounds metadata sizes and archive traversal. The signed
digest and private file identity are checked again after inspection and after the
last installed-package preflight. A mandatory execution guard repeats this check
after native dependency retention and APK argument preparation, using the actual
installation deadline, immediately before native handoff. Regression cases
refuse same-inode mutations and cancellation during these boundaries. Sparse tar
entries are refused before draining synthesized holes, so they cannot bypass
the expanded archive budget.
Pathname handoff is still not an atomic native transaction or a package database
lock. Header parsing does not replace native signatures, payload validation,
dependency retention or lifecycle qualification.

Inert packages built with dpkg-deb, rpmbuild and pinned nfpm exercise both native
names without installation. These format observations and component regressions
are intermediate evidence only; they do not establish product migration or
v5.00.0 IVV acceptance. Production base updates remain refused.

Production base updates remain explicitly refused. The new signed inventory
does not enable compatibility-package substitution, switch package identity,
relax native signature verification or bypass historical dependency retention.
Public workflows preserve the stable v4 three-artifact contract. Unsigned v5
generation does not open native signing, production updates or release acceptance.

## Payload handoff boundary

The selected design avoids ownership handoff during supported upgrades. Mutual
`Conflicts` expresses that the variants cannot coexist, but does not promise that
a package frontend will refuse every request to switch. A frontend can plan
removal of the installed variant to satisfy a request for the other one. Such
removal invokes the existing lifecycle and can lose the historical dependency
root. No untouched-state guarantee is made for an operator-authorized switch,
forced install or erasure transaction. Same-path collisions are not a substitute
for qualification of default APT, dpkg, DNF, RPM and APK entry points.

Do not treat `Conflicts`, `Breaks`, `Replaces`, `Obsoletes`, force-overwrite flags
or an incoming package script as proof of safe refusal. Native solvers and package
script failure semantics differ. In particular, an APK `preupgrade` error can be
followed by payload and registration changes. A hook installed by the incoming
package cannot guard that transaction's earlier planning boundary.

The existing laboratory characterizes an earlier compatibility-to-base graph.
Its fixtures have two distinct scopes:

1. A disjoint payload layout tests the package graph without overlapping runtime
   paths. The historical runtime belongs to the old package. After a successful
   compatibility upgrade, that path is absent and the new runtime is owned by the
   base package at a different path. No automatic runtime activation occurs.
2. Shared-path handoff and installation of the base onto an unprepared legacy
   system are characterization cases. The laboratory supplies no replacement or
   erasure overrides. It records registration, file content and native ownership,
   including partial outcomes after a nonzero transaction exit.

Success for the disjoint synthetic layout does not validate the selected full
package variants or transfer of current production paths. The selected variants
do not support coexistence, and the laboratory is not their acceptance matrix.

## Controlled APK launcher transition candidate

The current product payload and hooks do not implement this transition. Direct
APK installation and upgrade remain unqualified for administrator launcher
collisions, including same-identity upgrades of both package variants. An incoming
preinstall/preupgrade refusal cannot guarantee that APK leaves the filesystem
unchanged. Omitting a formerly owned alias from the new package alone is also
unsafe: the old package's cleanup can delete it.

The separate `scripts/ci/apk_protected_path_probe.py` characterizes a possible
pre-transaction bridge with inert APK v2 packages on apk-tools 2.14.12 and 3.0.8.
It uses existing cached Linux AMD64 images, no network or host mounts, verifies
actual container isolation before execution and verifies exact container cleanup.
Run it only with `--run-native`, an existing absolute `--nfpm` executable, an
exact cached `--image` ID and a new absolute `--output` directory. The independent
fixtures accept unsigned packages; the product verification contract does not.

Both identities run twelve scenarios with separately seeded native remove and
purge lifecycles, for 48 observations per image. The original cases change regular
file bytes or a symlink target relative to the old package. Additional cases keep
those bytes or targets and change only mode or timestamps. The probe separately
compares file/link identity, inert command output, native ownership and parent
metadata. A retained symlink does not prove that its target's behavior survives
replacement or removal. These consumers do not establish real SSH, firewall or
service preservation.

| Preparation and payload | Upgrade observation | Later removal observation |
| --- | --- | --- |
| Preexisting `+usr/local/bin` directory rule, changed bytes/targets still packaged | The changed launchers remain, but APK owns their paths. | Ordinary remove preserves them; purge deletes them. |
| Preexisting directory rule, changed bytes/targets omitted from new package | Their observed identity and effect remain; APK no longer owns them. | Separate remove and purge preserve both. |
| Preexisting directory rule, metadata-only regular files omitted | The old package cleanup deletes them despite the metadata change. | No preservation guarantee. |
| Exact-file protection rules | Replacement still occurs; omitted old aliases are deleted. | No preservation guarantee. |
| Rule shipped by the incoming package or written by its preupgrade script | Replacement still occurs in that transaction. | No preservation guarantee. |
| Exact-file stdin overlay, changed bytes/targets or metadata-only regular files omitted | Identity and inert behavior remain; aliases become unowned. | Separate remove and purge preserve both. |
| Metadata-only symlinks to the vendor payload, omitted with directory protection or stdin overlay | Link identity remains, but the updated target changes behavior. | The link remains unowned; its removed target no longer runs. |

The scoped overlay cases pass only these exact root-relative file names to
`apk --overlay-from-stdin` before database loading:

```text
usr/local/bin/syswarden
usr/local/bin/syswarden-tui
```

They use no shared-directory protection rule. All recorded parent metadata for
`/usr`, `/usr/local` and `/usr/local/bin` remains unchanged in these overlay
fixtures. The full matrix separately requires stable parent device, inode,
mode and ownership, while retaining size and timestamp observations. A native
ownership query that reports a symlink's target as owned is not alias ownership;
the parser keeps these outcomes separate.

These are controlled-transition candidates, not supported installation
procedures. The native [APK 2 database implementation](https://github.com/alpinelinux/apk-tools/blob/v2.14.12/src/database.c)
and [APK 3 database implementation](https://github.com/alpinelinux/apk-tools/blob/v3.0.8/src/database.c)
load overlay file entries before installed ownership. Incoming alias omission
is necessary to avoid reassignment to the new package. Directory protection
instead applies checksum-based old-payload cleanup and does not protect every
metadata-only change. Incoming package scripts cannot prepare either mechanism
before their own transaction has already loaded its state.

A production bridge still requires all of the following:

- A separate authenticated preparation step and explicit approval before native
  replacement, bound to the installed identity, exact old and new payloads,
  administrator inventory and selected transition. Incoming scripts, a package
  name, and a successful APK exit are not approval or ownership evidence.
- Bounded exact overlay input and native argument handling, with no arbitrary
  paths, directory entries or unreviewed stdin. A durable receipt must precede
  the transaction: a failed native operation can still change registration.
  Preserve candidate and recovery material, then inspect actual native state
  before any retry or finalization. These failure paths are not qualified by
  the successful overlay fixtures.
- If a protected-directory variant is used, protected policy-file creation and
  parent inspection, existing policy precedence and attributable cleanup remain
  mandatory. Do not overwrite administrator policy or remove shared rules.
- Inspection of all old and new payload paths and native removal effects,
  including parents, retired files, dependencies and recovery hooks. Unknown or
  changing ownership must refuse before the transaction. The two launcher
  fixtures do not prove this wider boundary or concurrent-writer safety.
- Coordinated APK alias omission, staging and payload attestations, hook checks,
  updater checks and removal inventories. Retained administrator aliases must
  remain unowned and must not be adopted into a product cleanup receipt. Product
  aliases created later need separate attributable ownership and removal rules.
- Verification of unchanged administrator behavior through failure, retry,
  maintenance, reload and reboot, with independent uninstall, native remove and
  native purge qualification. Backups alone do not prove uninterrupted behavior.

The compatibility identity must retain its historical dependency promises. The
base identity must retain every mandatory Alpine prerequisite. Fresh product
configuration must remain inactive with no selected list until explicit TOML
configuration and approved activation. This laboratory changes none of those
contracts, does not enable base updates and does not establish IVV acceptance.

## Inert native laboratory

`scripts/ci/native_dependency_split_probe.py` builds `sw-lab-*` packages with inert
text payloads and runs fresh disposable rootless containers. It reuses the
existing native transition probe's bounded process runner and inert local DNF
group metadata generator. It never pulls images, mounts host paths, uses network
access, installs host packages or starts product services. Each case is limited
to two CPUs, 512 MiB and a 90-second container lifetime. Native jobs run sequentially.

The synthetic fixtures alone permit unsigned packages. These flags are not a
production updater contract or an authorization to weaken product verification.
Every Podman invocation explicitly selects the local engine with `--remote=false`.
Each container has a new random name, a separate random ownership label and an
exact ID file. The name and ID file must be absent before launch. Image-declared
volumes are ignored, and the laboratory requests no host mounts or volumes.
Automatic removal is disabled to preserve the exact ID until cleanup. A container
is removed only after its exact name, label and any captured ID agree; removal
targets that full ID. Unknown or preexisting resources are never removed.
Unresolved ownership or cleanup fails qualification and stops subsequent cases.
This also applies after timeout or an interrupted launch.

The output directory is new and private, and records the exact image, probe and
nfpm identities, native versions, build output and per-case observations. A
separate per-case container record is written before launch and updated after
cleanup, including unsuccessful cleanup. Report schema v2 adds these ownership
and cleanup requirements; earlier v1 observations remain evidence of their
original source and do not acquire this stronger cleanup claim retroactively.

| Case | Required observation |
| --- | --- |
| `fresh-base` | Base registered; optional and compatibility packages absent; only the disjoint base runtime present. |
| `compatibility-upgrade` | Compatibility root upgraded; base owns the new disjoint runtime; old runtime absent; historical optional package and its native selection reason preserved after cleanup. |
| `compatibility-admin` | The same upgrade preserves an existing explicit administrator package selection. |
| `compatibility-held` | Debian preserves an existing hold and the original automatic/manual reason. |
| `compatibility-group` | DNF4/DNF5 preserve a native group reason. |
| `compatibility-pinned`, `compatibility-tagged` | APK preserves the exact existing world token. |
| `solver-refusal` | An unsatisfied dependency refuses before product replacement; old runtime bytes, inode, metadata, ownership and package identity remain; base registration and payload stay absent. |
| `shared-handoff` | Characterize transfer of the same path in a compatibility/base transaction without overwrite overrides. |
| `unprepared-shared-base` | Characterize direct base installation while the historical package still owns that path. |
| `script-refusal` | Characterize a failing incoming preinstall/preupgrade script without assuming rollback. |

The upgrade cases run APT or DNF autoremove. APK has no separate autoremove
command, so its case removes an unrelated fixture root and observes the solver
removing that root's otherwise unused dependency. Each case proves unrelated
automatic cleanup still works while the historical optional requirement survives.
The administrator sentinel is outside package ownership. Its bytes, permissions,
ownership, inode and effective value read by an inert consumer remain unchanged.
This sentinel is not a substitute for real SSH, firewall or optional-module tests.

The first native run can select only `--case compatibility-upgrade --format apk`.
Provide an existing absolute executable nfpm path, an existing exact 64-character
Linux AMD64 image ID, and a new absolute output directory. Omit `--case` to run
the full matrix for that format. RPM images require DNF4 or DNF5; legacy YUM is
not silently treated as qualified DNF. Raw dpkg and RPM entry points require
separate future scenarios and are not covered by frontend transactions.

The report distinguishes completed observations from successful synthetic
qualification. Characterization cases never set `synthetic_contract_passed`.
A subset cannot satisfy `synthetic_disjoint_contract_passed`. Every report keeps
`product_accepted` and `shared_payload_qualified` false. Missing markers, duplicate
observations, incomplete output, timeouts, invalid architectures or lost sentinels
cannot become a successful qualification result.

## APK removal pre-commit development boundary

The installed CLI exposes a preparation-only path for a signed, inactive APK
installation. Operators can inspect an interrupted first-entry v3 retirement
and, on a later boot, finish a verified commit checkpoint or its remaining
gate cleanup. The operator procedure covers both native package identities.
See [APK removal preparation](APK_REMOVAL_PREPARATION.md#inspect-an-interrupted-preparation).

The internal removal observer binds the original sealed package state, live APK
process, native lock descriptor, complete proposal, first-hook inventory and
kernel-authenticated helper to one plan. An exact inventory of mapped executable
and library files participates in that plan. These helpers send no hook
acknowledgment and do not open the installed CLI removal route.

The initial provenance profile binds exact Alpine 3.24 AMD64 runtime bytes:
APK/libapk 3.0.8-r0, musl 1.2.6-r3, OpenSSL 3.5.9-r0 and zlib 1.3.2-r1. The
runtime files were matched to the signed distribution archives, and the APK
source archive and patch to the pinned distribution recipe. The live gate uses
fixed SHA256 identities independent of version output or caller-captured hashes.
An otherwise coherent foreign inventory is refused before a hook request is
consumed. This narrow profile does not admit arbitrary distribution updates or
request a downgrade. New runtime bytes require their own provenance review and
applicable lifecycle evidence.

A separate startup census retains read-only file descriptors and directory and
symlink handles for a bounded musl layout. It requires a canonical `/sbin/apk`,
the AMD64 musl interpreter, the default library search directories and no musl
search-path override. Only a single same-directory library alias is accepted.
The ELF dependency graph must select every independently supplied input and
match the supported dependency names. Search-order absences, directory
membership, exact metadata and bytes are rechecked. Detected changes and failed
revalidation permanently invalidate the held census. A single coordinator owns
its lifetime; it is not a concurrently callable service.

The startup profile also retains the exact signed default OpenSSL configuration
through its protected `/etc/ssl` directory. It requires absence of both
`/etc/apk/config` and the `/lib/apk/config` fallback, because startup options can
disable package scripts or commit hooks before final argument parsing. A custom,
aliased or changed configuration is refused and preserved unchanged. This
profile does not replace administrator OpenSSL or FIPS policy. The held
configuration metadata and runtime profile form a separate digest in the same
authenticated plan; the coordinator revalidates them before native exec and on
both sides of the barrier. A refusal invalidates the same custody permanently.

The isolated native checks join this census to the actual first-hook barrier for
both generated package identities. They compare the graph with independently
extracted ELF inputs and the original child's actual mappings. The native
prompt is confirmed only inside the disposable guest to reach the blocked first
hook. That hook receives no acknowledgment; the native process and its helper
are killed and reaped before channel closure. Package state, unrelated state
and the original core remain unchanged.

The native lock wrapper retains the original open file description and a kernel
process handle together. It validates the same protected named inode and mount,
the descriptor-local exclusive lock and an independent conflicting open. Live
and terminated observations are distinct. After original-process exit, the
kernel handle supplies the lifecycle binding without reopening a numeric PID.
Closing custody only drops its references; it never explicitly unlocks the
native description. Explicit unlock, wrong lifecycle phase, lost handles or
changed identity permanently refuse instead of silently acquiring replacement
authority. This scoped lifetime proof does not establish descendant termination.

Directory notifications detect changes; they do not exclude privileged writers.
Retaining the native lock's open file description preserves its lifetime after
child exit, but does not prevent an explicit unlock by another holder. The
startup census and these bounded observations do not establish independent
native implementation admission, continuous exclusion, general descendant
containment, durable recovery or complete uninstall/remove/purge acceptance.
Those obligations remain prerequisites for production removal dispatch.

## Production work still required

Before publication, qualify fresh base installation, historical compatibility
upgrades, base-to-base upgrades and attempted conflicting installation on every
supported native platform. Test frontend and raw native entry points separately.
The selected design must preserve historical package reasons, holds, pins and
unrelated automatic cleanup without any ownership transfer. Cross-variant
transition remains unsupported and requires its own explicit design if requested.

Update artifact naming, signed manifest inventory, package ownership attestations,
dependency attestations, updater selection and legacy unsigned-era discovery
together. Record the installed version and preserved state when an older
updater refuses. Ordinary `syswarden update` refuses a base-package update
pending native qualification. The reviewed DEB and APK command groups each
check the installed package name and require separate approval for execution.

Preserve administrator policy and runtime behavior through install, upgrade,
failure, retry, reload, reboot and maintenance. Qualify standalone uninstall,
native remove and native purge separately, accounting for both product package
identities and retained private recovery material. No cleanup may remove an
entire shared resource merely to retire a product-owned entry.


### Native APK filesystem preservation

The post-transaction observation validates the complete original host inventory
before comparing native state. Duplicate, missing, reordered, noncanonical and
unexpected paths are refused. Native database contents alone cannot establish
preservation of their filesystem authority.

APK may atomically replace `world` and `installed` and update the bookkeeping
fields of their existing ancestor directories. Their filesystem, owner, group,
permissions and object types must remain unchanged. Ancestor directories retain
their original inode identities. Both database files remain regular single-link
files. Configuration entries and retained command aliases remain exact original
objects and bytes. A discrepancy leaves the transaction unresolved and withholds
completion, even if the package manager returned success. This comparison does
not establish active runtime health, SSH access or final release acceptance.
