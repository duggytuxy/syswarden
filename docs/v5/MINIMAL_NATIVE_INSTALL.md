# Minimal native installation and dependency preservation

The optional [Wazuh 5 agent](WAZUH_AGENT.md) adds no mandatory dependency.
A separate post-staging approval covers one verified local package on an
inactive host. Package hooks must never start this transaction.

Development contract for issue #422 and the v5.00.0 IVV campaign. This work
does not establish a migration-ready package or release acceptance.

## Installation boundary

A fresh Linux AMD64 native installation activates no list, firewall policy,
hardening, service or optional module. Its new `unconfigured-v1` TOML template
sets `selector_version = 2` and `list_choice = "3"` (No lists) together in
`[network.blocklists]`, with optional modules false. The existing `standard-v1`
profile retains its list-1 fallback. A historical Critical selection requires
an explicit replacement before activation or refresh.
Neither profile name grants activation permission. The new profile appears in
both `config.toml` and `modules/00-core.toml` as completeness metadata, not
administrator consent. Its readers require both markers and the complete fixed
base module inventory; conflicting profile overrides cannot bypass that check.

Fresh staging publishes complete files individually, with the master last.
This is not a whole-directory atomic transaction. An interrupted unpublished
profile can resume only while its surviving files match the exact generated
templates. A missing module in a published or customized policy requires
recovery from retained configuration. Fresh staging performs no activation on
success or failure; no rollback or deletion of administrator configuration is
implied.

Before creating defaults, fresh staging also refuses an existing historical flat
configuration or one of its recognized retained migration copies. Creating a new
modular profile must not silently shadow earlier administrator choices. Complete
validated modular configuration already has precedence and remains untouched,
including when an old recovery copy is present. Resolve ambiguous retained policy
through explicit migration or recovery instead of deleting it to force staging.

Configure the installed modules with `sudo syswarden config` or edit
`/etc/syswarden/config/modules/99-user.toml`, then run `sudo syswarden config
validate`. Validation and the configuration preview are read-only. Publishing
validated TOML does not approve host activation. Use `sudo syswarden config activate` to inspect the live activation plan, then
repeat it with its exact `--approve-plan` digest after review. An explicit
`sudo syswarden install` uses the same approval boundary. Activation can change
firewall rules, services and schedules; it is not a qualified v5 migration path.

For `unconfigured-v1`, activation with no selected remote source creates no
feed refresh schedule. Selecting a Data-Shield or custom list in TOML enables
that schedule unless LAN mode suppresses public feeds. Embedded GeoIP, retired
OSINT and non-authoritative ASN sources do not select this job; SaaS has its
separate core refresh. Disabling the remote list selection retires only the
exact owned feed job through its durable transaction, preserving HA and
unrelated schedules. A historical
root-crontab feed entry requires separately reviewed recovery and is not edited
implicitly. Existing historical and `standard-v1` profiles retain their prior
scheduling behavior. The activation preview displays this distinction.

Cron writers now hold the protected root-owned, mode-0600
`/usr/lib/syswarden/cron-writer.lock` asset. Native packages supply it. On
standalone installations where it is missing, `sudo syswarden install` displays
the file path, contents digest, permissions and whether its parent must be
created. Review these details and repeat the command with the displayed
`--approve-plan` digest to create the asset. Then run `sudo syswarden install`
again for the separate runtime activation review. A valid existing asset
requires only the runtime review. A busy or changed asset requires inspection.

An interrupted owned cron transaction still blocks ordinary install, reload and
activation preflights. Review it with `sudo syswarden config recover-cron`, then
repeat with `--approve-plan <displayed-sha256>` to authorize that exact retained
transaction. Recovery revalidates the private lease, live scheduling provider,
journal and unchanged administrator root crontab. It restores the recorded
original schedule, finishes committed cleanup or discards only the recorded
unpublished candidate. Stale or ambiguous state is refused. This grants no list
selection, policy activation or service restart authority.

Explicit `integrations.ha.enabled = false` in TOML can pass the activation
preflight with an exact owned HA schedule. The separately approved activation or
reload retires only that owned HA job, preserving selected feed and unrelated
jobs. Historical or ambiguous root-crontab entries remain separate recovery
boundaries. Private-lock retirement retains writer custody through exact unlink
and verifies empty scheduling and positive lock absence. Its targeted
regressions pass, including parent substitution and a schedule appearing during
the final callback. The corrected staged standalone uninstall, SSH reload and
separate reboot also passed with exact private-lock and owned-payload absence.
The broader native lifecycle matrix retains its separate qualification scope.

`config activate` attests existing base tools and their protected executable
paths without invoking a package manager. Missing or unsafe prerequisites stop
activation and require a separate administrator action. Optional modules retain
their own prerequisite checks. This boundary preserves native package records
and installation reasons; ordinary explicit `install` retains its base
installation operation. Neither path authorizes installing optional modules
without their independent TOML selection.

The v5 application gate binds the exact captured TOML, operation, predecessor
approval, live service/scheduling/interface observations and a private nftables
fingerprint before automatic configuration normalization or runtime recovery. Its reusable protected approval
also governs boot reload and independent core startup. An active service, profile marker, package hook or
`--no-restart` flag cannot grant that approval. Complete native upgrade integration and acceptance remain open. The command
plan does not establish a complete kernel-rule diff or authenticated access;
component approval tests alone are not migration qualification. The nftables
observer binds every table, rule, set, handle and other retained object through
two bounded read-only observations. Only packet/byte counters and tool metadata
are normalized. Changed dynamic membership, expiry or quota state also requires
a new review. Failure to inspect the rules never grants activation authority.
This fingerprint grants no ownership over existing rules and does not replace
legacy-backend, persistent configuration or mutation-transaction checks. SSH/CIS/OS
changes retain their separate configuration and migration approval boundaries.
Environment variables cannot select a list or optional module for the
unconfigured profile.

`syswarden config migrate` and its `syswarden migrate-config` alias publish
configuration files without recovering or activating the firewall. Before
a non-dry-run migration, unresolved native, module-edit or firewall state
requires its separate recovery. Successful conversion retains the original
source at its `.migrated` backup path. Publishing the converted files does
not approve host activation.

Both explicit activation and independent core startup reject unresolved native
update custody. A verified complete update may pass this check while candidate
activation still requires its separate approval. Restoring the exact original
source executable before any native dispatch is a different reviewed outcome;
it cannot close an attempted transaction. The CLI and core also inspect retained
APK execution and recovery records before activation. An unfinished approved
execution remains blocking even when its temporary gate files are absent. A
review plan that has never been approved grants no execution authority. Fresh
APK launcher publication has a separate pending-state check; an interrupted
publication or retained quarantine also prevents activation.

These startup checks are read-only. They do not create migration state, repair
records, replay a package transaction or approve recovery. Preserve all retained
migration and recovery records. Missing, changed or incomplete evidence must
not be deleted to bypass the startup refusal.

Removal also retires the empty UI directory that the core can create before
its first snapshot. This bounded directory removal runs before native erasure
or standalone payload retirement, with the removal barrier and stopped-runtime
checks retained. Unexpected files, nested directories, links or changed
identities require recovery; they are never recursively deleted.

Native removal does not install rsyslog merely to restart it. When this optional
consumer is absent, a read-only check must establish the absence of its
executable, service definitions, process instances, product integration records,
runtime socket and security-policy artifacts before related teardown is skipped.
A missing binary alone is insufficient. Installed rsyslog consumers retain the
existing configuration validation and restart barrier, including interrupted
removal retries. Ambiguous remaining state requires recovery and is preserved.

Alpine removal also checks the kernel interface inventory directly when the
exact product WireGuard service link is absent. It does not require installing
`wg` to prove that `wg-syswarden` is absent. Existing service links, enablement,
remaining interfaces and failed observations still refuse that absence path;
administrator VPN interfaces are preserved.

On systemd hosts, disabled WireGuard without generated ownership can also be
verified without installing optional tools. The preflight requires two complete
observations of the missing, inactive unit and the kernel interface inventory,
then rechecks absent ownership and the reserved firewall state. Failed commands,
partial unit evidence, an existing product interface or generated ownership do
not establish absence. Enabled or owned WireGuard retains its strict inspection.

Mandatory platform dependencies remain installed. On Alpine this includes the
requirements for nftables, OpenRC, feed scheduling and the native package and
service lifecycle. A smaller dependency list is not a security objective on its
own. Remove a requirement only after verifying its base runtime, update,
recovery and removal callers. Optional module prerequisites must be checked
before activation; missing prerequisites do not authorize adding repositories
or weakening native package verification.

Upgrades preserve administrator configuration, selected protection and existing
dependencies. A missing new TOML switch in a historical configuration is not
permission to disable its former behavior or remove a package.

An inactive installation must not be activated merely to make an update pass.
The explicit [inactive Alpine update](NATIVE_PACKAGE_IDENTITIES.md#explicit-active-and-inactive-alpine-updates)
separates authenticated preparation, exact execution approval and independent
terminal verification. It requires the original complete inactive state and
keeps either native package name unchanged. Existing applied-install approval
is not manufactured or treated as optional. APK before/after attestation
validates the original healthy registration, rejects a second product identity
and compares unrelated native records and dependency reasons without changing
them. A separate recovery approval can close an independently witnessed
successful native result after coordinator exit, without replaying APK.
Incomplete native execution remains unresolved. This bounded path does not open
generic `syswarden-base` updates or qualify the full DEB/RPM/SSH matrix.

## Native service activation choices

The standard native hooks distinguish fresh installation from upgrade using
their package-manager arguments. APK uses separate install and upgrade hooks;
it does not rely on inherited environment variables to identify the operation.
The CLI service-activation guard defers an unknown operation. That guard does
not make an unknown native hook invocation mutation-free: existing package
preparation, legacy retirement and configuration migration can run before the
CLI is reached. Their recovery and reinstall cases require separate native
lifecycle qualification; they are outside the positively identified fresh path.

Before the candidate install command loads configuration or recovers firewall
state, a fresh operation stages and validates configuration only, without
preparing services or entering firewall recovery. Fresh native hooks take this
path even when the service manager is offline. Fresh pre-install hooks perform
only read-only ownership and removal-barrier checks; they do not retire legacy
services, migrate old files, or prepare Cronie. Fresh post-install hooks exit
after configuration staging without consuming retained removal barriers. The separate protected offline
qualification workflow still defers candidate execution until package
reattestation; it does not use ordinary fresh staging. For upgrades it observes
`syswarden-core` and `syswarden-firewall` together. An upgrade can refresh only
an already active, persistently enabled pair. A stopped, disabled, masked, missing
or transitional service defers the automatic host-activation pipeline. Core
depends on firewall, so an active core alone is insufficient authorization.
An unavailable or malformed observation refuses the operation instead of
assuming an inactive or fresh host.

On Alpine, this pair observation reads bounded, pinned filesystem state and
procfs without invoking `rc-service`, `rc-update`, `rc-status`, init scripts or
dependency generators. It checks supported definition bytes, ordinary custom
runlevel membership, stable runtime markers and a live core process bound to the
fixed PID file, executable path and process start identity. Hidden or ignored
runlevels, conflicting saved stop parameters, shell configuration overrides,
plugins, missing process evidence and changing observations refuse automatic
activation. Administrator definitions remain unchanged and defer activation.
A missing service with retained process or runtime bookkeeping is not a fresh
installation. A started marker alone does not establish daemon liveness.

This is bounded service-state observation, not OpenRC framework authentication,
a manager lock, proof of firewall policy consumption or complete activation
approval. The real-procfs component tests use inert processes in disposable
Alpine containers; they do not qualify production package migration or service
restart/reboot behavior. Other lifecycle operations that invoke OpenRC require
their own review and native acceptance.

For an eligible upgrade, service-definition publication leaves enablement
artifacts unchanged, including custom OpenRC runlevels. The installer rechecks
the pair before host mutation and before its conditional core restart. The
updater does not perform a second unconditional restart after package hooks.
Offline qualification activation explicitly retains upgrade semantics.

Package staging or a successful native transaction does not prove that the new
runtime is active. A deferred installation requires administrator review of
the configuration and both services before an explicit online `syswarden
install`. That explicit command can activate services; it is not a read-only
inspection. Preserve masks and existing protection until that decision is made.

These observations do not lock out concurrent administrator manager operations
and cannot undo actions already performed by historical outgoing hooks. An old
updater process may also restart services after the new package returns; this
candidate's updated finalizer does not retrofit that already-running caller.
Such historical entry points still require separate migration qualification.
Native DEB/RPM/APK acceptance must still exercise fresh installation, active upgrades,
stopped/disabled/masked pairs, custom runlevels, offline staging, retries,
reload and reboot. Component guards do not establish full migration or lifecycle
acceptance.

## Package command launchers

Before unpacking, the candidate checks the protected directory ancestry and the
`syswarden` and `syswarden-tui` launchers in `/usr/local/bin`. A fresh DEB
install requires both names to be absent, even if an existing symlink has the
packaged target. During an upgrade, existing entries must be exact packaged
symlinks. A custom wrapper, redirected link, shared hard link or unsafe parent
causes the hook to refuse. After unpack, both exact payload links must exist.

The DEB payload omits shared directory entries, including `/opt`,
`/usr/local/bin` and the two systemd unit drop-in directories. Existing
directories keep their original identity and permissions during normal removal
and purge. If a required directory is absent, the fresh-install hook creates
it and records its identity. The removal hook retires an original directory it
created once it is empty. Added administrator files or another installed
package's claim keep the directory in place.

A pre-install script refusal is not a portable transaction barrier. In inert
native transactions with both package identities, DEB and RPM stopped before
replacing a colliding launcher. APK 2 and APK 3 continued unpacking after the
same refusal and replaced the existing entry. A nonzero APK result therefore
does not prove that payload or administrator files were preserved. Direct APK
installation and upgrade remain unqualified for this collision; the hook check
alone must not be used as a preservation guarantee.

The same failure occurs when an administrator replaces launchers after an inert
package has already been installed: both APK generations overwrite the entries
during a same-identity upgrade after the candidate pre-upgrade hook refuses.
Omitting those entries from the replacement payload also fails preservation,
because APK then removes the old package-owned paths. These observations cover
both package identities and custom regular files or symlinks. They do not qualify
historical product binaries or a recovery procedure. Changing unrelated global
APK protected-path policy is not an accepted workaround.

Keep an administrator customization intact while reviewing a collision. Move
or rename it only through an explicit administrator decision. Do not retry a
candidate APK transaction as a recovery mechanism for an overwritten entry.
These checks do not lock out concurrent privileged changes or establish
complete native upgrade and removal acceptance. A separately qualified APK
payload-preservation strategy remains required before migration clearance.

The candidate's online and offline updaters additionally inspect both installed
launchers before dependency preparation and again after the final authenticated
package-byte check. Both fixed links and their protected directory ancestry must
match. A missing/custom/shared link, unsafe parent, observed replacement or
cancellation refuses the native handoff. This does not lock concurrent writers,
retrofit an already-running older updater, or protect direct package-manager
commands. It does not authorize a new package identity or restore an APK
transaction that has already overwritten files.

Optional-module and offline qualification prerequisite checks also attest the
canonical executable's directory ancestry. Both the original lookup path and
resolved target must remain within the supported system executable directories;
an external lookup alias cannot borrow a trusted target's identity. Bounded
resolution checks each intermediate directory and symlink, including protected
alternatives and merged system directories. A trusted file in a replaceable
parent cannot satisfy that prerequisite check. These checks observe the current
path and do not provide an execution lease against concurrent privileged changes.

## Optional network allowance refresh

The optional SaaS monitor allowance preserves its last published IPv4/IPv6 pair
when a refresh would empty a previously populated family. This also covers a
failed optional provider while another provider still returns usable addresses.
The entire new pair is refused before staging; the previous files and pair
manifest remain unchanged. An initially single-family allowance remains
supported. This safeguard concerns additive monitor exemptions, not strict
GeoIP/ASN allow-mode completeness or verification of provider accuracy.

## WireGuard credential output

Installation and reactivation never render a client configuration or its QR
code. Output identifies only the protected client file. This also applies when
an existing TOML configuration has explicitly enabled WireGuard and a native
package hook invokes the installer. Reusing attested state preserves its keys.
Reading or transferring the client file is a separate administrator operation;
its private key and preshared key must not be copied into package logs, support
reports or shared terminal recordings.

Removing automatic output does not invalidate older copies or rotate existing
keys. Previously disclosed credentials require a separate planned replacement
of the affected client key and preshared key. Do not erase diagnostic logs as a
substitute for revoking exposed credentials.

## WireGuard forwarding scope

Newly generated WireGuard policy uses a separately attested v2 rule shape.
Masquerading requires the tunnel ingress interface, configured IPv4 subnet and
selected egress interface together. Forwarding permits that outbound path and
established or related replies from the selected egress toward the tunnel.
Remaining forwarded traffic involving the tunnel is dropped, including new
connections from another local network. This does not add IPv6 tunnel routing.

The owned table leaves unrelated forwarding to administrator policy. It does
not change a shared chain's default policy or bypass another table's drops.
Explicit legacy migration uses equally scoped, token-bound permits when it
must preserve an existing shared forwarding chain. Runtime verification binds
rule content and order before cleanup; a matching name or comment alone does
not authorize deletion.

Historical v1 ownership remains readable for exact recovery and removal.
Existing v1 configurations are not silently rewritten, and an already sealed
v1 migration target remains recoverable. Their forwarding policy is not
upgraded merely by installing this candidate. Guarded v1-to-v2 policy migration,
encrypted client traffic, administrator routing preservation, reload and reboot
remain explicit native acceptance gates.

## Owned WireGuard policy assessment

`syswarden recover-wireguard --assess-owned-policy` inspects an already owned
policy without publishing a configuration, changing rules or starting/stopping
a service. It requires the complete manifest and exact companion files. The
result includes source identities, a scoped successor digest, preserved OpenRC
link ownership and an attested historical migration receipt when present. Keys
and configuration contents are never printed. A modified or partial ownership
set, pending transaction, changed predecessor or conflicting runtime is refused.

The candidate successor changes only the exact generated `PostUp` line. Client
configuration, private keys, PSK, peer settings, token, service choices and
forwarding persistence remain unchanged. Two matching observations detect drift;
they are not a lock, a write lease or proof that a service cannot start later.
On Alpine, a bounded read-only observer can establish an inactive, disabled
service from two matching protected filesystem observations. It binds the APK
provider checksum, exact service link, runlevel membership, runtime markers and
configuration inputs without executing an init script. Active, queued, altered
or ambiguous state and effective shell overrides remain unobserved and are
reported as blockers. An inactive observation is not a durable start fence and
does not authorize migration.

This mode cannot be combined with `--apply`, `--plan-sha256` or historical
recovery modes. It prints no apply command and grants no migration authority.
Existing v1 policy requires the separate inactive migration workflow below.
Do not disable an access tunnel merely to clear a diagnostic blocker. Independent
administration access and the applicable native acceptance remain required.
The assessment does not establish migration-ready packages or final IVV acceptance.
The `scoped-v2` state identifies the validated file policy only. It does not
establish complete runtime health, peer reachability or encrypted traffic flow.

## Reviewed inactive OpenRC policy migration

The candidate exposes a separate command for an exactly owned v1 policy on an
initially inactive, disabled Alpine OpenRC service:

```sh
sudo syswarden recover-wireguard --migrate-owned-policy
sudo syswarden recover-wireguard --migrate-owned-policy --apply --plan-sha256 REVIEWED_SHA256
```

Replace `REVIEWED_SHA256` with the digest from the current read-only review.
Inspection never stops a service or authorizes a later start. This mode cannot
be combined with historical recovery or the assessment-only mode. The systemd
coordinator below uses separately reviewed phases for native manager changes.

Apply reacquires both the WireGuard mutation guard and the real OpenRC service
mutex, then rechecks the exact reviewed state. The provider, installed OpenRC
engine and sourced helpers, global settings, runlevel membership, runtime
markers and owned link must remain unchanged. A busy mutex or unsupported
configuration is refused. The current engine contract accepts the exact AMD64
OpenRC package versions `0.62.6-r0` and `0.63.2-r0`; another engine version or
architecture requires separate qualification. An existing empty native mutex can be reused only
under an exact fresh review and successful nonblocking exclusive acquisition.

A durable, manifest-bound `start_pre` fence precedes the file transaction and
exact retirement of old product runtime rules. The fence survives coordinator
exit and rejects native start attempts. Apply replaces only the generated hook
and manifest, preserves original files and credentials, and retires the fence
only after the exact scoped successor is committed. Independent administrator
rules and unrelated interfaces are preserved. Neither file completion nor old
runtime retirement claims VPN activation, encrypted traffic or peer access.

After interruption, retain every journal, stage, original archive and fence.
Run the read-only command again and approve its new digest. A previous digest
cannot authorize changed recovery state. Recovery checks and synchronizes the
exact retained files and their containing directories before further host
effects, so visible names alone do not establish durability after an interrupted
fsync. An already completed state can be explicitly revalidated and synchronized
without replaying runtime changes. No generic reset or manual file deletion is
part of this recovery protocol.

Native development checks include the public inactive apply and an actual
SIGKILL at fence publication, followed by refused OpenRC start attempts and
freshly approved recovery. An Alpine 3.22 AMD64 scenario passes three separate
kernel boots, a retained-fence fsync error, inactive completion, and separately
authorized laboratory activation with authenticated encrypted traffic. It checks
scoped NAT, refused other egress and unselected peers, unchanged administrator
rules and original client bytes. A separate shared-forwarding Alpine 3.22 case
also passes three boots, same-boot recovery after interruption, exact retirement
of the two owned shared rules and preservation of the complete unrelated
ruleset, followed by separately authorized authenticated traffic. The shared
scenario also passes three separate Alpine 3.24 kernel boots under its native
OpenRC engine. Other lifecycle combinations retain their separate gates. This candidate is not
final IVV acceptance.

## Reviewed inactive systemd policy migration

On systemd hosts, the same command produces a separate typed systemd plan.
The candidate coordinator passes two full-kernel Debian scenarios, each with
three distinct boots. One retires exact shared and private runtime rules in the
same boot as an actual coordinator interruption; the other reboots while the
persistent mask remains and proves native start refusal before approved recovery.
Both preserve administrator rules and original credentials, finish inactive, and
verify authenticated traffic and scoped NAT after a separate explicit laboratory
activation. A separate AlmaLinux scenario passes migration, coordinator
interruption, synchronization refusal, recovery and authenticated traffic across
three boots under the unchanged vendor kernel and enforcing SELinux policy.
Independent administrator traffic and original credentials remain intact. Native
package lifecycle and final product acceptance remain separate requirements. The coordinator requires an inactive, disabled exact vendor WireGuard
instance, protected manager lookup paths, no instance or inherited override,
no alias, no queued job and no process controlled by that unit. A disabled unit
can still be activated by another unit, so admission also requires no reverse
activation dependency and a bounded protected inventory of native unit and
drop-in content. Direct, aliased, implicit trigger and unresolved instance
activation routes are refused. This inventory remains bound before mask
retirement and completion. Administrator entries that make this ownership
ambiguous are retained and refused. Native generated-unit references and
protected linked unit definitions remain part of that bounded inventory; changed
definitions or unresolved targets invalidate the review.

The first approved phase publishes a durable empty instance unit, which is a
native mask. File publication alone does not establish manager acknowledgement.
If needed, a new review explicitly identifies `reload-service-mask`; its apply
performs only the approved manager reload and returns another review. A reload
can rerun the host's generators, so its earlier manager observation is never
reused to authorize subsequent firewall or configuration changes. Only a fresh
`fenced` plan with an independently observed exact native mask permits retirement
of the old owned runtime and publication of the scoped policy pair.

After the new pair is committed, the exact mask is moved into its private
retained archive. A required `reload-retired-mask` phase is reviewed separately.
The subsequent `finalize` plan requires inactive runtime, unchanged shared
rules, exact original custody and completed manager acknowledgement. Completion
keeps activation pending. The coordinator never starts the VPN, stops another
service or treats a manager reload as traffic or access validation.

After each successful phase, inspect its returned state and review its new
digest before another apply. Earlier digests cannot authorize later phases.
Retain pending mask, intent, stage, original and receipt files after any failure;
use a fresh read-only review for continuation. Never remove an administrator mask
or delete a pending transaction manually to make migration proceed.

## Internal owned policy file transaction

The candidate contains an internal recoverable replacement for an exactly owned
v1 server and its manifest. It preserves the original files in private archives
and records an immutable successor relationship to any existing sealed migration
receipt. Only the generated server hook and its manifest identity change. Client
credentials, peer settings, OpenRC link ownership and forwarding persistence are
preserved. Interrupted publication continues only from recognized original and
target identities; ambiguous state is retained and refused.

File commitment leaves pending recovery evidence in place. Installation, reload,
updating and removal refuse before configuration repair or runtime preparation
while that evidence remains. Forwarding and filesystem-binding recovery also
refuse before changing their own files. Explicit finalization is separate from
file publication. The reviewed coordinators above supply native service-start exclusion, checks
and synchronization around this file engine within their qualified scopes.
An inspected file receipt alone does not prove synchronization durability,
encrypted traffic, restored access or complete migration readiness. Installation
does not invoke this migration implicitly. Do not manually delete pending
evidence to bypass these guards.
Retained successor archives block fresh publication over the same generation.
After verified owned-artifact retirement has removed the active VPN files and
runtime, inspect the separate archival plan with
`sudo syswarden recover-wireguard --retire-owned-lineage`. It requires an
inactive, disabled product VPN, no pending migration, exact completed ownership
history and unchanged unrelated firewall state. Do not delete files manually to
satisfy these prerequisites.

Review the returned digest and apply that exact plan with
`sudo syswarden recover-wireguard --retire-owned-lineage --apply --plan-sha256 SHA256`.
This mode cannot be combined with another recovery mode. It moves the complete
verified lineage into a protected private archive, preserving original bytes,
inodes, filesystem identity and predecessor relationships. It does not start or
stop a service, authorize traffic or erase historical recovery evidence. Up to
sixteen retained generations are supported; reaching the bound refuses another
archival operation instead of deleting an older generation.

Interrupted archival blocks ordinary publication until a new inspection and
explicit approval complete that same operation. A failed synchronization does
not establish completion. Keep the intent and all reported private archives;
repeat the read-only command to obtain the current plan. A completed archive
permits a separately validated fresh inactive ownership generation without
changing earlier archives. Native package uninstall, remove, purge and reinstall
qualification remain separate from this bounded archival operation.

New owned-removal journals capture available verified filesystem UUID evidence
for each file and owned OpenRC link without rewriting the original ownership manifest. An older
journal without UUID fields can use stronger evidence only when a finalized,
immutable successor binds that exact original record. A present UUID is never
replaced or ignored. Recovery checks all surviving original and quarantine paths
before deleting any owned entry; altered or contradictory evidence stops the
continuation. These filesystem checks do not by themselves qualify native
remove, purge, reinstall or recovery after reboot.

## Dynamic observations and ban lifetime

Kernel packet-log observations retain their detection and threshold telemetry
without authority to ban a source address. A packet source alone does not prove
who sent it. This boundary keeps the configured kernel packet filtering and
existing policy entries; it does not remove existing bans. Post-threshold L3
events explicitly record an unverified packet source and no source ban.

Logging a successful dynamic ban does not append it to the permanent operator
blocklist. The runtime lifecycle and HA ownership paths retain responsibility
for its expiry. Explicit permanent policy writers remain separate. Historical
static entries are preserved until their ownership and recovery are established;
this change does not infer that any existing entry is disposable.

Original log-producer authentication, independent collector qualification and
historical policy migration remain required before full acceptance of enabled
detection paths. A root-owned file or authenticated relay is insufficient to
establish the original producer of every contained message.

## Consolidated implementation status

Source integration and native package acceptance are distinct. The current
consolidated implementation has the following boundaries:

| Area | Implemented source behavior | Remaining acceptance |
| --- | --- | --- |
| Fresh configuration | `unconfigured-v1` templates select no list and disable optional modules. Fresh hooks stage validated TOML without host activation; existing `standard-v1` and historical choices remain unchanged. Environment variables cannot grant fresh-profile list or module consent. | Qualify fresh native hooks on every supported platform, including offline staging and retries. |
| Installation and reload | Existing SSH, CIS and OS policy is preserved. Optional module prerequisites are checked without installing missing optional packages implicitly. | Complete the native lifecycle matrix and independent administrator-policy preservation checks. |
| Native dependencies | `syswarden` retains historical dependencies; `syswarden-base` declares base prerequisites. Managed updaters prepare historical dependency retention, and v5 signed manifests require the transition contract. Mandatory Alpine prerequisites remain required. | Complete the native lifecycle and retention matrix. Direct native and unsigned-era updater transitions do not acquire the explicit coordinator's preservation guarantees. |
| Dedicated SSH migration | Public `ssh-policy activate` and `restore-accepted` compose protected publication, qualified systemd policy consumption, independently signed fresh access and durable acceptance. Accepted restoration supports verified private backup relocation for removal. | All nine managed lifecycle scenarios pass across twenty-four distinct boots on the deployment bounded by the [qualified SSH guide](SSH_QUALIFIED_ACTIVATION.md). This includes occupied and expired exchange recovery, accepted-policy updates for both identities, standalone uninstall, native remove and direct or later purge, with independent administrator access and unrelated protection preserved. Other deployments and the final integrated product campaign remain separate qualification requirements. |

Minimal dependency metadata and inactive defaults do not establish a
migration-ready DEB, RPM or APK. The compatibility identity retains its historical
requirements even when an optional module is disabled. Keep issue #422 and
consolidated PR452 open until both the package dependency boundary and the runtime
migration/lifecycle gates pass. A green generic build or isolated SSH oracle does
not replace those gates.

The selected package design separates a fresh `syswarden-base` identity from the
retained full `syswarden` compatibility package. Each owns the complete runtime
payload, conflicts with the other and supports same-identity upgrades only.
The local builder's opt-in `--minimal-package` generates the base identity.
The public v5 unsigned workflow generates both complete identities, six artifacts
in compatibility DEB/RPM/APK then base DEB/RPM/APK order; v4 retains its historical
three-artifact inventory. The [native identity design and
laboratory](NATIVE_PACKAGE_IDENTITIES.md) distinguish generation and signed
manifest support from qualified publication and complete native lifecycle
acceptance. V5 public release preparation and publication remain gated.

## Controlled first installation on Alpine AMD64

The v5 managed-hook package stores the recovery script at
`/usr/lib/syswarden/apk-recovery-hook`. Its archive contains no member below
`/etc`. The shared APK commit-hook directory and administrator hooks have
independent ownership.

The optional offline coordinator runs from a protected copy of the CLI
whose bytes match the selected signed APK. The host needs the selected
package's dependencies and its trusted APK signing key. Supply an absolute,
root-owned mode-0700 bundle directory containing the canonical signed release
manifest, its signature and the selected APK, each as a mode-0600 file.
The coordinator checks the mount before dispatching the package to APK.
The private launcher journal below `/var/backups` and the protected
`/etc/apk/commit_hooks.d` must share one mount for atomic hook publication.
If the hooks directory is absent and unclaimed, the coordinator checks the
mount of its protected ancestor `/etc/apk`. An existing shared directory
remains under its original ownership. Separate volumes and different bind
mounts of the same filesystem are outside this profile.

On a clean host with this layout, run the coordinator as follows.

```sh
/path/to/syswarden-cli install native-apk \
  --qualification-bundle /root/first-apk \
  --package-name syswarden-base --candidate-version v5.00.0
```

The coordinator verifies the release signature, APK trust, private hook
source and CLI member. It submits the sealed archive to the native manager
through an inherited descriptor. The fresh package script records its live
manager, bootstrap process and archive identity. After APK exits successfully,
the coordinator compares the installed payload and native registration,
retains the signed inputs in the private fresh journal and authorizes
publication of the recovery hook. This command performs a first installation
and does not grant policy or service activation.

If publication was interrupted after the successful native exit was recorded,
repeat the same command with `--resume` and the original bundle. Recovery
checks the retained archive and the original transaction. If the native exit
was never recorded, the installation remains incomplete. Keep the private
journal and original bundle available for recovery.

For an originally absent hooks directory, the completed native transaction
authorizes creation of a single directory. Its record binds the original
ancestor and the newly created directory. Removal withdraws the original
directory only while it remains empty and unadopted. If an administrator or
another package adopts it, the directory is retained.

If creation stops after the private directory appears but before its identity
is recorded, preserve the stage, the original journal and all subsequent
administrator changes. Inspect them read-only. A matching name or contents
cannot establish ownership. If the original directory cannot be identified,
restore a separate copy of a verified pretransaction checkpoint. On that copy,
reconcile independent administrator changes and verify their behavior before
starting a new installation. Keep the interrupted state intact for review.

An older installation can precede a new enrollment once its original fresh
removal is complete, APK no longer registers it and the public hook is absent.
A live older package or an unresolved removal requires its own recovery.

An ordinary `apk add` runs under APK's own trust and lifecycle rules.
It supplies no coordinator witness for the managed hook. Presenting a bundle
after that installation cannot enroll the historical transaction.

## Verify a Debian archive before first installation

An independently trusted SYSwarden CLI can verify a prospective v5 Linux AMD64
DEB on a host without SYSwarden installed. Run the verifier as root with the
protected release bundle, its expected signed version and native package name.
Supply a readable descriptor inherited from the calling process. The caller
must hold the same immutable archive for any subsequent package-manager call.

On a fresh host, obtain the verification keys or an authenticated CLI through
an existing trusted channel. In the lab, check the separately delivered CLI
against the signed test build record and keep test keys there. Public v5
delivery still requires the release supply chain and operator procedure tracked
in #235, followed by protected IVV acceptance and publication of the exact
signed release in #236.

For an accepted release, use the distribution's installed tools. Authenticate
the update manifest with the independently provisioned release key. Set
`package` to the chosen native name and `version` to its signed tag. Take
`deb_sha256` from the manifest entry for that name, version and Linux AMD64 DEB.
Use the absolute path of the dedicated trusted DEB keyring for `deb_keyring`.
As root, set `release_dir` to the protected release files and `recovery_root`
to protected storage outside all volumes that would be rolled back. Run these
commands in Bash.

```bash
set -euo pipefail
umask 077
recovery=$(mktemp -d -- "$recovery_root/syswarden.XXXXXXXX")
bundle="$recovery/bundle"
mkdir -- "$bundle"
name="${package}_${version#v}_amd64.deb"
manifest=syswarden-update-manifest-v1.json
install -m 0600 -- "$release_dir/$name" "$release_dir/$manifest" \
  "$release_dir/$manifest.sig" "$bundle/"
install -m 0600 -- "$release_dir/$name.asc" "$recovery/"
gpgv --keyring "$deb_keyring" -- "$recovery/$name.asc" "$bundle/$name"
printf '%s  %s\n' "$deb_sha256" "$name" | (cd -- "$bundle" && sha256sum --check --strict -)
dpkg-deb --fsys-tarfile "$bundle/$name" |
  tar -xOf - -- ./opt/syswarden/bin/syswarden-cli > "$recovery/syswarden-cli.part"
mv -- "$recovery/syswarden-cli.part" "$recovery/syswarden-cli"
```

This reads the CLI member without installing the DEB or running its scripts.
Retain the whole recovery directory. The bundle contains exactly the selected
DEB, the update manifest and its signature. The detached DEB signature and the
non-executable CLI copy sit alongside the bundle. When ready to run the CLI,
copy it with `install -m 0500` into a fresh root-only directory on an executable
filesystem, set `cli` to the copy's absolute path and verify it with
`cmp -- "$recovery/syswarden-cli" "$cli"`. Both enrollment and recovery also
compare the running executable to the member in the selected archive.

A controller can pass its sealed archive as descriptor 3 to this command.

```sh
"$cli" verify-deb --bundle "$bundle" --version "$version" \
  --package "$package" --archive-fd 3
```

Use a Linux memfd sealed against writes, growth, shrinkage and seal changes.
The verifier reads the whole descriptor without changing its shared offset.
It authenticates the signed manifest with its embedded release keys, checks
the bundle DEB's native identity and supported control profile, and compares
the descriptor size and SHA-256 to the signed artifact. Success prints JSON
with the package, version, architecture, size, SHA-256 and key ID.

A successful exit verifies the archive at that point. With `--opened-fd`,
the verifier also checks that a separate read-only descriptor supplied by the
caller names the same kernel file object. The caller retains both descriptors.
An interrupted check must be repeated. Neither check creates installation
authority.

### Which Debian transaction can record an installation origin?

| First installation entry point | What the current candidate establishes |
| --- | --- |
| `apt install syswarden-base` or `apt install syswarden` | APT selects the package and its dependencies. Its pre-install protocol supplies the names of the archives selected for unpack. This route does not create the product's installation-origin receipt. |
| `dpkg -i /path/to/package.deb` | dpkg opens the named archive. Running the verifier first does not bind a later open of that name to its previously checked file object. This route does not create the receipt. |
| `syswarden install native-deb` with a signed bundle | The independent installer holds the sealed archive, starts dpkg, verifies both native package callbacks and the installed objects, and records a receipt after that dpkg exits successfully. |

For the coordinated route, a controller that already holds the verified,
fully sealed archive open as descriptor 3 can pass that descriptor to the
independently trusted candidate CLI. The same native package identity and
signed version must be used. This is a direct dpkg installation and requires
suitable dependencies on the host.

Before starting, establish how you will recover if power fails during unpack.
Where that recovery depends on a snapshot or backup, verify that an isolated
copy can be restored. The checkpoint must cover the dpkg database, package
files, administrator configuration and any separate volume holding the
installation journal at a consistent point in time. Keep the signed bundle and
trusted bootstrap available independently of those volumes.

```sh
"$cli" install native-deb --bundle "$bundle" \
  --version "$version" --package "$package" --archive-fd 3
```

### Resume after a cold interruption of the coordinated installer

The v3 installation journal records the original dpkg process's successful
exit before the coordinator performs its final installed-file checks. If the
machine stops in this interval, retain the interrupted volume and its journal.
Before starting dpkg, the coordinator publishes its intent using an anonymous
file, an exclusive link and a directory sync on the journal filesystem. A
failure here stops the installation before package dispatch. If another
package manager acquires the dpkg lock after this install succeeds, the
coordinator keeps the original successful exit for review. Leave the other
transaction's locks intact.
On the next boot, reopen the independent recovery copy. Recheck the manifest,
DEB signature and archive digest, then repeat the member extraction in a fresh
protected directory and compare it to the CLI you will run. Set `bundle`,
`version` and `package` to the original selection, supply a freshly sealed
descriptor of that archive and inspect the review from the trusted CLI.

```sh
"$cli" install native-deb --resume --bundle "$bundle" \
  --version "$version" --package "$package" --archive-fd 3
```

Review the package, signed release, archive, manifest, native-exit digest and
both boot IDs. Repeat the command with `--approve APPROVAL_SHA256` using the
returned digest. The coordinator checks the original dpkg database and lock
generation, native callbacks, installed package registration, installed objects
and both copies of the signed bundle. The closure retains the original manager
identity and records the recovery boot and approval. Completing this step
does not run a second dpkg installation.

An earlier interruption with no durable original successful exit, a changed
installed generation, or an older incomplete v2 journal cannot use this
recovery. Preserve the interrupted disk and evidence. Where a verified
pre-installation checkpoint exists, restore a separate copy, reconcile
independent changes and start a new authorized installation on that copy.
This creates a separate installation history.

| Observed state after restart | Operator action |
| --- | --- |
| The original native exit is durable and the closure is missing | Run the read-only resume review. Approve its digest only if the original package, archive and installed state are confirmed. |
| dpkg reports a half-installed package and the original successful exit is missing | Keep the interrupted system and journal. Recover from a verified pre-installation checkpoint on a separate copy and reconcile later changes before returning it to service. |
| The original exit is missing and there is no verified checkpoint | Preserve the disk and journal for case-specific recovery. The coordinated installer cannot retrospectively issue the original receipt. |

APT's `APT_HOOK_INFO_FD` carries the pre-install protocol messages. An unpack
record contains a filename, and configure and remove records identify actions.
dpkg's generic invocation hooks receive the action in `DPKG_HOOK_ACTION`. APT
can invoke dpkg several times in one request. These interfaces do not supply
the original archive reader to the hook or connect a final installed status
to that reader. After an interruption, preserve pending evidence. A repeat
verification, matching package version or successful package audit cannot
complete an installation-origin receipt for the earlier transaction.
See [APT's dpkg hook protocol](https://manpages.debian.org/trixie/apt/apt.conf.5.en.html)
and [dpkg's invocation hooks](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html).

APT authenticates a signed Release or InRelease file, which binds the package
index and its archive checksums. On Debian 13, dpkg can also invoke
`debsig-verify` for a DEB with an embedded OpenPGP origin signature and an
applicable policy. The distributed dpkg configuration disables this check.
The product currently uses a detached DEB signature. In dpkg 1.22.22 the
optional verifier and the later control and data extractors each receive
the filename. Neither signature mechanism produces a receipt linking those
opens and a completed installation after interruption.
See [APT repository authentication](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html),
[embedded signature policy](https://manpages.debian.org/trixie/debsig-verify/debsig-verify.1.en.html),
[the Debian default](https://sources.debian.org/src/dpkg/1.22.22/debian/dpkg.cfg/)
and [the unpack implementation](https://sources.debian.org/src/dpkg/1.22.22/src/main/unpack.c/).

## Debian removal and retained package scripts

For an enrolled installation, APT and dpkg check for an authenticated pending
legacy Bash completion intent before publishing the native removal journal.
Use the original install plan digest with `syswarden config activate
--approve-plan DIGEST` to settle that effect before repeating the removal.
After publication, the active removal journal also reserves the interval
until `prerm` checks again. A new completion intent must wait.

If an older attempt already left `/var/backups/syswarden-deb-removal-v1`,
preserve it and the original dpkg state. The original approval can settle an
authenticated pending completion while the removal barrier is absent. For
an unsealed v1 removal journal this does not establish how far `prerm`
reached or the original identity of its routing ticket. The normal terminal
recovery requires its original seal. Leave the journal in place. Recover
on a separate copy of a verified checkpoint preceding that removal, reconcile
later administrator changes, settle any pending approval and retry there.
If no verified checkpoint is available, preserve the system for individual
review.

The historical four-script development DEBs ship a `postrm` maintainer script for each
package identity. Following `apt remove`, dpkg can report
`deinstall ok config-files` even when the package declares no conffiles.
It retains the script for a later purge. For example, the base package
leaves `/var/lib/dpkg/info/syswarden-base.postrm` and an empty
`/var/lib/dpkg/info/syswarden-base.list`. These entries are separate from
administrator-owned configuration retained by explicit decision.

Check the selected identity with `dpkg-query -W -f='${Status}\n' syswarden-base`
or the same query for `syswarden`. A retained vendor script leaves the
complete-removal criterion open even when the runtime and firewall rules
have been retired. Preserve dpkg's records for the native purge. The
[Debian package removal sequence](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html#details-of-removal-and-or-configuration-purging)
describes when dpkg removes the script and file list.

## Incomplete configuration recovery

### Missing Debian removal origin after an upgrade or reinstall

If `prepare-package-removal` reports a missing installation receipt, keep the
dpkg database, the signed package bundle and any SYSwarden update or repair
journals together. Check the installed identity and the state of dpkg with
these read-only commands. For the base variant, use `syswarden-base` as the
package name.

```sh
dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${Status}\n' syswarden
dpkg --audit
```

An exact reinstall replaces the installed files, including the CLI and dpkg
scripts. On the candidate's three-script Debian profile, a coordinated
`syswarden repair native` can record the new generations. Keep the original
closed update, the repair journal in `/var/backups/syswarden-native-repairs-v1`
and its index in `/var/backups/syswarden-deb-repair-origins-v2` together.
The index selects the journal. Removal preparation checks the closed transaction,
the signed archive and the current installed objects before using its receipt.

The current CLI can read older repair records. Those records retain their
original meaning and contain no receipt for the replaced files. If the receipt
is missing, restore a verified backup from this installation on an isolated
copy. Check its package, journals and administrator configuration together.
Keep the current system and subsequent administrator changes intact. If no such
backup exists, preserve the current state for case-specific recovery.

### Interrupted enrolled Debian removal after erasure

For a three-script DEB installed with an authenticated origin, dpkg can finish
erasing the package before SYSwarden finalizes its removal. Preserve the current
dpkg database and recovery directory. A further package transaction can replace
the predecessor required for recovery. Use an independently trusted copy of the
exact CLI from the original signed package, held outside the installation.

Once the original dpkg process has exited, run the read-only review as root.

```sh
sudo "$TRUSTED_CLI" recover-removal deb finish
```

Check the package, version, archive SHA-256, current dpkg status SHA-256, barrier
location and proposed action. For the intended transaction, pass the review
digest printed during the current boot to the same CLI.

```sh
sudo "$TRUSTED_CLI" recover-removal deb finish --approve "$REVIEW_SHA256"
dpkg --audit
```

After completion, a new review should report no pending Debian removal. Check
the absence of the package and active product files, and confirm that existing
administrator access and filtering still work after service reload and reboot.
If a later dpkg transaction has replaced the previous package database,
the review refuses to issue an approval. Preserve the affected system,
the SYSwarden journals, the independent package archive and any subsequent
administrator edits. If a verified checkpoint from after erasure and before
the later transaction exists, restore it on an isolated copy. Complete the
original removal on that copy using the review above. Then reinstall the
independent package and reapply the recorded administrator edits. Compare
file contents and permissions, package versions and installation reasons,
and verify SSH and independent filtering after reboot before returning the
copy to service.

Without that checkpoint or an authenticated predecessor, keep the current
state for case-specific recovery. An interrupted installation or reinstall
follows its own recovery procedure.

### Interrupted first configuration on Debian

On a fresh Debian AMD64 installation, inspect the selected package and the
package database before resuming configuration. The following procedure was
verified for `syswarden-base` after its first configuration script was
interrupted.

```sh
dpkg-query -W -f='${Status}\n' syswarden-base
dpkg --audit
```

If the package reports `install ok half-configured`, the audit identifies only
that package and this was its first configuration, resume just that package.

```sh
sudo dpkg --configure syswarden-base
dpkg-query -W -f='${Status}\n' syswarden-base
dpkg --audit
```

Confirm `install ok installed`, an empty audit, and continued operation of the
administrator's existing protection after service reload and reboot. A repair
or reinstall with a retained SYSwarden transaction journal follows the
[interrupted reinstall procedure](NATIVE_PAYLOAD_UPDATE.md#interrupted-reinstall).

### Missing or incomplete policy

Activation and repair must not replace lost policy with fresh inactive defaults.
Activation requires the existing master file and every required module before
retired-secret cleanup or configuration loading. An absent or empty directory,
unpublished template fragments, and a missing module are all refused. This
includes a missing `99-user.toml`: previous operator choices cannot be inferred
from the remaining files. Refusal preserves the last validated policy and reports
a degraded load instead of replacing existing protection.

Only fresh native package staging may complete an unfinished initialization whose
surviving modules match the exact current templates. This staging authority does
not authorize activation. A custom user module or any additional TOML module makes
an incomplete directory ambiguous. Unsafe links are refused before defaults are
created. A complete administrator configuration is preserved byte for byte,
including its permissions.

Restore the complete last-known configuration from the installation's retained
backup and validate it before retrying activation or reload. Do not delete
remaining configuration to make the installation appear fresh, and do not copy
new default files over a historical policy. For a genuinely new installation,
let the inactive configuration initialize completely before making explicit TOML
selections. These refusals do not undo already active protection or establish that
an administrator's previous state has been recovered.

## Manual dependency resolution

The manual installer requests only the fixed base prerequisite set for the
selected package manager. Native package installation never invokes this manual
transaction. The separate read-only optional prerequisite checks remain in force
for both fresh selections and preserved historical modules. Missing optional
prerequisites are reported rather than installed implicitly.

The WAF log bridge publishes to the selected SYSwarden WAAP engine. Therefore
`waap.log_bridge_enabled=true` requires an explicit `waap.enabled=true` selection.
The configuration readers reject an inconsistent producer/consumer choice before
publishing it or changing runtime state. They preserve the previous valid snapshot
and administrator TOML bytes. Selecting the pair grants no other module activation.

APT refresh failure stops the dependency stage. APT installation disables
recommended packages and refuses removals. DNF/YUM installation disables weak
dependencies, automatic dependency cleanup and obsolete-package substitution.
Alpine keeps OpenRC, Cronie, its OpenRC service definitions, process inspection
and account lifecycle prerequisites in the base plan. No branch adds optional
repositories, runs an autoremove command or disables package verification.

Manager lookup rejects unexpected paths and permission errors rather than
falling through to another manager. The executable and parent directories must
be protected. Dependency failures remain failures; an unsupported manager is not
a successful installation. Existing packages are never explicitly removed by
this resolver. Native package transactions still require separate platform and
upgrade qualification; command selection alone is not a rollback guarantee.
The manual command uses the system database, root working directory and a fixed
minimal environment. Explicit HTTP/HTTPS proxy settings are retained, while
ambient package-root/configuration and loader/interpreter overrides are excluded.
Cancellation is handled through the bounded native process-group runner.

Package metadata and offline prerequisite attestation select the exact native
identity: historical requirements for `syswarden`, base requirements for
`syswarden-base`. RPM also attests its systemd runtime separately. These checks
install or activate no optional module and do not establish accepted minimal
package publication or direct native migration.

## DEB and RPM update guards

The managed APT updater now disables recommendations and refuses transactions
that require removal, while retaining its bounded dpkg lock wait. DNF/YUM
updates disable weak dependencies, dependency cleanup and obsolete-package
substitution. The same RPM guards apply to the isolated offline qualification
command, which still disables plugins and repositories and requires native local
package signature verification. Offline Debian qualification continues to use
only `dpkg --install` on the verified package. Unexpected arguments, missing
guards, appended overrides and additional caller-supplied packages are rejected.

Command guards alone are not durable dependency retention. In the inert Debian
13 and AlmaLinux 10 fixtures, replacing a package with a version that no longer
requires a component left it eligible for later autoremove. Naming that component
in the same transaction changed the APT reason, but not the observed DNF reason.

The managed production and offline qualification update paths now prepare native
reasons before replacing a verified package. Scope is limited to a compiled list
of historical optional dependencies actually declared by installed SYSwarden.
Two matching inventories must establish configured native package identities and
exact reasons. Missing, ambiguous, constrained or changed records stop replacement.
Only an automatic/dependency reason is promoted using `apt-mark manual`, DNF4's
`mark install` or DNF5's `mark user`. Already manual, user, external-user or group
selections remain unchanged. Holds,
versions, repository choices and unrelated packages are not modified by this step.

DNF's `repoquery --userinstalled` filter is insufficient to preserve group choices
on the tested platform. The implementation inspects exact installed reasons,
preserves administrator and group selections, and refuses unknown or incomplete results. The
post-operation inventory must confirm the intended reason and unchanged identities
and existing selections. A failed or cancelled preparation stops replacement;
partially retained reasons are never silently reversed. A retry is idempotent.

Native queries and replacement use the system package database and a fixed minimal
environment. Production replacement preserves explicit HTTP/HTTPS proxy settings,
but does not inherit alternate package database/configuration roots or interpreter
and loader overrides. Offline qualification keeps its distinct private marker and
repository restrictions. These controls do not weaken package signature checks.

Each operation uses the manager's own locks. Repeated inventories are observations,
not a lock covering all commands. Concurrent administrator package operations must
be coordinated. The tested native reason implementation uses Debian APT/dpkg and
AlmaLinux DNF4 and Fedora DNF5. The selected protected manager executable reports
its generation; the complete version observation is rechecked before every native
query or reason mutation. A provider change or unavailable command stops work.
DNF5 uses its own fixed reason vocabulary and newline-terminated query format;
unknown reasons are never inferred as dependencies. No direct native database
editing is performed.

The independent native probe is
`scripts/ci/native_dependency_transition_probe.py`. It requires `--run-native`,
an existing exact AMD64 image, a local nfpm executable, `--format deb` or `rpm`,
and a new output directory. It uses no network or host mounts and records native
versions and exact observations. RPM has no separate purge command, so the probe
does not relabel its erase operation as a purge acceptance. Fixture signatures
are deliberately absent; the RPM trust override exists only in this laboratory,
never in the product command contract. These tests do not establish signature
qualification, full product removal, policy preservation, or native SSH access.

With `--retention-test-binary`, the same DEB/RPM probe exercises the real retention
implementation against inert native metadata. It verifies retry mutation counts,
independently installed automatic packages, manual/group choices, Debian holds,
failed upgrades and separate model removal paths. A group-preservation case also
checks unchanged DNF4 history database bytes or DNF5 package/group state bytes
during preparation. The DNF5 group fixture is created through native commands
using a fixed empty local repository and group metadata. A weak-dependency case
also exercises DNF5's distinct reason. The container has no network access.
Missing, duplicate, skipped or failing oracle markers cannot pass. These are
component observations, not full SYSwarden lifecycle or release acceptance.

The initial direct native transition and older updaters still need a prepared,
bounded retention path before historical dependency metadata can be reduced.
A package-manager zero exit and absence of immediate dependency removal are not
sufficient evidence of preservation across a later maintenance operation.

## Signed updater compatibility boundary

The manifest producer selects its contract from the target release version.
Targets before v5 keep `syswarden-update-manifest/v1` without a transition field.
Targets starting at v5 require `syswarden-update-manifest/v3`, the exact
`native_transition` value `syswarden-native-dependency-retention/v1`, and six
explicitly named package artifacts. The fixed inventory contains `syswarden`
DEB/RPM/APK followed by `syswarden-base` DEB/RPM/APK, all Linux AMD64. Each signed
`package_name` must match its exact filename, format and position. Current
online and offline verifiers reject missing, duplicate, unknown, reordered or
version-inconsistent identities and contracts. This requirement cannot be disabled by an installer argument.

The discovery filenames remain `syswarden-update-manifest-v1.json` and its `.sig`
companion. Their names are stable locators; the authenticated document's `schema`
controls interpretation. Signature, trusted key, canonical encoding, target
version, complete AMD64 package inventory, size and checksum checks still apply.
Existing canonical v4 manifests and their signatures remain byte-compatible.
Their three artifacts retain the original omitted package-name field. A v5
retention-only v2 document cannot authorize the newer dual-identity inventory.
The producer refuses to sign an incomplete six-package v5 directory. The public
unsigned workflow generates both v5 identities while retaining the three v4
compatibility artifacts for v4 builds. V5 publication remains separately gated on
identity-bound signing, release evidence and native lifecycle qualification.

Historical signed updaters recognize only the original contract. They refuse the
new schema or field before requesting package bytes or invoking the installer.
This prevents that signed-update path from silently bypassing dependency retention.
The marker requires a capable updater; it is not evidence that retention ran or
succeeded. The current native preparation must still succeed before replacement,
including native signature verification and platform-specific restrictions.

This boundary does not cover unsigned-era updaters that never read a manifest,
direct APT/dpkg, DNF/RPM or APK transactions, or concurrent administrator package
operations. Do not bypass the refusal with an unprepared direct installation or
weaken signature checks. Those transitions still need an independently verified,
pre-transaction preservation path. A compatibility refusal is not a successful
migration, and it does not authorize reducing historical package dependencies or
publishing a migration-ready v5 package.

## APK update retention

The managed production and offline qualification updaters inspect protected
`/etc/apk/world` and `/lib/apk/db/installed` before an APK add transaction. The
reader bounds size, checks file and parent ownership, rejects linked or writable
inventory, and compares bytes and file identities after inspection.

Retention is limited to a fixed list of historical direct dependencies declared
by the installed SYSwarden package. Missing, duplicated, constrained or broken
relevant package records require repair. Unrelated installed packages are not
promoted into explicit requirements. A modern minimal package with no historical
optional dependencies produces no extra requirement.

Alpine can provide `rsyslog-uxsock` from the installed `rsyslog` package instead
of a separate module package. Retention accepts only this exact provider with
one versioned claim matching the provider's installed version, a canonical native
checksum, `x86_64` architecture and healthy package flags. Missing, duplicate,
conflicting or unrelated providers are refused. The original virtual dependency
name and any administrator world constraint remain unchanged; this recognition
does not authorize removing the module requirement or replacing its provider.

Already explicit administrator requirements, including version constraints and
repository tags, are left unchanged. Eligible installed dependencies that lack
an explicit requirement are passed as fixed bare names in the same native add
transaction. SYSwarden does not edit `world` directly, pin their versions or run
an inner package transaction from a package script. Native signature verification,
script execution and commit hooks retain their existing command restrictions.

APK replacement, like DEB/RPM replacement, runs from `/` with a fixed minimal
environment. Explicit HTTP/HTTPS proxy settings are retained. Ambient package
configuration roots, loader paths and interpreter startup overrides cannot redirect
the replacement away from the system whose dependency inventory was inspected.
The production updater does not inherit the private offline qualification marker.

The inventory observation is not an APK lock lease. Coordination with concurrent
administrator package operations still needs qualification. An older updater or
an unprepared direct native upgrade does not acquire this new behavior. Package
dependency metadata must not be reduced until those transition entry points have
an accepted preservation strategy.

## Native characterization

`scripts/ci/native_fresh_configuration_probe.py` executes the exact emitted
fresh hooks with native DEB, RPM or APK arguments in disposable offline rootless
Linux AMD64 containers. It checks actual isolation before starting the fixture
and requires cleanup of the same recorded container identity. Its default CLI
stub qualifies hook dispatch only. The optional `--cli-binary` uses a supplied
static AMD64 CLI to verify the seven generated TOML files independently, require
all optional selectors to remain disabled, and exercise read-only validation,
value lookup and menu entry/exit. Configuration bytes and metadata and selected
administrator sentinels must remain unchanged during those reads.

The DEB/RPM fixture contains its synthetic package and CLI payload. The APK
fixture additionally carries inert core/TUI companions, a descriptor bound to
the fixture bytes, completion and license files, and the exact recovery hook.
Real APK mode requires a CLI built with `syswarden-cli/pkg/system.Version=v5.00.0`.
It verifies pending launcher intent before native commit and independently checks
the committed receipt against the actual launcher identities afterward. The
inert companions are not executed. These fixtures do not qualify the production
package dependency set, signed release provenance, all possible host changes,
activation or migration. Its command traps and
observed artifact inventory supplement container isolation; they are not a
complete syscall trace. Neither a passing stub nor a passing real-CLI fixture
establishes full native package acceptance.

`scripts/ci/apk_dependency_transition_probe.py` runs explicitly requested,
synthetic APK cases in disposable rootless Linux AMD64 containers. It requires
an existing exact image ID, never pulls images, and uses no network or host
mounts. The isolated fixture laboratory alone permits unsigned fixture packages;
the product updater does not accept that option.

The optional `--retention-test-binary` supplies a static Linux AMD64 system-package
test executable. The laboratory then checks the production protected-inventory
planner against APK-generated metadata. A missing or skipped planner result is
a failure. The fixtures contain inert payloads, not the product runtime.

The scenarios cover fresh installation without the optional fixture, successful
and failed upgrades, explicit dependency retention, administrator pins and
repository tags, solver conflicts, signature refusal, reinstall and synthetic
native removal. They also establish that a package script failure is not a
transaction rollback; a preexisting pre-commit refusal is a separate boundary.

These results do not validate the full SYSwarden lifecycle. The consolidated
change still needs real fresh installation, update, reload, reboot and hourly
behavior, optional activation, complete SSH migration and recovery, and separate
standalone uninstall, native remove and native purge qualification. Required
platform dependencies and unrelated administrator protection must survive every
applicable path.

The full native removal laboratory seeds a complete historical modular policy
before its administrator sentinels. The historical `fresh` event labels in those
scenarios mean first package installation into that preconfigured fixture; they
do not prove the new unconfigured defaults. A custom user module without
the other policy modules is an incomplete configuration and must be refused.

An APK removal script's nonzero exit is not a transaction veto. Native removal
can continue deleting the package payload after a preparation refusal. The
consolidated implementation must preserve an attributable recovery route for
that case and independently verify remaining protection, package registration,
payload and runtime state. A successful manager exit cannot establish successful
SYSwarden removal. These paths remain acceptance blockers until qualified.

## Version-bound Alpine removal laboratory

The APK laboratory selects a separate reviewed-recovery profile for candidate
package versions starting at 5.00.0. Historical package contracts remain unchanged.
Both `apk del` and `apk del --purge` run in separate disposable containers with
real OpenRC. The fixture explicitly approves its exact legacy cron retirement,
private list/UI retention and administrator TOML preservation before removal.
This approval is part of the controlled test fixture, never automatic product
consent. The test rejects an unexpected retention inventory or ambiguous digest.

The current profile requires exact generated-completion cleanup, absence of all
package payloads and active product roots, and an exact inventory of the one
retained administrator TOML. Independent administrator files must retain their
bytes, modes and ownership. A separate OpenRC service maintains an unrelated
nftables rule in its own table. A dropped loopback probe must increment that
rule's counter before installation, after installation and removal, after its
own service reload, and after a real container restart with a different PID 1.
Product rule absence is checked before the restart as well, so a new network
namespace cannot hide incomplete runtime cleanup.

The restart must also preserve the private recovery data and administrator TOML,
leave the package unregistered, keep product services and rules absent, and
retain unrelated cron entries and a running rsyslog daemon. Evidence validation
requires every ordered check and both boot observations. A successful initial
removal cannot substitute for the restart or for the other native entry point.
The retained APK recovery tree must contain exactly the candidate-bound CLI,
core, TUI and signatures, with private parent permissions, exact file modes,
ownership and single links. Its CLI must still execute after removal and restart.

This profile exercises a preconfigured historical policy. It does not establish
inactive fresh installation, standalone `syswarden uninstall`, complete SSH
migration, another distribution's lifecycle, or final v5.00.0 IVV acceptance.

## APK recovery before native erasure

APK package removal scripts do not provide a reliable transaction veto. A refused
`pre-deinstall` can be followed by payload erasure. The v5 candidate therefore
ships an APK-owned `pre-commit` hook which preserves an exact private copy of the
installed CLI, core, TUI and signatures before any subsequent native transaction.
The copy is bound to the executing CLI and its compiled companion digests, uses
independent inodes, and is published only after content and metadata checks. An
existing copy must match exactly and is never overwritten. A failed copy refuses
the transaction at this earlier boundary. No configuration, service, policy or
package selection is changed by the copy operation.

The private archive under `/var/backups/syswarden-retired-v1/apk-payload-*` is
recovery evidence, not active configuration. It is not restored automatically or
pruned by removal. Unknown files beside the package payload are not copied or
adopted. An interrupted private staging directory is retained for diagnosis.
The native package owns the hook and removes it with its payload; the archive
does not install a persistent producer. A transaction explicitly bypassing APK
hooks or scripts is outside this recovery guarantee.

This copy alone does not establish complete removal or preserve dependencies
which the package manager independently removes. Subsequent recovery still
requires the existing ownership checks, required platform tools, and a separately
reviewed plan. The historical root-cron recovery recognizes the verified Alpine
Cronie/OpenRC provider and its `/etc/crontabs/root` spool, independently of the
Debian cron provider. Approval is bound to the selected spool and exact record
inventory. Unrelated records remain byte-for-byte unchanged, and the original
inode is retained privately. A custom provider or unresolved producer remains a
refusal. Full native uninstall, remove and purge qualification remains required.

Early complete native APK probes exposed a systemd-only nftables persistence
observer. The candidate now has a [bounded Alpine OpenRC observer](OPENRC_NFTABLES_OBSERVATION.md)
for reviewed distribution definitions, literal configuration, native runtime
state and active loader processes. It never executes an init script to obtain
status. Unknown or changing inputs remain a refusal, preserving existing
protection. Do not install systemd as a workaround, bypass the observer, stop the
shared nftables service or flush its rules. Component checks and recovery payload
retention do not establish complete native uninstall, remove or purge acceptance;
each complete path still requires its own qualification.

The lifecycle laboratory binds the additional APK hook to the v5 package
inventory, its exact source digest, a regular file, root ownership and mode
`0755`. Historical v4 inventories remain unchanged. Missing, duplicated,
modified or additional payload entries are rejected; successful native package
erasure does not override this inventory check.

The laboratory also validates the core's local native runtime snapshot when HA
is disabled. Local evidence cannot claim HA coordination or peer checkpoint
authority. Snapshot identity, model, counts, claims, canonical addresses and
nanosecond chronology must agree with the projected lifecycle fields. Complete
journal windows must account for every journal byte. Legacy telemetry and HA
retain their distinct contracts. The jq validator refuses sequence numbers above
its exact integer range, `2^53 - 1`, and noncanonical integer wire spellings
rather than rounding them into a passing observation.


## Bound APK transition preparation

The managed updater now routes every APK candidate through authenticated
preparation before the native installer, including a candidate with a v4 version
tag. A version number cannot prove compatibility with the new core approval
contract. Unclassified candidates are refused before replacement. The preparation
binds the signed artifact, native signature, complete bounded archive inventory,
installed identity, exact configuration/launcher evidence, dependencies and an
existing compatible runtime approval. Prepared and reviewed-preparation records
explicitly grant no native execution or product acceptance.

`syswarden update --review-apk-plan SHA256` records review of an already retained
protected preparation selected by its exact lowercase SHA-256 digest. It never
downloads another candidate or executes APK. It refuses to report update success
because this selector grants no execution authority. It cannot be combined with
offline bundle or candidate-version flags, including explicitly empty flags.
The separate [active and inactive Alpine workflows](NATIVE_PACKAGE_IDENTITIES.md#explicit-active-and-inactive-alpine-updates)
provide `prepare`, `review`, `apply` and `recover` steps with distinct preparation,
execution and recovery approvals. Their bounded completion does not activate the
candidate runtime or qualify unprepared direct native upgrades.

Incomplete custody copying or publication must retain the original authenticated
stage as well as partial private recovery material. The error identifies retained
locations and distinguishes verified candidate bytes from failed verification;
it does not claim that a partial copy is a complete recovery source. No native
transaction has started at this boundary. Interrupted gate publication has a
separate, digest-approved recovery path only when exact original identity and
unchanged source custody prove that execution never began. Unsupported journal
filesystem semantics, incomplete evidence and any native execution attempt
remain refusals. See the [Alpine prerequisites and recovery contract](NATIVE_PACKAGE_IDENTITIES.md#explicit-active-and-inactive-alpine-updates).

The ordinary package layout still carries its historical launchers. Coordinated
execution uses a sealed stdin overlay, an authenticated retained helper, native
acknowledgments and receipt-aware hook/removal checks. Those components and their
bounded native evidence do not complete the full crash, error and removal matrix.
Incoming APK script refusal cannot guarantee rollback or preserve an older
package's obsolete files. Direct and older-updater migration acceptance remains
open.
