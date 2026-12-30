# Configuration, activation and recovery

The [Wazuh package request](WAZUH_AGENT.md) is a separate first-install
operation before initial activation. Validation and preview cannot install
a package. Clear both request keys before returning to ordinary activation.

Development guide for issue #422 and Linux AMD64. This describes the current
CLI and the remaining configuration workflow, not a migration-ready release.

The required fresh-install outcome is no selected threat list and no implicit
module activation before an administrator makes explicit TOML choices through
`syswarden config`. Significant SSH and system changes require validation,
review of their effects and explicit approval. That complete configuration-led
activation flow is not implemented yet. Track fresh defaults and native
activation separately in [minimal native installation](MINIMAL_NATIVE_INSTALL.md).
Existing installations must retain their administrator-selected behavior.

## TOML organization

The normal root is `/etc/syswarden/config`. Keep each setting in its relevant
domain rather than copying a complete configuration into several files.

Each new threat-list selection pairs `selector_version = 2` with `list_choice`
in the same `[network.blocklists]` table. Choose `"1"` for Standard Data-Shield,
`"2"` for Custom feeds, or `"3"` for No lists. A historical Critical selection
requires explicit replacement. See [managed feed sources](FEED_SOURCES.md).

| File relative to the root | Purpose |
| --- | --- |
| `config.toml` | Master metadata and generated fallbacks from flat-file migration. New configurations use `schema_version = 2`. Schema 1 and an absent version identify historical inputs. |
| `modules/00-core.toml` | Core profile, firewall backend and host settings. |
| `modules/05-ssh.toml` | Dedicated SSH selection with its separate ownership and approval rules. |
| `modules/10-network.toml` | Lists, address policies, WireGuard and network choices. |
| `modules/20-security.toml` | Detection, Layer 2 and compliance settings. |
| `modules/30-waap.toml` | WAAP and its optional log bridge. |
| `modules/40-integrations.toml` | HA, SIEM, Wazuh, webhooks, BunkerWeb and optional Barracuda and Cloudflare observation. |
| `modules/99-user.toml` | Deliberate administrator overrides permitted by each setting's contract. |

The loader reads the master first, then all `.toml` modules in lexical filename
order. Later values override earlier ones where the setting permits it. The
dedicated SSH and operator-policy declarations have stricter file-placement
rules; `99-user.toml` is not a way around them. Preserve protected file ownership
and permissions. See [explicit SSH selection](SSH_SELECTION.md) for the exact
`05-ssh.toml` requirements.

Use TOML tables, typed booleans and arrays instead of shell assignments. Network
prefixes use CIDR notation, for example `192.0.2.0/24`, with network host bits
clear; a dotted netmask is not the accepted prefix form. Examples are syntax,
not recommended trust grants. `network.whitelist_ips` accepts bounded addresses
or prefixes, while `network.lan_subnets` requires canonical prefixes. Persistent
block/allow/SSH-bypass lists reject IPv4 prefixes broader than `/24`, IPv6
prefixes broader than `/64`, and their prohibited special-use ranges.

Allow and block have opposite effects: product whitelist rules accept matching
incoming source addresses before product block rules. They do not override
independent firewall protection. LAN policy has a different validator and can
accept broader explicitly configured networks, including shared-address space
that persistent lists reject. An accepted LAN prefix is not evidence that its
members are trusted. Do not infer blanket trust from a private, shared or other
special-use classification, and do not treat the two validators as identical.

Country/ASN allow selections are restrictive policies. The application guard
requires nonempty merged allow populations for both IPv4 and IPv6 and identifies
the missing family on refusal. An incomplete selection cannot publish a new
policy; existing live and persistent policy stays unchanged by that refused
application. Recovery of an earlier transaction is a separate operation. This
check does not change rule ordering or the existing country/ASN union semantics.

### Barracuda observation

Fresh templates include this disabled table in
`/etc/syswarden/config/modules/40-integrations.toml`, alongside BunkerWeb.
Earlier installations and flat migrations leave observation disabled when
the table is absent. Existing integration files need no rewrite.

```toml
[integrations.barracuda]
enabled = false
mode = "observe"
max_ttl_seconds = 2592000
```

For #587, set `enabled = true` and `mode = "observe"` in the same file.
Use lowercase keys and a TOML boolean. The optional duration limit is an
integer from 1 through 2592000 seconds, with a default of 2592000. It
cannot establish a missing deadline. Validation rejects unknown fields,
environment overrides and `mode = "enforce"`, even when disabled. Keep
credentials out of this table.

Run `syswarden config validate` and `syswarden config preview` to review
the merged selection. To withdraw it, set `enabled = false` in the effective
override and check the plan again. Observation grants no firewall access
and starts no collector. It leaves BunkerWeb, HA and shared logging alone.

### Cloudflare observation

Fresh configurations include a disabled `[integrations.cloudflare]` table
with `mode = "observe"` in `modules/40-integrations.toml`. A missing table
keeps earlier installations inactive. Recovery recognizes the exact earlier
template and preserves administrator changes for review.

For #589, edit the existing table or add it once. Keep the whole selection
in one file. Replace both example names with the approved scope.

```toml
[integrations.cloudflare]
enabled = true
mode = "observe"
zone = "example.org"
hostname = "shop.example.org"
```

The hostname must equal the zone or be a specific host below it. Use lower-case
names without a trailing dot. Validation rejects environment overrides,
unknown fields, split opt-ins and `mode = "enforce"`. Keep secrets out of the
file. Run `syswarden config validate` and `syswarden config preview` before
reviewing activation for this executable. Verify the approved site before
[reviewing a private export](CLOUDFLARE_OBSERVATION.md). To withdraw consent,
set `enabled = false` in the effective table and repeat review and activation.
This selection never changes existing BunkerWeb or Barracuda policy.

### Migrating a flat configuration

New migrations keep explicit settings in their domain modules, including an
explicit `false` or a value equal to its default. When a module would combine
administrator choices and generated fallbacks, the fallbacks go in
`config.toml`, which loads first. An existing `99-user.toml` keeps its
contents and highest module priority. Run `syswarden config validate` to
check the result. For example, `syswarden config-get core.firewall_backend`
shows the effective firewall backend.

Removal checks a generated file's creation record, identity and contents.
An administrator's retained module can therefore contain only the settings
they selected. For the unconfigured profile, both the master and the core
module carry the profile marker. Removal must establish the retained copy
before retiring the generated master. A missing creation record or an
unexpected replacement can require operator recovery.

Resume an interrupted flat-file migration with the original source and output
paths. Finish a pending migration with its original trusted CLI before
changing binaries. Earlier transactions pin the output file digests from
that version. Keep old reporting disabled and the key revoked. If an existing destination differs from the recorded result,
review and preserve the conflicting file before retrying. Newly started
transactions record the separated configuration.

## Commands available now

| Command | Current boundary |
| --- | --- |
| `syswarden config` | Provides private candidate editing, merged validation and explicit publication review for ordinary TOML modules, master metadata, the profile name and file import. It does not provide a review-and-activate transaction. |
| `syswarden config preview` | Validates the normal complete TOML snapshot and describes significant configured effects without host probes, writes or activation authority. |
| `syswarden config recover-edit` | Inspects an interrupted ordinary TOML publication and requires a fresh exact approval for a supported file recovery. It never activates policy. |
| `syswarden config validate --path /etc/syswarden/config` | Reads and validates the merged TOML, prints the selected module plan and reports unknown/deprecated keys without changing configuration or runtime. |
| `syswarden config-get KEY` | Reads one validated effective modular value. Some legacy-compatible settings can still reflect environment overrides, unlike file-only validation. |
| `syswarden config migrate --dry-run` | Validates historical flat-file migration without source or destination writes. `--source` and `--output` select its paths. |
| `syswarden config migrate` | Converts the configuration and preserves its original backup. Both this command and its `syswarden migrate-config` alias refuse pending firewall recovery before writing either configuration. Activation requires separate review. |
| `syswarden config migrate --retire-reporting` | [Remove retired reporting settings](#retiring-historical-reporting-settings) from the standard modular installation. Review with `--dry-run` first. |
| `syswarden reload` | Requires exact approved TOML or an explicit current `--approve-plan` digest before reapplying policy, integrations and scheduling and normally restarting the core. |
| `syswarden config activate` / `syswarden install` | Reviews the complete TOML and live service, scheduling and interface observations; an exact `--approve-plan` digest is required for an explicit install. Native fresh staging remains inactive. |

Running the CLI without a subcommand, reading `syswarden manual`, using Cobra
help, or generating shell completion does not load or normalize host
configuration. These static information paths do not query recovery state or
prepare services. They remain available while configuration or removal needs
repair. Operational inspection commands such as `audit`, `alerts` and `list`
retain their own runtime requirements; they are not classified as static help.
`audit`, `alerts`, `check` and `list` load validated configuration without
persisting historical compatibility normalization. Eligible historical defaults
retain their safe in-memory interpretation, while original file bytes and
metadata remain unchanged. Invalid or ambiguous policy still refuses the
operation and preserves the last valid process snapshot. This configuration
boundary does not make every diagnostic host probe script-free; for example,
an OpenRC service status query can execute its administrator-controlled script.

The global `--config` option selects the legacy flat-file fallback; it does not
redirect the normal modular root or the protected SSH transaction inputs.

Opening `syswarden config` does not load or normalize configuration, recover
firewall state, create its state directory or acquire a transaction lock. It
refuses pending removal, WireGuard and firewall recovery state before presenting
the menu. The same read-only barriers protect `config preview`. Firewall journal absence is a point-in-time observation, not activation
authority or a lock against a later transaction. Invalid TOML can still be
opened for repair when the existing module directory is available.

All ordinary editor choices (1 through 6 and 9), profile-name changes (7) and
imports (8) capture the original configuration before editing or requesting
input. Editors receive a private working copy of their selected file rather
than its live path. Imports and profile-name changes target only the user
override file. The fixed target inventory excludes `05-ssh.toml`, arbitrary
filenames and path traversal; SSH still requires its protected workflow.

The merged candidate must pass validation before the menu displays the exact
target, module-selection summary, configured effects, warning counts and unique publication phrase.
Configuration values are not printed in that summary; review the edited or
imported TOML before approving. Empty or incorrect input cancels publication.
EOF, expired approval, changed TOML or a new recovery barrier refuses it. An
approval is limited to that exact target, original snapshot and candidate, and
cannot be reused. Publishing does not activate host policy or services.

Proposal capture and preview limit each TOML file to 256 KiB, the complete input inventory to 256 files, and directory enumeration to fewer than 272 entries. Oversized inventories are refused before unbounded enumeration or content capture. Candidate
merging retains lexical precedence, including when an explicitly selected
historical file is absent and would be created. A proposed file never counts
as an already complete fresh installation: a missing fresh module remains a
recovery barrier. The editor cannot silently recreate lost administrator state.
Existing runtime loading rules are unchanged by these proposal read limits.
The reviewed editor requires the effective operator to own its configuration
root, modules directory and inputs. Publication recovery records support regular
single-link TOML inputs with private mode 0600 or 0640. Foreign ownership,
unsupported modes and shared inodes cause refusal, never automatic ownership
or permission changes. Preserve those files for administrator review.

Set `EDITOR` to an absolute executable path or a single program name that
resolves to an absolute path through `PATH`. Without a selection the CLI
looks for `nano`, then `vi`. Relative executable paths are refused. The CLI
passes the absolute path of the private copy as one argument and does not
parse shell commands or editor flags.

The launcher follows editor symlinks, opens the executable once and checks
the open file. It must be a regular executable owned by root or the effective
user, with no special mode bits and no group or other write access. Linux
procfs must expose `/proc/self/fd` to run the checked executable. Choose a
trusted editor because it runs with the operator's privileges.

The private editor directory and initial working file use modes 0700 and 0600.
Only the fixed working file and an empty directory are cleaned up. Unexpected
editor recovery files are retained for inspection, and publication is refused.
Private editor working files left before publication still require inspection.
The publication journal described below covers the recorded configuration pair;
it does not authorize deletion of arbitrary editor recovery files.

The Linux publisher exchanges an existing file atomically and uses a no-replace
operation for a new file. It rechecks the captured configuration before
publication, so readers do not encounter an intentionally missing live filename.
Unsupported atomic operations are refused. An in-process rollback restores the
original only when both file identities still match; a concurrent administrator
edit is preserved and the original private file is retained for inspection.
Reviewed menu publication records a private durable intent before exchanging
files and records its terminal state before deleting the retained file. Its
bounded canonical record binds the approved target, complete input inventory,
physical directory/file identities, metadata and SHA-256 digests. It contains no
TOML values. This remains a single-file boundary, not a transaction covering the
whole directory or a lock against arbitrary privileged writers.

An unresolved intent blocks normal editing, modular loading, default filling,
migration and affected mutating CLI preflight. The core configuration loader and
the TUI HA reader also refuse any intent object before and after reading their
candidate. Malformed records, terminal records awaiting cleanup, symlinks and
non-regular objects all require recovery. Refusal preserves the core's previously
loaded configuration and returns no TUI peers or credentials from the candidate;
it does not fall back to legacy HA credentials. These are point-in-time checks,
not a cross-process lock or a mechanism to revoke already running components.

Run `syswarden config recover-edit`
to inspect a supported recovery, then type its full `recover <approval-id>`
phrase only after reviewing the stated effect. Blank or wrong input cancels;
EOF, expired approval, changed evidence, a new administrator edit or a pending
lifecycle barrier refuses the attempt. Recovery approvals are single-use.

An unpublished candidate can be discarded. An exchanged but uncommitted file
can be restored only from its exact recorded original, including restoration
of original absence. A durably committed file can finish its recorded cleanup;
a rolled-back file can finish candidate cleanup. Other administrator changes
already present at recovery review are preserved. Committed cleanup revalidates
the current complete TOML and displays its module plan and warning counts before
approval; invalid current policy prevents cleanup. Missing, modified, unsafe or ambiguous
evidence is retained and is not treated as completed recovery. Do not delete
the intent to bypass the barrier. A completed file recovery still requires
configuration validation and does not reload services or establish host,
SSH-access, native migration or final IVV acceptance.

Use `syswarden config preview` to review the current merged file selections and
significant effects before activation. The publication prompt shows the same
effect categories for its private candidate, so an unpublished edit does not
replace the preview of current files. Both omit addresses, endpoints, arbitrary
values and credentials from their summaries. Review sensitive settings directly
in the protected TOML. The preview is a point-in-time file observation, not a
comparison with installed services or active kernel policy.

The review distinguishes host, [declared](DECLARED_INGRESS.md) and list
firewall policy, feed selection and refresh,
strict GeoIP/ASN allow requirements, access exceptions, VPN forwarding/NAT,
detection, log forwarding, webhooks, independently installed Wazuh,
HA/BunkerWeb and separate SSH/system hardening. Disabled selections may still
cause owned-artifact or scheduling reconciliation during install/reload; they do
not mean that those commands are read-only or automatically undo prior policy.
Runtime ownership, available prerequisites, resolved feed populations, actual
access and recovery remain separate checks. The preview neither grants approval
nor runs a native package command, service action, firewall command or request
to an external endpoint.

After editing, run validation and review every reported selection and warning.
Ordinary unknown keys produce warnings. Strict tables such as
`integrations.barracuda` reject unsupported fields. A
successful validation is neither approval to mutate the host nor proof of
effective kernel, service or access behavior. `config activate` and explicit
`install` now bind a command-specific plan to the complete captured TOML, local
source identities, predecessor approval and live service/scheduling/interface
observations. The first invocation prints that plan without activation. Repeat
it with the exact displayed `--approve-plan` digest after review. Source, host
observation, administrator connection context or predecessor drift refuses the
approval. Unknown or deprecated TOML entries must be resolved first.

Alpine activation review reads protected files and process evidence without
executing OpenRC scripts, APK or crontab commands. It requires a coherent live
OpenRC manager and known supported distribution service definitions. Root
crontab and owned schedule inspection creates no temporary files and refuses a
busy transaction lock immediately. Systemd observation uses fixed, validated
native executables for bounded read-only queries. Unknown or changed evidence
requires a new review; these observations do not authorize modifying independent
administrator services.

For the `keep` backend, this review can retain the exact stock Alpine
`iptables` and `ip6tables` service pair. The executable package `iptables` and
service package `iptables-openrc` must share the same supported version,
`1.8.11-r1` or `1.8.13-r0`. Mixed or unknown versions require separate review.
Both services must be inactive and disabled. Their definition and default
configuration bytes, native package ownership and checksums, protected metadata,
and all six nft-backed frontend links must match the supported layout. Retained
default rule files, service variants or aliases, overrides, ambiguous bookkeeping
and changing evidence require separate review. The pair is shown in the activation
plan and is never started, stopped or removed by this observation. This bounded
coexistence check does not establish the state of a separate legacy iptables
backend or authorize changes to administrator firewall policy.

A newly approved command retains its original live-host and administrator
connection observation until the first possible host effect. It checks policy
authority after publishing approval, during consumption, and immediately before
firewall recovery. Recovery consumes that original observation because an
intentional host change would make it stale. The command then rechecks policy
authority before entering application. Failure or a repeated phase refuses
application within that command invocation and cannot publish successful
completion. Existing exact approval
used for an ordinary reload does not fabricate a new live-host review.

An approved install, reload or `config activate` command retains shared custody
of the original configuration directory and existing approval lock through
recovery and application. Cooperating TOML publication, edit recovery, new
approval publication and approval retirement refuse immediately while that
custody is held. The file editor does not turn this refusal into activation or
retry an already consumed publication proposal. Native preservation custody
also excludes these configuration writers. Read-only inspection remains
available, and nested reloads may consume the same unchanged authority.

The owning command releases its custody on success and every returned error,
including failure before its application handler starts. A nested reload cannot
record completion of its parent installation. Recording a previously pending
completion requires exclusive approval-lock custody after nested readers have
finished. Failed lock conversion makes that command's custody unusable; it does
not write completion or automatically retry. Existing completed evidence is
only revalidated, without rewriting it. Kernel transactions, process crash
recovery and independent SSH access still require their own guards. These
cooperative locks do not stop arbitrary privileged file changes, so original
inode, byte and policy checks remain mandatory throughout the operation.

Successful-application publication revalidates the exact TOML and approval after
writing and synchronizing the completion record. Repeated completion requests
also revalidate the retained record. If source or approval identity changes
within that boundary, the command refuses success and preserves the private
record for inspection instead of silently declaring the new state approved.

Configuration activation and ordinary operational approval consumers refuse
retained Alpine transition hooks, gate-retirement quarantine and unresolved
launcher lineage. Removing a temporary hook is not a completion procedure. The
lineage reader requires the independent positive closure record after all
transaction resources have closed. Preserve incomplete records for bounded
native recovery; do not delete them to make activation proceed.

Approval publication also participates in an exclusion lock on the captured
configuration directory. The internal inactive-preservation observer can retain
exclusive custody while confirming absent approval state and unchanged TOML.
It creates no approval or application record. Existing state, even an empty
activation directory, is unresolved history for this observer. This observation
alone proves neither runtime inactivity nor permission to replace a package.
The complete inactive-update coordinator and signed native acceptance remain
required before that path can be exposed.

New native artifacts declare `syswarden-native-activation-v2` with the exact
`config-directory-flock-and-native-debt-v1` publication protocol. The historical
`activation-contract-v1.json` path is retained to preserve package layout.
Legacy v1 descriptors remain readable under their original contract and never
implicitly acquire the new capability. An internal read-only observer binds the
installed descriptor to the actual CLI/core bytes and detects later replacement.
Both source and candidate must support the protocol before an inactive update
can rely on it; declaring it alone proves neither inactivity nor update consent.

An independent terminal reader can reconstruct the original absence witness
while the coordinator retains its exclusive publication lease. Reading or
closing that observation neither takes nor releases the lease. The reader must
compare its digest with the original approved transaction record; newly observed
absence cannot replace that record. Appearance of activation state, changed TOML
or changed protected ancestry invalidates the observation. This read-only check
does not by itself authorize package execution or establish host inactivity.

The internal APK preparation and terminal record path distinguishes an explicit
`inactive-preservation-v1` policy mode from the historical applied-policy mode.
Inactive preparation and effect records use v2 schemas, retain the original
absence digest and carry no runtime approval. Missing approval in a v1 record
remains invalid. Mixed active/inactive evidence and schema substitution are
refused. The source publication descriptor must match the captured original
CLI/core pair; the authenticated candidate must also declare publication exclusion.
Reopening retained preparation and independent terminal verification preserve
these bindings without recapturing replacement bytes as source authority.

Component tests exercise this mode through retained preparation, execution
records and terminal cleanup using inert payloads and synthetic native hook
acknowledgments. They do not establish signed native migration.

The read-only Alpine admission observer separately binds stable OpenRC service
and runlevel inventories, complete supported cron inventories, product state
absence, exact installed product process checks, the boot and network namespace,
and the full nftables ruleset. It does not run init scripts, activate scheduling
providers, load kernel modules or change rules. A stopped product service, retained
history, unsupported legacy firewall state or possible product schedule/rule is
preserved and refused. Names are refusal signals, never ownership evidence.
Unrelated administrator schedules and rules remain intact. Ordinary nftables
packet/byte counters are normalized; other rule or dynamic-set changes require
another review. Alpine's exact packaged crontab alias is bound without following
arbitrary links, and its target inventory is checked independently.

The internal execution coordinator constructs its lifecycle boundary only after
reopening and verifying the original preparation under its exclusive lock.
Construction failure, cancellation or a missing boundary prevents native dispatch;
partially constructed resources close before the preparation lock is released.
This orders resource custody but does not supply production lifecycle authority.
The boundary closes before independent terminal verification, so the inactive
coordinator must retain publication exclusion separately across that verification.

An internal inactive-custody owner now retains publication exclusion separately
from execution resources. It binds the exact preparation and execution review,
original TOML and absence witness, source publication capability, and original
coordinator PID, start identity, root credentials and executable. Replacement
may unlink that same running executable; another inode or process cannot become
the original source. Independent terminal observations must still match the
original policy and host and the authenticated installed candidate. The owner
closes only after these observations and before positive terminal closure is
published. A failed close prevents that proof; retained native debt continues
to deny activation during the final metadata publication gap.

The private inactive coordinator now composes preparation review, execution,
positive execution-resource closure and independent terminal verification with
one retained publication owner. Planning borrows original custody without an
execution digest, so it cannot mutate launchers or finalize a transaction. Only
an exact separate execution review can authorize the launcher owner and native
engine. A failed native step stops the coordinator without replay or terminal
success. Preparation and retained-plan verification select the exact installed
`syswarden` or `syswarden-base` identity, with manifest, header and native
registration checks; neither conversion nor coexistence is supported.

Component scenarios exercise both package identities through this coordinator,
including real launcher custody, native-state checks, terminal records and
activation refusal on failure. Their native runner and acknowledgments remain
controlled fixtures.

Separate isolated OpenRC runs now complete a first inactive same-name replacement
with actual signed APK packages for both identities under APK2 and APK3. They use
the complete generated payload, production hooks, actual native signature checks,
the default execution engine, all four native acknowledgments and independent
terminal closure. The administrator nftables policy and cron entry remain intact.
Two additional compatibility-package runs verify previously implicit rsyslog
module requirements under both APK generations, including APK3's versioned
virtual provider. The native transaction retains those requirements explicitly.
The matching build-artifact gate also validates the complete staged payload and
hook bytes for both original and candidate packages.

These runs use an instrumented original CLI to invoke the internal coordinator
and supply exact test approvals, locally trusted laboratory signing keys, and
explicitly bound candidate CLI versions. Core and TUI binaries come from the
successful CI artifact rather than a qualified final release build. The candidate
CLI contains no laboratory entry point. This establishes the observed first
replacement composition, not a public operator workflow or final release
qualification. Repeated ownership transfers, interrupted recovery, direct native
and older-updater paths, reboot and separate removal paths remain open.
The public update ingress and ordinary terminal entry remain closed to inactive
migration until complete native coordination and original ownership are
qualified. The internal terminal path requires the already retained owner and
never obtains a replacement lease or manufactures activation approval.
No installer or update command silently switches from missing activation approval
to inactive migration, and no activation is performed to satisfy an update gate.

Approval and successful application are separate root-private records. An
approved install permits its nested firewall reload and independent core start
before the parent can record success; a child reload cannot record completion
of the parent install. A later explicit install always needs a newly reviewed
plan. Boot and ordinary reload may reuse only the exact approved source scope.
`reload --no-restart` cannot create approval; it can only consume existing full
approval and suppresses the immediate core restart. Policy, integrations and
scheduling can still change. Ordinary scheduled and mutating CLI commands also
require exact existing approval before automatic recovery or configuration use.

The core independently checks protected authority and reads only the approved
bounded TOML bytes before publishing its runtime settings. Neither configuration
environment overrides, profile markers nor active services establish approval.
These controls are intermediate evidence. The plan is not a complete live
kernel-rule diff or an authenticated access proof. Native upgrade integration,
recovery and separate removal qualification remain open; in particular, a package
hook cannot mint new authority after replacing an unapproved older runtime.

## Retiring historical reporting settings

The v5 candidate removes the former AbuseIPDB client and reputation links
under [issue #252](https://github.com/duggytuxy/syswarden/issues/252).
There is no replacement endpoint or switch to enable reporting. Other
features such as selected threat feeds, IP enrichment, log forwarding and
webhooks have independent network policies. Review the
[disclosure inventory](THREAT_MODEL.md#connectivity-and-data-disclosure).

Revoke the old key at the provider before migration. Verify revocation there.
Stop any old instance that could still use a credential using the supported
maintenance procedure. Keep independent administrative access and a private
recovery copy. Do not paste a key into the command line or a support report.

For an existing modular installation, use the new CLI on the intended host
with administrative privileges. Inspect the dry run before authorizing the
write. The fixed installation root prevents selecting another configuration.

```sh
syswarden config migrate --retire-reporting --dry-run
```

After review, remove the retired settings and check the remaining configuration.
Use this option on `config migrate` only. Do not combine it with `--source`,
`--output` or `--config`. The flat-file alias does not expose this option.

```sh
syswarden config migrate --retire-reporting
syswarden config validate
syswarden config preview
```

For legacy flat files use the existing `config migrate` procedure. Conversion
discards the retired selection and key. Historical defaults remain available
solely for migration and ownership comparisons. No new key is consumed.
Resolve a refused or ambiguous migration before activation. See [refusals and recovery](REPORTING_RETIREMENT.md#refusals-and-recovery)
for protected modules, creation receipts and pending approvals. Never force a
write through an unrelated pending recovery. Confirm intended policy and
obtain a new approval for changed inputs. Verify independent access, local
enforcement, selected integrations and effective configuration after restart.

The former duplicate `/etc/syswarden/secrets.env` may belong to another
consumer. Review its ownership and retire only the proven obsolete entry.
The product does not use this file for reporting. Inventory retained originals,
rollback copies and backups separately. Restrict access to those copies.
Restoring a v4 binary and configuration can restore old behavior. Keep the
key revoked and reporting disabled during rollback. Preserve historical
evidence and unrelated operator files.

## General configuration and dedicated SSH approval

Use `syswarden config activate` to review the general activation plan. A new
or changed policy requires the displayed `--approve-plan` digest. Complete
live host-effect coverage and native recovery qualification remain open.
Ordinary TOML proposals retain the original configuration identities across
human review and recheck read-only WireGuard, removal and firewall barriers
around the journaled atomic publication primitive. Those
barriers are point-in-time checks, not cross-process locks or host activation
authority. Do not replace this original snapshot with a newly captured baseline
after approval, or write invalid live policy and then attempt a generic repair.
The general editor excludes `05-ssh.toml`. Exiting the editor or running
`config preview` leaves the SSH policy untouched.

For SSH, `ssh-policy ports`, `plan` and `verify` inspect the target and check the
proposed policy. On the qualified Debian 13 AMD64 systemd configuration,
`syswarden ssh-policy activate` applies a separately approved plan and requires
a signed receipt from an independent access controller. Keep an independent
administrative route open throughout the exchange. Fresh package installation
and generic reload preserve existing SSH policy. Changing the TOML selection
alone cannot reverse an earlier activation.
See [SSH selection](SSH_SELECTION.md) and
[qualified SSH activation and restoration](SSH_QUALIFIED_ACTIVATION.md) for the
exact deployment requirements and recovery procedure.

### Interrupted nftables policy publication

A firewall reload records the previous and candidate persistent policy objects
before applying kernel changes. If publication has already exchanged the files,
recovery can restore the original inode, including its permissions and extended
attributes. Otherwise it leaves the previous file in place. A changed active
file, changed ownership receipt or unrecognized staged object keeps the recovery
journal open. The policy filesystem must expose the object's creation time and
kernel file handle for a new journal. A crash while a private staging
directory is empty can leave custody unresolved. Keep that directory with the
journal and policy files for the same reviewed recovery procedure.

An older journal records policy bytes but cannot identify a candidate inode.
If recovery reports ambiguous ownership, keep the live policy, the private
journal and its staging files together. Preserve a stopped checkpoint, including
any later administrator changes. On a separate copy, restore the last verified
pre-transaction state, reload the firewall and verify independent traffic and
operator rules. Reconcile later changes there before switching back. Removing
the journal would discard the evidence used to distinguish these states.

## Upgrades, removal and restoration

Upgrades must preserve administrator TOML, existing protection, native package
identity, dependency choices and stopped/disabled/masked service state. Missing
historical modules do not authorize replacement with fresh defaults. Package
staging and a successful native transaction do not prove runtime activation.
The current identity guards, historical-caller limitations and remaining native
qualification are recorded in [package identities](NATIVE_PACKAGE_IDENTITIES.md)
and the [installation contract](MINIMAL_NATIVE_INSTALL.md).

Standalone `syswarden uninstall`, native package removal and native purge are
distinct entry points requiring separate verification. Standard registered
`syswarden` or `syswarden-base` installations use their owning package manager;
standalone uninstall refuses to erase their registered payload. Debian remove
and purge differ, Alpine has `del` and `del --purge`, and RPM erase has no
separate purge operation. None is a general rollback of prior host settings.

Complete removal means removing proven product-owned state while preserving
administrator configuration and unrelated protection. A refusal or retained
ambiguous artifact is incomplete removal. Keep its ownership records and
private recovery data. Review the relevant `recover-removal --help` inventory,
inspect it first, and apply only its exact plan with every required confirmation.
After bounded recovery, retry the original removal entry point so its native
registration and cleanup contract remain consistent.

Restoration requires attributable original state and a supported recovery path.
Do not overwrite a live configuration tree with an arbitrary backup or delete
journals to make a retry proceed. `recover-wireguard` offers specific inspected
recovery operations; it is not a whole-host restore. SSH
[`restore-original`](SSH_OPERATOR_RECOVERY.md) requires an existing owned
activation history and separately approved recovery digest. Its restored-access
exchange still reports `recovery_required=true`; restored files or a fresh login
alone do not establish consumed policy or completed recovery. Deliberately
retained private backups remain separate from active configuration.

## Source basis

The current behavior is implemented in the CLI
[`config`](../../src/core/syswarden-cli/cmd/config_cmd.go),
[`preflight`](../../src/core/syswarden-cli/cmd/root.go),
[`reload`](../../src/core/syswarden-cli/cmd/reload.go) and
[`removal recovery`](../../src/core/syswarden-cli/cmd/recover_removal.go) paths,
the [merged validator](../../src/core/syswarden-cli/config/validation_report.go),
the [validated publisher](../../src/core/syswarden-cli/config/user_module.go),
and the [network value boundaries](../../src/core/syswarden-cli/pkg/firewall/policy_values.go).
This guide does not replace their required native lifecycle and v5.00.0 IVV
acceptance.
