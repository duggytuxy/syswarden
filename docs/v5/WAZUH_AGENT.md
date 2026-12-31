# Optional Wazuh 5 agent installation

Development guide for Linux AMD64 and [issue #541](https://github.com/duggytuxy/syswarden/issues/541).
Use a disposable, backed-up test host. This path handles a first installation
of the endpoint package only. The manager, indexer and dashboard stay outside
SYSwarden. No Wazuh package is required by the base installation.

## Decide whether to request a package

- For an independently managed agent, leave both new keys out. The existing
  `enabled = true` option selects log integration only. Neither migration nor
  an existing selection grants permission to run a package manager.
- For a fresh, **inactive** SYSwarden installation with no activation history,
  use the separate request below. Resolve pending configuration edits and
  package transactions first. Keep other administrators and automation out of
  the maintenance window. Take and verify a restorable host backup.
- With an active policy, a partial installation, a different agent version or
  ambiguous ownership, stop and review the existing installation separately.
  The command does not repair, replace, upgrade, downgrade or adopt an agent.

In the existing `[integrations.wazuh]` table of
`/etc/syswarden/config/modules/40-integrations.toml`, explicitly select the
agent. Replace the reserved TEST-NET example address. Review effective settings and
local overrides. Do not duplicate the table within one file.

```toml
[integrations.wazuh]
enabled = true
ip = "192.0.2.21"
comm_port = "1514"
enroll_port = "1515"
install_agent = true
agent_version = "5.0.0"
```

The address and port strings belong to the existing integration schema.
They do not configure a manager or establish compatibility. Keep credentials
and tokens out of these files. The installation default is off. Use lowercase
keys, real TOML booleans and exactly the quoted version above. A version
without consent, consent without the version, or a disabled integration with
an installation request fails validation.

Before publication, the editor describes the requested native revision,
the Wazuh 5.x production channel, the DEB and RPM architectures and
possible service, account and policy changes. Compare this with
`syswarden config preview`, which still reads the installed files.
The same package details appear there once the request is published.
Neither view probes the host, downloads a file or verifies a local archive.
The separate installation command checks platform eligibility and the
exact staged package. See
[`TestWazuhAgentPackageReviewBeforePublication`](../../src/core/syswarden-cli/config/wazuh_agent_test.go).

When restoring a private v4 backup, follow the
[reporting retirement procedure](REPORTING_RETIREMENT.md) before requesting
package approval. A restored active setting or credential blocks preview
and approval. Replacing a reviewed integration module during the native
test invalidates the plan. Even restoring clean bytes afterward requires
a fresh review. Check that the selected list policy and independent
agent configuration still match the intended choices. The
[restore test](../../src/core/syswarden-cli/pkg/wazuhagent/retirement_linux_amd64_test.go)
for #252 uses a temporary v4.10.4 integration module, its cleaned variant
and simulated package actions.

A clean active file can coexist with the displaced original after an
interrupted configuration exchange. Preview and activation reinspection
refuse a private TOML stage in the configuration root or modules directory,
even when the active policy looks complete. The check uses the staging
name without reading the displaced document. Preserve it privately and
follow the recovery procedure before requesting approval again. Its name
alone cannot establish ownership or authorize deletion. The
[stage test](../../src/core/syswarden-cli/pkg/wazuhagent/retirement_linux_amd64_test.go)
covers both locations and a fresh review after separate private retention.

A restore can occur while the final service query runs, after the parent
has approved the request. Before invoking the package manager the guard
now reads the complete TOML policy again. It requires the same source
and host identities, explicit selection and evidence of absent activation
history. A mismatch leaves the private request pending. Keep the restored
files private and follow the retirement procedure before reviewing the
transaction. The [#252 restore tests](../../src/core/syswarden-cli/pkg/wazuhagent/retirement_linux_amd64_test.go)
use temporary configuration files, a simulated service query and a
simulated activation history check.

If a backup returns during installation, keep the request and any result
private. Restoring settings during native execution can leave only the
request. Restoring them during the final service check can leave both
records without a successful confirmation. Neither case permits a retry.
Review the installed package and active policy independently. After cleanup,
verify the list policy and agent selection again. A new request with
different settings cannot adopt the earlier records. The test covers both
package families with synthetic input. Installed upgrade, restart, rollback
and verification of effective protection remain separate checks.

## Authenticate the artifacts

Use the [vendor inventory](https://documentation.wazuh.com/current/installation-guide/packages-list.html)
and the [Linux deployment guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html).
Only the following native identities from the [Wazuh production channel](https://packages.wazuh.com/production/5.x/)
are pinned in the [CLI inventory](../../src/core/syswarden-cli/pkg/wazuhagent/archive_linux_amd64.go).

| Candidate platform | Native file for version `5.0.0-1` | Bytes |
| --- | --- | ---: |
| Debian 13 or Ubuntu 24.04 | `wazuh-agent_5.0.0_amd64.deb` | 15922628 |
| AlmaLinux 10 or RHEL 10 | `wazuh-agent-5.0.0.x86_64.rpm` | 13332741 |

The OS allowlist is wider than the tested matrix below. Other platforms,
including Alpine, are refused. No third-party repository is enabled, no key
is imported into the host by SYSwarden and no dependency solver runs.
Resolve dependencies separately. The RPM host must already trust the
reviewed vendor signer under its native signature policy.

For a maintainer review, independently confirm the vendor primary fingerprint
`0DCFCA5547B19D2A6099506096B3EE5F29111145` and check for revocation,
supersession and stale metadata. Use a private directory owned by the reviewer
(mode 0700), containing single-link regular files owned by that reviewer.
Stage the [public key](https://packages.wazuh.com/key/GPG-KEY-WAZUH) as
`vendor.asc`, the [signed metadata](https://packages.wazuh.com/production/5.x/apt/dists/stable/InRelease)
as `InRelease`, the [AMD64 index](https://packages.wazuh.com/production/5.x/apt/dists/stable/main/binary-amd64/Packages.gz)
as `Packages.gz` and both exact packages. Keep detached signatures in
`InRelease.gpg` only when using detached metadata. Run from the source tree
with Python, GnuPG, gpgv, rpm and rpmkeys available.

```sh
python3 -B scripts/ci/wazuh_agent_provenance.py --directory "${VERIFIED_INPUTS:?}"
```

Before invoking native tools the verifier compares both captured sizes
and SHA-512 digests with the reviewed inventory. A different archive
under the same version stops review before any package is inspected by
native tools. Preserve the inputs and investigate the difference. Never
regenerate the expected values from the directory under review.

Matching archives still require authentication of the signed APT metadata,
compressed index and DEB, plus RPM identity and signature verification
in an isolated database. Compare both values with the target CLI revision
and archive the results privately. A signed historical snapshot alone
cannot establish current release freshness.

## Review and approve once

On the target, stage only the verified native file in a new root-owned
`/root/syswarden-wazuh-5.0.0` directory (0700). Keep the exact name,
root ownership, mode 0400 or 0600 and one link. Do not overwrite an existing
directory or follow symlinks. Review possible service, account and policy
changes from vendor scripts, including local and directory-backed identities.
Check that service names and paths are unused and maintenance is exclusive.

The package lock does not prevent independent account administration.
The [account check](../../src/core/syswarden-cli/pkg/wazuhagent/native_linux_amd64.go)
requires an explicit absence result for both the `wazuh` user and group.
It repeats these lookups after authorization and checks trusted metadata
for `/etc/passwd` and `/etc/group` across the lookups and final policy
review. A new account, an uncertain lookup or a changed local database
can leave a request pending. Preserve existing identities and the request
for review. A later absence result grants no retry. The
[account tests](../../src/core/syswarden-cli/pkg/wazuhagent/manager_linux_amd64_test.go)
use temporary files and simulated lookups. They cannot establish remote
directory consistency or rule out a change after the final check.

The [first-install check](../../src/core/syswarden-cli/pkg/wazuhagent/service_policy_linux_amd64.go)
looks for existing systemd policy that could take effect when the agent
unit appears. This includes a dangling `wazuh-agent.service` link under
another unit's `.wants`, `.requires` or `.upholds` directory. It also checks
the unit itself, its dependency directories and both drop-in directories,
`wazuh-agent.service.d` and `wazuh-.service.d`.
The installer repeats this inspection during review and under the native
package lock. The filesystem check does not follow dependency links or edit policy.

Differently named links also require inspection. A unit alias or a direct
dependency link whose destination ends in the agent unit name can become
effective on installation. The reader examines the link text without opening
the destination. It rejects a matching name even when the link is dangling.
If an alias appears during the package test, the live install cannot start.
Preserve the alias and review its owner and purpose independently.

The check covers the standard administrator, runtime, local and vendor
system unit directories, control and attached directories, transient units
and generator output. A linked or writable directory, an unreadable
inventory, more than 8,192 entries in one directory or more than 32,768
entries across unit roots and direct dependency directories stops review.
Preserve any existing entries and investigate independently. Do not remove
administrator policy to make the check pass. Review indirect aliases, dependencies
inside unit files, global `service.d` settings and custom search paths separately.
These filesystem observations cannot rule out concurrent privileged changes.
The [component tests](../../src/core/syswarden-cli/pkg/wazuhagent/service_policy_linux_amd64_test.go)
use temporary trees and simulated DEB and RPM actions.

An agent unit can remain in systemd's memory after its file disappears.
First installation therefore requires a responsive system manager. The
[manager check](../../src/core/syswarden-cli/pkg/wazuhagent/service_linux_amd64.go)
lists `basic.target` and `wazuh-agent.service` with inactive units included.
It requires one loaded, active `basic.target` and no agent row. Even a failed
or inactive agent blocks the attempt. A missing control, diagnostic, timeout,
untrusted tool or ambiguous inventory also stops review. Keep existing
services intact and investigate their ownership. Do not unload an agent to
pass this check. Containers without a suitable system manager cannot use
this first-install path.

The [native inventory checks](../../src/core/syswarden-cli/pkg/wazuhagent/host_linux_amd64.go)
repeat the trust and file metadata checks after each package query.
A changed query tool or main package database invalidates the result.
Replacing the systemd query tool also blocks the mandatory manager check
or gives an unknown optional service observation. Reading a file may
change its access time without invalidating the result. These samples
cannot establish uninterrupted custody. The
[regression tests](../../src/core/syswarden-cli/pkg/wazuhagent/host_linux_amd64_test.go)
use synthetic inventories for both package families.

Keep the native query executable stable across the entire invocation.
The CLI compares the original `dpkg-query` or `rpm` identity at later
host inspections and during authorization, even when separate queries
agree on the package version. Installation can change the database.
Replacing the query tool still stops confirmation. After dispatch,
preserve the private request and any result and investigate with the
package administrator before further action. The tool identity stays
in memory and does not bind separate invocations.
`TestWazuhQueryIdentityAcrossInstallation` simulates both families,
including an existing agent and a change during the final service check.

With an existing configured agent, the first-install command distinguishes
a pre-5 release, a different 5.x revision and an unsupported release.
An ambiguous registration also stops review. On Debian, keep a reported
package hold intact. None of these cases permits a package test or a
replacement, even with an approval from an earlier absence check.
Resolve the version and ownership with the package administrator. Use
the independent integration path when appropriate. The
[registration tests](../../src/core/syswarden-cli/pkg/wazuhagent/host_linux_amd64_test.go)
check the refusal before archive staging and omit raw package values
from diagnostics.

The CLI checks the same inventory again after inspecting the agent
directory and any installed configuration. A package change during
that inspection can invalidate either a finding of absence or an
existing registration. The native guard also compares the query
executable throughout authorization, including `dpkg-query` when the
installer is `dpkg`. Preserve any pending request and reconcile the
package inventory with the agent files before recovery.
`TestWazuhInventoryCoversAgentTreeInspection` simulates both agent
states on DEB and RPM hosts.

For #541, keep `/etc/os-release` stable throughout inspection and
authorization. The selector must be a trusted regular file or a direct
link to `/usr/lib/os-release` using its absolute or standard relative
path. The CLI checks the selector and target identities around the read
and package query. The guard checks them again before authorization and
dispatch. On failure, verify the distribution files with the administrator
before a fresh review. Do not retry a pending request. The regression
`TestWazuhReleaseIdentityAcrossInventory` uses temporary files and
simulated DEB and RPM inventories.

Each invocation compares the first OS release identities with later
inspections, including the handoff under the package lock and the final
service check. Even a replacement with the same platform name can stop
confirmation. These file identities stay in memory and do not bind
separate invocations. If a change occurs after dispatch, preserve the
request and any result and verify the installed package independently.
`TestWazuhReleaseContinuityAcrossInstallation` simulates these changes
for first installation and observation of an existing agent.

The guard also compares the main package database across the
entire authorization exchange under the native lock. It samples trusted
metadata before inspecting installed packages, before asking for approval
and after the final service, account and policy checks. Each sample and
each package query also checks the Debian pending update directory or
the RPM SQLite files.

On Debian, the update directory must be present, trusted and empty.
The guard checks its identity before and after looking for a single
entry. Even a dangling link or a pending entry with unchanged directory
metadata stops review or dispatch. Preserve the directory and ask the
package administrator to resolve pending updates before a fresh review.

On RPM systems the SQLite write-ahead log, rollback journal and
shared-memory file (`-shm`) may be absent or empty. A present file must be a regular,
single-link file owned and readable by root without group or public
write permission. Creation, removal, replacement or a metadata change
other than access time invalidates the observation. This includes changes
from ordinary database activity. Preserve these files for the package
manager. Do not copy them into the installation records or delete them
to retry.

A replacement, edit or loss of trust blocks dispatch and leaves the
private request pending.
Reconcile the package database and request together before recovery.
The [handoff tests](../../src/core/syswarden-cli/pkg/wazuhagent/manager_linux_amd64_test.go)
simulate both managers, including a Debian update entry or RPM shared
memory appearing after approval.
The checks cannot detect changes that leave the observed metadata intact
or changes after the last sample. Native RPM behavior still needs testing.

The guard excludes its sealed archive and private reply channel from
external inventory commands. Under the package lock after authorization,
it repeats the manager, unit directory and fixed service path checks.
An independent restore can introduce an agent tree, an init script or
service defaults while the guard waits. A newly present or unreadable
entry blocks dispatch and leaves a pending request. Preserve the restored
entries and inspect the request before recovery. A later clean inventory
grants no retry. The [handoff tests](../../src/core/syswarden-cli/pkg/wazuhagent/manager_linux_amd64_test.go)
use simulated metadata and a private staging directory. These samples
cannot exclude changes between observations or establish account custody.

```sh
sudo syswarden config validate
sudo syswarden config preview
sudo syswarden config install-wazuh-agent
```

The last command without an approval inspects local state and prints the
package, source, digest, effects and expiry for an absent agent. Before
printing an approval token it repeats the host, policy, prerequisite,
staging and expiry checks and looks for concurrent recovery records.
Review the plan privately. The approval binds the effective policy, host
configuration identity, inactive state, platform and archive to the current
ten-minute UTC interval. Set `REVIEWED_SHA256` manually to the **plan** digest
from that review.

The installer and native guard reject backward steps they observe on the
wall clock before dispatch, even within one interval. Each command checks
its own samples. It cannot detect a clock change between commands or one
that disappears between samples. If the clock changes, the interval ends
or the plan changes, check time synchronization and review again. If a
request already exists, follow the recovery steps below before any retry.

A matching installed agent with a configuration file produces an observation
only. Before reporting it, the command repeats the package and policy checks
and verifies that the private directory is still absent or still the same
directory. A completed request and result must remain identical through
these checks. Cancellation, newly appearing records or unresolved records
prevent confirmation. Existing installations require no staging directory.

```sh
sudo syswarden config install-wazuh-agent --approve-plan "${REVIEWED_SHA256:?}"
```

Keep the native package manager unchanged during the maintenance window.
The [installer](../../src/core/syswarden-cli/pkg/wazuhagent/native_linux_amd64.go)
compares the executable metadata before and after the package test and
during authorization under the lock. The guard checks its own observation
again after inspecting the service and policy. A replacement or metadata
change can stop installation even when the path stays the same. Access
time alone does not invalidate the observation. Investigate any concurrent
package update and preserve an existing request. The [#541 handoff tests](../../src/core/syswarden-cli/pkg/wazuhagent/manager_linux_amd64_test.go)
simulate both managers with sealed input. Metadata samples cannot establish
continuous custody or rule out changes after the last check.

Only this separate activation can dispatch a live install. Ordinary policy
activation, installation and reload cannot fulfill a pending request.
The native tool tests a sealed copy of the exact archive. A guarded process
checks the native lock and repeats the absence checks before live execution.
After receiving authorization, it repeats the service inventory under the
native lock, reopens the staging directory and verifies its identity, the
original request and the absence of a result before dispatch. A late alias
leaves the request pending. A later clean inventory does not make it safe
to replay the request. Follow the recovery procedure below.
The model trusts the kernel, native tools, approved vendor scripts and the
administrator. It cannot serialize unrelated privileged changes or prove
that a remote identity directory has no conflicting account.

## Inspect the outcome

For a matching registered agent, the command also queries
`wazuh-agent.service` once with a read-only `systemctl show`. On a first
installation this happens after recording the package result. An absent
agent preview uses only the mandatory loaded-unit inventory above. The final package, policy and
record checks must still succeed before the command displays the observation.

The [service check](../../src/core/syswarden-cli/pkg/wazuhagent/service_linux_amd64.go)
distinguishes `active/running`, `active/exited`, `inactive/dead` and
`failed/failed`. In particular, `active/exited` does not establish that
the agent process is running. For #541 the CLI also requires
`NeedDaemonReload=no` and `ControlPID=0`. A running unit must report
a valid main PID above 1. The other three states require a zero main
PID. If a change is pending, the manager cannot identify a running
process or the properties disagree, the observation is `unknown`.
The PID stays private. A single sample cannot verify the process image.
The regression `TestWazuhAmbiguousServiceDoesNotRepeatInstallation`
checks both package families through a later consistent observation.
An unavailable or untrusted tool, a timeout,
a different unit, a transition or ambiguous output gives `unknown`.
Skip this optional query and report `unknown` when 15 seconds or less
remain for observation and mandatory host verification. Refuse late
query results even if cancellation has not yet reached the caller.
Inspect the service independently on a booted host. No result authorizes
a restart, package retry, enrollment or policy change. The observation
stays out of recovery records and cannot establish service health, manager
connectivity or delivery. The [component checks](../../src/core/syswarden-cli/pkg/wazuhagent/service_linux_amd64_test.go)
simulate both the unit query and native actions.

An apparently successful package exit can still leave an unresolved
operation. Cancellation after dispatch may still leave a completed native
transaction. After native success the installer allows up to 30 seconds for
independent verification and recording even if cancellation was requested.
During the same invocation, the final package inspection must see the
same configuration file and parent directories as the first registered
observation. This applies to an existing agent and to a new installation.
Each inspection opens metadata descriptors for `/var/ossec`, its `etc`
directory and `ossec.conf` without following symbolic links. It rechecks
the names while all three descriptors are held. No configuration contents
are read. These identifiers stay out of the v1 outcome.

The comparison covers device, inode, owner, group and permissions for
all three entries. For the file it also checks link count, size and
modification and status change times. Reading a file or adding unrelated
directory entries can leave the observation valid. Replacing the outer
directory can block confirmation even when the file and its immediate
parent stay together. If this happens after installation, preserve both
records for review. The command does not retry the package action.

The [directory checks](../../src/core/syswarden-cli/pkg/wazuhagent/config_path_linux_amd64_test.go)
use a temporary filesystem tree and simulated package actions. They do
not demonstrate separate service identities or permissions on an installed
system. Two observations cannot establish uninterrupted custody or
authenticate configuration contents.

Inspect the records and package state before taking further action.

The installer holds each new record open and checks its contents
and file identity. Replacing the request with an identical copy can stop
dispatch. The installer rereads the request before writing the result and
checks the directory and both records after its final policy check.
These identity checks last for the current transaction. A later invocation
cannot establish the original inode from the saved bytes alone.
A changed request, result or directory can prevent confirmation
even when the package is registered. Preserve both the original and the
replacement for independent review. Never copy a receipt between hosts
or replay the approved request to reconstruct a missing file.

1. Preserve `agent-install-request.json` and `agent-install-result.json`
   in the private staging directory. They record intent and observed package
   state separately. They do not prove ownership or authorize removal.
2. On interruption, a missing or inconsistent result, or a native error,
   isolate the host and inspect package state and any running transaction
   before proceeding. Preserve the records and disk. Do not delete the
   request to retry. Recover from the verified pre-install backup in isolation
   and check existing services and package selections before a new review.
   Automatic rollback and in-place resumption are outside this implementation.
3. On success, check the exact package revision with `dpkg-query -W wazuh-agent`
   or `rpm -q wazuh-agent`. Inspect service state independently with
   `systemctl is-active wazuh-agent` on a booted system. Registration and a
   configuration file cannot prove service health or connectivity.
4. Verify manager compatibility and identity independently before separately
   authorizing enrollment through the vendor's protected process. Never put
   secrets in CLI arguments, logs or review output. No enrollment occurs here.
5. Clear **both** installation keys and review the policy again before
   deciding whether to activate log collection. Check both log inputs at the
   approved destination independently. Verify retention of administrator
   settings across reload, reboot and each removal path.

## Remaining acceptance

Earlier offline container trials on Debian 13 and AlmaLinux 10.2 exercised the real
vendor packages, refused changed input and replay, and stopped after a
forced interruption following durable intent. Native lock contention blocked
a competing install. These observations cover neither a booted VM nor a
live manager. They predate the loaded-unit check. The new
[manager tests](../../src/core/syswarden-cli/pkg/wazuhagent/manager_linux_amd64_test.go)
simulate systemd and the package actions. No row below grants release IVV acceptance.

| Issue | Contribution | Remaining work |
| --- | --- | --- |
| #222 | Record the opt-in deployment path and limits. | Complete milestone and LTS acceptance. |
| #223 | Require positive manager evidence and preserve existing loaded units. | Verify service and network behavior on booted hosts. |
| #224 | Bind a versioned request to an independently observed result. | Exercise record compatibility across released versions. |
| #230 | Check explicit approval, expiry and interrupted requests. | Demonstrate a verified restore and independent rollback. |
| #232 | Verify the vendor signatures and archive inventory offline. | Bind final evidence to the signed release chain. |
| #235 | Preserve earlier integration choices without granting installation. | Rehearse upgrades and recovery with existing agents. |
| #236 | Exercise the exact candidate against DEB and RPM packages. | Complete native IVV and protected release acceptance. |
| #267 | Distinguish vendor package staging from SYSwarden delivery. | Align public guidance with verified published assets. |
| #337 | Exclude archive and private channel descriptors from guard queries and refuse untrusted system tools. | Extend unprivileged tampering and restart trials. |
| #541 | Add explicit TOML selection, preview and first install. | Verify enrollment, connectivity, both inputs and separate uninstall, remove and purge after reload and reboot. |
