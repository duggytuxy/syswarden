# Retirement of external abuse reporting

This is the v5 implementation record for [#252](https://github.com/duggytuxy/syswarden/issues/252).
The affected destination is AbuseIPDB. Reporting has no supported activation
path in this candidate. Removal covers the client, asynchronous delivery,
report-specific cache, retry and rate controls, calls from detection and ban
logging, CLI setup and reload, effect previews and terminal lookup links.
Local events and independently configured webhook notifications remain.
See the [operator procedure](CONFIGURATION_LIFECYCLE.md#retiring-historical-reporting-settings)
for dry run, migration, key revocation, stored originals and rollback.

The [Debian migration comparison](DEBIAN_MIGRATION_REVIEW.md) screens
retained logs and v5 configuration exports. Verify actual network behavior
separately during native testing.

## Input ownership

- A historical flat import recognizes and discards the two former settings.
  A retained original can still contain the old credential. Keep it private
  and inactive. Never include it in a new report or support bundle.
- Modular cleanup accepts the original integration table with the typed
  selection and credential fields. It validates all files before publication,
  removes only the recognized entries and compares the decoded remaining
  policy. This includes dotted fields inside an inline integrations table,
  even when an unrelated entry separates the two fields. Review the
  remaining integration settings after a restart. Unrelated keys with the
  same leaf name belong to their owners.
- The core discards the retired table before exposing runtime settings.
  Historical templates with an empty key and disabled selection remain
  recognizable for comparison. Neither a template, environment variable,
  configuration query nor an editor import can enable reporting.
- The new CLI implements explicit migration on the installed modular root.
  A v4 updater cannot acquire this capability retroactively. An updater
  calling the new finalization logic verifies the installed candidate before
  cleanup. Keep native approval, lifecycle checks and operator activation
  separate. A successful finalizer test does not authorize an online upgrade.

## Refusals and recovery

Use the same trusted tool and paths to finish an interrupted older conversion
before changing binaries. Preserve the original transaction and its pinned
digests. Resolve pending native, firewall, WireGuard, removal or configuration
work through its owning workflow. Do not delete recovery markers, approvals,
creation receipts or extended attributes to force migration.

A dedicated SSH module cannot be repaired by the reporting migration.
An ambiguous key, unsupported document, file replacement, unverified
ownership or a protected migration receipt requires separate review.
Preserve the source and use the corresponding owner or recovery procedure.
A refusal leaves removal incomplete.

For #252, migration keeps the original file open through each exchange
and checks its creation attribute again after the lifecycle checks.
If a recovery record appears on the original under its temporary name,
the writer stops and attempts to restore that file while the exchange
pair still matches. Keep the record and original private. Check which
copy is active and resolve the older migration before trying again.
Do not strip an attribute to resume cleanup. The
[late ownership regression](../../src/core/syswarden-cli/config/reporting_retirement_test.go)
uses synthetic records on the master file and a user module. It cannot
exclude a change after the final check or prove installed recovery.

For #252, run the dry run without modular environment overrides.
Before exchanging any file, both review and migration validate the
combined TOML policy in memory. The check substitutes every proposed
replacement in the normal merge order and reads unchanged modules too.
An invalid setting in a separate module can prevent a clean restart even
if the edited file is valid. The refusal omits configuration values.
Inspect the affected settings privately, preserve the original inputs
and repeat the dry run after correction. The regression
`TestRetiredReportingValidatesProjectedRestart` covers an invalid port
in edited and unchanged modules and a reload after correction. This
check neither activates the policy nor verifies live enforcement.

The v4.02.8 integration template also selected HA with empty authentication
inputs. For this historical state the restart check runs the same
read-only compatibility checks as CLI inspection on the proposed clean
files. Retirement changes only the retired entries. A separate ordinary
load can then persist the eligible HA correction. An operator-owned HA
selection in `99-user.toml`, partial authentication or an incomplete
BunkerWeb table can block this correction. Preserve those inputs and
resolve the ambiguity before retrying. The
[`TestRetiredReportingWithHistoricalHADefault` regression](../../src/core/syswarden-cli/config/reporting_retirement_test.go)
checks synthetic credentials, repeated cleanup, inspection and CLI reload.
It does not establish a successful boot or service restart.

The migration checks again for modular environment overrides after each
lifecycle check. An override appearing before or just after exchange can
invalidate the reviewed TOML settings. Cancellation also stops the current
edit. If the exchanged pair still matches, the writer restores the original
file. Keep it private, remove the override from the migration process and
start a new review. `TestRetiredReportingRechecksRestartInputs` verifies
these refusals and a subsequent clean reload using synthetic inputs.

An explicit retry after the last exchange still checks the complete
installed configuration, including the merged settings needed for a
restart. A missing root, a modular environment override, an invalid
setting or unresolved lifecycle work can stop the retry even when every
retired entry is gone. Resolve the reported condition and repeat the
dry run. The retry leaves clean files and the active snapshot in place.
`TestRetiredReportingRevalidatesCleanRetry` covers the interruption,
retry and subsequent reload.

Each replacement is atomic for one file. An interruption can leave a mix
of cleaned and historical modules. Recheck the current policy and rerun
the dry run and explicit migration. Clean files are left in place.
If a private exchange stage remains, treat it as potentially sensitive.
Compare its identity and contents against the independently retained original
and the active file. Keep any ambiguous pair private for recovery. A file
name does not establish ownership or authorize deletion.

The migration checks both configuration directories again before and
after each exchange. Only the exact temporary name created by the current
edit is excluded. Its identity and bytes are checked separately. Another
stage can stop publication or trigger rollback of the current file while
earlier edits remain in place. Preserve both the live state and any
additional stage for independent review. The [migration tests](../../src/core/syswarden-cli/config/reporting_retirement_test.go)
simulate an interrupted restore during each phase and recheck the active
settings after separate recovery. They cannot exclude changes between
observations or verify effective firewall behavior on an installed system.

An ordinary CLI load checks for these stages before compatibility
normalization and again before replacing its in-memory policy. On refusal,
the process reports a degraded load and keeps its last valid snapshot.
Read-only inspection remains available for diagnosis. Resolve the stage
separately and reload the active files. A new process cannot recover an
earlier process's in-memory snapshot.

An unresolved stage also blocks opening an ordinary TOML edit, preparing
a proposal and publishing a reviewed edit or a validated user override.
The writer checks both directories before staging and around the exchange.
It excludes only its own verified temporary file. A late refusal can leave
an edit intent that needs separate recovery. Preserve the active file,
private stages and any intent. Reconcile their origins before retrying,
then prepare a new proposal. A refused publication consumes its approval.

Resolve any remaining protected inputs before reviewing activation.
Keep rollback originals and operator archives outside active configuration.

## Inventory and verification

| Location | Why a match may remain |
| --- | --- |
| CLI and core configuration retirement readers | Exact historical field recognition for discarding, rejecting or removing former inputs. The runtime has no reporting client. |
| v4.02.8 fixtures, embedded v4.02.8 and v4.10.4 defaults, compatibility tests | Input provenance, migration and comparison against the original byte sequences. |
| v4.10.1 through v4.10.4 IVV impact records | Historical paths from the original release inventory. Preserve their bytes. |
| Retirement tests, native fresh-configuration probe and inventory checker | Negative controls for disabled settings, obsolete names, alias handling and disallowed clients or links. |
| These notes and the migration guide | Identify the affected provider so the administrator can revoke the old credential. |

The generic abuse risk category, rate counters and legacy filter fixtures are
unrelated to the removed provider. No reporting-only Go module is required.
For a clean source checkout and a separately verified, unpacked package run
the following checks. Set `PAYLOAD` to the inspected package root.

```sh
python3 -B scripts/ci/retired_reporting_inventory.py
python3 -B scripts/ci/retired_reporting_inventory.py --bin-dir "${PAYLOAD:?}/opt/syswarden/bin"
python3 -B -m unittest discover -s scripts/ci -p 'retired_reporting_inventory_test.py'
go test -count=1 -run 'TestRetiredReporting|TestReportingRetirement|TestConfigMenuRefusesImported' ./src/core/syswarden-cli/config ./src/core/syswarden-cli/cmd
go test -count=1 -run 'TestRetiredReporting|TestHistoricalReportingSelection' ./src/core/syswarden-core/config ./src/core/syswarden-core/logger
```

The inventory reports file names, counts and digests. A recognition string in
a core or CLI binary needs comparison with the source and verified build.
The lexical check cannot establish call reachability or inspect compressed
archives. For both identities inspect the DEB control and data members,
RPM headers, scriptlets and payload, and APK control and data members.
Compare the three executable digests in every package to the build from the
reviewed revision. Check hooks, defaults, generated configuration, completion
and assets independently. Record unsigned laboratory artifacts separately
from protected release artifacts.

Use the [private package inventory](PACKAGE_DELIVERY_REVIEW.md#private-snapshot)
to compare each reviewed export with its approved tree and binary hashes.
Keep the extraction evidence, including controls and headers, independently.
The [archive comparison](PACKAGE_ARCHIVE_REVIEW.md) checks each inspected
tree against the actual members, including DEB and APK hooks and the raw
RPM main header. It rejects a partial export even if its digest was
approved separately. A byte comparison cannot establish runtime behavior.

The [archive restore check](PACKAGE_ARCHIVE_RESTORE.md) repeats this
comparison for every retained version. The archive and export readers
both screen DEB and APK controls, the binary RPM header and data files,
including defaults, install helpers and assets. They check known markers
in the original input and after each of at most two passes over slash,
hexadecimal, Unicode and percent escapes. This includes a URL nested
in a quoted setting. The same check applies to private configuration
exports and logs from restart and recovery. A match at any step stops
review without printing the input. Preserve the exact bytes for hashing.
The [inventory tests](../../scripts/ci/retired_reporting_inventory_test.py)
cover synthetic nested settings, logs, defaults and installation hooks.
The three pinned product executables
retain their separate binary checks. A retired telemetry path at the
package root or below a directory stops review even when the file is
empty. The readers cannot interpret shell code, decode arbitrary
encodings or establish that a hook ran.

## Trace a synthetic value through both cold restores

For #252 add `--reporting-fixture` to a [signed Debian baseline or paired
review](DEBIAN_SIGNED_REVIEW.md). Use this only in an isolated laboratory
with synthetic v4 settings. Before collecting evidence, set the historical
test credential to the literal prefix `syswarden-retired-fixture-` followed
by the candidate's full 40-character lowercase commit ID. Never supply
a real credential. Independently confirm the historical setting was
enabled and actually received this value. Preserve existing evidence.

The original configuration and both cold restore copies must each
contain the value exactly once. The reader checks the eight stage logs,
four v5 configuration exports and 24 packet records for the bare value
even without a setting name. It checks the original input and up to two
layers of escapes for plain text, contiguous hexadecimal and standard
or URL-safe Base64. A Base64 field may wrap the value with other bytes,
as when a JSON export encodes a whole event. The reader does not join
split fields or recursively decode Base64.
Require `reporting_fixture_exports_screened` equal
to 36. A missing control or a match stops review without quoting the
record. Keep any failed evidence private.

This comparison cannot detect arbitrary transformations, observe every
output or prove that a service read the historical setting. Verify the
installed service, actual rollback, effective local protection and
outbound traffic independently.

## Outbound traffic and acceptance

Use an isolated network namespace with synthetic v4 credentials. Prove
the observer sees local DNS and HTTP port traffic before and after the test.
Exercise startup, installation, reload, update, detection, ban logging,
shutdown and a second start after migration. Require retained local events,
no former destination or credential in output and no reporting request.
Exercise disabled and enabled legacy input, protected files, retries and
unchanged unrelated configuration. The logger regression additionally
intercepts the Go resolver and HTTP transport with positive controls.

Record the tested paths explicitly. A component test with controlled
dependencies does not demonstrate a full installed lifecycle. The signed
artifact inventory, installed upgrade and rollback, persistence of effective
unrelated protection and release IVV remain separate acceptance evidence.

## Screen the build before packaging

The [source and build reader](SOURCE_REVIEW.md#compare-a-second-build)
checks each pinned executable before reading its Go metadata, including
the baseline, trial and return in a compiler exercise. A forbidden client
or destination stops review even when the binary matches its approved
digest. Only the CLI and core may retain recognized migration strings.
The paired report counts matches per executable without quoting the
bytes. Reconcile each count with the reviewed migration paths. A lexical
match cannot establish whether a code path executes. Keep the separate
package inventory, installed configuration and outbound traffic checks.

Repeat this screen on both static Alpine exports with `--static-apk`.
Include the compiler trial and return when evaluating a toolchain.
The [combined mirror check](PACKAGE_ORIGIN_REHEARSAL.md#compare-the-mirror-with-two-builds)
links each profile's counts to the executable bytes in both package
identities. Investigate even a matching pair if either copy contains
a forbidden marker. A clean native PIE pair cannot cover the Alpine files.

In the [signed Debian comparison](DEBIAN_SIGNED_REVIEW.md#bind-paired-builds-to-the-signed-migration),
compare `rebuilds.migration_matches` for `pie` and `static-apk` with the
reviewed sources. The counts apply to each matching pair, without doubling
the total for the repeat. A forbidden marker in either profile blocks a
result even when the Debian history itself is clean. Preserve historical
v4 configuration bytes for the two separate cold restore comparisons.
