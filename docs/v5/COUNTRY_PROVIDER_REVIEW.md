# Reviewing an optional country provider

**Issue #453 remains open.** The Linux AMD64
[offline preview](../../src/core/syswarden-cli/pkg/geoip/maxmind_linux_amd64.go)
takes synthetic, already decoded country records. The embedded IPverse
allocation snapshot remains the only provider used by the firewall. No
setting, package, update job, database, credential or network access is
required by this review.

## Country decisions

An allocation country can differ from a network's inferred location.
Suppose the operator allows France and blocks Germany. A network located
in France and registered in Germany contributes only to the French allow
set. If its located country is missing, neither set gets that network.
The preview counts such omissions separately for IPv4 and IPv6. Registration
and representation never replace a missing `country.iso_code`.

A missing country does not establish that traffic will pass. The effective
result still depends on the active rules. VPNs, proxies, mobile networks and
changes in attribution can produce unexpected results. An operator needs
to review address coverage changes, unknowns, exceptions and access recovery
before switching providers.

## What the review checks

`PreviewMaxMindCountryPolicy` takes one generation, an explicit policy and
a time in UTC Unix seconds. A failure returns a zero result for both directions.
A successful preview contains canonical prefixes, the candidate edition,
build time, age and digests. It makes no claim about downloaded or active
state. Its result has a separate type from the embedded firewall selection.

| Input | Provisional review rule |
| --- | --- |
| Edition | Require an exact match to `GeoLite2-Country` or `GeoIP2-Country`. |
| Age | Reject a future build and any age at or beyond the supplied deadline. The maximum review window is seven days. |
| Country lists | Allow up to 1,024 ASCII bytes per direction. An empty string disables one direction. Reject empty policies and countries present on both sides. |
| Records | Accept uppercase ISO 3166 alpha-2 codes or absent fields. Reject unknown nonempty codes, including in unselected records. |
| Networks | At most 500,000 per family before selection and 300,000 per family per direction afterwards. |
| Coverage | Require both address families for every requested country. This conservative rule can reject a legitimate single-family allocation. |

The reader sorts a private copy and rejects duplicate or overlapping networks
across the whole generation. The [existing public-prefix checks](../../src/core/syswarden-cli/pkg/geoip/geoip.go)
reject host bits, default routes, IPv4-mapped aliases and any overlap with
special-use space. This preview also confines IPv6 to `2000::/3`. The
local review below rejects unsupported aliases and requires an exact
match to the reviewed disjoint records.

The generation SHA-256 covers the edition, build epoch, supplied database
SHA-256 and every sorted network with all three country fields. A caller
must independently pin that generation. The policy SHA-256 binds the
generation, freshness limit, normalized country lists and ordered output
for both directions. The preview alone cannot verify that the supplied
source hash matches a real file, establish publisher identity, prove
complete traversal or confirm an account's entitlement.

To check a saved preview, call `preview.Revalidate(generation, policy,
reviewedAt, now)` with independently retained inputs and the original
review time in UTC Unix seconds. This recomputes the selection, checks
the current expiry and compares the original age, provenance, counters,
country lists and ordered prefixes. Editing a list while retaining its
original digest fails the check. Success returns a new copy with the
current age. A clock rollback before the review or any mismatch discards
both directions. The caller still has to protect the inputs and clock.

## Compare a local file with a saved review

For #453, [`CheckLocalMaxMindSource`](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64.go)
can compare a private local file with the database digest in a validated
country projection. Supply an independently trusted open directory,
the original `MaxMindReview`, a generation-specific deletion limit and
a UTC clock returning Unix seconds. Keep the directory open and the
review immutable during the comparison.

The provisional check accepts only a directory owned by the effective
user with mode 0500 or 0700. It opens `GeoLite2-Country.mmdb` or
`GeoIP2-Country.mmdb` for reading according to the reviewed edition.
The file must have the same owner, mode 0400 or 0600, one link and a
nonzero size of at most 64 MiB. A symbolic link, mount crossing,
replacement, changed content or permissions, clock rollback or expired
review withholds the entire result. Preserve shared files and permissions
on refusal. The reader never writes the database or configures an updater.

The [metadata reader](../../src/core/syswarden-cli/pkg/geoip/metadata_linux_amd64.go)
checks the same open file before returning any result. Its supported
subset requires a direct format 2.0 metadata map in the last 128 KiB,
an IPv6 tree for dual-stack review, and records of 24, 28 or 32 bits.
The declared node count must leave room for the zero separator and data.
The edition and build epoch must match the reviewed projection exactly.
A matching file digest cannot override a mismatch. Duplicate fields,
pointers, unsupported layouts and malformed metadata stop the comparison.
Keep the active policy and obtain a supported, independently verified
input. Do not edit the database to pass this check.

For #453, the [tree reader](../../src/core/syswarden-cli/pkg/geoip/tree_linux_amd64.go)
also walks the exact bytes covered by the file digest. It compares all
prefixes in address order with the generation digest, including networks
outside the selected countries and those without a location. IPv4 uses
the subtree below 96 zero bits. Neither a changed registered country nor
a changed represented country can escape comparison, even though neither
determines the allow or block decision.

The supported test format uses direct outer maps up to 128 bytes containing
only `country`, `registered_country` or `represented_country`, each with
one `iso_code`. Fields may be absent. Multiple prefixes can point to
one record. Unreachable nodes, cycles, invalid offsets and data outside
referenced records stop review.

For #453, repeated names, two-letter codes and nested country maps can
use a single backward MMDB data pointer. The reader accepts all four
offset widths. It rechecks each target against an earlier direct field
boundary in file order, independent of the order of the prefixes.
This second check needs one additional bit per data byte, at most 8 MiB
under the database size limit. A self reference, forward pointer,
pointer to another pointer, wrong type or changed projection stops review.
The [synthetic tests](../../src/core/syswarden-cli/pkg/geoip/tree_linux_amd64_test.go)
include both editions, all three node widths and pointer boundaries.
Outer map pointers, metadata pointers and additional vendor fields
remain unsupported. Validate licensed inputs separately.
Do not convert or trim a vendor file to bypass these restrictions.

The only supported shared subtree is the exact IPv4 root reached after
96 zero bits. A reference to that same node at `::ffff:0:0/96`,
`2001::/32` or `2002::/16` contributes no extra prefixes. These
special-use ranges stay outside both policy directions. A reference
at a different depth or to another internal node stops review. The
file digest still covers every reference. Verify each file against
its own independently approved generation.
`TestMaxMindCountryTreeChecksIPv4Aliases` uses synthetic files for
both editions and all three supported record widths.

`TestMaxMindCountryChecksPinnedFileMetadata` exercises the three record
widths. `TestMaxMindCountryTreeBindsEveryRecord` compares synthetic
dual-stack trees with independently supplied records. Both include
invalid examples with matching file digests.

Compare the returned database and policy digests with the independent
review. The remaining seconds reflect the earlier freshness or deletion
deadline at the last clock sample. The
[component tests](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64_test.go)
use synthetic bytes. Publisher authentication, testing with licensed
vendor files, path selection and verification under a publication lock
remain open.

## Compare a change from the embedded provider

Use [`CompareEmbeddedMaxMind`](../../src/core/syswarden-cli/pkg/geoip/switch_linux_amd64.go)
with the independently saved embedded allow and block selections, the
candidate review and its deletion limit. Use `Select("")` for a disabled
direction. The comparison rebuilds both selections from this release's
embedded snapshot and checks the same normalized country choices, snapshot
identity and ordered prefixes. Review any policy or snapshot change separately.

Inspect the number of addresses added to and removed from each set and
family. Counts are exact decimal strings, including for large IPv6 ranges.
Splitting a /24 into two /25s leaves coverage unchanged. Moving a /24 from
allow to block removes 256 addresses from one set and adds 256 to the other.
The local `Transitions` field counts addresses moving directly from allow
to block and from block to allow, separately for IPv4 and IPv6. These
counts are subsets of the totals above. If a /24 leaves allow and a
different /24 enters block, both totals still change by 256 but the direct
transition count is zero. Partial intersections count only the shared
addresses, even when the new database splits a range. A reviewed return
to the embedded provider reverses the direction of each transition.
The comparison leaves stored policy and signed evidence unchanged.

An empty or single-family embedded allocation can also gain coverage.
These counts say nothing about actual traffic, exceptions or active rules.
The shorter of the freshness and retention windows limits the reported
remaining time. A refusal returns no counts or policy identity.

## Check required public access

Before a provider switch, refresh or recovery, use
[`CheckMaxMindProtectedAccess`](../../src/core/syswarden-cli/pkg/geoip/access_linux_amd64.go)
on the proposed target. Supply the original `MaxMindReview`, its independent
deletion limit, the required public ingress prefixes and the current UTC
Unix time in seconds. Include every public administrator and recovery
source that must pass this country layer. Use a /32 or /128 for a single
address. Supply 1 to 4,096 disjoint public prefixes with no host bits.

The check revalidates the target and refuses any intersection with its
block selection. If country allow is enabled, the union of its prefixes
must cover every required address. An unlocated address outside that
union fails the check. With only blocking enabled, unlocated addresses
do not match a country block. Splitting a range across adjacent entries
is valid if coverage stays complete.

On success, compare the policy and required network digests with the
private review. The latter covers `syswarden.maxmind-access.v1` and
the numerically sorted canonical prefixes, each on its own LF-terminated
line. The shorter of freshness and retention determines the remaining
seconds. A refusal returns no digest or time. Preserve current policy,
check both families and resolve conflicts before proceeding.

The [synthetic tests](../../src/core/syswarden-cli/pkg/geoip/access_linux_amd64_test.go)
cover both editions. This check grants no exception and leaves the
firewall unchanged. Verify private routes, explicit exceptions, ASN
composition and actual access separately.

## Bind local bytes to required access

For #453, use [`CheckLocalMaxMindAccess`](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64.go)
when checking a local database against an approved access review. Keep
the approved `RequiredSHA256` independently of the current list. Supply
it with the complete list, retained review, deletion limit, trusted
directory and UTC clock. Reordering the list is harmless. Omitting a
previously approved network stops the check even if every remaining
network still has coverage.

Compare the returned database, policy and required network digests with
the independent review. Checking access and reading the file both consume
time from the original review window. A clock rollback, expiry or changed source
withholds all results. The [local fixtures](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64_test.go)
use synthetic bytes for both editions. This comparison cannot attest
the MMDB decoder, grant an exception or verify connectivity.

## Recheck a proposed local switch

For #453, retain both embedded selections, the approved target policy
digest and the required network digest independently. Also pin the
original review time (`TargetReviewedAt`) and exclusive deletion deadline
(`TargetDeleteBy`) in UTC Unix seconds. Supply these to
[`MaxMindSwitchPlan.CheckLocal`](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64.go)
alongside the trusted directory, candidate review, retention limit,
required networks and UTC clock. A new freshness limit changes the policy
digest even if the country choices and local database stay the same.
A repeated review or changed deletion deadline can leave that digest
unchanged. Either change requires a new plan. Respect an earlier deletion
deadline immediately, even while the new plan awaits review.

The comparison rebuilds both embedded selections and checks protected
access before reading the file. The reported coverage changes and local
source identity share one remaining lifetime. Expiry or a changed file
withholds both results. Preserve current protection and review the changed
inputs together before retrying. The [synthetic switch tests](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64_test.go)
cover both editions. This step cannot identify live rules or activate a
provider.

## Review a return to the embedded provider

Use [`MaxMindReturnPlan.CheckLocal`](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64.go)
with separate approval of the source policy, original review time, source
deletion deadline, both embedded selections and the complete required
network digest. The current local bytes must still match within the
freshness and retention limits.
Both providers must preserve required ingress. A network allowed by
location can be blocked by allocation.

The comparison counts address gains and losses from the local projection
to the embedded snapshot. Its lifetime applies to the local source.
A refusal returns no partial results. The reviewer cannot switch providers,
prove live protection or extend permitted retention.

## Limit direct policy changes during a switch or return

For a review with movement limits, call `CheckLocalWithLimits` on a
`MaxMindSwitchPlan` or `MaxMindReturnPlan`. Provide separately approved
`CountryTransitionLimits` for the direction under review. Set the four
ceilings explicitly using canonical unsigned decimal strings. The maximum
is the size of the address family. Empty values are invalid.

| Field | Addresses counted |
| --- | --- |
| `AllowToBlockIPv4` and `AllowToBlockIPv6` | Previously allowed addresses that become blocked. |
| `BlockToAllowIPv4` and `BlockToAllowIPv6` | Previously blocked addresses that become allowed. |

Use `"0"` for every ceiling to withhold the comparison on any direct
move. A ceiling of `"256"` permits exactly one /24 worth of moves or
less in that direction. Reaching the limit is allowed. A return must
be evaluated in its own direction. Keep reviewing additions and removals
separately because an address can leave both lists.

The bounded review retains file, expiry and protected access checks.
A refusal returns no source identity or partial comparison. Passing the
checks gives no activation permission. These limits are inputs to the
offline review API and do not change the active country configuration.

### Apply movement limits between retained databases

Use `MaxMindRefreshPlan.CheckLocalWithLimits` for a normal refresh and
`MaxMindRecoveryPlan.CheckLocalWithLimits` for an expired baseline or a
rollback. Both plans measure the current selection against the proposed
target. A move of 65,536 IPv4 addresses from allow to block consumes
the forward allowance. Reverting that change needs a separately approved
block-to-allow allowance. Prefix splits with identical membership consume
neither allowance. Review the separate addition and removal counts too.

The comparison requires both retention deadlines, the selected database,
the protected ingress set and the original review dates. A limit does
not extend the comparison period or grant permission to use an expired
baseline for filtering. The ordinary comparison methods report the four
movement counts locally without applying ceilings.

## Compare a database refresh

Use `CompareMaxMindRefresh` with two independently pinned `MaxMindReview`
values under the same edition, maximum age and normalized selections.
Both must still be fresh when compared. The next database needs a different
digest, a later build and a review time no earlier than the first.

Inspect added and removed entries separately for IPv4 and IPv6 in each
direction. Moving a prefix from France to Germany can remove an allow
entry and add a block entry under the same policy choices. A split can
change prefix counts without changing the address set. These are counts
of entries, never address or traffic estimates. Compare the returned
policy digests with both records. A refusal returns no partial counts.
Changes to edition or policy require a separate review.

For retained records, use [`CompareRetainedMaxMindRefresh`](../../src/core/syswarden-cli/pkg/geoip/recovery_linux_amd64.go)
with one independent deletion limit for each generation. Keep both inputs
immutable throughout the comparison. The reader checks both limits before
reviewing any records and reports exact address gains and losses alongside
the prefix counts. For example, splitting an IPv6 /32 into two /33s adds
two entries and removes one, with zero addresses added or removed.

Read the two remaining times separately. The comparison ends when either
generation reaches its freshness or deletion deadline. The target's own
window can last longer. If the previous database must be deleted in one
second and the target in three, with both builds fresh throughout, the
two windows have one and three seconds left respectively. Neither interval
grants retention rights or establishes which policy is active.

For #453, use [`MaxMindRefreshPlan.CheckLocal`](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64.go)
to check a forward refresh against a local target file and required public
access. Keep both policy digests, original review times, exclusive deletion
deadlines and the complete required network digest independently. Supply
both retention limits, the two retained reviews, the required networks
and a trusted UTC clock.

The comparison charges the access check and file read to both windows.
If the earlier one closes, the reviewer withholds all results even if the
target is still fresh. Keep existing protection in place and review the
expired generation separately. The [local refresh tests](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64_test.go)
use synthetic files. They cannot establish live access or authorize an update.

### Require a verified return path before a refresh

Use [`MaxMindRoundTripPlan.CheckLocal`](../../src/core/syswarden-cli/pkg/geoip/reversible_linux_amd64.go)
when the previous local database must remain a usable rollback target.

1. Hold separate, private directories for the retained and staged files.
   Obtain the two policy reviews, retention deadlines and the complete
   required ingress list independently.
2. Bind a forward refresh and a distinct rollback approval in reverse
   order. Set the four movement ceilings independently for each direction
   and specify a positive minimum number of seconds needed for return.
3. Check both local databases and both directions under one clock.
   A changed file identity, missing copy, invalid access projection,
   reversed clock or insufficient time withholds the entire result.

For example, an exclusive rollback deadline ten seconds away and an
eight-second minimum leave at most two seconds for both reviews. Three
seconds of work would leave only seven, so keep the current policy and
request a new review. Earlier freshness or deletion cutoffs take priority.
A successful result records the check time and exclusive deadline. It
grants no retention extension, performs no installation and does not
demonstrate live reachability.

## Review a recovery without renewing a database

For retained inputs use [`CompareRetainedMaxMindRecovery`](../../src/core/syswarden-cli/pkg/geoip/recovery_linux_amd64.go).
Supply a separate `MaxMindRetentionLimit` for each generation in order.
Bind the exact reviewed generation digest to the earliest applicable
deletion deadline for its database, derived records and private recovery
copies. Obtain these limits independently before accessing retained data.
For a local refresh, retained recovery or return to the embedded data,
compare each applicable deadline against the original plan. A shorter
or longer deadline requires a new review even when the comparison still
fits the revised window. Observe the earliest applicable deadline while
resolving a discrepancy. A new review cannot extend retention rights.
The component cannot establish the license terms or enforce deletion.
The underlying `CompareMaxMindRecovery` checks policy and freshness alone.

The recovery plan pins both policy digests in order and the original review times
(`PreviousReviewedAt` and `TargetReviewedAt`). The digests omit these
times. Recording them separately prevents a matching edit to the reported
age and review time from changing the apparent order. The UTC interval
starts no earlier than the later review. The exclusive deadline
cannot exceed target expiry, seven days from the previous build or either
deletion deadline. If the approved interval exceeds a retention limit,
obtain a new review. The comparison never silently shortens the plan.

| Mode | Required evidence |
| --- | --- |
| `replace_expired` | Start at or after baseline expiry. Recheck the old data at its original valid review time for comparison only. Require a later build, reviewed no earlier than the baseline and still fresh now. |
| `rollback` | Require an older build reviewed no later than the current one. Recheck both at the present time. An expired rollback target is ineligible. |

Both modes preserve the same edition, country selections and age limit.
Read `Changes` for added and removed prefixes. For exact address counts,
inspect `AllowIPv4`, `AllowIPv6`, `BlockIPv4` and `BlockIPv6` on the
recovery result. The decimal counts run from the previous policy to the
target, including when rolling back to an older build. For example, a
split into two prefixes covering the same IPv6 range changes the prefix
counts but adds and removes zero addresses. A country reassignment can
remove addresses from one direction and add them to the other. Do not
sum the two directions to estimate distinct addresses. These totals
describe country selection alone, before ASN or local exceptions.

Inspect the age of the previous build,
remaining seconds on the target and the plan's separate deadline. For
example, if the previous copy must be deleted in one second and the target
in two, the comparison window lasts at most one second. Even a fresh target
has at most two seconds left. A successful comparison returns no installable
sets. It cannot establish which generation is active, prove approval or
extend retention.

### Check the local recovery target

For #453, use [`MaxMindRecoveryPlan.CheckLocal`](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64.go)
to compare both retained projections and inspect the target file in one
operation. Supply the trusted open target directory, both reviews and
deletion limits in order, and the complete required public ingress list
with its independently approved digest. The same target must cover that
list under the allow policy without intersecting the block policy.

The file check must start and finish before the plan deadline. For example,
if the plan has three seconds left and the target has eight, a two-second
review leaves one second on the plan and six on the target. An expired
plan, a backward clock step or a changed target file suppresses both the
source identity and the comparison. Preserve current protection and obtain
fresh evidence before retrying. The [synthetic cases](../../src/core/syswarden-cli/pkg/geoip/source_linux_amd64_test.go)
exercise replacement and rollback for both editions. Only the target file
undergoes traversal. The previous projection still requires independent
evidence. Source authentication and atomic activation remain open.

## Reproducing the component checks

From `src/core/syswarden-cli`, use the
[synthetic tests and benchmark](../../src/core/syswarden-cli/pkg/geoip/maxmind_linux_amd64_test.go)
and the [recovery cases](../../src/core/syswarden-cli/pkg/geoip/recovery_linux_amd64_test.go).

```sh
GOMAXPROCS=2 go test -p 1 ./pkg/geoip -run '^TestMaxMindCountry'
GOMAXPROCS=2 go test -p 1 ./pkg/geoip -run '^$' -bench '^BenchmarkMaxMindCountryPreview$' -benchmem
```

The benchmark starts with decoded records and measures only preview time
and allocations at 1,024 and 32,768 networks per family. Real database
sizes, peak import memory, traversal time and nftables transaction costs
remain unmeasured.

## Decisions required before activation

1. Review edition-specific account, entitlement, attribution, redistribution,
   retention and deletion terms for databases, derived sets and private
   backups. Keep vendor data and credentials out of distributions and CI.
   The preview window confers no retention rights.
2. Design separate explicit TOML modes for administrator-managed read-only
   MMDB import and optional `geoipupdate`. Verify paths, permissions, source
   authentication, redirects, download bounds, locks and binary traversal.
   Preserve shared resources and the standard-list-only installation profile.
3. Require an operator-approved change preview. Show downloaded, validated
   and applied identities separately. Revalidate under the publication lock
   and commit both directions atomically with ASN rules, exceptions and
   administrator access intact. Refuse an incomplete first deployment.
4. Keep current protection through transient errors within an approved
   lifetime. Require a reviewed replacement or explicit rollback before
   expiry. Keep activation unavailable until deletion deadlines and
   protection continuity can both be met. Test interrupted and concurrent
   updates, failed apply, restart and rollback.
5. Verify independent BunkerWeb decisions and cache ownership, feed and HA
   regressions, and native install, upgrade, reload and reboot. Test CLI
   uninstall, native remove and purge separately on supported paths.
   Complete operator documentation, changelog and protected IVV review
   before claiming acceptance.
