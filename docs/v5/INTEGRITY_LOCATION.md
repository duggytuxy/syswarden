# When an approved directory moves

A service keeps a directory open while it compares files to an approved
baseline. An administrator moves that directory and creates another one
under its former name. Reading the old descriptor still works. Even a
perfect match on that descriptor says nothing about the replacement.

The Linux AMD64 development components can now require the original
directory to remain at its enrolled name and check every enrolled directory
between it and a trusted descriptor. No collector, scheduler, policy migration
or installed command is enabled.

## Choose the boundary

Use descriptor-only `NewSession` and `NewMonitor` when the trusted object is
the directory itself. If the entry under a trusted parent matters, select
both bound constructors below. When that parent's own name matters,
[enroll the full path](#enroll-the-full-path). A failed check must never
trigger an automatic fallback to a shorter path or a descriptor alone.

1. Independently enroll the parent and child. Protect the mapping of root
   ID to parent identity and one exact child name. Verify the parent
   descriptor, mount namespace, filesystem and current authorization before
   use. The signed [baseline](INTEGRITY_BASELINES.md) already covers the
   root ID, child identity and file selection. It does **not** sign the
   external parent mapping. Revoke active sessions and monitors if that
   mapping changes. Do not construct it from the candidate directory.
2. Pass the parent descriptor and private
   [`Location`](../../src/core/syswarden-core/integrity/location_linux_amd64.go)
   to [`NewBoundSession`](../../src/core/syswarden-core/integrity/bound_session_linux_amd64.go).
   Supply the same independent authority, predecessor, journal and cursor
   as for an ordinary approval. Call `Propose`, review the exact document
   and obtain the operator signature before `Approve`. Resolve authority
   again on each call. The session owns its descriptors. Copies share the
   challenge and closing any copy discards a pending proposal.
3. Persist an acknowledged decision and its exact original bytes using the
   existing protected commit procedure. Supply the verified approval and
   current journal cursor to
   [`NewBoundMonitor`](../../src/core/syswarden-core/integrity/monitor_linux_amd64.go).
   Resolve the current head for every `Poll` or early `Reconcile` and follow the
   [scan budget](INTEGRITY_RECONCILIATION.md#coverage-budget).
   Keep the journal outside the monitored tree. Close both components even
   after a refusal. The caller retains its parent descriptor and journal.

Each bound component holds the original child and a duplicate parent
descriptor. Lookups use one canonical relative name under that parent with
no symlink, magic link or mount crossing. Checks compare device, inode,
owner, group and mode. An ambiguous lookup fails closed. A concurrent change
to directory metadata during the check can also invalidate the observation.

## Enroll the full path

Suppose the approved directory is `group/settings/approved`. Someone moves
`group` aside, creates a new `group` and puts the original `settings` tree
back under it. The approved path, inode, files and immediate parent can
all match. The independently enrolled identity of `group` detects the move.

Start from an independently trusted directory above `group`. Protect the
following `LocationChain` as one private policy. Each entry must carry the
`RootID` of the approved scope. Resolve each `Parent` from trusted enrollment
before opening the session or monitor.

| Entry | Parent identity | Name | Expected directory |
| --- | --- | --- | --- |
| 0 | Trusted directory | `group` | Entry 1's parent |
| 1 | Original `group` | `settings` | Entry 2's parent |
| 2 | Original `settings` | `approved` | Signed scope's root |

Use `NewChainedSession` and `NewChainedMonitor` with that descriptor and
chain in place of the single parent and location above. The approval
and journal procedures stay the same. The signed record still covers the
root and selection. Protect the chain separately and stop both components
if enrollment changes. Never populate a missing entry from the current
filesystem during recovery.

- Supply 1 to 16 single names. The joined relative path can occupy up to
  512 bytes including separators. Apply the
  [capture rules](INTEGRITY_BASELINES.md#capture-boundaries) to each name.
  Empty chains fail.
- Each component keeps one duplicate of the starting descriptor and one
  descriptor per enrolled name. Allow two further temporary descriptors
  during path checks. Budget separately for file reads and watch setup.
- Every lookup starts at the trusted descriptor. The component checks
  intermediate names before and after resolving the approved directory.
  The monitor repeats these checks even on idle polls and early scans.
  Watches cover the selection under the approved root. Keep polling on
  schedule even when no notification arrives.

The [signed recovery test](../../src/core/syswarden-core/incident/integrity_chain_linux_amd64_test.go)
records a match at sequence 4. A changed parent yields stale, invalidated
and incomplete signals at 5 through 7. After independent restoration and
restart, another stale signal precedes drift at 9. An authorized
[history](INTEGRITY_HISTORY_REVIEW.md) retains all four intervening reports.
The reports alone cannot identify which directory moved or when the file
changed. The test also rejects reuse of the earlier matching file rows.

## Check directory attributes

A change to the default access control list (ACL) of a directory can
affect permissions inherited by future files. Its inode, owner, group,
mode and all selected files can still match. To detect this change, require
[`LocationPolicy`](../../src/core/syswarden-core/integrity/location_attributes_linux_amd64.go)
for approval **and** monitoring.

1. During trusted enrollment, call `InspectDirectoryAttributes` on each
   independently verified directory descriptor with its expected identity.
   Use the same privileges and attribute visibility as the intended reader.
2. Protect the chain and all digests together. Set `LocationPolicy.Chain`
   to the enrolled chain. For the example above, `XAttrsSHA256` contains
   four digests in order. Start with the trusted directory, followed by
   `group`, `settings` and `approved`. Each digest uses the
   [existing attribute encoding](INTEGRITY_BASELINES.md#wire-format-and-verification).
   The signed v1 baseline and historical approvals remain unchanged.
3. Call `policy.NewSession` and `policy.NewMonitor` with that policy and
   the trusted starting descriptor. Require it again after restart.
   A missing digest, failed read or visible attribute change invalidates
   the binding. Stop and review the original enrollment before recovery.
   Never fall back to identity checks alone or learn new digests on retry.

Each location check opens one directory at a time for reading through its
held descriptor. It reads visible attribute names and values, including
visible ACLs and security labels. Allow up to 64 names, 8 KiB of names
and 64 KiB of values per directory, with 256 KiB combined per check across
the chain. Budget for repeated checks during a scan. These checks cover
the enrolled directories up to and including the approved root.
[Descendant enrollment](INTEGRITY_BASELINES.md#enroll-the-directories-beneath-a-monitored-root)
can additionally cover selected subdirectories at capture time. Hidden
attributes remain outside both checks.
The caller still controls enrollment, reader privileges and policy changes.

## Require one trusted owner for live capture

For an installation that assigns the entire monitored selection to one
trusted account, supply its independently verified canonical decimal UID
in [LocationPolicy.OwnerUID](../../src/core/syswarden-core/integrity/capture_policy_linux_amd64.go).
Use `"0"` for root. The empty string retains the existing mixed-owner
policy. Keep the UID with the protected location and attribute pins.
Apply the policy to both approval and monitoring, including restart.

The trusted starting directory, enrolled chain and approved root must
match that owner and deny group and other writes. Each capture checks
those conditions on every present intermediate directory and selected
file beneath the root before reading any selected content. Approval
refuses an unsafe selection. A monitor records an incomplete comparison
when a descendant fails this check. Preserve that interruption, verify
ownership independently and reconcile again after authorized recovery.
A missing entry still follows the ordinary repeated absence checks.
The component changes no permissions and grants no exception for a
package update.

The [private fixture](../../src/core/syswarden-core/integrity/capture_policy_linux_amd64_test.go)
uses a live open notification to check that an unsafe second path blocks
the first read. It also checks approval transfer and recovery. This
component test uses one local identity. Verify the deployed account,
filesystem access rules, privileged attributes, service confinement and
separate unprivileged identities independently. The policy does not attest
to the owner at the time of a historical signature.

### Require private read-only files

For static files intended to have exactly mode `0400`, also set
`LocationPolicy.PrivateReadOnly`. A trusted `OwnerUID` is mandatory.
The directory rules above still apply. The mode check covers every
present selected file, including special permission bits, before the
first content read. Do not select this option for files requiring
owner writes, execution or shared reads.

The [read-only test](../../src/core/syswarden-core/integrity/selection_policy_linux_amd64_test.go)
uses a live open notification to confirm that one mode `0600` file
blocks the whole proposal. It then verifies approval at mode `0400`
and an incomplete scan after write access returns. Verify the expected
permissions independently before reconciling again. The component
never changes modes. This check cannot prevent an owner from changing
permissions, revoke open descriptors or establish service isolation.
Installed tests with distinct kernel identities remain necessary.

## Handle loss of coverage

| Point | Result | Operator response |
| --- | --- | --- |
| Open | An unexpected parent, name, child or root ID prevents use | Verify enrollment independently. Never enroll the current entry just because it is present. |
| Proposal or approval | A detected loss consumes the challenge and stops the session | Preserve the predecessor and the refusal. Start a new session only after independent verification. |
| Poll, including an idle poll | The monitor stops. No file rows, comparison digest, package attribution or next deadline are released | Preserve any acknowledged cursor. A lost directory cannot establish a missing file or a match. |
| Journal interruption | The audit may contain a prefix of the signals. An audit failure releases no usable position | Stop, preserve the original bytes and reconcile the [journal](JOURNAL_STORAGE.md) against the independent checkpoint. Never guess the next cursor. |
| Reopening | A replacement cannot inherit approval. Restoration cannot revive a stopped monitor | Revalidate every enrolled identity, the approval and journal position. Start a fresh monitor and poll immediately. |

After a detected move, a successful audit records `fim_stale`,
`fim_invalidated` and `fim_incomplete`. A bounded drain also preserves an
overflow signal. Scan-only operation remains visible. The next complete
comparison can report a match or drift. A [historical review](INTEGRITY_REVIEW.md)
of the same signed window retains the gap in either case. None of the loss
records can stand in for a comparison.

All monitor modes reject a first observation earlier than the signed
proposal. The approval deadline limits the signing decision. It does not
expire an accepted baseline. This lower bound does not establish the
latest trustworthy time across boots.

## Reproduce the checks

Use a private temporary directory on a supported local filesystem as an
ordinary account. The tests use synthetic files and temporary journal
segments. They do not modify an installed service.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  -run '^Test(Bound|Location|IntegrityLocation)' \
  ./src/core/syswarden-core/integrity ./src/core/syswarden-core/incident
```

The [approval checks](../../src/core/syswarden-core/integrity/bound_session_linux_amd64_test.go)
move a directory before or during a capture, including simultaneous file
drift. The [poll checks](../../src/core/syswarden-core/integrity/bound_monitor_linux_amd64_test.go)
also move it during a notification drain, with a pending overflow or while
notifications are unavailable. A simulated clock isolates the exact deadline.
The [early scan checks](../../src/core/syswarden-core/integrity/reconcile_linux_amd64_test.go)
reserve five seconds for scheduling and I/O, preserve the original deadline
for idle polls and still report a late start.
The [capacity checks](../../src/core/syswarden-core/integrity/location_recovery_linux_amd64_test.go)
limit the real journal to zero, one, two or three additional frames and
compare the persisted bytes with the independently encoded prefix.
The [chain checks](../../src/core/syswarden-core/integrity/location_chain_linux_amd64_test.go)
exercise the length and depth ceilings, descriptor lifetime, symlinks,
ancestor replacement during approval and polling, mode changes, early
reconciliation and a full journal before the last loss report.

The [directory attribute checks](../../src/core/syswarden-core/integrity/location_attributes_linux_amd64_test.go)
change visible attributes during approval, an idle notification drain and
a scheduled comparison. They require a new monitor after restoration and
preserve the gap. The default ACL case reports a skip if the temporary
filesystem returns `EOPNOTSUPP` on initial ACL setup. Such a run provides
no native ACL evidence. The user attribute and refusal tests still run.

## Remaining acceptance

| Issue and owner | Tested boundary | Still required |
| --- | --- | --- |
| [#225](https://github.com/duggytuxy/syswarden/issues/225) Journal | Exact recorded prefixes after reaching segment limits | Device failures, retention and power loss during synchronization |
| [#226](https://github.com/duggytuxy/syswarden/issues/226) Baseline | Original approval, independent ancestor pins, visible directory attributes and refusal during movement | Protected enrollment, native ownership and mount boundary matrix |
| [#227](https://github.com/duggytuxy/syswarden/issues/227) Monitor | Invalidation on detachment or attribute changes under the stricter policy, deadline rescan, restart and clock floor | Installed scheduling, kernel queue loss and native package activity |
| [#228](https://github.com/duggytuxy/syswarden/issues/228) Incident review | [Signed window](../../src/core/syswarden-core/incident/integrity_location_linux_amd64_test.go) retains loss across later matches and drift | Installed readers, export parity and live source correlation |
| [#337](https://github.com/duggytuxy/syswarden/issues/337) Local protection | [Substitution tests](../../src/core/syswarden-core/integrity/location_linux_amd64_test.go) with a fixture owner able to modify temporary entries. Independent sibling contents survive. | Separate unprivileged identities, installed packages, MAC controls, reboot and unrelated service checks |

Protect enrollment, the starting descriptor and its ancestry. The caller
must also protect the interval between the final check and durable commit.
Sampling cannot detect every move followed by restoration between checks.
A held descriptor prevents inode reuse during its lifetime only.
Historical verification cannot prove continuous coverage or current
filesystem state. Release IVV remains open.
