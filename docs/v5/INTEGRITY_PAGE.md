# Read a verified file comparison after a monitoring gap

A directory was moved while the monitor was watching it. After the
operator restored the directory and restarted the monitor, the comparison
matched the approved baseline. Was the directory unchanged throughout?
The comparison cannot answer that question. Read the invalidation and
incomplete scan counts alongside the result.

The [recovery test](../../src/core/syswarden-core/incident/integrity_location_linux_amd64_test.go)
exercises both a match and a change after that interruption. It reopens
the historical review even when the location has disappeared again.
The report describes one selected comparison. It cannot certify the
current filesystem or authorize a change to it.

## Interpret the nine lines

The [synthetic example](../../src/core/syswarden-core/incident/testdata/integrity-review.txt)
describes one content change, two stale signals and conflicting claims.
The [second example](../../src/core/syswarden-core/incident/testdata/integrity-missing.txt)
shows a missing file and one scan-only signal.

| Lines | Question | Interpretation |
| --- | --- | --- |
| 1 and 2 | Is this the requested history? | Compare both full digests with the authorized incident and selection. They are private correlation identifiers. |
| 3 | What was observed? | Read the comparison sequence, match or drift and any verified package association. Unknown does not identify an actor. |
| 4 and 5 | What changed? | Missing entries are separate. A present file can be replaced and have both content and metadata changes. Do not sum those categories. |
| 6 | Was coverage interrupted? | Count stale, overflow, invalidated, scan-only and incomplete observations over the selected journal window. These counts do not measure gap duration. |
| 7 and 8 | Which claims are unresolved? | Retain opposing, stale and partial reports. Missing claims and missing sources describe different limits. |
| 9 | What can I conclude? | The review is historical. Clock quality is unknown. A hypothesis is not evidence that a response ran. |

## From a signed statement to an authorized display

This Linux AMD64 development path has three separate responsibilities.
A trusted local integration must supply the authority and the protected
inputs. The source reader starts no monitor, service or network client.

1. The evidence authority resolves the original [approval and journal
   window](INTEGRITY_REVIEW.md#prepare-independent-inputs) and the
   [redacted proof](INTEGRITY_PROOF.md#issue-a-proof-from-the-protected-originals).
   Retain the original bytes. Authenticate the expected proof digest,
   trust snapshot and root independently of the sender.
2. The access authority authorizes `DisplayPrivate` for exactly one
   audience, proof and review revision. It resolves
   `incident.IntegrityPageGrant` on each call. Check current membership,
   revocation and key policy each time. Bind the audience in `ScopeSHA256`,
   the approved proof in `ProofSHA256`, and the exclusive audience
   deadline in `ValidUntil`. The embedded permit binds the complete
   comparison, approval, events and trust material. Signing or verifying
   a redacted statement alone grants no permission to display the page.
3. The [publisher](../../src/core/syswarden-core/incident/integrity_page_linux_amd64.go)
   calls `IntegrityPublication.Page` with the proof, resolver and trust.
   It checks authority before verifying the proof, after verification,
   after replay and before delivery. The same replay produces both the
   original nine-line commitment and the typed review. Refuse on any
   mismatch, lost journal, clock rollback or authority change.

The [private page](../../src/core/syswarden-core/contracts/v5/integrity_page.go)
is at most 2,048 bytes. Its display window lasts at most 90 seconds from
the post-replay reading, clipped to the earliest audience, commitment,
snapshot validity or freshness deadline. `At` and `Until` are Unix seconds.
The deadline is exclusive. This interval bounds disclosure, not the age
of the event. The page carries no filenames, proof bytes, signing keys,
raw claims or baseline contents. Treat the page and its digest as private.

## Run the standalone reader

Build the source tool in a private directory on Linux AMD64 with the
project Go toolchain. It is not part of the current installed commands.

```sh
umask 077
build_dir="$(mktemp -d)" || exit 1
GOMAXPROCS=2 go build -mod=readonly -p=1 -trimpath \
  -o "$build_dir/syswarden-triage" \
  ./src/core/syswarden-tui/cmd/syswarden-triage || exit 1
```

The authorized launcher supplies two distinct, stable regular files.
Use one link each, owner root or the reviewing user, mode `0400` or
`0600`, read-only descriptors at offset zero and a trusted private
directory with no links in the path. Do not accept a grant provided by
the page sender. The reader checks the open files. The launcher owns
path selection, revocation and independent distribution of the grant.

* Standard input carries the exact compact `syswarden.integrity-page.v1`
  page returned by the publisher.
* Descriptor 3 carries the separate grant, at most 1,024 bytes. Encode it
  as compact Go JSON without a trailing newline. In order, the keys are
  `Schema` with value `syswarden.integrity-page-grant.v1`, `Scope`,
  `Selection`, `Revision` and `SHA256`. Use the authorized audience and
  selection digests, the approved positive integer revision and the
  publisher's independently delivered page digest in lowercase hex.
  Never compute the trusted value from the submitted page.

With both inputs provisioned and current, run this in the same shell.
Use a private terminal. Do not redirect over an existing file.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --integrity \
  3<integrity-grant.json <integrity-page.json
```

Require exit status zero and all nine lines. Discard partial output.
A failure needs a fresh review of the inputs and current authorization.
Fleet grants, layer filters and coverage mode cannot be combined with
this selection. The reader does not authenticate a proof independently
or recall already displayed output. The static examples are expired.

## Keyboard and interruption behavior

The [terminal component](../../src/core/syswarden-tui/pkg/investigation/integrity_page.go)
uses one view per audience. A trusted event loop calls `Replace` with
the authorized bytes and independent pins. Use a strictly increasing
revision for each new delivery. Up and Down or k and j move through
logical lines. Home and End select the first and last. Resizing preserves
focus. At 80 columns by 24 rows the component wraps at word boundaries
and shows both digests. Smaller windows show only a resize prompt.

Call `Invalidate` on revocation or disconnect and repaint on expiry,
including when idle. Discard the view on logout. The caller retains the
revision floor across restarts. A rejected update clears the previous
review. To recover, recheck the original approval, journal, current
authority and proof, then issue a new display revision. Never extend a
page by changing its timestamps. The standalone command prints text
once. It does not launch the interactive event loop.

## Reproduce the checks

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  ./src/core/syswarden-core/contracts/v5 \
  ./src/core/syswarden-core/journal \
  ./src/core/syswarden-core/integrity \
  ./src/core/syswarden-core/capsule \
  ./src/core/syswarden-core/incident \
  ./src/core/syswarden-core/cmd/syswarden-integrity-verify \
  ./src/core/syswarden-cli/pkg/incidentreview \
  ./src/core/syswarden-tui/pkg/investigation \
  ./src/core/syswarden-tui/cmd/syswarden-triage
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^BenchmarkIntegrityNavigation$' \
  -benchtime=4000x ./src/core/syswarden-tui/pkg/investigation
```

The benchmark measures cached navigation and line construction at three
terminal sizes. It excludes journal access, cryptography, transport and
terminal I/O. It cannot establish the product regression budget.

## Remaining acceptance

| Issue | Point checked here | Still required |
| --- | --- | --- |
| #223 | Authority owners, display limits and failure handling | Full resource budgets and independent boundary review |
| #224 | Canonical typed page and shared historical example | Other schema migrations and installed consumer parity |
| #225 | Reopen and verify a signed window, refuse a missing journal | Native loss, storage pressure and retention |
| #226 | Reject a different approved baseline for the same recovery | Installed ownership and root boundary matrix |
| #227 | Directory loss, restart, later match and later drift | Native overflow, package activity and sustained reconciliation |
| #228 | Compare the same incident and opposing claims with the original review | Live correlation and installed readers |
| #232 | Separate proof, private audience and display grants | Operational key custody and export privacy validation |
| #234 | Keyboard focus, expiry and three terminal sizes | Integrated event loop and accessibility review |
| #255 | Nine-line standalone investigation, independent of fleet filters | Live L2 to L7 workflow, latency and prolonged workload |
| #337 | Refuse altered, linked and replaced local inputs | Installed identity, permissions and native enforcement matrix |

These are component results. Protected release IVV remains open.
