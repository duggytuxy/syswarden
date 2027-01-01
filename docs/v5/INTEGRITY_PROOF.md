# Verify a file integrity review offline

Development procedure for Linux AMD64. An investigator can confirm that a
signed statement matches an independently approved review without receiving
the monitored files or the journal. A separate local operation can reopen
the original publication and recover the same private explanation.

For an authorized local investigation, the separate
[private display](INTEGRITY_PAGE.md) requires the approved original inputs,
a fresh display grant and verified replay. The offline proof alone never
provides access to those observations.

## A file disappears during a restart

Consider the [synthetic review](../../src/core/syswarden-core/incident/testdata/integrity-missing.txt).
The monitor first saw a match. When it restarted it could no longer open
the selected file. The next comparison recorded one missing entry and a
scan-only signal. Both startup gaps, conflicting claims and an absent
source remain visible. Moving the file away and deleting it produce the
same absence at the approved path. Neither proves who changed it or when.

The [replay tests](../../src/core/syswarden-core/incident/integrity_changes_linux_amd64_test.go)
also replace an inode while preserving its content, change permissions,
and combine content and mode changes. Reconciliation retains the original
approved baseline in each case.

## Verify the redacted statement

The [verifier](../../src/core/syswarden-core/cmd/syswarden-integrity-verify)
is a source tool. It is not installed with the current release. Build from
a reviewed checkout with the project Go toolchain. Use a private working
directory and an ordinary user account.

```sh
umask 077
build_dir="$(mktemp -d)" || exit 1
GOMAXPROCS=2 go build -mod=readonly -p=1 -trimpath \
  -o "$build_dir/syswarden-integrity-verify" \
  ./src/core/syswarden-core/cmd/syswarden-integrity-verify || exit 1
```

Obtain the following two files through separate channels.

* **Trusted input.** The local evidence authority supplies `verification.json`
  for one authorized comparison. Verify its origin, audience, freshness and
  current revocation status independently. Store it privately with mode
  `0400` or `0600`, one link and ownership by the verifying user or root.
  It contains identifiers, expected commitments, public
  keys and the signed trust snapshot. Never accept this file from the
  sender of the proof.
* **Untrusted proof.** The sender supplies the binary `review.proof`.
  Preserve its exact bytes. No accompanying key, time or path can select
  the verifier's trust policy.

Run the following command in the same shell, with both inputs available
as distinct regular files. Redirection opens them read-only at offset zero.

```sh
"$build_dir/syswarden-integrity-verify" --trusted-fd=3 \
  3<verification.json <review.proof
```

The success line reads `Authentic redacted integrity statement. Completeness unknown.`
Only exit status zero confirms the redacted statement. A nonzero result
withholds the assessment. Check the original files, trusted clock, current
authorization and independent pins before retrying. Do not repair or
normalize supplied evidence. No network request is needed for verification.
An offline verifier cannot discover a newer revocation. Suspend use if the
trust history or the current time is uncertain.

## Prepare the independent verifier input

The evidence authority can prepare the private bytes for `verification.json`
from its own protected originals. Use
[IntegrityPublication.VerifierInput](../../src/core/syswarden-core/incident/integrity_proof_linux_amd64.go)
with the independently enrolled public trust and a resolver that authorizes
`ProvisionVerifier` for the intended recipient, revision and commitments.
Signing, display and private verification permissions alone cannot release
this input. The resolver must check current authority and revocation again
after replay. The evidence authority must authenticate the recipient and
protect delivery separately.

The [encoder](../../src/core/syswarden-core/capsule/integrity.go)
checks the signed trust snapshot. Replay reconstructs every commitment
before returning any bytes. Neither operation needs an incoming proof
or a private key. Preserve the returned compact JSON exactly, without
a trailing newline. It contains private identifiers and raw commitments.
Keep it separate from the proof and out of logs. If a commitment, grant,
snapshot or journal binding changes, withhold the input and repeat the
independent review. The [provisioning checks](../../src/core/syswarden-core/incident/verifier_input_linux_amd64_test.go)
exercise these failures against a signed monitor history. No file is
created or delivered automatically.

### Require every monitor receipt before provisioning

When the independent authority requires a full [scan audit](INTEGRITY_REVIEW.md#audit-the-window-around-a-live-comparison),
retain the original in-process history and leave `Evidence.Files` nil.
Authorize `ProvisionScanVerifier` for the recipient and every scan group.
Call [IntegrityPublication.VerifierInputForScans](../../src/core/syswarden-core/incident/integrity_proof_linux_amd64.go)
with this resolver, independent trust and the history. The resolver must
confirm authority again after incident replay and after checking all
monitor receipts. Keep this permission separate from `ProvisionVerifier`.
If any attempt is missing, withhold delivery and recover the evidence.

The [recipient test](../../src/core/syswarden-core/incident/scan_verifier_linux_amd64_test.go)
verifies the redacted statement using the same compact private bytes as
an independently reconstructed single review. The extra audit controls
provisioning locally. No new fields describe the scans to the recipient.
The redacted statement cannot attest to continuous observation, recipient
authentication or secure delivery.

### Check both transfers for a specific recipient

An offline application with independent local recipient authorization
can use [capsule.VerifyIntegrityDelivery](../../src/core/syswarden-core/capsule/delivery.go)
on the exact proof and compact private verifier input. This is a separate
library operation. The command above does not resolve a recipient grant.

1. Authenticate the intended recipient and obtain the approved recipient
   reference digest and both exact transfer digests from protected local
   state. Use lowercase SHA-256. A digest supplied alongside a received
   file cannot authorize it.
2. Hold both buffers under exclusive custody. The resolver must reconfirm
   the same recipient, permissions, current trust and digests before and
   after verification and supply trusted time on both calls. It receives
   no part of the proof or verifier input from the verifier.
3. Accept only a successful redacted report. A changed grant or buffer,
   noncanonical private JSON, invalid signature, backward clock or expiry
   withholds the report. Preserve disputed transfers privately and obtain
   fresh independent authorization.

The [delivery tests](../../src/core/syswarden-core/capsule/delivery_test.go)
check the final lookup and both exact transfers. They supply synthetic
recipient decisions. Installed authentication, protected distribution,
revocation availability and disclosure auditing still require validation.
No result establishes completeness of observation.

### Verify an offline delivery permit

Use the following mode when an independent local authority has authorized
both transfers for a specific account. Authenticate the recipient and
confirm the UID mapping in the verifier's user namespace. Keep that
mapping, the clock and the original files under protected custody through
exit. Never accept a permit from the sender of either transfer.

The local authority calls
[`capsule.EncodeIntegrityDeliveryPermit`](../../src/core/syswarden-core/capsule/delivery_permit_linux_amd64.go)
with an approved `IntegrityDeliveryGrant`, the local UID and an exclusive
end in Unix seconds. Set `Now` to the exact whole second when authority
begins. Use the shortest suitable interval within the 24-hour limit.
Supply the recipient digest and both file digests from independent state.
Keep the resulting compact JSON private with the same owner, mode and
link restrictions as `verification.json`. Preserve the exact bytes.

```sh
"$build_dir/syswarden-integrity-verify" --trusted-fd=3 --delivery-fd=4 \
  3<verification.json 4<permit.json <review.proof
```

Require exit status zero and the exact line
`Offline delivery permit verified. Authentic redacted integrity statement. Completeness unknown.`
The [command test](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/delivery_linux_amd64_test.go)
uses the real descriptor numbers. A missing permit, different UID, expired
interval or mismatched digest withholds success. Require this invocation
in the trusted launcher when delivery checks are mandatory. The ordinary
two-file invocation still checks only the statement.

The permit is a private local authorization record. Its authenticity
depends on the independent channel. The verifier checks the real and
effective UID, both digests and the validity interval before and after
proof verification. It cannot authenticate the person using a shared
account, detect UID reuse or discover a subsequent revocation. Suspend
offline use if authorization is uncertain. This invocation leaves no
audit record. Use the following mode when local recording is required.

### Record a private review before releasing the result

Have the trusted launcher open a dedicated private directory on a
filesystem supporting file and directory synchronization. The verifying
account must own the directory with mode `0700` and no extended access
or default POSIX ACL. Verify the directory and its parents independently.
The following command assumes that `private-reviews` is already
provisioned. Keep the same protected permit and inputs as above.

```sh
umask 077
"$build_dir/syswarden-integrity-verify" --trusted-fd=3 --delivery-fd=4 \
  --audit-dir-fd=5 3<verification.json 4<permit.json 5<private-reviews <review.proof
```

Require exit status zero and the exact line
`Offline delivery permit verified. Private review recorded. Authentic redacted integrity statement. Completeness unknown.`
The [local recorder](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/audit_linux_amd64.go)
creates a new `review-<attempt>.json` with mode `0600` for each verified
attempt. Its five private fields are the attempt ID, the recipient and
two transfer digests, and the UTC time of the check. It synchronizes the
file and directory, reads back the bytes and confirms the entry again
after the last permit check. Repeated verification creates separate
records. An existing name blocks creation.

A late refusal can leave a complete or partial record. Preserve it and
reconcile the attempt privately before retrying. Never infer delivery
from a record or fall back to an unaudited invocation on failure.
The [command tests](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/audit_linux_amd64_test.go)
check separate attempts, conflicts, changed bytes, links, permissions
and expiry. This local directory is writable by its owner. Protect it
from other accounts, manage capacity and arrange independent retention
if the owner is outside the audit trust boundary. Installed isolation,
crash durability and long-term retention require separate verification.

### Recheck a retained private review

Obtain separate permission to inspect the private record. Recover its
SHA-256 digest from a protected source that independently retained it
when the record was created. Never generate this reference from the
file under review. If the original pin is missing, preserve the record
and report that the review cannot be confirmed.

Use the same proof, trusted verifier input and permit. The original
permit must still cover this account and both transfers. Supply the
exact private record on descriptor 5 and its separate pin on descriptor
6. The pin contains 64 lowercase hexadecimal characters with no newline
or file name. Keep both files under the same restrictions as the permit.

```sh
"$build_dir/syswarden-integrity-verify" --trusted-fd=3 --delivery-fd=4 \
  --review-fd=5 --review-pin-fd=6 3<verification.json 4<permit.json \
  5<retained-review.json 6<protected-pin <review.proof
```

Require exit status zero and the exact line
`Private review matched the redacted statement. Delivery unconfirmed. Completeness unknown.`
The [reader](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/review_linux_amd64.go)
checks the compact five-field record within 512 bytes. It compares the
recipient and both transfer digests with the permit and verifies the
signed proof again. The recorded UTC instant must fall between signing
and the first current check, inside the permit interval. The permit and
trust must remain valid through verification.

The [replay tests](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/review_linux_amd64_test.go)
reject a different pin, added fields, disputed times and expiry during
verification. This read creates no new record. A matching record can
survive a late refusal in the original process. It cannot confirm output
or replace the required recording step for a new delivery. Independent
retention, authentication and revocation checks remain operational duties.

### Keep verifier inputs unchanged

All modes require distinct regular input files opened read-only at
offset zero. The verifier rereads the exact bytes before the final clock
sample and checks all descriptor metadata and offsets again afterwards.
It refuses to append a diagnostic or report through a regular file
descriptor referring to an input. Keep output separate from all inputs
when opening the files. A shell can truncate a redirected file before
the verifier starts.

The [descriptor checks](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/delivery_linux_amd64_test.go)
withhold a result after a changed buffer, a moved offset on any input or
a late mode change. Sampling cannot prove continuous custody. Installed
isolation and access by distinct kernel identities require separate tests.

The trusted verifier input, permit, retained record and digest file each
require a single link, ownership by the verifying user or root, mode
`0400` or `0600` and no extended POSIX ACL. Preserve a disputed file
and verify its provenance and access policy before proceeding. The
[private input tests](../../src/core/syswarden-core/cmd/syswarden-integrity-verify/review_custody_linux_amd64_test.go)
keep the same mode while adding a masked ACL to each synthetic input.
They also check moved offsets, additional links and output aliases.
These checks use one account and leave installed isolation unverified.

### Require a private audit before returning a report

For a recipient workflow requiring a committed review, call
[capsule.VerifyAuditedIntegrityDelivery](../../src/core/syswarden-core/capsule/delivery.go)
with the same inputs and resolver plus a protected recorder. The recorder
receives a fresh attempt identifier, the recipient and two transfer
digests, and the trusted UTC check time. Store these fields privately.
Default JSON encoding deliberately emits an empty object. Grant access
to this record independently of access to the redacted report.

The recorder must reject duplicate attempts, commit the exact record and
return its acknowledgement only after confirmed storage. Return an error
on uncertainty. The verifier checks the acknowledgement and refreshes the
grant, both buffers and the time once more before releasing the report.
A late refusal can leave a committed record. It records a successful
verification before release and cannot prove delivery. Reconcile uncertain
records privately before retrying. Do not bypass the recorder on failure.

The [audit tests](../../src/core/syswarden-core/capsule/delivery_audit_test.go)
use an in-memory recorder. They check a stale acknowledgement for the
same transfers, changed records, storage refusal and withdrawn authority
after recording. Installed durable storage, recipient authentication
and recovery still require independent validation.

## Issue a proof from the protected originals

1. Recover the [approved baseline](INTEGRITY_BASELINES.md), complete private
   selection, [journal anchors](JOURNAL_EXPORT.md), comparison event, source
   inventory, relationship pins and available supporting records. Follow
   the [historical review](INTEGRITY_REVIEW.md) procedure. Do not derive a
   selection or expected state from the incoming proof.
2. Use [IntegrityPublication.Prepare](../../src/core/syswarden-core/incident/integrity_proof_linux_amd64.go)
   to reconstruct the proposed commitment. Review it independently for
   this audience. A revision identifies one authorized disclosure. Change
   it when the audience, pins or grant change. A new revision requires a
   new signature. The disclosure interval is at most 24 hours. Its end
   rounds down to a whole Unix second and is exclusive.
3. Enroll a dedicated signing key for the node epoch and
   `capsule.IntegrityScope(selectionSHA256)`. Apply the [evidence key
   custody rules](EVIDENCE_CAPSULE.md#dedicated-evidence-hierarchy).
   Sign the exact `IntegritySnapshotSigningMessage` with the offline root.
   Provision the expected root and snapshot digest independently. Keep the
   evidence root and leaf separate from each other, the operator, journal
   and optional package witness. Separate enrollment must also exclude
   release, response and transport credentials.
4. Supply a trusted resolver to `IntegrityPublication.Sign`. It must check
   the current authorization for `SignRedacted`, including access to the
   private originals. The signer replays the approved comparison and checks
   the grant again before signing and before returning the bytes. A
   supplied package witness must verify. Without a witness the review
   cannot infer a package association.
5. For offline assessment use the verifier above or `capsule.VerifyIntegrity`.
   For private access use `IntegrityPublication.Verify` with a separate
   `VerifyPrivate` decision. The latter authenticates the proof before
   opening the journal and rechecks authorization before and after replay.
   Only a successful private result supplies the frame and digest for
   the CLI and terminal adapters. Discard both on expiry or revocation.

The local resolver must use protected state and trusted time on every call.
Do not mutate inputs during a call. A lost grant, changed pin or clock
rollback fails the operation. Neither operation advances a checkpoint,
changes a baseline or authorizes a response.

### Keep the original journal pair stable

Obtain private read custody of the journal directory before calling
`Sign`, `Verify`, `VerifierInput` or `Page`. Each operation checks the directory, segment and
checkpoint metadata before the first authorization lookup and again after
each lookup. These checks do not open the files. Private verification and
display authenticate the proof before opening the journal for replay.
The [offline verifier](#verify-the-redacted-statement) needs no such access.

Replacing a file with an identical copy can invalidate the operation even
after a successful replay. A rejected operation releases no capsule, report,
frame or digest. Preserve both originals and replacements privately. Resolve
custody and current authority again before starting a fresh operation. Do
not use the failure to infer corruption or a failed signature. Directory
changes unrelated to the selected pair can also interrupt a review.

The [replacement tests](../../src/core/syswarden-core/incident/integrity_continuity_linux_amd64_test.go)
exercise every lookup during signing, verification and display. Metadata
checks cannot detect every change between samples. Keep the underlying
lease throughout, including for a [multi-page review](INTEGRITY_HISTORY_REVIEW.md).

For a joint history, pair or [replacement review](INTEGRITY_HISTORY_REVIEW.md#follow-one-incident-across-a-replacement),
check key roles across the entire selection. Rotation within a role is
allowed. For example, an evidence signer in the first window cannot serve
as the trust root for a later proof. Both proofs may verify individually
while the joint review refuses them. The
[disclosure checks](../../src/core/syswarden-core/incident/integrity_replacement_linux_amd64_test.go)
also withdraw the grant and replace an earlier checkpoint at the final
lookup. Neither case releases a partial result. Only the original
redacted statements support offline verification. No directory binding,
comparison history or native assessment enters the signed format.

## Wire and verifier inputs

The [format](../../src/core/syswarden-core/capsule/integrity.go) is fixed at
449 bytes. The domain `syswarden/integrity-evidence/v1` and a zero byte
precede an eight-byte big-endian payload length. The 313-byte payload
contains the signing time, an 88-byte key grant, revision, two disclosure
times, the redacted marker and six commitments. SHA-256 of the payload
and a 64-byte Ed25519 signature over the entire preceding frame follow.
Each pin uses the length-prefixed commitment construction of the
[response format](EVIDENCE_CAPSULE.md#canonical-v1-bytes). The integrity
trust domain is `syswarden/integrity-evidence-key/v1` followed by a zero
byte. Response signatures do not authorize an integrity proof.

| Pin, in wire order | Independent source |
| --- | --- |
| Selection | Authorized incident plan, scoped identity, signer, checkpoint and selected comparisons |
| Journal | SHA-256 of the canonical receipt from the same locked read as the private window |
| Baseline | Protected digest of the signed approval record |
| Event | Exact comparison reference in the authenticated journal |
| Frame | SHA-256 of the nine-line review's compact JSON bytes |
| Inputs | Sorted commitments to supplied claims, typed supplemental records and any verified package witness |

Reordering the same claims leaves the proof unchanged. A duplicate changes
the inputs commitment even when the displayed counts stay identical.
The binary statement omits raw paths, identifiers, private keys, review
text and raw input digests. Its time, revision and cryptographic commitments
can still link observations. Keep both files private.

The trusted file uses compact Go JSON encoding with no trailing newline.
Its fields, in order, are `schema` (`syswarden.integrity-verifier.v1`),
`expected` (the independently approved `capsule.IntegrityCommitment`) and
`trust` (the current `capsule.Trust`). Use the declared Go field order and
encoding for nested fields. The file is limited to 8,192 bytes. Both signing
and verification must fit the disclosure, key and snapshot intervals. A
new snapshot assessed after the signature requires a new proof.

## Reproduce the checks

These tests generate their own synthetic inputs and ephemeral signing keys.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  -run '^Test(BoundWindow|Integrity|PublishedIntegrity|TextGolden|VerifyComparison)' \
  ./src/core/syswarden-core/journal ./src/core/syswarden-core/integrity \
  ./src/core/syswarden-core/incident ./src/core/syswarden-core/capsule \
  ./src/core/syswarden-core/cmd/syswarden-integrity-verify \
  ./src/core/syswarden-cli/pkg/incidentreview \
  ./src/core/syswarden-tui/pkg/investigation
```

## Remaining acceptance

| Issue | Exercised here | Still required |
| --- | --- | --- |
| #225 | Single locked read, exact receipt, reopen, tamper and budget checks | Installed crash, storage pressure and retention campaigns |
| #226 | Approval replay, mode changes, same-content replacement and substituted evidence | Full native ownership and root-boundary matrix |
| #227 | Missed changes during restart, missing paths, scan-only signals and unchanged baseline | Installed scheduling, package activity and overflow campaigns |
| #228 | Exact incident frame and matching CLI and terminal examples, including contradictory claims | Installed end-to-end readers and broader incident agreement |
| #232 | Bounded redacted capsule, offline command and separately authorized private replay | Production trust provisioning, export integration and independent review |

The result authenticates a historical statement. Evidence completeness,
actor attribution and current enforcement remain unknown. Release IVV
requires separate evidence for the exact release candidate.
