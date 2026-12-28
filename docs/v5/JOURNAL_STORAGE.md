# Bounded Linux journal segment storage

Status: inactive WP03 component for v5.00.0, following the reviewed
[frames](EVENT_JOURNAL.md) and [checkpoint verifier](JOURNAL_CHECKPOINT.md).
The core `journal` package now performs real file I/O, ownership checks,
cooperating-process exclusion and synchronized append. It has no production
consumer. The current stable release remains v4.10.4.

## Storage and authority boundary

The caller supplies an independently trusted, already opened directory. The
component does not provision that directory, resolve its ancestors, establish
node membership or create an authority from a path name. Provisioning must
exclude untrusted ancestor replacement and choose a suitable local filesystem.
Directory ownership must match the effective UID, with exactly mode 0700 and
no special permission bits. Files must be regular, owned by the same effective
UID, mode 0600, with one link and no special bits. Metadata failures never
trigger chmod, chown, unlink or an attempt to take ownership.

Names are exactly `segment-` followed by 32 lowercase hexadecimal digits and
`.swj`. Names carry no security authority. New creation is exclusive; an
existing name is never replaced. Opening existing history requires a valid
independently authorized checkpoint and exact content verification as well as
the ownership checks. A filename, digest or private mode alone is insufficient.

Descriptor-relative operations use no-follow and close-on-exec flags. Existing
entries are checked before opening; nonblocking/no-controlling-terminal flags
avoid special-file blocking or terminal attachment, followed by descriptor and
directory-entry checks. Symlinks, hard links, special files, unsafe modes and
entry/descriptor identity mismatches are rejected. The API retains its own
descriptors; the caller must not close the supplied descriptor concurrently
with the constructor, but may close it once construction returns.

A fresh open file description on the directory holds an exclusive nonblocking
`flock` until `Close`. It deliberately does not use `dup`, which would share
lock ownership. The lock excludes other cooperating readers/writers in this
directory. It is advisory, local coordination, not HA fencing or protection
against an uncooperative process with the same UID or root. See Linux
[flock semantics](https://man7.org/linux/man-pages/man2/flock.2.html).

## Append and acknowledgement

Every constructor requires explicit byte and frame ceilings, bounded by 8 MiB
and 1,024 frames. Existing file size is checked before allocation. Each append
checks remaining capacity before writing. A full segment returns `ErrFull`;
the writer never silently evicts a record, rotates or retries a write.

After verifying the committed prefix, the writer asks the filesystem of the
open segment for available space. It budgets the next complete frame, a
checkpoint, one directory block and the 8 MiB recovery reserve. The same
free inode floor as rotation applies. This check uses space available to
an unprivileged process. It cannot reserve the space, detect every quota
or prevent an allocation error after the check. A failed capacity query
stops the append before a write. A subsequent write failure still requires
recovery even if the capacity check succeeded.

[Append accounting and explicit rotation](JOURNAL_EXPORT.md) track the outcomes
of submitted calls and check the retained directory before a new segment.
The caller still owns queue bounds, upstream loss reporting and provisioning
across directories. `CreateSegment` alone does not enforce a directory budget.

`CreateSegment` synchronizes the new empty file and then its parent directory
before returning a writable handle. Linux file `fsync` alone does not establish
directory-entry persistence; see [fsync semantics](https://man7.org/linux/man-pages/man2/fsync.2.html).
A creation failure preserves any newly created file for explicit inspection.
Retrying with the same name will not overwrite it.

### Restore capacity before creating a segment or checkpoint

Space can disappear while another filesystem user writes elsewhere, even
with the journal directory locked. Immediately before creating a segment,
the writer checks the available blocks for its configured maximum size,
the maximum checkpoint bundle, one directory block and 8 MiB for recovery.
Before creating the pending checkpoint it checks again, without charging
for the existing segment. Both checks use the locked directory descriptor,
the rotation inode floor and the same read-only filesystem check.

If either check returns `ErrStoragePressure`, no new entry was created.
Restore capacity outside the journal. For a refused checkpoint, retry on
the same still-open frozen handle with the original authenticated inputs.
This does not reopen the segment for appends. If the caller closed the
handle, as in a failed staged import, reconcile retained evidence separately.
Rotation can also refuse an earlier directory check with `ErrFull`. Reading
an existing publication does not require write capacity. An unavailable
capacity reading stops creation with `ErrUnsafeStorage`. Once checkpoint
creation is attempted, treat
`ErrCommitUncertain` as a recovery case and inspect retained artifacts.

### Check the live writer

`CreateSegment` refuses both a pending and a final checkpoint for the chosen
name before it creates a file. Even an empty replacement could otherwise
complete a retained, signed empty segment. A symbolic link occupies the name
even if its target is absent. Preserve the entries and obtain an independent
recovery decision.

Call [`VerifyWriter`](../../src/core/syswarden-core/journal/segment_linux.go)
with the exact acknowledged cursor before relying on an active writer.
Under the same mutex as `Append`, it checks the handle, position, private
directory, file and both checkpoint names. It reads and hashes the entire
acknowledged prefix once and repeats the metadata and name checks. The
operation adds no frame or append counter. A full segment can still have
an intact prefix. Check capacity separately and retain exclusive use.

| Result | Response |
| --- | --- |
| `ErrConflict` | Another position is current. Stop the consumer and resolve the trusted cursor independently. |
| `ErrSealed` or `ErrClosed` | The handle cannot support active observation. Verify the handoff before using another writer. |
| `ErrStoragePressure` | No frame was written. Preserve the observation externally, restore capacity and recheck the original cursor before a deliberate retry. |
| `ErrChanged` | Preserve the evidence. A failed storage check disables this writer even if the original names return. |
| `ErrCheckpointCollision` | A pending or final name was occupied. Inspect both entries and the segment before recovery. |

`Append` repeats the storage checks around the prefix read and after sync,
including after readback. A collision observed before the write counts as
`Unavailable`. A collision detected after writing counts as `Uncertain`
and returns `ErrCommitUncertain` alongside the collision. Preserve even a
complete-looking frame. The [boundary tests](../../src/core/syswarden-core/journal/writer_linux_test.go)
compare the exact original prefix and any additional bytes at each stage.
These checks cannot exclude changes between observations or guarantee that
the next write will succeed.

After closing a new checkpoint, the writer hashes the segment again, checks
the identity and bytes of the final checkpoint and requires the pending
name to remain absent. A late conflict leaves the publication uncertain.
Authenticated reopening and export repeat the same checks before returning
history. Keep all disputed copies for review.

### Append a frame

```mermaid
flowchart TD
    E[Exact expected cursor and event] --> L[Lock handle and attest storage]
    L --> B[Validate frame and byte/frame capacity]
    B --> P{Recovery reserve available?}
    P -->|No| N[Refuse before write]
    P -->|Yes| W[One kernel append write]
    W --> S[File fsync]
    S --> V[Verify entry, descriptor and expected size]
    V --> R[Advance handle cursor and return receipt]
    W -->|Short write or error| F[Preserve bytes and poison handle]
    S -->|Error| F
    V -->|Mismatch| F
```

An in-process mutex serializes operations. `Append` compares the caller's
expected cursor with the current committed cursor before any write, so two
concurrent requests using the same position cannot both succeed. Frames bind
exact event bytes and the existing journal/node/epoch/sequence contract.
The writer issues one kernel write without an implicit short-write retry loop.
Before writing, the writer hashes the acknowledged prefix from its original
descriptor and compares it with the digest retained by this handle. After a
complete write and file sync, it hashes the stored bytes again and checks the
expected prefix plus the new frame before acknowledging it. Each read is
bounded by the segment byte limit. Equal file timestamps alone cannot mask
changed bytes. File sync covers the changed file size.

Short writes, ENOSPC, EIO, sync failures and post-write identity/size mismatches
return a zero receipt. The handle becomes unusable for append and snapshots
until closed. No retry, truncation, rollback, resynchronization or automatic
tail deletion occurs. A complete frame may exist despite an error, so callers
must not equate a failed acknowledgement with absence or blindly retry it.
Underlying OS errors remain discoverable with `errors.Is`.

Before later operations, file size, identity, ownership, permissions, links,
modification/change timestamps and current directory entry must still match.
Access time is excluded because reads can update it. Unexpected changes poison
the handle. These checks detect ordinary interference under the private-owner
model; they are not a transactional guarantee against root or a malicious
writer racing the checks. `Close` releases owned descriptors even after errors
and is idempotent. It does not retry sync or remove any artifact.

## Snapshots and reopening authenticated history

`Snapshot` reads at most the configured byte ceiling, checks metadata before
and after reading, and verifies the full frame chain against this handle's
known start/end. It returns owned bytes. A failure exposes no partial snapshot.
The snapshot is sensitive data, not a redacted export or permission grant.
Use [Freeze and checkpoint publication](JOURNAL_PUBLICATION.md) to select the
final snapshot and disable append under the same mutex. A plain snapshot alone
does not freeze appends.

`OpenSealedSegment` verifies raw checkpoint bytes and their detached signature
against independent trust, reads the bounded file and verifies all bytes and
the exact signed end position. It returns a read-only handle: `Append` returns
`ErrSealed`. This prevents extending a file already covered by a checkpoint.
It authenticates historical content; it does not claim that a previous producer
actually synchronized the file. New writes require a new segment and an
independently established continuity decision. No rotation policy is implied.

Invalid signatures, foreign scope, deleted whole frames, corrupt bytes, extra
complete frames and partial tails all prevent reopening. Failure preserves the
candidate file and releases the lock. A partially written file requires a
future bounded recovery procedure; this component deliberately cannot repair
or silently accept its valid prefix. Existing in-memory prefix inspection can
describe damage but does not authorize changing the stored evidence.

Neither `Receipt` nor `Snapshot` is a signed checkpoint or a durable trusted
anchor. The separate [publication workflow](JOURNAL_PUBLICATION.md) freezes the
segment and persists verified checkpoint/signature bytes. It does not hold keys,
sign snapshots, commit a proposed anchor, serialize persistent anchor updates
or supply a global witness. The separate
[local continuity component](JOURNAL_CONTINUITY.md) adds bounded anchor persistence
after publication verification and synchronization. Its independent authority
provisioning and restart-state custody remain WP03 work. Replacing both history
and trusted prior state still defeats local rollback checks.

## Evidence and outstanding work

Tests use real temporary files and separate processes for advisory locking and
an abruptly exited writer with a partial frame. Injected faults cover short and
complete-but-failed writes, failed sync, failed reads and close errors. Tests
also exercise concurrent cursor reuse, capacity, modes, links, path replacement,
authenticated reopen and evidence preservation. Unsafe permission fixtures are
set explicitly so the test process umask cannot make them accidentally safe.

Successful sync means the OS/filesystem accepted the request under its storage
contract. These component tests do not prove power-loss persistence, device
cache behavior, filesystem support, retention, deployment permissions or
native crash/reboot acceptance. Volatile filesystems are not durable storage
merely because their sync call succeeds. WP03 must qualify the actual storage
profile and complete signing/key lifecycle, protected authority integration,
retirement policy, interrupted-tail recovery, upstream loss accounting,
disclosure authorization and measured disk-pressure and flood behavior
before integration.

BunkerWeb API authentication, source-owned temporary claims, expiry, retries,
HA rules and dashboard independence remain unchanged. No agent, browser or
enforcement path imports this component; no dependency or release version is
changed. Refs #225 and #224; neither work package is complete.
