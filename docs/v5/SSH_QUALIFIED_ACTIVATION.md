# Explicit qualified SSH activation and restoration

Development implementation in consolidated PR452 for #422, Linux AMD64 only.
The root-only `ssh-policy activate` and `ssh-policy restore-accepted` commands
compose protected publication, one guarded systemd re-exec, independently signed
fresh access, and durable acceptance. The qualified forwarding scenario passed
through the actual CLI file exchange in an isolated Debian 13 AMD64 VM on
2026-10-31, including separately approved restoration and verified relocation of
all six original recovery inodes. Broader native lifecycle qualification
remains incomplete. These commands do not constitute v5.00.0 IVV acceptance
or a published release. Fresh package installation never invokes them or enables SSH hardening.

## Qualified deployment boundary

The initial bounded contract selects the exact Debian 13 AMD64
`openssh-server` build `1:10.0p1-7+deb13u4`, its stock authentication and session
helpers, and the exact loader/library package images listed in
[`qualified_debian13_manifest.json`](../../src/core/syswarden-cli/pkg/sshpolicy/qualified_debian13_manifest.json).
A matching version string is insufficient. Every selected ELF image must match
its verified Debian archive hash, protected inode and canonical aliases. The
manifest records package and source archives verified against signed Debian
Release/Packages/Sources metadata. A later security update requires renewed
qualification; the operator must not downgrade a host to make this contract pass.

The retained process must map only qualified images. The qualified libc's actual
relocated environment is read from its retained address space, because OpenSSH
can overwrite the original `/proc/PID/environ` storage while setting its process
title. Loader, preload, audit, provider, socket-activation and unknown environment
extensions refuse qualification. The initial native fixture explicitly sets
`LANG=C`, `LC_ALL=C`, and `PATH=/usr/bin:/bin` in its isolated service. The
ordinary Debian service PATH has not been qualified by that fixture. This is a
bounded deployment contract for exact stock executable images, not a claim that
every default Debian service or host configuration qualifies. The product never
changes service environment settings to pass qualification. The fixed
`RUNTIME_DIRECTORY=/run/sshd` metadata exported by `RuntimeDirectory=sshd` is
also accepted; alternate directory values are refused. See the
[systemd execution environment contract](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RuntimeDirectory=).
The retained loader independently resolves the
three executable images under the same protected cache and aliases.

The bounded subset requires explicit files-only NSS, the verified stock OpenSSL
configuration, absent loader preloads and hardware-capability override
directories, and absent or comment-only TCP-wrapper rule files. PAM, GSSAPI,
Kerberos, hostbased authentication, external authorization commands, host-key
agents, alternative session/authentication helpers and noninternal security-key
providers are excluded throughout every configuration branch. The product
refuses an unsupported deployment before publication; it never rewrites
administrator settings to satisfy these restrictions. OpenRC is outside this
activation contract.

The loaded manager declaration must still retain the running invocation's exact
startup PID and timestamps. A manager reload can discard those `ExecStartEx`
fields while SSH continues running. That state is refused before publication;
listener or process agreement does not replace the missing startup evidence.
The product does not restart SSH or reload the manager to repair this condition.

Read leases, inode checks and directory event custody cover selected build and
configuration inputs. Initial image verification hashes the exact descriptor
bytes. Later process observations may reuse that result only while the same
resource owner retains uninterrupted lease and event custody. A writer request,
lost lease, event-channel failure, queue overflow or removed watch permanently
invalidates the held custody; reopening a watch cannot repair that interval. The retained process address space must retire after the
single pidfd-bound SIGHUP, and the listener generation must change. The exact
qualified source contract loads and parses the complete guarded graph, including
cached Include contents, before serving new connections and passing the graph
to stock helpers. A version-2 consumption record binds that observation to the
build, dynamic inputs, actual environment and configuration. Listener observation
or authentication alone cannot create this record.

## Administrator workflow

Keep an independently usable administration route available. Review the explicit
role, ownership, profile and access contexts in the protected
[SSH declaration](SSH_MIGRATION_PLAN.md), and select SSH hardening explicitly in
TOML. Administrator-owned or ambiguous files remain protected. Provision the
public controller enrollment through an independent channel; never put the
controller signing seed or SSH private keys on the target.

Reserve both protected enrollment files before approving the plan if activation
and subsequent restoration will be tested in the same lifecycle. Filling an
existing reserved enrollment is a separate approval; adding a new directory
entry after plan approval can invalidate the inventory. Read
[the enrollment contract](SSH_ACCESS_ISSUANCE.md) and
[restoration authority contract](SSH_RUNTIME_RECOVERY.md) before proceeding.

`plan` and `verify` remain read-only. `apply_available: false` means their result
has not established native execution eligibility. An explicitly authorized plan
also reports `explicit_activation_command` and `qualification_required: true`.
That capability hint neither qualifies the machine nor authorizes mutation.

Create a new, empty, root-owned mode-0700 exchange directory, then run:

```sh
syswarden ssh-policy activate \
  --plan-sha256 "$APPROVED_PLAN" \
  --enrollment-sha256 "$APPROVED_ENROLLMENT" \
  --exchange-dir /root/ssh-activation-exchange
```

The command reserves `request.json` and `delivery.json` exclusively before
mutation. After the guarded reload, it writes the exact request and prints its
digest. Independently review the full request, then atomically publish the exact
approved lowercase digest, optionally followed by one newline, as owner-only
mode-0600 `approved-request.sha256`. A digest copied without review is not
approval. Do not rewrite or normalize request bytes.

The command then publishes `delivery.json` and its challenge/issuance digests.
Transfer that exact private delivery to the separately administered controller.
Use its existing private exchange directory and locally approved credentials:

```sh
syswarden ssh-policy access-probe \
  --exchange-dir /home/operator/ssh-exchange \
  --request-sha256 "$APPROVED_REQUEST" \
  --challenge-sha256 "$APPROVED_CHALLENGE" \
  --credentials-sha256 "$APPROVED_LOCAL_CREDENTIALS"
```

Atomically deliver only the signed mode-0600 `receipt.json` back to the target.
The [controller exchange guide](SSH_ACCESS_COMMANDS.md) defines exact file schemas
and transport requirements. All declared routes must authenticate through fresh
pinned sessions. The target never receives controller credentials. The operation
has a four-minute outer bound and the issued challenge lasts three minutes;
coordinate the operator and controller before starting.

## Restoration, uncertainty and retained backups

Restoration needs the independently reviewed recovery digest from
the read-only `ssh-policy restore-original --plan-sha256` invocation without
`--apply`, plus a separate restoration-scoped public controller enrollment. Activation access cannot authorize original-policy
restoration. Existing activation acceptance is retained as historical evidence
and bound into the new recovery approval. It never authorizes a new request,
proves current access or bypasses the restoring parser and runtime checks. Use another new private exchange directory:

```sh
syswarden ssh-policy restore-accepted \
  --plan-sha256 "$APPROVED_PLAN" \
  --recovery-sha256 "$APPROVED_RECOVERY" \
  --enrollment-sha256 "$APPROVED_RESTORATION_ENROLLMENT" \
  --exchange-dir /root/ssh-restoration-exchange
```

Review and approve the new request exactly as above. On the controller use
`restoration-access-probe` with the same flags as `access-probe`. Its request and
receipt have a separate purpose. The target restores the original retained
inodes, verifies the installed parser, performs one separately recorded restoring
re-exec, and verifies fresh independent access to the restored generation.

`accepted: true` requires the exact qualified consumption record, current signed
access and acknowledged durable acceptance. Restoration additionally requires
`evidence_retired: true`: the protected journal and ownership receipt are moved
without replacement into private, verified retained storage. No history or
original evidence is deleted. `retained_backups` explicitly lists the private
archive, owner/intent/completion receipts and isolated candidate files. They
must remain outside every SSH Include graph and cannot recreate active policy.
Complete product removal must classify these deliberate private backups
separately from active components.

After transaction state exists, any error, cancellation, close failure or
incomplete durability leaves recovery required. Partial durability flags report
only acknowledged work. Preserve every journal and exchange file. Never delete,
rewrite or reuse an occupied request, challenge, receipt or acceptance slot.
The lower-level `restore-original` operation can stop at restoration and
observation; it cannot claim accepted recovery.

A new `restore-accepted` invocation can continue before issuance, or reuse the
exact unexpired unanswered issuance, only when the complete version-2 restoring
observation still matches the current qualified build, inputs, restored
configuration and live process/listener generation. Use the original separately
approved recovery and enrollment digests with a new private exchange directory.
Continuation synchronizes the unchanged recorded history and parent directories,
then requires independent request approval and fresh signed access. An existing
issuance retains its original nonce, inode and expiry. Continuation never resends
the restoring signal or infers a missing observation from working access.

For an expired or occupied exchange, inspect an explicit append-only generation:

```sh
syswarden ssh-policy inspect-restoration-exchange \
  --plan-sha256 "$APPROVED_PLAN" \
  --recovery-sha256 "$APPROVED_RECOVERY" \
  --enrollment-sha256 "$APPROVED_RESTORATION_ENROLLMENT"
```

Independently review the returned `generation_sha256` and all prior record
images. Pass that exact digest as `--exchange-recovery-sha256` to a new
`restore-accepted` invocation with the same plan, recovery and enrollment flags
and a new private exchange directory. The new version-3 request binds its exact
numbered immutable generation to the original restoration and historical
records. Earlier version-1 and version-2 schemas keep their existing meaning.
Each generation requires fresh request approval and authenticated signed access;
old signatures and receipts remain history, never fresh authority. At most four
recovery generations are available. Malformed history, stale approval, missing
qualified observation, changed runtime generation or the generation limit
refuses recovery while preserving every record.

An interrupted private archive move has a separate custody-only command:

```sh
syswarden ssh-policy recover-retirement
syswarden ssh-policy recover-retirement --approve-plan "$APPROVED_ARCHIVE_PLAN"
```

The optional `--retirement-sha256` selects an exact existing record in the fixed
protected store, including visible completion whose final synchronization was
interrupted. It is never a pathname or sufficient approval by itself. Review a
fresh plan whenever custody or phase changes. Recovery revalidates the complete
configuration, qualified build, directory membership and original inode mapping
before each move and synchronization. It performs no reload or authentication.
`archival_complete: true` reports finished custody; `current_access_verified:
false` explicitly disclaims current access proof. Absent state is read-only;
ambiguous or modified archives remain preserved and refused.

## Complete removal and operator configuration

Before `syswarden uninstall`, native package remove or native package purge,
complete the separately approved `restore-accepted` exchange if managed SSH
policy is active. Noninteractive removal hooks refuse active or unresolved SSH
state before firewall or service effects. They never approve restoration, request
an SSH reload or simulate an independent authenticated session.

SSH mutation, SSH evidence relocation and APK preparation recovery require the
existing root-owned, mode-0700 `/root` directory. Product removal can also use
an existing mode-0550 `root:root` directory with no access or default POSIX
ACL. It locks the same inode exclusively and rechecks that the SSH declaration,
controller enrollments, managed drop-in, journals, receipts, staged candidates
and backup capsules are absent. An existing SSH artifact or an uncertain
observation stops this form of removal. It performs no SSH writes and leaves
administrator keys untouched. On mode 0550 a process with group-root read
access can hold the advisory lock and cause removal to report that it is busy.

Removal holds the nonblocking lock through the SSH readiness check and
publication of its durable tombstone. SSH mutators hold a shared lock
through acceptance and reject every durable removal barrier. Coordination
revalidates the inode, mount, permissions and attributes. The lock uses the
existing directory and ends when the process exits. The durable tombstone
remains effective across restart.

After verified accepted restoration, removal relocates exactly the journal,
three associated receipts and two inactive candidate files to the private
`/var/backups/syswarden-retired-v1/ssh-policy-<instance>` capsule. The original
inodes and evidence bytes remain intact. Canonical relocation intent and
completion records identify the deliberate private backups separately from
active product state. Same-filesystem no-replace renames are mandatory; a
cross-filesystem layout refuses relocation and preserves the originals.
Interrupted moves resume only when every original object is present at exactly
one recorded source or destination. Unknown, replaced or modified evidence
stops removal. An unreceipted capsule created before durable intent also needs
explicit recovery; it is never adopted automatically.

The operator-provisioned `ssh-policy.json`, `ssh-access-controller-v1.json` and
`ssh-restoration-access-controller-v1.json` remain in `/etc/syswarden` under the
existing root-owned, mode-0600, regular single-link-file checks. They contain
operator intent or public enrollment; their presence authorizes neither deletion
nor activation. Retained backup capsules cannot enter an SSH Include graph or
recreate removed active policy. Native lifecycle and reboot coverage remain
separate requirements below.

## Native evidence and remaining lifecycle cases

The qualified VM scenarios use the production label resolver. The first public
API scenario was followed by the actual `ssh-policy activate` and
`ssh-policy restore-accepted` executable file exchanges. A separate fixture
process signs receipts and authenticates; the target CLI receives only request
approval and signed receipts. This demonstrates process separation, not a
separately administered controller host. The initial CLI run retained its
synthetic client key in private guest storage. A subsequent native minimal-DEB
scenario passed with that file unlinked before target execution and both
controller credentials retained in the independent fixture process. That run
also exercised the protected mode-0700 `/root` lifecycle anchor.

The completed CLI scenario verifies original main-file inode preservation,
restored authenticated forwarding, absence of active dedicated SSH artifacts,
six verified recovery paths, and refusal of restoration replay. Both actual
`uninstall` and `prepare-package-removal` executables refuse active managed SSH
before publishing a removal barrier or changing SSH evidence. After separately
accepted restoration, the public removal adapter moves all six original inodes
into the protected backup capsule; original administrator configuration and
fresh authenticated forwarding remain intact afterward. This is backup
relocation proof, not complete package erase or standalone removal proof.
Production time limits are unchanged.

A subsequent minimal-DEB case passed the actual `dpkg --remove` entrypoint after
accepted restoration and explicit review of the customized SSH TOML retention.
It preserved all six original backup inodes, original SSH access after reload,
administrator firewall and cron state, kernel settings, file metadata, unrelated
packages and their installation reasons. The dedicated product roots and
launchers were absent. Its first reboot fixture could not execute its test from
a `noexec` runtime mount. A later fixture also exposed an asynchronous
administrator-reload race; it now observes a new listener generation before
attempting fresh authentication. Neither case relaxed a product deadline.

Subsequent immutable candidate runs independently passed minimal-DEB
`dpkg --remove` and direct `dpkg --purge`, each with its own fresh installation
and separate kernel reboot. Both verified actual package-manager refusal while
managed SSH was active, absence of every registered payload file
except the explicitly retained customized operator TOML, all six original SSH
backup inodes, and unchanged unrelated state. A changed boot ID establishes the
separate reboot. Original SSH configuration and fresh authenticated forwarding,
private backup validation and the three operator intent/enrollment files all
survived it, while product roots, launchers and the dedicated SSH drop-in stayed
absent. These results qualify those exact minimal-package paths only. Other
identities, APT and remove followed by a later purge remain separate lifecycle
gates.

A later immutable candidate also passed actual `syswarden uninstall` from a
verified staged standalone installation, followed by a separate kernel reboot.
Both native package identities were absent before staging and the complete native
package inventory stayed unchanged. The fixture installed the verified complete
companion payload and used the existing fresh inactive CLI staging contract; it
never removed package-manager registration. This proves the staged standalone
path, without qualifying bootstrap networking.

That same guest killed a credential-free restoration worker with `SIGKILL` after
the qualified restoring observation and before challenge issuance. A new actual
CLI exchange then obtained independent approval and fresh authenticated signed
access, reached terminal accepted restoration, and preserved the original
observation inode and bytes exactly. No restoring signal was replayed. After
explicit operator-configuration retention, actual standalone uninstall preserved
all six original SSH backup inodes and the original compiled payload in separate
private capsules. Product roots, launchers and active SSH artifacts stayed absent,
and original administrator protection and authenticated forwarding survived SSH
reload and the separate reboot. These results cover the same-generation,
pre-challenge interruption only; they do not close occupied or expired exchange
states, missing observations or the broader removal matrix.

Later current-source component cases independently passed both native package
identities through direct APT purge, direct dpkg purge, and dpkg remove followed
by a later purge, with separate kernel boots. These cases also covered unchanged
unexpired issuance continuation, an occupied terminal exchange using a new
immutable generation, and interrupted archive custody before relocation, after
each relocation and after visible completion. Every case kept native selected
registration exact after refused removal. The direct dpkg purge cases also
independently pinned the retained operator SSH TOML bytes and full inode metadata.
Earlier evidence retains its original narrower assertions.

Both package identities subsequently passed complete source-bound native updates
while accepted managed SSH remained active. Exact SSH images, history and the
original listener generation stayed unchanged; fresh authenticated policy checks
passed, and candidate core activation remained pending. A separate managed-policy
boot then completed independently approved restoration after a real interruption
before challenge issuance. Actual APT remove, a later APT purge and another
separate boot preserved administrator protection, the retained SSH TOML metadata
and private recovery inodes. The compatibility case additionally interrupted
the worker after receipt publication, then required an exact history-bound
preview, a new approved immutable exchange generation and fresh independent
authentication. The old observation and receipt remained intact, and no restoring
signal was replayed.

The current staged standalone case also passed actual uninstall and a separate
kernel reboot after a worker interruption and natural challenge expiry. A new
explicitly approved immutable generation obtained fresh independent authentication
without replacing the original observation or issuance. Reviewed operator files,
original SSH access and private backup inodes survived uninstall, SSH reload and
reboot; the owned payload and private scheduling lock remained absent. The
complete native package inventory was unchanged. Earlier failed attempts remain
separate evidence and do not supply this result.

These nine cases and 24 separate kernel boots complete explicit activation,
dedicated-file migration, independent authenticated access, causal consumed-policy
acknowledgement, runtime-aware accepted recovery and the owned SSH update/removal
matrix for the qualified deployment. Final integrated regression and protected
release acceptance remain distinct.

| Boundary | Qualified SSH evidence | Remaining work or qualification limit |
| --- | --- | --- |
| Public activation and accepted restoration | Actual forwarding-profile CLI exchanges passed with exact qualified images and independent fresh access | Other profiles and deployments require independent qualification |
| Verified backup relocation | Both package identities and standalone uninstall preserved the original recovery inodes through removal and reboot | Final integrated candidate |
| Package update with accepted SSH active | Both identities passed actual source-bound updates preserving exact SSH policy, history, listener generation and fresh access | Final integrated candidate |
| `syswarden uninstall` | Current staged standalone uninstall passed after natural-expiry accepted restoration, including private scheduling-lock retirement and separate reboot | Final integrated candidate; bootstrap networking remains outside this staged fixture |
| Native package remove | Both identities passed separate dpkg and APT remove/later-purge cases | Final integrated candidate |
| Native package purge | Both identities passed direct dpkg/APT purge and separate later dpkg/APT purge | Final integrated candidate |
| Reboot | Both identities passed accepted-policy reboot after native update, fresh policy behavior, approved restoration and separate removal/purge boots; standalone uninstall passed its own reboot | Final integrated candidate |
| Interrupted accepted recovery | Actual SIGKILL cases passed pre-issuance recovery, unexpired continuation, occupied receipt/terminal generation, natural-expiry accepted restoration and archive relocation boundaries | Final integrated candidate; missing qualified observations remain refused |

Package lifecycle cases must cover each applicable package identity separately.
A package manager returning success does not establish complete removal. The
qualified SSH API success does not qualify OpenRC, a different OpenSSH package
build, SELinux-enforcing publication, or unrelated package lifecycle paths.
