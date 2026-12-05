# Alpine nftables loader observation

Status: candidate implementation for issue #422 in PR #452. Native lifecycle
qualification and final v5.00.0 IVV acceptance remain required.

Alpine uses OpenRC service definitions. The nftables persistence observer selects
the Alpine adapter when `/etc/alpine-release` exists; it does not attempt a
`systemctl` query on that platform. The adapter reads files and native state
markers without executing `nft`, an init script, or a shell. Loading an init
script merely to request status is unsafe because its top-level code and sourced
configuration can perform mutations.

The initially reviewed Linux x86_64 profiles are:

| Alpine series | OpenRC package | nftables-openrc package |
| --- | --- | --- |
| 3.22 | 0.62.6-r0 | 1.1.3-r0 |
| 3.24 | 0.63.2-r0 | 1.1.6-r1 |

Exact distribution hashes bind `openrc-run`, its shell support files and the
nftables init script. They identify reviewed loader behavior, not ownership of
administrator firewall policy. Changed definitions require separate review and
are preserved. The nft executable, configuration sources, metadata and source
identities are also captured and rechecked before subsequent operations.

The bounded configuration reader accepts literal settings in `/etc/rc.conf`,
ordinary `/etc/rc.conf.d/*.conf` files and `/etc/conf.d/nftables`, in that order.
It resolves `rules_file`, the legacy `NFTABLES_SAVE` alias, or the distribution
default `/etc/nftables.nft`. Spaces in values require quotes. It refuses shell
evaluation, unknown settings, namespace overrides, forwarding changes and
save-on-stop. Optional legacy/environment imports, plugins, hidden global
configuration, runlevel-specific service configuration, cached or runtime
framework overrides, and executable shadowing
are refused rather than silently ignored. This is deliberately not a general
shell interpreter.

Observation requires a coherent OpenRC runtime and PID 1, stable runlevel state,
and no pending or failed nftables transition. A separate bounded procfs
inspection rejects active loader processes, including reloads that do not set
OpenRC transition markers. Unreadable or changing observations refuse recovery. Persistent runlevel links are
observed separately; unresolved stacked runlevels are refused. An operator boot-loader proof additionally requires a
started nftables service and its enablement in `boot` or `default`; an idle
unstarted loader alone does not establish that proof. Runtime observation does
not establish rule ownership or current kernel enforcement.

The existing systemd observation and retirement digest format remain unchanged.
Unknown or changing inputs preserve the existing firewall and prevent unsafe
retirement. The observer never stops the shared service or flushes its rules.

## Native command execution boundary

The separate CLI manager preflight runner still executes trusted manager commands;
it must not be confused with the script-free nftables observer above. In
particular, requesting an OpenRC service's `status` executes its init script.
A bounded process runner does not make that operation read-only or authorize
activation before administrator review.

Manager preflight captures at most 64 KiB across stdout and stderr and stops on
output overflow, with a 15-second maximum observation deadline. Successful
stdout stays separate from stderr warnings; rejected-command evidence retains
both bounded streams. The child starts in a private process group. Linux
`waitid` observes its exit without reaping it, and group cleanup occurs while
the original leader identity is still retained. This avoids signaling a recycled
process group after an early leader exit. Inherited pipes, closed output streams
and a successful leader with lingering descendants are covered separately.

These bounds do not control an external daemon, an intentionally escaped process
group or a kernel execution stall. They do not establish native service health,
configuration consumption, an activation approval or complete lifecycle recovery.

Upstream references:

- [Alpine nftables configuration](https://wiki.alpinelinux.org/wiki/Nftables)
- [Alpine nftables package definitions](https://gitlab.alpinelinux.org/alpine/aports/-/tree/master/main/nftables)
- [OpenRC 0.63.2 service loading](https://github.com/OpenRC/openrc/blob/0.63.2/sh/openrc-run.sh.in)
- [OpenRC environment filtering](https://github.com/OpenRC/openrc/blob/0.63.2/src/shared/misc.c)
- [OpenRC configuration imports](https://github.com/OpenRC/openrc/blob/0.63.2/src/librc/librc-misc.c)

### Preserving the historical OpenRC logging dependency

The v4.10.4 service definitions for `syswarden-core` and
`syswarden-firewall` declare `need rsyslog`. OpenRC starts the logging daemon
as a required dependency when it starts either service. The newer default
uses `after rsyslog`, which orders startup when the daemon participates in
the transaction. An operator who installed the historical definitions may
depend on the stricter behavior.

For an active v4.10.4 host whose original removal preparation stopped during
OpenRC maintenance, preserve its full disk and collect its package and host
receipts. The supported recovery for this case uses a separate disk restored
from a verified pre-install backup of the same machine. Isolate the replacement
while it shares the source's SSH keys or network identity. Keep the historical
disk offline and reconcile later changes using a read-only mount. Compare file
ownership, modes, links, contents and extended attributes. The inventory includes
SSH host identity, login accounts, authorization files, independent filtering,
schedules, logging, service definitions, runlevels and all effective product
configuration inputs. Reconcile package registrations and selection reasons
with the administrator. Resolve every unknown difference before cutover.

Keep both original definitions in place when installing the signed candidate
on the restored root through the documented [Alpine installation
workflow](MINIMAL_NATIVE_INSTALL.md). Verify the origin of the rsyslog service
and the ability to start it during maintenance. Compare the script hashes
with the authenticated copies from this machine.

```sh
apk info --who-owns /etc/init.d/rsyslog
rc-service rsyslog status
sha256sum /etc/init.d/syswarden-core /etc/init.d/syswarden-firewall
```

If the original TOML explicitly selects Standard and the historical flat file
omits the selector, make a private working copy of the flat file. Verify
that it contains no `SYSWARDEN_LIST_CHOICE` assignment, then add
`SYSWARDEN_LIST_CHOICE="1"` to that copy. Keep the original and the existing
`99-user.toml` intact. Set `WORKING_COPY` to the absolute path of the
reviewed flat file on the replacement. Inspect the dry run before applying it.

```sh
syswarden config migrate --source "$WORKING_COPY" --output /etc/syswarden/config --dry-run
syswarden config migrate --source "$WORKING_COPY" --output /etc/syswarden/config
syswarden config validate
syswarden config preview
syswarden config activate
```

Verify the historical feed choice in the resulting plan. Editing the
preserved override after migration changes the evidence used during removal.
Use the approval digest printed by the reviewed activation plan. After
reboot and after a separately reviewed reload, check both scripts, rsyslog,
the running core and firewall, the original SSH host key, independent
filtering and actual administrator cron execution. Keep command output and
machine identifiers private.

```sh
rc-service rsyslog status
rc-service syswarden-firewall status
rc-service syswarden-core status
rc-update show default
sha256sum /etc/init.d/syswarden-core /etc/init.d/syswarden-firewall
```

The service observer recognizes an exact historical definition even if it
was installed independently by the administrator. Its template hash alone
does not authorize deleting that file. Record who created both files and
whether the administrator later wants them disabled. Preserve the original
scripts and stop for review if ownership is unresolved.

### Withdrawing the restored host

Keep the original disk, the pre-install checkpoint, the signed package and
the reconciliation record until the final boot check. For native APK removal,
capture its payload and start normal preparation while the candidate is still
installed.

```sh
syswarden prepare-package-removal --retain-apk-payload
syswarden prepare-package-removal
```

Preparation can stop to request a configuration decision. Review the printed
inventory, its provenance and the effective values of each file.

```sh
syswarden recover-removal --retain-operator-config
```

Read `files` as the list of administrator configurations. The optional
`retained_fresh_template` entry describes a different decision. It identifies
an unchanged, empty native template that the later migration preserved. Its
two fingerprints bind the original override and the migration master. Review
both before using the exact plan digest to keep the listed files at their
current paths. The original decision continues to apply after a retry.

```sh
syswarden recover-removal --retain-operator-config --apply --plan-sha256 "$PLAN_SHA256"
```

Keep the private decision records. A blank file whose origin remains
unresolved is still an open item. If the file appears among administrator
configurations and the administrator cannot confirm its origin or adoption,
preserve the master, module and protected snapshots and investigate. A later
decision to move the one proven empty template requires its own review.

When preparation reaches the two historical OpenRC definitions, decide
whether their administrator wants to keep them enabled for another consumer.
If so, review that consumer and its independent replacement before
continuing. If the administrator confirms having installed the pair and
wants it disabled on removal, the following recovery applies. Steps 2
through 4 are performed by the administrator in the rescue environment.

1. Check that preparation stopped both services and withdrew their default
   runlevel links. Review every other runlevel and any third-party consumer.
   Record the independent SSH access, firewall, running services, schedules,
   APK registrations and selection reasons.
2. Shut down the target. Boot a separate trusted Linux AMD64 rescue system
   and keep the target exclusively offline across recovery restarts.
   Check the target ext4 volume against the independently authenticated
   checkpoint. Mount backup images read-only with journal replay disabled.
   Match the two original files at `etc/init.d/syswarden-core` and
   `etc/init.d/syswarden-firewall` to the recorded administrator installation.
   Verify the original parent directories, ext4 handles and generations,
   contents, mode, owner and single-link count. Stop on any difference.
3. Record the administrator's decision for these two files and the absence
   of their runlevel links. Create a private, root-owned directory on the same
   target filesystem and verify its ownership and mode. Store the decision and
   a separate intent for each source and destination there. Synchronize the
   intent and its parent before each move. Use `renameat2(RENAME_NOREPLACE)`
   between pinned parent directories, then synchronize both parents. Keep
   the two scripts as originals so they can be independently recovered.
4. After an interruption boot the rescue system again. Each original must
   exist at exactly one of its two approved names, with the recorded handle,
   contents and metadata. A rename can update the object's change time.
   An absent original, a replacement, an extra hard link or an occupied
   destination requires investigation. Read back both archived originals
   before returning to the target.
5. On the target, rerun `syswarden prepare-package-removal`. For the purge
   path, after preparation succeeds run `apk del --purge syswarden` for the
   installed full package. Inspect both native deinstallation scripts and
   the final APK inventory. Check the original SSH identity, actual scheduled
   work and independent traffic filtering after a service reload and a cold
   boot. Check for active product services, configuration, hooks and tables.
   Report the private originals separately from active configuration.

If reviewing a previously retained `99-user.toml`, compare the complete
same-machine checkpoint before installation, the first boot after the signed
APK, the original migration master and the current file. The fresh creation
record binds its parent and file handles, metadata and contents. The master
can independently bind the same original as a pre-existing override. A copied
attribute or identical template bytes do not establish this chain. Verify
that the file contains zero TOML settings and that each real policy choice
survives in its original file. A prior decision to keep the override at its
active name stands until its administrator explicitly approves a new
disposition for that one file. If approved, use the same offline,
single-object private custody procedure. Preserve the original and the
earlier decision together. Keep a customized or unproven override in place.

A historical development installation in which APK already removed its
original shared hook directory requires its own [recovery
procedure](../technical/VERIFIED_PRODUCT_REMOVAL.md). Recreating the directory
or substituting a newer CLI in a retained archive cannot restore the lost
generation or its authority.
