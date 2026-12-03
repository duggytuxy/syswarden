# Explicit SSH hardening selection

The v5 development candidate uses the dedicated TOML module below to select
an SSH profile. Applying that profile requires separate operator approval
through the [qualified SSH activation workflow](SSH_QUALIFIED_ACTIVATION.md).
Fresh package installation leaves SSH hardening inactive.

## Independent TOML choice

The SSH transaction reads one dedicated module:
`/etc/syswarden/config/modules/05-ssh.toml`.

```toml
[ssh]
hardening = "disabled"
```

The accepted values are:

| Value | Meaning |
| :---- | :------ |
| `disabled` | Do not authorize a new SSH hardening publication. |
| `forwarding` | Select the fixed forwarding restriction profile. |
| `cis` | Select the fixed SSH CIS profile. This does not enable OS/CIS hardening. |

Missing files, an empty module or an empty `[ssh]` table mean no declaration.
The plan reports effective selection `disabled` and
`ssh_selection_declared: false`. An explicitly written `disabled` remains
distinguishable from an absent declaration.

Historical `core.hardening_enabled`, `core.cis_l2_hardening` and flat
configuration flags do not provide SSH consent. Generated defaults and legacy
migration do not create a positive selection. Reading an existing configuration
does not rewrite those values or remove previously applied protection.

Only this module may declare `[ssh]`. Other modules, the master configuration,
unknown SSH keys, different casing, booleans, numeric values and unsupported
profiles are rejected. Environment overrides cannot grant or revoke consent.
General configuration validation and `config-get ssh.hardening` recognize the
choice, but the transaction independently reads its fixed protected source.
It does not use a cached global configuration value or a caller-selected root.

The module must be a root-owned regular file with root group, mode `0600`, one
link and at most 32 KiB. Protected real ancestor directories and bounded
descriptor-rooted reads are required. Symlinks, writable parents and ambiguous
metadata are refused. Keep this module limited to the SSH choice, without
credentials or unrelated configuration.

## Selection is not migration approval

The choice must agree with the profile in the independently reviewed
`/etc/syswarden/ssh-policy.json` intent. Publication requires all three:

1. Explicit TOML selection of the requested SSH profile.
2. Explicit SYSwarden ownership, target role and access contexts.
3. Approval of the exact freshly inspected migration plan digest.

The [shared transaction](SSH_TRANSACTION.md) rejects missing, disabled or
mismatched consent before parser execution, label lookup, journal creation
or staging. External ownership permits observation only, with SSH hardening
undeclared or disabled. A positive selection conflicting with external
ownership is refused.

The module bytes, metadata, ancestors and negative lookups are part of the
plan's complete inventory. Replacing, removing, adding or editing this file
invalidates earlier approval, even if the effective profile stays the same.
Publication and rollback retain and compare the inventory at their existing
transaction boundaries. The TOML and JSON declarations are never passed to
OpenSSH as configuration files.

A plan that observes the selection file uses
`SYSWARDEN-SSH-MIGRATION-PLAN-V4`. Its digest includes the filesystem
identity and the generation-bearing handle of the open file. Recreating the
same TOML with identical bytes and timestamps requires a fresh inspection and
approval. The reader recognizes the ext4, Btrfs and tmpfs handle layouts.
Other layouts cause inspection of a present selection to fail. A missing
selection retains the V3 digest format and cannot authorize hardening.

Sealed V3 journals retain their original bytes and digest. Ownership and
activation assessments can recheck what those records establish, while their
live guards monitor the current selection during the read. The original
approval covers the observations recorded at that time. A new forward reload or
file-only rollback requires a generation-bound approval.

For a V3 activation, inspect `restore-original` with the original plan
digest. The separate recovery digest binds the current selection generation,
original activation history, parser and live target. If a V3 binary already
started the inverse, inspect again with the current binary. Its review binds
the exact original inverse intent and the inverse phase files already present.
Applying that review writes a fixed private selection record before continuing.
Keep every existing record in place. If the selection changes after review,
the old approval cannot authorize another inode exchange or reload. A
recorded restoring reload still fences all retries. Read-only assessment can
check the restored configuration after the request. A V3 journal cannot
establish the original TOML file generation before the first separate review.
The qualified completion command separately checks policy consumption,
authenticates the enrolled route and verifies the controller receipt before
acceptance. Its private archive retains the exact journal, selection binding
and staged inodes. An unexpected binding or changed file stops that transfer.
A plain restoring request retains the active journal for inspection.
A previously witnessed inverse may receive a separately approved target
after a reboot. Follow the [boot witness procedure](SSH_OPERATOR_RECOVERY.md#a-v3-inverse-that-must-cross-a-reboot)
before the original runtime exits.

The independent [port observer](SSH_PORT_OBSERVATION.md) still requires no
hardening selection. Parser observations do not establish active listeners,
successful logins or authority to change firewall access.

## Disabled is not removal

Changing a selection to `disabled` does not retire an active drop-in, undo
historical main-file edits, delete a journal or restore daemon state. Those
operations require exact ownership and their separately reviewed lifecycle
or recovery procedure. Do not remove evidence to bypass a refusal.

Issue #422 native qualification remains open for fresh packages that select no
list and defer activation until explicit configuration through `syswarden config`,
independent OS/CIS opt-in, optional module inventory and preserved upgrade choices.
The [qualified SSH lifecycle results](SSH_QUALIFIED_ACTIVATION.md) distinguish
the tested systemd configuration, independent access checks and recovery
scenarios from the remaining work on the final integrated candidate.
