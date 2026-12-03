# Prepared Alpine standalone removal

`scripts/ci/alpine_standalone_removal.py` is an explicit, separate v5 native
scenario for the real `syswarden uninstall` command. It does not change the
historical package lifecycle scenarios or their evidence contracts.

The candidate APK is only a verified payload source. The runner never installs
or removes SYSwarden through APK and never changes its native registration.
It requires absent SYSwarden registration and unchanged bytes and metadata for
the APK installed database and world file before initialization, after
initialization, after uninstall, after the unrelated firewall reload, and after
a real container restart.

## Inputs and execution

Run as an unprivileged user on Linux AMD64 with rootless Podman. Supply:

- A locally built v5 APK and its independently recorded SHA-256. The CLI must
  contain the exact core, TUI and signatures bindings produced by the repository
  package builders. Selected regular files, modes, ownership, launchers,
  architecture and companion digest presence are checked before staging.
  The selected payload includes the authenticated private scheduling writer,
  with its exact bytes, root ownership and mode. A missing or changed writer
  asset refuses before staging. Existing or unsafe dedicated parent paths are
  preserved and refused.
  Current APKs supply no archive aliases because native hooks create them.
  This fixture creates its own pair and never manufactures native receipts.
  Stripped Go binaries may omit linker flags and variable names; literal digest
  presence is only a prefilter. The real uninstall must validate its compiled
  binding variables against the staged companions. Archive paths are never
  extracted to the host filesystem.
- An existing exact `sha256:` image ID for Alpine 3.22 or 3.24, prepared using the
  corresponding `package_lifecycle_lab.build_containerfile` contract. This
  includes real `/sbin/openrc-init` as the image command, the version-bound
  OpenRC configuration and hostname adjustments, installed lifecycle tools,
  enabled cronie and rsyslog, and the laboratory network and rsyslog-readiness
  providers. A stock Alpine image is insufficient. The runtime namespace,
  manager, cron and rsyslog attestations remain mandatory.
- A new absolute output directory whose parent already exists. Existing output
  directories are refused. Input and output parents must not contain symlinks.

```sh
python3 scripts/ci/alpine_standalone_removal.py \
  --run-native \
  --candidate /absolute/path/syswarden_5.00.0_x86_64.apk \
  --candidate-sha256 CANDIDATE_SHA256 \
  --image sha256:PREPARED_IMAGE_SHA256 \
  --alpine-version 3.22 \
  --output /absolute/path/new-standalone-result \
  --timeout 600
```

Replace both digest placeholders with exact lowercase hexadecimal values.
The runner never builds or pulls images. The container has no external network,
private namespaces, bounded memory/process counts and a two-CPU limit. Only
frozen selected payloads, helper scripts and the new result directory are
mounted. The compatibility `/previous` mount is empty. The container is removed
after execution; its absence is required. The supplied image is preserved.

## What this scenario establishes

The fixture explicitly selects a networkless local policy with detection,
WAAP, its local log bridge and synthetic SIEM forwarding enabled. It preserves
administrator TOML, independent configuration/data/certificate sentinels and
unrelated cron entries, and creates an independent OpenRC nftables protection.
Its dropped loopback probe must increment the independent rule's counter before
activation, afterward, after uninstall, after its own reload and after restart.

Fixture initialization stages the current inactive templates with the explicit
fresh package hook mode. It then selects its synthetic local policy in TOML
and runs the public `config activate` operation. The first invocation must
refuse without effects and expose one exact approval digest. The second
invocation supplies that digest. No qualification activation switch is used.
TOML activation checks base prerequisites without installing packages; missing
tools require a separate explicit operator action. This preserves native
registration, installed package bytes and dependency reasons throughout the
fixture. The real uninstall also runs with a clean environment. Explicit
fixture recovery approvals cover only the synthetic cron, lists, UI and
administrator TOML inventories.
The separately reviewed launcher step retains the original symlink inodes in
`/var/backups/syswarden-unregistered-launchers-v1`. It requires explicit
`--confirm-exclusive-launchers` approval and never treats a familiar filename
as creation evidence. Any native product registration, earlier native custody
history, foreign package ownership, changed payload or unrelated alias blocks
that standalone path. The final uninstall uses its absolute executable path.

For an unregistered installation, review the current host inventory with
`sudo /opt/syswarden/bin/syswarden-cli recover-removal --retire-unregistered-launchers`.
Only after verifying the exact paths and confirming that no other consumer uses
them, apply the printed digest using
`--confirm-exclusive-launchers --apply --plan-sha256 DIGEST`. Applying stops managed product services under the durable
removal barrier and retains original links privately. It does not edit the APK
database or remove the executable payload. Then run
`sudo /opt/syswarden/bin/syswarden-cli uninstall` to finish cleanup. Native
registrations must use native removal and their original recovery history.
Do not restore the inert retained links automatically.

If preparation was interrupted before its plan was written, repeat the read-only
review first. An empty private preparation can resume only when the same digest
still binds the original payload, aliases and native state. A partial plan,
retained alias, unknown entry, different generation or isolated completion
reference remains a recovery error. Preserve that evidence and do not delete it
to force another attempt.

Every ordered check is mandatory. Product services, rules, launchers, completion,
selected payload and the dedicated scheduling-writer directory must be absent
after uninstall, after unrelated reload and after restart. Each payload absence
check requires an inventory identical to the original trusted witness; a missing,
empty, truncated, changed or substituted inventory cannot establish removal. Exact private recovery data must survive. The standalone
payload backup requires four candidate-bound files, exact modes, ownership,
single links, no extra entries, its content/device/inode-derived name and an
executable retained CLI. The restart must replace PID 1; a successful initial
command or a new network namespace alone cannot pass.

The private output contains `report.json`, the exact executed script, source and
candidate digests, `commands.jsonl` with command arguments/exit codes/output,
and detailed fixture results. Keep raw execution output local. Missing checks,
failed commands, missing restart evidence or failed cleanup produce failure.

This is prepared standalone-removal evidence. It does not establish standalone
installation, minimal fresh native installation, native remove/purge, dependency
retention through old/direct upgrades, SSH migration or final v5 IVV acceptance.

Earlier captured development candidates passed this prepared scenario on Alpine
3.22 and 3.24 AMD64, including a second complete 3.22 execution. Each run passed all
21 mandatory phases and 93 nested assertions across two real OpenRC boots.
Native registration stayed absent, installed database/world bytes and metadata
remained unchanged, and the exact containers were removed. Candidate and
companion digests, runtime identities, ordered results and command journals were
independently rechecked in private evidence.
Those results remain bound to their original source captures.

On November 4, a further private KVM run passed all 21 ordered checks across two
actual kernel boots using an explicitly captured candidate and the corrected
current-profile fixture. It verified complete selected-payload absence and
administrator protection after uninstall, reload and the second boot. The
standalone fixture requires the exact telemetry-only log bridge and explicit
local policy with feed scheduling inactive; it does not relax the shared native
scenario's historical bridge or feed checks. Nineteen fixture tests, including
26 profile mutation and control cases, passed separately. Both VM boots and all
owned containers and processes were independently closed after the run.

This result covers that exact candidate and fixture combination. Later source
changes require their own impact review and checks. Native package remove and
purge, other package identities and final product acceptance remain separate.

An earlier selected-module run refused during the initial product-runtime
check without retaining a finer diagnostic. That failure remains recorded;
subsequent successful runs do not erase it. The fixture now records bounded
runtime diagnostics on telemetry timeout. This evidence does not qualify native
package installation, removal, upgrades or the other supported platforms.
